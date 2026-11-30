"""Stateless hosted MCP over the existing public API, without outbound HTTP."""

from __future__ import annotations

import asyncio
import ipaddress
import json
import logging
import re
from collections.abc import Awaitable, Callable
from contextlib import suppress
from contextvars import ContextVar
from copy import deepcopy
from datetime import UTC, datetime
from typing import Any
from urllib.parse import urlsplit

import httpx
import mcp_types as types
from jsonschema import Draft202012Validator
from mcp.server import Server
from mcp.server.transport_security import TransportSecuritySettings
from mcp_types.version import KNOWN_PROTOCOL_VERSIONS
from pydantic import ValidationError
from starlette.requests import Request
from starlette.responses import JSONResponse, Response
from starlette.routing import Route

from smithguard import __version__, summary_contract
from smithguard.assessment_cache import active_warning_expiry, origin_context_expiry
from smithguard.bulletin_contract import MCP_INPUTS as BULLETIN_INPUTS
from smithguard.identifiers import parse_timestamp, strict_json_loads

MCP_PATH = "/mcp"
MCP_REQUEST_OWNER: ContextVar[dict[str, Any] | None] = ContextVar(
    "smithguard_mcp_owner", default=None
)
MCP_TRANSPORT_METHODS = frozenset({"POST", "GET", "DELETE", "OPTIONS"})
MCP_MAX_REQUEST_BYTES = 16_384
MCP_MAX_DOCUMENT_BYTES = 1_048_576
MCP_MAX_RESPONSE_BYTES = 2_200_000
MCP_CONCURRENCY = 16
MCP_TIMEOUT_SECONDS = 12.0
PUBLIC_SOURCE = "https://api.smithguard.io"
_LOOPBACK_HOSTS = frozenset({"localhost", "127.0.0.1", "::1"})
_PORT_RE = (
    r"(?:[1-9][0-9]{0,3}|[1-5][0-9]{4}|6[0-4][0-9]{3}|65[0-4][0-9]{2}|655[0-2][0-9]|6553[0-5])"
)
_IPV6_RE = (
    r"(?:(?:[0-9A-Fa-f]{1,4}:){7}[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,7}:"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,6}:[0-9A-Fa-f]{1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,5}(?::[0-9A-Fa-f]{1,4}){1,2}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,4}(?::[0-9A-Fa-f]{1,4}){1,3}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,3}(?::[0-9A-Fa-f]{1,4}){1,4}"
    r"|(?:[0-9A-Fa-f]{1,4}:){1,2}(?::[0-9A-Fa-f]{1,4}){1,5}"
    r"|[0-9A-Fa-f]{1,4}:(?::[0-9A-Fa-f]{1,4}){1,6}"
    r"|:(?:(?::[0-9A-Fa-f]{1,4}){1,7}|:))"
)
_ORIGIN_AUTHORITY_RE = re.compile(rf"^(?:\[{_IPV6_RE}\]|[A-Za-z0-9.-]+)(?::{_PORT_RE})?$")
_ORIGIN_HOST_RE = re.compile(r"^[A-Za-z0-9.-]+$|^[0-9A-Fa-f:]+$")
MCP_CORS_PREFLIGHT_HEADERS = {
    "Access-Control-Allow-Origin": "*",
    "Access-Control-Allow-Methods": "POST, OPTIONS",
    "Access-Control-Allow-Headers": (
        "Accept, Content-Type, MCP-Protocol-Version, MCP-Method, MCP-Name"
    ),
    "Access-Control-Max-Age": "86400",
}


def valid_browser_origin(origin: str) -> bool:
    """Allow RFC 6454 https origins and local loopback http origins; never log values."""
    if not origin or len(origin) > 256 or not origin.isascii() or origin == "null":
        return False
    if any(ch.isspace() for ch in origin) or "://" not in origin:
        return False
    scheme, authority = origin.split("://", 1)
    if not authority or not _ORIGIN_AUTHORITY_RE.fullmatch(authority):
        return False
    try:
        parsed = urlsplit(origin)
        port = parsed.port
    except ValueError:
        return False
    host = parsed.hostname
    if not host or not _ORIGIN_HOST_RE.fullmatch(host):
        return False
    if authority.startswith("["):
        try:
            ipaddress.IPv6Address(host)
        except ValueError:
            return False
    if port is not None and not (1 <= port <= 65535):
        return False
    if scheme == "https":
        return True
    return scheme == "http" and host in _LOOPBACK_HOSTS


TOOL_PATHS = {
    "assess_public_artifact": "/v1/artifacts/assess",
    "get_coverage": "/v1/coverage.json",
    "get_emerging_leads": "/v1/emerging-leads.json",
    "get_verification_key": "/v1/public-key.json",
    "list_bulletins": "/v1/bulletins.json",
    "get_bulletin": "/v1/bulletins/{identity}.json",
    "get_bulletin_changes": "/v1/bulletin-events.json",
    "get_bulletin_status": "/v1/bulletin-status.json",
}


class _SDKLogPrivacy(logging.Filter):
    """The pinned transport has debug paths containing opaque request identities."""

    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = "MCP transport event"
        record.args = ()
        record.exc_info = None
        record.exc_text = None
        record.stack_info = None
        return True


def _protect_sdk_logs() -> None:
    for name, logger in logging.Logger.manager.loggerDict.copy().items():
        if (
            isinstance(logger, logging.Logger)
            and (name == "mcp" or name.startswith("mcp."))
            and not any(isinstance(item, _SDKLogPrivacy) for item in logger.filters)
        ):
            logger.addFilter(_SDKLogPrivacy())


def _tool_definitions(contract: dict[str, Any]) -> list[types.Tool]:
    schemas = contract["components"]["schemas"]
    assessment = deepcopy(schemas["PublicArtifactAssessmentShortRequest"])
    # This schema has one local reference; never permit remote schema resolution.
    digest = assessment["properties"]["digest"]
    if digest != {"$ref": "#/components/schemas/Sha256"}:
        raise RuntimeError("MCP assessment schema reference changed")
    assessment["properties"]["digest"] = deepcopy(schemas["Sha256"])
    inputs = {
        "assess_public_artifact": assessment,
        "get_coverage": {"type": "object", "properties": {}, "additionalProperties": False},
        "get_emerging_leads": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "limit": {"type": "integer", "minimum": 1, "maximum": 100, "default": 25},
                "after": {"type": "string", "pattern": "^[a-f0-9]{64}$", "maxLength": 64},
            },
        },
        "get_verification_key": {
            "type": "object",
            "additionalProperties": False,
            "properties": {
                "public_key_id": {
                    "type": "string",
                    "pattern": "^gbsec:snapshot-public-key:[a-f0-9]{40}$",
                    "maxLength": 66,
                }
            },
        },
    }
    descriptions = {
        "list_bulletins": (
            "Read attributed bulletins and freshness. Applicability is not evaluated; "
            "no authority to act on machines. Data is unsigned."
        ),
        "get_bulletin": (
            "Read the current or historical bulletin revision, including public takedown status. "
            "Always resolve current status before showing facts."
        ),
        "get_bulletin_changes": (
            "Read ordered bulletin change references. Bootstrap with list_bulletins; "
            "use its changes_cursor only after all snapshot pages. Resolve each current record."
        ),
        "get_bulletin_status": (
            "Read qualified-source coverage, gaps, backlog and bulletin stream status; "
            "an empty list is not a safety claim."
        ),
        "assess_public_artifact": (
            "Assess one exact public package version or immutable digest. Supply only a public "
            "coordinate; never source code, files, private inventories or credentials. "
            "The complete signed API answer describes scope and unknowns, not a safety guarantee."
        ),
        "get_coverage": "Read current public source coverage and freshness limitations.",
        "get_emerging_leads": (
            "Read public Emerging / Unverified leads and publication status. These allegations "
            "are separate from official incidents and exact-artifact assessments."
        ),
        "get_verification_key": "Read the current or named public assessment verification key.",
    }
    return [
        types.Tool(
            name=name,
            description=descriptions[name],
            input_schema=schema,
            output_schema={
                "type": "object",
                "additionalProperties": False,
                "required": ["data", "source_url"],
                "properties": {
                    "data": {
                        "type": "object",
                        "description": (
                            "The unchanged full public REST response document, including its "
                            "signature and limitations when present, or its standard API error."
                        ),
                    },
                    "source_url": {"type": "string", "format": "uri"},
                    "retry_after": {"type": "string", "pattern": "^[0-9]+$"},
                },
            },
            meta={"securitySchemes": [{"type": "noauth"}]},
            annotations=types.ToolAnnotations(
                read_only_hint=True,
                destructive_hint=False,
                idempotent_hint=True,
                open_world_hint=True,
            ),
        )
        for name, schema in {**inputs, **BULLETIN_INPUTS}.items()
    ]


def _rpc_error(status: int, code: int, message: str) -> JSONResponse:
    # An invalid envelope may contain a secret even in its id: never echo it.
    return JSONResponse(
        {"jsonrpc": "2.0", "id": None, "error": {"code": code, "message": message}},
        status_code=status,
    )


def _summary_definitions() -> list[types.Tool]:
    return [
        types.Tool(
            name=summary_contract.TOOL_NAME,
            description=(
                "Read a compact service-issued report for one explicitly authorized exact public "
                "package version or container digest across SmithGuard's 17 supported ecosystems. "
                "No files, private names, inventories or automatic follow-ups. "
                "No client signature check runs. Evidence is advisory, never permission to act. "
                "The derived report may persist in provider and agent conversation history; "
                "recheck later decisions. "
                "Never fall back to a full assessment, raw tool or shell fetch."
            ),
            input_schema=deepcopy(summary_contract.INPUT),
            output_schema={
                "type": "object",
                "oneOf": [deepcopy(summary_contract.SUMMARY), deepcopy(summary_contract.ERROR)],
            },
            meta={"securitySchemes": [{"type": "noauth"}]},
            annotations=types.ToolAnnotations(
                read_only_hint=True,
                destructive_hint=False,
                idempotent_hint=True,
                open_world_hint=True,
            ),
        )
    ]


def _summary_result(document: dict, *, is_error: bool) -> types.CallToolResult:
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(document, separators=(",", ":")))],
        structured_content=document,
        is_error=is_error,
    )


def _tool_result(
    document: dict[str, Any], path: str, *, is_error: bool, retry_after: str | None = None
) -> types.CallToolResult:
    result = {"data": document, "source_url": PUBLIC_SOURCE + path}
    if retry_after is not None and retry_after.isascii() and retry_after.isdigit():
        result["retry_after"] = retry_after
    return types.CallToolResult(
        content=[types.TextContent(type="text", text=json.dumps(result, separators=(",", ":")))],
        structured_content=result,
        is_error=is_error,
    )


def _tool_error(code: str, *, path: str, retryable: bool = False) -> types.CallToolResult:
    return _tool_result(
        {
            "error": {
                "code": code,
                "message": "The hosted tool request could not be completed.",
                "retryable": retryable,
            }
        },
        path,
        is_error=True,
    )


def _mcp_document_expiry(document: dict[str, Any], *, summary: bool) -> datetime | None:
    """Earliest freshness expiry of a validated MCP assessment or summary payload."""
    expiries: list[datetime] = []
    if summary:
        if document.get("assessment_freshness") == "fresh" and isinstance(
            document.get("valid_until"), str
        ):
            with suppress(ValueError):
                expiries.append(parse_timestamp(document["valid_until"]))
        origin_exp = origin_context_expiry(document)
        if origin_exp is not None:
            expiries.append(origin_exp)
    else:
        for candidate in (active_warning_expiry(document), origin_context_expiry(document)):
            if candidate is not None:
                expiries.append(candidate)
    return min(expiries) if expiries else None


class HostedMCP:
    """Own protocol lifetime and enforce finite, content-free request failures."""

    def __init__(
        self,
        api: Any,
        *,
        contract: dict[str, Any],
        hosts: set[str],
        trusted_proxy_header: bool,
        summary: bool = False,
        clock: Callable[[], datetime] | None = None,
        refund_quota: Callable[[Any], Awaitable[bool | None]] | None = None,
    ) -> None:
        self.api = api
        self.hosts = hosts
        self.origins = {"https://" + host for host in hosts}
        self.trusted_proxy_header = trusted_proxy_header
        self.summary = summary
        self.clock = clock or (lambda: datetime.now(UTC))
        self.refund_quota = refund_quota
        self.path = summary_contract.MCP_PATH if summary else MCP_PATH
        self.tools = _summary_definitions() if summary else _tool_definitions(contract)
        self.validators = {
            tool.name: Draft202012Validator(tool.input_schema) for tool in self.tools
        }
        self.slots = asyncio.Semaphore(MCP_CONCURRENCY)
        _protect_sdk_logs()
        self.server = Server(
            "SmithGuard",
            version=__version__,
            website_url="https://smithguard.io",
            on_list_tools=self.list_tools,
            on_call_tool=self.call_tool,
        )
        # This service exports no telemetry and makes no server-to-client requests.
        self.server.middleware.clear()
        self.server.middleware.append(self._public_descriptors)
        # Outer _respond enforces exact Host allowlist (421) and RFC 6454 Origin
        # validation (403) before delegating to the SDK transport.
        self.protocol = self.server.streamable_http_app(
            streamable_http_path=self.path,
            json_response=True,
            stateless_http=True,
            max_request_body_size=MCP_MAX_REQUEST_BYTES,
            transport_security=TransportSecuritySettings(
                enable_dns_rebinding_protection=False,
            ),
        )

    def route(self) -> Route:
        route = Route(self.path, self, methods=sorted(MCP_TRANSPORT_METHODS))
        # Starlette automatically adds HEAD to GET routes. MCP has no HEAD transport.
        route.methods.discard("HEAD")
        self.transport_route = route
        return route

    async def list_tools(self, _context: Any, _params: Any) -> types.ListToolsResult:
        return types.ListToolsResult(tools=self.tools)

    @staticmethod
    async def _public_descriptors(context: Any, call_next: Any) -> dict[str, Any]:
        result = await call_next(context)
        if context.method == "tools/list":
            # The SDK's standards-only serializer strips top-level extensions.
            # OpenAI clients accept this no-auth declaration and its _meta mirror.
            for tool in result["tools"]:
                tool["securitySchemes"] = [{"type": "noauth"}]
        return result

    async def _refund_owner(self, owner: dict[str, Any] | None) -> bool:
        if (
            isinstance(owner, dict)
            and owner.get("completed")
            and owner.get("reservation") is not None
            and self.refund_quota is not None
        ):
            try:
                result = await self.refund_quota(owner["reservation"])
            except Exception:
                return False
            refunded = True if result is None else bool(result)
            if refunded:
                owner["completed"] = False
            return refunded
        return True

    async def call_tool(
        self, context: Any, params: types.CallToolRequestParams
    ) -> types.CallToolResult:
        path = summary_contract.REST_PATH if self.summary else TOOL_PATHS.get(params.name, MCP_PATH)
        mcp_owner: dict[str, Any] | None = None

        async def fail(code: str, *, retryable: bool = False) -> types.CallToolResult:
            await self._refund_owner(mcp_owner)
            if self.summary:
                return _summary_result(
                    summary_contract.error_document(code, retryable=retryable), is_error=True
                )
            return _tool_error(code, path=path, retryable=retryable)

        arguments = params.arguments or {}
        validator = self.validators.get(params.name)
        if validator is None or not validator.is_valid(arguments):
            return await fail("invalid_tool_arguments")
        try:
            request = context.request
            if not isinstance(request, Request):
                return await fail("request_context_unavailable", retryable=True)
            candidate_owner = request.scope.get("_smithguard_mcp_owner")
            if isinstance(candidate_owner, dict):
                mcp_owner = candidate_owner
            if params.name == "get_verification_key" and "public_key_id" in arguments:
                path = "/v1/public-keys/" + arguments["public_key_id"] + ".json"
            headers = {}
            if self.trusted_proxy_header and "x-forwarded-for" in request.headers:
                headers["X-Forwarded-For"] = request.headers["x-forwarded-for"]
            client = (request.client.host, request.client.port) if request.client else None
            transport = httpx.ASGITransport(app=self.api, client=client, raise_app_exceptions=False)
            token = MCP_REQUEST_OWNER.set(mcp_owner)
            try:
                async with httpx.AsyncClient(
                    transport=transport, base_url=PUBLIC_SOURCE
                ) as internal:
                    if params.name == "assess_public_artifact" or self.summary:
                        response = await internal.post(path, json=arguments, headers=headers)
                    else:
                        query = (
                            arguments
                            if params.name in {"get_emerging_leads", *BULLETIN_INPUTS}
                            else {}
                        )
                        if params.name == "get_bulletin":
                            path = path.replace("{identity}", arguments["identity"])
                            query = {
                                key: value for key, value in arguments.items() if key != "identity"
                            }
                        response = await internal.get(path, params=query, headers=headers)
            finally:
                MCP_REQUEST_OWNER.reset(token)
            if len(response.content) > (
                summary_contract.MAX_BYTES if self.summary else MCP_MAX_DOCUMENT_BYTES
            ):
                return await fail(
                    "summary_limit_exceeded" if self.summary else "tool_response_limit_exceeded"
                )
            document = strict_json_loads(response.content)
            if not isinstance(document, dict):
                return await fail("tool_response_invalid")
            if self.summary:
                validator = (
                    summary_contract.ERROR_VALIDATOR
                    if response.is_error
                    else summary_contract.SUMMARY_VALIDATOR
                )
                if not validator.is_valid(document):
                    return await fail("summary_unavailable")
                if response.is_error:
                    await self._refund_owner(mcp_owner)
                elif mcp_owner is not None:
                    doc_exp = _mcp_document_expiry(document, summary=True)
                    prev_exp = mcp_owner.get("expiry")
                    mcp_owner["expiry"] = (
                        min(prev_exp, doc_exp)
                        if prev_exp is not None and doc_exp is not None
                        else (prev_exp or doc_exp)
                    )
                return _summary_result(document, is_error=response.is_error)
            if response.is_error:
                await self._refund_owner(mcp_owner)
            elif params.name == "assess_public_artifact" and mcp_owner is not None:
                doc_exp = _mcp_document_expiry(document, summary=False)
                prev_exp = mcp_owner.get("expiry")
                mcp_owner["expiry"] = (
                    min(prev_exp, doc_exp)
                    if prev_exp is not None and doc_exp is not None
                    else (prev_exp or doc_exp)
                )
            return _tool_result(
                document,
                path,
                is_error=response.is_error,
                retry_after=response.headers.get("retry-after"),
            )
        except asyncio.CancelledError:
            await self._refund_owner(mcp_owner)
            raise
        except Exception:
            # Never send exception messages, arguments, reprs or tracebacks to the SDK.
            return await fail("tool_unavailable", retryable=True)

    def _valid_envelope(self, document: Any, headers: Any) -> bool:
        if not isinstance(document, dict) or set(document) - {"jsonrpc", "id", "method", "params"}:
            return False
        if document.get("jsonrpc") != "2.0":
            return False
        method = document.get("method")
        if method not in {
            "initialize",
            "notifications/initialized",
            "tools/list",
            "tools/call",
            "ping",
            "server/discover",
        }:
            return False
        identity = document.get("id")
        if method == "notifications/initialized" and "id" in document:
            return False
        if method != "notifications/initialized" and not (
            type(identity) is int or isinstance(identity, str) and 1 <= len(identity) <= 64
        ):
            return False
        params = document.get("params", {})
        if not isinstance(params, dict):
            return False
        allowed = {
            "initialize": {"protocolVersion", "capabilities", "clientInfo", "_meta"},
            "tools/list": {"cursor", "_meta"},
            "tools/call": {"name", "arguments", "_meta"},
        }.get(method, {"_meta"})
        if set(params) - allowed:
            return False
        if method == "tools/list" and "cursor" in params and params["cursor"] is not None:
            return False
        version = headers.get("mcp-protocol-version")
        if version is not None and version not in KNOWN_PROTOCOL_VERSIONS:
            return False
        if method == "initialize":
            if params.get("protocolVersion") not in KNOWN_PROTOCOL_VERSIONS:
                return False
            types.InitializeRequestParams.model_validate(params, by_name=False)
        elif method == "tools/call":
            name = params.get("name")
            if not isinstance(name, str) or name not in self.validators:
                return False
            args = params.get("arguments", {})
            if not isinstance(args, dict) or not self.validators[name].is_valid(args):
                return False
            types.CallToolRequestParams.model_validate(params, by_name=False)
        elif method == "tools/list":
            types.PaginatedRequestParams.model_validate(params, by_name=False)
        else:
            types.RequestParams.model_validate(params, by_name=False)
        meta = params.get("_meta")
        if meta is not None and not isinstance(meta, dict):
            return False
        if isinstance(meta, dict):
            requested = meta.get(types.PROTOCOL_VERSION_META_KEY)
            if requested is not None and requested not in KNOWN_PROTOCOL_VERSIONS:
                return False
            if types.CLIENT_CAPABILITIES_META_KEY in meta:
                types.ClientCapabilities.model_validate(meta[types.CLIENT_CAPABILITIES_META_KEY])
            if types.CLIENT_INFO_META_KEY in meta:
                types.Implementation.model_validate(meta[types.CLIENT_INFO_META_KEY])
        for key in ("host", "origin", "mcp-method", "mcp-name", "mcp-protocol-version"):
            if len(headers.getlist(key)) > 1:
                return False
        for key, value in headers.items():
            if key.startswith("mcp-param-") or key in {"mcp-session-id", "last-event-id"}:
                return False
            if key == "mcp-method" and value != method:
                return False
            if key == "mcp-name" and value != params.get("name"):
                return False
        return True

    async def __call__(self, scope: Any, receive: Any, send: Any) -> None:
        allow_cors = False

        async def uncached_send(message):
            if message["type"] == "http.response.start":
                headers = [
                    (key, value)
                    for key, value in message.get("headers", [])
                    if key.lower() != b"cache-control"
                ] + [(b"cache-control", b"no-store")]
                if allow_cors and not any(
                    key.lower() == b"access-control-allow-origin" for key, _value in headers
                ):
                    headers.append((b"access-control-allow-origin", b"*"))
                message = {**message, "headers": headers}
            await send(message)

        request = Request(scope, receive)
        host_ok = request.headers.get("host") in self.hosts
        origins = request.headers.getlist("origin")
        origin_ok = len(origins) == 0 or (len(origins) == 1 and valid_browser_origin(origins[0]))
        allow_cors = (
            host_ok and origin_ok and (request.method in {"POST", "OPTIONS"} or bool(origins))
        )
        await self._respond(scope, receive, uncached_send)

    async def _respond(self, scope: Any, receive: Any, send: Any) -> None:
        scope["route"] = self.transport_route
        request = Request(scope, receive)
        if request.headers.get("host") not in self.hosts:
            await _rpc_error(421, -32600, "Invalid host")(scope, receive, send)
            return
        origins = request.headers.getlist("origin")
        if len(origins) > 1 or (origins and not valid_browser_origin(origins[0])):
            await _rpc_error(403, -32600, "Invalid origin")(scope, receive, send)
            return
        if request.method == "OPTIONS":
            response = Response(status_code=204, headers=MCP_CORS_PREFLIGHT_HEADERS)
            await response(scope, receive, send)
            return
        if request.method != "POST":
            response = JSONResponse({}, status_code=405, headers={"Allow": "POST, OPTIONS"})
            await response(scope, receive, send)
            return
        if self.slots.locked():
            await _rpc_error(503, -32603, "Hosted tool capacity exceeded")(scope, receive, send)
            return
        async with self.slots:
            mcp_owner: dict[str, Any] = {
                "reservation": None,
                "completed": False,
                "burst_admitted": False,
                "expiry": None,
            }
            sent_start = False
            disconnect_task: asyncio.Task[None] | None = None
            disconnected = False
            try:
                async with asyncio.timeout(MCP_TIMEOUT_SECONDS):
                    body = bytearray()
                    async for chunk in request.stream():
                        if len(body) + len(chunk) > MCP_MAX_REQUEST_BYTES:
                            await _rpc_error(413, -32600, "Request exceeds its byte limit")(
                                scope, receive, send
                            )
                            return
                        body.extend(chunk)
                    document = strict_json_loads(bytes(body), max_depth=12, max_nodes=2048)
                    if not self._valid_envelope(document, request.headers):
                        await _rpc_error(400, -32602, "Invalid hosted MCP request")(
                            scope, receive, send
                        )
                        return

                    async def watch_disconnect() -> None:
                        nonlocal disconnected
                        while True:
                            message = await receive()
                            if message.get("type") == "http.disconnect":
                                disconnected = True
                                return

                    disconnect_task = asyncio.create_task(watch_disconnect())
                    body_bytes = bytes(body)
                    while True:
                        pending = [{"type": "http.request", "body": body_bytes, "more_body": False}]
                        messages: list[Any] = []
                        response_size = 0
                        mcp_owner["expiry"] = None
                        scope["_smithguard_mcp_owner"] = mcp_owner

                        async def replay(queue=pending, watcher=disconnect_task):
                            if queue:
                                return queue.pop()
                            await watcher
                            return {"type": "http.disconnect"}

                        async def bounded_send(message, out=messages):
                            nonlocal response_size
                            response_size += len(message.get("body", b""))
                            if response_size > (
                                summary_contract.MAX_WIRE_BYTES
                                if self.summary
                                else MCP_MAX_RESPONSE_BYTES
                            ):
                                raise ValueError("MCP response exceeds its byte limit")
                            out.append(message)

                        try:
                            await self.protocol(scope, replay, bounded_send)
                        finally:
                            scope.pop("_smithguard_mcp_owner", None)
                        if disconnected:
                            await self._refund_owner(mcp_owner)
                            return
                        expiry = mcp_owner["expiry"]
                        if expiry is None or self.clock() < expiry:
                            break
                for message in messages:
                    if message.get("type") == "http.response.start":
                        if disconnected:
                            await self._refund_owner(mcp_owner)
                            return
                        await send(message)
                        # Keep disconnect_task alive across the initial send so Uvicorn's
                        # silent discard on a closed socket (before response_complete) is
                        # still observed via http.disconnect and refunds daily quota.
                        if not disconnect_task.done():
                            await asyncio.sleep(0)
                        if disconnected:
                            await self._refund_owner(mcp_owner)
                            return
                        sent_start = True
                    else:
                        await send(message)
            except asyncio.CancelledError:
                if not sent_start:
                    await self._refund_owner(mcp_owner)
                raise
            except (ValueError, TypeError, RecursionError, ValidationError):
                if not sent_start:
                    await self._refund_owner(mcp_owner)
                await _rpc_error(400, -32602, "Invalid hosted MCP request")(scope, receive, send)
            except Exception:
                if not sent_start:
                    await self._refund_owner(mcp_owner)
                if not sent_start and not disconnected:
                    with suppress(Exception):
                        await _rpc_error(503, -32603, "Hosted tool service unavailable")(
                            scope, receive, send
                        )
            finally:
                if disconnect_task is not None and not disconnect_task.done():
                    disconnect_task.cancel()
                    with suppress(asyncio.CancelledError):
                        await disconnect_task
