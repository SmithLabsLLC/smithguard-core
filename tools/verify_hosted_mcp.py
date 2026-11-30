"""Internal fixed public MCP smoke checks; no provider dispatch or client installation."""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import json
import re
import sys
import time
from copy import deepcopy
from datetime import UTC, datetime, timedelta
from importlib.metadata import version
from pathlib import Path

import httpx2
from mcp.client import Client
from mcp.client.streamable_http import streamable_http_client

if __package__ in {None, ""}:
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from smithguard import summary_contract
from smithguard.contracts.runtime import parse_contract
from smithguard.supplemental_store import origin_fresh_until
from tools.verification import canonical, exclusive_json, timestamp, verify_signature

ROOT = Path(__file__).resolve().parents[1]
API = "https://api.smithguard.io"
TARGET = API + "/mcp"
PATHS = {
    "assess_public_artifact": "/v1/artifacts/assess",
    "get_coverage": "/v1/coverage.json",
    "get_emerging_leads": "/v1/emerging-leads.json",
    "get_verification_key": "/v1/public-key.json",
    "list_bulletins": "/v1/bulletins.json",
    "get_bulletin": "/v1/bulletins/{identity}.json",
    "get_bulletin_changes": "/v1/bulletin-events.json",
    "get_bulletin_status": "/v1/bulletin-status.json",
}
EXPECTED_TOOLS = set(PATHS)
CASES = (
    ("key", "get_verification_key", {}),
    (
        "django",
        "assess_public_artifact",
        {"ecosystem": "pypi", "name": "Django", "version": "2.2.17"},
    ),
    (
        "is-number",
        "assess_public_artifact",
        {"ecosystem": "npm", "name": "is-number", "version": "7.0.0"},
    ),
    ("coverage", "get_coverage", {}),
    ("leads", "get_emerging_leads", {"limit": 5}),
)
MAX_RESPONSE = 2_200_000
MAX_DOCUMENT = 1_048_576
MAX_REQUESTS = 30
REQUEST_SECONDS = 20
TOTAL_SECONDS = 180


class Refusal(ValueError):
    """Fixed safe failure reason; never arbitrary response or exception text."""


def require(condition, reason):
    if not condition:
        raise Refusal(reason)


def utc_now():
    return datetime.now(UTC)


class BoundedClient(httpx2.AsyncClient):
    """Bound the official SDK's actual wire reads and forbid redirects or replay."""

    def __init__(self, output, *, summary=False, **kwargs):
        super().__init__(timeout=REQUEST_SECONDS, trust_env=False, follow_redirects=False, **kwargs)
        self.output = output
        self.started = time.monotonic()
        self.requests = []
        self.seen = set()
        self.bulletin_identity = None
        self.target = API + summary_contract.MCP_PATH if summary else TARGET
        self.paths = (
            {
                summary_contract.TOOL_NAME: summary_contract.REST_PATH,
                "get_summary_openapi": summary_contract.OPENAPI_PATH,
            }
            if summary
            else PATHS
        )

    async def send(self, request, **kwargs):
        allowed = {
            self.target,
            *(API + path for path in self.paths.values()),
        }
        if self.paths is PATHS:
            allowed.update(
                {
                    API + PATHS["get_emerging_leads"] + "?limit=5",
                    API + PATHS["list_bulletins"] + "?limit=1",
                    API + PATHS["get_bulletin_changes"] + "?limit=1",
                }
            )
        if self.paths is PATHS and self.bulletin_identity is not None:
            allowed.add(API + PATHS["get_bulletin"].format(identity=self.bulletin_identity))
        require(str(request.url) in allowed, "target_refused")
        allowed_methods = {"GET", "POST", "OPTIONS"} if self.paths is not PATHS else {"GET", "POST"}
        require(request.method in allowed_methods, "method_refused")
        require(
            not any(k in request.headers for k in ("authorization", "cookie")),
            "authentication_refused",
        )
        require(len(self.requests) < MAX_REQUESTS, "request_budget_exceeded")
        require(time.monotonic() - self.started < TOTAL_SECONDS, "elapsed_budget_exceeded")
        body = await request.aread()
        require(len(body) <= 16_384, "request_size_exceeded")
        identity = hashlib.sha256(
            request.method.encode()
            + str(request.url).encode()
            + b"\0"
            + request.headers.get("origin", "").encode()
            + b"\0"
            + body
        ).hexdigest()
        require(identity not in self.seen, "request_replay_refused")
        self.seen.add(identity)
        row = {
            "number": len(self.requests) + 1,
            "method": request.method,
            "url": str(request.url),
            "started_at": utc_now().isoformat(),
        }
        self.requests.append(row)
        exclusive_json(self.output / f"request-{row['number']:02d}.intent.json", row)
        response = None
        raw = bytearray()
        try:
            async with asyncio.timeout(REQUEST_SECONDS):
                response = await super().send(request, stream=True, follow_redirects=False)
                row["http_status"] = response.status_code
                require(not 300 <= response.status_code < 400, "redirect_refused")
                require("mcp-session-id" not in response.headers, "stateful_session_refused")
                require("set-cookie" not in response.headers, "cookie_response_refused")
                if str(request.url).split("?", 1)[0] == self.target or request.url.path.startswith(
                    ("/v1/artifacts/assess", "/v1/bulletin")
                ):
                    require(
                        response.headers.get("cache-control") == "no-store", "response_cache_policy"
                    )
                if (
                    self.paths is not PATHS
                    and request.url.path == summary_contract.MCP_PATH
                    and response.status_code in {200, 202}
                    and request.headers.get("origin") == "https://chatgpt.com"
                ):
                    require(
                        response.headers.get("access-control-allow-origin") == "*"
                        and "access-control-allow-credentials" not in response.headers,
                        "summary_mcp_cors_missing",
                    )
                async for chunk in response.aiter_bytes():
                    require(len(raw) + len(chunk) <= MAX_RESPONSE, "response_size_exceeded")
                    raw.extend(chunk)
            require(
                not raw
                or response.headers.get("content-type", "").split(";", 1)[0] == "application/json",
                "response_type_invalid",
            )
            row["response_bytes"] = len(raw)
            row["response_sha256"] = hashlib.sha256(raw).hexdigest()
            row["cache_control"] = response.headers.get("cache-control")
            if raw:
                document = json.loads(raw)
                require(isinstance(document, dict), "response_shape_invalid")
            row["status"] = "received"
            # aiter_bytes decoded content already; prevent a second gzip decoding by the SDK.
            headers = {
                k: v
                for k, v in response.headers.items()
                if k not in {"content-encoding", "content-length"}
            }
            return httpx2.Response(
                response.status_code, headers=headers, content=bytes(raw), request=request
            )
        except BaseException as error:
            row.update(status="failed", error_type=type(error).__name__)
            if isinstance(error, Refusal):
                row["reason"] = str(error)
            raise
        finally:
            if response is not None:
                await response.aclose()
            row["completed_at"] = utc_now().isoformat()
            exclusive_json(self.output / f"request-{row['number']:02d}.result.json", row)


def validate_tools(tools, *, wire=False):
    require(
        len(tools) == len(EXPECTED_TOOLS) and {tool["name"] for tool in tools} == EXPECTED_TOOLS,
        "tool_set_changed",
    )
    for tool in tools:
        annotations = tool.get("annotations", {})
        require(
            all(
                annotations.get(k) is v
                for k, v in {
                    "readOnlyHint": True,
                    "destructiveHint": False,
                    "idempotentHint": True,
                    "openWorldHint": True,
                }.items()
            ),
            "tool_annotations_changed",
        )
        require(
            tool.get("_meta", {}).get("securitySchemes") == [{"type": "noauth"}],
            "tool_auth_changed",
        )
        if wire:
            require(tool.get("securitySchemes") == [{"type": "noauth"}], "wire_auth_changed")
        require(
            tool["inputSchema"].get("additionalProperties") is False
            and "$ref" not in json.dumps(tool["inputSchema"]),
            "tool_input_unbounded",
        )
        require(tool["outputSchema"].get("additionalProperties") is False, "tool_output_unbounded")
    leads = next(tool for tool in tools if tool["name"] == "get_emerging_leads")
    require(leads["inputSchema"]["properties"]["limit"]["maximum"] == 100, "lead_limit_changed")


def compare_documents(name, rest, mcp):
    """Compare full signed answers; only unsigned request-time fields may vary."""
    fields = {"get_coverage": ("measured_at",), "get_emerging_leads": ("as_of",)}.get(name, ())
    first, second = deepcopy(rest), deepcopy(mcp)
    if name in {"list_bulletins", "get_bulletin_changes"}:
        for field in ("next_cursor", "changes_cursor"):
            if first.get(field) is None and second.get(field) is None:
                continue
            decoded = []
            for value in (first.get(field), second.get(field)):
                require(isinstance(value, str) and len(value) <= 2048, "cursor_shape_invalid")
                decoded.append(
                    json.loads(
                        base64.b64decode(
                            value + "=" * (-len(value) % 4), altchars=b"-_", validate=True
                        )
                    )
                )
            compare_documents(
                "get_emerging_leads",
                *[{"as_of": item.pop("issued"), "cursor": item} for item in decoded],
            )
            first[field] = second[field] = "validated_request_time_cursor"
    for field in fields:
        a, b = timestamp(first[field]), timestamp(second[field])
        require(abs((a - b).total_seconds()) <= 30, "request_timestamp_difference_exceeded")
        require(
            all(0 <= (utc_now() - observed).total_seconds() <= 660 for observed in (a, b)),
            "request_timestamp_stale",
        )
        first.pop(field)
        second.pop(field)
    require(first == second, "rest_parity_failed")
    return "exact" if rest == mcp else "request_timestamp_only"


def validate_result(name, result, args):
    require(result.is_error is False, "positive_tool_error")
    structured = result.structured_content
    require(
        isinstance(structured, dict) and set(structured) == {"data", "source_url"},
        "tool_result_shape_invalid",
    )
    expected_path = PATHS[name].format(**args) if name == "get_bulletin" else PATHS[name]
    require(structured["source_url"] == API + expected_path, "source_attribution_changed")
    require(
        len(result.content) == 1 and result.content[0].type == "text", "tool_content_shape_invalid"
    )
    require(json.loads(result.content[0].text) == structured, "tool_text_parity_failed")
    data = structured["data"]
    require(isinstance(data, dict) and len(canonical(data)) <= MAX_DOCUMENT, "tool_document_limit")
    if name == "assess_public_artifact":
        require(
            data.get("kind") == "public_artifact_assessment"
            and data.get("schema_version") in {"2.1.0", "2.2.0", "2.3.0", "2.4.0", "2.5.0"},
            "assessment_contract_changed",
        )
        require(
            all(data.get("artifact", {}).get(k) == v for k, v in args.items()),
            "wrong_exact_artifact",
        )
        require(
            isinstance(data.get("incidents"), list) and "signature" in data,
            "assessment_unsigned_or_invalid",
        )
        if data["schema_version"] in {"2.2.0", "2.3.0", "2.4.0", "2.5.0"}:
            require(
                isinstance(data.get("cve_context"), list) and len(data["cve_context"]) <= 2000,
                "assessment_cve_context_invalid",
            )
        try:
            parse_contract("PublicArtifactAssessment", data)
        except ValueError:
            raise Refusal("assessment_contract_invalid") from None
    if name == "get_emerging_leads":
        require(
            data.get("status") == "publication_disabled" and data.get("leads") == [],
            "publication_not_disabled",
        )
    return data


async def run_suite(client, report):
    checks = report["checks"]
    async with asyncio.timeout(TOTAL_SECONDS):
        async with Client(
            streamable_http_client(TARGET, http_client=client, terminate_on_close=False),
            mode="legacy",
            cache=None,
            read_timeout_seconds=REQUEST_SECONDS,
            input_required_max_rounds=0,
        ) as session:
            require(session.protocol_version == "2025-11-25", "protocol_version_changed")
            capabilities = session.server_capabilities.model_dump(by_alias=True, exclude_none=True)
            require(
                "tools" in capabilities
                and set(capabilities) <= {"tools", "experimental"}
                and not capabilities.get("experimental"),
                "server_capabilities_changed",
            )
            checks.append(
                {
                    "name": "official_sdk_initialize",
                    "status": "pass",
                    "protocol_version": session.protocol_version,
                }
            )
            listed = await session.list_tools()
            tools = [tool.model_dump(by_alias=True, exclude_none=True) for tool in listed.tools]
            validate_tools(tools)
            require(listed.next_cursor is None, "tool_pagination_changed")
            checks.append(
                {"name": "official_sdk_tool_inventory", "status": "pass", "count": len(tools)}
            )
            key = None
            for case, name, args in CASES:
                path = API + PATHS[name]
                response = await (
                    client.post(path, json=args)
                    if name == "assess_public_artifact"
                    else client.get(path, params=args)
                )
                require(response.status_code == 200, "rest_endpoint_unavailable")
                rest = response.json()
                result = await session.call_tool(name, args)
                data = validate_result(name, result, args)
                parity = compare_documents(name, rest, data)
                row = {
                    "name": case,
                    "tool": name,
                    "status": "pass",
                    "parity": parity,
                    "rest_sha256": hashlib.sha256(canonical(rest)).hexdigest(),
                    "mcp_sha256": hashlib.sha256(canonical(data)).hexdigest(),
                }
                if name == "get_verification_key":
                    key = data
                if name == "assess_public_artifact":
                    verify_signature(rest, key)
                    verify_signature(data, key)
                    row.update(signature_verified=True, result=data["result"])
                checks.append(row)

            for name, args in (
                ("get_bulletin_status", {}),
                ("list_bulletins", {"limit": 1}),
                ("get_bulletin_changes", {"limit": 1}),
                ("get_bulletin", {}),
            ):
                if name == "get_bulletin":
                    require(client.bulletin_identity is not None, "bulletin_sample_unavailable")
                    args = {"identity": client.bulletin_identity}
                path = PATHS[name].format(**args) if name == "get_bulletin" else PATHS[name]
                query = {} if name == "get_bulletin" else args
                response = await client.get(API + path, params=query)
                require(response.status_code == 200, "bulletin_rest_unavailable")
                require(
                    response.headers.get("cache-control") == "no-store", "bulletin_cache_policy"
                )
                rest = response.json()
                result = await session.call_tool(name, args)
                data = validate_result(name, result, args)
                parity = compare_documents(name, rest, data)
                if name == "list_bulletins":
                    items = data.get("items")
                    require(
                        isinstance(items, list) and len(items) == 1, "bulletin_sample_unavailable"
                    )
                    identity = items[0].get("bulletin_id")
                    require(
                        isinstance(identity, str) and re.fullmatch(r"[a-f0-9]{64}", identity),
                        "bulletin_identity_invalid",
                    )
                    client.bulletin_identity = identity
                checks.append(
                    {
                        "name": name,
                        "tool": name,
                        "status": "pass",
                        "parity": parity,
                        "rest_sha256": hashlib.sha256(canonical(rest)).hexdigest(),
                        "mcp_sha256": hashlib.sha256(canonical(data)).hexdigest(),
                    }
                )
            executed = {row["tool"] for row in checks if "tool" in row}
            require(executed == EXPECTED_TOOLS, "executed_tool_set_incomplete")
            checks.append(
                {
                    "name": "executed_tool_coverage",
                    "status": "pass",
                    "count": len(executed),
                }
            )

        headers = {
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": "2025-11-25",
        }
        response = await client.post(
            TARGET,
            json={"jsonrpc": "2.0", "id": 101, "method": "tools/list", "params": {}},
            headers=headers,
        )
        require(response.status_code == 200, "wire_tools_unavailable")
        require(response.headers.get("cache-control") == "no-store", "wire_cache_policy")
        validate_tools(response.json()["result"]["tools"], wire=True)
        checks.append({"name": "wire_noauth_descriptors", "status": "pass"})
        negatives = (
            (
                "synthetic_source_argument",
                "assess_public_artifact",
                {"ecosystem": "npm", "name": "is-number", "version": "7.0.0", "source": ""},
            ),
            (
                "missing_exact_version",
                "assess_public_artifact",
                {"ecosystem": "npm", "name": "is-number"},
            ),
            ("unknown_tool", "unsupported_synthetic_tool", {}),
            ("lead_limit_exceeded", "get_emerging_leads", {"limit": 101}),
            ("bulletin_limit_exceeded", "list_bulletins", {"limit": 101}),
            ("bulletin_identity_missing", "get_bulletin", {}),
        )
        for index, (case, name, args) in enumerate(negatives, 201):
            response = await client.post(
                TARGET,
                json={
                    "jsonrpc": "2.0",
                    "id": index,
                    "method": "tools/call",
                    "params": {"name": name, "arguments": args},
                },
                headers=headers,
            )
            error = response.json()
            if case == "missing_exact_version":
                result = error.get("result", {})
                require(
                    response.status_code == 200
                    and result.get("isError") is True
                    and result.get("structuredContent", {})
                    .get("data", {})
                    .get("error", {})
                    .get("code")
                    == "invalid_request",
                    "missing_exact_version_not_rejected",
                )
            else:
                require(
                    response.status_code == 400
                    and error.get("id") is None
                    and "error" in error
                    and "result" not in error,
                    "negative_case_accepted",
                )
            checks.append({"name": case, "status": "pass", "http_status": response.status_code})
    report["status"] = "pass"


SUMMARY_COORDINATES = (
    (
        "pypi",
        {
            "ecosystem": "pypi",
            "name": "django",
            "version": "2.2.17",
            "registry_host": "pypi.org",
        },
    ),
    (
        "go",
        {
            "ecosystem": "go",
            "name": "golang.org/x/text",
            "version": "0.3.7",
            "registry_host": "proxy.golang.org",
        },
    ),
    (
        "rust",
        {
            "ecosystem": "rust",
            "name": "hyper",
            "version": "0.14.0",
            "registry_host": "crates.io",
        },
    ),
    (
        "oci",
        {
            "ecosystem": "oci",
            "registry_host": "docker.io",
            "name": "library/alpine",
            "digest": "sha256:6457d53fb065d6f250e1504b9bc42d5b6c65941d57532c072d929dd0628977d0",
            "version": "3.19.0",
        },
    ),
)
SUMMARY_COORDINATE = SUMMARY_COORDINATES[0][1]


def validate_summary_document(document, args):
    require(
        isinstance(document, dict) and len(canonical(document)) <= summary_contract.MAX_BYTES,
        "summary_document_size_invalid",
    )
    require(summary_contract.SUMMARY_VALIDATOR.is_valid(document), "summary_contract_invalid")
    require(
        all(document["artifact"][key] == value for key, value in args.items()),
        "summary_identity_mismatch",
    )
    require(
        document["client_signature_verified"] is False and document["action_authorized"] is False,
        "summary_assurance_changed",
    )
    generated = timestamp(document["generated_at"])
    require(
        abs((utc_now() - generated).total_seconds()) <= TOTAL_SECONDS,
        "summary_generation_clock_invalid",
    )
    updated = timestamp(document["assessment"]["updated_at"])
    expected_valid_until = updated + timedelta(seconds=summary_contract.MAX_AGE_SECONDS)
    for lane in document.get("source_freshness", ()):
        if (
            lane.get("source_id") in {summary_contract.GO_VULNDB, summary_contract.RUSTSEC}
            and lane.get("freshness_state") in {"fresh", "complete"}
            and isinstance(lane.get("last_success_at"), str)
        ):
            lane_expiry = origin_fresh_until(timestamp(lane["last_success_at"]))
            if lane_expiry > updated:
                expected_valid_until = min(expected_valid_until, lane_expiry)
    actual_valid_until = timestamp(document["valid_until"])
    omitted_warnings = document.get("omissions", {}).get("preliminary_warnings", 0)
    if omitted_warnings:
        require(actual_valid_until <= expected_valid_until, "summary_expiry_changed")
    else:
        require(actual_valid_until == expected_valid_until, "summary_expiry_changed")
    if document["assessment_freshness"] == "stale":
        require(document["check_state"] == "partial", "summary_stale_completion_claim")
    else:
        require(
            utc_now() < timestamp(document["valid_until"]) + timedelta(seconds=30),
            "summary_freshness_claim_expired",
        )
    return document


def validate_summary_result(result, args):
    require(result.is_error is False, "summary_tool_error")
    document = result.structured_content
    validate_summary_document(document, args)
    require(len(result.content) == 1 and result.content[0].type == "text", "summary_text_shape")
    try:
        text = json.loads(result.content[0].text)
    except (ValueError, TypeError, RecursionError):
        raise Refusal("summary_text_json_invalid") from None
    require(text == document, "summary_text_structured_mismatch")
    return document


async def run_summary_suite(client, report, *, require_attribution: bool = False):
    """One fixed summary case; no full-assessment/coverage/key fallback."""
    require(client.target == API + summary_contract.MCP_PATH, "summary_profile_required")
    client.headers["Origin"] = "https://chatgpt.com"
    async with asyncio.timeout(TOTAL_SECONDS):
        async with Client(
            streamable_http_client(client.target, http_client=client, terminate_on_close=False),
            mode="auto",
            cache=None,
            read_timeout_seconds=REQUEST_SECONDS,
            input_required_max_rounds=0,
        ) as session:
            require(
                session.protocol_version in {"2025-11-25", "2026-07-28"},
                "protocol_version_changed",
            )
            capabilities = session.server_capabilities.model_dump(by_alias=True, exclude_none=True)
            require(
                "tools" in capabilities
                and set(capabilities) <= {"tools", "experimental"}
                and not capabilities.get("experimental"),
                "server_capabilities_changed",
            )
            listed = await session.list_tools()
            tools = [tool.model_dump(by_alias=True, exclude_none=True) for tool in listed.tools]
            require(
                len(tools) == 1
                and tools[0]["name"] == summary_contract.TOOL_NAME
                and listed.next_cursor is None,
                "summary_tool_catalog_changed",
            )
            tool = tools[0]
            require(
                tool["inputSchema"] == summary_contract.INPUT
                and tool["outputSchema"]
                == {
                    "type": "object",
                    "oneOf": [summary_contract.SUMMARY, summary_contract.ERROR],
                },
                "summary_tool_schema_changed",
            )
            require(
                tool.get("annotations", {}).get("readOnlyHint") is True
                and tool.get("annotations", {}).get("destructiveHint") is False
                and tool.get("_meta", {}).get("securitySchemes") == [{"type": "noauth"}],
                "summary_tool_authority_changed",
            )
            report["checks"].append({"name": "summary_only_catalog", "status": "pass", "count": 1})
            for preflight_path, req_method, req_headers in (
                (
                    summary_contract.MCP_PATH,
                    "POST",
                    "content-type, accept, mcp-protocol-version, mcp-method, mcp-name",
                ),
                (summary_contract.REST_PATH, "POST", "content-type, accept"),
                (summary_contract.OPENAPI_PATH, "GET", "accept"),
            ):
                preflight = await client.options(
                    API + preflight_path,
                    headers={
                        "Origin": "https://chatgpt.com",
                        "Access-Control-Request-Method": req_method,
                        "Access-Control-Request-Headers": req_headers,
                    },
                )
                allowed_headers = {
                    h.strip().lower()
                    for h in (preflight.headers.get("access-control-allow-headers") or "").split(
                        ","
                    )
                    if h.strip()
                }
                requested_headers = {h.strip().lower() for h in req_headers.split(",") if h.strip()}
                require(
                    preflight.status_code == 204
                    and preflight.headers.get("access-control-allow-origin") == "*"
                    and "access-control-allow-credentials" not in preflight.headers
                    and req_method in (preflight.headers.get("access-control-allow-methods") or "")
                    and requested_headers.issubset(allowed_headers)
                    and preflight.headers.get("cache-control") == "no-store",
                    "summary_cors_preflight_failed",
                )
            for bad_origin in ("null", "http://evil.example"):
                denied_mcp = await client.post(
                    API + summary_contract.MCP_PATH,
                    json={"jsonrpc": "2.0", "id": 99, "method": "tools/list", "params": {}},
                    headers={"Origin": bad_origin},
                )
                require(
                    denied_mcp.status_code == 403
                    and "access-control-allow-origin" not in denied_mcp.headers,
                    "summary_mcp_origin_not_rejected",
                )
                denied_oas = await client.get(
                    API + summary_contract.OPENAPI_PATH, headers={"Origin": bad_origin}
                )
                require(
                    denied_oas.status_code == 403
                    and "access-control-allow-origin" not in denied_oas.headers,
                    "summary_openapi_origin_not_rejected",
                )
                denied_rest = await client.post(
                    API + summary_contract.REST_PATH,
                    json=SUMMARY_COORDINATES[0][1],
                    headers={"Origin": bad_origin},
                )
                require(
                    denied_rest.status_code == 403
                    and "access-control-allow-origin" not in denied_rest.headers,
                    "summary_rest_origin_not_rejected",
                )
            oas_response = await client.get(
                API + summary_contract.OPENAPI_PATH, headers={"Origin": "https://chatgpt.com"}
            )
            require(
                oas_response.status_code == 200
                and oas_response.headers.get("access-control-allow-origin") == "*"
                and "access-control-allow-credentials" not in oas_response.headers
                and "origin" in (oas_response.headers.get("vary") or "").lower(),
                "summary_openapi_unavailable",
            )
            oas = oas_response.json()
            expected_oas = json.loads(
                (ROOT / "src/smithguard/generated_artifacts/openapi-summary.json").read_text(
                    encoding="utf-8"
                )
            )
            require(
                oas == expected_oas
                and list(oas.get("paths", {})) == [summary_contract.REST_PATH]
                and len(oas["paths"][summary_contract.REST_PATH]["post"].get("description", ""))
                <= 300,
                "summary_openapi_invalid",
            )
            report["checks"].append(
                {
                    "name": "summary_cors_and_compact_openapi",
                    "status": "pass",
                    "openapi_bytes": len(oas_response.content),
                    "openapi_matches_reviewed_contract": True,
                }
            )
            for label, coordinate in SUMMARY_COORDINATES:
                response = await client.post(
                    API + summary_contract.REST_PATH,
                    json=coordinate,
                    headers={"Origin": "https://chatgpt.com"},
                )
                require(
                    response.status_code == 200
                    and response.headers.get("access-control-allow-origin") == "*"
                    and "access-control-allow-credentials" not in response.headers,
                    "summary_rest_unavailable",
                )
                rest = validate_summary_document(response.json(), coordinate)
                result = await session.call_tool(summary_contract.TOOL_NAME, coordinate)
                document = validate_summary_result(result, coordinate)
                first, second = deepcopy(rest), deepcopy(document)
                require(
                    abs(
                        (
                            timestamp(first.pop("generated_at"))
                            - timestamp(second.pop("generated_at"))
                        ).total_seconds()
                    )
                    <= 30,
                    "summary_request_clock_difference",
                )
                require(first == second, "summary_rest_parity_failed")
                attributed_sources = sorted(
                    {
                        row["source_id"]
                        for inc in document["incidents"]
                        for row in inc["source_reports"]
                        if "source_attribution" in row
                    }
                )
                expected_source = {
                    "go": summary_contract.GO_VULNDB,
                    "rust": summary_contract.RUSTSEC,
                }.get(label)
                if require_attribution and expected_source is not None:
                    require(
                        expected_source in attributed_sources
                        and document["summary_schema_version"]
                        == summary_contract.ATTRIBUTED_VERSION,
                        f"summary_missing_expected_attribution_{label}",
                    )
                report["checks"].append(
                    {
                        "name": f"summary_rest_mcp_parity_{label}",
                        "status": "pass",
                        "ecosystem": coordinate["ecosystem"],
                        "summary_schema_version": document["summary_schema_version"],
                        "attributed_sources": attributed_sources,
                        "parity": "exact_except_validated_generated_at",
                        "summary_sha256": hashlib.sha256(canonical(document)).hexdigest(),
                        "check_state": document["check_state"],
                        "result": document["result"],
                        "client_signature_verified": False,
                        "action_authorized": False,
                    }
                )
    report["status"] = "pass"


def failure_metadata(error):
    """Keep fixed refusal reasons through SDK task groups, never response text."""
    pending, types, reasons = [error], set(), set()
    while pending:
        item = pending.pop()
        types.add(type(item).__name__)
        if isinstance(item, BaseExceptionGroup):
            pending.extend(item.exceptions)
        elif isinstance(item, Refusal):
            reasons.add(str(item))
    return {"failure_types": sorted(types), "failure_reasons": sorted(reasons)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        required=True,
        help="New directory under ignored local state; parent must exist",
    )
    parser.add_argument(
        "--summary",
        action="store_true",
        help="Verify only the bounded unsigned summary REST/MCP profile",
    )
    args = parser.parse_args()
    output = args.output
    require(
        output.is_absolute() and output.resolve().is_relative_to((ROOT / "local").resolve()),
        "output_must_be_ignored_local_state",
    )
    require(
        output.parent.is_dir() and not output.exists() and not output.is_symlink(),
        "output_identity_exists_or_parent_missing",
    )
    output.mkdir(mode=0o700)
    report = {
        "target": API + summary_contract.MCP_PATH if args.summary else TARGET,
        "verifier_sha256": hashlib.sha256(Path(__file__).read_bytes()).hexdigest(),
        "fixed_cases_sha256": hashlib.sha256(
            canonical(SUMMARY_COORDINATES if args.summary else CASES)
        ).hexdigest(),
        "official_mcp_sdk_version": version("mcp"),
        "started_at": utc_now().isoformat(),
        "status": "incomplete",
        "checks": [],
        "limits": {
            "maximum_requests": MAX_REQUESTS,
            "maximum_response_bytes": MAX_RESPONSE,
            "maximum_document_bytes": summary_contract.MAX_BYTES if args.summary else MAX_DOCUMENT,
            "request_seconds": REQUEST_SECONDS,
            "total_seconds": TOTAL_SECONDS,
            "automatic_retries": False,
        },
        "limitations": (
            "Unsigned service projection; no client signature verification, local "
            "applicability, provider qualification or software action is established."
        )
        if args.summary
        else (
            "Fixed public smoke cases; no semantic accuracy or safety claim, provider call, "
            "publication, supported-client UX test or directory acceptance. "
            "Verification keys share the service HTTPS trust anchor."
        ),
    }

    async def run():
        async with BoundedClient(
            output, summary=args.summary, transport=httpx2.AsyncHTTPTransport(retries=0)
        ) as client:
            try:
                await (
                    run_summary_suite(client, report, require_attribution=True)
                    if args.summary
                    else run_suite(client, report)
                )
            finally:
                report["requests"] = client.requests

    try:
        asyncio.run(run())
    except BaseException as error:
        report.update(
            status="unavailable", error_type=type(error).__name__, **failure_metadata(error)
        )
        if isinstance(error, Refusal):
            report["reason"] = str(error)
    report["completed_at"] = utc_now().isoformat()
    exclusive_json(output / "report.json", report)
    print(
        json.dumps(
            {
                "status": report["status"],
                "checks_passed": len(report["checks"]),
                "report": str(output / "report.json"),
                "report_sha256": hashlib.sha256((output / "report.json").read_bytes()).hexdigest(),
            }
        )
    )
    return 0 if report["status"] == "pass" else 1


if __name__ == "__main__":
    raise SystemExit(main())
