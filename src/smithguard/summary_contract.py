"""Closed authored contract for retained, unsigned public-coordinate summaries."""

from __future__ import annotations

from copy import deepcopy

from jsonschema import Draft202012Validator, FormatChecker

from smithguard.ecosystems import CANONICAL_ECOSYSTEMS, REGISTRY_HOSTS_BY_ECOSYSTEM
from smithguard.openssf_attribution import LICENSE, MAX_URL_CHARS, SOURCE_NAME
from smithguard.openssf_git import OPENSSF_MALICIOUS

GO_VULNDB = "gbsec:source:go-vulnerability-database"
GO_SOURCE_NAME = "Go Vulnerability Database"
GO_LICENSE = "CC-BY-4.0"
RUSTSEC = "gbsec:source:rustsec-advisory-database"
RUSTSEC_SOURCE_NAME = "RustSec Advisory Database"
CREDITED_SOURCES = frozenset({OPENSSF_MALICIOUS, GO_VULNDB, RUSTSEC})

VERSION = "1.0.0"
ATTRIBUTED_VERSION = "1.1.0"
REST_PATH = "/v1/artifacts/assessment-summary"
OPENAPI_PATH = "/v1/openapi-summary.json"
MCP_PATH = "/mcp/summaries"
TOOL_NAME = "assess_public_artifact_summary"
MAX_BYTES = 32_768
MAX_WIRE_BYTES = 81_920
MAX_AGE_SECONDS = 300

FULL_SEMVER_ECOSYSTEMS = frozenset(
    {"npm", "go", "rust", "swift", "erlang", "vscode", "open-vsx", "pub"}
)
_SEMVER_NUMBER = r"(?:0|[1-9][0-9]*)"
_SEMVER_PRE = r"(?:0|[1-9][0-9]*|[0-9]*[A-Za-z-][0-9A-Za-z-]*)"
_FULL_SEMVER_BODY = (
    rf"v?{_SEMVER_NUMBER}\.{_SEMVER_NUMBER}\.{_SEMVER_NUMBER}"
    rf"(?:-{_SEMVER_PRE}(?:\.{_SEMVER_PRE})*)?"
    r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
)
FULL_SEMVER_PATTERN = rf"^{_FULL_SEMVER_BODY}$"
ACTION_COMMIT_PATTERN = r"^[0-9a-fA-F]{40}$"
GITHUB_ACTIONS_VERSION_PATTERN = rf"^(?:{_FULL_SEMVER_BODY}|[0-9a-fA-F]{{40}})$"
EXACT_VERSION_BASE_PATTERN = r"^[^\x00-\x20\x7f\s^~*<>=|,[\]()]+$"
_FLOATING_TAG_NAMES = (
    r"(?:[Ll][Aa][Tt][Ee][Ss][Tt]|[Nn][Ee][Xx][Tt]|[Ss][Tt][Aa][Bb][Ll][Ee]|"
    r"[Rr][Ee][Ll][Ee][Aa][Ss][Ee]|[Hh][Ee][Aa][Dd]|[Mm][Aa][Ii][Nn]|"
    r"[Mm][Aa][Ss][Tt][Ee][Rr]|[Xx]|\*)"
)
FLOATING_VERSION_PATTERN = rf"^{_FLOATING_TAG_NAMES}$"
MAVEN_SNAPSHOT_PATTERN = r"[Ss][Nn][Aa][Pp][Ss][Hh][Oo][Tt]$"
COMPOSER_MOVING_PATTERN = (
    r"^(?:[Dd][Ee][Vv]-|[^+]*-[Dd][Ee][Vv](?:\+|$)|[^+]*(?:^|\.)[Xx](?:\.|\+|$))"
)
_GIT_TAG_SEGMENT = (
    r"(?!\.)[^\x00-\x20\x7f\s^~*<>=|,[\]():@{}./\\?]+"
    r"(?:\.[^\x00-\x20\x7f\s^~*<>=|,[\]():@{}./\\?]+)*"
)
GIT_EXACT_SUMMARY_PATTERN = (
    rf"^(?:[0-9a-fA-F]{{40}}|[0-9a-fA-F]{{64}}|{_FULL_SEMVER_BODY}|"
    rf"refs/tags/(?!{_FLOATING_TAG_NAMES}$)(?!.*\.lock(?:/|$))"
    rf"{_GIT_TAG_SEGMENT}(?:/{_GIT_TAG_SEGMENT})*)$"
)

ALL_REGISTRY_HOSTS = sorted(
    {host for hosts in REGISTRY_HOSTS_BY_ECOSYSTEM.values() for host in hosts}
)
SHA256 = {
    "type": "string",
    "minLength": 71,
    "maxLength": 71,
    "pattern": r"^sha256:[a-f0-9]{64}$",
}
NULL_SHA256 = {**SHA256, "type": ["string", "null"]}


def closed(properties):
    return {
        "type": "object",
        "additionalProperties": False,
        "required": list(properties),
        "properties": properties,
    }


def text(maximum, *, pattern=None):
    return {
        "type": "string",
        "minLength": 1,
        "maxLength": maximum,
        **({"pattern": pattern} if pattern else {}),
    }


def array(items, maximum):
    return {"type": "array", "maxItems": maximum, "items": items}


TIME = {**text(40), "format": "date-time"}
NULL_TIME = {**TIME, "type": ["string", "null"]}
COUNT = {"type": "integer", "minimum": 0, "maximum": 1_000_000}
BOOL = {"type": "boolean"}
MAYBE_BOOL = {"type": ["boolean", "null"]}
VERSION_TEXT = text(200, pattern=r"^[A-Za-z0-9][A-Za-z0-9.!+_~-]*$")
NULL_VERSION = {**VERSION_TEXT, "type": ["string", "null"]}
SOURCE_ID = text(160, pattern=r"^gbsec:source:[a-z0-9-]+$")
RECORD_ID = text(160, pattern=r"^[A-Za-z0-9][A-Za-z0-9._:+-]+$")
INCIDENT_ID = text(160, pattern=r"^gbsec:(?:catalog-incident|incident):[a-zA-Z0-9._:-]+$")
PACKAGE_ENTRY = text(160, pattern=r"^gbsec:advisory-package:[a-f0-9]{40}$")
REASONS = [
    "no_matching_advisory",
    "identity_unverified",
    "ecosystem_not_covered",
    "artifact_evidence_missing",
    "source_stale",
    "source_unavailable",
    "version_not_evaluable",
    "source_conflict",
    "historical_metadata_incomplete",
    "results_incomplete",
]
NON_CONTAINER_ECOSYSTEMS = [
    ecosystem for ecosystem in CANONICAL_ECOSYSTEMS if ecosystem not in {"oci", "docker"}
]
CONTAINER_ECOSYSTEMS = ["oci", "docker"]


def _version_schema(ecosystem: str, *, allow_null: bool = False) -> dict:
    if ecosystem in FULL_SEMVER_ECOSYSTEMS or ecosystem in CONTAINER_ECOSYSTEMS:
        schema: dict = text(200, pattern=FULL_SEMVER_PATTERN)
    elif ecosystem == "github-actions":
        schema = text(200, pattern=GITHUB_ACTIONS_VERSION_PATTERN)
    elif ecosystem == "git":
        schema = text(200, pattern=GIT_EXACT_SUMMARY_PATTERN)
    else:
        schema = text(200, pattern=EXACT_VERSION_BASE_PATTERN)
        disallowed = [{"pattern": FLOATING_VERSION_PATTERN}]
        if ecosystem == "maven":
            disallowed.append({"pattern": MAVEN_SNAPSHOT_PATTERN})
        elif ecosystem == "composer":
            disallowed.append({"pattern": COMPOSER_MOVING_PATTERN})
        schema["not"] = {"anyOf": disallowed}
    if allow_null:
        return {"anyOf": [schema, {"type": "null"}]}
    return schema


def _ecosystem_registry_rules(*, is_input: bool) -> list[dict]:
    rules: list[dict] = []
    for ecosystem in NON_CONTAINER_ECOSYSTEMS:
        hosts = sorted(REGISTRY_HOSTS_BY_ECOSYSTEM[ecosystem])
        then: dict = {
            "properties": {
                "registry_host": {"enum": hosts},
                "version": _version_schema(ecosystem),
                **({} if is_input else {"digest": {"type": "null"}}),
            },
            "required": ["version"] if is_input else ["version", "registry_host"],
        }
        if is_input:
            then["not"] = {"required": ["digest"]}
        rules.append({"if": {"properties": {"ecosystem": {"const": ecosystem}}}, "then": then})
    for ecosystem in CONTAINER_ECOSYSTEMS:
        hosts = sorted(REGISTRY_HOSTS_BY_ECOSYSTEM[ecosystem])
        rules.append(
            {
                "if": {"properties": {"ecosystem": {"const": ecosystem}}},
                "then": {
                    "properties": {
                        "registry_host": {"enum": hosts},
                        "digest": deepcopy(SHA256),
                        "version": _version_schema(ecosystem, allow_null=not is_input),
                    },
                    "required": ["registry_host", "digest"],
                },
            }
        )
    return rules


INPUT = closed(
    {
        "ecosystem": {"enum": list(CANONICAL_ECOSYSTEMS)},
        "name": text(300, pattern=r"^[^\u0000-\u001F\u007F]+$"),
        "version": {
            **text(200, pattern=EXACT_VERSION_BASE_PATTERN),
            "description": (
                "One exact published version. SemVer ecosystems (npm, go, rust, swift, "
                "erlang, vscode, open-vsx, pub) and optional container release tags require "
                "full X.Y.Z SemVer; github-actions requires full SemVer or a 40-hex commit; "
                "npm and pypi also apply strict runtime SemVer/PEP 440 parsing."
            ),
        },
        "digest": deepcopy(SHA256),
        "registry_host": {"enum": ALL_REGISTRY_HOSTS},
    }
)
INPUT["required"] = ["ecosystem", "name"]
INPUT["allOf"] = _ecosystem_registry_rules(is_input=True)
INPUT["description"] = (
    "One explicitly authorized exact public coordinate across SmithGuard's 17 supported "
    "ecosystems. Packages require an exact version (no digest) and default registry_host "
    "to their public registry. Container images (oci, docker) require registry_host and "
    "an immutable sha256 digest, with an optional exact X.Y.Z tag as version. No files, "
    "private names, inventory, ranges or moving tags. Publicness is caller-asserted."
)
ARTIFACT = closed(
    {
        "ecosystem": {"enum": list(CANONICAL_ECOSYSTEMS)},
        "name": text(300, pattern=r"^[^\u0000-\u001F\u007F]+$"),
        "version": {**text(200), "type": ["string", "null"]},
        "digest": deepcopy(NULL_SHA256),
        "registry_host": {"enum": ALL_REGISTRY_HOSTS},
        "public_visibility": {"const": "asserted_public"},
    }
)
ARTIFACT["allOf"] = _ecosystem_registry_rules(is_input=False)
FRESHNESS = closed(
    {
        "source_id": SOURCE_ID,
        "record_type": text(80, pattern=r"^[a-z][a-z0-9_]*$"),
        "freshness_state": {
            "enum": [
                "fresh",
                "complete",
                "stale",
                "failed",
                "missing",
                "in_progress",
                "reconciling",
                "unresolved",
            ]
        },
        "last_success_at": NULL_TIME,
        "unresolved_record_count": {
            "type": ["integer", "null"],
            "minimum": 0,
            "maximum": 1_000_000,
        },
    }
)
FIX = closed(
    {
        "package_entry_id": PACKAGE_ENTRY,
        "range_sha256": text(71, pattern=r"^sha256:[a-f0-9]{64}$"),
        "range_index": {"type": "integer", "minimum": 0, "maximum": 10_000},
        "range_type": {"enum": ["GITHUB", "SEMVER", "ECOSYSTEM", "GIT", "other"]},
        "introduced_version": NULL_VERSION,
        "fixed_version": NULL_VERSION,
        "source_field": {**text(80, pattern=r"^[A-Za-z0-9_.\[\]-]+$"), "type": ["string", "null"]},
        "applies_to_requested_version": MAYBE_BOOL,
        "patch_field_state": {
            "enum": [
                "absent",
                "explicit_null",
                "explicit_value",
                "invalid",
                "no_fixed_event",
                "unsupported_range_type",
            ]
        },
    }
)
BOUND = closed(
    {
        "package_entry_id": PACKAGE_ENTRY,
        "range_index": {"type": "integer", "minimum": 0, "maximum": 10_000},
        "kind": {"enum": ["exclusive_upper", "inclusive_upper", "last_affected", "limit"]},
        "version": VERSION_TEXT,
    }
)
SOURCE_REPORT = closed(
    {
        "source_id": SOURCE_ID,
        "upstream_record_id": RECORD_ID,
        "state": {"enum": ["active", "removed", "withdrawn"]},
        "source_updated_at": TIME,
        "observed_at": TIME,
        "source_state_status": {"enum": ["current", "historical_unresolved", "unknown"]},
        "applies_to_version": MAYBE_BOOL,
        "source_fixed_versions": array(VERSION_TEXT, 20),
        "fix_evidence_incomplete": BOOL,
        "historical_metadata_incomplete": BOOL,
        "fix_evidence": array(FIX, 8),
        "range_bound_evidence": array(BOUND, 8),
        "source_context_state": {"enum": ["available", "unavailable", "omitted_budget"]},
    }
)
# Older answers retain the original format. The additive 1.1 response requires
# verified credit and the pinned source record alongside every OpenSSF, Go, and
# RustSec row (including Go review status and RustSec CC-BY original source URL).
OPENSSF_ATTRIBUTION = closed(
    {
        "name": {"const": SOURCE_NAME},
        "license": {"const": LICENSE},
        "record_url": text(
            MAX_URL_CHARS,
            pattern=(
                r"^https://github\.com/ossf/malicious-packages/blob/[0-9a-f]{40}/"
                r"osv/(?:malicious|withdrawn)/[A-Za-z0-9:@%+._/-]+/MAL-[0-9]{4}-[0-9]+\.json$"
            ),
        ),
    }
)
GO_ATTRIBUTION = closed(
    {
        "name": {"const": GO_SOURCE_NAME},
        "license": {"const": GO_LICENSE},
        "record_url": text(
            MAX_URL_CHARS,
            pattern=r"^https://pkg\.go\.dev/vuln/GO-[0-9]{4}-[0-9]{4,}$",
        ),
        "review_status": {"enum": ["REVIEWED", "UNREVIEWED"]},
    }
)
RUSTSEC_ORIGINAL_SOURCE_URL = text(
    MAX_URL_CHARS,
    pattern=(
        r"^https://github\.com/(?:advisories|"
        r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/security/advisories)/"
        r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$"
    ),
)
RUSTSEC_ATTRIBUTION = closed(
    {
        "name": {"const": RUSTSEC_SOURCE_NAME},
        "license": {"enum": ["CC0-1.0", "CC-BY-4.0"]},
        "record_url": text(
            MAX_URL_CHARS,
            pattern=(
                r"^https://github\.com/RustSec/advisory-db/blob/[0-9a-f]{40}/"
                r"(?:crates|rust)/RUSTSEC-[0-9]{4}-[0-9]{4}\.json$"
            ),
        ),
        "original_source_urls": array(RUSTSEC_ORIGINAL_SOURCE_URL, 4),
    }
)
RUSTSEC_ATTRIBUTION["allOf"] = [
    {
        "if": {"properties": {"license": {"const": "CC-BY-4.0"}}},
        "then": {"properties": {"original_source_urls": {"minItems": 1}}},
        "else": {"properties": {"original_source_urls": {"maxItems": 0}}},
    }
]
SOURCE_REPORT["properties"]["source_attribution"] = {
    "oneOf": [OPENSSF_ATTRIBUTION, GO_ATTRIBUTION, RUSTSEC_ATTRIBUTION]
}
SOURCE_REPORT["allOf"] = [
    {
        "if": {"properties": {"source_id": {"const": OPENSSF_MALICIOUS}}},
        "then": {
            "required": ["source_attribution"],
            "properties": {"source_attribution": deepcopy(OPENSSF_ATTRIBUTION)},
        },
    },
    {
        "if": {"properties": {"source_id": {"const": GO_VULNDB}}},
        "then": {
            "required": ["source_attribution"],
            "properties": {"source_attribution": deepcopy(GO_ATTRIBUTION)},
        },
    },
    {
        "if": {"properties": {"source_id": {"const": RUSTSEC}}},
        "then": {
            "required": ["source_attribution"],
            "properties": {"source_attribution": deepcopy(RUSTSEC_ATTRIBUTION)},
        },
    },
    {
        "if": {"properties": {"source_id": {"not": {"enum": sorted(CREDITED_SOURCES)}}}},
        "then": {"not": {"required": ["source_attribution"]}},
    },
]

INCIDENT = closed(
    {
        "incident_id": INCIDENT_ID,
        "revision": {"type": "integer", "minimum": 1, "maximum": 2_147_483_647},
        "status": {
            "enum": [
                "internal_candidate",
                "emerging_unverified",
                "investigating",
                "reported",
                "corroborated",
                "confirmed",
                "contained",
                "resolved",
                "disputed",
                "withdrawn",
                "expired",
            ]
        },
        "confidence": {
            "enum": ["confirmed", "probable", "possible", "unverified", "disputed", "unknown"]
        },
        "last_changed_at": TIME,
        "applies_to_version": MAYBE_BOOL,
        "aliases": array(RECORD_ID, 20),
        "citations": array(text(512, pattern=r"^https://[A-Za-z0-9./_?=-]+$"), 4),
        "source_reports": array(SOURCE_REPORT, 4),
        "source_reports_truncated": BOOL,
        "fix_evidence_incomplete": BOOL,
    }
)
OMISSIONS = closed(
    {
        **{
            name: COUNT
            for name in [
                "incidents",
                "source_reports",
                "fix_evidence",
                "range_bound_evidence",
                "source_fixed_versions",
                "citations",
                "aliases",
                "source_contexts",
                "incident_titles",
                "unknown_texts",
                "preliminary_warnings",
                "cve_contexts",
            ]
        },
        "registry_project_context": BOOL,
        "upstream_incidents_truncated": BOOL,
        "upstream_source_reports_truncated": BOOL,
        "upstream_warnings_truncated": BOOL,
    }
)
SUMMARY = closed(
    {
        "summary_schema_version": {"enum": [VERSION, ATTRIBUTED_VERSION]},
        "projection_version": {"enum": [VERSION, ATTRIBUTED_VERSION]},
        "report_origin": {"const": "hosted_projection"},
        "client_signature_verified": {"const": False},
        "action_authorized": {"const": False},
        "check_state": {"enum": ["completed", "partial"]},
        "artifact": ARTIFACT,
        "assessment": closed(
            {
                "schema_version": {"enum": ["2.4.0", "2.5.0"]},
                "revision": {"type": "integer", "minimum": 1, "maximum": 2_147_483_647},
                "created_at": TIME,
                "updated_at": TIME,
            }
        ),
        "generated_at": TIME,
        "valid_until": TIME,
        "assessment_freshness": {"enum": ["fresh", "stale"]},
        "result": {
            "enum": ["affected", "not_affected", "possibly_affected", "conflicting", "unknown"]
        },
        "reason_codes": array({"enum": REASONS}, 10),
        "identity_assurance": {"const": "caller_asserted"},
        "local_applicability": {"const": "not_evaluated"},
        "registry_state": {"enum": ["available", "removed", "yanked", "deprecated", "unknown"]},
        "coverage": closed(
            {
                "ecosystem": {"enum": [*CANONICAL_ECOSYSTEMS, "unknown"]},
                "stage": {
                    "enum": ["research", "intake", "normalized", "matched", "response-tested"]
                },
                "result": {"enum": ["supported", "partial", "unsupported", "stale", "unknown"]},
                "as_of": TIME,
            }
        ),
        "source_freshness": array(FRESHNESS, 10),
        "incidents": array(INCIDENT, 8),
        "not_applicable_incident_count": COUNT,
        "omissions": OMISSIONS,
        "limitations": {
            "const": [
                (
                    "Advisory evidence only; not a safety verdict or permission to "
                    "install or change software."
                ),
                "Service-issued derived report; no client signature verification ran.",
                (
                    "Original source and assessment clocks remain authoritative; "
                    "recheck before a later decision."
                ),
                (
                    "Source-listed fixes and range boundaries are different; neither "
                    "is a tested application repair."
                ),
                (
                    "Source prose, original responses and raw lookup references are "
                    "excluded; omissions are explicit."
                ),
            ]
        },
    }
)
# The two version fields identify the actual representation on the wire.
SUMMARY["allOf"] = [
    {
        "if": {
            "properties": {
                "incidents": {
                    "contains": {
                        "properties": {
                            "source_reports": {
                                "contains": {
                                    "properties": {"source_id": {"enum": sorted(CREDITED_SOURCES)}}
                                }
                            }
                        }
                    }
                }
            }
        },
        "then": {
            "properties": {
                "summary_schema_version": {"const": ATTRIBUTED_VERSION},
                "projection_version": {"const": ATTRIBUTED_VERSION},
            }
        },
        "else": {
            "properties": {
                "summary_schema_version": {"const": VERSION},
                "projection_version": {"const": VERSION},
            }
        },
    }
]


ERROR_CODES = [
    "invalid_request",
    "invalid_origin",
    "version_not_exact",
    "unsupported_media_type",
    "request_limit_exceeded",
    "request_deadline_exceeded",
    "service_capacity_exceeded",
    "anonymous_burst_limit_exceeded",
    "anonymous_daily_limit_exceeded",
    "assessment_in_progress",
    "anonymous_quota_unavailable",
    "proxy_network_identity_invalid",
    "service_unavailable",
    "summary_unavailable",
    "summary_identity_mismatch",
    "summary_schema_unsupported",
    "summary_time_invalid",
    "summary_limit_exceeded",
    "invalid_tool_arguments",
]
ERROR = closed(
    {
        "summary_schema_version": {"const": VERSION},
        "check_state": {"const": "incomplete"},
        "client_signature_verified": {"const": False},
        "action_authorized": {"const": False},
        "error": closed(
            {
                "code": {"enum": ERROR_CODES},
                "message": {
                    "const": (
                        "The summary request did not complete; no safety or action "
                        "conclusion is available."
                    )
                },
                "retryable": BOOL,
                "retry_after_seconds": {
                    "type": ["integer", "null"],
                    "minimum": 0,
                    "maximum": 86400,
                },
            }
        ),
    }
)
INPUT_VALIDATOR = Draft202012Validator(INPUT)
SUMMARY_VALIDATOR = Draft202012Validator(SUMMARY, format_checker=FormatChecker())
ERROR_VALIDATOR = Draft202012Validator(ERROR)


def error_document(code, *, retryable=False, retry_after=None):
    delay = None
    if (
        isinstance(retry_after, str)
        and retry_after.isascii()
        and retry_after.isdigit()
        and len(retry_after) <= 5
    ):
        value = int(retry_after)
        if value <= 86400:
            delay = value
    return {
        "summary_schema_version": VERSION,
        "check_state": "incomplete",
        "client_signature_verified": False,
        "action_authorized": False,
        "error": {
            "code": code if code in ERROR_CODES else "summary_unavailable",
            "message": ERROR["properties"]["error"]["properties"]["message"]["const"],
            "retryable": bool(retryable),
            "retry_after_seconds": delay,
        },
    }


def openapi_path():
    summary_error_ref = {"$ref": "#/components/schemas/PublicArtifactSummaryError"}
    generic_error_ref = {"$ref": "#/components/schemas/ErrorResponse"}
    return {
        "post": {
            "operationId": TOOL_NAME,
            "summary": (
                "Read a compact, unsigned report for one exact public package version "
                "or container digest"
            ),
            "description": (
                "Assess one user-selected exact public package version or container "
                "digest across 17 ecosystems. Returns a compact unsigned advisory "
                "summary (<=32 KB). Never send source code, lockfiles, private names "
                "or inventories."
            ),
            "x-smithguard-availability": "public_beta",
            "x-smithguard-read-only": True,
            "x-smithguard-public-service-allowed": True,
            "x-smithguard-limits": {
                "max_input_bytes": 8192,
                "max_output_bytes": MAX_BYTES,
                "timeout_seconds": 10,
            },
            "requestBody": {
                "required": True,
                "content": {
                    "application/json": {
                        "schema": {"$ref": "#/components/schemas/PublicArtifactSummaryRequest"},
                    }
                },
            },
            "responses": {
                "200": {
                    "description": "Bounded service-issued derived report; not client-verified.",
                    "content": {
                        "application/json": {
                            "schema": {"$ref": "#/components/schemas/PublicArtifactSummary"}
                        }
                    },
                },
                **{
                    str(code): {
                        "description": (
                            "Incomplete summary request; never a raw-response fallback. "
                            "Origin proxy errors may use ErrorResponse."
                            if code in {413, 429, 503}
                            else "Incomplete summary request; never a raw-response fallback."
                        ),
                        "content": {
                            "application/json": {
                                "schema": (
                                    {
                                        "oneOf": [
                                            deepcopy(summary_error_ref),
                                            deepcopy(generic_error_ref),
                                        ]
                                    }
                                    if code in {413, 429, 503}
                                    else deepcopy(summary_error_ref)
                                )
                            }
                        },
                    }
                    for code in [400, 403, 409, 413, 415, 429, 500, 503]
                },
                "405": {
                    "description": "Unsupported HTTP method; origin or transport error only.",
                    "content": {"application/json": {"schema": deepcopy(generic_error_ref)}},
                },
            },
        }
    }


def summary_openapi_document(
    *,
    server_url: str,
    version: str,
    contract_version: str,
    error_response_schema: dict,
) -> dict:
    """Compact standalone OpenAPI 3.1 schema for ChatGPT Actions and lightweight clients."""
    return {
        "openapi": "3.1.0",
        "servers": [{"url": server_url}],
        "info": {
            "title": "SmithGuard Agent Summaries",
            "version": version,
            "description": (
                "Compact, read-only public software supply-chain advisory summaries across "
                "17 ecosystems. No account, API key, source code, lockfile or private "
                "inventory upload. Reports are unsigned advisory projections."
            ),
        },
        "paths": {REST_PATH: openapi_path()},
        "components": {
            "schemas": {
                "ErrorResponse": deepcopy(error_response_schema),
                "PublicArtifactSummary": deepcopy(SUMMARY),
                "PublicArtifactSummaryError": deepcopy(ERROR),
                "PublicArtifactSummaryRequest": deepcopy(INPUT),
            }
        },
        "x-smithguard-contract-version": contract_version,
        "x-smithguard-service-state": "public_beta",
        "x-smithguard-summary-mcp": {
            "url": f"{server_url}{MCP_PATH}",
            "transport": "streamable-http",
            "authentication": "none",
            "read_only": True,
            "tools": [TOOL_NAME],
            "client_signature_verified": False,
        },
    }
