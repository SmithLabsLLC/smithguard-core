"""Pure, bounded projection; original assessments never cross this output boundary."""

from __future__ import annotations

import re
from copy import deepcopy
from datetime import datetime, timedelta
from typing import Any

from jsonschema import Draft202012Validator

from smithguard import summary_contract as contract
from smithguard.contracts.runtime import parse_contract
from smithguard.identifiers import canonical_json_bytes, parse_timestamp, timestamp
from smithguard.normalization import normalize_artifact_identity
from smithguard.openssf_attribution import LICENSE, SOURCE_NAME, verified_record_url
from smithguard.openssf_git import OPENSSF_MALICIOUS
from smithguard.supplemental_store import origin_fresh_until

# Only canonical record pages, never arbitrary paths, redirects, queries or URLs
# containing a second destination. A new source needs an explicit reviewed rule.
CITATION = re.compile(
    r"https://(?:github\.com/advisories/GHSA-[a-z0-9-]+"
    r"|github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/security/advisories/GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}"
    r"|github\.com/RustSec/advisory-db/blob/[0-9a-f]{40}/(?:crates|rust)/RUSTSEC-[12][0-9]{3}-[0-9]{4}\.json"
    r"|osv\.dev/vulnerability/[A-Za-z0-9._-]+"
    r"|nvd\.nist\.gov/vuln/detail/CVE-[0-9]{4}-[0-9]+"
    r"|www\.cve\.org/CVERecord\?id=CVE-[0-9]{4}-[0-9]+"
    r"|pkg\.go\.dev/vuln/GO-[12][0-9]{3}-[0-9]{4,8}"
    r"|vuln\.go\.dev/ID/GO-[12][0-9]{3}-[0-9]{4,8}\.json"
    r"|rustsec\.org/advisories/RUSTSEC-[12][0-9]{3}-[0-9]{4}\.html)\Z"
)


ARTIFACT_VALIDATOR = Draft202012Validator(contract.ARTIFACT)
FIX_VALIDATOR = Draft202012Validator(contract.FIX)
BOUND_VALIDATOR = Draft202012Validator(contract.BOUND)
VERSION_VALIDATOR = Draft202012Validator(contract.VERSION_TEXT)
RECORD_VALIDATOR = Draft202012Validator(contract.RECORD_ID)


class SummaryRejected(ValueError):
    def __init__(self, code: str) -> None:
        self.code = code
        super().__init__(code)


def validate_summary_identity(document: dict, expected_artifact: dict) -> dict:
    """Compare the evidence identity before caller-specific reprojection can replace it."""

    def normalized(artifact):
        if set(artifact) != set(contract.ARTIFACT["properties"]):
            raise ValueError("unexpected identity fields")
        identity = normalize_artifact_identity(
            {
                key: artifact[key]
                for key in (
                    "ecosystem",
                    "name",
                    "version",
                    "digest",
                )
            }
        )
        return {
            **artifact,
            **{key: identity[key] for key in ("ecosystem", "name", "version", "digest")},
        }

    def evidence_identity(artifact):
        return {
            key: artifact[key]
            for key in ("ecosystem", "name", "version", "digest", "public_visibility")
        }

    try:
        source = normalized(document["artifact"])
        expected = normalized(expected_artifact)
        if evidence_identity(source) != evidence_identity(expected):
            raise ValueError("different identity")
        validator = ARTIFACT_VALIDATOR
        # Validate both the cached source artifact and caller artifact under the closed
        # ecosystem/registry rules. Container evidence (oci/docker) is cache-shared by
        # digest across registries (AUD-07) and reprojected with the caller's registry_host.
        validator.validate(source)
        validator.validate(expected)
        # Equality uses canonical identity; the closed output still belongs to
        # this caller, including accepted PyPI case/punctuation spelling.
        validator.validate(expected_artifact)
        return deepcopy(expected_artifact)
    except Exception as error:
        raise SummaryRejected("summary_identity_mismatch") from error


def _select(document: dict, schema: dict) -> dict:
    return {key: deepcopy(document[key]) for key in schema["properties"]}


def _bounded_items(values: list, validator: Draft202012Validator, maximum: int) -> list:
    if maximum <= 0:
        return []
    result = []
    for value in values:
        if validator.is_valid(value):
            result.append(deepcopy(value))
            if len(result) == maximum:
                break
    return result


_RUSTSEC_BLOB_RE = re.compile(
    r"^https://github\.com/RustSec/advisory-db/blob/[0-9a-f]{40}/"
    r"(?:crates|rust)/(RUSTSEC-[0-9]{4}-[0-9]{4})\.json$"
)
_GHSA_ORIGINAL_RE = re.compile(
    r"^https://github\.com/(?:advisories|"
    r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/security/advisories)/"
    r"GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}$"
)


def _source_attribution(source: dict) -> dict | None:
    source_id = source["source_id"]
    upstream_id = source["upstream_record_id"]
    if source_id == OPENSSF_MALICIOUS:
        context = source.get("source_context") or {}
        url = verified_record_url(context.get("source_url"), upstream_record_id=upstream_id)
        if (
            not url
            or context.get("attribution") != SOURCE_NAME
            or context.get("license_expression") != LICENSE
        ):
            raise SummaryRejected("summary_unavailable")
        return {"name": SOURCE_NAME, "license": LICENSE, "record_url": url}
    if source_id == contract.GO_VULNDB:
        origin = source.get("origin_context") or {}
        ctx = origin.get("context") or {}
        expected_url = f"https://pkg.go.dev/vuln/{upstream_id}"
        urls = origin.get("attribution_urls") or []
        review_status = ctx.get("review_status")
        if (
            origin.get("license_expression") != contract.GO_LICENSE
            or review_status not in {"REVIEWED", "UNREVIEWED"}
            or expected_url not in urls
        ):
            raise SummaryRejected("summary_unavailable")
        return {
            "name": contract.GO_SOURCE_NAME,
            "license": contract.GO_LICENSE,
            "record_url": expected_url,
            "review_status": review_status,
        }
    if source_id == contract.RUSTSEC:
        origin = source.get("origin_context") or {}
        ctx = origin.get("context") or {}
        license_expr = origin.get("license_expression")
        urls = origin.get("attribution_urls") or []
        blob_url = next(
            (
                url
                for url in urls
                if isinstance(url, str)
                and (match := _RUSTSEC_BLOB_RE.fullmatch(url)) is not None
                and match.group(1) == upstream_id
            ),
            None,
        )
        if (
            license_expr not in {"CC0-1.0", "CC-BY-4.0"}
            or ctx.get("attribution_complete") is not True
            or blob_url is None
        ):
            raise SummaryRejected("summary_unavailable")
        original_urls: list[str] = []
        if license_expr == "CC-BY-4.0":
            # Retain every verified GitHub advisory URL carried on this RustSec
            # record's own attribution_urls, deduplicating by full URL so both
            # repository and global advisory links are preserved.
            seen_urls = sorted(
                {
                    url
                    for url in urls
                    if isinstance(url, str) and _GHSA_ORIGINAL_RE.fullmatch(url) is not None
                }
            )
            if not seen_urls:
                raise SummaryRejected("summary_unavailable")
            if len(seen_urls) > 4:
                raise SummaryRejected("summary_limit_exceeded")
            original_urls = seen_urls
        return {
            "name": contract.RUSTSEC_SOURCE_NAME,
            "license": license_expr,
            "record_url": blob_url,
            "original_source_urls": original_urls,
        }
    return None


def _source(source: dict, *, unresolved: bool) -> dict:
    simple = {
        key: value for key, value in source.items() if key in contract.SOURCE_REPORT["properties"]
    }
    attribution = _source_attribution(source)
    if attribution is not None:
        simple["source_attribution"] = attribution
    simple["fix_evidence"] = _bounded_items(
        [
            {key: value for key, value in fix.items() if key in contract.FIX["properties"]}
            for fix in source["fix_evidence"]
        ],
        FIX_VALIDATOR,
        8,
    )
    simple["range_bound_evidence"] = _bounded_items(
        [
            {key: value for key, value in bound.items() if key in contract.BOUND["properties"]}
            for bound in source["range_bound_evidence"]
        ],
        BOUND_VALIDATOR,
        8,
    )
    simple["source_fixed_versions"] = _bounded_items(
        source["source_fixed_versions"], VERSION_VALIDATOR, 20
    )
    simple["fix_evidence_incomplete"] = source["fix_evidence_incomplete"] or any(
        len(simple[key]) != len(source[key])
        for key in ("fix_evidence", "range_bound_evidence", "source_fixed_versions")
    )
    # Older assessments did not state whether these rows still represented the
    # source's current state. Do not turn missing provenance into current fixes.
    simple["source_state_status"] = source.get("source_state_status") or "unknown"
    if unresolved or simple["source_state_status"] != "current":
        for key in ("fix_evidence", "range_bound_evidence", "source_fixed_versions"):
            simple[key] = []
        simple["fix_evidence_incomplete"] = True
    return simple


def _incident(incident: dict, unresolved_sources: set[str]) -> dict:
    result = {
        key: deepcopy(value)
        for key, value in incident.items()
        if key in contract.INCIDENT["properties"]
    }
    # A shared family can carry facts from records beyond the four-row limit.
    # A compact answer cannot represent those facts without their source credit.
    if any(row["source_id"] in contract.CREDITED_SOURCES for row in incident["source_reports"][4:]):
        raise SummaryRejected("summary_limit_exceeded")
    result["aliases"] = _bounded_items(incident["aliases"], RECORD_VALIDATOR, 20)
    result["citations"] = [
        url for url in incident["upstream_urls"] if len(url) <= 512 and CITATION.fullmatch(url)
    ][:4]
    result["source_reports"] = [
        _source(item, unresolved=item["source_id"] in unresolved_sources)
        for item in incident["source_reports"][:4]
    ]
    result["source_reports_truncated"] = incident["source_reports_truncated"] or (
        len(result["source_reports"]) < len(incident["source_reports"])
    )
    result["fix_evidence_incomplete"] = incident["fix_evidence_incomplete"] or (
        result["source_reports_truncated"]
        or any(source["fix_evidence_incomplete"] for source in result["source_reports"])
    )
    return result


def _omissions(original: dict, selected: list[dict]) -> dict:
    incidents = original["incidents"]
    sources = [source for incident in incidents for source in incident["source_reports"]]
    kept_sources = [source for incident in selected for source in incident["source_reports"]]
    return {
        "incidents": len(incidents) - len(selected),
        "source_reports": len(sources) - len(kept_sources),
        **{
            name: sum(len(source[name]) for source in sources)
            - sum(len(source[name]) for source in kept_sources)
            for name in ("fix_evidence", "range_bound_evidence", "source_fixed_versions")
        },
        "citations": sum(len(item["upstream_urls"]) for item in incidents)
        - sum(len(item["citations"]) for item in selected),
        "aliases": sum(len(item["aliases"]) for item in incidents)
        - sum(len(item["aliases"]) for item in selected),
        "source_contexts": sum(
            source["source_context"] is not None or source.get("origin_context") is not None
            for source in sources
        ),
        "incident_titles": len(incidents),
        "unknown_texts": len(original["unknowns"]),
        "preliminary_warnings": len(original["preliminary_warnings"]),
        "cve_contexts": len(original["cve_context"]),
        "registry_project_context": original["registry_project_context"] is not None,
        "upstream_incidents_truncated": original["incidents_truncated"],
        "upstream_source_reports_truncated": any(i["source_reports_truncated"] for i in incidents),
        "upstream_warnings_truncated": original["preliminary_warnings_truncated"],
    }


def project_summary(document: dict, expected_artifact: dict, *, now: datetime) -> dict[str, Any]:
    """Validate exact identity and clocks, then emit only the versioned allowlist.

    No cryptographic client verification is performed here. This server projection
    deliberately drops signatures, response IDs, feed references and source prose.
    A failure never substitutes the original document.
    """
    if document.get("schema_version") not in {"2.4.0", "2.5.0"}:
        raise SummaryRejected("summary_schema_unsupported")
    try:
        parse_contract("PublicArtifactAssessment", document)
        expected_artifact = validate_summary_identity(document, expected_artifact)
        # Signed assessments for Go and Rust retain their existing 100-item display
        # bounds; if upstream truncation occurred on those ecosystems, a Go or RustSec
        # record contributing to the verdict may have been omitted without credit.
        if expected_artifact["ecosystem"] in {"go", "rust"} and (
            document["incidents_truncated"]
            or any(item["source_reports_truncated"] for item in document["incidents"])
        ):
            raise SummaryRejected("summary_limit_exceeded")
        unresolved_sources = {
            item["source_id"]
            for item in document["source_freshness"]
            if item["freshness_state"] == "unresolved" or item.get("unresolved_record_count")
        }
        unresolved_sources.update(
            source["source_id"]
            for incident in document["incidents"]
            for source in incident["source_reports"]
            if source.get("source_state_status") == "historical_unresolved"
        )
        if (
            document["schema_version"] == "2.5.0"
            and unresolved_sources
            and document["result"] == "not_affected"
        ):
            raise SummaryRejected("summary_unavailable")
        # Snapshot origin-advisory sources (Go, RustSec) leave
        # unresolved_record_count as null by design; gate their fix/range
        # evidence and displayed freshness on the matching snapshot's live
        # state and age limit as well as the coverage lane.
        valid_states = frozenset(contract.FRESHNESS["properties"]["freshness_state"]["enum"])
        origin_states: dict[str, str] = {}
        origin_valid_until: datetime | None = None
        for incident in document["incidents"]:
            for source in incident["source_reports"]:
                sid = source["source_id"]
                if sid not in {contract.GO_VULNDB, contract.RUSTSEC}:
                    continue
                origin = source.get("origin_context")
                if not isinstance(origin, dict):
                    continue
                state = origin.get("state")
                observed_raw = origin.get("observed_at")
                if isinstance(observed_raw, str):
                    observed_at = parse_timestamp(observed_raw)
                    expiry = origin_fresh_until(observed_at)
                    if now < observed_at or now >= expiry:
                        state = "stale"
                    elif state in {"fresh", "complete"} and (
                        origin_valid_until is None or expiry < origin_valid_until
                    ):
                        origin_valid_until = expiry
                if isinstance(state, str) and state in valid_states:
                    prev = origin_states.get(sid)
                    if prev is None or prev in {"fresh", "complete"}:
                        origin_states[sid] = state
        source_freshness = []
        for item in document["source_freshness"]:
            lane = {
                **deepcopy(item),
                "unresolved_record_count": item.get("unresolved_record_count"),
            }
            sid = lane["source_id"]
            if sid in {contract.GO_VULNDB, contract.RUSTSEC}:
                if (
                    sid in origin_states
                    and origin_states[sid] not in {"fresh", "complete"}
                    and lane["freshness_state"] in {"fresh", "complete"}
                ):
                    lane["freshness_state"] = origin_states[sid]
                elif lane["freshness_state"] in {"fresh", "complete"} and isinstance(
                    lane.get("last_success_at"), str
                ):
                    observed_at = parse_timestamp(lane["last_success_at"])
                    expiry = origin_fresh_until(observed_at)
                    if now < observed_at or now >= expiry:
                        lane["freshness_state"] = "stale"
                    elif origin_valid_until is None or expiry < origin_valid_until:
                        origin_valid_until = expiry
            source_freshness.append(lane)
        fix_suppression_sources = (
            unresolved_sources
            | {
                item["source_id"]
                for item in source_freshness
                if document["schema_version"] == "2.5.0"
                and (
                    item["freshness_state"] not in {"fresh", "complete"}
                    if item["source_id"] in {contract.GO_VULNDB, contract.RUSTSEC}
                    else item.get("unresolved_record_count") is None
                )
            }
            | {sid for sid, state in origin_states.items() if state not in {"fresh", "complete"}}
        )
        created = parse_timestamp(document["created_at"])
        updated = parse_timestamp(document["updated_at"])
        if created > updated or updated > now + timedelta(seconds=30):
            raise SummaryRejected("summary_time_invalid")
        valid_until = updated + timedelta(seconds=contract.MAX_AGE_SECONDS)
        if origin_valid_until is not None:
            valid_until = min(valid_until, origin_valid_until)
        for warning in document.get("preliminary_warnings") or ():
            if warning.get("state") == "active" and isinstance(warning.get("expires_at"), str):
                valid_until = min(valid_until, parse_timestamp(warning["expires_at"]))
        stale = now >= valid_until
        result = {
            "summary_schema_version": contract.VERSION,
            "projection_version": contract.VERSION,
            "report_origin": "hosted_projection",
            "client_signature_verified": False,
            "action_authorized": False,
            "check_state": "completed",
            "artifact": deepcopy(expected_artifact),
            "assessment": _select(document, contract.SUMMARY["properties"]["assessment"]),
            "generated_at": timestamp(now),
            "valid_until": timestamp(valid_until),
            "assessment_freshness": "stale" if stale else "fresh",
            **{
                key: deepcopy(document[key])
                for key in (
                    "result",
                    "reason_codes",
                    "identity_assurance",
                    "local_applicability",
                    "registry_state",
                    "coverage",
                    "not_applicable_incident_count",
                )
            },
            "source_freshness": source_freshness,
            "incidents": [
                _incident(item, fix_suppression_sources) for item in document["incidents"][:8]
            ],
            "limitations": deepcopy(contract.SUMMARY["properties"]["limitations"]["const"]),
        }
        credited_incidents = {
            item["incident_id"]
            for item in document["incidents"]
            if any(row["source_id"] in contract.CREDITED_SOURCES for row in item["source_reports"])
        }
        if credited_incidents:
            result["summary_schema_version"] = result["projection_version"] = (
                contract.ATTRIBUTED_VERSION
            )
        while True:
            if not credited_incidents.issubset(item["incident_id"] for item in result["incidents"]):
                raise SummaryRejected("summary_limit_exceeded")
            result["omissions"] = _omissions(document, result["incidents"])
            result["check_state"] = (
                "partial"
                if (
                    stale
                    or any(result["omissions"].values())
                    or result["coverage"]["result"] != "supported"
                    or any(
                        lane["freshness_state"] not in {"fresh", "complete"}
                        for lane in result["source_freshness"]
                    )
                    or any(item["fix_evidence_incomplete"] for item in result["incidents"])
                )
                else "completed"
            )
            if len(canonical_json_bytes(result)) <= contract.MAX_BYTES:
                break
            if not result["incidents"]:
                raise SummaryRejected("summary_limit_exceeded")
            result["incidents"].pop()
        contract.SUMMARY_VALIDATOR.validate(result)
        return result
    except SummaryRejected:
        raise
    except Exception as error:
        raise SummaryRejected("summary_unavailable") from error
