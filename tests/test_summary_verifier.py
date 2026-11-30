"""Maintained summary-profile proof uses local ASGI only, never live endpoints."""

import asyncio
import json
from copy import deepcopy
from pathlib import Path
from types import SimpleNamespace

import httpx2
import pytest

from smithguard import summary_contract
from tests import test_hosted_mcp
from tests.test_service_api import NOW
from tools import verify_hosted_mcp as verifier

mcp_client = test_hosted_mcp.mcp_client


def test_summary_profile_uses_exact_one_tool_and_no_raw_fallback(mcp_client, tmp_path, monkeypatch):
    monkeypatch.setattr(verifier, "utc_now", lambda: NOW)
    report = {"checks": [], "status": "incomplete"}

    async def run():
        transport = httpx2.ASGITransport(app=mcp_client.app, client=("8.8.8.8", 50000))
        async with verifier.BoundedClient(tmp_path, summary=True, transport=transport) as client:
            await verifier.run_summary_suite(client, report)
            assert {row["url"] for row in client.requests} == {
                verifier.API + summary_contract.REST_PATH,
                verifier.API + summary_contract.MCP_PATH,
                verifier.API + summary_contract.OPENAPI_PATH,
            }
            assert all(row["status"] == "received" for row in client.requests)
            client.bulletin_identity = "a" * 64
            for path in [
                "/mcp",
                "/v1/artifacts/assess",
                "/v1/coverage.json",
                "/v1/public-key.json",
                "/v1/bulletins/" + "a" * 64 + ".json",
            ]:
                with pytest.raises(verifier.Refusal, match="target_refused"):
                    await client.get(verifier.API + path)

    asyncio.run(run())
    assert report["status"] == "pass"
    assert report["checks"][-1]["client_signature_verified"] is False
    assert report["checks"][-1]["action_authorized"] is False


@pytest.mark.parametrize(
    "fault",
    ["raw_wrapper", "wrong_identity", "text_mismatch", "verification_claim", "unknown_field"],
)
def test_summary_verifier_refuses_unsafe_or_inconsistent_output(fault, monkeypatch):
    path = (
        Path(__file__).resolve().parents[1] / "integrations/agent_summaries/fixtures/summary.json"
    )
    document = json.loads(path.read_text())
    monkeypatch.setattr(verifier, "utc_now", lambda: verifier.timestamp(document["generated_at"]))
    args = {
        key: document["artifact"][key] for key in ("ecosystem", "name", "version", "registry_host")
    }
    text = deepcopy(document)
    if fault == "raw_wrapper":
        document = {"data": document, "source_url": verifier.API + "/v1/artifacts/assess"}
    elif fault == "wrong_identity":
        args["version"] = "99.0.0"
    elif fault == "text_mismatch":
        text["result"] = "not_affected"
    elif fault == "verification_claim":
        document["client_signature_verified"] = True
    else:
        document["reasoning"] = "unapproved extra field"
    result = SimpleNamespace(
        is_error=False,
        structured_content=document,
        content=[SimpleNamespace(type="text", text=json.dumps(text))],
    )
    with pytest.raises(verifier.Refusal):
        verifier.validate_summary_result(result, args)


def test_summary_verifier_enforces_required_go_and_rustsec_attribution(
    database, tmp_path, monkeypatch
):
    from sqlalchemy.orm import Session, sessionmaker

    from smithguard import api
    from smithguard.anonymous_quota import AnonymousQuotaStore
    from smithguard.feeds import SnapshotSigner
    from smithguard.identifiers import canonical_json_bytes
    from smithguard.origin_advisories import append_origin_advisory, normalize_origin_record
    from smithguard.supplemental_store import append_snapshot
    from tests.api_client import TestClient

    monkeypatch.setattr(verifier, "utc_now", lambda: NOW)

    def make_client():
        app = api.create_public_beta_app(
            session_factory=sessionmaker(database.engine),
            signer=SnapshotSigner.ephemeral(),
            base_url="https://api.smithguard.io",
            clock=lambda: NOW,
            anonymous_quota_store=AnonymousQuotaStore(),
            anonymous_quota_secret=b"synthetic-public-quota-secret!!!",
        )
        return TestClient(app, base_url="https://api.smithguard.io", client=("8.8.8.8", 50000))

    async def run_suite(app, out_dir):
        out_dir.mkdir(parents=True, exist_ok=True)
        report = {"checks": [], "status": "incomplete"}
        transport = httpx2.ASGITransport(app=app, client=("8.8.8.8", 50000))
        async with verifier.BoundedClient(out_dir, summary=True, transport=transport) as client:
            await verifier.run_summary_suite(client, report, require_attribution=True)
        return report

    # Without credited Go/RustSec advisories, require_attribution=True must refuse.
    with make_client() as client:
        with pytest.raises(BaseException) as exc_info:
            asyncio.run(run_suite(client.app, tmp_path / "missing"))
        assert verifier.failure_metadata(exc_info.value)["failure_reasons"] == [
            "summary_missing_expected_attribution_go"
        ]

    # Seed representative multi-record Go (3 advisories on golang.org/x/text 0.3.7) and
    # RustSec (3 advisories on hyper 0.14.0) snapshots comfortably under the 8-incident cap.
    commit = "c" * 40
    go_recs = [
        normalize_origin_record(
            "go",
            canonical_json_bytes(
                {
                    "id": gid,
                    "published": "2026-08-04T00:00:00Z",
                    "modified": "2026-08-05T00:00:00Z",
                    "aliases": [],
                    "database_specific": {
                        "review_status": "REVIEWED",
                        "url": f"https://pkg.go.dev/vuln/{gid}",
                    },
                    "affected": [
                        {
                            "package": {"ecosystem": "Go", "name": "golang.org/x/text"},
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [{"introduced": "0.0.0"}, {"fixed": "0.3.8"}],
                                }
                            ],
                            "versions": ["0.3.7"],
                        }
                    ],
                }
            ),
        )
        for gid in ("GO-2022-1059", "GO-2026-5970", "GO-2026-6629")
    ]
    rust_recs = [
        normalize_origin_record(
            "rustsec",
            canonical_json_bytes(
                {
                    "id": rid,
                    "published": "2026-08-04T00:00:00Z",
                    "modified": "2026-08-05T00:00:00Z",
                    "aliases": [],
                    "database_specific": {"license": "CC0-1.0"},
                    "affected": [
                        {
                            "package": {"ecosystem": "crates.io", "name": "hyper"},
                            "ranges": [
                                {
                                    "type": "SEMVER",
                                    "events": [{"introduced": "0.14.0"}, {"fixed": "0.14.12"}],
                                }
                            ],
                            "versions": ["0.14.0"],
                        }
                    ],
                }
            ),
            rustsec_commit=commit,
        )
        for rid in ("RUSTSEC-2021-0020", "RUSTSEC-2021-0078", "RUSTSEC-2021-0079")
    ]
    with Session(database.engine) as session, session.begin():
        for source_id, recs in (
            (summary_contract.GO_VULNDB, go_recs),
            (summary_contract.RUSTSEC, rust_recs),
        ):
            facts = {}
            for idx, rec in enumerate(recs):
                appended = append_origin_advisory(
                    session,
                    record=rec,
                    evidence_id=f"gbsec:evidence:verifier-{source_id}-{idx}",
                    governance_decision_id="gbsec:governance:verifier-attr",
                    observed_at=NOW,
                )
                facts[rec.upstream_record_id] = {
                    "source_sha256": rec.source_sha256,
                    "license_expression": rec.license_expression,
                    "attribution_urls": list(rec.attribution_urls),
                    "context": dict(rec.context),
                    "catalog_event_id": appended.catalog_event_id,
                    "state": rec.state,
                }
            append_snapshot(
                session,
                source_id=source_id,
                mode="public",
                state="complete",
                observed_at=NOW,
                source_as_of=recs[0].source_modified_at,
                document={"source_url": recs[0].canonical_url},
                facts=facts,
            )
    with make_client() as client:
        report = asyncio.run(run_suite(client.app, tmp_path / "attributed"))
    assert report["status"] == "pass"
    by_name = {row["name"]: row for row in report["checks"]}
    assert by_name["summary_rest_mcp_parity_go"]["attributed_sources"] == [
        summary_contract.GO_VULNDB
    ]
    assert (
        by_name["summary_rest_mcp_parity_go"]["summary_schema_version"]
        == summary_contract.ATTRIBUTED_VERSION
    )
    assert by_name["summary_rest_mcp_parity_rust"]["attributed_sources"] == [
        summary_contract.RUSTSEC
    ]
    assert (
        by_name["summary_rest_mcp_parity_rust"]["summary_schema_version"]
        == summary_contract.ATTRIBUTED_VERSION
    )


def test_go_over_eight_credited_incidents_returns_summary_limit_exceeded(database):
    from sqlalchemy.orm import Session, sessionmaker

    from smithguard import api
    from smithguard.anonymous_quota import AnonymousQuotaStore
    from smithguard.feeds import SnapshotSigner
    from smithguard.identifiers import canonical_json_bytes
    from smithguard.origin_advisories import append_origin_advisory, normalize_origin_record
    from smithguard.supplemental_store import append_snapshot
    from tests.api_client import TestClient

    recs = [
        normalize_origin_record(
            "go",
            canonical_json_bytes(
                {
                    "id": f"GO-2026-{4000 + i}",
                    "published": "2026-08-04T00:00:00Z",
                    "modified": "2026-08-05T00:00:00Z",
                    "aliases": [],
                    "database_specific": {
                        "review_status": "REVIEWED",
                        "url": f"https://pkg.go.dev/vuln/GO-2026-{4000 + i}",
                    },
                    "affected": [
                        {
                            "package": {"ecosystem": "Go", "name": "example.com/overlimit"},
                            "versions": ["0.9.0"],
                        }
                    ],
                }
            ),
        )
        for i in range(9)
    ]
    with Session(database.engine) as session, session.begin():
        facts = {}
        for i, rec in enumerate(recs):
            appended = append_origin_advisory(
                session,
                record=rec,
                evidence_id=f"gbsec:evidence:overlimit-{i}",
                governance_decision_id="gbsec:governance:overlimit",
                observed_at=NOW,
            )
            facts[rec.upstream_record_id] = {
                "source_sha256": rec.source_sha256,
                "license_expression": rec.license_expression,
                "attribution_urls": list(rec.attribution_urls),
                "context": dict(rec.context),
                "catalog_event_id": appended.catalog_event_id,
                "state": rec.state,
            }
        append_snapshot(
            session,
            source_id=summary_contract.GO_VULNDB,
            mode="public",
            state="complete",
            observed_at=NOW,
            source_as_of=recs[0].source_modified_at,
            document={"source_url": recs[0].canonical_url},
            facts=facts,
        )
    app = api.create_public_beta_app(
        session_factory=sessionmaker(database.engine),
        signer=SnapshotSigner.ephemeral(),
        base_url="https://api.smithguard.io",
        clock=lambda: NOW,
        anonymous_quota_store=AnonymousQuotaStore(),
        anonymous_quota_secret=b"synthetic-public-quota-secret!!!",
    )
    coord = {"ecosystem": "go", "name": "example.com/overlimit", "version": "0.9.0"}
    with TestClient(app, base_url="https://api.smithguard.io", client=("8.8.8.8", 50000)) as client:
        rest = client.post(summary_contract.REST_PATH, json=coord)
        assert rest.status_code == 503
        assert rest.json()["error"]["code"] == "summary_limit_exceeded"
        mcp = client.post(
            summary_contract.MCP_PATH,
            headers={
                "Accept": "application/json, text/event-stream",
                "MCP-Protocol-Version": "2025-11-25",
            },
            json={
                "jsonrpc": "2.0",
                "id": 1,
                "method": "tools/call",
                "params": {"name": summary_contract.TOOL_NAME, "arguments": coord},
            },
        )
        assert mcp.status_code == 200
        result = mcp.json()["result"]
        assert result["isError"] is True
        assert result["structuredContent"]["error"]["code"] == "summary_limit_exceeded"


def test_verifier_accepts_warning_shortened_valid_until_and_enforces_bounds(database):
    from copy import deepcopy
    from datetime import UTC, datetime, timedelta

    from sqlalchemy.orm import Session, sessionmaker

    from smithguard import api
    from smithguard.anonymous_quota import AnonymousQuotaStore
    from smithguard.feeds import SnapshotSigner
    from smithguard.identifiers import timestamp
    from smithguard.signals import (
        WARNING_LIFETIME,
        PreliminaryWarningDraft,
        create_preliminary_warning,
    )
    from tests.api_client import TestClient

    now = datetime.now(UTC).replace(microsecond=0)
    reviewed_at = now - WARNING_LIFETIME + timedelta(seconds=60)
    with Session(database.engine) as session, session.begin():
        create_preliminary_warning(
            session,
            draft=PreliminaryWarningDraft(
                title="Synthetic warning shortens valid_until in verifier check",
                claim="An active warning expires before the default 15-minute summary window.",
                affected_artifacts=("npm:verifier-warn-pkg@1.0.0",),
                source_urls=("https://example.net/verifier-warn",),
                evidence_class="web_only",
                independent_source_clusters=1,
                observed_at=reviewed_at,
                reviewer_id="reviewer:api-test",
            ),
            reviewed_at=reviewed_at,
        )
    app = api.create_public_beta_app(
        session_factory=sessionmaker(database.engine),
        signer=SnapshotSigner.ephemeral(),
        base_url="https://api.smithguard.io",
        clock=lambda: now,
        anonymous_quota_store=AnonymousQuotaStore(),
        anonymous_quota_secret=b"synthetic-public-quota-secret!!!",
    )
    coord = {"ecosystem": "npm", "name": "verifier-warn-pkg", "version": "1.0.0"}
    with TestClient(app, base_url="https://api.smithguard.io", client=("8.8.8.8", 50000)) as client:
        resp = client.post(summary_contract.REST_PATH, json=coord)
        assert resp.status_code == 200, resp.text
        doc = resp.json()

    assert doc["omissions"]["preliminary_warnings"] == 1
    verifier.validate_summary_document(doc, coord)

    # Extending past the known upper bound must still fail.
    extended = deepcopy(doc)
    extended["valid_until"] = timestamp(
        now + timedelta(seconds=summary_contract.MAX_AGE_SECONDS + 120)
    )
    with pytest.raises(verifier.Refusal, match="summary_expiry_changed"):
        verifier.validate_summary_document(extended, coord)

    # Without an omitted preliminary warning, an unexplained earlier cutoff must fail.
    unexplained = deepcopy(doc)
    unexplained["omissions"]["preliminary_warnings"] = 0
    with pytest.raises(verifier.Refusal, match="summary_expiry_changed"):
        verifier.validate_summary_document(unexplained, coord)
