import copy
import json
from dataclasses import replace
from pathlib import Path

import pytest

from smithguard_client.discovery import artifact, discover
from smithguard_client.run import run
from smithguard_client.storage import PrivateDirectory
from smithguard_client.transport import ReadFailure
from smithguard_client.verification import Verification, canonical


def make_preview(tmp_path):
    for n, v in [("shared", "1.0"), ("other", "2.0"), ("private-canary", "1.0")]:
        root = tmp_path / f"{n}-{v}.dist-info"
        root.mkdir()
        (root / "METADATA").write_text(f"Name: {n}\nVersion: {v}\n")
    duplicate = tmp_path / "dup"
    duplicate.mkdir()
    root = duplicate / "shared-1.0.dist-info"
    root.mkdir()
    (root / "METADATA").write_text("Name: shared\nVersion: 1.0\n")
    return discover(
        [str(tmp_path), str(duplicate)],
        approved_public=[artifact("shared", "1.0"), artifact("other", "2.0")],
    )


def verified(coord, status="verified", at=None):
    from datetime import UTC, datetime

    body = json.loads(Path(__file__).with_name("assessment-example.json").read_text())
    body["artifact"] = coord
    at = at or datetime.now(UTC)
    return Verification(
        status,
        "signature_verified",
        True,
        "active",
        True,
        True,
        canonical(body),
        verified_at=at,
        key_fetched_at=at,
        response_at=at,
    )


class Reader:
    def __init__(self, failure=None):
        self.calls = []
        self.failure = failure

    def assess(self, coord):
        self.calls.append(coord)
        if self.failure:
            raise self.failure
        return verified(coord)


def test_dedup_keeps_all_installations_and_preserves_preview(tmp_path):
    preview = make_preview(tmp_path)
    before = canonical(preview)
    reader = Reader()
    report, state = run(preview, preview["approval_sha256"], reader=reader)
    assert len(reader.calls) == 2
    assert report["counts"]["installations"] == 4
    assert report["counts"]["approved_coordinates"] == 2
    assert report["counts"]["installation_statuses"] == {
        "completed": 3,
        "skipped": 1,
        "unchecked": 0,
        "failed": 0,
        "not_run": 0,
    }
    assert canonical(preview) == before
    assert b"private-canary" not in canonical(reader.calls)
    assert b"incidents" not in canonical(state) and b"signature" not in canonical(state)


def test_resume_rechecks_and_does_not_load_old_answers(tmp_path):
    preview = make_preview(tmp_path)
    report, state = run(preview, preview["approval_sha256"], reader=Reader())
    reader = Reader()
    states = []
    new, newstate = run(
        preview,
        preview["approval_sha256"],
        reader=reader,
        resume=state,
        checkpoint=lambda x: states.append(copy.deepcopy(x)),
    )
    assert len(reader.calls) == 2
    assert all(x["status"] == "stale" for x in states[0]["coordinates"].values())
    assert newstate["previous_run_id"] == state["run_id"]
    changed = {**state, "policy_version": "old"}
    with pytest.raises(ValueError):
        run(preview, preview["approval_sha256"], reader=Reader(), resume=changed)


def test_rate_stop_accounts_remaining_and_duplicates(tmp_path):
    preview = make_preview(tmp_path)
    reader = Reader(ReadFailure("quota_or_rate_limit", True))
    report, state = run(preview, preview["approval_sha256"], reader=reader)
    assert len(reader.calls) == 1 and not report["run_complete"]
    assert {x["status"] for x in state["coordinates"].values()} == {"failed", "not_run"}
    assert sum(report["counts"]["installation_statuses"].values()) == 4


def test_invalid_answer_not_included_as_trusted_evidence(tmp_path):
    preview = make_preview(tmp_path)
    reader = Reader()
    reader.assess = lambda coord: Verification(
        "invalid", "signature_mismatch", False, "active", True, True, b"bad"
    )
    report, state = run(preview, preview["approval_sha256"], reader=reader)
    assert all("assessment" not in row for row in report["coordinate_results"].values())
    assert not report["run_complete"]


def test_bad_facts_rejected_before_network(tmp_path):
    preview = make_preview(tmp_path)
    reader = Reader()
    with pytest.raises(ValueError):
        run(preview, preview["approval_sha256"], reader=reader, local_facts={"missing": {}})
    assert not reader.calls


def test_private_output_refuses_links_replacement_and_public_directory(tmp_path):
    output = tmp_path / "output"
    with PrivateDirectory(str(output), create=True) as target:
        target.write_json("preview.json", {"private": "local"})
        assert (output / "preview.json").stat().st_mode & 0o777 == 0o600
        with pytest.raises(FileExistsError):
            target.write_json("preview.json", {})
        (output / "linked.json").symlink_to(output / "preview.json")
        with pytest.raises((OSError, ValueError)):
            target.read_json("linked.json")
        sha = target.replace_own_json("state.json", {"run_id": "a"}, previous_sha256=None)
        sha = target.replace_own_json("state.json", {"run_id": "b"}, previous_sha256=sha)
        assert target.read_json("state.json")["run_id"] == "b"
        (output / "state.json").write_text("changed")
        with pytest.raises(ValueError):
            target.replace_own_json("state.json", {}, previous_sha256=sha)
    output.chmod(0o755)
    with pytest.raises(ValueError):
        PrivateDirectory(str(output))


def test_report_html_and_text_escape_private_and_source_text(tmp_path):
    from smithguard_client.report import html_report, text_report

    preview = make_preview(tmp_path)
    report, _ = run(preview, preview["approval_sha256"], reader=Reader())
    report["installations"][0]["scope"] = "<script>alert(1)</script>\x1b[2J"
    report["coordinate_results"][next(iter(report["coordinate_results"]))]["assessment"][
        "incidents"
    ][0]["title"] = '<img src="https://leak.invalid">'
    page = html_report(report)
    assert b"<script>" not in page and b"<img " not in page
    assert b"default-src" in page and b"connect-src" not in page  # default none denies network
    assert b"\x1b" not in text_report(report)
    assert b"&lt;img" in page and b"coordinate-" in page and b"incident-" in page


def test_cli_preview_never_requests_and_run_refuses_changed_metadata(tmp_path, monkeypatch):
    import smithguard_client.cli as cli
    from smithguard_client.cli import main
    from smithguard_client.verification import strict_json

    scope = tmp_path / "site"
    scope.mkdir()
    root = scope / "shared.dist-info"
    root.mkdir()
    (root / "METADATA").write_text("Name: shared\nVersion: 1.0\n")
    output = tmp_path / "private"
    monkeypatch.setattr(
        cli, "PublicReader", lambda **kw: pytest.fail("network reader must not be created")
    )
    assert (
        main(["preview", "--scope", str(scope), "--public", "shared==1.0", "--output", str(output)])
        == 0
    )
    preview = strict_json((output / "preview.json").read_bytes())
    (root / "METADATA").write_text("Name: shared\nVersion: 2.0\n")
    assert main(["run", "--directory", str(output), "--approve", preview["approval_sha256"]]) == 2


def test_large_answer_compacts_and_continues_every_coordinate(tmp_path, monkeypatch):
    import importlib

    module = importlib.import_module("smithguard_client.run")
    monkeypatch.setattr(module, "ITEM_BUDGET", 1)
    preview = make_preview(tmp_path)
    report, state = run(preview, preview["approval_sha256"], reader=Reader())
    assert len(report["coordinate_results"]) == 2
    assert sum(report["counts"]["installation_statuses"].values()) == 4
    assert report["run_complete"] and not report["evidence_complete"]
    assert {r["status"] for r in state["coordinates"].values()} == {"completed"}
    assert all(r["assessment"]["evidence_truncated"] for r in report["coordinate_results"].values())
    assert report["counts"]["unique_incidents"] > 0
    assert report["counts"]["unique_source_reports"] > 0
    from smithguard_client.report import html_report, text_report

    assert b"Evidence truncated" in html_report(report)
    assert b"Evidence truncated" in text_report(report)


def test_small_output_budget_refuses_before_network(tmp_path, monkeypatch):
    import importlib

    module = importlib.import_module("smithguard_client.run")
    monkeypatch.setattr(module, "REPORT_BUDGET", 100)
    preview = make_preview(tmp_path)
    reader = Reader()
    with pytest.raises(ValueError, match="output budget"):
        run(preview, preview["approval_sha256"], reader=reader)
    assert reader.calls == []


def test_condition_annotation_budget_is_visible_without_losing_version_finding(
    tmp_path, monkeypatch
):
    import importlib
    from datetime import UTC, datetime

    module = importlib.import_module("smithguard_client.run")
    monkeypatch.setattr(module, "ANNOTATION_BUDGET", 1)
    preview = make_preview(tmp_path)
    item = next(x for x in preview["installations"] if x["coordinate"]["name"] == "shared")
    facts = {
        item["installation_id"]: {
            "target": "Synthetic target",
            "observed_at": datetime.now(UTC).isoformat(),
            "evidence": "Synthetic explicit facts",
            "values": {"os": "linux"},
        }
    }
    report, state = run(preview, preview["approval_sha256"], reader=Reader(), local_facts=facts)
    assert report["run_complete"] and not report["interpretation_complete"]
    affected = next(
        x for x in report["installations"] if x["installation_id"] == item["installation_id"]
    )
    assert affected["local_applicability_status"] == "incomplete_output_budget"
    assert affected["local_applicability_omitted"] > 0
    assert report["counts"]["unique_incidents"] > 0
    assert all(r["assessment"]["incidents"] for r in report["coordinate_results"].values())


def test_local_facts_have_an_aggregate_bound():
    from smithguard_client.run import validate_facts

    facts = {
        str(i): {
            "target": "x" * 2000,
            "observed_at": "2026-10-26T00:00:00Z",
            "evidence": "x" * 2000,
            "values": {},
        }
        for i in range(300)
    }
    with pytest.raises(ValueError, match="aggregate"):
        validate_facts(facts, set(facts))


def test_readable_report_overflow_keeps_json_and_complete_counts(tmp_path, monkeypatch):
    import smithguard_client.report as rendering

    preview = make_preview(tmp_path)
    report, _ = run(preview, preview["approval_sha256"], reader=Reader())
    # Escaping repeats source text in multiple views; the HTML cap is independent
    # of the retained JSON budget and must never discard the underlying evidence.
    for row in report["coordinate_results"].values():
        for incident in row["assessment"]["incidents"]:
            incident["title"] = "<malicious>&" * 1000
    before = canonical(report)
    monkeypatch.setattr(rendering, "MAX_RENDER_BYTES", 16000)
    page = rendering.html_report(report)
    assert len(page) <= 16000 and b"HTML detail is limited" in page
    assert b"<strong>4</strong> installations" in page
    assert b"<malicious>" not in page and page.endswith(b"</body></html>")
    assert canonical(report) == before
    text = rendering.text_report(report)
    assert len(text) <= 16000 and b"Text index truncated" in text
    assert b"4 installations" in text
    assert canonical(report) == before


def test_html_oversized_local_labels_fall_back_to_explicit_summary(tmp_path, monkeypatch):
    import smithguard_client.report as rendering

    preview = make_preview(tmp_path)
    report, _ = run(preview, preview["approval_sha256"], reader=Reader())
    for item in report["installations"]:
        if item["coordinate"] is None:
            item["metadata_directory"] = "<private>" * 10000
    # Force a valid local-only entry to exercise the large-label path.
    report["installations"][0]["coordinate"] = None
    report["installations"][0]["metadata_directory"] = "<private>" * 10000
    before = canonical(report)
    monkeypatch.setattr(rendering, "MAX_RENDER_BYTES", 16000)
    page = rendering.html_report(report)
    assert len(page) <= 16000 and b"HTML index omitted" in page
    assert b"Complete counts" in page and b"installations&quot;: 4" in page
    # GPT review round 9: the smallest form keeps the expiry and completion status.
    assert b"Evidence complete: " in page and b"Answers expired before export" in page
    assert b"Checks complete: " in page
    assert b"<private>" not in page and page.endswith(b"</body></html>")
    assert canonical(report) == before


@pytest.mark.parametrize("url", ["javascript:alert(1)", "https://me:secret@x.test", "https://["])
def test_report_refuses_unsafe_source_links(tmp_path, url):
    from smithguard_client.report import html_report

    preview = make_preview(tmp_path)
    report, _ = run(preview, preview["approval_sha256"], reader=Reader())
    for row in report["coordinate_results"].values():
        for incident in row["assessment"]["incidents"]:
            for source in incident["source_reports"]:
                source["source_context"] = {"source_url": url}
    page = html_report(report)
    assert b"Open the original source" not in page


@pytest.mark.parametrize(
    "state,message",
    [
        ("current", b"Other records from this source remain unresolved"),
        ("historical_unresolved", b"This record is historical and unresolved"),
    ],
)
def test_html_qualifies_fixes_next_to_source(tmp_path, state, message):
    from smithguard_client.report import html_report

    preview = make_preview(tmp_path)
    report, _ = run(preview, preview["approval_sha256"], reader=Reader())
    for row in report["coordinate_results"].values():
        assessment = row["assessment"]
        for incident in assessment["incidents"]:
            for source in incident["source_reports"]:
                source["source_state_status"] = state
                assessment["source_freshness"] = [
                    {"source_id": source["source_id"], "unresolved_record_count": 1}
                ]
    page = html_report(report)
    assert message in page
    assert (
        message
        in page.split(b"Explicit source fixes across branches: ", 1)[1].split(
            b"Complete source and branch evidence", 1
        )[0]
    )


@pytest.mark.parametrize("schema", ["2.1.0", "2.2.0", "2.3.0"])
def test_pre24_null_fields_render_and_never_qualify_candidate(tmp_path, schema):
    from importlib.resources import files

    from jsonschema import Draft202012Validator, FormatChecker

    from smithguard_client.interpretation import candidate_decision
    from smithguard_client.report import html_report, text_report

    preview = make_preview(tmp_path)
    values = []

    def legacy(coord):
        body = verified(coord).document
        body["schema_version"] = schema
        body["registry_project_context"] = None
        body["reason_codes"] = None
        for incident in body["incidents"]:
            for source in incident["source_reports"]:
                source["source_fixed_versions"] = None
                source["fix_evidence_incomplete"] = None
        # Exercise real schema compatibility rather than an invented projection.
        schema_doc = json.loads(
            files("smithguard_client.schemas").joinpath("assessment.json").read_text()
        )
        Draft202012Validator(schema_doc, format_checker=FormatChecker()).validate(body)
        value = Verification(
            "verified", "signature_verified", True, "active", True, True, canonical(body)
        )
        values.append(value)
        return value

    reader = Reader()
    reader.assess = legacy
    report, _ = run(preview, preview["approval_sha256"], reader=reader)
    assert b"Fix evidence is incomplete" in html_report(report)
    assert text_report(report)
    decision = candidate_decision(
        values[0],
        values[1],
        compatibility="reviewed_supported",
        installed_identity="independently_verified",
    )
    assert decision["outcome"] == "no_verified_recommendation"
    assert "verification_or_freshness_unqualified" in decision["reasons"]


def test_unverified_answers_separate_counts_and_labels(tmp_path):
    from smithguard_client.report import html_report, text_report

    preview = make_preview(tmp_path)
    reader = Reader()
    reader.assess = lambda coord: Verification(
        "unchecked", "key_unavailable", False, None, False, True, verified(coord).original
    )
    report, _ = run(preview, preview["approval_sha256"], reader=reader)
    assert report["counts"]["unique_incidents"] == 0
    assert report["counts"]["unique_source_reports"] == 0
    assert report["counts"]["unverified_unique_incidents"] > 0
    assert b"Unverified answer; not decision evidence" in html_report(report)
    assert b"Unverified answer; not decision evidence" in text_report(report)
    assert b"Verified current version evidence" not in html_report(report)


def test_stale_supplied_facts_visible_in_both_reports(tmp_path):
    from smithguard_client.report import html_report, text_report

    preview = make_preview(tmp_path)
    item = next(x for x in preview["installations"] if x["coordinate"])
    facts = {
        item["installation_id"]: {
            "target": "synthetic",
            "observed_at": "2020-01-01T00:00:00Z",
            "evidence": "explicit synthetic",
            "values": {"os": "linux"},
        }
    }
    report, _ = run(preview, preview["approval_sha256"], reader=Reader(), local_facts=facts)
    assert b"facts_supplied_stale_not_evaluated" in html_report(report)
    assert b"facts_supplied_stale_not_evaluated" in text_report(report)


def test_failed_private_write_removes_partial_file(tmp_path, monkeypatch):
    import os

    with PrivateDirectory(str(tmp_path / "out"), create=True) as output:
        monkeypatch.setattr(
            os, "fsync", lambda fd: (_ for _ in ()).throw(OSError("synthetic disk failure"))
        )
        with pytest.raises(OSError):
            output.write("partial.txt", b"sensitive synthetic data")
        assert not (tmp_path / "out" / "partial.txt").exists()


def test_aggregate_budget_still_accounts_remaining_coordinates(tmp_path, monkeypatch):
    import importlib

    module = importlib.import_module("smithguard_client.run")
    monkeypatch.setattr(module, "REPORT_BUDGET", module.ANNOTATION_BUDGET + 65536 + 32000)
    preview = make_preview(tmp_path)
    reader = Reader()

    def large(coord):
        reader.calls.append(coord)
        body = verified(coord).document
        incident = body["incidents"][0]
        body["incidents"] = []
        for index in range(30):
            row = copy.deepcopy(incident)
            row["incident_id"] += str(index)
            row["title"] = "Synthetic large title " * 90
            body["incidents"].append(row)
        return Verification(
            "verified", "signature_verified", True, "active", True, True, canonical(body)
        )

    reader.assess = large
    report, state = run(preview, preview["approval_sha256"], reader=reader)
    assert len(reader.calls) == 1
    assert {x["status"] for x in state["coordinates"].values()} == {"failed", "not_run"}
    assert sum(report["counts"]["installation_statuses"].values()) == 4
    assert not report["run_complete"]


@pytest.mark.parametrize("kind", ["skipped", "failed", "expired", "no_sources"])
def test_every_supplied_unevaluated_fact_set_is_counted(tmp_path, monkeypatch, kind):
    import importlib
    from datetime import UTC, datetime

    from smithguard_client.report import html_report, text_report

    module = importlib.import_module("smithguard_client.run")
    preview = make_preview(tmp_path)
    item = next(
        x
        for x in preview["installations"]
        if (x["status"] != "eligible_for_preview") == (kind == "skipped")
    )
    facts = {
        item["installation_id"]: {
            "target": "fixture",
            "observed_at": datetime.now(UTC).isoformat(),
            "evidence": "explicit",
            "values": {"os": "linux"},
        }
    }
    reader = Reader(ReadFailure("synthetic_failure") if kind == "failed" else None)
    if kind == "expired":
        current = iter([True, False, False])
        monkeypatch.setattr(module, "facts_current", lambda supplied, now: next(current))
    if kind == "no_sources":

        def no_sources(coord):
            value = verified(coord)
            body = value.document
            body["incidents"] = []
            return Verification(
                "verified", "signature_verified", True, "active", True, True, canonical(body)
            )

        reader.assess = no_sources
    report, _ = run(preview, preview["approval_sha256"], reader=reader, local_facts=facts)
    assert not report["interpretation_complete"]
    assert report["counts"]["supplied_facts_not_fully_evaluated"] == 1
    assert b"Supplied fact sets not fully evaluated: 1" in text_report(report)
    assert b"Supplied fact sets not fully evaluated: 1" in html_report(report)


def test_compact_projection_retains_warning_and_coverage_limits(tmp_path, monkeypatch):
    import importlib

    module = importlib.import_module("smithguard_client.run")
    monkeypatch.setattr(module, "ITEM_BUDGET", 1)
    preview = make_preview(tmp_path)
    reader = Reader()

    def warned(coord):
        body = verified(coord).document
        body.update(
            result="not_affected",
            preliminary_warnings=[{"warning_id": "gbsec:warning:synthetic"}],
            preliminary_warnings_truncated=True,
        )
        return Verification(
            "verified", "signature_verified", True, "active", True, True, canonical(body)
        )

    reader.assess = warned
    report, _ = run(preview, preview["approval_sha256"], reader=reader)
    for row in report["coordinate_results"].values():
        compact = row["assessment"]
        assert compact["preliminary_warning_count"] == 1
        assert compact["preliminary_warning_ids"] == ["gbsec:warning:synthetic"]
        assert compact["preliminary_warnings_truncated"]
        assert compact["coverage_result"] == "supported"
        assert compact["registry_state"] == "removed"
        assert compact["unknown_count"] == 1
    from smithguard_client.report import html_report, text_report

    assert b"Preliminary warnings: 1" in html_report(report)
    assert b'"preliminary_warning_count": 1' in text_report(report)


def test_unfresh_verified_response_has_visible_reason(tmp_path):
    from smithguard_client.report import html_report, text_report

    preview = make_preview(tmp_path)
    reader = Reader()
    reader.assess = lambda coord: Verification(
        "verified", "signature_verified", True, "active", True, False, verified(coord).original
    )
    report, state = run(preview, preview["approval_sha256"], reader=reader)
    assert not report["run_complete"]
    assert all(row["reason"] == "response_not_fresh" for row in state["coordinates"].values())
    assert b"response_not_fresh" in html_report(report)
    assert b"response_not_fresh" in text_report(report)


@pytest.mark.parametrize("kind", ["incidents", "warnings", "sources", "context", "fix_only"])
@pytest.mark.parametrize("compact", [False, True])
def test_service_omissions_remain_incomplete_in_full_and_compact_reports(
    tmp_path, monkeypatch, kind, compact
):
    import importlib
    from datetime import UTC, datetime

    from smithguard_client.report import html_report, text_report

    module = importlib.import_module("smithguard_client.run")
    if compact:
        monkeypatch.setattr(module, "ITEM_BUDGET", 1)
    preview = make_preview(tmp_path)
    selected = next(x for x in preview["installations"] if x["status"] == "eligible_for_preview")
    facts = {
        selected["installation_id"]: {
            "target": "synthetic",
            "observed_at": datetime.now(UTC).isoformat(),
            "evidence": "explicit fixture",
            "values": {"os": "linux"},
        }
    }
    reader = Reader()

    def limited(coord):
        body = verified(coord).document
        body["reason_codes"] = ["results_incomplete"]
        if kind == "incidents":
            body["incidents_truncated"] = True
        elif kind == "warnings":
            body["preliminary_warnings_truncated"] = True
        elif kind == "sources":
            body["incidents"][0]["source_reports_truncated"] = True
        elif kind == "context":
            body["incidents"][0]["source_reports"][0]["source_context_state"] = "omitted_budget"
        else:
            body["incidents"][0]["fix_evidence_incomplete"] = True
        now = datetime.now(UTC)
        return Verification(
            "verified",
            "signature_verified",
            True,
            "active",
            True,
            True,
            canonical(body),
            verified_at=now,
            key_fetched_at=now,
            response_at=now,
        )

    reader.assess = limited
    report, _ = run(preview, preview["approval_sha256"], reader=reader, local_facts=facts)
    incomplete = compact or kind != "fix_only"
    assert report["run_complete"]
    assert report["evidence_complete"] is not incomplete
    assert report["interpretation_complete"] is not incomplete
    assert report["counts"]["service_incomplete_answers"] == 2
    assert report["counts"]["service_truncated_answers"] == (0 if kind == "fix_only" else 2)
    assert report["counts"]["supplied_facts_not_fully_evaluated"] == int(incomplete)
    for render in (html_report, text_report):
        output = render(report)
        assert b"results_incomplete" in output
        assert b"Service incomplete answers: 2" in output
        if incomplete:
            assert b"Evidence complete: False" in output
            assert b"evidence_truncated_not_evaluated" in output


def test_conditions_are_not_derived_after_the_answer_expires_mid_run(tmp_path):
    """Audit SG22-09: two coordinates; the clock crosses 300 seconds before evaluation."""
    from datetime import UTC, datetime, timedelta

    preview = make_preview(tmp_path)
    start = datetime.now(UTC)
    facts = {
        item["installation_id"]: {
            "target": "Synthetic target",
            "observed_at": start.isoformat(),
            "evidence": "Synthetic explicit facts",
            "values": {"os": "linux"},
        }
        for item in preview["installations"]
        if item["coordinate"] is not None
    }

    def run_at(seconds):
        return run(
            preview,
            preview["approval_sha256"],
            reader=Reader(),
            local_facts=facts,
            clock=lambda: datetime.now(UTC) + timedelta(seconds=seconds),
        )

    fresh, _ = run_at(0)
    assert any(
        x.get("local_applicability_status") == "listed_conditions_evaluated"
        for x in fresh["installations"]
    )
    late, _ = run_at(301)
    statuses = {
        x.get("local_applicability_status") for x in late["installations"] if x["coordinate"]
    }
    assert "answer_expired_not_evaluated" in statuses
    assert "listed_conditions_evaluated" not in statuses
    assert not late["interpretation_complete"]
    # The historical signed answers stay visible.
    assert all(r["assessment"]["incidents"] for r in late["coordinate_results"].values())
    # Review finding: exports label them as signed history, not current evidence.
    from smithguard_client.report import html_report, text_report

    for output in (text_report(late), html_report(late)):
        assert b"Signed answer expired before export or local evaluation" in output
        assert b"Verified current version evidence" not in output
    assert fresh["counts"]["answers_expired_before_export_or_evaluation"] == 0
    assert fresh["counts"]["unique_incidents"] > 0
    assert late["counts"]["answers_expired_before_export_or_evaluation"] == len(
        late["coordinate_results"]
    )
    assert late["counts"]["unique_incidents"] == late["counts"]["unique_source_reports"] == 0
    fresh_text = text_report(fresh)
    assert b"Verified current version evidence (at answer time)" in fresh_text
    assert b"Signed answer expired before export or local evaluation" not in fresh_text


@pytest.mark.parametrize("compact", [False, True])
@pytest.mark.parametrize(
    "states,truncated",
    [
        (["active"], False),
        (["active", "expired"], True),
        (["expired"], False),
        ([], True),
        ([], False),
    ],
)
def test_active_warning_is_shown_beside_a_negative_result(
    tmp_path, monkeypatch, compact, states, truncated
):
    """Audit SG22-10: full, summary (compact), truncated, non-active and no-warning text
    and HTML; an active warning is shown beside the possibly_affected it causes."""
    import importlib
    from datetime import UTC, datetime

    from smithguard_client.report import html_report, text_report

    module = importlib.import_module("smithguard_client.run")
    if compact:
        monkeypatch.setattr(module, "ITEM_BUDGET", 1)
    preview = make_preview(tmp_path)
    reader = Reader()

    def warned(coord):
        body = verified(coord).document
        body.update(
            result="possibly_affected" if "active" in states else "not_affected",
            preliminary_warnings=[
                {"warning_id": f"gbsec:warning:synthetic-{n}", "state": state}
                for n, state in enumerate(states)
            ],
            preliminary_warnings_truncated=truncated,
        )
        now = datetime.now(UTC)
        return Verification(
            "verified",
            "signature_verified",
            True,
            "active",
            True,
            True,
            canonical(body),
            verified_at=now,
            key_fetched_at=now,
            response_at=now,
        )

    reader.assess = warned
    report, _ = run(preview, preview["approval_sha256"], reader=reader)
    text, html = text_report(report), html_report(report)
    result = b"possibly_affected" if "active" in states else b"not_affected"
    assert result in text and result in html
    if states:
        active = states.count("active")
        expected = f"Preliminary warnings: {active} active of {len(states)} listed".encode()
        assert expected in text and expected in html
        # Review finding: also beside each installation's result in HTML.
        assert html.count(expected) >= 2
        assert b"unconfirmed reports, not exact version evidence" in text
        assert (b"(more not listed)" in text) is truncated
    elif truncated:
        # GPT review round 13: no omitted entries exist in the JSON either.
        expected = b"Preliminary warnings: present but omitted by the service (total unknown)"
        assert expected in text and expected in html
        assert b"unconfirmed reports, not exact version evidence" in text
        assert b"not exact version evidence" in html
        assert b"see the JSON report" not in text.split(expected, 1)[1].split(b"\n", 1)[0]
    else:
        assert b"Preliminary warnings:" not in text.replace(b"Preliminary warnings: 0", b"")
        assert b"not exact version evidence" not in text
        assert b"not exact version evidence" not in html


def test_output_limit_never_separates_a_verdict_from_its_warning(tmp_path, monkeypatch):
    """GPT review round 17: the limit falling between the verdict and its warning drops
    both (the truncation notice appears instead), never the warning alone."""
    import importlib
    from datetime import UTC, datetime

    import smithguard_client.report as rendering

    preview = make_preview(tmp_path)
    reader = Reader()

    def warned(coord):
        body = verified(coord).document
        body.update(
            result="not_affected",
            preliminary_warnings=[{"warning_id": "gbsec:warning:synthetic-0", "state": "active"}],
            preliminary_warnings_truncated=False,
        )
        now = datetime.now(UTC)
        return Verification(
            "verified",
            "signature_verified",
            True,
            "active",
            True,
            True,
            canonical(body),
            verified_at=now,
            key_fetched_at=now,
            response_at=now,
        )

    reader.assess = warned
    importlib.import_module("smithguard_client.run")
    report, _ = run(preview, preview["approval_sha256"], reader=reader)
    full = rendering.text_report(report)
    verdict_end = full.index(b"not_affected")
    note_start = full.index(b"Preliminary warnings:", verdict_end)
    for cut in range(verdict_end, note_start + 40, 7):
        monkeypatch.setattr(rendering, "MAX_RENDER_BYTES", cut + 1024)
        text = rendering.text_report(report)
        lines = text.split(b"\n")
        for index, line in enumerate(lines):
            if b"not_affected" in line and b": " in line and b"Preliminary" not in line:
                assert index + 1 < len(lines) and lines[index + 1].startswith(
                    b"Preliminary warnings:"
                ), (cut, text[-300:])


def test_mixed_fresh_and_expired_answers_without_local_facts(tmp_path):
    """GPT review round 2: freshness is judged per coordinate at export even when no local
    facts were supplied, so an aged answer is history and leaves the current counts."""
    from datetime import UTC, datetime, timedelta

    from smithguard_client.report import html_report, text_report

    preview = make_preview(tmp_path)
    old = datetime.now(UTC) - timedelta(seconds=400)
    seen = []

    class Mixed(Reader):
        def assess(self, coord):
            seen.append(coord)
            return verified(coord, at=old if len(seen) == 1 else None)

    report, _ = run(preview, preview["approval_sha256"], reader=Mixed())
    assert len(report["expired_answer_coordinates"]) == 1
    # GPT review round 8: the saved JSON shows the expiry and incomplete evidence.
    (expired_id,) = report["expired_answer_coordinates"]
    exported = report["coordinate_results"][expired_id]["assessment"]
    assert exported["current_decision_eligible"] is False
    assert exported["eligible_at_receipt"] is True
    assert report["evidence_complete"] is False
    assert report["counts"]["answers_expired_before_export_or_evaluation"] == 1
    assert report["counts"]["unique_incidents"] > 0  # the fresh coordinate still counts
    for output in (text_report(report), html_report(report)):
        assert b"Signed answer expired before export or local evaluation" in output
        assert b"Verified current version evidence (at answer time)" in output


def test_active_warning_beside_an_original_not_affected_result(tmp_path):
    """GPT review round 2 (optional): the original not_affected response with an active,
    untruncated warning still shows the note in text and HTML."""
    from smithguard_client.report import html_report, text_report

    preview = make_preview(tmp_path)

    class Warned(Reader):
        def assess(self, coord):
            original = verified(coord)
            body = original.document
            body.update(
                result="not_affected",
                preliminary_warnings=[{"warning_id": "gbsec:warning:synthetic", "state": "active"}],
                preliminary_warnings_truncated=False,
            )
            return replace(original, original=canonical(body))

    report, _ = run(preview, preview["approval_sha256"], reader=Warned())
    for output in (text_report(report), html_report(report)):
        assert b"not_affected" in output
        assert b"Preliminary warnings: 1 active of 1 listed" in output


def test_key_expiring_between_source_reports_stops_condition_results(tmp_path):
    """GPT review round 3: the answer and key are rechecked before every condition result,
    and the export time is the moment the freshness decisions describe."""
    from copy import deepcopy
    from dataclasses import fields
    from datetime import UTC, datetime

    from smithguard_client.verification import Verification

    preview = make_preview(tmp_path)
    facts = {
        item["installation_id"]: {
            "target": "Synthetic target",
            "observed_at": datetime.now(UTC).isoformat(),
            "evidence": "Synthetic explicit facts",
            "values": {"os": "linux"},
        }
        for item in preview["installations"]
        if item["coordinate"] is not None
    }
    checks = []

    class Ageing(Verification):
        def eligible_at(self, now):
            checks.append(now)
            # Eligible for the installation check and the first source report only.
            return len(checks) <= 2 and super().eligible_at(now)

    class TwoSources(Reader):
        def assess(self, coord):
            base = verified(coord)
            body = base.document
            source = body["incidents"][0]["source_reports"][0]
            second = deepcopy(source)
            second["upstream_record_id"] = source["upstream_record_id"] + "-second"
            body["incidents"][0]["source_reports"].append(second)
            values = {f.name: getattr(base, f.name) for f in fields(base)}
            return Ageing(**{**values, "original": canonical(body)})

    report, _ = run(preview, preview["approval_sha256"], reader=TwoSources(), local_facts=facts)
    statuses = [item.get("local_applicability_status") for item in report["installations"]]
    assert "answer_expired_during_evaluation" in statuses
    partial = next(
        item
        for item in report["installations"]
        if item.get("local_applicability_status") == "answer_expired_during_evaluation"
    )
    assert len(partial["local_applicability"]) == 1
    assert partial["local_applicability_omitted"] == 1
    assert not report["interpretation_complete"]
    assert "listed_conditions_evaluated" not in statuses
    assert report["exported_at"] >= max(c.isoformat() for c in checks[:3]).replace("+00:00", "Z")


def test_older_compact_report_without_the_active_count_still_renders(tmp_path, monkeypatch):
    """GPT review round 5: a compact report saved before preliminary_active_warning_count."""
    import importlib

    from smithguard_client.report import html_report, text_report

    module = importlib.import_module("smithguard_client.run")
    monkeypatch.setattr(module, "ITEM_BUDGET", 1)
    preview = make_preview(tmp_path)
    report, _ = run(preview, preview["approval_sha256"], reader=Reader())
    for row in report["coordinate_results"].values():
        row["assessment"].pop("preliminary_active_warning_count", None)
    assert b"evidence" in text_report(report).lower()
    assert b"<html" in html_report(report)


@pytest.mark.parametrize("age", [299, 300, 301, -1])
def test_target_facts_rechecked_for_each_source(tmp_path, monkeypatch, age):
    import importlib
    from datetime import UTC, datetime, timedelta

    module = importlib.import_module("smithguard_client.run")
    preview = make_preview(tmp_path)
    focus = next(
        i["installation_id"]
        for i in preview["installations"]
        if i["coordinate"] in preview["coordinates"]
    )
    now = datetime.now(UTC)
    observed = now - timedelta(seconds=299)
    facts = {
        focus: dict(
            target="fixture",
            observed_at=observed.isoformat(),
            evidence="synthetic",
            values={"os": "linux"},
        )
    }

    class Two(Reader):
        def assess(self, coord):
            base = verified(coord, at=now)
            doc = base.document
            sources = doc["incidents"][0]["source_reports"]
            second = copy.deepcopy(sources[0])
            second["upstream_record_id"] += "-two"
            sources.append(second)
            return replace(base, original=canonical(doc))

    current = now
    evaluate = module.evaluate_conditions

    def advance(*args):
        nonlocal current
        current = observed + timedelta(seconds=age)
        return evaluate(*args)

    monkeypatch.setattr(module, "evaluate_conditions", advance)
    report, _ = run(
        preview, preview["approval_sha256"], reader=Two(), clock=lambda: current, local_facts=facts
    )
    item = next(i for i in report["installations"] if i["installation_id"] == focus)
    assert len(item["local_applicability"]) == (2 if age in {299, 300} else 1)
    assert item["local_facts_fresh_at_export"] is (age in {299, 300})
    assert item["local_applicability"][0]["evaluated_at"] == now.isoformat().replace("+00:00", "Z")
    if age == 301:
        assert item["local_applicability_status"] == "facts_expired_during_evaluation"
        assert item["local_applicability_omitted"] == 1
    assert report["interpretation_complete"] is (age in {299, 300})


def test_segmented_resume_rechecks_after_export_expiry(tmp_path):
    import hashlib
    from datetime import UTC, datetime, timedelta

    from smithguard_client.discovery import POLICY_VERSION
    from smithguard_client.progress import PAGE, Progress, read_progress

    at = datetime(2026, 12, 18, tzinfo=UTC)
    preview = dict(
        coordinates=[artifact(f"example-{i}", "1.0") for i in range(PAGE + 1)],
        policy_version=POLICY_VERSION,
        installations=[],
        scopes=[],
        relationships=[],
        gaps=[],
        discovery_complete=True,
    )
    preview["approval_sha256"] = hashlib.sha256(canonical(preview)).hexdigest()

    class FixedReader(Reader):
        def assess(self, coord):
            self.calls.append(coord)
            return verified(coord, at=at)

    resume = None
    with PrivateDirectory(str(tmp_path)) as d:
        for age in (301, 0):
            now = at + timedelta(seconds=age)
            reader = FixedReader()
            save = Progress(d)
            report, state = run(
                preview,
                preview["approval_sha256"],
                reader=reader,
                resume=resume,
                checkpoint=save,
                clock=lambda instant=now: instant,
            )
            assert len(reader.calls) == PAGE + 1
            assert len(report["expired_answer_coordinates"]) == (PAGE + 1 if age else 0)
            assert report["evidence_complete"] is (age == 0)
            resume = read_progress(d, save.filename)
            assert resume["coordinates"] == state["coordinates"]
