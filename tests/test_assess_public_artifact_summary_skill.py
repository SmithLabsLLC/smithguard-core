"""Packaging and schema-2.5.0 / summary-1.1.0 parity checks for assess-public-artifact-summary."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / "skills" / "assess-public-artifact-summary"


def test_assess_public_artifact_summary_skill_files_and_contract_parity() -> None:
    expected_files = {
        "SKILL.md",
        "LICENSE.txt",
        "references/install.md",
    }
    actual_files = {
        p.relative_to(SKILL_DIR).as_posix() for p in SKILL_DIR.rglob("*") if p.is_file()
    }
    assert actual_files == expected_files

    skill_md = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
    install_md = (SKILL_DIR / "references" / "install.md").read_text(encoding="utf-8")
    license_txt = (SKILL_DIR / "LICENSE.txt").read_text(encoding="utf-8")
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    product_doc = (ROOT / "docs" / "product" / "assessment-summary.md").read_text(encoding="utf-8")

    assert "name: assess-public-artifact-summary" in skill_md
    assert 'version: "0.3.0"' in skill_md
    assert "Apache License" in license_txt
    assert "Package version: 0.3.0 (Apache-2.0)." in install_md
    assert "version is `0.3.0`" in install_md
    assert "summary-skill-v0.3.0" in install_md
    assert (
        "| Antigravity (`agy`) | `.agents/skills/assess-public-artifact-summary/` | "
        "`~/.gemini/config/skills/assess-public-artifact-summary/` | "
        "`/assess-public-artifact-summary` |" in install_md
    )
    assert "https://antigravity.google/docs/skills" in install_md
    assert "https://agentskills.io/specification" in install_md
    assert "Version 0.3.0" in readme_md
    assert "Version 0.3.0" in product_doc

    openapi = json.loads(
        (ROOT / "src" / "smithguard" / "generated_artifacts" / "openapi-summary.json").read_text(
            encoding="utf-8"
        )
    )
    schemas = openapi["components"]["schemas"]
    summary = schemas["PublicArtifactSummary"]["properties"]
    summary_error = schemas["PublicArtifactSummaryError"]["properties"]

    assert summary["summary_schema_version"]["enum"] == ["1.0.0", "1.1.0"]
    assert summary["projection_version"]["enum"] == ["1.0.0", "1.1.0"]
    assert summary["check_state"]["enum"] == ["completed", "partial"]
    assert summary_error["check_state"]["const"] == "incomplete"
    assert summary["assessment"]["properties"]["schema_version"]["enum"] == ["2.4.0", "2.5.0"]
    assert "unresolved_record_count" in summary["source_freshness"]["items"]["required"]
    assert summary["source_freshness"]["items"]["properties"]["unresolved_record_count"] == {
        "maximum": 1000000,
        "minimum": 0,
        "type": ["integer", "null"],
    }
    assert "summary_limit_exceeded" in summary_error["error"]["properties"]["code"]["enum"]
    for omission_field in ("fix_evidence", "range_bound_evidence", "source_fixed_versions"):
        assert omission_field in summary["omissions"]["properties"]
    assert "fix_evidence_incomplete" in summary["incidents"]["items"]["properties"]

    # Verify OpenAPI version-pair and source-attribution conditional rules exist in schema.
    summary_all_of = schemas["PublicArtifactSummary"].get("allOf", [])
    assert len(summary_all_of) == 1
    version_rule = summary_all_of[0]
    attributed_sources = version_rule["if"]["properties"]["incidents"]["contains"]["properties"][
        "source_reports"
    ]["contains"]["properties"]["source_id"]["enum"]
    assert set(attributed_sources) == {
        "gbsec:source:go-vulnerability-database",
        "gbsec:source:openssf-malicious-packages",
        "gbsec:source:rustsec-advisory-database",
    }
    assert version_rule["then"]["properties"] == {
        "projection_version": {"const": "1.1.0"},
        "summary_schema_version": {"const": "1.1.0"},
    }
    assert version_rule["else"]["properties"] == {
        "projection_version": {"const": "1.0.0"},
        "summary_schema_version": {"const": "1.0.0"},
    }
    # Also verify per-row mandatory source_attribution rules cover all three credited sources.
    source_report_all_of = summary["incidents"]["items"]["properties"]["source_reports"][
        "items"
    ].get("allOf", [])
    mandatory_attribution_sources = {
        c["if"]["properties"]["source_id"]["const"]
        for c in source_report_all_of
        if isinstance(c, dict)
        and "source_attribution" in c.get("then", {}).get("required", [])
        and isinstance(c.get("if", {}).get("properties", {}).get("source_id", {}).get("const"), str)
    }
    assert mandatory_attribution_sources == {
        "gbsec:source:go-vulnerability-database",
        "gbsec:source:openssf-malicious-packages",
        "gbsec:source:rustsec-advisory-database",
    }

    normalized = " ".join(skill_md.split())
    for required_phrase in (
        "https://api.smithguard.io/mcp/summaries",
        "assess_public_artifact_summary",
        "`summary_schema_version`",
        "`projection_version`",
        "`1.0.0`",
        "`1.1.0`",
        "`assessment.schema_version` (`2.4.0` or `2.5.0`)",
        "mismatched version pair",
        "missing required source credit",
        "`PublicArtifactSummaryError` (`check_state: incomplete`)",
        "`summary_limit_exceeded`",
        (
            "OpenSSF Malicious Packages, Go Vulnerability Database, "
            "or RustSec Advisory Database credit"
        ),
        "`check_state` (`completed` versus `partial`)",
        "`source_freshness[].unresolved_record_count`",
        "`historical_unresolved`",
        "`source_state_status`",
        "empty arrays (`[]`)",
        (
            "Go Vulnerability Database and RustSec Advisory Database snapshot lanes "
            "use `unresolved_record_count: null` by design, so `null` alone does not "
            "suppress their fix or range evidence"
        ),
        "returned arrays, `fix_evidence_incomplete`, and omission counts",
        "`fix_evidence_incomplete: true`",
        "`check_state: partial`",
        "30-hour freshness deadline",
        "active preliminary warning's `expires_at`",
        "`omissions.preliminary_warnings`",
        "returned `valid_until` as the report's freshness cutoff",
        "`report_origin: hosted_projection`",
        "`client_signature_verified: false`",
        "`action_authorized: false`",
    ):
        assert required_phrase in normalized, f"missing phrase in SKILL.md: {required_phrase}"
    assert "active preliminary warning's `expires_at`" in " ".join(product_doc.split())
