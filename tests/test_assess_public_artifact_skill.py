"""Packaging and schema-2.5.0 contract parity checks for assess-public-artifact skill."""

from __future__ import annotations

import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SKILL_DIR = ROOT / "skills" / "assess-public-artifact"


def test_assess_public_artifact_skill_files_and_schema_250_parity() -> None:
    expected_files = {
        "SKILL.md",
        "LICENSE.txt",
        "references/install.md",
        "references/results.md",
        "references/dependency-workflows.md",
        "references/project-policy.md",
    }
    actual_files = {
        p.relative_to(SKILL_DIR).as_posix() for p in SKILL_DIR.rglob("*") if p.is_file()
    }
    assert actual_files == expected_files

    skill_md = (SKILL_DIR / "SKILL.md").read_text(encoding="utf-8")
    install_md = (SKILL_DIR / "references" / "install.md").read_text(encoding="utf-8")
    results_md = (SKILL_DIR / "references" / "results.md").read_text(encoding="utf-8")
    license_txt = (SKILL_DIR / "LICENSE.txt").read_text(encoding="utf-8")
    readme_md = (ROOT / "README.md").read_text(encoding="utf-8")
    agent_skill_md = (ROOT / "docs" / "agent-skill.md").read_text(encoding="utf-8")
    operating_guide_md = (ROOT / "docs" / "operating-guide.md").read_text(encoding="utf-8")

    assert "name: assess-public-artifact" in skill_md
    assert 'version: "0.4.1"' in skill_md
    assert "Apache License" in license_txt
    assert "Package version: 0.4.1." in install_md
    assert "its version is 0.4.1" in install_md
    assert (
        "| Antigravity (`agy`) | `.agents/skills/assess-public-artifact/` | "
        "`~/.gemini/config/skills/assess-public-artifact/` | `/assess-public-artifact` |"
        in install_md
    )
    assert "https://antigravity.google/docs/skills" in install_md
    assert "Version 0.4.1" in readme_md
    assert "# SmithGuard agent skill 0.4.1" in agent_skill_md

    openapi = json.loads(
        (
            ROOT / "src" / "smithguard" / "generated_artifacts" / "openapi-public-beta.json"
        ).read_text(encoding="utf-8")
    )
    schemas = openapi["components"]["schemas"]
    assert (
        "2.5.0" in schemas["PublicArtifactAssessmentHeader"]["properties"]["schema_version"]["enum"]
    )

    # Verify the generated 2.5.0 conditional contract rules (not just field names).
    conditional_250 = [
        clause
        for clause in schemas["PublicArtifactAssessment"]["allOf"]
        if isinstance(clause, dict)
        and clause.get("if", {}).get("properties", {}).get("schema_version") == {"const": "2.5.0"}
    ]
    assert len(conditional_250) == 1
    then_props = conditional_250[0]["then"]["properties"]

    report_items = then_props["incidents"]["items"]["properties"]["source_reports"]["items"]
    assert "source_state_status" in report_items["required"]
    assert report_items["properties"]["source_state_status"]["enum"] == [
        "current",
        "historical_unresolved",
    ]
    assert None not in report_items["properties"]["source_state_status"]["enum"]

    assert "unresolved_record_count" in then_props["source_freshness"]["items"]["required"]
    freshness_count = schemas["PublicSourceFreshness"]["properties"]["unresolved_record_count"]
    assert freshness_count == {"minimum": 0, "type": ["integer", "null"]}

    # Service-wide get_coverage exposes optional source_lanes[].unresolved_record_count.
    assert "source_lanes" in schemas["SourceCoverageReport"]["properties"]
    coverage_lane = schemas["SourceCoverageLane"]
    assert coverage_lane["properties"]["unresolved_record_count"] == {
        "minimum": 0,
        "type": ["integer", "null"],
    }
    assert "unresolved_record_count" not in coverage_lane["required"]

    for doc in (skill_md, results_md):
        normalized = " ".join(doc.split())
        assert "2.5.0" in normalized
        assert "incidents[].source_reports[]" in normalized
        assert "source_state_status" in normalized
        assert "historical_unresolved" in normalized
        assert "nonempty `source_freshness[]`" in normalized
        assert "`unresolved_record_count: 0`" in normalized
        assert "candidate returns `not_affected`" in normalized
        assert "source_lanes[].unresolved_record_count" in normalized
        assert "empty candidate `incidents` list" in normalized
        assert "Go Vulnerability Database" in normalized
        assert "RustSec Advisory Database" in normalized

    assert "smithguard-client 0.1.3" in operating_guide_md
    assert "clients 0.1.1 through 0.1.3" in operating_guide_md
    assert "start a fresh run without `--resume`" in operating_guide_md
    assert "nonempty `source_freshness[]`" in operating_guide_md
    assert "candidate (`not_affected`)" in operating_guide_md
    assert (
        "does not claim that a hosted release emitting\n2.5 has been activated"
        not in operating_guide_md
    )
