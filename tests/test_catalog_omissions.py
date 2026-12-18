import pytest
from sqlalchemy.orm import Session

from smithguard.advisory_catalog import append_github_advisory
from smithguard.bulletin_catalog import candidate, current_record
from smithguard.bulletin_contract import validate_content
from smithguard.bulletin_facts import envelope, project_facts
from tests.test_advisory_catalog import EVIDENCE_ID, GOVERNANCE_ID, _github_event_stream
from tests.test_bulletin_automation import NOW, REGISTRY


@pytest.mark.parametrize(
    ("count", "shared"),
    [
        (15, True),
        (16, True),
        (17, True),
        (50, True),
        (99, False),
        (100, False),
        (101, False),
        (205, False),
    ],
)
def test_catalog_discloses_truncated_conditions_in_summary_and_unknowns(database, count, shared):
    doc = _github_event_stream()
    doc["cwes"] = []
    gid = "GHSA-2345-2345-2345"
    doc.update(
        ghsa_id=gid,
        identifiers=[{"type": "GHSA", "value": gid}],
        html_url="https://github.com/advisories/" + gid,
        published_at="2026-10-22T10:00:00Z",
        updated_at="2026-10-22T10:00:00Z",
    )
    doc["vulnerabilities"] = [
        dict(
            package=dict(name="example" if shared else "example-" + str(i), ecosystem="npm"),
            vulnerable_version_range=f"< {i + 1}.0.0",
            first_patched_version=f"{i + 1}.0.0" if count == 50 else None,
        )
        for i in range(count)
    ]
    with Session(database.engine) as s, s.begin():
        append_github_advisory(
            s,
            document=doc,
            evidence_id=EVIDENCE_ID,
            governance_decision_id=GOVERNANCE_ID,
            observed_at=NOW,
        )
        record = current_record(s, "ghsa-bulletin", gid)
        result = candidate(s, "ghsa-bulletin", record, now=NOW)
        projected = project_facts(envelope(result, now=NOW, retrospective=False), REGISTRY, now=NOW)
        validate_content(projected, now=NOW)
        assert len(projected["conditions"]) == min(count, 16)
        assert ("omitted" in projected["summary"]) is (count > 16)
        assert any("omitted" in u for u in projected["unknowns"]) is (count > 16)
        if count > 16:
            categories = ["conditions" if shared else "packages"]
            if count == 50:
                categories.append("fixes")
            assert result.facts["omitted_categories"] == categories
            result.facts.pop("omitted_categories")
            result.facts["omissions"] = 85
            legacy = project_facts(
                envelope(result, now=NOW, retrospective=False), REGISTRY, now=NOW
            )
            assert "were omitted" in legacy["summary"] and "85 package" not in legacy["summary"]
