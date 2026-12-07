from datetime import UTC, datetime

import pytest

from smithguard.bulletin_contract import BulletinError
from smithguard.bulletin_source_parser import parse_index

SOURCE = "aws-bulletins"


def test_aws_rss_correction_links_fold_deterministically_and_fail_closed_when_unbound():
    base_url = "https://aws.amazon.com/security/security-bulletins/2026-207-aws/"
    base_item = (
        "<item>"
        "<link>https://aws.amazon.com/security/security-bulletins/rss/2026-207-aws/</link>"
        "<title>CVE-2026-141517 - Strands Box</title>"
        "<description>&lt;p&gt;&lt;b&gt;Bulletin ID:&lt;/b&gt; 2026-207-AWS&lt;/p&gt;</description>"
        "<pubDate>Wed, 02 Dec 2026 20:15:37 +0000</pubDate>"
        "</item>"
    )
    corr_item = (
        "<item>"
        "<link>https://aws.amazon.com/security/security-bulletins/rss/2026-207-1-aws/</link>"
        "<title>CORRECTION: CVE-2026-141517 - Strands Box</title>"
        "<description>&lt;p&gt;&lt;b&gt;Bulletin ID:&lt;/b&gt; 2026-207-AWS "
        "also notes CVE-2026-141518&lt;/p&gt;</description>"
        "<pubDate>Wed, 02 Dec 2026 21:10:40 +0000</pubDate>"
        "</item>"
    )
    now = datetime(2026, 12, 3, 12, 0, tzinfo=UTC)

    base_only = parse_index(SOURCE, f"<rss><channel>{base_item}</channel></rss>".encode(), now=now)
    assert len(base_only) == 1
    assert base_only[0].url == base_url
    assert base_only[0].facts["record_id"] == "2026-207-aws"

    combined = parse_index(
        SOURCE, f"<rss><channel>{base_item}{corr_item}</channel></rss>".encode(), now=now
    )
    assert len(combined) == 1
    assert combined[0].url == base_url
    assert combined[0].published == datetime(2026, 12, 2, 21, 10, 40, tzinfo=UTC)
    assert combined[0].facts["aliases"] == ["CVE-2026-141517", "CVE-2026-141518"]
    # Adding the -1 correction changes index body_hash so stage() re-verifies the detail page.
    assert combined[0].facts["body_hash"] != base_only[0].facts["body_hash"]

    # Feed order between base and correction does not change the canonical commitment.
    reversed_order = parse_index(
        SOURCE, f"<rss><channel>{corr_item}{base_item}</channel></rss>".encode(), now=now
    )
    assert reversed_order == combined

    # A standalone correction item (after the original item rolls off the RSS window) produces
    # the exact same canonical candidate, commitment hash, and aliases as base + correction.
    corr_only = parse_index(SOURCE, f"<rss><channel>{corr_item}</channel></rss>".encode(), now=now)
    assert corr_only == combined

    # Unbound -1 slug (missing or mismatched Bulletin ID) fails closed with bulletin_source_url.
    unbound_item = corr_item.replace("2026-207-AWS", "2026-999-AWS")
    with pytest.raises(BulletinError, match="^bulletin_source_url$"):
        parse_index(SOURCE, f"<rss><channel>{unbound_item}</channel></rss>".encode(), now=now)

    # Ambiguous Bulletin IDs in the same correction description fail closed.
    ambiguous_item = corr_item.replace("2026-207-AWS", "2026-207-AWS and Bulletin ID: 2026-208-AWS")
    with pytest.raises(BulletinError, match="^bulletin_source_url$"):
        parse_index(SOURCE, f"<rss><channel>{ambiguous_item}</channel></rss>".encode(), now=now)

    # Conflicting duplicate entries with the SAME revision still fail closed.
    dup_corr = corr_item.replace("Strands Box", "Different Title")
    with pytest.raises(BulletinError, match="^bulletin_duplicate_source_identity$"):
        parse_index(
            SOURCE, f"<rss><channel>{corr_item}{dup_corr}</channel></rss>".encode(), now=now
        )

    # A future-dated correction item is refused.
    future_corr = corr_item.replace(
        "Wed, 02 Dec 2026 21:10:40 +0000", "Thu, 03 Dec 2026 23:00:00 +0000"
    )
    with pytest.raises(BulletinError, match="^bulletin_source_future$"):
        parse_index(
            SOURCE, f"<rss><channel>{base_item}{future_corr}</channel></rss>".encode(), now=now
        )
