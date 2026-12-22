"""Reuse accepted catalog facts without a second collector or invented freshness."""

import re
from collections import defaultdict
from datetime import timedelta

from sqlalchemy import func, or_, select, true
from sqlalchemy.orm import aliased

from smithguard.bulletin_contract import BulletinError
from smithguard.bulletin_source_parser import SourceCandidate, basic_facts, safe_text
from smithguard.bulletin_sources import CATALOG_SOURCES
from smithguard.db.bulletin_models import BulletinReviewQueue
from smithguard.db.models import AdvisoryCatalogRecord, AdvisoryPackageRecord
from smithguard.identifiers import canonical_json_bytes, sha256_id, timestamp

URLS = {
    "ghsa-bulletin": r"https://github\.com/advisories/GHSA-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}-[23456789cfghjmpqrvwx]{4}",
    "go-bulletin": r"https://pkg\.go\.dev/vuln/GO-[0-9]{4}-[0-9]{4,8}",
    "rustsec-bulletin": r"https://rustsec\.org/advisories/RUSTSEC-[0-9]{4}-[0-9]{4,8}\.html",
}


def validate_catalog_url(source, url):
    if not isinstance(url, str) or not re.fullmatch(URLS[source], url):
        raise BulletinError("bulletin_catalog_url")
    return url


def freshness(session, source, *, now):
    source_id = CATALOG_SOURCES[source][0]
    if source == "ghsa-bulletin":
        from smithguard.coverage import collection_freshness

        state = collection_freshness(
            session, source_id=source_id, lane="updates", segment="reviewed", measured_at=now
        )
        if state.state != "fresh" or state.last_success_at is None:
            raise BulletinError("bulletin_catalog_not_fresh")
        return state.last_success_at, state.stale_after
    from smithguard.supplemental_store import MAX_AGE, source_state

    state, complete = source_state(session, source_id, now=now)
    if state != "fresh" or complete is None:
        raise BulletinError("bulletin_catalog_not_fresh")
    return complete.observed_at, complete.observed_at + MAX_AGE


def current_record(session, source, upstream_id):
    return session.scalar(
        select(AdvisoryCatalogRecord)
        .where(
            AdvisoryCatalogRecord.source_id == CATALOG_SOURCES[source][0],
            AdvisoryCatalogRecord.upstream_record_id == upstream_id,
        )
        .order_by(AdvisoryCatalogRecord.revision.desc())
        .limit(1)
    )


def package_page(session, records):
    """Apply the sentinel limit to each exact revision, before loading documents."""
    packages = defaultdict(list)
    catalog = AdvisoryCatalogRecord
    package = AdvisoryPackageRecord
    bounded = (
        select(package)
        .where(
            package.source_id == catalog.source_id,
            package.upstream_record_id == catalog.upstream_record_id,
            package.revision == catalog.revision,
            package.catalog_event_id == catalog.catalog_event_id,
        )
        .order_by(package.entry_key)
        .limit(101)
        .lateral()
    )
    entry = aliased(package, bounded)
    query = (
        select(entry)
        .select_from(catalog)
        .join(bounded, true())
        .where(catalog.catalog_event_id.in_([r.catalog_event_id for r in records]))
        .order_by(entry.catalog_event_id, entry.entry_key)
    )
    for item in session.scalars(query):
        packages[item.catalog_event_id].append(item)
    return packages


def candidate(session, source, row, *, now, packages=None, members=None):
    public_url = row.canonical_url
    attribution = []
    license_expression = None
    if source in {"go-bulletin", "rustsec-bulletin"}:
        from smithguard.supplemental_store import snapshot_facts, source_state

        if members is None:
            state, snapshot = source_state(session, CATALOG_SOURCES[source][0], now=now)
            if state != "fresh" or snapshot is None:
                raise BulletinError("bulletin_catalog_not_fresh")
            members = snapshot_facts(session, snapshot.snapshot_id, [row.upstream_record_id])
        member = members.get(row.upstream_record_id)
        if member is None or member["catalog_event_id"] != row.catalog_event_id:
            raise BulletinError("bulletin_catalog_membership")
    if source == "rustsec-bulletin":
        if not member["context"]["attribution_complete"] or member["license_expression"] not in {
            "CC0-1.0",
            "CC-BY-4.0",
        }:
            raise BulletinError("bulletin_origin_attribution")
        license_expression = member["license_expression"]
        attribution = sorted(
            {
                url
                for url in member["attribution_urls"]
                if re.fullmatch(
                    r"https://github\.com/(?:advisories|[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+/security/advisories)/GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}",
                    url,
                )
            }
        )
        if license_expression == "CC-BY-4.0" and not attribution:
            raise BulletinError("bulletin_origin_attribution")
        if len(attribution) > 8:
            raise BulletinError("bulletin_origin_attribution_budget")
        public_url = f"https://rustsec.org/advisories/{row.upstream_record_id}.html"
    validate_catalog_url(source, public_url)
    if (
        row.source_type != CATALOG_SOURCES[source][2]
        or row.confidence != "confirmed"
        or row.source_updated_at > now
        or row.source_published_at is None
        or row.source_published_at > now
    ):
        raise BulletinError("bulletin_catalog_record")
    if packages is None:
        packages = package_page(session, [row])[row.catalog_event_id]
    subjects, fixed, conditions = set(), set(), set()
    # Keep memory bounded even for a catalog with thousands of detailed ranges.
    # A sentinel proves there is more, never how much more.
    incomplete = set()
    if any(row.package_omission_counts.values()) or len(packages) > 100:
        incomplete.add("packages")

    def include(values, value, *, kind, width, limit):
        if len(value) > width:
            incomplete.add(kind)
            return
        normalized = safe_text(value, width)
        if len(values) < limit:
            values.add(normalized)
        elif normalized not in values:
            incomplete.add(kind)

    def condition(value):
        include(conditions, value, kind="conditions", width=500, limit=16)

    def fix(value):
        include(fixed, value, kind="fixes", width=200, limit=8)

    for package in packages[:100]:
        label = f"{package.ecosystem}: {package.name}"
        if len(label) > 120:
            incomplete.add("packages")
            continue
        subject = safe_text(label, 120)
        if len(subjects) >= 16 and subject not in subjects:
            incomplete.add("packages")
            continue
        subjects.add(subject)
        for affected in package.affected_ranges:
            expression = affected.get("expression")
            if isinstance(expression, str):
                condition(f"{label}: {expression}")
            events = affected.get("events", [])
            if events:
                description = "; ".join(
                    f"{key} {value}" for event in events for key, value in event.items()
                )
                condition(f"{label}: source {affected['type']} range: {description}")
            for event in events:
                if "fixed" in event:
                    fix(f"{label} {event['fixed']}")
            patched = affected.get("first_patched_version")
            if isinstance(patched, str) and patched:
                fix(f"{label} {patched}")
        if package.exact_versions:
            condition(f"{label}: exact versions " + ", ".join(package.exact_versions[:10]))
            if len(package.exact_versions) > 10:
                incomplete.add("conditions")
    aliases = sorted(set(row.aliases + [row.upstream_record_id]))
    if len(aliases) > 100 or any(len(x) > 100 for x in aliases):
        raise BulletinError("bulletin_catalog_aliases")
    facts = basic_facts(
        record_id=row.upstream_record_id,
        aliases=aliases,
        body_hash=row.record_hash,
        subjects=subjects,
        fixed=fixed,
    )
    facts.update(
        withdrawn=row.state == "withdrawn",
        conditions=sorted(conditions),
        omissions=0,
        catalog_event_id=row.catalog_event_id,
        catalog_revision=row.revision,
        attribution_urls=attribution,
        license_expression=license_expression,
    )
    if incomplete:
        del facts["omissions"]
        facts["omitted_categories"] = sorted(incomplete)
    return SourceCandidate(
        source, public_url, row.source_published_at, row.source_updated_at, facts
    )


def candidates(session, source, *, now, baseline, known_urls):
    observed, due = freshness(session, source, now=now)
    latest = (
        select(AdvisoryCatalogRecord)
        .where(
            AdvisoryCatalogRecord.source_id == CATALOG_SOURCES[source][0],
        )
        .distinct(AdvisoryCatalogRecord.upstream_record_id)
        .order_by(
            AdvisoryCatalogRecord.upstream_record_id,
            AdvisoryCatalogRecord.revision.desc(),
        )
        .subquery()
    )
    row = aliased(AdvisoryCatalogRecord, latest)
    rows = session.scalars(
        select(row)
        .where(
            row.source_type == CATALOG_SOURCES[source][2],
            row.confidence == "confirmed",
            or_(
                row.source_published_at >= baseline,
                row.canonical_url.in_(known_urls),
                row.upstream_record_id.in_(
                    [url.rsplit("/", 1)[-1].removesuffix(".html") for url in known_urls]
                ),
            ),
        )
        .order_by(row.source_published_at, row.upstream_record_id)
        .limit(10001)
    ).all()
    if len(rows) > 10000:
        raise BulletinError("bulletin_catalog_population")
    result, omitted = [], 0
    snapshot = None
    if rows and source in {"go-bulletin", "rustsec-bulletin"}:
        from smithguard.supplemental_store import snapshot_facts, source_state

        state, snapshot = source_state(session, CATALOG_SOURCES[source][0], now=now)
        if state != "fresh" or snapshot is None:
            raise BulletinError("bulletin_catalog_not_fresh")
    for offset in range(0, len(rows), 16):
        batch = rows[offset : offset + 16]
        packages = package_page(session, batch)
        members = None
        if snapshot is not None:
            members = snapshot_facts(
                session, snapshot.snapshot_id, [r.upstream_record_id for r in batch]
            )
        for record in batch:
            try:
                result.append(
                    candidate(
                        session,
                        source,
                        record,
                        now=now,
                        packages=packages[record.catalog_event_id],
                        members=members,
                    )
                )
            except (BulletinError, KeyError, TypeError, ValueError):
                omitted += 1
                queue_omission(
                    session, source, record.catalog_event_id, record.record_hash, now=now
                )
    return result, {
        "collector_observed_at": timestamp(observed),
        "collector_due_at": timestamp(due),
        "records": len(result),
        "omitted_records": omitted,
    }


def validate_observation(session, evidence, *, now):
    source = evidence["source"]
    _, due = freshness(session, source, now=now)
    doc = evidence["document"]
    row = current_record(session, source, doc["facts"]["record_id"])
    if (
        row is None
        or row.record_hash != doc["facts"]["body_hash"]
        or candidate(session, source, row, now=now).document() != doc
    ):
        raise BulletinError("bulletin_catalog_evidence_changed")
    return min(now + timedelta(hours=24), due)


def queue_omission(session, source, record_key, evidence_hash, *, now):
    """An invalid catalog row cannot suppress unrelated qualified advisories."""
    document = {
        "source_key": source,
        "record_key": record_key,
        "evidence_hash": evidence_hash,
        "reason": "catalog_record_omitted",
    }
    identity = sha256_id(canonical_json_bytes(document))
    if session.get(BulletinReviewQueue, identity):
        return
    count = session.scalar(
        select(func.count())
        .select_from(BulletinReviewQueue)
        .where(BulletinReviewQueue.state == "pending")
    )
    if count >= 2000:
        return  # Omission count is still disclosed; the immutable catalog retains the row.
    session.add(
        BulletinReviewQueue(
            review_id=identity,
            source_key=source,
            record_key=sha256_id(str(record_key).encode())[7:],
            state="pending",
            reason="catalog_record_omitted",
            document=document,
            created_at=now,
            updated_at=now,
        )
    )
    session.flush()
