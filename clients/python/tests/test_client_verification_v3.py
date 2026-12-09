"""Independent Python client tests for v3 dual signatures and anti-rollback keysets."""

from __future__ import annotations

import base64
import json
from copy import deepcopy
from datetime import UTC, datetime
from pathlib import Path

import pytest
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

from smithguard_client import verification as v2
from smithguard_client import verification_v3 as v3

START = "2026-12-04T15:03:10Z"
END = "2026-12-04T15:08:10Z"
NOW = datetime(2026, 12, 4, 15, 3, 10, tzinfo=UTC)
EXAMPLE = Path(__file__).with_name("assessment-example.json")


def _pair():
    return ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()


def _pub(keys):
    return [
        {
            "algorithm": alg,
            "public_key": base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii"),
        }
        for alg, key in zip(v3.ALGORITHMS, keys, strict=True)
    ]


def _sign(body, keys):
    data = v2.canonical(body)
    return [
        {
            "algorithm": alg,
            "key_id": v3.digest(pub),
            "value": base64.b64encode(key.sign(data)).decode("ascii"),
        }
        for alg, key, pub in zip(v3.ALGORITHMS, keys, _pub(keys), strict=True)
    ]


def _keyset(roots, online, *, previous=None, old_roots=None, revoked=()):
    body = {
        "domain": v3.KEYSET_DOMAIN,
        "deployment": "test-deployment",
        "version": previous["version"] + 1 if previous else 1,
        "previous": v3.digest(previous) if previous else None,
        "issued": START,
        "expires": END,
        "roots": _pub(roots),
        "online": {"role": "assessment", "keys": _pub(online), "issued": START, "expires": END},
        "revoked": list(revoked),
    }
    return {
        "signed": body,
        "signatures": _sign(body, old_roots or roots),
        "rotation": _sign(body, roots) if old_roots and _pub(old_roots) != _pub(roots) else [],
    }


def _assessment(payload, keys, keyset):
    body = {
        "domain": v3.ASSESSMENT_DOMAIN,
        "schema_version": v3.SCHEMA_VERSION,
        "artifact": payload["artifact"],
        "payload": payload,
        "issued": START,
        "expires": END,
        "keyset_version": keyset["version"],
        "keyset_digest": v3.digest(keyset),
        "algorithms": list(v3.ALGORITHMS),
        "key_ids": [v3.digest(pub) for pub in _pub(keys)],
    }
    return {"signed": body, "signatures": _sign(body, keys)}


def _v25_payload():
    doc = json.loads(EXAMPLE.read_text())
    doc.pop("signature", None)
    doc["schema_version"] = "2.5.0"
    doc.setdefault("registry_project_context", None)
    doc.setdefault("identity_assurance", "caller_asserted")
    doc.setdefault("local_applicability", "not_evaluated")
    doc.setdefault("reason_codes", ["identity_unverified"])
    for inc in doc.get("incidents", []):
        inc.setdefault("source_fixed_versions", [])
        inc.setdefault("fix_evidence_incomplete", False)
        inc.setdefault("local_applicability", "not_evaluated")
        for rep in inc.get("source_reports", []):
            rep["source_state_status"] = "current"
            rep.setdefault("source_fixed_versions", [])
            rep.setdefault("fix_evidence_incomplete", False)
            rep.setdefault("local_applicability", "not_evaluated")
            rep.setdefault("fix_evidence", [])
            rep.setdefault("range_bound_evidence", [])
            rep.setdefault("historical_metadata_incomplete", False)
            rep.setdefault("source_context", None)
            rep.setdefault("source_context_state", "unavailable")
    for lane in doc.get("source_freshness", []):
        lane["unresolved_record_count"] = 0
    return doc


def test_client_v3_stateful_and_stateless_verification(tmp_path):
    payload = _v25_payload()
    roots, online = _pair(), _pair()
    first = _keyset(roots, online)
    pin = {
        "deployment": "test-deployment",
        "version": 1,
        "roots": first["signed"]["roots"],
        "digest": v3.digest(first["signed"]),
    }
    store = tmp_path / "trust"
    v3.accept_keyset(store, pin, v2.canonical(first), now=NOW)
    packet = _assessment(payload, online, first["signed"])
    verified = v3.verify_assessment(
        store,
        pin,
        v2.canonical(packet),
        coordinate=payload["artifact"],
        now=NOW,
        media_type=v3.PROFILE_MEDIA_TYPE,
    )
    assert verified == payload

    stateless = v3.verify_assessment_stateless(
        pin,
        [v2.canonical(first)],
        v2.canonical(packet),
        coordinate=payload["artifact"],
        now=NOW,
        media_type=v3.PROFILE_MEDIA_TYPE,
    )
    assert stateless.signatures_valid is True
    assert stateless.rollback_protection == "not_verified_stateless"
    assert stateless.current_decision_authorized is False

    tampered = deepcopy(packet)
    tampered["signed"]["payload"]["reason_codes"] = ["tampered"]
    with pytest.raises(InvalidSignature):
        v3.verify_assessment(
            store,
            pin,
            v2.canonical(tampered),
            coordinate=payload["artifact"],
            now=NOW,
            media_type=v3.PROFILE_MEDIA_TYPE,
        )
