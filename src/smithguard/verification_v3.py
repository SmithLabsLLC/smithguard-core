"""Opt-in v3 dual-signature (Ed25519 + ML-DSA-65) and anti-rollback keyset engine.

Production root/online key provisioning and live endpoint negotiation remain gated
on a separate owner-approved rollout. Existing 2.5.0 assessments and unsigned compact
summaries stay untouched.
"""

from __future__ import annotations

import base64
import hashlib
from datetime import datetime
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa

from smithguard.identifiers import canonical_json_bytes

ALGORITHMS = ("Ed25519", "ML-DSA-65")
PUBLIC_TYPES = (ed25519.Ed25519PublicKey, mldsa.MLDSA65PublicKey)
SIZES = ((32, 64), (1952, 3309))
KEYSET_DOMAIN = "smithguard/keyset/v3"
ASSESSMENT_DOMAIN = "smithguard/assessment/v3"
PROFILE_MEDIA_TYPE = "application/vnd.smithguard.assessment.v3+json"
SCHEMA_VERSION = "3.0.0"


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def _exact_fields(value: Any, names: str) -> None:
    _require(isinstance(value, dict) and set(value) == set(names.split()), "unexpected fields")


def canonical_digest(value: Any) -> str:
    return hashlib.sha256(canonical_json_bytes(value)).hexdigest()


def generate_key_pair() -> tuple[ed25519.Ed25519PrivateKey, mldsa.MLDSA65PrivateKey]:
    return ed25519.Ed25519PrivateKey.generate(), mldsa.MLDSA65PrivateKey.generate()


def public_key_pair(
    keys: tuple[ed25519.Ed25519PrivateKey, mldsa.MLDSA65PrivateKey],
) -> list[dict[str, str]]:
    return [
        {
            "algorithm": algorithm,
            "public_key": base64.b64encode(key.public_key().public_bytes_raw()).decode("ascii"),
        }
        for algorithm, key in zip(ALGORITHMS, keys, strict=True)
    ]


def decode_exact_base64(value: Any, length: int) -> bytes:
    _require(isinstance(value, str) and len(value) == 4 * ((length + 2) // 3), "encoded size")
    decoded = base64.b64decode(value, validate=True)
    _require(
        len(decoded) == length and base64.b64encode(decoded).decode("ascii") == value,
        "invalid encoding",
    )
    return decoded


def validate_public_pair(pair: Any) -> None:
    _require(isinstance(pair, list) and len(pair) == 2, "key pair required")
    for name, key, (size, _) in zip(ALGORITHMS, pair, SIZES, strict=True):
        _exact_fields(key, "algorithm public_key")
        _require(key["algorithm"] == name, "key algorithm")
        decode_exact_base64(key["public_key"], size)


def sign_dual(
    body: dict[str, Any],
    keys: tuple[ed25519.Ed25519PrivateKey, mldsa.MLDSA65PrivateKey],
) -> list[dict[str, str]]:
    data = canonical_json_bytes(body)
    return [
        {
            "algorithm": alg,
            "key_id": canonical_digest(pub),
            "value": base64.b64encode(key.sign(data)).decode("ascii"),
        }
        for alg, key, pub in zip(ALGORITHMS, keys, public_key_pair(keys), strict=True)
    ]


def verify_dual_signatures(
    body: dict[str, Any],
    proofs: Any,
    keys: Any,
    *,
    encode=canonical_json_bytes,
) -> None:
    validate_public_pair(keys)
    _require(isinstance(proofs, list) and len(proofs) == 2, "both signatures required")
    data = encode(body)
    for pub, proof, cls, (key_len, sig_len) in zip(keys, proofs, PUBLIC_TYPES, SIZES, strict=True):
        _exact_fields(proof, "algorithm key_id value")
        _require(
            proof["algorithm"] == pub["algorithm"] and proof["key_id"] == canonical_digest(pub),
            "signer mismatch",
        )
        cls.from_public_bytes(decode_exact_base64(pub["public_key"], key_len)).verify(
            decode_exact_base64(proof["value"], sig_len), data
        )


def check_time_window(start: str, end: str, now: datetime) -> None:
    first, last = datetime.fromisoformat(start), datetime.fromisoformat(end)
    _require(
        first.utcoffset() is not None and last.utcoffset() is not None and first <= now < last,
        "expired or future",
    )


def build_keyset_packet(
    roots: tuple[ed25519.Ed25519PrivateKey, mldsa.MLDSA65PrivateKey],
    online: tuple[ed25519.Ed25519PrivateKey, mldsa.MLDSA65PrivateKey],
    *,
    deployment: str,
    issued: str,
    expires: str,
    previous: dict[str, Any] | None = None,
    old_roots: tuple[ed25519.Ed25519PrivateKey, mldsa.MLDSA65PrivateKey] | None = None,
    revoked: tuple[str, ...] | list[str] = (),
) -> dict[str, Any]:
    body = {
        "domain": KEYSET_DOMAIN,
        "deployment": deployment,
        "version": previous["version"] + 1 if previous else 1,
        "previous": canonical_digest(previous) if previous else None,
        "issued": issued,
        "expires": expires,
        "roots": public_key_pair(roots),
        "online": {
            "role": "assessment",
            "keys": public_key_pair(online),
            "issued": issued,
            "expires": expires,
        },
        "revoked": list(revoked),
    }
    rotation = (
        sign_dual(body, roots)
        if old_roots and public_key_pair(old_roots) != public_key_pair(roots)
        else []
    )
    return {
        "signed": body,
        "signatures": sign_dual(body, old_roots or roots),
        "rotation": rotation,
    }


def issue_v3_assessment(
    payload: dict[str, Any],
    keys: tuple[ed25519.Ed25519PrivateKey, mldsa.MLDSA65PrivateKey],
    keyset: dict[str, Any],
    *,
    issued: str,
    expires: str,
) -> dict[str, Any]:
    _require("signature" not in payload, "legacy signature must be stripped from v3 payload")
    body = {
        "domain": ASSESSMENT_DOMAIN,
        "schema_version": SCHEMA_VERSION,
        "artifact": payload["artifact"],
        "payload": payload,
        "issued": issued,
        "expires": expires,
        "keyset_version": keyset["version"],
        "keyset_digest": canonical_digest(keyset),
        "algorithms": list(ALGORITHMS),
        "key_ids": [canonical_digest(pub) for pub in public_key_pair(keys)],
    }
    return {"signed": body, "signatures": sign_dual(body, keys)}
