"""Opt-in v3 dual-signature (Ed25519 + ML-DSA-65) and anti-rollback keyset engine.

Supports offline-root-signed monotonic keysets and opt-in dual-signed v3 assessments
negotiated via ``Accept: application/vnd.smithguard.assessment.v3+json``. Existing 2.5.0
assessments and unsigned compact summaries stay untouched.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from datetime import UTC, datetime, timedelta
from pathlib import Path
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
MAX_KEYSET_HISTORY = 128
MAX_KEYSET_BYTES = 65_536
V3_ASSESSMENT_LIFETIME = timedelta(minutes=5)
_QVALUE = re.compile(r"^(?:0(?:\.\d{1,3})?|1(?:\.0{1,3})?)$")
_KEYSET_FILENAME = re.compile(r"^\d{9}\.keyset$")


class V3KeysetExpiredError(ValueError):
    """Raised when the configured v3 keyset or online signing key is outside its validity window."""


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def _exact_fields(value: Any, names: str) -> None:
    _require(isinstance(value, dict) and set(value) == set(names.split()), "unexpected fields")


def _strict_json(raw: bytes) -> Any:
    def reject_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, item in pairs:
            if key in result:
                raise ValueError("duplicate JSON key")
            result[key] = item
        return result

    def reject_constant(token: str) -> Any:
        raise ValueError(f"unsupported JSON constant: {token}")

    return json.loads(
        raw.decode("utf-8"),
        object_pairs_hook=reject_duplicates,
        parse_constant=reject_constant,
    )


def _format_utc(value: datetime) -> str:
    return value.astimezone(UTC).isoformat().replace("+00:00", "Z")


def accepts_v3_profile(accept_header: str | None) -> bool:
    """Return True only when the caller explicitly opts into the v3 media type with q > 0."""
    if not accept_header:
        return False
    for raw_range in accept_header.split(","):
        parts = [part.strip() for part in raw_range.split(";")]
        if not parts or parts[0].lower() != PROFILE_MEDIA_TYPE:
            continue
        qvalue = 1.0
        valid = True
        for param in parts[1:]:
            if not param:
                continue
            if "=" not in param:
                valid = False
                break
            name, raw_val = param.split("=", 1)
            if name.strip().lower() != "q":
                valid = False
                break
            cleaned = raw_val.strip()
            if _QVALUE.fullmatch(cleaned) is None:
                valid = False
                break
            qvalue = float(cleaned)
        if valid and qvalue > 0.0:
            return True
    return False


def encode_private_pair(
    keys: tuple[ed25519.Ed25519PrivateKey, mldsa.MLDSA65PrivateKey],
    *,
    role: str,
) -> bytes:
    """Serialize an Ed25519 + ML-DSA-65 private key pair (32-byte raw key + 32-byte seed)."""
    _require(role in {"root", "assessment"}, "unsupported v3 key role")
    ed_key, pq_key = keys
    document = {
        "role": role,
        "ed25519_private_key_base64": base64.b64encode(ed_key.private_bytes_raw()).decode("ascii"),
        "mldsa65_seed_base64": base64.b64encode(pq_key.private_bytes_raw()).decode("ascii"),
    }
    return canonical_json_bytes(document) + b"\n"


def decode_private_pair(
    raw: bytes,
    *,
    expected_role: str | None = None,
) -> tuple[ed25519.Ed25519PrivateKey, mldsa.MLDSA65PrivateKey]:
    """Load an Ed25519 + ML-DSA-65 private key pair from canonical JSON."""
    document = _strict_json(raw)
    _exact_fields(document, "role ed25519_private_key_base64 mldsa65_seed_base64")
    _require(document["role"] in {"root", "assessment"}, "unsupported v3 key role")
    if expected_role is not None:
        _require(document["role"] == expected_role, "v3 key role mismatch")
    ed_bytes = decode_exact_base64(document["ed25519_private_key_base64"], 32)
    pq_seed = decode_exact_base64(document["mldsa65_seed_base64"], 32)
    return (
        ed25519.Ed25519PrivateKey.from_private_bytes(ed_bytes),
        mldsa.MLDSA65PrivateKey.from_seed_bytes(pq_seed),
    )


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


def _parse_utc(value: Any) -> datetime:
    _require(isinstance(value, str), "timestamp must be string")
    parsed = datetime.fromisoformat(value)
    _require(parsed.utcoffset() is not None, "timestamp must be timezone-aware")
    return parsed.astimezone(UTC)


def _validate_keyset_packet_shape(packet: Any) -> dict[str, Any]:
    _exact_fields(packet, "signed signatures rotation")
    keyset = packet["signed"]
    _exact_fields(keyset, "domain deployment version previous issued expires roots online revoked")
    version = keyset["version"]
    _require(
        type(version) is int and version >= 1 and keyset["domain"] == KEYSET_DOMAIN,
        "keyset version",
    )
    _require(isinstance(keyset["deployment"], str) and bool(keyset["deployment"]), "deployment")
    ks_issued = _parse_utc(keyset["issued"])
    ks_expires = _parse_utc(keyset["expires"])
    _require(ks_issued < ks_expires, "keyset validity window")
    validate_public_pair(keyset["roots"])
    online = keyset["online"]
    _exact_fields(online, "role keys issued expires")
    _require(online["role"] == "assessment", "online role")
    validate_public_pair(online["keys"])
    _require(
        all(a != b for a, b in zip(online["keys"], keyset["roots"], strict=True)),
        "root reused online",
    )
    online_issued = _parse_utc(online["issued"])
    online_expires = _parse_utc(online["expires"])
    _require(online_issued < online_expires, "online key validity window")
    revoked = keyset["revoked"]
    _require(
        isinstance(revoked, list) and all(isinstance(i, str) and len(i) == 64 for i in revoked),
        "revocations",
    )
    return keyset


class V3AssessmentSigner:
    """Verified online dual-signer bound to an offline-root-signed keyset chain."""

    def __init__(
        self,
        *,
        online_keys: tuple[ed25519.Ed25519PrivateKey, mldsa.MLDSA65PrivateKey],
        keysets_by_version: dict[int, bytes],
        current_keyset: dict[str, Any],
    ) -> None:
        self._online_keys = online_keys
        self._keysets_by_version = dict(keysets_by_version)
        self._current_version = int(current_keyset["version"])
        self._current_keyset = current_keyset
        self._current_issued = max(
            _parse_utc(current_keyset["issued"]),
            _parse_utc(current_keyset["online"]["issued"]),
        )
        self._current_expiry = min(
            _parse_utc(current_keyset["expires"]),
            _parse_utc(current_keyset["online"]["expires"]),
        )
        _require(self._current_issued < self._current_expiry, "empty effective signing window")

    @classmethod
    def from_memory(
        cls,
        online_keys: tuple[ed25519.Ed25519PrivateKey, mldsa.MLDSA65PrivateKey],
        keyset_packets: list[bytes],
    ) -> V3AssessmentSigner:
        _require(
            1 <= len(keyset_packets) <= MAX_KEYSET_HISTORY,
            "v3 keyset chain must contain 1 to 128 packets",
        )
        keysets_by_version: dict[int, bytes] = {}
        previous: dict[str, Any] | None = None
        for expected_version, raw in enumerate(keyset_packets, start=1):
            _require(0 < len(raw) <= MAX_KEYSET_BYTES, "v3 keyset size out of bounds")
            packet = _strict_json(raw)
            keyset = _validate_keyset_packet_shape(packet)
            _require(keyset["version"] == expected_version, "v3 keyset version sequence")
            if previous is None:
                _require(keyset["previous"] is None, "v3 bootstrap keyset must have previous=null")
                signing_roots = keyset["roots"]
            else:
                _require(
                    keyset["deployment"] == previous["deployment"]
                    and keyset["previous"] == canonical_digest(previous),
                    "v3 keyset chain continuity",
                )
                signing_roots = previous["roots"]
            verify_dual_signatures(keyset, packet["signatures"], signing_roots)
            if signing_roots != keyset["roots"]:
                verify_dual_signatures(keyset, packet["rotation"], keyset["roots"])
            else:
                _require(packet["rotation"] == [], "unexpected rotation proof")
            keysets_by_version[expected_version] = raw
            previous = keyset
        if previous is None:
            raise ValueError("v3 keyset chain is empty")
        expected_online = public_key_pair(online_keys)
        _require(
            previous["online"]["keys"] == expected_online,
            "v3 online signing keys do not match latest keyset",
        )
        online_key_ids = {canonical_digest(pub) for pub in expected_online}
        _require(
            not online_key_ids.intersection(previous["revoked"]),
            "v3 online signing key is revoked in latest keyset",
        )
        return cls(
            online_keys=online_keys,
            keysets_by_version=keysets_by_version,
            current_keyset=previous,
        )

    @classmethod
    def from_files(cls, signing_key_bytes: bytes, keyset_dir: Path) -> V3AssessmentSigner:
        _require(
            keyset_dir.is_absolute() and keyset_dir.is_dir() and not keyset_dir.is_symlink(),
            "v3 keyset directory must be an existing non-symlink absolute directory",
        )
        online_keys = decode_private_pair(signing_key_bytes, expected_role="assessment")
        entries = sorted(keyset_dir.glob("*.keyset"))
        _require(
            1 <= len(entries) <= MAX_KEYSET_HISTORY,
            "v3 keyset directory must contain 1 to 128 keyset files",
        )
        packets: list[bytes] = []
        for expected_version, entry in enumerate(entries, start=1):
            _require(
                _KEYSET_FILENAME.fullmatch(entry.name) is not None
                and entry.name == f"{expected_version:09d}.keyset"
                and entry.is_file()
                and not entry.is_symlink(),
                f"invalid v3 keyset file: {entry.name}",
            )
            raw = entry.read_bytes()
            _require(0 < len(raw) <= MAX_KEYSET_BYTES, "v3 keyset file size out of bounds")
            packets.append(raw)
        return cls.from_memory(online_keys, packets)

    @property
    def current_version(self) -> int:
        return self._current_version

    @property
    def current_keyset(self) -> dict[str, Any]:
        return self._current_keyset

    @property
    def current_keyset_bytes(self) -> bytes:
        return self._keysets_by_version[self._current_version]

    @property
    def current_expiry(self) -> datetime:
        return self._current_expiry

    def keyset_bytes(self, version: int) -> bytes | None:
        return self._keysets_by_version.get(version)

    def is_valid_at(self, now: datetime) -> bool:
        current = now.astimezone(UTC)
        return self._current_issued <= current < self._current_expiry

    def sign_assessment(
        self,
        payload: dict[str, Any],
        *,
        now: datetime,
        expiry: datetime | None = None,
    ) -> tuple[bytes, datetime]:
        current = now.astimezone(UTC)
        if not self.is_valid_at(current):
            raise V3KeysetExpiredError("v3 signing keyset is outside its validity window")
        expires_at = min(current + V3_ASSESSMENT_LIFETIME, self._current_expiry)
        if expiry is not None:
            expires_at = min(expires_at, expiry.astimezone(UTC))
        if expires_at <= current:
            raise V3KeysetExpiredError("v3 assessment has no remaining validity window")
        stripped = {key: value for key, value in payload.items() if key != "signature"}
        envelope = issue_v3_assessment(
            stripped,
            self._online_keys,
            self._current_keyset,
            issued=_format_utc(current),
            expires=_format_utc(expires_at),
        )
        return canonical_json_bytes(envelope), expires_at
