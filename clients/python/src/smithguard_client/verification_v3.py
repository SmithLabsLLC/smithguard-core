"""Independent client verifier for opt-in v3 dual-signed assessments and anti-rollback keysets."""

from __future__ import annotations

import base64
import fcntl
import hashlib
import json
import os
import tempfile
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime
from importlib.resources import files
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.asymmetric import ed25519, mldsa
from jsonschema import Draft202012Validator, FormatChecker

from smithguard_client import verification as _client

ALGORITHMS = ("Ed25519", "ML-DSA-65")
PUBLIC_TYPES = (ed25519.Ed25519PublicKey, mldsa.MLDSA65PublicKey)
SIZES = ((32, 64), (1952, 3309))
KEYSET_DOMAIN = "smithguard/keyset/v3"
ASSESSMENT_DOMAIN = "smithguard/assessment/v3"
PROFILE_MEDIA_TYPE = "application/vnd.smithguard.assessment.v3+json"
SCHEMA_VERSION = "3.0.0"
MAX_KEYSET_HISTORY = 128


@dataclass(frozen=True)
class StatelessVerificationResult:
    """Explicit stateless v3 check result: proves signatures/expiry, NOT rollback safety."""

    payload: dict[str, Any]
    signatures_valid: bool
    keyset_version: int
    keyset_digest: str
    rollback_protection: str
    current_decision_authorized: bool


def _require(condition: bool, reason: str) -> None:
    if not condition:
        raise ValueError(reason)


def _exact_fields(value: Any, names: str) -> None:
    _require(isinstance(value, dict) and set(value) == set(names.split()), "unexpected fields")


def digest(value: Any) -> str:
    return hashlib.sha256(_client.canonical(value)).hexdigest()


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


def verify_pair(body: dict[str, Any], proofs: Any, keys: Any, encode=_client.canonical) -> None:
    validate_public_pair(keys)
    _require(isinstance(proofs, list) and len(proofs) == 2, "both signatures required")
    data = encode(body)
    for pub, proof, cls, (key_len, sig_len) in zip(keys, proofs, PUBLIC_TYPES, SIZES, strict=True):
        _exact_fields(proof, "algorithm key_id value")
        _require(
            proof["algorithm"] == pub["algorithm"] and proof["key_id"] == digest(pub),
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


def _validate_keyset_shape(
    packet: dict[str, Any], pin: dict[str, Any], *, now: datetime
) -> dict[str, Any]:
    _exact_fields(packet, "signed signatures rotation")
    keyset = packet["signed"]
    _exact_fields(keyset, "domain deployment version previous issued expires roots online revoked")
    version = keyset["version"]
    _require(
        type(version) is int and version >= 1 and keyset["domain"] == KEYSET_DOMAIN,
        "keyset version",
    )
    _require(keyset["deployment"] == pin["deployment"], "deployment")
    check_time_window(keyset["issued"], keyset["expires"], now)
    validate_public_pair(keyset["roots"])
    online = keyset["online"]
    _exact_fields(online, "role keys issued expires")
    _require(online["role"] == "assessment", "online role")
    validate_public_pair(online["keys"])
    _require(
        all(a != b for a, b in zip(online["keys"], keyset["roots"], strict=True)),
        "root reused online",
    )
    revoked = keyset["revoked"]
    _require(
        isinstance(revoked, list) and all(isinstance(i, str) and len(i) == 64 for i in revoked),
        "revocations",
    )
    return keyset


@contextmanager
def locked_history(directory: Path, pin: dict[str, Any], client=_client):
    directory.mkdir(mode=0o700, exist_ok=True)
    with (directory / "lock").open("a+b") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX)
        paths = sorted(directory.glob("*.keyset"))
        _require(len(paths) <= MAX_KEYSET_HISTORY, "keyset history limit")
        if paths:
            first = client.strict_json(paths[0].read_bytes())["signed"]
            _require(
                (first["version"], first["roots"], first["deployment"], digest(first))
                == (pin["version"], pin["roots"], pin["deployment"], pin["digest"]),
                "bootstrap pin mismatch",
            )
        yield paths


def commit_version(directory: Path, version: int, raw: bytes, *, replace=os.replace) -> None:
    fd, name = tempfile.mkstemp(dir=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(raw)
            stream.flush()
            os.fsync(stream.fileno())
        replace(name, directory / f"{version:09d}.keyset")
        dir_fd = os.open(directory, os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    finally:
        Path(name).unlink(missing_ok=True)


def accept_keyset(
    database: Path,
    pin: dict[str, Any],
    raw: bytes,
    *,
    now: datetime,
    client=_client,
    replace=os.replace,
) -> dict[str, Any]:
    """Verify and atomically persist a bootstrap or successor keyset with anti-rollback checks."""
    packet = client.strict_json(raw)
    keyset = _validate_keyset_shape(packet, pin, now=now)
    version = keyset["version"]
    fingerprint = digest(keyset)
    with locked_history(database, pin, client) as paths:
        previous = client.strict_json(paths[-1].read_bytes())["signed"] if paths else None
        if previous is None:
            _require(
                (version, fingerprint, keyset["roots"], keyset["previous"])
                == (pin["version"], pin["digest"], pin["roots"], None),
                "bootstrap",
            )
            roots = pin["roots"]
        elif version == previous["version"]:
            _require(fingerprint == digest(previous), "conflicting keyset")
            roots = (
                client.strict_json(paths[-2].read_bytes())["signed"]["roots"]
                if len(paths) > 1
                else pin["roots"]
            )
        else:
            _require(
                previous["deployment"] == pin["deployment"]
                and version == previous["version"] + 1
                and keyset["previous"] == digest(previous),
                "keyset continuity",
            )
            roots = previous["roots"]
        verify_pair(keyset, packet["signatures"], roots, client.canonical)
        if roots != keyset["roots"]:
            verify_pair(keyset, packet["rotation"], keyset["roots"], client.canonical)
        else:
            _require(packet["rotation"] == [], "unexpected rotation")
        if previous is None or version != previous["version"]:
            _require(len(paths) < MAX_KEYSET_HISTORY, "keyset history limit")
            commit_version(database, version, raw, replace=replace)
    return keyset


def _verify_envelope_against_keyset(
    ks: dict[str, Any],
    pin: dict[str, Any],
    raw: bytes,
    *,
    coordinate: dict[str, Any],
    now: datetime,
    media_type: str,
    client=_client,
) -> tuple[dict[str, Any], dict[str, Any]]:
    _require(media_type == PROFILE_MEDIA_TYPE, "profile mismatch")
    envelope = client.strict_json(raw)
    _exact_fields(envelope, "signed signatures")
    body = envelope["signed"]
    _exact_fields(
        body,
        "domain schema_version artifact payload issued expires keyset_version "
        "keyset_digest algorithms key_ids",
    )
    _require(
        body["domain"] == ASSESSMENT_DOMAIN and body["schema_version"] == SCHEMA_VERSION,
        "wrong domain",
    )
    _require(
        type(body["keyset_version"]) is int and body["algorithms"] == list(ALGORITHMS),
        "wrong algorithms or version",
    )
    _require(
        ks["deployment"] == pin["deployment"]
        and (body["keyset_version"], body["keyset_digest"]) == (ks["version"], digest(ks)),
        "stale keyset",
    )
    keys = ks["online"]["keys"]
    _require(
        body["key_ids"] == [digest(pub) for pub in keys]
        and not set(body["key_ids"]).intersection(ks["revoked"]),
        "key identity or revocation",
    )
    verify_pair(body, envelope["signatures"], keys, client.canonical)
    for record in (ks, ks["online"], body):
        check_time_window(record["issued"], record["expires"], now)
    payload = body["payload"]
    _require(
        isinstance(payload, dict)
        and "signature" not in payload
        and "summary_schema_version" not in payload
        and payload.get("schema_version") == "2.5.0",
        "full assessment payload required",
    )
    _require(body["artifact"] == payload["artifact"] == coordinate, "artifact mismatch")
    schema = json.loads(files("smithguard_client.schemas").joinpath("assessment.json").read_text())
    Draft202012Validator(schema, format_checker=FormatChecker()).validate(payload)
    return payload, body


def verify_assessment(
    database: Path,
    pin: dict[str, Any],
    raw: bytes,
    *,
    coordinate: dict[str, Any],
    now: datetime,
    media_type: str,
    client=_client,
) -> dict[str, Any]:
    """Verify a v3 dual-signed assessment against the durable anti-rollback trust store."""
    with locked_history(database, pin, client) as paths:
        _require(bool(paths), "no trusted state")
        _require(
            all(p.name == f"{i:09d}.keyset" for i, p in enumerate(paths, 1)), "missing history"
        )
        ks = _chain(pin, [p.read_bytes() for p in paths], now, client)
        payload, _ = _verify_envelope_against_keyset(
            ks, pin, raw, coordinate=coordinate, now=now, media_type=media_type, client=client
        )
        return payload


def verify_assessment_stateless(
    pin: dict[str, Any],
    keyset_chain: list[bytes],
    raw: bytes,
    *,
    coordinate: dict[str, Any],
    now: datetime,
    media_type: str,
    client=_client,
) -> StatelessVerificationResult:
    """Verify a v3 chain and assessment without durable rollback state.

    Per docs/product/verification-v3-design.md, a stateless verifier can prove signatures
    and expiry against a pinned trust bundle, but cannot detect replay of an older still-valid
    chain; it therefore reports that limitation explicitly and withholds rollback-protected
    current-decision authorization.
    """
    previous = _chain(pin, keyset_chain, now, client)
    payload, body = _verify_envelope_against_keyset(
        previous, pin, raw, coordinate=coordinate, now=now, media_type=media_type, client=client
    )
    return StatelessVerificationResult(
        payload=payload,
        signatures_valid=True,
        keyset_version=body["keyset_version"],
        keyset_digest=body["keyset_digest"],
        rollback_protection="not_verified_stateless",
        current_decision_authorized=False,
    )


def public_pin() -> dict[str, Any]:
    """Use the independently distributed public bootstrap, never response-supplied roots."""
    raw = files("smithguard_client.schemas").joinpath("bootstrap-v1.json").read_bytes()
    _require(
        hashlib.sha256(raw).hexdigest()
        == "16a8e7746ca4e1f5e2740cc5cef162c4bc797b319d572426f9f9fc605ed4dd45",
        "pin file digest",
    )
    return _client.strict_json(raw)


def _chain(pin, raws, now, client):
    _require(0 < len(raws) <= MAX_KEYSET_HISTORY, "keyset chain limit")
    previous = None
    for i, raw in enumerate(raws):
        _require(0 < len(raw) <= 65536, "keyset size")
        packet = client.strict_json(raw)
        # Historical links authenticate continuity only. The last link must be live.
        issued = datetime.fromisoformat(packet["signed"]["issued"])
        historical = i + 1 < len(raws)
        keyset = _validate_keyset_shape(packet, pin, now=issued if historical else now)
        if previous is None:
            _require(
                (keyset["version"], digest(keyset), keyset["roots"], keyset["previous"])
                == (pin["version"], pin["digest"], pin["roots"], None),
                "bootstrap",
            )
            roots = pin["roots"]
        else:
            check_time_window(previous["issued"], previous["expires"], issued)
            _require(
                keyset["version"] == previous["version"] + 1
                and keyset["previous"] == digest(previous),
                "keyset continuity",
            )
            roots = previous["roots"]
        verify_pair(keyset, packet["signatures"], roots, client.canonical)
        if roots != keyset["roots"]:
            verify_pair(keyset, packet["rotation"], keyset["roots"], client.canonical)
        else:
            _require(packet["rotation"] == [], "unexpected rotation")
        previous = keyset
    return previous


def accept_chain(database: Path, pin: dict[str, Any], chain: list[bytes], *, now: datetime):
    """Install a complete checked chain while preserving every previously accepted version."""
    current = _chain(pin, chain, now, _client)
    with locked_history(database, pin) as paths:
        _require(len(chain) >= len(paths), "rollback")
        for n, path in enumerate(paths, 1):
            _require(
                path.name == f"{n:09d}.keyset" and path.read_bytes() == chain[n - 1],
                "conflicting history",
            )
        for n, raw in enumerate(chain[len(paths) :], len(paths) + 1):
            commit_version(database, n, raw)
    return current
