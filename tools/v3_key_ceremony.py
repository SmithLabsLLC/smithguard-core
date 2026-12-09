#!/usr/bin/env python3
"""Offline root key ceremony and keyset issuance tool for SmithGuard v3 dual signing.

Security boundary:
- Offline root keys stay strictly on the operator workstation in a mode-0700 private
  directory (mode-0600 files) and must NEVER be copied to EC2 or committed to Git.
- Only the online assessment signing key (v3-online-signing.json) and the public
  root-signed keyset files (000000001.keyset, ...) are provisioned to the API host.
- Private key material is never printed to stdout or stderr.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

from smithguard.identifiers import canonical_json_bytes, pretty_json_bytes
from smithguard.verification_v3 import (
    V3AssessmentSigner,
    build_keyset_packet,
    canonical_digest,
    decode_private_pair,
    encode_private_pair,
    generate_key_pair,
)

DEFAULT_DEPLOYMENT = "https://api.smithguard.io"
DEFAULT_VALID_DAYS = 180


def _ensure_dir(path: Path, *, mode: int) -> None:
    path.mkdir(parents=True, exist_ok=True)
    os.chmod(path, mode)


def _write_exclusive(path: Path, data: bytes, *, mode: int) -> None:
    flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL
    fd = os.open(path, flags, mode)
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except BaseException:
        path.unlink(missing_ok=True)
        raise


def _format_utc(value: datetime) -> str:
    return value.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def run_bootstrap_ceremony(
    *,
    root_secrets_dir: Path,
    online_secrets_dir: Path,
    public_dir: Path,
    deployment: str = DEFAULT_DEPLOYMENT,
    valid_days: int = DEFAULT_VALID_DAYS,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Generate offline root + online assessment keys and sign Keyset v1."""
    if not 1 <= valid_days <= 365:
        raise ValueError("valid_days must be between 1 and 365")
    issued_at = (now or datetime.now(UTC)).astimezone(UTC).replace(microsecond=0)
    expires_at = issued_at + timedelta(days=valid_days)

    _ensure_dir(root_secrets_dir, mode=0o700)
    _ensure_dir(online_secrets_dir, mode=0o700)
    _ensure_dir(public_dir, mode=0o755)

    root_key_path = root_secrets_dir / "v3-root-keys.json"
    online_key_path = online_secrets_dir / "v3-online-signing.json"
    keyset_path = public_dir / "000000001.keyset"
    pin_path = public_dir / "bootstrap-pin.json"

    for target in (root_key_path, online_key_path, keyset_path, pin_path):
        if target.exists():
            raise FileExistsError(f"refusing to overwrite existing ceremony artifact: {target}")

    roots = generate_key_pair()
    online = generate_key_pair()

    packet = build_keyset_packet(
        roots,
        online,
        deployment=deployment,
        issued=_format_utc(issued_at),
        expires=_format_utc(expires_at),
    )
    keyset_bytes = canonical_json_bytes(packet)
    signed_body = packet["signed"]
    bootstrap_pin = {
        "deployment": signed_body["deployment"],
        "version": signed_body["version"],
        "digest": canonical_digest(signed_body),
        "roots": signed_body["roots"],
    }

    root_bytes = encode_private_pair(roots, role="root")
    online_bytes = encode_private_pair(online, role="assessment")

    # Self-verify before persisting any files.
    signer = V3AssessmentSigner.from_memory(
        decode_private_pair(online_bytes, expected_role="assessment"),
        [keyset_bytes],
    )
    if not signer.is_valid_at(issued_at):
        raise RuntimeError("newly issued v3 keyset failed self-verification")

    _write_exclusive(root_key_path, root_bytes, mode=0o600)
    _write_exclusive(online_key_path, online_bytes, mode=0o600)
    _write_exclusive(keyset_path, keyset_bytes, mode=0o644)
    _write_exclusive(pin_path, pretty_json_bytes(bootstrap_pin), mode=0o644)

    # Re-verify directly from written files.
    loaded = V3AssessmentSigner.from_files(online_key_path.read_bytes(), public_dir)
    if loaded.current_version != 1:
        raise RuntimeError("loaded v3 keyset version mismatch")

    return {
        "deployment": deployment,
        "version": 1,
        "issued": signed_body["issued"],
        "expires": signed_body["expires"],
        "keyset_digest": bootstrap_pin["digest"],
        "root_key_ids": [canonical_digest(pub) for pub in signed_body["roots"]],
        "online_key_ids": [canonical_digest(pub) for pub in signed_body["online"]["keys"]],
        "files": {
            "root_keys": str(root_key_path),
            "online_signing_key": str(online_key_path),
            "keyset": str(keyset_path),
            "bootstrap_pin": str(pin_path),
        },
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description="Run the offline root key ceremony for SmithGuard v3 dual signing.",
    )
    parser.add_argument(
        "--root-secrets-dir",
        type=Path,
        required=True,
        help="Private mode-0700 directory for offline root keys (never copy to EC2).",
    )
    parser.add_argument(
        "--online-secrets-dir",
        type=Path,
        required=True,
        help="Private mode-0700 directory for online assessment signing key staging.",
    )
    parser.add_argument(
        "--public-dir",
        type=Path,
        required=True,
        help="Directory for public signed keyset (000000001.keyset) and bootstrap-pin.json.",
    )
    parser.add_argument(
        "--deployment",
        default=DEFAULT_DEPLOYMENT,
        help=f"Deployment HTTPS origin (default: {DEFAULT_DEPLOYMENT}).",
    )
    parser.add_argument(
        "--valid-days",
        type=int,
        default=DEFAULT_VALID_DAYS,
        help=f"Keyset validity window in days (default: {DEFAULT_VALID_DAYS}).",
    )
    args = parser.parse_args(argv)
    summary = run_bootstrap_ceremony(
        root_secrets_dir=args.root_secrets_dir.resolve(),
        online_secrets_dir=args.online_secrets_dir.resolve(),
        public_dir=args.public_dir.resolve(),
        deployment=args.deployment,
        valid_days=args.valid_days,
    )
    sys.stdout.write(json.dumps(summary, indent=2) + "\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
