"""Create one successor using authorized roots and only the PUBLIC online pair."""

import argparse
import os
import stat
from datetime import UTC, datetime, timedelta
from pathlib import Path

from smithguard.identifiers import canonical_json_bytes
from smithguard.verification_v3 import (
    MAX_KEYSET_BYTES,
    MAX_KEYSET_HISTORY,
    _strict_json,
    _validate_keyset_packet_shape,
    canonical_digest,
    check_time_window,
    decode_private_pair,
    public_key_pair,
    sign_dual,
    validate_public_pair,
    verify_dual_signatures,
)


def successor(previous, expected_digest, roots, online, now, *, new_roots=None):
    # The caller provides the independently authenticated latest digest.
    old = _validate_keyset_packet_shape(previous)
    if canonical_digest(old) != expected_digest or old["version"] >= MAX_KEYSET_HISTORY:
        raise ValueError("wrong predecessor or history exhausted")
    if public_key_pair(roots) != old["roots"]:
        raise ValueError("wrong current roots")
    check_time_window(old["issued"], old["expires"], now)
    validate_public_pair(online)
    signing = new_roots or roots
    target = public_key_pair(signing)
    for key in online:
        if (
            key in old["roots"] + old["online"]["keys"] + target
            or canonical_digest(key) in old["revoked"]
        ):
            raise ValueError("reused or revoked key")
    if any(
        key in old["online"]["keys"] or canonical_digest(key) in old["revoked"] for key in target
    ):
        raise ValueError("invalid root")
    start = now.astimezone(UTC).replace(microsecond=0)
    window = {
        "issued": start.isoformat().replace("+00:00", "Z"),
        "expires": (start + timedelta(days=180)).isoformat().replace("+00:00", "Z"),
    }
    body = {
        **old,
        **window,
        "version": old["version"] + 1,
        "previous": expected_digest,
        "roots": target,
        "online": {"role": "assessment", "keys": online, **window},
    }
    packet = {
        "signed": body,
        "signatures": sign_dual(body, roots),
        "rotation": sign_dual(body, signing) if target != old["roots"] else [],
    }
    _validate_keyset_packet_shape(packet)
    verify_dual_signatures(body, packet["signatures"], old["roots"])
    if packet["rotation"]:
        verify_dual_signatures(body, packet["rotation"], target)
    return packet


def read(path, *, private=False):
    with os.fdopen(os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK), "rb") as f:
        meta = os.fstat(f.fileno())
        if not stat.S_ISREG(meta.st_mode) or (
            private and (meta.st_uid != os.getuid() or meta.st_mode & 0o077)
        ):
            raise ValueError("file ownership or permissions")
        data = f.read(MAX_KEYSET_BYTES + 1)
        if len(data) > MAX_KEYSET_BYTES:
            raise ValueError("oversized input")
        return decode_private_pair(data, expected_role="root") if private else _strict_json(data)


def main(argv=None):
    p = argparse.ArgumentParser(description=__doc__)
    for name in ("previous", "roots", "online-public", "output", "new-roots"):
        p.add_argument("--" + name, type=Path, required=name != "new-roots")
    p.add_argument("--expected-digest", required=True)
    args = p.parse_args(argv)
    try:
        packet = successor(
            read(args.previous),
            args.expected_digest,
            read(args.roots, private=True),
            read(args.online_public),
            datetime.now(UTC),
            new_roots=read(args.new_roots, private=True) if args.new_roots else None,
        )
        raw = canonical_json_bytes(packet)
        if len(raw) > MAX_KEYSET_BYTES:
            raise ValueError("oversized packet")
        with args.output.open("xb") as f:
            f.write(raw)
            f.flush()
            os.fsync(f.fileno())
        print(canonical_digest(packet["signed"]))
    except Exception:
        p.error("Successor refused. Verify inputs, output path, and key custody privately.")


if __name__ == "__main__":
    main()
