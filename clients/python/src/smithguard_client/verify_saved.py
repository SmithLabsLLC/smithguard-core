"""Offline verification of an explicitly selected public v3 response. No network access."""

import argparse
import json
from datetime import UTC, datetime
from pathlib import Path

from smithguard_client import verification
from smithguard_client import verification_v3 as v3


def read(path, limit):
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    if not 0 < len(data) <= limit:
        raise ValueError("file size")
    return data


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--store", type=Path, required=True)
    parser.add_argument("--coordinate", type=Path, required=True)
    parser.add_argument("--keyset", type=Path, action="append", required=True)
    parser.add_argument("--response", type=Path, required=True)
    parser.add_argument("--content-type", choices=[v3.PROFILE_MEDIA_TYPE], required=True)
    args = parser.parse_args(argv)
    try:
        if len(args.keyset) > v3.MAX_KEYSET_HISTORY:
            raise ValueError("history")
        pin = v3.public_pin()
        now = datetime.now(UTC)
        version = v3.accept_chain(args.store, pin, [read(p, 65536) for p in args.keyset], now=now)[
            "version"
        ]
        payload = v3.verify_assessment(
            args.store,
            pin,
            read(args.response, 4194304),
            coordinate=verification.strict_json(read(args.coordinate, 8192)),
            now=datetime.now(UTC),
            media_type=args.content_type,
        )
    except Exception:
        parser.error("Verification failed. Check response, artifact, clock and key history.")
    print(
        json.dumps(
            {
                "verified": True,
                "keyset_version": version,
                "artifact": payload["artifact"],
                "result": payload["result"],
                "coverage": payload["coverage"],
                "freshness": payload["source_freshness"],
            }
        )
    )


if __name__ == "__main__":
    main()
