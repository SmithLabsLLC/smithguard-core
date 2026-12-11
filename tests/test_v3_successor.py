from datetime import UTC, datetime, timedelta

import pytest

from smithguard.identifiers import canonical_json_bytes
from smithguard.verification_v3 import (
    V3AssessmentSigner,
    build_keyset_packet,
    canonical_digest,
    encode_private_pair,
    generate_key_pair,
    public_key_pair,
)
from tools.v3_successor import main, successor


@pytest.mark.parametrize("rotate", [True, False])
def test_successor_with_public_online_pair(rotate, tmp_path):
    roots, online, next_online = (generate_key_pair() for _ in range(3))
    now = datetime.now(UTC)
    first = build_keyset_packet(
        roots,
        online,
        deployment="https://example.org",
        issued=(now - timedelta(days=1)).isoformat(),
        expires=(now + timedelta(days=1)).isoformat(),
    )
    pin = canonical_digest(first["signed"])
    new = generate_key_pair() if rotate else None
    pub = public_key_pair(next_online)
    packet = successor(first, pin, roots, pub, now, new_roots=new)
    assert bool(packet["rotation"]) == rotate
    raws = list(map(canonical_json_bytes, [first, packet]))
    assert V3AssessmentSigner.from_memory(next_online, raws).current_version == 2
    with pytest.raises(ValueError):
        V3AssessmentSigner.from_memory(online, raws)
    for wrong, key in [
        (pin, public_key_pair(online)),
        ("0" * 64, pub),
        (pin, public_key_pair(roots)),
    ]:
        with pytest.raises(ValueError):
            successor(first, wrong, roots, key, now)
    args = ["--expected-digest", pin, "--output", str(tmp_path / "issued")]
    for k, data in [
        ("previous", raws[0]),
        ("roots", encode_private_pair(roots, role="root")),
        ("online-public", canonical_json_bytes(pub)),
    ]:
        p = tmp_path / k
        p.write_bytes(data)
        p.chmod(0o600)
        args += ["--" + k, str(p)]
    main(args)
    initial = (tmp_path / "issued").read_bytes()
    assert V3AssessmentSigner.from_memory(next_online, [raws[0], initial]).current_version == 2
    with pytest.raises(SystemExit):
        main(args)
    assert (tmp_path / "issued").read_bytes() == initial
