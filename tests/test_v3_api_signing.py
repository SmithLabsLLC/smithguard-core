"""End-to-end tests for opt-in v3 dual-signed assessments, keyset endpoints, and ceremony."""

from __future__ import annotations

import json
import os
import stat
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from sqlalchemy.orm import sessionmaker

import smithguard.api as api_module
import smithguard.runtime as runtime_module
from smithguard.anonymous_quota import AnonymousQuotaStore
from smithguard.api import create_public_beta_app
from smithguard.feeds import SnapshotSigner
from smithguard.identifiers import canonical_json_bytes
from smithguard.runtime import (
    DEFAULT_AUTHORITY_POLICY,
    DEFAULT_GOVERNANCE_POLICY,
    DEFAULT_RIGHTS_REGISTER,
    RuntimeConfig,
    RuntimeConfigurationError,
    api_main,
    load_runtime_config,
)
from smithguard.verification_v3 import (
    PROFILE_MEDIA_TYPE,
    V3AssessmentSigner,
    V3KeysetExpiredError,
    accepts_v3_profile,
    build_keyset_packet,
    canonical_digest,
    decode_private_pair,
    encode_private_pair,
    generate_key_pair,
)
from tests.api_client import TestClient
from tools.v3_key_ceremony import main as ceremony_main
from tools.v3_key_ceremony import run_bootstrap_ceremony

NOW = datetime(2026, 12, 9, 14, 0, tzinfo=UTC)
DEPLOYMENT = "https://api.smithguard.io"
ROOT = Path(__file__).resolve().parents[1]


def _make_v3_bundle(
    *,
    now: datetime = NOW,
    valid_days: int = 180,
) -> tuple[V3AssessmentSigner, dict, bytes]:
    roots = generate_key_pair()
    online = generate_key_pair()
    issued = now.replace(microsecond=0).isoformat().replace("+00:00", "Z")
    expires = (
        (now + timedelta(days=valid_days)).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    )
    packet = build_keyset_packet(
        roots,
        online,
        deployment=DEPLOYMENT,
        issued=issued,
        expires=expires,
    )
    raw_keyset = canonical_json_bytes(packet)
    signed_body = packet["signed"]
    pin = {
        "deployment": DEPLOYMENT,
        "version": 1,
        "digest": canonical_digest(signed_body),
        "roots": signed_body["roots"],
    }
    signer = V3AssessmentSigner.from_memory(online, [raw_keyset])
    return signer, pin, raw_keyset


def _make_app(
    database,
    *,
    clock_box: list[datetime],
    v3_signer: V3AssessmentSigner | None = None,
):
    return create_public_beta_app(
        session_factory=sessionmaker(database.engine),
        signer=SnapshotSigner.ephemeral(),
        base_url=DEPLOYMENT,
        clock=lambda: clock_box[0],
        anonymous_quota_store=AnonymousQuotaStore(),
        anonymous_quota_secret=b"synthetic-v3-api-quota-secret-32!",
        trusted_proxy_header=True,
        v3_signer=v3_signer,
    )


def test_accepts_v3_profile_negotiation_is_strict() -> None:
    assert accepts_v3_profile(PROFILE_MEDIA_TYPE)
    assert accepts_v3_profile(f"application/json; q=0.5, {PROFILE_MEDIA_TYPE}; q=1.0")
    assert accepts_v3_profile(f" {PROFILE_MEDIA_TYPE.upper()} ; Q=0.8 ")
    assert not accepts_v3_profile(None)
    assert not accepts_v3_profile("")
    assert not accepts_v3_profile("*/*")
    assert not accepts_v3_profile("application/json")
    assert not accepts_v3_profile("application/*")
    assert not accepts_v3_profile(f"{PROFILE_MEDIA_TYPE}; q=0")
    assert not accepts_v3_profile(f"{PROFILE_MEDIA_TYPE}; q=0.000")
    assert not accepts_v3_profile(f"{PROFILE_MEDIA_TYPE}; q=1.5")
    assert not accepts_v3_profile(f"{PROFILE_MEDIA_TYPE}; version=3")


def test_private_key_pair_serialization_roundtrip_and_role_guard() -> None:
    keys = generate_key_pair()
    encoded = encode_private_pair(keys, role="assessment")
    decoded = decode_private_pair(encoded, expected_role="assessment")
    assert decoded[0].public_key().public_bytes_raw() == keys[0].public_key().public_bytes_raw()
    assert decoded[1].public_key().public_bytes_raw() == keys[1].public_key().public_bytes_raw()
    with pytest.raises(ValueError, match="role mismatch"):
        decode_private_pair(encoded, expected_role="root")


def test_v3_signer_validates_chain_rotation_and_rejects_mismatch() -> None:
    roots_v1 = generate_key_pair()
    roots_v2 = generate_key_pair()
    online_v1 = generate_key_pair()
    online_v2 = generate_key_pair()
    issued = NOW.isoformat().replace("+00:00", "Z")
    expires = (NOW + timedelta(days=90)).isoformat().replace("+00:00", "Z")
    p1 = build_keyset_packet(
        roots_v1,
        online_v1,
        deployment=DEPLOYMENT,
        issued=issued,
        expires=expires,
    )
    p2 = build_keyset_packet(
        roots_v2,
        online_v2,
        deployment=DEPLOYMENT,
        issued=issued,
        expires=expires,
        previous=p1["signed"],
        old_roots=roots_v1,
    )
    signer = V3AssessmentSigner.from_memory(
        online_v2,
        [canonical_json_bytes(p1), canonical_json_bytes(p2)],
    )
    assert signer.current_version == 2
    assert signer.keyset_bytes(1) == canonical_json_bytes(p1)
    assert signer.keyset_bytes(2) == canonical_json_bytes(p2)
    assert signer.keyset_bytes(3) is None

    with pytest.raises(ValueError, match="do not match"):
        V3AssessmentSigner.from_memory(
            online_v1, [canonical_json_bytes(p1), canonical_json_bytes(p2)]
        )

    with pytest.raises(V3KeysetExpiredError):
        signer.sign_assessment(
            {"artifact": {"ecosystem": "npm", "name": "a", "version": "1.0.0"}},
            now=NOW + timedelta(days=91),
        )


def test_unconfigured_v3_fails_closed_with_406_and_never_downgrades(database) -> None:
    clock = [NOW]
    with TestClient(
        _make_app(database, clock_box=clock, v3_signer=None),
        base_url=DEPLOYMENT,
        client=("127.0.0.1", 50000),
        headers={"X-Forwarded-For": "8.8.8.8"},
    ) as client:
        assert client.get("/v1/keyset.json").status_code == 404
        assert client.get("/v1/keysets/1.json").status_code == 404

        req = {"ecosystem": "npm", "name": "event-stream", "version": "3.3.6"}
        v2_resp = client.post("/v1/artifacts/assess", json=req)
        assert v2_resp.status_code == 200
        assert v2_resp.json()["schema_version"] == "2.5.0"

        v3_resp = client.post(
            "/v1/artifacts/assess",
            json=req,
            headers={"Accept": PROFILE_MEDIA_TYPE},
        )
        assert v3_resp.status_code == 406
        assert v3_resp.json()["error"]["code"] == "v3_signing_unavailable"
        assert v3_resp.headers["vary"] == "Accept"

        v3_get = client.get(
            "/v1/artifacts/assess",
            params=req,
            headers={"Accept": PROFILE_MEDIA_TYPE},
        )
        assert v3_get.status_code == 406
        assert "Accept" in v3_get.headers["vary"]
        assert "Origin" in v3_get.headers["vary"]


def test_configured_v3_serves_keysets_and_verifiable_dual_signed_assessments(
    database, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(api_module, "assessment_watermark", lambda _session: "unchanged")
    monkeypatch.syspath_prepend(str(ROOT / "clients/python/src"))
    from smithguard_client import verification as client_v2
    from smithguard_client import verification_v3 as client_v3

    clock = [NOW]
    v3_signer, pin, raw_keyset = _make_v3_bundle(now=NOW)
    coord = {"ecosystem": "npm", "name": "event-stream", "version": "3.3.6"}

    with TestClient(
        _make_app(database, clock_box=clock, v3_signer=v3_signer),
        base_url=DEPLOYMENT,
        client=("127.0.0.1", 50000),
        headers={"X-Forwarded-For": "8.8.8.8"},
    ) as client:
        # 1. Keyset endpoints serve exact signed bytes and pass client anti-rollback acceptance.
        ks_current = client.get("/v1/keyset.json")
        assert ks_current.status_code == 200
        assert ks_current.content == raw_keyset
        ks_v1 = client.get("/v1/keysets/1.json")
        assert ks_v1.status_code == 200
        assert ks_v1.content == raw_keyset
        assert client.get("/v1/keysets/2.json").status_code == 404
        assert client.get("/v1/keysets/0.json").status_code == 400
        assert client.get("/").json()["quick_start"]["keyset"] == "/v1/keyset.json"

        trust_dir = tmp_path / "client-trust"
        accepted = client_v3.accept_keyset(trust_dir, pin, ks_current.content, now=NOW)
        assert accepted["version"] == 1

        # 2. Default request remains exact 2.5.0 Ed25519 assessment (no Vary: Accept added).
        v2_key_raw = client.get("/v1/public-key.json").content
        v2_resp = client.post("/v1/artifacts/assess", json=coord)
        assert v2_resp.status_code == 200
        assert v2_resp.headers["content-type"].startswith("application/json")
        assert "vary" not in v2_resp.headers
        expected_artifact = v2_resp.json()["artifact"]
        assert expected_artifact["ecosystem"] == "npm"
        assert expected_artifact["name"] == "event-stream"
        assert expected_artifact["version"] == "3.3.6"
        client_v2.verify_assessment(
            v2_resp.content,
            expected_artifact=expected_artifact,
            key_raw=v2_key_raw,
            now=NOW,
        )

        # 3. Opt-in v3 request hits the cached 2.5.0 assessment and dual-signs it cleanly.
        v3_hit = client.post(
            "/v1/artifacts/assess",
            json=coord,
            headers={"Accept": PROFILE_MEDIA_TYPE},
        )
        assert v3_hit.status_code == 200
        assert v3_hit.headers["content-type"] == PROFILE_MEDIA_TYPE
        assert v3_hit.headers["x-smithguard-cache"] == "hit"
        assert v3_hit.headers["vary"] == "Accept"
        from jsonschema import Draft202012Validator

        spec = json.loads(
            (ROOT / "src/smithguard/generated_artifacts/openapi-public-beta.json").read_bytes()
        )
        for name, value in (("V3Keyset", ks_current.json()), ("V3Assessment", v3_hit.json())):
            validator = Draft202012Validator(
                {"components": spec["components"], "$ref": "#/components/schemas/" + name}
            )
            validator.validate(value)
            assert not validator.is_valid(dict(value, signatures=value["signatures"][::-1]))
            assert not validator.is_valid(dict(value, signatures=value["signatures"][:1]))
            assert not validator.is_valid(dict(value, extra=True))
        value["signed"]["payload"]["signature"] = v2_resp.json()["signature"]
        assert not validator.is_valid(value)
        verified_hit = client_v3.verify_assessment(
            trust_dir,
            pin,
            v3_hit.content,
            coordinate=expected_artifact,
            now=NOW,
            media_type=v3_hit.headers["content-type"],
        )
        assert verified_hit["schema_version"] == "2.5.0"
        assert "signature" not in verified_hit

        stateless = client_v3.verify_assessment_stateless(
            pin,
            [ks_v1.content],
            v3_hit.content,
            coordinate=expected_artifact,
            now=NOW,
            media_type=v3_hit.headers["content-type"],
        )
        assert stateless.signatures_valid is True
        assert stateless.rollback_protection == "not_verified_stateless"
        assert stateless.current_decision_authorized is False

        # 4. Cache-miss opt-in v3 on GET also works and primes cache for default 2.5.0!
        coord2 = {"ecosystem": "npm", "name": "lodash", "version": "4.17.21"}
        v3_miss = client.get(
            "/v1/artifacts/assess",
            params=coord2,
            headers={"Accept": PROFILE_MEDIA_TYPE},
        )
        assert v3_miss.status_code == 200
        assert v3_miss.headers["content-type"] == PROFILE_MEDIA_TYPE
        assert "x-smithguard-cache" not in v3_miss.headers
        assert v3_miss.headers["vary"] == "Accept, Origin"
        expected_artifact2 = v3_miss.json()["signed"]["artifact"]
        assert expected_artifact2["name"] == "lodash"
        assert expected_artifact2["version"] == "4.17.21"
        verified_miss = client_v3.verify_assessment(
            trust_dir,
            pin,
            v3_miss.content,
            coordinate=expected_artifact2,
            now=NOW,
            media_type=v3_miss.headers["content-type"],
        )
        assert verified_miss["artifact"] == expected_artifact2

        # Subsequent default 2.5.0 request gets a valid cache hit with Ed25519 signature.
        v2_hit = client.post("/v1/artifacts/assess", json=coord2)
        assert v2_hit.status_code == 200
        assert v2_hit.headers["x-smithguard-cache"] == "hit"
        client_v2.verify_assessment(
            v2_hit.content,
            expected_artifact=expected_artifact2,
            key_raw=v2_key_raw,
            now=NOW,
        )

        # 5. Unsigned compact summary endpoint ignores v3 Accept and stays compact JSON.
        summary_resp = client.post(
            "/v1/artifacts/assessment-summary",
            json=coord,
            headers={"Accept": PROFILE_MEDIA_TYPE},
        )
        assert summary_resp.status_code == 200
        assert summary_resp.headers["content-type"].startswith("application/json")
        assert "summary_schema_version" in summary_resp.json()
        assert "signatures" not in summary_resp.json()

        # 6. Expired keyset fails closed with HTTP 503, NEVER downgrades to 2.5.0.
        clock[0] = NOW + timedelta(days=181)
        expired_resp = client.post(
            "/v1/artifacts/assess",
            json=coord,
            headers={"Accept": PROFILE_MEDIA_TYPE},
        )
        assert expired_resp.status_code == 503
        assert expired_resp.json()["error"]["code"] == "v3_keyset_expired"
        assert expired_resp.headers["vary"] == "Accept"


def test_ceremony_cli_and_runtime_wiring(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.syspath_prepend(str(ROOT / "clients/python/src"))
    from smithguard_client import verification_v3 as client_v3

    root_dir = tmp_path / "root-secrets"
    online_dir = tmp_path / "online-secrets"
    public_dir = tmp_path / "public-keysets"

    rc = ceremony_main(
        [
            "--root-secrets-dir",
            str(root_dir),
            "--online-secrets-dir",
            str(online_dir),
            "--public-dir",
            str(public_dir),
            "--deployment",
            DEPLOYMENT,
            "--valid-days",
            "180",
        ]
    )
    assert rc == 0
    stdout = capsys.readouterr().out
    summary = json.loads(stdout)
    assert summary["version"] == 1
    assert "ed25519_private_key_base64" not in stdout
    assert "mldsa65_seed_base64" not in stdout

    assert stat.S_IMODE(root_dir.stat().st_mode) == 0o700
    assert stat.S_IMODE(online_dir.stat().st_mode) == 0o700
    root_key_file = root_dir / "v3-root-keys.json"
    online_key_file = online_dir / "v3-online-signing.json"
    assert stat.S_IMODE(root_key_file.stat().st_mode) == 0o600
    assert stat.S_IMODE(online_key_file.stat().st_mode) == 0o600

    # Refuses overwrite if re-invoked on the same directory.
    with pytest.raises(FileExistsError):
        run_bootstrap_ceremony(
            root_secrets_dir=root_dir,
            online_secrets_dir=online_dir,
            public_dir=public_dir,
        )

    # Bootstrap pin contains zero private material and validates the issued keyset.
    pin = json.loads((public_dir / "bootstrap-pin.json").read_text(encoding="utf-8"))
    assert set(pin) == {"deployment", "version", "digest", "roots"}
    keyset_raw = (public_dir / "000000001.keyset").read_bytes()
    client_v3.accept_keyset(tmp_path / "verify-store", pin, keyset_raw, now=datetime.now(UTC))

    # Runtime configuration rejects half-configured v3 paths and loads valid ones cleanly.
    monkeypatch.setenv(
        "SMITHGUARD_DATABASE_URL",
        "postgresql+psycopg://smithguard@/smithguard?host=/run/postgresql",
    )
    monkeypatch.setenv("SMITHGUARD_V3_SIGNING_KEY_FILE", str(online_key_file))
    monkeypatch.delenv("SMITHGUARD_V3_KEYSET_DIR", raising=False)
    cfg = load_runtime_config()
    assert cfg.v3_signing_key_path == online_key_file
    assert cfg.v3_keyset_dir is None

    # Half-configured api_main exits 2 (configuration error).
    full_cfg = RuntimeConfig(
        database_url="postgresql+psycopg://smithguard@/smithguard?host=/run/postgresql",
        evidence_root=None,
        rights_register_path=DEFAULT_RIGHTS_REGISTER,
        authority_policy_path=DEFAULT_AUTHORITY_POLICY,
        governance_policy_path=DEFAULT_GOVERNANCE_POLICY,
        signing_key_path=tmp_path / "v2.key",
        xai_key_path=None,
        spend_policy_path=None,
        base_url=DEPLOYMENT,
        bind_host="127.0.0.1",
        bind_port=8771,
        snapshot_root=tmp_path / "snapshots",
        quota_secret_path=tmp_path / "quota.key",
        anonymous_quota_path=tmp_path / "quota" / "quota.sqlite3",
        unix_socket=tmp_path / "api.sock",
        v3_signing_key_path=online_key_file,
        v3_keyset_dir=None,
    )
    full_cfg.snapshot_root.mkdir(mode=0o750)
    full_cfg.anonymous_quota_path.parent.mkdir(mode=0o700)
    v2_raw = b"v" * 32
    (tmp_path / "v2.key").write_bytes(v2_raw)
    os.chmod(tmp_path / "v2.key", 0o600)
    (tmp_path / "quota.key").write_bytes(b"q" * 32)
    os.chmod(tmp_path / "quota.key", 0o600)

    monkeypatch.setattr(runtime_module, "load_runtime_config", lambda **_kwargs: full_cfg)
    assert api_main() == 2

    # Fully configured api_main loads V3AssessmentSigner and passes it to create_public_beta_app.
    valid_cfg = replace(full_cfg, v3_keyset_dir=public_dir)
    captured: dict[str, object] = {}
    monkeypatch.setattr(runtime_module, "load_runtime_config", lambda **_kwargs: valid_cfg)
    monkeypatch.setattr(runtime_module, "_engine", lambda _cfg: "synthetic-engine")
    monkeypatch.setattr(runtime_module, "_session_factory", lambda _eng: "synthetic-sf")
    monkeypatch.setattr(
        runtime_module,
        "create_public_beta_app",
        lambda **kwargs: captured.update(kwargs) or "synthetic-app",
    )
    monkeypatch.setattr(runtime_module.uvicorn, "run", lambda *_a, **_kw: None)
    assert api_main() == 0
    assert isinstance(captured["v3_signer"], V3AssessmentSigner)
    assert captured["v3_signer"].current_version == 1

    # World-readable online signing key fails closed (exit 2).
    os.chmod(online_key_file, 0o644)
    assert api_main() == 2
    os.chmod(online_key_file, 0o600)

    # Relative path is rejected by load_runtime_config.
    monkeypatch.setenv("SMITHGUARD_V3_SIGNING_KEY_FILE", "relative.json")
    with pytest.raises(RuntimeConfigurationError, match="absolute path"):
        load_runtime_config()
