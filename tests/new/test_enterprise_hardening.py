"""Regression tests for Pass-1 enterprise security and reliability hardening."""
from __future__ import annotations

import ipaddress
import time
from pathlib import Path

import pytest


def test_runtime_search_empty_env_does_not_fall_back_to_host_environ(monkeypatch, tmp_path):
    from second_shift_runtime.skills import SkillContext, SkillError
    from second_shift_runtime.skills.search import WebSearch

    monkeypatch.setenv("BRAVE_SEARCH_API_KEY", "host-secret-should-never-leak")
    ctx = SkillContext(output_dir=tmp_path, env={})
    with pytest.raises(SkillError):
        WebSearch().run({"query": "test"}, ctx)


def test_factory_definition_rejects_operator_env_key_in_skill_settings():
    from maverick.factory import FactoryError, definitions

    raw = {
        "name": "Test Agent",
        "purpose": "Look up docs",
        "instructions": "Answer questions.",
        "model": {"provider": "openai", "model": "gpt-4o-mini"},
        "skills": [
            {"name": "web_search", "risk": "low", "settings": {"api_key_env": "SECOND_SHIFT_PG_DSN"}},
        ],
        "limits": {"max_steps": 4, "max_seconds": 30},
    }
    with pytest.raises(FactoryError):
        definitions.validate(raw)


@pytest.mark.parametrize("addr", [
    "::ffff:100.64.0.1",
    "::ffff:100.127.255.254",
    "::ffff:169.254.169.254",
    "::ffff:127.0.0.1",
    "::ffff:10.0.0.5",
    "100.64.1.10",
])
def test_ssrf_blocks_ipv4_mapped_cgnat_and_private_ranges(addr):
    from maverick.tools._ssrf import address_is_blocked

    assert address_is_blocked(ipaddress.ip_address(addr)) is True


@pytest.mark.parametrize("bad_tenant", ["__default__", "__maverick_no_tenant__", "__active__"])
def test_canonical_tenant_id_rejects_internal_sentinels(bad_tenant):
    from maverick.paths import canonical_tenant_id

    with pytest.raises(ValueError):
        canonical_tenant_id(bad_tenant)


def test_tenant_egress_fails_closed_on_read_error(monkeypatch):
    from maverick import config
    from maverick.tenant import egress

    monkeypatch.setattr(config, "load_config", lambda *a, **kw: (_ for _ in ()).throw(RuntimeError("boom")))
    result = egress.load_tenant_egress("acme")
    assert result == {"deny": ["*"]}


def test_secret_provider_file_containment_and_size_cap(tmp_path, monkeypatch):
    from maverick import secret_provider

    secret_dir = tmp_path / "secrets"
    secret_dir.mkdir()
    outside = tmp_path / "outside.txt"
    outside.write_text("top-secret", encoding="utf-8")
    link = secret_dir / "escape"
    link.symlink_to(outside)
    huge = secret_dir / "huge"
    huge.write_bytes(b"a" * (70 * 1024))
    good = secret_dir / "valid"
    good.write_text("good-value\n", encoding="utf-8")

    monkeypatch.setenv("MAVERICK_SECRETS_DIR", str(secret_dir))
    assert secret_provider._from_file("valid") == "good-value"
    assert secret_provider._from_file("escape") is None
    assert secret_provider._from_file("huge") is None


def test_secret_detector_redacts_second_shift_credentials():
    from maverick.safety import secret_detector

    sample = (
        "token1=ss-rest-AbCdEf1234567890_xyz "
        "token2=lwk_1234567890abcdef1234 "
        "token3=ssdev1_abcdef0123456789 "
        "second_shift_flow_approval_token=secretvalue123456"
    )
    scrubbed = secret_detector.redact(sample)
    assert "ss-rest-AbCdEf1234567890_xyz" not in scrubbed
    assert "lwk_1234567890abcdef1234" not in scrubbed
    assert "ssdev1_abcdef0123456789" not in scrubbed
    assert "secretvalue123456" not in scrubbed


def test_teams_link_code_entropy_and_throttle(tmp_path, monkeypatch):
    import uuid

    from maverick import paths, teams_identity

    monkeypatch.setenv("MAVERICK_HOME", str(tmp_path))
    monkeypatch.setattr(paths, "current_tenant_id", lambda: None)

    code = teams_identity.issue_link_code("user:alice", actor="admin")
    assert len(code) == 32
    assert all(ch in "0123456789ABCDEF" for ch in code)

    tid = str(uuid.uuid4())
    for _ in range(5):
        assert teams_identity.redeem_link_code("0" * 32, tid) is None
    # After 5 failures, even the valid code is throttled for this teams_id.
    assert teams_identity.redeem_link_code(code, tid) is None


def test_oidc_rejects_non_https_explicit_endpoints():
    from maverick import oidc

    cfg = oidc.OIDCConfig(
        enabled=True,
        issuer="https://login.example.com/tenant/v2.0",
        client_id="cid",
        authorization_endpoint="http://login.example.com/authorize",
        token_endpoint="https://login.example.com/token",
        jwks_uri="https://login.example.com/keys",
    )
    with pytest.raises(oidc.OIDCError, match="https://"):
        oidc.resolve_endpoints(cfg)


def test_safe_error_path_blocks_protocol_relative_and_backslashes():
    from maverick_dashboard.app import _safe_error_path

    assert _safe_error_path("/approvals") == "/approvals"
    assert _safe_error_path("//evil.example/phish") == "/"
    assert _safe_error_path("/\\evil.example") == "/"
    assert _safe_error_path("https://evil.example") == "/"
    assert _safe_error_path("/ok\r\nInjected: 1") == "/"


def test_static_asset_versioning_supports_subdirectories_and_blocks_traversal(tmp_path):
    from maverick_dashboard.static_asset_versioning import AssetVersions

    fonts = tmp_path / "fonts"
    fonts.mkdir()
    font = fonts / "inter.woff2"
    font.write_bytes(b"woff2-data")
    outside = tmp_path.parent / "secret.txt"
    outside.write_text("nope", encoding="utf-8")

    versions = AssetVersions(tmp_path)
    assert len(versions.version("fonts/inter.woff2")) == 8
    assert versions.version("../secret.txt") == ""
    assert versions.version("/etc/passwd") == ""
    assert versions.version("fonts/.hidden") == ""
    assert versions.version("fonts\\inter.woff2") == ""


def test_factory_settle_interrupted_respects_other_active_worker():
    from maverick.factory import testing

    now = time.time()
    fresh_other_worker = {
        "run_id": "run-other-1",
        "status": "running",
        "worker_id": "other-pid:deadbeef",
        "started_at": now,
        "heartbeat_at": now,
    }
    stale_other_worker = {
        "run_id": "run-other-2",
        "status": "running",
        "worker_id": "other-pid:deadbeef",
        "started_at": now - 600,
        "heartbeat_at": now - 600,
    }
    own_dead_worker = {
        "run_id": "run-own-dead",
        "status": "running",
        "worker_id": testing._WORKER_ID,
        "started_at": now,
        "heartbeat_at": now,
    }
    assert testing._is_stale_running(fresh_other_worker) is False
    assert testing._is_stale_running(stale_other_worker) is True
    assert testing._is_stale_running(own_dead_worker) is True


def test_demo_seed_refuses_non_loopback_without_opt_in():
    from tools import demo_seed

    assert demo_seed._validate_target("http://127.0.0.1:8000/", False) == "http://127.0.0.1:8000"
    assert demo_seed._validate_target("http://localhost:8765", False) == "http://localhost:8765"
    with pytest.raises(SystemExit):
        demo_seed._validate_target("https://prod.example.com", False)
    assert demo_seed._validate_target("https://prod.example.com/", True) == "https://prod.example.com"


def test_m365_and_teams_packagers_reject_private_or_localhost_urls():
    import argparse
    import importlib.util

    m365_spec = importlib.util.spec_from_file_location(
        "m365_build", Path(__file__).resolve().parents[2] / "m365-copilot/build.py",
    )
    m365 = importlib.util.module_from_spec(m365_spec)
    m365_spec.loader.exec_module(m365)

    for bad in ("https://localhost/privacy", "https://127.0.0.1/privacy", "https://169.254.169.254/latest", "http://example.com/p"):
        with pytest.raises(argparse.ArgumentTypeError):
            m365.https_address(bad)
    assert m365.https_address("https://secondshift.example.com/privacy") == "https://secondshift.example.com/privacy"

    teams_spec = importlib.util.spec_from_file_location(
        "teams_build", Path(__file__).resolve().parents[2] / "teams-app/build_package.py",
    )
    teams = importlib.util.module_from_spec(teams_spec)
    teams_spec.loader.exec_module(teams)
    rendered = teams.render(
        "11111111-2222-3333-4444-555555555555",
        "secondshift.example.com",
        privacy_url="https://example.com/privacy",
        terms_url="https://example.com/terms",
    )
    assert "https://example.com/privacy" in rendered
    assert "https://example.com/terms" in rendered
    assert "{{" not in rendered
    with pytest.raises(SystemExit):
        teams.render("11111111-2222-3333-4444-555555555555", "secondshift.example.com", privacy_url="https://localhost/p")


def test_shared_postgres_world_ignores_caller_close_until_forced(monkeypatch):
    import threading
    from types import SimpleNamespace

    from maverick import world_model
    from maverick.world_model_backends import postgres

    closed_timeouts: list[float] = []
    fake_pool = SimpleNamespace(close=lambda timeout=None: closed_timeouts.append(timeout))

    w = object.__new__(postgres.PostgresWorldModel)
    w._pool = fake_pool
    w.conn = None
    w._closed = False
    w._process_shared = True
    w._lock = threading.RLock()

    # Caller close() or `with world:` / close_world_if_owned must NOT close the shared pool
    with w:
        pass
    assert w._closed is False
    assert closed_timeouts == []
    assert world_model.world_is_cached(w) is True
    world_model.close_world_if_owned(w)
    assert w._closed is False
    assert closed_timeouts == []

    # Forced shutdown via close_shared_postgres_worlds MUST close it cleanly
    monkeypatch.setattr(postgres, "_SHARED_WORLDS", {("dsn", True, 2, 5.0): w})
    postgres.close_shared_postgres_worlds(timeout=2.5)
    assert w._closed is True
    assert closed_timeouts == [2.5]
    assert postgres._SHARED_WORLDS == {}


def test_recorder_handles_gzip_responses_and_rejects_oversized_gzip():
    import gzip
    import json
    import sys

    import httpx

    recorder_dir = str(Path(__file__).resolve().parents[2] / "recorder")
    if recorder_dir not in sys.path:
        sys.path.insert(0, recorder_dir)
    import second_shift_recorder as rec

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/big"):
            raw = b'{"data":"' + (b"a" * (70 * 1024)) + b'"}'
        else:
            raw = json.dumps({"record": False, "poll_interval_seconds": 5, "allowed_apps": []}).encode()
        gz = gzip.compress(raw)
        return httpx.Response(
            200,
            content=gz,
            headers={"Content-Encoding": "gzip", "Content-Length": str(len(gz)), "Content-Type": "application/json"},
        )

    with httpx.Client(transport=httpx.MockTransport(handler)) as client:
        r = rec.Recorder("https://secondshift.example.com", "ekr_test", client=client, account="0" * 64)
        ok_resp = r._request("GET", "/api/v1/external/ekko/instructions")
        assert ok_resp is not None
        assert ok_resp.json()["record"] is False
        assert r._request("GET", "/big") is None


def test_bad_token_throttle_picks_rightmost_untrusted_xff_and_caps_memory(monkeypatch):
    from types import SimpleNamespace

    from maverick import proxy_auth
    from maverick_dashboard import app as dash_app

    trusted = {"10.0.0.1", "10.0.0.2"}
    monkeypatch.setattr(proxy_auth, "proxy_trusts", lambda host: host in trusted)
    with dash_app._BAD_TOKEN_LOCK:
        dash_app._BAD_TOKEN_ATTEMPTS.clear()

    try:
        # Rotating the spoofed leftmost XFF must not bypass throttling on the real client (198.51.100.99)
        for i in range(dash_app._BAD_TOKEN_MAX_PER_WINDOW):
            req = SimpleNamespace(
                client=SimpleNamespace(host="10.0.0.1"),
                headers={"x-forwarded-for": f"203.0.113.{i}, 198.51.100.99, 10.0.0.2"},
            )
            assert dash_app._record_bad_token_attempt(req) is False

        throttled_req = SimpleNamespace(
            client=SimpleNamespace(host="10.0.0.1"),
            headers={"x-forwarded-for": "203.0.113.250, 198.51.100.99, 10.0.0.2"},
        )
        assert dash_app._record_bad_token_attempt(throttled_req) is True

        # Verify hard 2048 bucket cap
        for i in range(2100):
            req = SimpleNamespace(client=SimpleNamespace(host=f"192.0.2.{i // 256}.{i % 256}"), headers={})
            dash_app._record_bad_token_attempt(req)
        assert len(dash_app._BAD_TOKEN_ATTEMPTS) <= 2048
    finally:
        with dash_app._BAD_TOKEN_LOCK:
            dash_app._BAD_TOKEN_ATTEMPTS.clear()


@pytest.mark.parametrize("payload", [
    " =1+1",
    "\t=CMD|' /C calc'!A0",
    "\r\n+SUM(A1:A2)",
    "＝HYPERLINK(\"https://evil\")",
    "  -2+3",
])
def test_csv_exports_neutralize_whitespace_and_fullwidth_formulas(payload):
    from maverick_dashboard.audit_page import _cell
    from maverick_dashboard.spend_api import _safe_label

    assert _safe_label(payload).startswith("'")
    assert _cell(payload).startswith("'")


def test_runtime_and_factory_draft_close_owned_model_client(monkeypatch, tmp_path):
    import sys

    runtime_root = str(Path(__file__).resolve().parents[2] / "runtime")
    if runtime_root not in sys.path:
        sys.path.insert(0, runtime_root)
    from types import SimpleNamespace

    from second_shift_runtime import loop as rt_loop
    from second_shift_runtime import models as rt_models
    from second_shift_runtime import skills as rt_skills
    from second_shift_runtime.definition import parse_definition

    from maverick.factory import definitions, draft
    from maverick.factory import models as factory_models

    closed_count = 0

    class FakeModelClient(rt_models.ModelClient):
        def complete(self, system, messages, tools, *, timeout=None):
            raise rt_models.ModelError("simulated error")

        def close(self):
            nonlocal closed_count
            closed_count += 1

    # 1. runtime run_agent closes client built via build_model on error
    defn = parse_definition({
        "id": "closer_agent",
        "name": "Closer Agent",
        "description": "Test closing client",
        "instructions": "Help politely.",
        "model": {
            "provider": "foundry_openai",
            "endpoint_env": "TEST_ENDPOINT",
            "api_key_env": "TEST_API_KEY",
            "deployment": "gpt-4o",
        },
        "governance": {
            "address_env": "TEST_SS_ADDR",
            "agent_key_env": "TEST_SS_KEY",
        },
    })

    class FakeGov:
        stop_reason = ""
        def start(self, *a, **k): return 1
        def start_beating(self): pass
        def beat(self): return True
        def finish(self, *a, **k): pass
        def close(self): pass

    monkeypatch.setattr(rt_loop, "build_model", lambda *a, **k: FakeModelClient())
    res = rt_loop.run_agent(defn, "hello", tmp_path, governance=FakeGov())
    assert res.outcome == "failure"
    assert closed_count == 1

    # 2. factory draft.propose closes client built via build_client on error
    monkeypatch.setattr(definitions, "runtime", lambda: (None, None, rt_models, rt_skills))
    monkeypatch.setattr(factory_models, "require_ready", lambda s: None)
    monkeypatch.setattr(factory_models, "model_settings", lambda s: SimpleNamespace())
    monkeypatch.setattr(factory_models, "build_client", lambda s: FakeModelClient())
    settings = SimpleNamespace(has_prices=False)
    with pytest.raises(draft.FactoryError):
        draft.propose({"purpose": "Answer questions", "users": "", "may": "", "must_not": ""}, settings)
    assert closed_count == 2


def test_request_message_v2_canonical_ascii_parity():
    from maverick.external_identity import SignedTarget, request_message_v2

    msg = request_message_v2(
        "hmac",
        "agent+1&v2",
        "1700000000",
        "deadbeef",
        b"{}",
        SignedTarget("GET", b"/api/v1/external/approvals/7", b"a=1+2&b=caf%C3%A9", "https://example.test"),
    ).decode("ascii")
    # Matches JS asciiJson and .NET EncodeAsciiJsonStringArray: literal & + ' with no \u0026/\u002B escaping
    assert '"agent+1&v2"' in msg
    assert '"a=1+2&b=caf%C3%A9"' in msg
    assert "\\u0026" not in msg and "\\u002b" not in msg and "\\u002B" not in msg

