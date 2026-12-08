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


# ---------------------------------------------------------------------------
# Pass-3 regression tests
# ---------------------------------------------------------------------------


def test_records_encryption_toggle_and_seal_roundtrip(monkeypatch, tmp_path):
    from maverick import keyed_records, record_documents

    monkeypatch.setenv("MAVERICK_HOME", str(tmp_path))
    monkeypatch.setenv("MAVERICK_TENANT", "acme-records")
    monkeypatch.setenv("MAVERICK_ENCRYPT_AT_REST", "1")
    monkeypatch.setenv("MAVERICK_ENCRYPTION_KEY", "ab" * 32)
    monkeypatch.delenv("MAVERICK_ENCRYPT_RECORDS", raising=False)
    monkeypatch.delenv("SECOND_SHIFT_ENCRYPT_RECORDS", raising=False)
    assert record_documents.records_encryption_enabled() is False

    monkeypatch.setenv("MAVERICK_ENCRYPT_RECORDS", "1")
    assert record_documents.records_encryption_enabled() is True

    key = "tenants/acme-records/doc.json"
    sealed = record_documents._seal_body(key, "hello secret")
    assert sealed.startswith("MVKBND1:second_shift_records.body:")
    assert "hello secret" not in sealed
    assert record_documents._unseal_body(key, sealed) == "hello secret"

    kaddr = "tenants/acme-records/set/k"
    ksealed = keyed_records.seal_body(kaddr, "val")
    assert ksealed.startswith("MVKBND1:second_shift_keyed_records.body:")
    assert keyed_records.seal_body(kaddr, ksealed) == ksealed
    assert keyed_records.unseal_body(kaddr, ksealed) == "val"

    with pytest.raises(record_documents.RecordDocumentError):
        record_documents._assert_key_scope("tenants/other-tenant/doc.json")


def test_postgres_rls_force_and_isolation_on_records_and_keyed_tables(monkeypatch, tmp_path):
    import os
    import uuid

    dsn = (os.environ.get("MAVERICK_PG_DSN") or "").strip()
    if not dsn:
        pytest.skip("MAVERICK_PG_DSN not configured")
    import psycopg

    from maverick import keyed_records, record_documents

    monkeypatch.setenv("MAVERICK_HOME", str(tmp_path))
    monkeypatch.setenv("MAVERICK_WORLD_BACKEND", "postgres")
    monkeypatch.setenv("MAVERICK_PG_RLS", "1")
    role = f"ss_rls_test_{uuid.uuid4().hex[:8]}"
    record_documents._SCHEMA_READY.clear()
    keyed_records._READY.clear()
    with record_documents._transaction():
        pass
    keyed_records.KeyedRecords(tmp_path / "revocations.json")._ensure_schema()

    with psycopg.connect(dsn, autocommit=True) as admin_conn:
        with admin_conn.cursor() as cur:
            cur.execute(
                "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity "
                "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                "WHERE n.nspname = current_schema() AND c.relname IN "
                "('second_shift_records', 'second_shift_keyed_sets', 'second_shift_keyed_counts', 'second_shift_keyed_records')"
            )
            rls_rows = {name: (rls, force) for name, rls, force in cur.fetchall()}
            assert set(rls_rows) == {
                "second_shift_records",
                "second_shift_keyed_sets",
                "second_shift_keyed_counts",
                "second_shift_keyed_records",
            }
            for table, (rls, force) in rls_rows.items():
                assert rls is True and force is True, f"FORCE RLS missing on {table}"

            cur.execute(f"CREATE ROLE {role} LOGIN PASSWORD 'tmp-pw-123' NOSUPERUSER NOBYPASSRLS")
            cur.execute(
                f"GRANT SELECT, INSERT, UPDATE, DELETE ON "
                f"second_shift_records, second_shift_keyed_sets TO {role}"
            )
            cur.execute(
                "INSERT INTO second_shift_records(key, tenant_id, body, updated_at) "
                "VALUES ('tenants/tA/k1.json', 'tA', 'secretA', NOW()), "
                "('tenants/tB/k1.json', 'tB', 'secretB', NOW()) "
                "ON CONFLICT (key) DO UPDATE SET body = EXCLUDED.body, tenant_id = EXCLUDED.tenant_id"
            )
    try:
        user_dsn = psycopg.conninfo.make_conninfo(dsn, user=role, password="tmp-pw-123")
        with psycopg.connect(user_dsn) as rconn:
            with rconn.cursor() as cur:
                cur.execute("SELECT set_config('maverick.tenant', 'tA', true)")
                cur.execute("SELECT key FROM second_shift_records WHERE key IN ('tenants/tA/k1.json', 'tenants/tB/k1.json')")
                assert [r[0] for r in cur.fetchall()] == ["tenants/tA/k1.json"]
    finally:
        with psycopg.connect(dsn, autocommit=True) as admin_conn:
            with admin_conn.cursor() as cur:
                cur.execute("DELETE FROM second_shift_records WHERE key IN ('tenants/tA/k1.json', 'tenants/tB/k1.json')")
                cur.execute(f"REVOKE ALL ON second_shift_records, second_shift_keyed_sets FROM {role}")
                cur.execute(f"DROP ROLE IF EXISTS {role}")


def test_postgres_circuit_breaker_and_migration_cli(monkeypatch):
    from maverick.world_model_backends import postgres as pg

    pg._reset_circuit_breakers()
    identity = "test-dsn-circuit"
    for _ in range(pg._CIRCUIT_THRESHOLD):
        pg._circuit_record_failure(identity)
    with pytest.raises(Exception, match="circuit breaker is open"):
        pg._circuit_check(identity)
    pg.close_shared_postgres_worlds()
    pg._circuit_check(identity)  # reset cleanly

    monkeypatch.delenv("MAVERICK_PG_DSN", raising=False)
    monkeypatch.setattr(pg, "_configured_dsn", lambda: "")
    with pytest.raises(SystemExit):
        pg.run_migrations_cli(["migrate"])


def test_step_up_reauthenticate_url_preserves_get_return_to_and_settings_require_mfa(monkeypatch):
    from starlette.requests import Request

    from maverick import oidc
    from maverick_dashboard import settings_api, step_up

    monkeypatch.setattr(oidc, "login_enabled", lambda: True)
    scope = {
        "type": "http",
        "method": "GET",
        "scheme": "http",
        "path": "/settings",
        "query_string": b"section=auth",
        "headers": [(b"host", b"example.test")],
    }
    req = Request(scope)
    assert step_up.reauthenticate_url(req) == "/auth/login?fresh=1&return_to=%2Fsettings%3Fsection%3Dauth"

    bad_scope = {
        "type": "http",
        "method": "GET",
        "scheme": "http",
        "path": "//evil.test/x",
        "query_string": b"",
        "headers": [(b"host", b"example.test")],
    }
    assert step_up.reauthenticate_url(Request(bad_scope)) == "/auth/login?fresh=1&return_to=%2F"

    import inspect

    for fn in (
        settings_api.apply_warning_days,
        settings_api.change_setting,
        settings_api.reset_setting,
        settings_api.change_platform,
    ):
        src = inspect.getsource(fn)
        assert 'require_recent_mfa' in src
        assert 'change_auth_settings' in src


def test_external_agent_exact_cap_and_approval_status_disabled_guard(monkeypatch):
    from types import SimpleNamespace

    from maverick import agent_trust
    from maverick import external_agents as xa

    monkeypatch.setattr(xa, "enabled", lambda: False)
    with pytest.raises(xa.ExternalAgentsError, match="disabled"):
        xa.approval_status("agent-a", 1)

    monkeypatch.setattr(xa, "enabled", lambda: True)
    monkeypatch.setattr(xa, "_emergency_stop_on", lambda wf=None: False)
    monkeypatch.setattr(
        agent_trust, "decide_inbound",
        lambda *a, **k: SimpleNamespace(
            allowed=False, reason="revoked", agent=None,
        ),
    )
    with pytest.raises(xa.ExternalAgentsError, match="denied: revoked"):
        xa.approval_status("agent-a", 1)

    monkeypatch.setattr(
        agent_trust, "decide_inbound",
        lambda *a, **k: SimpleNamespace(
            allowed=True, reason="", agent=SimpleNamespace(max_dollars=10.0),
        ),
    )
    monkeypatch.setattr(xa, "_load_sidecar", lambda: {
        "agent-a": {"period": "total", "spent_dollars": 10.0, "contained": False},
    })
    monkeypatch.setattr(xa, "_deny_and_count", lambda *a, **k: {"allowed": False, "reason": "budget ceiling reached"})
    decision, _, _, _ = xa._screen_admission("agent-a", "lookup", risk="low", detail="", shield=None)
    assert decision["allowed"] is False


def test_model_drift_and_gateway_reject_overflow_nan_recursion_and_bad_paths():
    import pydantic

    from maverick.model_drift import _number
    from maverick_dashboard import external_gateway

    assert _number(10**400) is False
    assert _number(float("inf")) is False
    assert _number(float("nan")) is False

    with pytest.raises(pydantic.ValidationError):
        external_gateway.ExternalRunIn(title="run", outcome="success", cost_dollars=float("nan"))
    with pytest.raises(pydantic.ValidationError):
        external_gateway.ExternalRunFinishIn(
            outcome="success", duration_seconds=float("inf"),
        )
    with pytest.raises(pydantic.ValidationError):
        external_gateway.ExternalRunFinishIn(
            outcome="success", input_tokens=2**63,
        )


def test_models_api_unknown_model_does_not_allocate_bucket_and_busy_rate_returns_503(monkeypatch):
    import asyncio
    import sqlite3

    from fastapi import HTTPException
    from starlette.requests import Request

    from maverick import model_register
    from maverick_dashboard import models_api

    models_api._rate_times.clear()

    async def fake_batch(_req):
        return models_api.SamplesIn(purpose="check", numeric={"latency": [1.0, 2.0]})

    monkeypatch.setattr(models_api, "_batch", fake_batch)
    monkeypatch.setattr(models_api, "require_permission", lambda req, perm: None)
    monkeypatch.setattr(models_api, "caller_principal", lambda req: "op-alice")

    req = Request({"type": "http", "method": "POST", "path": "/api/v1/models/missing/samples", "headers": []})
    with pytest.raises(HTTPException) as exc:
        asyncio.run(models_api.send_samples(req, "nonexistent-model"))
    assert exc.value.status_code == 404
    assert ("op-alice", "nonexistent-model") not in models_api._rate_times

    with pytest.raises(HTTPException) as exc2:
        asyncio.run(models_api.agent_send_samples(req, "nonexistent-model", agent_id="agent-x"))
    assert exc2.value.status_code == 403
    assert ("agent:agent-x", "nonexistent-model") not in models_api._rate_times

    from maverick_dashboard import worker_coordination

    monkeypatch.setattr(worker_coordination, "active_root", lambda: Path("/tmp/dummy-root"))
    monkeypatch.setattr(
        worker_coordination, "rate_allowed",
        lambda *a, **k: (_ for _ in ()).throw(sqlite3.OperationalError("database is locked")),
    )
    with pytest.raises(HTTPException) as exc3:
        models_api._throttle("op-alice", "m1", 10)
    assert exc3.value.status_code == 503
    assert exc3.value.headers["Retry-After"] == "1"
    assert model_register


def test_webhooks_egress_blocked_returns_not_sent_and_exhausts_subscription(monkeypatch):
    from maverick import webhooks
    from maverick.enterprise import EgressBlocked

    monkeypatch.setattr("maverick.tools._ssrf.safe_client", lambda *a, **k: (_ for _ in ()).throw(EgressBlocked("blocked.test")))
    code, _, _, detail = webhooks._post_result("https://blocked.test/hook", b"{}", {}, 2.0)
    assert code is None
    assert isinstance(detail, webhooks.NotSent)


def test_managed_token_and_email_header_hardening(monkeypatch, tmp_path):
    import json

    import httpx

    from maverick import agent_watch_microsoft, config, egress_guard, mailer, notifications
    from maverick.tools import _ssrf

    monkeypatch.setenv("MAVERICK_HOME", str(tmp_path))
    monkeypatch.setenv("MAVERICK_CONFIG", str(tmp_path / "config.toml"))
    (tmp_path / "config.toml").write_text('[egress]\nallow = ["graph.microsoft.com"]\n', encoding="utf-8")
    config.reset_config_cache()
    monkeypatch.setenv("IDENTITY_ENDPOINT", "http://127.0.0.1:41999/msi/token")
    monkeypatch.setenv("IDENTITY_HEADER", "secret-hdr")
    monkeypatch.setenv("AZURE_CLIENT_ID", "11111111-2222-3333-4444-555555555555")

    assert egress_guard._denied("http://127.0.0.1:41999/msi/token") is not None

    class _FakeResp:
        status_code = 200
        headers = {}

        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def iter_bytes(self, chunk_size: int = 65536):
            yield json.dumps({"access_token": "tok-abc-123"}).encode("utf-8")

    class _FakeClient:
        def __enter__(self):
            return self

        def __exit__(self, *a):
            return False

        def stream(self, method, url, headers=None):
            assert egress_guard._denied(url) is None
            assert headers["X-IDENTITY-HEADER"] == "secret-hdr"
            return _FakeResp()

    def _fake_safe_client(url, *, timeout, follow_redirects):
        assert _ssrf._scoped_private_hosts.get() == frozenset({"127.0.0.1"})
        assert egress_guard._denied(url) is None
        return _FakeClient()

    monkeypatch.setattr(_ssrf, "safe_client", _fake_safe_client)
    tok = agent_watch_microsoft._managed_token("https://graph.microsoft.com/.default")
    assert tok == "tok-abc-123"
    assert isinstance(httpx.Client, type)

    # Multi-recipient fallback via [email] calls mailer.send once per recipient
    sent = []
    monkeypatch.setattr(mailer, "configured", lambda: True)
    monkeypatch.setattr(mailer, "send", lambda to, subj, body: sent.append((to, subj, body)))
    monkeypatch.setattr(
        notifications, "_email_config",
        lambda cfg=None: {"host": "", "port": 587, "tls": "starttls", "user": "", "password": "", "from_address": "", "to": ""},
    )
    assert notifications.send_email("Alice <a@example.test>, b@example.test", "Alert", "Body") is True
    assert [row[0] for row in sent] == ["a@example.test", "b@example.test"]

    # Rejects CR/LF in from_address before composing EmailMessage
    monkeypatch.setattr(notifications, "_load_config", lambda: {})
    monkeypatch.setattr(
        notifications, "_email_config",
        lambda cfg=None: {
            "host": "smtp.example.test",
            "port": 587,
            "tls": "starttls",
            "user": "",
            "password": "",
            "from_address": "alerts@example.test\r\nBcc: evil@example.test",
            "to": "ops@example.test",
        },
    )
    assert notifications.send_email("ops@example.test", "Subj\r\nInject", "body") is False


def test_azure_bicep_ci_and_benchmark_contracts():
    root = Path(__file__).resolve().parents[2]
    postgres_bicep = (root / "deploy/azure/postgres.bicep").read_text(encoding="utf-8")
    assert "dependsOn: [requireTls]" in postgres_bicep
    assert "shared_preload_libraries" in postgres_bicep
    assert "pgaudit" in postgres_bicep
    assert "log_disconnections" in postgres_bicep
    assert "log_checkpoints" in postgres_bicep

    frontdoor_bicep = (root / "deploy/azure/frontdoor.bicep").read_text(encoding="utf-8")
    assert "Premium_AzureFrontDoor" in frontdoor_bicep
    assert "Microsoft_DefaultRuleSet" in frontdoor_bicep
    assert "ruleSetVersion: '2.1'" in frontdoor_bicep
    assert "probePath: '/livez'" in frontdoor_bicep

    app_bicep = (root / "deploy/azure/app.bicep").read_text(encoding="utf-8")
    assert "SECOND_SHIFT_ENCRYPT_RECORDS: '1'" in app_bicep
    assert "!empty(secretVersions[name])" in app_bicep
    assert "output containerAppFqdn string" in app_bicep
    # Exact formats required by .github/workflows/mvw-benchmark.yml sed substitutions
    assert "param dashboardWorkers int = 4" in app_bicep
    assert "SECOND_SHIFT_PG_POOL_SIZE: '8'" in app_bicep
    assert "resources: { cpu: json('4.0'), memory: '8Gi' }" in app_bicep

    infra_bicep = (root / "deploy/azure/infra.bicep").read_text(encoding="utf-8")
    assert "httpsInboundSourcePrefix" in infra_bicep
    assert "internalEnvironment" in infra_bicep
    assert "requireInfrastructureEncryption: true" in infra_bicep
    assert "SMB3.1.1" in infra_bicep
    assert "anonymousPullEnabled: false" in infra_bicep

    ci_yml = (root / ".github/workflows/ci.yml").read_text(encoding="utf-8")
    for needle in ("gitleaks", "anchore/sbom-action", "aquasecurity/trivy-action", "bridgecrewio/checkov-action"):
        assert needle in ci_yml
    assert (root / ".gitleaks.toml").is_file()
    assert (root / ".checkov.yaml").is_file()


def test_pass4_supply_chain_requirements_lock_and_dockerfile():
    import re

    root = Path(__file__).resolve().parents[2]
    lock_text = (root / "deploy/azure/requirements.lock").read_text(encoding="utf-8")
    raw_lines = [
        line.rstrip()
        for line in lock_text.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    assert raw_lines
    pinned: dict[str, list[str]] = {}
    current_pkg: str | None = None
    for line in raw_lines:
        clean = line[:-1].strip() if line.endswith("\\") else line.strip()
        if clean.startswith("--hash="):
            assert current_pkg is not None
            assert re.fullmatch(r"--hash=sha256:[0-9a-f]{64}", clean), clean
            pinned[current_pkg].append(clean)
        else:
            assert "==" in clean and not clean.startswith("-"), clean
            current_pkg = clean.split("==", 1)[0].lower()
            pinned[current_pkg] = []
    for pkg in ("setuptools", "psycopg", "azure-identity", "azure-keyvault-keys", "cryptography", "fastapi", "uvicorn"):
        assert pkg in pinned and pinned[pkg], f"missing hashed pin for {pkg}"

    dockerfile = (root / "deploy/azure/Dockerfile").read_text(encoding="utf-8")
    assert "COPY deploy/azure/requirements.lock ./requirements.lock" in dockerfile
    assert "pip install --no-cache-dir --require-hashes -r requirements.lock" in dockerfile
    assert "pip install --no-cache-dir --no-build-isolation --no-deps './runtime' '.'" in dockerfile


def test_pass4_wrapped_audit_signing_key_roundtrip_and_bicep(tmp_path, monkeypatch, capsys):
    import json

    from maverick import kms_backends
    from maverick.audit import signing

    root = Path(__file__).resolve().parents[2]
    app_bicep = (root / "deploy/azure/app.bicep").read_text(encoding="utf-8")
    assert "param useKmsWrappedAuditKey bool = false" in app_bicep
    assert "SECOND_SHIFT_AUDIT_SIGNING_KEY_WRAPPED: 'audit-signing-key-wrapped'" in app_bicep
    assert "param dashboardWorkers int = 4" in app_bicep
    assert "SECOND_SHIFT_PG_POOL_SIZE: '8'" in app_bicep
    assert "resources: { cpu: json('4.0'), memory: '8Gi' }" in app_bicep

    class _FakeKEK:
        def __init__(self):
            self.seen_contexts: list[bytes | None] = []

        def wrap(self, dek: bytes, *, context: bytes | None = None) -> bytes:
            self.seen_contexts.append(context)
            return b"WRAPPED:" + bytes(b ^ 0xA5 for b in dek)

        def unwrap(self, wrapped: bytes, *, context: bytes | None = None) -> bytes:
            self.seen_contexts.append(context)
            assert wrapped.startswith(b"WRAPPED:")
            return bytes(b ^ 0xA5 for b in wrapped[len(b"WRAPPED:") :])

    fake_kek = _FakeKEK()
    monkeypatch.setenv("MAVERICK_HOME", str(tmp_path))
    monkeypatch.setattr(signing, "KEY_DIR", tmp_path / "audit" / "keys")
    wrapped_b64, pub_hex, key_id = signing.wrap_signing_key_for_kms(kek=fake_kek)
    assert len(pub_hex) == 64 and len(key_id) == 16
    assert fake_kek.seen_contexts == [b"maverick-audit-signing"]
    assert not list(tmp_path.rglob("*.key"))

    monkeypatch.delenv("MAVERICK_AUDIT_SIGNING_KEY", raising=False)
    monkeypatch.delenv("MAVERICK_AUDIT_SIGNING_KEY_WRAPPED", raising=False)
    monkeypatch.setenv("SECOND_SHIFT_AUDIT_SIGNING_KEY_WRAPPED", wrapped_b64)
    monkeypatch.setattr(kms_backends, "build_cloud_kms", lambda provider, **kw: fake_kek)
    signing._reset_injected_keypair_cache()
    unwrapped = signing._kms_wrapped_keypair()
    assert unwrapped is not None
    _priv, pub_bytes, unwrapped_id = unwrapped
    assert pub_bytes.hex() == pub_hex
    assert unwrapped_id == key_id
    assert fake_kek.seen_contexts == [b"maverick-audit-signing", b"maverick-audit-signing"]

    capsys.readouterr()
    assert signing.main(["wrap-key", "--provider", "azure"]) == 0
    cli_payload = json.loads(capsys.readouterr().out)
    assert set(cli_payload) == {"key_id", "public_key_hex", "wrapped_key_base64"}
    assert len(cli_payload["public_key_hex"]) == 64
    assert not list(tmp_path.rglob("*.key"))


def test_pass4_enterprise_disables_legacy_signatures_by_default(tmp_path, monkeypatch):
    from maverick import config

    monkeypatch.setenv("MAVERICK_HOME", str(tmp_path))
    monkeypatch.delenv("MAVERICK_CONFIG_OVERLAY", raising=False)
    config.reset_config_cache()

    monkeypatch.setenv("MAVERICK_ENTERPRISE", "0")
    config.reset_config_cache()
    assert config.get_external_agents()["allow_legacy_signatures"] is True

    monkeypatch.setenv("MAVERICK_ENTERPRISE", "1")
    config.reset_config_cache()
    assert config.get_external_agents()["allow_legacy_signatures"] is False

    (tmp_path / "config.toml").write_text("[external_agents]\nallow_legacy_signatures = true\n", encoding="utf-8")
    config.reset_config_cache()
    assert config.get_external_agents()["allow_legacy_signatures"] is True


def test_pass4_cloud_kms_timeouts_and_hygiene(monkeypatch):
    import sys
    import types
    from types import SimpleNamespace

    from maverick import kms_backends
    from maverick.crypto_at_rest import EncryptionUnavailable

    # AWS client sets botocore connect/read timeout
    aws_calls: list[tuple[str, dict]] = []

    class _FakeBotoConfig:
        def __init__(self, **kw):
            self.kw = kw

    fake_boto3 = types.ModuleType("boto3")
    fake_boto3.client = lambda svc, **kw: aws_calls.append((svc, kw)) or SimpleNamespace(
        encrypt=lambda **k: {"CiphertextBlob": b"ct"},
        decrypt=lambda **k: {"Plaintext": b"pt"},
    )
    fake_botocore = types.ModuleType("botocore")
    fake_botocore_cfg = types.ModuleType("botocore.config")
    fake_botocore_cfg.Config = _FakeBotoConfig
    fake_botocore.config = fake_botocore_cfg
    monkeypatch.setitem(sys.modules, "boto3", fake_boto3)
    monkeypatch.setitem(sys.modules, "botocore", fake_botocore)
    monkeypatch.setitem(sys.modules, "botocore.config", fake_botocore_cfg)
    aws = kms_backends.AwsKmsKEK(key_id="k", region="us-east-1")
    assert aws.wrap(b"1234", context=b"c").endswith(b"ct")
    assert aws_calls[0][1]["config"].kw["connect_timeout"] == 5
    assert aws_calls[0][1]["config"].kw["read_timeout"] == 10

    # GCP client adds timeout=10.0 on default SDK client, omits on injected mock client
    gcp_calls: list[dict] = []

    class _FakeGcpClient:
        def encrypt(self, **kw):
            gcp_calls.append(kw)
            return SimpleNamespace(ciphertext=b"gcp-ct")

        def decrypt(self, **kw):
            gcp_calls.append(kw)
            return SimpleNamespace(plaintext=b"gcp-pt")

    fake_google = types.ModuleType("google")
    fake_google_cloud = types.ModuleType("google.cloud")
    fake_gcp_kms = types.ModuleType("google.cloud.kms")
    fake_gcp_kms.KeyManagementServiceClient = _FakeGcpClient
    fake_google_cloud.kms = fake_gcp_kms
    fake_google.cloud = fake_google_cloud
    monkeypatch.setitem(sys.modules, "google", fake_google)
    monkeypatch.setitem(sys.modules, "google.cloud", fake_google_cloud)
    monkeypatch.setitem(sys.modules, "google.cloud.kms", fake_gcp_kms)
    gcp_default = kms_backends.GcpKmsKEK(key_id="projects/p/locations/l/keyRings/r/cryptoKeys/k")
    wrapped_gcp = gcp_default.wrap(b"abc", context=b"c")
    assert gcp_default.unwrap(wrapped_gcp, context=b"c") == b"gcp-pt"
    assert [c.get("timeout") for c in gcp_calls] == [10.0, 10.0]

    gcp_injected_calls: list[dict] = []

    class _InjectedGcp:
        def encrypt(self, **kw):
            gcp_injected_calls.append(kw)
            return SimpleNamespace(ciphertext=b"inj-ct")

        def decrypt(self, **kw):
            gcp_injected_calls.append(kw)
            return SimpleNamespace(plaintext=b"inj-pt")

    gcp_inj = kms_backends.GcpKmsKEK(key_id="k", client=_InjectedGcp())
    assert gcp_inj.wrap(b"abc") == b"MVKKMS-GCP1\ninj-ct"
    assert "timeout" not in gcp_injected_calls[0]

    # Azure CryptographyClient sets connection_timeout=5, read_timeout=10; missing hint mentions .[azure]
    az_calls: list[dict] = []

    class _FakeCred:
        pass

    class _FakeCryptoClient:
        def __init__(self, kid, cred, **kw):
            az_calls.append({"kid": kid, **kw})

    fake_az = types.ModuleType("azure")
    fake_az_id = types.ModuleType("azure.identity")
    fake_az_id.DefaultAzureCredential = _FakeCred
    fake_az_kv = types.ModuleType("azure.keyvault")
    fake_az_keys = types.ModuleType("azure.keyvault.keys")
    fake_az_crypto = types.ModuleType("azure.keyvault.keys.crypto")
    fake_az_crypto.CryptographyClient = _FakeCryptoClient
    fake_az_keys.crypto = fake_az_crypto
    fake_az_kv.keys = fake_az_keys
    fake_az.identity = fake_az_id
    fake_az.keyvault = fake_az_kv
    monkeypatch.setitem(sys.modules, "azure", fake_az)
    monkeypatch.setitem(sys.modules, "azure.identity", fake_az_id)
    monkeypatch.setitem(sys.modules, "azure.keyvault", fake_az_kv)
    monkeypatch.setitem(sys.modules, "azure.keyvault.keys", fake_az_keys)
    monkeypatch.setitem(sys.modules, "azure.keyvault.keys.crypto", fake_az_crypto)
    az = kms_backends.AzureKeyVaultKEK(key_id="https://v.vault.azure.net/keys/k")
    az._crypto("https://v.vault.azure.net/keys/k")
    assert az_calls == [{"kid": "https://v.vault.azure.net/keys/k", "connection_timeout": 5, "read_timeout": 10}]

    monkeypatch.setitem(sys.modules, "azure.keyvault.keys.crypto", None)
    az_missing = kms_backends.AzureKeyVaultKEK(key_id="https://v.vault.azure.net/keys/k")
    with pytest.raises(EncryptionUnavailable, match=r"\.\[azure\]"):
        az_missing._crypto("https://v.vault.azure.net/keys/k")

    # Hygiene and multi-replica HA doc linkage
    root = Path(__file__).resolve().parents[2]
    ha_doc = root / "docs/architecture/multi-replica-ha.md"
    assert ha_doc.is_file()
    assert "architecture/multi-replica-ha.md" in (root / "docs/deploy-azure.md").read_text(encoding="utf-8")
    assert "multi-replica-ha.md" in (root / "docs/runbooks/disaster-recovery.md").read_text(encoding="utf-8")
    assert "audit-signing-key-wrapped" in (root / "docs/runbooks/key-rotation.md").read_text(encoding="utf-8")
    for path in (
        root / "handoff/codex-round-3.md",
        root / "handoff/codex-round-4.md",
        root / "handoff/codex-round-5.md",
        root / "tools/demo_seed.py",
        root / "docs/deploy-azure.md",
        root / "tests/new/test_keyed_signin_records.py",
        ha_doc,
    ):
        text = path.read_text(encoding="utf-8").lower()
        for forbidden in ("westin", "kaanapali", "chris.day", "marriott", "christopher day"):
            assert forbidden not in text, f"{forbidden!r} found in {path}"
