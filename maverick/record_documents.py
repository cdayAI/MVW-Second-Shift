"""Where Second Shift keeps its named records: the data folder or Postgres.

Many parts of Second Shift keep a small record of their own (enrolled agents,
the trust registry, drift findings, platform checks, waiting Teams cards,
reminders sent, queued ServiceNow incidents, sign-in roles and so on). Each one
used to be a file in the data folder, read whole, changed under a lock and
written back whole. This module keeps that exact shape and decides where the
record lives:

* when the main database is Postgres (``[world_model] backend = "postgres"`` or
  ``SECOND_SHIFT_WORLD_BACKEND=postgres``), every record is one row of the
  ``second_shift_records`` table in that database, keyed by its path relative
  to the data folder. Changing a record holds that row locked
  (``SELECT ... FOR UPDATE``) for the whole change, so two processes or two
  servers never interleave, and a change that fails part way is rolled back;
* otherwise the record stays the file it always was, read and written exactly
  as before.

A module uses :func:`at` with the path it already computes and calls
:meth:`RecordDocument.read_text`, :meth:`~RecordDocument.write_text`,
:meth:`~RecordDocument.exists` and :meth:`~RecordDocument.locked` where it used
to touch the file. Parsing and checking the contents stays in the module.

What this module does not do: decide what a record contains, keep history,
encrypt (the database's own encryption at rest applies), or move records that
are not text (the audit log, signing keys and the SQLite stores keep their own
storage). A record that cannot be read or written raises
:class:`RecordDocumentError`, an ``OSError``, so callers that already refuse on
an unreadable file refuse in the same way. Nothing here falls back to the data
folder when Postgres is configured but unavailable.
"""
from __future__ import annotations

import contextlib
import contextvars
import logging
import os
import threading
from collections.abc import Iterable, Iterator
from pathlib import Path
from typing import Any
from urllib.parse import unquote

log = logging.getLogger("maverick.record_documents")

TABLE = "second_shift_records"
_SCHEMA_LOCK = 0x5353524543  # "SSREC": serialises creating the table
_MAX_KEY = 512
_GLOBAL_TENANT = "__global__"
_ENCRYPT_PREFIX = "MVKBND1:second_shift_records.body:"
_FALSEY = frozenset({"0", "false", "no", "off"})
_TRUTHY = frozenset({"1", "true", "yes", "on"})
_POLICY_EXPR = (
    f"tenant_id = '{_GLOBAL_TENANT}' "
    "OR tenant_id = COALESCE(NULLIF(current_setting('maverick.tenant', true), ''), '__none__') "
    "OR tenant_id = ANY(string_to_array("
    "COALESCE(NULLIF(current_setting('maverick.local_store_scope', true), ''), ''), ','))"
)

_HELD: contextvars.ContextVar[dict[str, Any] | None] = contextvars.ContextVar(
    "second_shift_record_locks", default=None)
_READ_SCOPE: contextvars.ContextVar[str] = contextvars.ContextVar(
    "second_shift_record_read_scope", default="")
_STORES: dict[str, Any] = {}
_STORES_LOCK = threading.Lock()
_SCHEMA_READY: set[str] = set()


class RecordDocumentError(OSError):
    """A record could not be read or written. The message never carries the
    database address or the record's contents."""


def using_postgres() -> bool:
    """True when the main database is Postgres, so records live there too."""
    from .world_model_backends import is_postgres_configured

    return is_postgres_configured()


def records_encryption_enabled() -> bool:
    """Whether named/keyed PostgreSQL record bodies are sealed at the app layer."""
    for env_name in ("MAVERICK_ENCRYPT_RECORDS", "SECOND_SHIFT_ENCRYPT_RECORDS"):
        raw = os.environ.get(env_name)
        if raw is not None and raw.strip():
            return raw.strip().lower() not in _FALSEY
    try:
        from .config import config_source_errors, load_config

        if config_source_errors(include_tenant=False):
            return False
        enc = (load_config() or {}).get("encryption") or {}
        if isinstance(enc, dict) and "records" in enc:
            val = enc.get("records")
            if isinstance(val, bool):
                return val
            if isinstance(val, str) and val.strip():
                return val.strip().lower() not in _FALSEY
            return bool(val)
    except Exception:
        return False
    return False


def _tenant_for_key(key: str) -> str:
    """Extract the storage tenant segment for a record key, or ``_GLOBAL_TENANT``."""
    if key.startswith("tenants/"):
        parts = key.split("/", 2)
        if len(parts) >= 3 and parts[1]:
            return parts[1]
    return _GLOBAL_TENANT


def _assert_key_scope(key: str) -> str:
    """Return the record's tenant segment and fail closed on cross-tenant access."""
    tid = _tenant_for_key(key)
    if tid != _GLOBAL_TENANT:
        from .paths import _tenant_segment, canonical_tenant_id, explicit_tenant_id

        explicit = explicit_tenant_id()
        if explicit:
            active = _tenant_segment(canonical_tenant_id(explicit))
            if active != tid:
                raise RecordDocumentError("a saved record cannot be accessed across workspaces")
    return tid


def _scope_for_tenants(tids: Iterable[str]) -> str:
    non_global = list(dict.fromkeys(tid for tid in tids if tid != _GLOBAL_TENANT))
    return ",".join(non_global)


@contextlib.contextmanager
def _bind_tenant_context(tid: str) -> Iterator[None]:
    """Bind raw tenant ID corresponding to a path segment for crypto AAD/DEK lookup."""
    from .paths import current_tenant, reset_tenant, set_tenant

    if tid == _GLOBAL_TENANT:
        yield
        return
    if current_tenant() == tid:
        yield
        return
    raw_tid = unquote(tid)
    token = set_tenant(raw_tid)
    try:
        yield
    finally:
        reset_tenant(token)


def _seal_body(key: str, text: str) -> str:
    if not records_encryption_enabled():
        return text
    from . import crypto_at_rest

    if crypto_at_rest.is_sealed_str(text):
        return text
    tid = _tenant_for_key(key)
    try:
        if tid == _GLOBAL_TENANT:
            with crypto_at_rest.deployment_key_scope():
                return crypto_at_rest.seal_bound_to_str(
                    text, "second_shift_records.body", bind_tenant=False,
                )
        with _bind_tenant_context(tid):
            return crypto_at_rest.seal_bound_to_str(
                text, "second_shift_records.body", bind_tenant=True,
            )
    except Exception as exc:
        log.warning("saved record encryption unavailable (%s)", type(exc).__name__)
        raise RecordDocumentError("A saved record could not be encrypted before writing.") from None


def _unseal_body(key: str, body: str | None) -> str | None:
    if body is None or not isinstance(body, str) or not body.startswith(_ENCRYPT_PREFIX):
        return body
    from . import crypto_at_rest

    tid = _tenant_for_key(key)
    try:
        if tid == _GLOBAL_TENANT:
            with crypto_at_rest.deployment_key_scope():
                return crypto_at_rest.unseal_bound_from_str(body, "second_shift_records.body")
        with _bind_tenant_context(tid):
            return crypto_at_rest.unseal_bound_from_str(body, "second_shift_records.body")
    except Exception as exc:
        log.warning("saved record decryption unavailable (%s)", type(exc).__name__)
        raise RecordDocumentError("A saved record could not be read or verified.") from None


def at(path: str | Path) -> RecordDocument:
    """The record kept at ``path`` (a path in the data folder)."""
    return RecordDocument(Path(path))


def read_texts(*paths: Path) -> tuple[str | None, ...]:
    """Read related records in one database snapshot, retaining caller order."""
    if not paths:
        return ()
    if not using_postgres() or _HELD.get():
        return tuple(at(path).read_text() for path in paths)
    from .paths import maverick_home

    home = maverick_home().resolve()
    keys = [_key(path, resolved_home=home) for path in paths]
    tids = [_assert_key_scope(key) for key in keys]
    scope_token = _READ_SCOPE.set(_scope_for_tenants(tids))
    try:
        with _transaction(read_statement=True) as cursor:
            _run(cursor, f"SELECT key, body FROM {TABLE} WHERE key = ANY(%s)", (keys,))
            saved = dict(cursor.fetchall())
    finally:
        _READ_SCOPE.reset(scope_token)
    return tuple(_unseal_body(key, saved.get(key)) for key in keys)


class RecordDocument:
    """One named record. Cheap to make; holds no connection or open file."""

    __slots__ = ("path",)

    def __init__(self, path: Path) -> None:
        self.path = path

    # ----------------------------------------------------------------- reads

    def read_text(self) -> str | None:
        """The record's text, or ``None`` when there is no record yet."""
        if not using_postgres():
            from .file_lock import atomic_read_text

            try:
                return atomic_read_text(self.path)
            except FileNotFoundError:
                return None
        key = _key(self.path)
        tid = _assert_key_scope(key)
        held = _HELD.get()
        if held:
            # Read related records in the current transaction. Borrowing a
            # second connection while several writers wait behind the same
            # row lock can exhaust the pool before the holder can finish.
            cursor = held.get(key) or next(reversed(held.values()))
            if tid != _GLOBAL_TENANT:
                cursor.execute(
                    "SELECT set_config('maverick.local_store_scope', "
                    "CASE WHEN COALESCE(NULLIF(current_setting('maverick.local_store_scope', true), ''), '') = '' "
                    "THEN %s ELSE current_setting('maverick.local_store_scope', true) || ',' || %s END, true)",
                    (tid, tid),
                )
            return _unseal_body(key, _select(cursor, key))
        scope_token = _READ_SCOPE.set("" if tid == _GLOBAL_TENANT else tid)
        try:
            with _transaction(read_statement=True) as cursor:
                return _unseal_body(key, _select(cursor, key))
        finally:
            _READ_SCOPE.reset(scope_token)

    def exists(self) -> bool:
        if not using_postgres():
            return self.path.exists()
        return self.read_text() is not None

    # ---------------------------------------------------------------- writes

    def write_text(self, text: str, *, mode: int = 0o600) -> None:
        """Replace the record's text. Inside :meth:`locked` the change commits
        when the lock is let go; a failure before then undoes it."""
        if not isinstance(text, str):
            raise TypeError("a record is text")
        if not using_postgres():
            from .file_lock import atomic_write_text, ensure_private_directory

            ensure_private_directory(self.path.parent)
            atomic_write_text(self.path, text, mode=mode)
            return
        key = _key(self.path)
        tid = _assert_key_scope(key)
        stored = _seal_body(key, text)
        held = (_HELD.get() or {}).get(key)
        if held is not None:
            _run(held, f"UPDATE {TABLE} SET body = %s, tenant_id = %s, revision = revision + 1, "
                       "updated_at = now() WHERE key = %s", (stored, tid, key))
            return
        scope_token = _READ_SCOPE.set("" if tid == _GLOBAL_TENANT else tid)
        try:
            with _transaction() as cursor:
                _run(cursor, f"INSERT INTO {TABLE} (key, tenant_id, body) VALUES (%s, %s, %s) "
                             "ON CONFLICT (key) DO UPDATE SET body = EXCLUDED.body, tenant_id = EXCLUDED.tenant_id, "
                             f"revision = {TABLE}.revision + 1, updated_at = now()", (key, tid, stored))
        finally:
            _READ_SCOPE.reset(scope_token)

    @contextlib.contextmanager
    def locked(self, *, strict: bool = False) -> Iterator[None]:
        """Hold the record for a read-change-write. With files this is the
        same lock as before; with Postgres it is the record's row, held until
        the block ends. Holding a record already held in this context is
        allowed and changes nothing."""
        if not using_postgres():
            from .file_lock import cross_process_lock, ensure_private_directory

            ensure_private_directory(self.path.parent)
            with cross_process_lock(self.path, strict=strict):
                yield
            return
        key = _key(self.path)
        tid = _assert_key_scope(key)
        held = dict(_HELD.get() or {})
        if key in held:
            yield
            return
        scope_token = _READ_SCOPE.set("" if tid == _GLOBAL_TENANT else tid)
        try:
            with _transaction() as cursor:
                _run(cursor, f"INSERT INTO {TABLE} (key, tenant_id, body) VALUES (%s, %s, NULL) "
                             "ON CONFLICT (key) DO NOTHING", (key, tid))
                _run(cursor, f"SELECT 1 FROM {TABLE} WHERE key = %s FOR UPDATE", (key,))
                held[key] = cursor
                token = _HELD.set(held)
                try:
                    yield
                finally:
                    _HELD.reset(token)
        finally:
            _READ_SCOPE.reset(scope_token)


# -------------------------------------------------------------- Postgres

def _key(path: Path, *, resolved_home: Path | None = None) -> str:
    """The record's name in the table: its path relative to the data folder,
    with forward slashes, so a tenant's records stay apart as their files do."""
    if resolved_home is None:
        from .paths import maverick_home

        resolved_home = maverick_home().resolve()
    try:
        relative = path.resolve().relative_to(resolved_home)
    except ValueError:
        raise RecordDocumentError("a record must be kept in the data folder") from None
    key = relative.as_posix()
    if not key or key == "." or len(key) > _MAX_KEY:
        raise RecordDocumentError("a record must be kept in the data folder")
    return key


def _dsn() -> str:
    from .world_model_backends.postgres import _configured_dsn

    dsn = (os.environ.get("MAVERICK_PG_DSN") or _configured_dsn() or "").strip()
    if not dsn:
        raise RecordDocumentError(
            "The database is set to Postgres but no database address is configured.")
    return dsn


def _store(dsn: str):
    from .postgres_transactions import PostgresTransactions
    from .world_model_backends.postgres import _pool_size

    with _STORES_LOCK:
        store = _STORES.get(dsn)
        if store is None:
            store = PostgresTransactions(dsn, pool_size=_pool_size())
            _STORES[dsn] = store
        return store


@contextlib.contextmanager
def _transaction(*, read_statement: bool = False) -> Iterator[Any]:
    dsn = _dsn()
    store = _store(dsn)
    scope = _READ_SCOPE.get()
    try:
        if dsn not in _SCHEMA_READY:
            with _STORES_LOCK:
                if dsn not in _SCHEMA_READY:
                    # Its own short transaction: the table is visible to everyone at
                    # once, and the setup lock is never held across a record's change.
                    with store.transaction() as cursor:
                        _ensure_table(cursor)
                    _SCHEMA_READY.add(dsn)
        # Only fixed global SELECTs use autocommit; tenant-scoped RLS reads bind
        # transaction-local settings and return clean connections to the pool.
        if read_statement and not scope:
            lease = store.read_statement(stateless=True)
        elif read_statement:
            lease = store.transaction(local_settings_only=True)
        else:
            lease = store.transaction()
        with lease as cursor:
            if scope:
                cursor.execute("SELECT set_config('maverick.local_store_scope', %s, true)", (scope,))
            yield cursor
    except RecordDocumentError:
        raise
    except Exception as exc:
        if _is_database_error(exc):
            log.warning("saved record unavailable (%s)", type(exc).__name__)
            raise RecordDocumentError("A saved record could not be read from or written to the database.") from None
        raise


def _ensure_table(cursor) -> None:
    cursor.execute("SELECT pg_advisory_xact_lock(%s)", (_SCHEMA_LOCK,))
    cursor.execute("SET LOCAL lock_timeout = '5s'")
    cursor.execute(
        f"CREATE TABLE IF NOT EXISTS {TABLE} ("
        "key text PRIMARY KEY, "
        f"tenant_id text NOT NULL DEFAULT '{_GLOBAL_TENANT}', "
        "body text, "
        "revision bigint NOT NULL DEFAULT 0, "
        "updated_at timestamptz NOT NULL DEFAULT now())")
    cursor.execute(
        f"ALTER TABLE {TABLE} ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT '{_GLOBAL_TENANT}'"
    )
    cursor.execute(
        f"UPDATE {TABLE} SET tenant_id = split_part(key, '/', 2) "
        f"WHERE key LIKE 'tenants/%/%' AND split_part(key, '/', 2) <> '' AND tenant_id = '{_GLOBAL_TENANT}'"
    )
    cursor.execute(f"CREATE INDEX IF NOT EXISTS second_shift_records_tenant ON {TABLE} (tenant_id)")
    cursor.execute(
        "SELECT c.relrowsecurity, c.relforcerowsecurity "
        "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
        "WHERE n.nspname = current_schema() AND c.relname = %s",
        (TABLE,),
    )
    cls_row = cursor.fetchone()
    enabled, forced = (bool(cls_row[0]), bool(cls_row[1])) if cls_row else (False, False)
    cursor.execute(
        "SELECT 1 FROM pg_policies "
        "WHERE schemaname = current_schema() AND tablename = %s AND policyname = 'second_shift_records_scope'",
        (TABLE,),
    )
    has_policy = cursor.fetchone() is not None
    if not enabled:
        cursor.execute(f"ALTER TABLE {TABLE} ENABLE ROW LEVEL SECURITY")
    if not forced:
        cursor.execute(f"ALTER TABLE {TABLE} FORCE ROW LEVEL SECURITY")
    if not has_policy:
        cursor.execute(
            f"CREATE POLICY second_shift_records_scope ON {TABLE} "
            f"USING ({_POLICY_EXPR}) WITH CHECK ({_POLICY_EXPR})"
        )


def _is_database_error(exc: BaseException) -> bool:
    try:
        import psycopg
    except ImportError:  # pragma: no cover -- Postgres needs the [postgres] extra
        return False
    from .postgres_transactions import TransactionAborted

    return isinstance(exc, (psycopg.Error, TransactionAborted)) or (
        isinstance(exc, RuntimeError) and "admission is closed" in str(exc))


def _run(cursor, statement: str, params: tuple) -> None:
    try:
        cursor.execute(statement, params)
    except Exception as exc:
        if _is_database_error(exc):
            log.warning("saved record unavailable (%s)", type(exc).__name__)
            raise RecordDocumentError("A saved record could not be read from or written to the database.") from None
        raise


def _select(cursor, key: str) -> str | None:
    _run(cursor, f"SELECT body FROM {TABLE} WHERE key = %s", (key,))
    row = cursor.fetchone()
    return None if row is None else row[0]


def _reset_for_tests() -> None:
    from . import keyed_records

    with _STORES_LOCK:
        _STORES.clear()
    _SCHEMA_READY.clear()
    keyed_records._READY.clear()


__all__ = [
    "RecordDocument",
    "RecordDocumentError",
    "TABLE",
    "at",
    "read_texts",
    "records_encryption_enabled",
    "using_postgres",
]
