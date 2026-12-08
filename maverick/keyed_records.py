"""Per-key PostgreSQL records that formerly shared one named document.

Stores keep their existing file implementation and switch to this companion to
record_documents on PostgreSQL. A first access validates the old document under
the same transaction that installs the rows. Later requests touch indexed rows.
"""
from __future__ import annotations

import hashlib
import json
import logging
import threading
from collections.abc import Callable, Iterable, Iterator
from contextlib import contextmanager
from pathlib import Path

from . import record_documents as records

log = logging.getLogger("maverick.keyed_records")

TABLE = "second_shift_keyed_records"
_SETS = "second_shift_keyed_sets"
_COUNTS = "second_shift_keyed_counts"
_READY: set[str] = set()
_READY_LOCK = threading.Lock()
_SCHEMA_LOCK = 0x53534B4559
_KEYED_ENCRYPT_PREFIX = "MVKBND1:second_shift_keyed_records.body:"
_KEYED_TABLES = (_SETS, _COUNTS, TABLE)
_SCHEMA = f"""
    CREATE TABLE IF NOT EXISTS {_SETS} (
        address text PRIMARY KEY,
        tenant_id text NOT NULL DEFAULT '{records._GLOBAL_TENANT}'
    );
    ALTER TABLE {_SETS} ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT '{records._GLOBAL_TENANT}';
    UPDATE {_SETS} SET tenant_id = split_part(address, '/', 2)
        WHERE address LIKE 'tenants/%/%' AND split_part(address, '/', 2) <> '' AND tenant_id = '{records._GLOBAL_TENANT}';
    CREATE INDEX IF NOT EXISTS second_shift_keyed_sets_tenant ON {_SETS}(tenant_id);

    CREATE TABLE IF NOT EXISTS {_COUNTS} (
        address text REFERENCES {_SETS}(address) NOT NULL,
        name text NOT NULL, total bigint NOT NULL CHECK (total >= 0),
        tenant_id text NOT NULL DEFAULT '{records._GLOBAL_TENANT}',
        PRIMARY KEY (address,name)
    );
    ALTER TABLE {_COUNTS} ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT '{records._GLOBAL_TENANT}';
    UPDATE {_COUNTS} SET tenant_id = split_part(address, '/', 2)
        WHERE address LIKE 'tenants/%/%' AND split_part(address, '/', 2) <> '' AND tenant_id = '{records._GLOBAL_TENANT}';
    CREATE INDEX IF NOT EXISTS second_shift_keyed_counts_tenant ON {_COUNTS}(tenant_id);

    CREATE TABLE IF NOT EXISTS {TABLE} (
        address text REFERENCES {_SETS}(address) NOT NULL,
        name text NOT NULL, key_id bytea NOT NULL, entry_key text NOT NULL,
        body text NOT NULL, tag bytea NOT NULL, stamp double precision NOT NULL,
        tenant_id text NOT NULL DEFAULT '{records._GLOBAL_TENANT}',
        PRIMARY KEY (address,name,key_id)
    );
    ALTER TABLE {TABLE} ADD COLUMN IF NOT EXISTS tenant_id text NOT NULL DEFAULT '{records._GLOBAL_TENANT}';
    UPDATE {TABLE} SET tenant_id = split_part(address, '/', 2)
        WHERE address LIKE 'tenants/%/%' AND split_part(address, '/', 2) <> '' AND tenant_id = '{records._GLOBAL_TENANT}';
    CREATE INDEX IF NOT EXISTS second_shift_keyed_tag ON {TABLE}(address,name,tag);
    CREATE INDEX IF NOT EXISTS second_shift_keyed_stamp ON {TABLE}(address,name,stamp,key_id);
    CREATE INDEX IF NOT EXISTS second_shift_keyed_records_tenant ON {TABLE}(tenant_id);
"""


def _digest(key: str) -> bytes:
    return hashlib.sha256(key.encode()).digest()


def seal_body(address: str, body: str) -> str:
    """Seal a keyed-record body when record encryption is enabled."""
    if not records.records_encryption_enabled():
        return body
    from . import crypto_at_rest

    if crypto_at_rest.is_sealed_str(body):
        return body
    tid = records._tenant_for_key(address)
    try:
        if tid == records._GLOBAL_TENANT:
            with crypto_at_rest.deployment_key_scope():
                return crypto_at_rest.seal_bound_to_str(
                    body, "second_shift_keyed_records.body", bind_tenant=False,
                )
        with records._bind_tenant_context(tid):
            return crypto_at_rest.seal_bound_to_str(
                body, "second_shift_keyed_records.body", bind_tenant=True,
            )
    except Exception as exc:
        log.warning("keyed record encryption unavailable (%s)", type(exc).__name__)
        raise records.RecordDocumentError("A saved record could not be encrypted before writing.") from None


def unseal_body(address: str, body: str | None) -> str | None:
    """Unseal a keyed-record body if sealed by ``keyed_records``."""
    if body is None or not isinstance(body, str) or not body.startswith(_KEYED_ENCRYPT_PREFIX):
        return body
    from . import crypto_at_rest

    tid = records._tenant_for_key(address)
    try:
        if tid == records._GLOBAL_TENANT:
            with crypto_at_rest.deployment_key_scope():
                return crypto_at_rest.unseal_bound_from_str(body, "second_shift_keyed_records.body")
        with records._bind_tenant_context(tid):
            return crypto_at_rest.unseal_bound_from_str(body, "second_shift_keyed_records.body")
    except Exception as exc:
        log.warning("keyed record decryption unavailable (%s)", type(exc).__name__)
        raise records.RecordDocumentError("A saved record could not be read or verified.") from None


class KeyedRecords:
    def __init__(self, path: Path, *, legacy: Iterable[Path] = ()):
        self.path = path
        self.legacy = (path, *legacy)

    def _ensure_schema(self) -> None:
        dsn = records._dsn()
        if dsn in _READY:
            return
        with _READY_LOCK:
            if dsn in _READY:
                return
            with records._transaction() as cursor:
                records._run(cursor, "SELECT pg_advisory_xact_lock(%s)", (_SCHEMA_LOCK,))
                cursor.execute("SET LOCAL lock_timeout = '5s'")
                cursor.execute(_SCHEMA, prepare=False)
                cursor.execute(
                    "SELECT c.relname, c.relrowsecurity, c.relforcerowsecurity "
                    "FROM pg_class c JOIN pg_namespace n ON n.oid = c.relnamespace "
                    "WHERE n.nspname = current_schema() AND c.relname = ANY(%s)",
                    (list(_KEYED_TABLES),),
                )
                rls_state = {row[0]: (bool(row[1]), bool(row[2])) for row in cursor.fetchall()}
                cursor.execute(
                    "SELECT tablename, policyname FROM pg_policies "
                    "WHERE schemaname = current_schema() AND tablename = ANY(%s)",
                    (list(_KEYED_TABLES),),
                )
                policies = {(row[0], row[1]) for row in cursor.fetchall()}
                for table in _KEYED_TABLES:
                    enabled, forced = rls_state.get(table, (False, False))
                    if not enabled:
                        cursor.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")
                    if not forced:
                        cursor.execute(f"ALTER TABLE {table} FORCE ROW LEVEL SECURITY")
                    if (table, "second_shift_keyed_scope") not in policies:
                        cursor.execute(
                            f"CREATE POLICY second_shift_keyed_scope ON {table} "
                            f"USING ({records._POLICY_EXPR}) WITH CHECK ({records._POLICY_EXPR})"
                        )
            _READY.add(dsn)

    def indexed_key(self, key: str) -> tuple[str, bytes]:
        """Prepare and resolve the exact address and digest of an indexed read."""
        address = records._key(self.path)
        records._assert_key_scope(address)
        self._ensure_schema()
        return address, _digest(key)

    def read_one(self, name: str, key: str, migrate: Callable[[Collection], None]) -> str | None:
        """Read one indexed entry and its migration marker in one snapshot."""
        address, key_id = self.indexed_key(key)
        tid = records._assert_key_scope(address)
        scope_token = records._READ_SCOPE.set("" if tid == records._GLOBAL_TENANT else tid)
        try:
            with records._transaction(read_statement=True) as cursor:
                records._run(
                    cursor, f"SELECT (SELECT body FROM {TABLE} WHERE address=%s AND name=%s AND key_id=%s) "
                    f"FROM {_SETS} WHERE address=%s", (address, name, key_id, address),
                )
                row = cursor.fetchone()
        finally:
            records._READ_SCOPE.reset(scope_token)
        if row is not None:
            return unseal_body(address, row[0])
        with self.transaction(migrate) as collection:
            return collection.rows(name).get(key)

    @contextmanager
    def transaction(self, migrate: Callable[[Collection], None], *, write: bool = False) -> Iterator[Collection]:
        address = records._key(self.path)
        tid = records._assert_key_scope(address)
        self._ensure_schema()
        scope_token = records._READ_SCOPE.set("" if tid == records._GLOBAL_TENANT else tid)
        try:
            with records._transaction() as cursor:
                collection = Collection(cursor, address, tenant_id=tid)
                stmt = f"SELECT 1 FROM {_SETS} WHERE address = %s"
                records._run(cursor, stmt + (" FOR UPDATE" if write else ""), (address,))
                if cursor.fetchone() is None:
                    records._run(cursor, f"INSERT INTO {_SETS}(address,tenant_id) VALUES (%s,%s) "
                                 "ON CONFLICT DO NOTHING RETURNING 1",
                                 (address, tid))
                    if cursor.fetchone() is not None:
                        # Reuse the same cursor for old-document reads and ensures
                        # the document and its replacement commit together.
                        old_keys = [records._key(path) for path in self.legacy]
                        held = dict(records._HELD.get() or {})
                        for key in sorted(old_keys):
                            key_tid = records._assert_key_scope(key)
                            records._run(cursor, f"INSERT INTO {records.TABLE} (key,tenant_id,body) VALUES (%s,%s,NULL) "
                                         "ON CONFLICT DO NOTHING", (key, key_tid))
                            records._run(cursor, f"SELECT 1 FROM {records.TABLE} WHERE key = %s FOR UPDATE", (key,))
                            held[key] = cursor
                        token = records._HELD.set(held)
                        try:
                            migrate(collection)
                            for key in old_keys:
                                records._run(cursor, f"UPDATE {records.TABLE} SET body = NULL WHERE key = %s", (key,))
                        finally:
                            records._HELD.reset(token)
                    elif write:
                        records._run(cursor, stmt + " FOR UPDATE", (address,))
                yield collection
        finally:
            records._READ_SCOPE.reset(scope_token)


class Collection:
    def __init__(self, cursor, address: str, *, tenant_id: str | None = None):
        self.cursor = cursor
        self.address = address
        self.tenant_id = tenant_id if tenant_id is not None else records._tenant_for_key(address)

    def rows(self, name: str) -> Rows:
        return Rows(self.cursor, self.address, name, tenant_id=self.tenant_id)


class Rows:
    def __init__(self, cursor, address: str, name: str, *, tenant_id: str | None = None):
        self.cursor = cursor
        self.address = address
        self.tenant_id = tenant_id if tenant_id is not None else records._tenant_for_key(address)
        self.prefix = (address, name)

    def _run(self, sql: str, *args):
        records._run(self.cursor, sql, (*self.prefix, *args))
        return self.cursor

    def get(self, key: str) -> str | None:
        row = self._run(f"SELECT body FROM {TABLE} WHERE address=%s AND name=%s AND key_id=%s", _digest(key)).fetchone()
        return unseal_body(self.address, row[0]) if row is not None else None

    def select(self, *, tag: str | None = None) -> dict[str, str]:
        if tag is None:
            cursor = self._run(f"SELECT entry_key,body FROM {TABLE} WHERE address=%s AND name=%s")
        else:
            cursor = self._run(f"SELECT entry_key,body FROM {TABLE} WHERE address=%s AND name=%s AND tag=%s", _digest(tag))
        return {k: str(unseal_body(self.address, v)) for k, v in cursor.fetchall()}

    def get_many(self, keys: Iterable[str]) -> dict[str, str]:
        digests = [_digest(key) for key in keys]
        if not digests:
            return {}
        rows = self._run(
            f"SELECT entry_key,body FROM {TABLE} WHERE address=%s AND name=%s AND key_id=ANY(%s)", digests,
        ).fetchall()
        return {k: str(unseal_body(self.address, v)) for k, v in rows}

    def count(self) -> int:
        row = self._run(f"SELECT total FROM {_COUNTS} WHERE address=%s AND name=%s").fetchone()
        return row[0] if row else 0

    def put(self, key: str, body: str, *, tag: str = "", stamp: float = 0) -> None:
        stored = seal_body(self.address, body)
        cursor = self._run(
            f"INSERT INTO {TABLE}(address,name,key_id,entry_key,body,tag,stamp,tenant_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s) "
            "ON CONFLICT DO NOTHING", _digest(key), key, stored, _digest(tag), stamp, self.tenant_id,
        )
        if cursor.rowcount:
            self._change_count(1)
            return
        records._run(self.cursor, f"UPDATE {TABLE} SET body=%s,tag=%s,stamp=%s "
                     "WHERE address=%s AND name=%s AND key_id=%s",
                     (stored, _digest(tag), stamp, *self.prefix, _digest(key)))

    def discard(self, key: str) -> bool:
        removed = self._run(f"DELETE FROM {TABLE} WHERE address=%s AND name=%s AND key_id=%s", _digest(key)).rowcount
        if removed:
            self._change_count(-removed)
        return bool(removed)

    def _change_count(self, delta: int) -> None:
        self._run(f"INSERT INTO {_COUNTS}(address,name,total,tenant_id) VALUES (%s,%s,0,%s) ON CONFLICT DO NOTHING",
                  self.tenant_id)
        records._run(self.cursor, f"UPDATE {_COUNTS} SET total=total+%s WHERE address=%s AND name=%s",
                     (delta, *self.prefix))

    def trim(self, maximum: int) -> None:
        overflow = self.count() - maximum
        if overflow <= 0:
            return
        removed = self._run(
            f"DELETE FROM {TABLE} WHERE address=%s AND name=%s AND key_id IN "
            f"(SELECT key_id FROM {TABLE} WHERE address=%s AND name=%s ORDER BY stamp,key_id LIMIT %s)",
            *self.prefix, overflow,
        ).rowcount
        if removed:
            self._change_count(-removed)

    def seed(self, entries: Iterable[tuple[str, str, str, float]]) -> None:
        """Insert known fresh rows for an import or a disposable fixture."""
        encrypt = records.records_encryption_enabled()
        params = (
            (*self.prefix, _digest(key), key, seal_body(self.address, body) if encrypt else body, _digest(tag), stamp, self.tenant_id)
            for key, body, tag, stamp in entries
        )
        self.cursor.executemany(
            f"INSERT INTO {TABLE}(address,name,key_id,entry_key,body,tag,stamp,tenant_id) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)",
            params,
        )
        if self.cursor.rowcount:
            self._change_count(self.cursor.rowcount)

    def json_items(self, *, tag: str | None = None) -> dict:
        return {key: json.loads(value) for key, value in self.select(tag=tag).items()}
