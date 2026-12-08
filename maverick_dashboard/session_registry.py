"""Server-side record of browser sign-in sessions.

The ``ss_session`` cookie is a signed, self-contained token (sub, iat, exp).
That is enough to authenticate, but not to *list* a person's sessions or end
one device without ending them all (the revocation epoch in
:mod:`session_revocation` is per person). Every cookie minted by the OIDC
callback, the SAML ACS, the invitation flow and the owner sign-in now also
carries an opaque session id (``sid``) and is recorded here with who signed
in, how, whether a second factor was proved, when it was issued, when it was
last seen, the client address and a short user-agent summary.

PostgreSQL deployments store these sessions in the database. Other
deployments use ``<maverick_home>/dashboard-sessions.sqlite3`` (0600).
Rows are kept ``[auth.sessions] retention_days`` (default 30) past their
expiry, then pruned.

Fail closed: a cookie whose ``sid`` is unknown, revoked, or unreadable here is
not a session. A cookie without a ``sid`` was minted before this record
existed; it is accepted until it expires (at most the sign-in lifetime),
shows on no list, and still ends with "Sign out everywhere".
"""
from __future__ import annotations

import os
import secrets
import sqlite3
import threading
import time
from contextlib import contextmanager
from dataclasses import asdict, dataclass
from pathlib import Path

from maverick import keyed_records, postgres_scoped_sql, record_documents
from maverick.paths import maverick_home

_LOCK = threading.Lock()
_TOUCH_INTERVAL_SECONDS = 60
_TOUCHED: dict[str, float] = {}  # sid -> last refresh this process wrote
_SCHEMA = """
CREATE TABLE IF NOT EXISTS sessions (
    sid TEXT PRIMARY KEY,
    principal TEXT NOT NULL,
    via TEXT NOT NULL,
    mfa INTEGER NOT NULL DEFAULT 0,
    mfa_at REAL,
    issued_at REAL NOT NULL,
    expires_at REAL NOT NULL,
    last_seen REAL NOT NULL,
    ip TEXT NOT NULL DEFAULT '',
    user_agent TEXT NOT NULL DEFAULT '',
    revoked_at REAL,
    revoked_by TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS sessions_principal ON sessions (principal);
CREATE INDEX IF NOT EXISTS sessions_expiry ON sessions (expires_at);
"""


_PG = postgres_scoped_sql.ScopedStore(
    "browser-sessions",
    _SCHEMA.replace("sid TEXT PRIMARY KEY,",
                    f"sid TEXT PRIMARY KEY, workspace TEXT NOT NULL DEFAULT {postgres_scoped_sql.workspace_setting()},"),
    {"sessions": postgres_scoped_sql.workspace_policy("workspace")},
)

_COOKIE_SESSION_SQL = (
    "SELECT s.sid, s.principal, s.via, s.mfa, s.mfa_at, s.issued_at, s.expires_at, "
    "s.last_seen, s.ip, s.user_agent, s.revoked_at, s.revoked_by, "
    "marker.address IS NOT NULL AS epoch_ready, epoch.body AS epoch_body "
    "FROM (VALUES (1)) AS lookup(one) "
    f"LEFT JOIN {keyed_records._SETS} AS marker ON marker.address = ? "
    f"LEFT JOIN {keyed_records.TABLE} AS epoch ON epoch.address = marker.address "
    "AND epoch.name = 'people' AND epoch.key_id = ? "
    "LEFT JOIN sessions AS s ON s.sid = ? AND s.principal = ?"
)


def _session_workspace() -> str:
    # A browser session belongs to the installation's sign-in, before a
    # verified person may select any of the workspaces they can open.
    from maverick.client import strict_client_id

    return postgres_scoped_sql.workspace_key(os.environ.get("MAVERICK_TENANT", "").strip() or strict_client_id())


def _import_sessions(previous, cursor, workspace: str) -> None:
    postgres_scoped_sql.bind(cursor, workspace)
    postgres_scoped_sql.copy_legacy(
        previous, cursor, "sessions", "sid,principal,via,mfa,mfa_at,issued_at,expires_at,last_seen,"
        "ip,user_agent,revoked_at,revoked_by", prefix=(workspace,),
    )


class SessionStoreError(RuntimeError):
    """The session record cannot be read or written; callers fail closed."""


@dataclass(frozen=True)
class SessionRecord:
    sid: str
    principal: str
    via: str
    mfa: bool
    mfa_at: float | None
    issued_at: float
    expires_at: float
    last_seen: float
    ip: str
    user_agent: str
    revoked_at: float | None
    revoked_by: str

    @property
    def active(self) -> bool:
        return self.revoked_at is None and self.effective_end > time.time()

    @property
    def effective_end(self) -> float:
        from .session_policy import effective_end

        try:
            return effective_end(expires_at=self.expires_at, issued_at=self.issued_at,
                                 last_seen=self.last_seen, via=self.via)
        except (TypeError, ValueError, OSError) as exc:
            raise SessionStoreError("Sign-in limits cannot be read.") from exc

    def as_dict(self) -> dict:
        data = asdict(self)
        data["original_expires_at"] = self.expires_at
        data["expires_at"] = self.effective_end
        data["active"] = self.active
        return data


def prepare_storage() -> None:
    """Prepare the session schema and import before a worker serves requests."""
    with _connect():
        pass


def new_sid() -> str:
    return secrets.token_urlsafe(24)


def _path() -> Path:
    return maverick_home() / "dashboard-sessions.sqlite3"


# The store connection is kept open between calls, under _LOCK, and reopened
# whenever the file it was opened on is no longer there (replaced, removed, or
# this is a forked child). Every read still goes to the database.
#
# On Windows a file open in one process cannot be removed or replaced by
# another: Python and SQLite do not request FILE_SHARE_DELETE (see file_lock).
# There the connection is closed after each call, as it always was, so an
# operator can still remove or swap the store file between requests.
_KEEP_OPEN = os.name != "nt"
_SHARED: dict = {"key": None, "conn": None}


def _file_key(path: Path) -> tuple | None:
    try:
        info = os.stat(path)
    except OSError:
        return None
    return (str(path), info.st_dev, info.st_ino, os.getpid())


def _drop_shared() -> None:
    conn, _SHARED["conn"], _SHARED["key"] = _SHARED["conn"], None, None
    if conn is not None:
        try:
            conn.close()
        except sqlite3.Error:
            pass


def _open_store(path: Path) -> sqlite3.Connection:
    key = _file_key(path)
    if _SHARED["conn"] is not None and key is not None and key == _SHARED["key"]:
        return _SHARED["conn"]
    _drop_shared()
    # Shared across request threads; every use happens under _LOCK.
    conn = sqlite3.connect(str(path), timeout=5.0, check_same_thread=False)
    try:
        conn.executescript(_SCHEMA)
    except BaseException:
        conn.close()
        raise
    _SHARED["conn"], _SHARED["key"] = conn, _file_key(path)
    return conn


@contextmanager
def _connect(*, pipeline: bool = False):
    if record_documents.using_postgres():
        try:
            scope = _session_workspace()
            with _PG.transaction(scope, legacy=(_path(), "all", lambda source, cursor: _import_sessions(
                    source, cursor, scope)), pipeline=pipeline) as conn:
                yield conn
        except (OSError, ValueError) as exc:
            raise SessionStoreError("The browser session could not be checked. Try signing in again.") from exc
        return

    from maverick.file_lock import ensure_private_directory, ensure_private_file

    path = _path()
    try:
        ensure_private_directory(path.parent)
        with _LOCK:
            conn = _open_store(path)
            ensure_private_file(path)
            try:
                yield conn
            except BaseException:
                conn.rollback()
                raise
            else:
                conn.commit()
            finally:
                if not _KEEP_OPEN:
                    _drop_shared()
    except (OSError, sqlite3.Error) as exc:
        if isinstance(exc, sqlite3.Error):
            _drop_shared()
        raise SessionStoreError(f"session record unavailable: {exc}") from exc


def user_agent_summary(user_agent: str | None) -> str:
    """A short, plain description of the browser and system, never the raw
    header (it is long and can carry tracking detail)."""
    ua = str(user_agent or "")
    browser = "Browser"
    for needle, name in (("Edg/", "Edge"), ("OPR/", "Opera"), ("Firefox/", "Firefox"),
                         ("Chrome/", "Chrome"), ("Safari/", "Safari"), ("curl/", "curl"),
                         ("python-httpx", "Program"), ("python-requests", "Program"),
                         ("testclient", "Test client")):
        if needle in ua:
            browser = name
            break
    system = ""
    for needle, name in (("Windows", "Windows"), ("Android", "Android"),
                         ("iPhone", "iPhone"), ("iPad", "iPad"), ("Mac OS", "Mac"),
                         ("CrOS", "ChromeOS"), ("Linux", "Linux")):
        if needle in ua:
            system = name
            break
    if not ua:
        return "Unknown device"
    return f"{browser} on {system}" if system else browser


def register(*, sid: str, principal: str, via: str, mfa: bool, mfa_at: float | None,
             issued_at: float, expires_at: float, ip: str, user_agent: str) -> None:
    """Record a freshly minted session (raises :class:`SessionStoreError`)."""
    if not sid or not principal:
        raise ValueError("session id and principal are required")
    with _connect() as conn:
        conn.execute(
            "INSERT INTO sessions (sid, principal, via, mfa, mfa_at, issued_at, "
            "expires_at, last_seen, ip, user_agent) VALUES (?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT (sid) DO UPDATE SET principal=excluded.principal, via=excluded.via, "
            "mfa=excluded.mfa, mfa_at=excluded.mfa_at, issued_at=excluded.issued_at, "
            "expires_at=excluded.expires_at, last_seen=excluded.last_seen, ip=excluded.ip, "
            "user_agent=excluded.user_agent, revoked_at=NULL, revoked_by=''",
            (sid, principal, via, 1 if mfa else 0, mfa_at, float(issued_at),
             float(expires_at), float(issued_at), str(ip or ""),
             user_agent_summary(user_agent)),
        )
        _prune(conn)


def touch(sid: str, *, ip: str = "", user_agent: str = "", activity: bool = False,
          last_seen: float | None = None) -> None:
    """Refresh last-seen (at most once a minute per session; never raises).

    ``last_seen`` is the stored value from a record the caller has just read
    (:func:`current`). Inside the window the UPDATE below could match nothing,
    so it is not sent: no write transaction per signed-in request right after
    sign-in or after another process refreshed the row."""
    if not sid:
        return
    from .session_policy import idle_minutes

    try:
        idle = idle_minutes()
    except (TypeError, ValueError, OSError):
        return
    if idle and not activity:
        return  # Background requests never extend the inactivity limit.
    now = time.time()
    interval = min(_TOUCH_INTERVAL_SECONDS, idle * 15) if idle else _TOUCH_INTERVAL_SECONDS
    last = _TOUCHED.get(sid)
    if last is not None and now - last < interval:
        return  # This process wrote a refresh inside the window: the UPDATE would match nothing.
    if last_seen is not None and now - last_seen < interval:
        return  # The record just read was refreshed inside the window: the same.
    summary = user_agent_summary(user_agent) if user_agent else ""
    try:
        with _connect() as conn:
            if idle or activity:
                rows = _rows(conn, "WHERE sid = ?", (sid,))
                if not rows or not rows[0].active:
                    return  # A late heartbeat cannot revive an ended session.
            written = conn.execute(
                "UPDATE sessions SET last_seen = ?, ip = COALESCE(NULLIF(?, ''), ip), "
                "user_agent = CASE WHEN ? = '' THEN user_agent ELSE ? END "
                "WHERE sid = ? AND last_seen < ?",
                (now, str(ip or ""), summary, summary, sid, now - interval),
            ).rowcount
    except SessionStoreError:
        return
    if written != 1:
        # Refreshed recently by another process (or gone): its time is unknown
        # here, so the next touch asks the store again, as before.
        return
    if len(_TOUCHED) > 4096:
        _TOUCHED.clear()
    _TOUCHED[sid] = now


def _session_from_row(row) -> SessionRecord:
    return SessionRecord(sid=row[0], principal=row[1], via=row[2], mfa=bool(row[3]), mfa_at=row[4],
                         issued_at=row[5], expires_at=row[6], last_seen=row[7], ip=row[8],
                         user_agent=row[9], revoked_at=row[10], revoked_by=row[11])


def _rows(conn, where: str, params: tuple) -> list[SessionRecord]:
    cur = conn.execute(
        "SELECT sid, principal, via, mfa, mfa_at, issued_at, expires_at, last_seen, ip, "
        f"user_agent, revoked_at, revoked_by FROM sessions {where} "
        "ORDER BY last_seen DESC", params)
    return [_session_from_row(row) for row in cur.fetchall()]


def _active_or_expire(conn, record: SessionRecord) -> SessionRecord | None:
    if record.active:
        return record
    if record.revoked_at is None:
        conn.execute(
            "UPDATE sessions SET revoked_at = ?, revoked_by = 'sign-in time limit' "
            "WHERE sid = ? AND revoked_at IS NULL", (time.time(), record.sid),
        )
    return None


def current(sid: str, *, principal: str) -> SessionRecord | None:
    """Read current own authority and retain an observed time-limit expiry."""
    with _connect(pipeline=True) as conn:
        rows = _rows(conn, "WHERE sid = ? AND principal = ?", (sid, principal))
        return _active_or_expire(conn, rows[0]) if rows else None


def _read_cookie_session(sid: str, principal: str, issued_at: object, address: str,
                         key_id: bytes) -> tuple[bool, SessionRecord | None]:
    from .session_revocation import _epoch, _issued_before_epoch

    # _connect binds the installation's scope before PostgreSQL reads the
    # session. The keyed epoch is deployment-wide at its existing address.
    with _connect(pipeline=True) as conn:
        row = conn.execute(_COOKIE_SESSION_SQL, (address, key_id, sid, principal)).fetchone()
        if row is None or type(row[12]) is not bool:
            raise SessionStoreError("The browser session could not be checked. Try signing in again.")
        if not row[12]:
            return False, None
        epoch_body = keyed_records.unseal_body(address, row[13])
        if _issued_before_epoch(_epoch(epoch_body), issued_at) or row[0] is None:
            return True, None
        return True, _active_or_expire(conn, _session_from_row(row))


def current_for_cookie(sid: str, *, subject: str, issued_at: object) -> SessionRecord | None:
    """Read current authority for a signed cookie with a verified subject."""
    from . import session_revocation

    principal = f"user:{subject}"
    try:
        if not record_documents.using_postgres():
            if session_revocation.is_revoked(subject, issued_at):
                return None
            return current(sid, principal=principal)

        address, key_id = session_revocation._keyed().indexed_key(subject)
        ready, record = _read_cookie_session(sid, principal, issued_at, address, key_id)
        if ready:
            return record

        # Run the existing migration after releasing the session lease. Then
        # read both rows again to see any concurrent sign-out or session change.
        session_revocation.revocation_epoch(subject)
        ready, record = _read_cookie_session(sid, principal, issued_at, address, key_id)
        if ready:
            return record
    except (OSError, TypeError, ValueError, IndexError, session_revocation.RevocationStoreError) as exc:
        raise SessionStoreError("The browser session could not be checked. Try signing in again.") from exc
    raise SessionStoreError("The browser session could not be checked. Try signing in again.")


def revoke(sid: str, *, by: str) -> SessionRecord | None:
    """End one session. Returns the record, or ``None`` when unknown."""
    with _connect() as conn:
        rows = _rows(conn, "WHERE sid = ?", (sid,))
        if not rows:
            return None
        conn.execute(
            "UPDATE sessions SET revoked_at = COALESCE(revoked_at, ?), revoked_by = ? "
            "WHERE sid = ?", (time.time(), str(by or ""), sid))
        return _rows(conn, "WHERE sid = ?", (sid,))[0]


def _retention_seconds() -> float:
    try:
        from maverick.config import get_auth_sessions

        return float(get_auth_sessions()["retention_days"]) * 86400.0
    except Exception:
        return 30 * 86400.0


def _prune(conn) -> None:
    cutoff = time.time() - _retention_seconds()
    conn.execute("DELETE FROM sessions WHERE expires_at < ?", (cutoff,))


__all__ = [
    "SessionRecord",
    "SessionStoreError",
    "new_sid",
    "register",
    "revoke",
    "touch",
    "user_agent_summary",
]
