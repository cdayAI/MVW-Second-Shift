"""Audit log writer. Append-only NDJSON with daily rotation.

The writer is fail-safe by default: ordinary write errors are logged to the
regular Python logger and swallowed, because the agent kernel must never crash
because of an audit-path bug.

The one deliberate exception is :class:`~maverick.audit.errors.AuditRefused` and
its two subclasses: :class:`AuditWriteRefused` (an active compliance profile
mandates signed, tamper-evident logs and the signer will not start) and
:class:`~maverick.audit.signing.OffHostSigningRequiredError` (custody policy
forbids signing with a co-located key). In both the writer refuses rather than
silently downgrading, and that refusal is meant to reach the caller: swallowing
it converts "we could not record this action" into "we recorded nothing and did
it anyway", which is the failure the profile exists to prevent.

**Prefer :func:`audit_event` over calling :func:`record` inside your own try.**
It applies the contract for you. Catching ``Exception`` around a raw ``record()``
is the documented mistake -- and note you must catch the BASE class, because a
handler written against ``AuditWriteRefused`` alone misses the off-host refusal,
which is the one that fires under the strictest posture the product supports.
"""

from __future__ import annotations

import contextlib
import contextvars
import io
import json
import logging
import math
import os
import threading
import time
import weakref
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from ..file_lock import (
    atomic_write_bytes,
    cross_process_lock,
    ensure_private_directory,
    ensure_private_file,
    open_private_read,
)
from ..paths import data_dir
from .errors import AuditRefused
from .events import AuditEvent, EventKind, is_valid_day

log = logging.getLogger(__name__)


# Goal-id binding for events logged deep in the stack. The agent kernel records
# tool/shield events with an explicit goal_id, but events emitted further down --
# notably the consent gate (safety/consent.py) and the per-action approval gate
# -- don't carry one. The run loop binds this ContextVar for the duration of a
# goal (see orchestrator.run_goal_sync), so a goal-less record() still attributes
# to the run. A ContextVar (not a global) so concurrent async runs each keep
# their own goal id; asyncio.run copies the current context into the root task,
# so a binding set just before it propagates to every nested tool/consent call.
_current_goal: contextvars.ContextVar[int | None] = contextvars.ContextVar(
    "maverick_audit_goal", default=None,
)

# Every live AuditLog registers here so an erase can drop the stale in-memory
# chain head on *any* writer pointed at the erased dir -- not just the default
# singleton. A WeakSet so GC'd logs fall out on their own.
_live_logs: weakref.WeakSet[AuditLog] = weakref.WeakSet()
_live_logs_lock = threading.Lock()

# Serialize distinct AuditLog/AuditSigner instances that target the same file
# even on platforms without a usable OS advisory lock. A fixed stripe table is
# bounded (unlike one immortal Lock per tenant/day path); collisions only make
# unrelated local audit writes briefly serialize, which is safe.
_APPEND_LOCK_STRIPES = tuple(threading.Lock() for _ in range(64))
_LIVE_FINISH_EVENT_ID = "live_finish_event_id"
_LIVE_START_EVENT_ID = "live_start_event_id"
_LIVE_EXPIRY_EVENT_ID = "live_expiry_event_id"
_LIVE_BOUNDARY_EVENT_IDS = {
    EventKind.EXTERNAL_RUN_START_ADMISSION_RECORDED: _LIVE_START_EVENT_ID,
    EventKind.EXTERNAL_RUN_EXPIRY_RECORDED: _LIVE_EXPIRY_EVENT_ID,
}
_LIVE_BOUNDARY_FIELDS = frozenset({"v", "ts", "kind", "agent", "goal_id", "external_agent", "occurred_at"})
_CHAIN_FIELDS = frozenset({"prev_hash", "hash", "sig", "key_id"})


class AuditWriteRefused(AuditRefused):
    """A compliance floor mandates signed logs and the signer would not start.

    Distinct from an incidental audit failure, and callers must treat it
    differently. An audit write is otherwise best-effort -- a broken log must
    not take down a running agent -- but when a profile like HIPAA asserts
    "every action is recorded on a tamper-evident chain", proceeding with the
    action while the record cannot be written breaks the control the profile
    exists to provide. The unrecorded action is the failure, not the log.

    Subclasses :class:`~maverick.audit.errors.AuditRefused` (itself a
    RuntimeError, which is what this path raised before it had a name, so
    existing handlers keep working). Catch the BASE, not this class: the sibling
    refusal ``OffHostSigningRequiredError`` fires under the strictest posture we
    sell, and a handler written against this name alone missed exactly that one.
    """


class _file_append_lock:
    """Advisory cross-process exclusive lock for the duration of an append.

    Two processes appending to the same day-file can interleave torn records
    once a line exceeds ``PIPE_BUF`` (single-``write`` atomicity no longer
    holds), corrupting NDJSON and -- when signing -- the hash chain. An
    advisory OS lock on the open file handle serializes concurrent writers.
    POSIX uses ``flock`` and Windows uses ``msvcrt.locking``. A bounded striped
    process lock additionally covers distinct writer instances in this process.

    Failure to acquire the OS lock is fatal for the append. Continuing with only
    the process-local stripe would let two service processes interleave unsigned
    rows or fork a signed hash chain while still reporting a successful write.
    """

    def __init__(self, fileobj: Any):
        self._fileobj = fileobj
        self._locked = False
        self._backend: str | None = None
        name = os.path.abspath(os.fspath(getattr(fileobj, "name", "")))
        self._thread_lock = _APPEND_LOCK_STRIPES[hash(name) % len(_APPEND_LOCK_STRIPES)]

    def __enter__(self) -> _file_append_lock:
        self._thread_lock.acquire()
        try:
            try:
                import fcntl
            except ImportError:
                # Windows byte-range locking. Every Second Shift audit writer
                # locks the first byte (locking past EOF is supported for a new
                # empty file), so tail-read + append is one cross-process
                # transaction.
                try:
                    import msvcrt
                except ImportError as exc:  # pragma: no cover - supported OSes
                    raise OSError(
                        "audit append has no cross-process lock backend"
                    ) from exc
                original_pos = self._fileobj.tell()
                self._fileobj.seek(0)
                try:
                    msvcrt.locking(self._fileobj.fileno(), msvcrt.LK_LOCK, 1)
                finally:
                    self._fileobj.seek(original_pos)
                self._locked = True
                self._backend = "msvcrt"
            else:
                fcntl.flock(self._fileobj.fileno(), fcntl.LOCK_EX)
                self._locked = True
                self._backend = "fcntl"
            return self
        # failure-policy: fail_closed
        except BaseException:
            # __exit__ is not called when __enter__ raises. Never strand the
            # in-process stripe after a filesystem/backend failure.
            self._thread_lock.release()
            raise

    def __exit__(self, *exc: Any) -> None:
        try:
            if self._locked and self._backend == "fcntl":
                try:
                    import fcntl

                    fcntl.flock(self._fileobj.fileno(), fcntl.LOCK_UN)
                except (ImportError, OSError):  # pragma: no cover - best-effort
                    pass
            elif self._locked and self._backend == "msvcrt":
                try:
                    import msvcrt

                    original_pos = self._fileobj.tell()
                    self._fileobj.seek(0)
                    msvcrt.locking(self._fileobj.fileno(), msvcrt.LK_UNLCK, 1)
                    self._fileobj.seek(original_pos)
                except (ImportError, OSError, ValueError):  # pragma: no cover
                    pass
        finally:
            self._locked = False
            self._thread_lock.release()


def _audit_idempotency_identity(
    payload: dict[str, Any],
) -> tuple[str, str] | None:
    """Return the governed sink identity for events that require append-once."""
    field = _LIVE_BOUNDARY_EVENT_IDS.get(payload.get("kind"))
    if field is not None:
        from ..agent_trust import valid_agent_id

        value, occurred_at, goal_id = (payload.get(key) for key in (field, "occurred_at", "goal_id"))
        if (
            payload.keys() != (_LIVE_BOUNDARY_FIELDS | {field})
            or payload.get("agent") != "external_agents"
            or type(goal_id) is not int or goal_id <= 0
            or not valid_agent_id(payload.get("external_agent"))
            or not isinstance(value, str) or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)
            or type(occurred_at) not in (int, float) or not 0 < occurred_at < math.inf
        ):
            raise ValueError("live run evidence audit fields are invalid")
        return field, value
    if payload.get("kind") == EventKind.EXTERNAL_RUN_INGESTED and _LIVE_FINISH_EVENT_ID in payload:
        value = payload[_LIVE_FINISH_EVENT_ID]
        occurred_at = payload.get("occurred_at")
        if (
            payload.get("live") is not True
            or not isinstance(value, str)
            or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)
            or type(occurred_at) not in (int, float)
            or not 0 < occurred_at < math.inf
        ):
            raise ValueError("live finish audit identity or business time is invalid")
        return _LIVE_FINISH_EVENT_ID, value
    field_by_kind = {
        EventKind.APPROVAL_DECISION: "approval_event_id",
        EventKind.EXTERNAL_CREDENTIAL_MINTED: "credential_issuance_id",
        EventKind.EXTERNAL_AGENT_ENROLLED: "enrollment_event_id",
        EventKind.ACCESS_GRANT_CHANGED: "scim_group_event_id",
        EventKind.LEARNING_UPDATE: "event_id",
        EventKind.PRIVACY_RECORD_CHANGED: "event_id",
        EventKind.SECURITY_RECORD_CHANGED: "event_id",
        EventKind.PLATFORM_HUNT_CUSTODY_INITIALIZED: "event_id",
        EventKind.THREAT_HUNT_RECORD_CHANGED: "event_id",
        EventKind.ENV_HUNT_RECORD_CHANGED: "event_id",
        EventKind.UNIFIED_AUDIT_PROJECTION: "projection_event_id",
        EventKind.FEDERATION_DELEGATE: "event_id",
    }
    field = field_by_kind.get(payload.get("kind"))
    if field is None:
        return None
    value = payload.get(field)
    if payload.get("kind") == EventKind.UNIFIED_AUDIT_PROJECTION:
        if (
            not isinstance(value, str)
            or len(value) != 64
            or any(char not in "0123456789abcdef" for char in value)
        ):
            raise ValueError(
                "unified audit projection_event_id must be a lowercase SHA-256 digest"
            )
        return field, value
    if not isinstance(value, str) or not value or len(value) > 256:
        return None
    return field, value


def _is_live_finish_identity(identity: tuple[str, str] | None) -> bool:
    return identity is not None and identity[0] == _LIVE_FINISH_EVENT_ID


def _is_live_boundary_identity(identity: tuple[str, str] | None) -> bool:
    return identity is not None and identity[0] in (_LIVE_START_EVENT_ID, _LIVE_EXPIRY_EVENT_ID)


def _is_exact_live_identity(identity: tuple[str, str] | None) -> bool:
    return _is_live_boundary_identity(identity) or _is_live_finish_identity(identity)


def _governed_identity_lock(audit_dir: Path, identity: tuple[str, str] | None):
    if identity is None:
        return contextlib.nullcontext()
    # Each live boundary has its own identity namespace, while all events
    # still share the signer/day append locks for the same physical segment.
    if identity[0] == _LIVE_START_EVENT_ID:
        return cross_process_lock(audit_dir / ".governed-live-start-admission", strict=True)
    if identity[0] == _LIVE_EXPIRY_EVENT_ID:
        return cross_process_lock(audit_dir / ".governed-live-run-expiry", strict=True)
    return cross_process_lock(
        audit_dir / ".governed-audit-idempotency",
        strict=_is_live_finish_identity(identity),
    )


def _sync_retained_evidence(path: Path) -> None:
    """Confirm durability even if an earlier append was visible after a failed flush."""
    fd = open_private_read(path)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _has_chain_fields(row: dict) -> bool:
    return not _CHAIN_FIELDS.isdisjoint(row)


def _locked_event_identity_row(
    fileobj: Any,
    payload: dict[str, Any],
    identity: tuple[str, str],
    *,
    require_signed: bool = False,
) -> dict | None:
    """Find the exact row in a locked NDJSON stream, rejecting collisions."""
    field, value = identity
    kind = payload.get("kind")
    fileobj.seek(0)
    for line_number, raw in enumerate(fileobj, start=1):
        if not raw.strip():
            continue
        try:
            existing = json.loads(raw)
        except (json.JSONDecodeError, UnicodeDecodeError) as error:
            raise ValueError(
                "audit idempotency scan found malformed NDJSON at "
                f"line {line_number}"
            ) from error
        if (
            not isinstance(existing, dict)
            or existing.get("kind") != kind
            or existing.get(field) != value
        ):
            continue
        if require_signed and not (
            isinstance(existing.get("prev_hash"), str)
            and isinstance(existing.get("hash"), str)
            and bool(existing["hash"])
            and isinstance(existing.get("sig"), str)
            and bool(existing["sig"])
            and isinstance(existing.get("key_id"), str)
            and bool(existing["key_id"])
        ):
            raise ValueError(
                "audit idempotency identity is bound to an unsigned prior row"
            )
        if field == _LIVE_EXPIRY_EVENT_ID:
            retained = {key: item for key, item in existing.items() if key not in _CHAIN_FIELDS}
            _audit_idempotency_identity(retained)
        # Retries get a fresh transport timestamp, while ``occurred_at`` is the
        # transactional business time. Every other logical field must match;
        # accepting the same identity for different content would hide a
        # conflicting decision instead of deduplicating a retry.
        for key, expected in payload.items():
            if key == "ts":
                continue
            if existing.get(key) != expected:
                raise ValueError(
                    "audit idempotency identity is bound to conflicting content"
                )
        return existing
    return None


def _locked_event_identity_exists(
    fileobj: Any, payload: dict[str, Any], identity: tuple[str, str], *, require_signed: bool = False,
) -> bool:
    return _locked_event_identity_row(fileobj, payload, identity, require_signed=require_signed) is not None


def _prior_day_identity_exists(
    audit_dir: Path,
    current_path: Path | None,
    payload: dict[str, Any],
    identity: tuple[str, str],
    *,
    require_signed: bool = False,
) -> bool:
    """Search closed segments while the deployment-wide identity lock is held."""
    from .sealing import segment_text

    live_finish = _is_live_finish_identity(identity)
    for path in sorted(audit_dir.glob("*.ndjson")):
        if path == current_path:
            continue
        # A retention/erase rewriter uses this same sidecar lock. Take a stable
        # snapshot before parsing so a replace cannot turn a duplicate into a
        # missed identity at the rollover boundary.
        with contextlib.ExitStack() as reading:
            reading.enter_context(cross_process_lock(path, strict=live_finish))
            text = segment_text(path, fail_soft=False)
            if not live_finish:
                reading.close()
            with io.StringIO(text) as stream:
                if _locked_event_identity_exists(
                    stream,
                    payload,
                    identity,
                    require_signed=require_signed,
                ):
                    if live_finish:
                        _sync_retained_evidence(path)
                    return True
    return False


def _strict_signed_identity_exists(
    audit_dir: Path,
    payload: dict[str, Any],
    identity: tuple[str, str],
    *,
    require_signed: bool = True,
) -> bool:
    """Acknowledge signed evidence only when its complete day chain verifies.

    The governed identity lock is held by the caller. Take each segment's
    rewrite lock across both the identity scan and cryptographic verification,
    so an erase/re-anchor cannot swap the file between those two decisions.
    Deliberately unsigned live boundary events accept exact unsigned evidence,
    but still verify a retained row that carries signing fields.
    """
    from .sealing import segment_text
    from .signing import verify_chain

    exact_live = _is_exact_live_identity(identity)
    for path in sorted(audit_dir.glob("*.ndjson")):
        if not is_valid_day(path.stem):
            continue
        with cross_process_lock(path, strict=True):
            text = segment_text(path, fail_soft=False)
            with io.StringIO(text) as stream:
                existing = _locked_event_identity_row(
                    stream,
                    payload,
                    identity,
                    require_signed=require_signed,
                )
            if existing is None:
                continue
            if _is_live_boundary_identity(identity) and not text.endswith("\n"):
                raise ValueError("live run evidence is in an incomplete audit segment")
            if require_signed or _has_chain_fields(existing):
                breaks = (
                    verify_chain(path, segment=text, _reuse_live_finish_prefix=True)
                    if exact_live else verify_chain(path)
                )
                if breaks:
                    first = breaks[0]
                    raise ValueError(
                        "audit idempotency identity is bound to an unverifiable "
                        f"signed chain ({first.reason})"
                    )
            if exact_live:
                _sync_retained_evidence(path)
            return True
    return False


def _resolve_signing(explicit: bool | None) -> bool:
    """Whether to sign + hash-chain audit rows.

    Compliance floors are mandatory and strictest-wins: HIPAA-mode audit logging
    requires signed/tamper-evident audit rows even if the standalone signing knob
    is absent or false. Otherwise, precedence is explicit arg >
    MAVERICK_AUDIT_SIGN env > [audit] sign in config.toml > secure-by-default
    (ON unless explicitly disabled, via ``MAVERICK_SECURE_DEFAULT=0`` /
    ``[security] secure_defaults = false``). Resolved once at construction so the
    hot record() path never re-reads config.
    """
    try:
        from ..compliance_profiles import FLOOR_AUDIT_LOG, requires_floor
        if requires_floor(FLOOR_AUDIT_LOG):
            return True
    # failure-policy: best_effort
    except Exception:
        pass
    if explicit is not None:
        return bool(explicit)
    if "MAVERICK_AUDIT_SIGN" in os.environ:
        from .._envparse import env_bool

        return env_bool("MAVERICK_AUDIT_SIGN", False)
    try:
        from .._envparse import coerce_bool
        from ..config import config_source_errors, load_config
        from ..security_defaults import secure_by_default

        audit = (load_config() or {}).get("audit")
        if config_source_errors(include_tenant=False):
            return True
        sign = audit.get("sign") if isinstance(audit, dict) else None
        default = secure_by_default()
        return default if sign is None else coerce_bool(sign, default)
    # failure-policy: fail_closed
    except Exception:
        return True


def _prepare_private_audit_file(path: Path) -> None:
    """Create one empty audit file privately, or tighten an existing file.

    The stable sidecar lock closes the first-writer race: two dashboard workers
    may both observe a new UTC day, but only one may publish the initial empty
    file. The second rechecks under the lock and must never replace a file after
    the first worker has already appended evidence to it.
    """
    ensure_private_directory(path.parent)
    with cross_process_lock(path):
        try:
            ensure_private_file(path, 0o600)
        except FileNotFoundError:
            atomic_write_bytes(path, b"", mode=0o600)


class AuditLog:
    """Append-only NDJSON sink with per-day rotation.

    Single writer instance per process. Thread-safe.

    When signing is enabled (**on by default** via secure-by-default; also
    forced by ``sign=True`` / ``MAVERICK_AUDIT_SIGN`` / ``[audit] sign``, and
    turned off by ``[audit] sign = false`` / ``MAVERICK_AUDIT_SIGN=0`` / the
    ``secure_defaults`` master switch), each row is routed
    through :class:`maverick.audit.signing.AuditSigner`, adding an
    Ed25519 ``prev_hash``/``hash``/``sig`` chain so tampering is
    detectable by ``maverick audit verify``. For third-party
    tamper-evidence the verifier must be given an externally-held
    pubkey: a co-located key only detects accidental/non-privileged
    edits, not an attacker who can also write the key dir.
    """

    def __init__(self, audit_dir: Path | None = None, *, sign: bool | None = None):
        # Resolve the dir at construction (not as a default arg, which would
        # freeze the path at import time). With no explicit dir, route through
        # the tenant-aware helper: the no-tenant default is the legacy
        # ``~/.maverick/audit`` and an active tenant gets its own audit chain
        # under ``~/.maverick/tenants/<t>/audit``.
        if audit_dir is None:
            from ..paths import data_dir

            audit_dir = data_dir("audit")
        self.audit_dir = audit_dir
        self._lock = threading.Lock()
        self._current_path: Path | None = None
        self._current_day: str | None = None
        self._signing_configured = self._signing_enabled = _resolve_signing(sign)
        self._signer: Any = None
        self._signer_path: Path | None = None
        with _live_logs_lock:
            _live_logs.add(self)

    def _path_for(self, day_str: str) -> Path:
        # ``day_str`` becomes a path component; refuse anything that isn't a
        # bare YYYY-MM-DD so a crafted ``day`` (e.g. ``../../etc/passwd``)
        # can't escape the audit dir. ``_rotate_if_needed`` only ever passes a
        # strftime value, so the write path is unaffected.
        if not is_valid_day(day_str):
            raise ValueError(f"invalid audit day {day_str!r}: expected YYYY-MM-DD")
        return self.audit_dir / f"{day_str}.ndjson"

    def has_credential_issuance(self, issuance_id: str) -> bool:
        """Recognize an issued identity after its registry receipt was retired."""
        return self._has_retained_identity(EventKind.EXTERNAL_CREDENTIAL_MINTED, "credential_issuance_id", issuance_id)

    def has_agent_enrollment(self, enrollment_generation: str) -> bool:
        """Recognize a completed enrollment while its audit record is retained."""
        return self._has_retained_identity(EventKind.EXTERNAL_AGENT_ENROLLED, "enrollment_event_id", enrollment_generation)

    def _has_retained_identity(self, kind: str, field: str, value: str) -> bool:
        payload = {"kind": kind, field: value}
        with cross_process_lock(self.audit_dir / ".governed-audit-idempotency", strict=True):
            return _prior_day_identity_exists(self.audit_dir, None, payload, (field, value))

    @property
    def signing_enabled(self) -> bool:
        """Whether this writer's resolved runtime policy selects signing.

        This exposes the writer's actual resolved state instead of asking a
        caller to re-read configuration with subtly different precedence.
        It is deliberately read-only. If the optional signing dependency is
        unavailable outside a mandatory compliance floor, the existing legacy
        fallback changes this value to ``False`` when the first write attempts
        signer initialization.
        """
        return self._signing_enabled

    @property
    def live_expiry_signing_required(self) -> bool:
        """Signing policy to persist with an expiry, before any legacy fallback."""
        from ..compliance_profiles import FLOOR_AUDIT_LOG, requires_floor

        return self._signing_configured or requires_floor(FLOOR_AUDIT_LOG)

    def _ensure_dir(self) -> bool:
        try:
            ensure_private_directory(self.audit_dir)
            return True
        except OSError as e:
            log.warning("audit: cannot create dir %s: %s", self.audit_dir, e)
            return False

    def _rotate_if_needed(self) -> Path | None:
        day_str = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        if self._current_day == day_str and self._current_path is not None:
            try:
                # Do not silently recreate a deleted live log: that would
                # restart a signed chain at genesis after evidence vanished.
                ensure_private_file(self._current_path, 0o600)
            except OSError as e:
                log.warning("audit: live file is unavailable: %s", e)
                return None
            return self._current_path
        if not self._ensure_dir():
            return None
        path = self._path_for(day_str)
        try:
            _prepare_private_audit_file(path)
        except OSError as e:
            log.warning("audit: cannot create or protect %s: %s", path, e)
            return None
        self._current_path = path
        self._current_day = day_str
        if self._signing_enabled:
            # Rollover (or first write this process): any now-complete prior
            # day-files get a signed tip-ledger anchor so deleting a whole
            # day-file is detectable. Best-effort -- anchoring must never block
            # an audit write.
            try:
                from .signing import ensure_anchors, shared_keys_for
                # The shared folder is signed with the shared key, whatever
                # workspace the writing request has selected.
                with shared_keys_for(self.audit_dir):
                    ensure_anchors(self.audit_dir)
            # failure-policy: fail_soft_with_audit
            except Exception as e:  # pragma: no cover - defensive
                log.debug("audit: ensure_anchors failed: %s", e)
        return path

    def record(self, event: AuditEvent) -> bool:
        """Write one event. Returns True on success.

        String fields in the event payload are run through
        ``secret_detector.redact`` so API keys, OAuth tokens, JWTs, and
        ``.env`` fragments that leak via tool output never land on disk
        in plaintext. When anonymous mode is enabled, the already-secret-
        redacted payload is additionally passed through Second Shift's privacy
        anonymizer before it is serialized or signed. Redaction failure is
        non-fatal: the event still writes, but a warning logs.
        """
        if event.kind == EventKind.EXTERNAL_RUN_EXPIRY_RECORDED:
            if self.live_expiry_signing_required:
                return self.record_strict_signed(event)
        if event.kind == EventKind.EXTERNAL_RUN_START_ADMISSION_RECORDED:
            from ..compliance_profiles import FLOOR_AUDIT_LOG, requires_floor

            if self._signing_enabled or requires_floor(FLOOR_AUDIT_LOG):
                return self.record_strict_signed(event)
        if (self._signing_enabled and event.kind == EventKind.EXTERNAL_RUN_INGESTED
                and _LIVE_FINISH_EVENT_ID in event.payload):
            # An ordinary entry point cannot acknowledge an unverified row
            # once the active sink has selected signing for this finish.
            return self.record_strict_signed(event)
        with self._lock:
            path = self._rotate_if_needed()
            if path is None:
                return False
            try:
                payload = _redact_event(event.to_dict())
                identity = _audit_idempotency_identity(payload)
                if self._append_guarded(path, payload, identity):
                    return True
                # The day can end between picking its file and taking its
                # lock; the signer refuses a day the tip ledger has anchored.
                rolled = self._rotate_if_needed()
                if rolled is None or rolled == path:
                    return False
                return self._append_guarded(rolled, payload, identity)
            except (OSError, TypeError, ValueError, RuntimeError) as e:
                from .segments import SegmentReadError

                # An unreadable earlier day-file (scanned for the governed
                # identity) is a failed write, not an exception escaping the
                # documented True/False contract. Other RuntimeErrors (an
                # AuditRefused, for one) still propagate.
                if isinstance(e, RuntimeError) and not isinstance(e, SegmentReadError):
                    raise
                log.warning("audit: write failed: %s", e)
                return False

    def _append_guarded(
        self,
        path: Path,
        payload: dict[str, Any],
        identity: tuple[str, str] | None,
    ) -> bool:
        """Append to ``path`` unless an earlier day already holds the identity."""
        with _governed_identity_lock(self.audit_dir, identity):
            if identity is not None and _is_live_boundary_identity(identity):
                # Only the deliberately unsigned route reaches this branch.
                # A retained signed row still requires verified proof.
                if _strict_signed_identity_exists(self.audit_dir, payload, identity, require_signed=False):
                    return True
                return self._append_unsigned_live_boundary(path, payload)
            if identity is not None and _prior_day_identity_exists(
                self.audit_dir,
                path,
                payload,
                identity,
            ):
                return True
            return self._append_payload(path, payload, identity)

    def _strict_append(
        self, path: Path, signer: Any, payload: dict[str, Any], *, live_finish: bool,
    ) -> bool:
        """Verify ``path``'s chain and append under one strict rewrite lock.

        ``AuditSigner.write`` re-enters this path lock safely, then takes its
        append-handle lock; an erase/re-anchor/other cooperative whole-file
        rewriter therefore cannot replace the segment between verification
        and append. Identity handling is the caller's; passing it into
        AuditSigner would re-enter its legacy presence-only acknowledgement
        path without cryptographic verification.
        """
        from .signing import verify_chain

        with cross_process_lock(path, strict=True):
            if payload.get("kind") in _LIVE_BOUNDARY_EVENT_IDS:
                from .sealing import segment_text

                text = segment_text(path, fail_soft=False)
                if text and not text.endswith("\n"):
                    raise ValueError("live run destination ends with an incomplete audit row")
                breaks = verify_chain(path, segment=text, _reuse_live_finish_prefix=True)
            else:
                breaks = (
                    verify_chain(path, _reuse_live_finish_prefix=True)
                    if live_finish else verify_chain(path)
                )
            if breaks:
                first = breaks[0]
                raise ValueError(
                    "audit destination chain is not verifiable "
                    f"({first.reason})"
                )
            return signer.write(
                payload, idempotency_identity=None, refuse_anchored_day=True,
            ) is True

    def record_strict_signed(self, event: AuditEvent) -> bool:
        """Append ``event`` only through an initialized signed writer.

        Unlike :meth:`record`, this path never uses the legacy optional-crypto
        unsigned fallback. It preflights signer construction before checking or
        appending the governed identity, refuses an unsigned prior duplicate,
        and raises :class:`AuditWriteRefused` when signing is unavailable.
        ``True`` therefore means this logical event is present as a signed row;
        ``False`` means the signed append was not confirmed. A failure after
        bytes were written does not prove that the row is absent.
        """
        with self._lock:
            path = self._rotate_if_needed()
            if path is None:
                raise AuditWriteRefused(
                    "audit: strict signed writer could not open its audit segment"
                )
            try:
                payload = _redact_event(event.to_dict())
                identity = _audit_idempotency_identity(payload)
            except (TypeError, ValueError) as error:
                log.warning("audit: strict signed write validation failed: %s", error)
                return False

            if not self._signing_enabled:
                raise AuditWriteRefused(
                    "audit: strict signed write requested while signing is disabled"
                )
            try:
                signer = self._strict_signer_for(path, identity)
            except AuditRefused:
                raise
            # failure-policy: fail_closed
            except Exception as error:
                raise AuditWriteRefused(
                    "audit: strict signed writer could not initialize"
                ) from error
            if signer is None:
                raise AuditWriteRefused(
                    "audit: strict signed writer refused an unsigned fallback"
                )

            if not _is_exact_live_identity(identity):
                return self._write_strict_signed(path, signer, payload, identity, live_finish=False)

        # The chosen path, signer and redacted payload belong to this attempt.
        # Do not make unrelated audit work wait on this run's identity proof.
        return self._write_strict_signed(path, signer, payload, identity, live_finish=True)

    def _strict_append_or_replay(
        self, path: Path, signer: Any, payload: dict[str, Any], identity: tuple[str, str] | None,
        *, live_finish: bool,
    ) -> bool:
        """Confirm exact retained evidence, or append, under the identity guard."""
        if identity is not None and _strict_signed_identity_exists(self.audit_dir, payload, identity):
            return True
        return self._strict_append(path, signer, payload, live_finish=live_finish)

    def _write_strict_signed(
        self, path: Path, signer: Any, payload: dict[str, Any], identity: tuple[str, str] | None,
        *, live_finish: bool,
    ) -> bool:
        try:
            with _governed_identity_lock(self.audit_dir, identity):
                if self._strict_append_or_replay(path, signer, payload, identity, live_finish=live_finish):
                    return True
                if not live_finish:
                    # Other strict writes keep their existing sink/identity
                    # lock scope through the anchored-day retry.
                    rolled = self._rotate_if_needed()
                    if rolled is None or rolled == path:
                        return False
                    signer = self._signer_for(rolled)
                    return signer is not None and self._strict_append(rolled, signer, payload, live_finish=False)

            # Release the identity guard before taking the sink lock again.
            # Other writers acquire the sink lock first. The fresh guard below
            # must repeat exact replay proof because a retry could win the gap.
            with self._lock:
                rolled = self._rotate_if_needed()
                if rolled is None or rolled == path:
                    return False
                signer = self._strict_signer_for(rolled, identity)
                if signer is None:
                    return False
            with _governed_identity_lock(self.audit_dir, identity):
                return self._strict_append_or_replay(rolled, signer, payload, identity, live_finish=True)
        except AuditRefused:
            raise
        except (OSError, TypeError, ValueError) as error:
            log.warning("audit: strict signed write failed: %s", error)
            return False

    def _append_payload(
        self,
        path: Path,
        payload: dict[str, Any],
        identity: tuple[str, str] | None,
    ) -> bool:
        """Append under the optional cross-day identity guard held by caller."""
        signer = self._signer_for(path)
        if signer is not None:
            # Sign the already-redacted payload so secrets never enter the
            # signed bytes either.
            return bool(
                signer.write(
                    payload, idempotency_identity=identity, refuse_anchored_day=True,
                )
            )
        line = json.dumps(payload, default=str) + "\n"
        # Sidecar lock FIRST, exactly as AuditSigner.write does. Whole-file
        # rewriters publish a new inode via os.replace, so an advisory lock on
        # an already-open handle alone cannot serialize against them.
        live_finish = _is_live_finish_identity(identity)
        with cross_process_lock(path, strict=live_finish), open(
            path,
            "a+",
            encoding="utf-8",
        ) as fileobj:
            with _file_append_lock(fileobj):
                if identity is not None and _locked_event_identity_exists(
                    fileobj,
                    payload,
                    identity,
                ):
                    if live_finish:
                        os.fsync(fileobj.fileno())
                    return True
                fileobj.seek(0, os.SEEK_END)
                fileobj.write(line)
                fileobj.flush()
                os.fsync(fileobj.fileno())
        return True

    def _append_unsigned_live_boundary(self, path: Path, payload: dict[str, Any]) -> bool:
        """Append only to the current, deliberately unsigned, existing day file."""
        from .signing import _today_utc

        with cross_process_lock(path, strict=True):
            if path.stem != _today_utc():
                return False  # Caller selects a fresh day after releasing the identity guard.
            ensure_private_file(path, 0o600)
            with open(path, "r+", encoding="utf-8", newline="") as fileobj, _file_append_lock(fileobj):
                # A deployment changing its signing policy must not append an
                # unsigned live evidence to a day containing signed evidence.
                for line in fileobj:
                    if not line.endswith("\n"):
                        return False  # Do not append onto a torn line.
                    if line.strip():
                        row = json.loads(line)
                        if not isinstance(row, dict) or _has_chain_fields(row):
                            return False
                fileobj.seek(0, os.SEEK_END)
                fileobj.write(json.dumps(payload, default=str) + "\n")
                fileobj.flush()
                os.fsync(fileobj.fileno())
        return True

    def _strict_signer_for(self, path: Path, identity: tuple[str, str] | None) -> Any:
        # Expiry must not turn a transient signing dependency failure into an
        # unsigned configuration for the next attempt (or unrelated writes).
        if identity is not None and identity[0] == _LIVE_EXPIRY_EVENT_ID:
            return self._signer_for(path, allow_unsigned_fallback=False)
        return self._signer_for(path)

    def _signer_for(self, path: Path, *, allow_unsigned_fallback: bool = True) -> Any:
        """Lazily build (and rotate with the day file) the AuditSigner.

        Falls back to unsigned only when the optional crypto dependency is
        missing and no compliance floor mandates signing. Corrupt keys,
        malformed tails, and custody/locking failures always fail closed.
        """
        if not self._signing_enabled:
            return None
        if self._signer is None or self._signer_path != path:
            try:
                from .signing import AuditSigner, shared_keys_for

                with shared_keys_for(self.audit_dir):
                    self._signer = AuditSigner(path)
                self._signer_path = path
            # failure-policy: fail_soft_with_audit
            except Exception as e:
                from .signing import OffHostSigningRequiredError

                # An explicit off-host custody requirement is already a strict
                # policy error with a precise operator-facing message. Preserve
                # it rather than hiding it inside the generic compliance error.
                if isinstance(e, OffHostSigningRequiredError):
                    raise

                # A compliance floor (e.g. HIPAA) mandates a functioning signed,
                # tamper-evident writer -- not merely an installed cryptography
                # package. A corrupt/unreadable key, invalid key material, or any
                # other signer-initialization failure is just as unsafe as a
                # missing dependency. Refuse every such downgrade instead of
                # disabling signing and appending plaintext.
                try:
                    from ..compliance_profiles import FLOOR_AUDIT_LOG, requires_floor
                    floored = requires_floor(FLOOR_AUDIT_LOG)
                # failure-policy: best_effort
                except Exception:  # pragma: no cover - floor lookup never blocks
                    floored = False
                if floored:
                    if isinstance(e, ImportError):
                        detail = (
                            "the 'cryptography' extra is not installed. Run: "
                            "python -m pip install -e "
                            "'./packages/maverick-core[audit-signing]'"
                        )
                    else:
                        detail = f"the audit signer could not initialize ({type(e).__name__})"
                    raise AuditWriteRefused(
                        "audit: an active compliance profile requires signed, "
                        f"tamper-evident audit logs, but {detail} -- refusing to "
                        "write UNSIGNED."
                    ) from e

                # Outside a mandatory floor, retain only the documented
                # optional-dependency fallback. Integrity/custody failures are
                # not availability choices and must never downgrade the stream.
                if isinstance(e, ImportError):
                    if not allow_unsigned_fallback:
                        raise AuditWriteRefused("audit: required signing support is unavailable") from e
                    log.error(
                        "audit: signing enabled but 'cryptography' not installed; "
                        "writing UNSIGNED. Run: python -m pip install -e "
                        "'./packages/maverick-core[audit-signing]'"
                    )
                    self._signing_enabled = False
                    return None
                raise OSError(
                    "audit signer could not initialize; refusing unsigned downgrade"
                ) from e
        return self._signer

    def reset_signer_for_dir(self, audit_dir: Path) -> None:
        """Drop the cached signer if it targets ``audit_dir``.

        An erase re-anchors the day file on disk, but the live signer still
        holds the pre-erase ``_last_hash`` in memory, so the next in-process
        ``record()`` would chain onto a hash no longer in the file ->
        immediate ``chain_mismatch``. Clearing the cached signer forces the
        next write to rebuild it and re-read the new chain tail via
        ``_resume_last_hash``. No-op if this log writes elsewhere.
        """
        try:
            same = self.audit_dir.resolve() == audit_dir.resolve()
        except OSError:
            same = self.audit_dir == audit_dir
        if not same:
            return
        with self._lock:
            self._signer = None
            self._signer_path = None

    def reanchor_after_erase(self) -> int:
        """Drop the cached signer after a GDPR erase. Rewrites nothing.

        The erase helpers re-sign and re-anchor each day-file they change, and
        only those. This hook used to offer every file in the audit folder to
        ``reanchor_file`` as well; after a signing-key rotation that re-signed
        every earlier day and the tip ledger under the new key without
        anchoring them again, so their anchors and checkpoints stopped
        matching. It now only forgets the in-memory chain head, so the next
        write re-reads the tail an erase may have rewritten. Returns 0.
        """
        with self._lock:
            self._signer = None
            self._signer_path = None
        return 0

    def tail(self, n: int = 50, day: str | None = None, *, report=None) -> list[dict[str, Any]]:
        """Return the last ``n`` events from ``day`` (default today)."""
        if day is None:
            day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        path = self._path_for(day)
        from .reader import tail_events
        return tail_events(path, n, report=report)

    def grep(self, pattern: str, day: str | None = None) -> list[dict[str, Any]]:
        """Crude regex grep over the day's events."""
        import re

        try:
            rx = re.compile(pattern)
        except re.error as e:
            raise ValueError(f"invalid regex pattern {pattern!r}: {e}") from e
        if day is None:
            day = datetime.now(timezone.utc).strftime("%Y-%m-%d")
        path = self._path_for(day)
        if not path.exists():
            return []
        from .segments import ReadReport, SegmentSnapshot
        out: list[dict[str, Any]] = []
        try:
            with SegmentSnapshot(path, ReadReport()) as snapshot:
                for line in snapshot.lines():
                    if rx.search(line):
                        try:
                            event = json.loads(line)
                            if isinstance(event, dict):
                                out.append(event)
                        except (json.JSONDecodeError, RecursionError):
                            continue
        except (OSError, ValueError, RuntimeError) as error:
            log.warning("audit grep incomplete: %s (%s)", path.name, type(error).__name__)
        return out


def _redact_event(payload: dict[str, Any]) -> dict[str, Any]:
    """Walk an audit event dict and redact secrets plus anonymous-mode PII.

    Lazy-imports the detectors so the audit module stays usable in
    environments where optional safety/privacy modules were stripped or
    vendored. Returns a new dict; never mutates the input.
    """
    try:
        from ..safety.secret_detector import redact
    # failure-policy: best_effort
    except Exception:
        redact = None

    def _walk(v: Any, depth: int = 0) -> Any:
        # Depth cap: the payload carries arbitrary **kwargs (tool args/results)
        # that can be model/tool-controlled and deeply nested; without a guard a
        # deep value raises RecursionError inside the audit-write path.
        if depth > 64:
            # Past the recursion guard, do NOT str() the value: str(dict)/str(list)
            # dumps nested secrets in cleartext, and returning a bare string would
            # skip redaction (secrets would leak at depth > 64).
            # Scalars are safe as-is; a leaf string is still redacted; any deeper
            # container collapses to an opaque marker.
            if isinstance(v, (int, float, bool, type(None))):
                return v
            if isinstance(v, str):
                return v if redact is None else redact(v)[0]
            return "[truncated: nesting depth > 64]"
        if isinstance(v, str):
            if redact is None:
                return v
            redacted, _ = redact(v)
            return redacted
        if isinstance(v, dict):
            # Keys are written too: a secret used as a key must not survive.
            return {
                (_walk(k, depth + 1) if isinstance(k, str) else k): _walk(vv, depth + 1)
                for k, vv in v.items()
            }
        if isinstance(v, (list, tuple, set, frozenset)):
            # json.dumps writes tuples as lists (and default=str stringifies
            # sets), so walk every sequence rather than letting it pass raw.
            return [_walk(vv, depth + 1) for vv in v]
        return v

    redacted_payload = _walk(payload)
    try:
        from ..privacy import anon_enabled, anonymize_dict
        anon = anon_enabled()
    # failure-policy: best_effort
    except Exception:
        return redacted_payload
    if not anon:
        return redacted_payload
    # The row is written as JSON anyway; normalise to that form first so a
    # non-string dict key (which JSON writes as a string) does not trip the
    # anonymiser and drop an otherwise valid row.
    normalised = json.loads(json.dumps(redacted_payload, default=str))
    try:
        return anonymize_dict(normalised)
    # failure-policy: fail_closed
    except Exception as e:
        # Anonymous mode is on: writing the identifiable payload would be the
        # leak the mode exists to prevent. Fail the write instead.
        raise ValueError(f"audit: anonymisation failed ({type(e).__name__})") from e


_default: AuditLog | None = None
_defaults: dict[Path, AuditLog] = {}
_default_lock = threading.Lock()


def default_audit_log() -> AuditLog:
    """Return the default audit log for the active tenant context.

    ``AuditLog`` resolves its output directory at construction time, so the
    module-level shortcut must not share one tenant-dependent instance across
    all callers in a long-lived process. Cache one default writer per resolved
    audit directory instead: the no-tenant path keeps the legacy singleton
    semantics, while tenant-scoped calls get an independent writer and chain.
    """
    global _default

    audit_dir = data_dir("audit")
    shared_audit_dir = data_dir("audit", tenant=None)
    with _default_lock:
        if audit_dir == shared_audit_dir:
            # No active tenant: keep the legacy singleton semantics so callers
            # that ASSIGN ``writer._default`` (the dashboard grep endpoint, the
            # audit tests) keep overriding the writer that ``record()`` uses.
            # Reading the new per-dir cache here would ignore that override and
            # silently build a fresh empty writer at the real home dir.
            if _default is None:
                _default = AuditLog(audit_dir)
            _defaults[audit_dir] = _default
            return _default
        log_obj = _defaults.get(audit_dir)
        if log_obj is None:
            log_obj = AuditLog(audit_dir)
            _defaults[audit_dir] = log_obj
        return log_obj


def global_audit_log() -> AuditLog:
    """Return the deployment-global writer regardless of tenant context.

    Repo-wide control-plane changes must not land in a tenant-scoped chain that
    can later be erased with that tenant. This intentionally shares the legacy
    no-tenant singleton so signing, tests and verification use one chain.
    """
    global _default

    audit_dir = data_dir("audit", tenant=None)
    with _default_lock:
        if _default is None:
            _default = AuditLog(audit_dir)
        _defaults[audit_dir] = _default
        return _default


def record(
    kind: str,
    *,
    agent: str = "system",
    goal_id: int | None = None,
    _require_signed: bool = False,
    **payload: Any,
) -> bool:
    """Module-level shortcut for the default audit log.

    When ``goal_id`` is not given, falls back to the goal bound by the run loop
    (:func:`set_goal_context`) so consent/approval and other deep events still
    attribute to the active run. Expiry evidence always requires an explicit
    ``goal_id`` from its saved intent, never the caller's current run.

    ``_require_signed=True`` requires the same tenant-selected writer to use
    its strict signed path. It does not enable disabled signing or change the
    policy for ordinary callers. This reserved boolean option is not payload.
    """
    if type(_require_signed) is not bool:
        raise TypeError("_require_signed must be a bool")
    if goal_id is None and kind != EventKind.EXTERNAL_RUN_EXPIRY_RECORDED:
        goal_id = _current_goal.get()
    event = AuditEvent(
        ts=time.time(),
        kind=kind,
        agent=agent,
        goal_id=goal_id,
        payload=payload,
    )
    sink = default_audit_log()
    return sink.record_strict_signed(event) if _require_signed else sink.record(event)


def record_global(
    kind: str,
    *,
    agent: str = "system",
    goal_id: int | None = None,
    **payload: Any,
) -> bool:
    """Record a deployment-global control event outside tenant routing."""
    event = AuditEvent(
        ts=time.time(),
        kind=kind,
        agent=agent,
        goal_id=goal_id,
        payload=payload,
    )
    return global_audit_log().record(event)


def audit_event(kind: str, *, agent: str = "system", goal_id: int | None = None,
                _global: bool = False, **payload: Any) -> bool:
    """Record an event with the refusal contract applied for you.

    Prefer this over calling :func:`record` inside your own ``try``. A census of
    this repo found ~93 non-test ``record()`` call sites, 42 of them wrapped in
    a bare ``except Exception: pass``, and exactly ONE that re-raised a refusal.
    A contract honoured at one site in ninety-three is not a contract, it is a
    coincidence -- so the safe behaviour belongs in one function rather than in
    ninety-three reviewers' memories.

    Semantics:

    * :class:`~maverick.audit.errors.AuditRefused` propagates. The audit
      subsystem declined to write because writing would have broken a guarantee
      the deployment asserts; the caller must not proceed with the action.
    * Any other failure is swallowed and logged **with a traceback**, because a
      broken log must not crash a running agent -- but a permanently broken
      audit path must not look identical to a healthy one either. That is what
      a bare ``pass`` did, and it is why nobody noticed.

    Returns True when the row was written, False when the write failed and was
    swallowed. A caller that wants the old fire-and-forget behaviour should say
    so explicitly rather than by omission.
    """
    # Resolve through the package namespace at call time, not this module's
    # globals. `maverick.audit.record` is the documented entry point and is what
    # the repo's tests monkeypatch; binding writer.record here would silently
    # bypass every one of those patches while still looking correct.
    from . import record as _record
    from . import record_global as _record_global

    fn = _record_global if _global else _record
    try:
        return bool(fn(kind, agent=agent, goal_id=goal_id, **payload))
    except AuditRefused:
        raise
    # A broken audit path must not crash a run, but it must not be invisible
    # either; the refusal above is the case that stops the caller.
    # failure-policy: fail_soft_with_audit
    except Exception:
        log.warning("audit: write failed for kind=%r (agent=%r)", kind, agent,
                    exc_info=True)
        return False


__all__ = [
    "AuditLog",
    "AuditRefused",
    "AuditWriteRefused",
    "audit_event",
    "default_audit_log",
    "record",
    "EventKind",
]
