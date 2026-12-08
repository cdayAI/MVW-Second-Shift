"""Single source of truth for reading the tamper-evident audit NDJSON log.

Provides bounded, read-only helpers (:func:`tail_events`,
:func:`read_exact_event`) over day-named audit segment files excluded from the
cross-file ``anchors.ndjson`` tip ledger by :func:`maverick.audit.signing.day_files`.
Transparently reads plaintext or authenticated sealed segments and records
malformed/unreadable input in a separate :class:`~maverick.audit.segments.ReadReport`.

Read-only: nothing here ever mutates the log or touches the signing chain.
"""
from __future__ import annotations

import json
import logging
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any

from .segments import ReadReport, SegmentReadError, SegmentSnapshot

log = logging.getLogger(__name__)

__all__ = [
    "read_exact_event",
]

_EXACT_EVENT_MAX_ROWS = 10_000
_EXACT_EVENT_MAX_BYTES = 16 * 1024 * 1024


def tail_events(path: Path, n: int, *, report: ReadReport | None = None,
                exact_candidate: Callable[[dict[str, Any]], bool] | None = None) -> list[dict[str, Any]]:
    """Read a bounded suffix; no claim about unread prefixes or chain proofs."""
    from ..crypto_at_rest import EncryptionUnavailable
    from ..sealed_stream import SealedStreamError

    report = report if report is not None else ReadReport()
    report.scope = "requested_tail"
    out = []
    try:
        if not path.exists():
            return out
        report.segments += 1
        with SegmentSnapshot(path, report) as snapshot:
            for line in snapshot.tail_lines(n):
                if not line.strip():
                    continue
                try:
                    event = json.loads(line)
                    if not isinstance(event, dict):
                        raise ValueError("non-object audit row")
                    if exact_candidate is not None and exact_candidate(event):
                        event = json.loads(line, object_pairs_hook=_unique_row_object)
                except (ValueError, RecursionError, SegmentReadError):
                    report.problem(path, "invalid_json_object")
                    continue
                out.append(event)
                report.events += 1
        if not report.failures:
            report.completed_segments += 1
    except (OSError, UnicodeError, EncryptionUnavailable, SealedStreamError, SegmentReadError) as error:
        report.problem(path, type(error).__name__)
        log.warning("audit tail incomplete: %s (%s)", path.name, type(error).__name__)
    finally:
        report.finished = True
    return out


def _unique_row_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    value = dict(pairs)
    if len(value) != len(pairs):
        raise SegmentReadError("audit row contains duplicate fields")
    return value


def _verify_exact_snapshot(path: Path, lines: Iterator[str]) -> str:
    from .signing import verify_chain

    try:
        breaks = verify_chain(path, lines=lines, max_breaks=1)
    except Exception:  # noqa: BLE001 - unavailable verifier cannot prove any event
        return "unreadable"
    if not breaks:
        return "intact"
    if breaks[0].reason in {"unsigned", "no_pubkey", "no_crypto", "missing_file", "unreadable_segment"}:
        return "unreadable"
    return "broken"


def read_exact_event(path: Path, row_hash: str, *, verify: bool = False) -> tuple[dict[str, Any] | None, str]:
    """Find a unique canonical event in one day, optionally checking that day's signatures.

    Normal lookups read the bounded tail used by the Audit page. A miss is
    definitive only if that tail covers the whole day. Verification needs the
    whole day within its bounds and makes no claim about checkpoints or history.
    """
    from ..crypto_at_rest import EncryptionUnavailable
    from ..sealed_stream import SealedStreamError
    from .events import is_valid_day
    from .signing import _HASH_RE, canonical_row_hash

    if path.suffix != ".ndjson" or not is_valid_day(path.stem) or not isinstance(row_hash, str) or not _HASH_RE.fullmatch(row_hash):
        return None, "unreadable"

    event = None
    matches = 0
    scan_finished = False

    def observed_lines(lines: Iterable[str]) -> Iterator[str]:
        nonlocal event, matches, scan_finished
        # The snapshot supplies UTF-8 strings. Keep the duplicate-field check
        # on every object, sharing only the decoder for this exact read.
        decode = json.JSONDecoder(object_pairs_hook=_unique_row_object).decode
        for number, line in enumerate(lines, 1):
            if number > _EXACT_EVENT_MAX_ROWS:
                raise SegmentReadError("audit day exceeds its read row bound")
            if line.strip():
                row = decode(line)
                if not isinstance(row, dict):
                    raise SegmentReadError("audit row is not a JSON object")
                if row.get("hash") == row_hash:
                    matches += 1
                    event = row
            yield line
        scan_finished = True

    try:
        try:
            path.lstat()
        except FileNotFoundError:
            return None, "missing"
        report = ReadReport()
        with SegmentSnapshot(path, report, legacy_max_bytes=_EXACT_EVENT_MAX_BYTES) as snapshot:
            if verify and snapshot.size > _EXACT_EVENT_MAX_BYTES:
                return None, "unreadable"
            source = snapshot.lines() if verify else snapshot.tail_lines(_EXACT_EVENT_MAX_ROWS)
            lines = observed_lines(source)
            verdict = _verify_exact_snapshot(path, lines) if verify else "not_checked"
            # The verifier may stop at its first break. A complete selection
            # still needs every remaining row and the snapshot's final check.
            for _ in lines:
                pass
            if not verify and (snapshot.frames is not None or snapshot.legacy is not None):
                snapshot.validate()  # sealed days are immutable, unlike the live plaintext tail
            if report.failures or not scan_finished:
                return None, "unreadable"
            if event is None:
                return None, "missing" if verify or snapshot.tail_covers_segment else "unreadable"
            if matches != 1 or canonical_row_hash(event) != row_hash:
                return None, "broken"
        return event, verdict
    except (OSError, ValueError, RecursionError, EncryptionUnavailable, SealedStreamError, SegmentReadError):
        return None, "unreadable"
