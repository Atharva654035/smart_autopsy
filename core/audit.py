"""Persistent, structured audit log of every investigation.

Extends the normal logging: each event is appended to one JSON Lines file and
also sent to the ordinary terminal log.  The application only ever appends to
the file.  It has no function that edits or removes entries.

This is not tamper-proof: anyone who can write to the file can change it.
Entries are numbered per investigation, so a missing number is reported.
"""

from __future__ import annotations

import json
import logging
import os
import secrets
import threading
from collections import Counter
from dataclasses import dataclass
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

from .ownership import hand_over, invoking_user, make_export_dir

log = logging.getLogger("smart_autopsy.audit")

SUCCESS, FAILURE, WARNING, CANCELLED = "SUCCESS", "FAILURE", "WARNING", "CANCELLED"
RESULTS = (SUCCESS, FAILURE, WARNING, CANCELLED)

INVESTIGATION_STARTED = "INVESTIGATION_STARTED"
INVESTIGATION_ENDED = "INVESTIGATION_ENDED"
SOURCE_SELECTED = "SOURCE_SELECTED"
SAFETY_CHECK = "SAFETY_CHECK"
SCAN_STARTED = "SCAN_STARTED"
SCAN_COMPLETED = "SCAN_COMPLETED"
SCAN_CANCELLED = "SCAN_CANCELLED"
SCAN_FAILED = "SCAN_FAILED"
READ_ERRORS = "READ_ERRORS"
FILE_RECOVERED = "FILE_RECOVERED"
HASHES_CALCULATED = "HASHES_CALCULATED"
FILES_EXPORTED = "FILES_EXPORTED"
DIAGNOSTICS_RUN = "DIAGNOSTICS_RUN"
REPORT_GENERATED = "REPORT_GENERATED"
ML_STATUS = "ML_STATUS"                      # enabled or disabled for a scan
ML_MODEL = "ML_MODEL"
ML_CLASSIFICATION = "ML_CLASSIFICATION"
ML_RECONSTRUCTION = "ML_RECONSTRUCTION"
ML_EXPORT = "ML_EXPORT"
ML_ANALYSIS_ENDED = "ML_ANALYSIS_ENDED"

_LEVELS = {FAILURE: logging.ERROR, WARNING: logging.WARNING}
_PER_FILE = (FILE_RECOVERED, HASHES_CALCULATED)


@dataclass(frozen=True)
class AuditHistory:
    """Entries in the order they were written, plus what could not be read."""

    entries: Tuple[Dict[str, Any], ...] = ()
    missing_entries: int = 0     # gaps in this investigation's numbering
    unreadable_lines: int = 0    # damaged lines anywhere in the log file


def new_investigation_id() -> str:
    return f"INV-{datetime.now():%Y%m%d-%H%M%S}-{secrets.token_hex(3).upper()}"


def default_audit_path() -> str:
    """Return the log location in the real user's home, even under sudo."""
    user = invoking_user()
    home = user[2] if user else os.path.expanduser("~")
    return os.path.join(home, ".local", "share", "smart_autopsy", "audit_log.jsonl")


def _valid(entry: Any) -> bool:
    return (
        isinstance(entry, dict)
        and all(isinstance(entry.get(key), str) for key in (
            "timestamp", "investigation_id", "event", "result", "description"))
        and isinstance(entry.get("sequence"), int)
        and isinstance(entry.get("details"), dict)
    )


def _process_running(pid: Any) -> bool:
    """Whether another live process has this id (Linux; False elsewhere)."""
    return isinstance(pid, int) and pid != os.getpid() and os.path.exists(f"/proc/{pid}")


class AuditLog:
    """Append-only event log.  Safe to use from several threads."""

    def __init__(self, path: Optional[str] = None) -> None:
        self.path = path or default_audit_path()
        self.last_error: Optional[str] = None   # why the latest failed write failed
        self._lock = threading.Lock()
        self._sequence: Dict[str, int] = {}
        self._checked_tail = False
        self._fd: Optional[int] = None   # open only during a run of per-file events

    # ── Writing ───────────────────────────────────────────────────────────

    def begin(self, description: str, **details: Any) -> str:
        """Start a new investigation and return its ID."""
        investigation_id = new_investigation_id()
        self.record(investigation_id, INVESTIGATION_STARTED, SUCCESS, description,
                    process_id=os.getpid(), **details)
        return investigation_id

    def record(
        self, investigation_id: str, event: str, result: str, description: str, **details: Any
    ) -> bool:
        """Append one event.  Returns False, and never raises, if it was not saved.

        A failed write must not stop a scan.  It is logged, kept in
        ``last_error``, and leaves a visible gap in the numbering.
        """
        if result not in RESULTS:
            raise ValueError(f"Unknown audit result: {result}")
        level = logging.DEBUG if event in _PER_FILE else _LEVELS.get(result, logging.INFO)
        log.log(level, "[%s] %s %s: %s", investigation_id, event, result,
                " ".join(description.split()))

        with self._lock:
            try:
                if investigation_id not in self._sequence:
                    self._sequence[investigation_id] = max(
                        (entry["sequence"] for entry in self._read()[0]
                         if entry["investigation_id"] == investigation_id), default=0)
                self._sequence[investigation_id] += 1
                line = json.dumps({
                    "timestamp": datetime.now().astimezone().isoformat(timespec="milliseconds"),
                    "investigation_id": investigation_id,
                    "sequence": self._sequence[investigation_id],
                    "event": event,
                    "result": result,
                    "description": description,
                    "details": details,
                }, default=str)
                # Per-file events are frequent, so only the others force a disk sync.
                self._append(line.encode("ascii") + b"\n", sync=event not in _PER_FILE)
                return True
            except (OSError, ValueError) as exc:
                self.last_error = str(exc)
                log.error("Audit entry was NOT saved to %s: %s", self.path, exc)
                return False

    def _open(self) -> int:
        """Return a descriptor for the log file, reusing one that is still valid."""
        if self._fd is not None:
            try:
                if os.path.samestat(os.fstat(self._fd), os.stat(self.path)):
                    return self._fd
            except OSError:
                pass
            self._close()   # the file was moved or deleted meanwhile
        owner = invoking_user()
        folder = os.path.dirname(self.path)
        if not os.path.isdir(folder):
            make_export_dir(folder, owner)
        self._fd = os.open(
            self.path,
            os.O_RDWR | os.O_CREAT | os.O_APPEND
            | getattr(os, "O_BINARY", 0) | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        if os.fstat(self._fd).st_size == 0:
            hand_over(self._fd, owner)
        return self._fd

    def _close(self) -> None:
        if self._fd is not None:
            fd, self._fd = self._fd, None
            os.close(fd)

    def _append(self, data: bytes, sync: bool) -> None:
        done = False
        try:
            fd = self._open()
            if os.fstat(fd).st_size and not self._checked_tail:
                # A crash may have cut off the last line.  Do not join onto it.
                os.lseek(fd, -1, os.SEEK_END)
                if os.read(fd, 1) != b"\n":
                    data = b"\n" + data
            written = os.write(fd, data)
            self._checked_tail = written == len(data)
            if not self._checked_tail:
                raise OSError("the entry was only partly written (is the disk full?)")
            if sync:
                os.fsync(fd)
            done = True
        finally:
            if sync or not done:
                self._close()

    def close_interrupted(self) -> List[str]:
        """Close investigations left open by a crash or power loss.

        Returns the IDs whose scan was still running.  Investigations of
        another running copy of the application are left alone.
        """
        try:
            entries, _ = self._read()
        except OSError as exc:
            self.last_error = str(exc)
            return []
        events: Dict[str, set] = {}
        process: Dict[str, Any] = {}
        for entry in entries:
            key = entry["investigation_id"]
            events.setdefault(key, set()).add(entry["event"])
            if entry["event"] == INVESTIGATION_STARTED:
                process[key] = entry["details"].get("process_id")

        interrupted = []
        for key, seen in events.items():
            if INVESTIGATION_ENDED in seen or _process_running(process.get(key)):
                continue
            result = WARNING
            if SCAN_STARTED in seen and not seen & {SCAN_COMPLETED, SCAN_CANCELLED, SCAN_FAILED}:
                result = FAILURE
                interrupted.append(key)
                self.record(key, SCAN_FAILED, FAILURE,
                            "The application stopped unexpectedly during this scan. "
                            "Detected at the next start.", reason="unexpected_termination")
            self.record(key, INVESTIGATION_ENDED, result,
                        "Closed at the next start: the application did not exit normally.")
        return interrupted

    # ── Reading ───────────────────────────────────────────────────────────

    def _read(self) -> Tuple[List[Dict[str, Any]], int]:
        """Return (valid entries in file order, number of unreadable lines)."""
        entries, unreadable = [], 0
        try:
            with open(self.path, "rb") as handle:
                for line in handle:
                    if not line.strip():
                        continue
                    try:
                        entry = json.loads(line)
                    except (ValueError, RecursionError):
                        entry = None
                    if _valid(entry):
                        entries.append(entry)
                    else:
                        unreadable += 1
        except FileNotFoundError:
            pass
        return entries, unreadable

    def history(self, investigation_id: str) -> AuditHistory:
        """Return one investigation's events.  Raises OSError if unreadable."""
        entries, unreadable = self._read()
        own = tuple(e for e in entries if e["investigation_id"] == investigation_id)
        numbers = {entry["sequence"] for entry in own}
        expected = max(max(numbers, default=0), self._sequence.get(investigation_id, 0))
        return AuditHistory(own, expected - len(numbers), unreadable)

    def investigations(self) -> Tuple[List[Dict[str, Any]], int]:
        """Return (one summary per investigation, newest first; unreadable lines)."""
        entries, unreadable = self._read()
        found: Dict[str, Dict[str, Any]] = {}
        for entry in entries:
            item = found.setdefault(entry["investigation_id"], {
                "investigation_id": entry["investigation_id"],
                "started_at": entry["timestamp"], "source": None,
                "events": 0, "results": Counter(),
            })
            item["events"] += 1
            item["results"][entry["result"]] += 1
            if entry["event"] == SOURCE_SELECTED:
                item["source"] = entry["details"].get("path")
        return list(reversed(list(found.values()))), unreadable
