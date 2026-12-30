"""Background fragment analysis for one scan.

The scan thread only copies blocks into the workspace.  A single worker thread
loads the model, classifies the blocks, and reassembles files once the scan has
ended.  The evidence is read once, by the scanner.  Whatever goes wrong here is
reported and never stops or changes the conventional scan.
"""

from __future__ import annotations

import csv
import hashlib
import io
import logging
import os
import sys
import threading
import time
from typing import Any, Callable, Dict, Generator, List, Optional, Sequence, Tuple

from .. import audit
from ..carver import CarvedFile
from ..ownership import hand_over, invoking_user
from ..report import ScanRecord, _check_destination
from ..safety import assess_source_output
from ..scanner import DriveScanner
from .fifty_adapter import DEFAULT_MODEL, MODELS, FiftyClassifier, MLUnavailable
from .fragment_classifier import (
    CANDIDATE_SCORE, candidate_runs, candidate_type, classify, compatible_slots, count_types,
    evidence,
)
from .fragment_store import CLASSIFIED, FragmentStore
from .reconstruction import (
    INCONCLUSIVE, SUPPORTED_TYPES, VALIDATED, Attempt, Cancelled, Reconstructor,
)

log = logging.getLogger("smart_autopsy.ml")

# States shown to the user.
WAITING, LOADING, CLASSIFYING, RECONSTRUCTING = "waiting", "loading", "classifying", "reconstructing"
COMPLETED, CANCELLED, UNAVAILABLE, FAILED = "completed", "cancelled", "unavailable", "failed"

WORKSPACE_ENV = "SMART_AUTOPSY_ML_WORKSPACE_MIB"
DEFAULT_WORKSPACE_MIB = 1024
RESERVE_BYTES = 2 * 1024 * 1024 * 1024   # always left free for recovered files
BATCH_BYTES = 128 * 1024
MAX_FAILED_BATCHES = 3        # in a row
MAX_LISTED_RUNS = 500         # shown and reported; the CSV file has every block
MAX_LISTED_ATTEMPTS = 200     # inconclusive attempts listed one by one
_CHECKED_TYPES = ("PNG", "ZIP", "DOCX")   # carver verifies their contents by checksum

EventCallback = Callable[..., None]


def workspace_limit() -> int:
    """Return the workspace size limit in bytes."""
    value = os.environ.get(WORKSPACE_ENV, "")
    mib = int(value) if value.isdigit() and int(value) > 0 else DEFAULT_WORKSPACE_MIB
    return mib * 1024 * 1024


class FragmentAnalysis:
    """Runs the fragment analysis of one scan.

    Call ``start()`` before the scan, read the source through ``scanner()``,
    report recovered files with ``file_recovered()``, then call
    ``scan_finished()``.  ``cancel()`` and ``progress()`` are safe from any
    thread.  Callbacks run in the worker thread.
    """

    def __init__(
        self, source: str, output_dir: str, file_types: Sequence[str],
        investigation_id: Optional[str] = None, device: Optional[Dict[str, object]] = None,
        model: str = DEFAULT_MODEL, on_event: Optional[EventCallback] = None,
        on_finished: Optional[Callable[[Dict[str, Any]], None]] = None,
        load_model: Callable[[str], Any] = FiftyClassifier.load,
        max_bytes: Optional[int] = None, reserve_bytes: int = RESERVE_BYTES,
    ) -> None:
        self.source = source
        self.output_dir = output_dir
        self.file_types = tuple(file_types)
        self.investigation_id = investigation_id
        self._device = device
        self._spec = MODELS[model]
        self._on_event = on_event or (lambda *_, **__: None)
        self._on_finished = on_finished or (lambda _: None)
        self._load_model = load_model
        self._max_bytes = max_bytes or workspace_limit()
        self._reserve_bytes = reserve_bytes

        self._cancel = threading.Event()
        self._changed = threading.Condition()
        self._input_done = False
        self._accepting = True
        self._feed_error: Optional[str] = None
        self._store: Optional[FragmentStore] = None
        self._recovered: List[CarvedFile] = []

        self.state = WAITING
        self.message = ""
        self._labels: Tuple[str, ...] = ()
        self._identity: Optional[Dict[str, Any]] = None
        self._analyzed = self._failed_blocks = self._candidates = 0
        self._attempts_total: Optional[int] = None
        self._attempts = self._contiguous = self._inconclusive = 0
        self._files: List[Dict[str, Any]] = []
        self._failures: List[Dict[str, Any]] = []
        self._export_errors: List[str] = []
        self._duration = 0.0
        self.summary: Optional[Dict[str, Any]] = None
        self._thread = threading.Thread(target=self._run, name="ml-analysis", daemon=True)

    # ── Control (any thread) ──────────────────────────────────────────────

    def start(self) -> None:
        self._thread.start()

    @property
    def running(self) -> bool:
        return self._thread.is_alive()

    def join(self, timeout: Optional[float] = None) -> None:
        self._thread.join(timeout)

    def cancel(self) -> None:
        """Stop as soon as the current small step is done."""
        self._cancel.set()
        with self._changed:
            self._changed.notify_all()

    def progress(self) -> Dict[str, Any]:
        """Return current counts.  Totals are only what is known so far."""
        store = self._store
        return {
            "state": self.state, "message": self.message,
            "blocks_analyzed": self._analyzed, "candidates": self._candidates,
            "blocks_stored": store.count - store.padding_kept if store else 0,
            "blocks_not_stored": store.not_stored if store else 0,
            "scan_finished": self._input_done,
            "attempts": self._attempts, "attempts_total": self._attempts_total,
            "validated": len(self._files), "inconclusive": self._inconclusive,
        }

    # ── Input (scan thread) ───────────────────────────────────────────────

    def scanner(self, **arguments: Any) -> "AnalysisScanner":
        """Return a DriveScanner that also passes what it reads to this analysis."""
        return AnalysisScanner(self, **arguments)

    def feed(self, offset: int, window: bytes) -> None:
        """Copy one scanner window into the workspace.  Never raises."""
        if not self._accepting or self._cancel.is_set():
            return
        try:
            if self._store is None:
                self._store = self._open_workspace()
            self._store.feed(offset, window)
        except Exception as exc:  # noqa: BLE001 - must not reach the carver
            log.exception("Fragment workspace failed; the scan continues without it")
            self._accepting = False
            self._feed_error = f"The fragment workspace could not be written: {exc}"
        with self._changed:
            self._changed.notify_all()

    def file_recovered(self, item: CarvedFile) -> None:
        """Note a conventionally recovered file, so that it is not analysed again."""
        self._recovered.append(item)
        if item.intact and item.file_type in _CHECKED_TYPES and self._store is not None:
            self._store.exclude(item.offset_int, item.offset_int + item.size_bytes)

    def scan_finished(self, cancelled: bool = False) -> None:
        """Say that no more data will come."""
        if cancelled:
            self._cancel.set()
        with self._changed:
            self._input_done = True
            self._changed.notify_all()

    def _open_workspace(self) -> FragmentStore:
        """Create the workspace next to the recovered files, on proven separate storage."""
        assess_source_output(self.source, self.output_dir)
        name = f".ml_workspace_{self.investigation_id or os.getpid()}_{time.time_ns():x}"
        return FragmentStore(os.path.join(self.output_dir, name), self._spec.block_size,
                             self._max_bytes, self._reserve_bytes)

    # ── Worker ────────────────────────────────────────────────────────────

    def _run(self) -> None:
        started = time.monotonic()
        try:
            state, message = self._work()
        except Cancelled:
            state, message = CANCELLED, "The fragment analysis was stopped by the user."
        except MLUnavailable as exc:
            state, message = UNAVAILABLE, str(exc)
        except Exception as exc:  # noqa: BLE001
            log.exception("Fragment analysis failed")
            state, message = FAILED, f"The fragment analysis failed: {exc}"
        self._accepting = False
        self._duration = time.monotonic() - started
        summary: Dict[str, Any] = {}
        try:
            summary = self._finish(state, message)
        except Exception as exc:  # noqa: BLE001
            log.exception("Fragment analysis could not be summarised")
            state, message = FAILED, f"The fragment analysis results are incomplete: {exc}"
            summary = {**self._summary({}, 0, [], 0, None), "status": state, "message": message}
        self.state, self.message = state, message
        # The scan thread may still be copying a block, so wait for it to end.
        with self._changed:
            self._changed.wait_for(lambda: self._input_done)
        if self._store is not None:
            self._store.close()
        self.summary = summary
        self._on_finished(summary)

    def _work(self) -> Tuple[str, str]:
        self.state = LOADING
        _limit_cpu_use()
        try:
            model = self._load_model(self._spec.key)
        except MLUnavailable as exc:
            self._accepting = False
            log.warning("Fragment analysis is unavailable: %s", exc)
            self._on_event(audit.ML_MODEL, audit.FAILURE, f"Model not available: {exc}",
                           model=self._spec.filename)
            raise
        self._labels, self._identity = model.labels, model.identity()
        self._on_event(audit.ML_MODEL, audit.SUCCESS,
                       f"Model {self._spec.filename} loaded.", **self._identity)
        self.state = CLASSIFYING
        self._classify(model)
        if self._feed_error:
            return FAILED, self._feed_error
        if self._store is None:
            return COMPLETED, "No data was read, so nothing was analysed."
        self.state = RECONSTRUCTING
        self._reconstruct()
        return COMPLETED, "The fragment analysis is complete." + self._why_no_attempt()

    def _why_no_attempt(self) -> str:
        """Explain why reassembly was not tried, or return an empty string."""
        if self._attempts:
            return ""
        missing = [name for name in SUPPORTED_TYPES if name not in self.file_types]
        text = " No reassembly was attempted: "
        if len(missing) == len(SUPPORTED_TYPES):
            text += "PNG, ZIP and DOCX were not selected for this scan."
        else:
            text += ("no start of a fragmented PNG and no end of a fragmented ZIP or DOCX was "
                     "found outside the files that were already recovered.")
            if missing:
                text += f" Not selected for this scan: {', '.join(missing)}."
        return text + " Fragments of other types, such as JPEG and PDF, are only classified."

    def _classify(self, model: Any) -> None:
        batch = max(1, BATCH_BYTES // self._spec.block_size)
        position = failed = 0
        while True:
            with self._changed:
                self._changed.wait_for(lambda: (
                    self._cancel.is_set() or self._input_done
                    or self._feed_error is not None
                    or self._store is not None and self._store.count >= position + batch))
                done = self._input_done or self._feed_error is not None
            if self._cancel.is_set():
                raise Cancelled
            store = self._store
            if store is None or position >= store.count:
                if done:
                    return
                continue
            slots, data, position = store.pending(position, batch)
            if not slots:
                continue
            try:
                classify(model, store, slots, data)
            except Exception as exc:  # noqa: BLE001
                self._failed_blocks += len(slots)
                failed += 1
                log.error("Fragment classification failed: %s", exc)
                if failed >= MAX_FAILED_BATCHES:
                    self._accepting = False
                    raise RuntimeError(f"classification failed repeatedly ({exc})") from exc
                continue
            failed = 0
            self._analyzed += len(slots)
            self._candidates += sum(
                candidate_type(store, slot, self._labels, self.file_types) is not None
                for slot in slots)

    def _reconstruct(self) -> None:
        store = self._store
        store.seal()
        if not store.count:
            return
        engine = Reconstructor(
            store, [name for name in self.file_types if name in SUPPORTED_TYPES],
            compatible_slots(store, self._labels),
            {item.offset_int for item in self._recovered if item.intact},
            self._cancel.is_set)

        def total(count: int) -> None:
            self._attempts_total = count

        try:
            for attempt in engine.run(total):
                self._attempts += 1
                self._record(attempt)
                if self._cancel.is_set():
                    raise Cancelled
        finally:
            engine.close()

    def _record(self, attempt: Attempt) -> None:
        """Log one attempt and export the file if it was proven."""
        start = None if attempt.start_offset is None else f"0x{attempt.start_offset:08X}"
        offsets = [f"0x{extent['disk_offset']:08X}" for extent in attempt.extents]
        if attempt.status == VALIDATED:
            details = {
                "file_type": attempt.kind, "start_offset": start, "size_bytes": len(attempt.data),
                "fragments": [dict(extent) for extent in attempt.extents[:50]],
                "fragment_count": len(attempt.extents), "method": attempt.method,
                "validation": list(attempt.checks),
            }
            self._on_event(audit.ML_RECONSTRUCTION, audit.SUCCESS,
                           f"{attempt.kind} at {start} reassembled from "
                           f"{len(attempt.extents)} fragments and validated.", **details)
            self._export(attempt)
        elif attempt.status == INCONCLUSIVE:
            self._inconclusive += 1
            if len(self._failures) < MAX_LISTED_ATTEMPTS:
                self._failures.append({
                    "file_type": attempt.kind, "start_offset": attempt.start_offset,
                    "reason": attempt.reason, "verified_bytes": attempt.verified_bytes,
                    "fragments": [dict(extent) for extent in attempt.extents[:50]],
                })
                self._on_event(audit.ML_RECONSTRUCTION, audit.WARNING,
                               f"Reconstruction inconclusive: {attempt.reason}",
                               file_type=attempt.kind, start_offset=start,
                               verified_bytes=attempt.verified_bytes,
                               candidate_offsets=offsets[:50])
        else:
            self._contiguous += 1

    # ── Output ────────────────────────────────────────────────────────────

    def _create(self, stem: str, extension: str, data: bytes) -> str:
        """Write *data* to a new file on storage that is proven to be separate."""
        _check_destination(ScanRecord(self.source, device=self._device), self.output_dir)
        owner = invoking_user()
        for number in range(1, 100_000):
            path = os.path.join(self.output_dir, f"{stem}_{number:05d}.{extension}")
            try:
                # O_EXCL: never overwrite an existing file.
                fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL
                             | getattr(os, "O_BINARY", 0), 0o600)
            except FileExistsError:
                continue
            try:
                with os.fdopen(fd, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                    if owner is not None:
                        hand_over(handle.fileno(), owner)
                with open(path, "rb") as handle:
                    if handle.read() != data:
                        raise OSError("the file read back differs from what was written")
            except OSError:
                try:
                    os.unlink(path)
                except OSError:
                    log.warning("Could not remove incomplete file %s", path)
                raise
            return path
        raise OSError("no unused filename is left")

    def _export(self, attempt: Attempt) -> None:
        data = attempt.data
        md5, sha256 = hashlib.md5(data).hexdigest(), hashlib.sha256(data).hexdigest()
        try:
            path = self._create("ml_reconstructed", attempt.kind.lower(), data)
        except Exception as exc:  # noqa: BLE001 - safety refusals and disk errors
            log.error("Reconstructed file was not saved: %s", exc)
            self._export_errors.append(f"{attempt.kind} at 0x{attempt.start_offset:08X}: {exc}")
            self._on_event(audit.ML_EXPORT, audit.FAILURE,
                           f"A reconstructed {attempt.kind} file was not saved: {exc}",
                           start_offset=f"0x{attempt.start_offset:08X}", md5=md5, sha256=sha256)
            return
        self._files.append({
            "filename": os.path.basename(path), "file_type": attempt.kind,
            "size_bytes": len(data), "location": path, "md5": md5, "sha256": sha256,
            "fragment_count": len(attempt.extents),
            "fragments": [dict(extent) for extent in attempt.extents],
            "classification_evidence": evidence(self._store, self._labels, attempt.extents),
            "reconstruction_method": attempt.method,
            "validation_status": VALIDATED, "validation_checks": list(attempt.checks),
            "missing_or_damaged_regions": [],   # such files are never exported
        })
        self._on_event(audit.ML_EXPORT, audit.SUCCESS,
                       f"Saved ML-assisted reconstruction {os.path.basename(path)}",
                       filename=os.path.basename(path), location=path, md5=md5, sha256=sha256)

    def _write_index(self) -> Dict[str, Any]:
        """Save the metadata of every classified block as a CSV file."""
        store = self._store
        text = io.StringIO(newline="")
        writer = csv.writer(text, lineterminator="\n")
        writer.writerow(["fragment_id", "investigation_id", "source", "offset", "block_size",
                         "predicted_type", "score", "alternatives", "readability"])
        rows = 0
        for slot in range(store.count):
            if store.flags[slot] & CLASSIFIED:
                item = store.fragment(slot, self._labels, self.source, self.investigation_id)
                writer.writerow([
                    item["fragment_id"], item["investigation_id"], item["source"],
                    item["offset"], item["block_size"], item["predicted_type"], item["score"],
                    " ".join(f"{label}:{score}" for label, score in item["alternatives"]),
                    item["readability"]])
                rows += 1
        data = text.getvalue().encode("utf-8", "surrogateescape")
        path = self._create("ml_fragments", "csv", data)
        return {"location": path, "rows": rows, "sha256": hashlib.sha256(data).hexdigest()}

    def _finish(self, state: str, message: str) -> Dict[str, Any]:
        """Record the results, however the analysis ended."""
        counts: Dict[str, int] = {}
        uncertain, runs, run_total, index = 0, [], 0, None
        if self._store is not None and self._analyzed:
            found, uncertain = count_types(self._store, self._labels)
            counts = dict(found.most_common())
            covered = sorted((item.offset_int, item.offset_int + item.size_bytes)
                             for item in self._recovered)
            for run in candidate_runs(self._store, self._labels, self.file_types, covered):
                run_total += 1
                if len(runs) < MAX_LISTED_RUNS:
                    runs.append(run)
            try:
                index = self._write_index()
            except Exception as exc:  # noqa: BLE001
                log.error("The fragment list was not saved: %s", exc)
                self._export_errors.append(f"Fragment list: {exc}")
            self._on_event(
                audit.ML_CLASSIFICATION,
                audit.WARNING if self._failed_blocks else audit.SUCCESS,
                f"{self._analyzed:,} fragments classified.",
                blocks_analyzed=self._analyzed, blocks_failed=self._failed_blocks,
                predicted_types=counts, uncertain=uncertain, candidate_runs=run_total,
                fragment_list=index)
        summary = self._summary(counts, uncertain, runs, run_total, index)
        summary["status"], summary["message"] = state, message
        result = {COMPLETED: audit.SUCCESS, CANCELLED: audit.CANCELLED}.get(state, audit.FAILURE)
        self._on_event(audit.ML_ANALYSIS_ENDED, result, message,
                       blocks_analyzed=self._analyzed, attempts=self._attempts,
                       validated=len(self._files), inconclusive=self._inconclusive,
                       duration_seconds=round(self._duration, 3))
        return summary

    def _summary(self, counts: Dict[str, int], uncertain: int, runs: List[Dict[str, Any]],
                 run_total: int, index: Optional[Dict[str, Any]]) -> Dict[str, Any]:
        store = self._store
        return {
            "status": None, "message": None,
            "model": self._identity,
            "duration_seconds": round(self._duration, 3),
            "coverage": {
                "block_size": self._spec.block_size,
                "blocks_analyzed": self._analyzed,
                "blocks_failed": self._failed_blocks,
                "blocks_stored": store.count - store.padding_kept if store else 0,
                "blocks_blank": store.blank_blocks if store else 0,
                "blocks_incomplete": store.incomplete_blocks if store else 0,
                "blocks_beyond_workspace_limit": store.not_stored if store else 0,
            },
            "classification": {
                "predicted_types": counts,
                "uncertain_fragments": uncertain,
                "candidate_score": CANDIDATE_SCORE,
                "candidate_fragments": self._candidates,
                "candidate_runs": runs, "candidate_run_total": run_total,
                "fragment_list": index,
            },
            "reconstruction": {
                "supported_types": list(SUPPORTED_TYPES),
                "attempts": self._attempts, "validated": len(self._files),
                "inconclusive": self._inconclusive, "stored_in_one_piece": self._contiguous,
                "export_errors": list(self._export_errors),
            },
            "reconstructed_files": list(self._files),
            "inconclusive_attempts": list(self._failures),
        }


class AnalysisScanner(DriveScanner):
    """A DriveScanner that hands a copy of each window to the analysis.

    Reading, error handling and the data given to the carver are unchanged.
    """

    def __init__(self, analysis: FragmentAnalysis, **arguments: Any) -> None:
        super().__init__(**arguments)
        self._analysis = analysis

    def read_blocks(
        self, start_offset: int = 0, num_blocks: Optional[int] = None,
    ) -> Generator[Tuple[int, bytes], None, None]:
        for offset, window in super().read_blocks(start_offset, num_blocks):
            self._analysis.feed(offset, window)
            yield offset, window


def _limit_cpu_use() -> None:
    """Leave the computer responsive: use half the cores, at low priority."""
    if "numpy" not in sys.modules:       # read once, when numpy is first imported
        half = str(max(1, (os.cpu_count() or 2) // 2))
        os.environ.setdefault("OPENBLAS_NUM_THREADS", half)
        os.environ.setdefault("OMP_NUM_THREADS", half)
    if sys.platform == "linux":
        try:
            # On Linux this applies to this thread and the threads it starts.
            os.setpriority(os.PRIO_PROCESS, threading.get_native_id(), 10)
        except OSError as exc:
            log.debug("Could not lower the analysis priority: %s", exc)
