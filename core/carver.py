"""
smart_autopsy/core/carver.py
══════════════════════════════════════════════════════════════════════════════
Module 2 — File Carver Engine
Smart Autopsy | Digital Forensics Platform

Pipeline stage:  Raw Sector Reader  ──►  File Carver  ──►  Evidence Export

Design principles
─────────────────
* Contiguous buffer      — fresh bytes from DriveScanner are appended to one
  buffer, so signatures that straddle a read boundary are never missed.

* Resume at the true end — parsers.py reports where each file really ends and
  the search continues there.  A rejected or uncertain candidate is searched
  again from just after its header, so it cannot hide the files behind it.

* Zero writes to source  — the output_dir is checked at startup to ensure it
  does not share a mount-point with the target device.  Any attempt to write
  back to the source drive raises SafetyViolationError immediately.

* Max-size guard         — each format has a size cap (FORMAT_MAX_BYTES, 50 to
  250 MiB) to prevent runaway allocations from corrupted data regions.

* Progress callback      — `progress_callback(bytes_scanned, total_bytes,
  carved_count)` lets the GUI update its progress bar without polling.

* Stop flag              — callers set `carver.stop_flag = True` to cleanly
  interrupt a running carve_stream() from another thread.

Author : Smart Autopsy Engineering Team
Python : 3.9+
"""

from __future__ import annotations

import hashlib
import logging
import os
import time
import zipfile
import zlib
from bisect import bisect_left
from dataclasses import dataclass, field
from typing import Callable, Dict, List, Optional, Tuple

from .scanner import DriveScanner, CHUNK_SIZE, OVERLAP_SIZE, ScanReadError, UnreadableRange
from .parsers import (
    ACCEPT,
    DELIMITERS,
    FORMAT_MAX_BYTES,
    NEED_MORE,
    REJECT,
    ParseResult,
    MIN_FILE_BYTES as _PARSER_MIN_BYTES,
    MAX_FILE_BYTES as _PARSER_MAX_BYTES,
)
from .ownership import hand_over, invoking_user, make_export_dir
from .safety import SafetyCheckError, assess_source_output

# ─────────────────────────────────────────────────────────────────────────────
# Logging
# ─────────────────────────────────────────────────────────────────────────────
log = logging.getLogger("smart_autopsy.carver")

# ─────────────────────────────────────────────────────────────────────────────
# Constants
# ─────────────────────────────────────────────────────────────────────────────
MAX_FILE_BYTES: int = _PARSER_MAX_BYTES     # 250 MiB convenience ceiling (= max format cap)
MIN_FILE_BYTES: int = _PARSER_MIN_BYTES     # 4 KiB minimum — discard fragments

# Overlap supplied by the scanner; exported for callers that size buffers.
SLIDE_KEEP_BYTES: int = OVERLAP_SIZE  # 4096 bytes — 1 full sector block

# ─────────────────────────────────────────────────────────────────────────────
# UI thread throttling constants (v2.1)
# ─────────────────────────────────────────────────────────────────────────────

# Minimum wall-clock gap between two consecutive GUI progress dispatches.
# Prevents CustomTkinter's main-thread rendering from locking under the
# scan hot-path.  100 ms ≈ 10 FPS — imperceptible lag for a progress bar.
UI_UPDATE_INTERVAL_MS: float    = 0.100  # seconds (100 ms)

# Also cap by bytes: fire at most once per 10 MiB regardless of wall-clock
# time, so a very slow I/O device doesn't spam the GUI either.
UI_UPDATE_INTERVAL_BYTES: int   = 10 * 1024 * 1024  # 10 MiB

# Size cap for custom signatures that have no structural parser.
_GENERIC_MAX_BYTES: int = 100 * 1024 * 1024

# Extensions whose header also starts every entry inside the archive.
_ZIP_FAMILY: frozenset = frozenset({"zip", "docx"})

# Archives that unpack to more than this are not test-read (ZIP bombs).
_ZIP_VERIFY_MAX_BYTES: int = 1024 * 1024 * 1024

# ─────────────────────────────────────────────────────────────────────────────
# Signature table
# Each entry: (file_extension, [(header, footer), ...])
# Multiple header variants share the same footer per type.
# ─────────────────────────────────────────────────────────────────────────────
_SIGNATURES: List[Tuple[str, List[Tuple[bytes, bytes]]]] = [
    ("jpg", [
        (b"\xFF\xD8\xFF\xE0", b"\xFF\xD9"),
        (b"\xFF\xD8\xFF\xE1", b"\xFF\xD9"),
        (b"\xFF\xD8\xFF\xE2", b"\xFF\xD9"),
        (b"\xFF\xD8\xFF\xDB", b"\xFF\xD9"),
    ]),
    ("pdf", [
        (b"%PDF",             b"%%EOF"),
    ]),
    ("png", [
        (b"\x89PNG\r\n\x1a\n", b"IEND\xaeB`\x82"),
    ]),
    ("zip", [
        (b"PK\x03\x04",      b"PK\x05\x06"),
    ]),
    ("mp3", [
        (b"\xFF\xFB",        b"\xFF\xFB"),   # approximate — footer = next frame header
        (b"ID3",             b"\xFF\xFB"),
    ]),
    ("gif", [
        (b"GIF87a",          b"\x00\x3B"),
        (b"GIF89a",          b"\x00\x3B"),
    ]),
    ("docx", [
        # DOCX is a ZIP variant; detected by PK + specific magic
        (b"PK\x03\x04\x14\x00\x06\x00", b"PK\x05\x06"),
    ]),
]

# Flat lookup: header_bytes -> (extension, footer_bytes)
_HEADER_MAP: Dict[bytes, Tuple[str, bytes]] = {}
for _ext, _variants in _SIGNATURES:
    for _hdr, _ftr in _variants:
        _HEADER_MAP[_hdr] = (_ext, _ftr)

# Sorted by descending header length so longer (more specific) signatures
# are checked before shorter ones (e.g. DOCX before plain ZIP)
_SORTED_HEADERS: List[bytes] = sorted(_HEADER_MAP.keys(), key=len, reverse=True)

# ─────────────────────────────────────────────────────────────────────────────
# Safety violation
# ─────────────────────────────────────────────────────────────────────────────

class SafetyViolationError(RuntimeError):
    """Raised when an output path resolves to the same device as the source.

    Writing recovered files back to the evidence drive would corrupt
    unallocated sectors that may contain additional recoverable data.
    """


class CarveScanFailure(OSError):
    """Fatal source read failure plus artifacts already recovered by the scan."""

    def __init__(
        self,
        message: str,
        recovered_files: List[CarvedFile],
        unreadable_ranges: Tuple[UnreadableRange, ...],
    ) -> None:
        super().__init__(message)
        self.recovered_files = tuple(recovered_files)
        self.unreadable_ranges = unreadable_ranges


# ─────────────────────────────────────────────────────────────────────────────
# Result record
# ─────────────────────────────────────────────────────────────────────────────

@dataclass
class CarvedFile:
    """Metadata record for a single recovered file."""

    name:        str   = ""         # filename as written to disk
    file_type:   str   = ""         # extension / MIME type label
    offset_hex:  str   = ""         # start offset formatted as 0x…
    offset_int:  int   = 0          # start offset as integer
    size_bytes:  int   = 0          # recovered byte count
    human_size:  str   = ""         # human-readable size
    export_path: str   = ""         # absolute path of the written file
    md5:         str   = ""         # MD5 of recovered bytes
    sha256:      str   = ""         # SHA-256 of recovered bytes
    intact:      bool  = True       # False when damage was detected
    timestamp:   float = field(default_factory=time.time)

    @property
    def condition(self) -> str:
        return "OK" if self.intact else "Suspect"

    def to_dict(self) -> Dict[str, str]:
        return {
            "name":        self.name,
            "type":        self.file_type,
            "offset":      self.offset_hex,
            "size":        self.human_size,
            "path":        self.export_path,
            "md5":         self.md5,
            "sha256":      self.sha256,
            "condition":   self.condition,
        }


# ─────────────────────────────────────────────────────────────────────────────
# Internal helpers
# ─────────────────────────────────────────────────────────────────────────────

def _bytes_to_human(n: int) -> str:
    """Convert byte count to IEC human-readable string."""
    value = float(n)
    for suffix in ("B", "KiB", "MiB", "GiB", "TiB"):
        if value < 1024.0:
            return f"{int(value)} {suffix}" if suffix == "B" else f"{value:.2f} {suffix}"
        value /= 1024.0
    return f"{value:.2f} PiB"


def _hash_bytes(data: bytes) -> Tuple[str, str]:
    """Return (MD5-hex, SHA256-hex) of *data*."""
    md5    = hashlib.md5(data).hexdigest()
    sha256 = hashlib.sha256(data).hexdigest()
    return md5, sha256


class _StreamBuffer:
    """Contiguous window of the source, addressed by absolute offset.

    ``find()`` remembers what it has already searched.  Each byte is therefore
    searched once per signature, however many candidates are tried against it.
    """

    def __init__(self, base: int) -> None:
        self.base: int = base            # absolute offset of data[0]
        self.data: bytearray = bytearray()
        self._hits: Dict[bytes, List[int]] = {}      # absolute, ascending
        self._searched: Dict[bytes, int] = {}        # absolute

    @property
    def end(self) -> int:
        return self.base + len(self.data)

    def find(self, needle: bytes, index: int) -> int:
        """Like ``data.find(needle, index)``, with memory."""
        target = self.base + index
        hits = self._hits.setdefault(needle, [])
        i = bisect_left(hits, target)
        if i < len(hits):
            return hits[i] - self.base
        pos = max(self._searched.get(needle, self.base), self.base)
        while True:
            found = self.data.find(needle, pos - self.base)
            if found == -1:
                # Re-check the tail next time; a match may be split there.
                self._searched[needle] = max(pos, self.end - len(needle) + 1)
                return -1
            pos = self.base + found + 1
            self._searched[needle] = pos
            hits.append(pos - 1)
            if pos - 1 >= target:
                return found

    def discard_before(self, offset: int) -> None:
        """Drop bytes before the absolute *offset*."""
        count = min(offset - self.base, len(self.data))
        if count <= 0:
            return
        del self.data[:count]
        self.base += count
        for hits in self._hits.values():
            del hits[:bisect_left(hits, self.base)]


def _delimit_by_footer(
    buf: _StreamBuffer, start: int, header: bytes, footer: bytes,
    limit: int, final: bool, capped: bool,
) -> ParseResult:
    """Fallback for custom signatures: end at the first footer."""
    pos = buf.find(footer, start + len(header))
    if pos != -1 and pos + len(footer) <= limit:
        end = pos + len(footer)
        return ParseResult(ACCEPT, "footer found", end, end)
    if not final:
        return ParseResult(NEED_MORE, "footer not found yet")
    if capped:
        return ParseResult(REJECT, "footer not found", start, start + 1)
    return ParseResult(ACCEPT, "footer missing", limit, limit, True, False)


def _zip_contents_ok(path: str) -> bool:
    """Return False if an entry in the archive fails its checksum."""
    try:
        with zipfile.ZipFile(path) as archive:
            if sum(item.file_size for item in archive.infolist()) > _ZIP_VERIFY_MAX_BYTES:
                return True
            return archive.testzip() is None
    except (RuntimeError, NotImplementedError):
        return True    # encrypted or unsupported compression: cannot be checked
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, ValueError):
        return False


def _is_blank_chunk(data: bytes) -> bool:
    """Return True if *data* consists entirely of null bytes or 0xFF bytes.

    Such regions correspond to unallocated, zeroed-out, or factory-erased
    sectors and can be skipped without running any parser routines.  The check
    is implemented via C-native ``bytes`` operations and is O(n) with a very
    small constant.

    Parameters
    ----------
    data : bytes
        The raw chunk to inspect.

    Returns
    -------
    bool
        True when the chunk is provably empty / erased and safe to skip.
    """
    # Fast path: check the first and last byte before doing a full scan
    if not data:
        return True
    first = data[0]
    if first not in (0x00, 0xFF):
        return False
    # Leverage C-native count() to avoid a Python loop
    return data.count(first) == len(data)


# ══════════════════════════════════════════════════════════════════════════════
# FileCarver
# ══════════════════════════════════════════════════════════════════════════════

class FileCarver:
    """Signature-based file carver that operates on a DriveScanner stream.

    Usage
    -----
    ::

        carver = FileCarver()
        results = carver.carve_stream(
            scanner=DriveScanner("/dev/sdb"),
            output_dir="/mnt/evidence_export",
            progress_callback=my_callback,
        )

    Thread safety
    -------------
    Set ``carver.stop_flag = True`` from any thread to request a clean stop.
    The flag is checked between chunks and between candidates.  A file whose
    end has already been read is still written before returning.

    Parameters
    ----------
    signatures : list | None
        Override the built-in signature table for testing.  Pass ``None``
        (default) to use the production set.
    """

    def __init__(self, signatures: Optional[List[Tuple[str, List[Tuple[bytes, bytes]]]]] = None) -> None:
        self.stop_flag:  bool = False
        self.last_scan_cancelled: bool = False
        # Facts about the latest scan that its result list does not show.
        self.write_errors:       List[str] = []   # files found but not saved
        self.skipped_small:      int = 0          # fragments under MIN_FILE_BYTES
        self.skipped_incomplete: int = 0          # cut off by a gap or by stopping

        # Build header lookup from the provided or default signature table
        if signatures is not None:
            self._header_map: Dict[bytes, Tuple[str, bytes]] = {}
            for ext, variants in signatures:
                for hdr, ftr in variants:
                    self._header_map[hdr] = (ext, ftr)
            self._sorted_headers: List[bytes] = sorted(
                self._header_map.keys(), key=len, reverse=True
            )
        else:
            self._header_map    = _HEADER_MAP
            self._sorted_headers = _SORTED_HEADERS
        self._max_header_len = max((len(header) for header in self._header_map), default=0)
        self._max_footer_len = max(
            (len(footer) for _, footer in self._header_map.values()), default=0
        )

        log.info(
            "FileCarver initialised with %d header signatures.",
            len(self._header_map),
        )

    # ──────────────────────────────────────────────────────────────────────
    # Safety gate — enforce no-write-back rule
    # ──────────────────────────────────────────────────────────────────────

    def _assert_safe_output(self, scanner: DriveScanner, output_dir: str) -> str:
        """Return a preflight summary or fail closed before any export writes."""
        try:
            assessment = assess_source_output(scanner.target_path, output_dir)
        except SafetyCheckError as exc:
            raise SafetyViolationError(str(exc)) from exc
        log.info("%s", assessment.summary.replace("\n", " | "))
        return assessment.summary

    # ──────────────────────────────────────────────────────────────────────
    # Core carve loop
    # ──────────────────────────────────────────────────────────────────────

    def carve_stream(
        self,
        scanner:           DriveScanner,
        output_dir:        str,
        progress_callback: Optional[Callable[[int, int, int], None]] = None,
        file_callback:     Optional[Callable[[CarvedFile], None]] = None,
    ) -> List[CarvedFile]:
        """Carve recoverable files from the DriveScanner byte stream.

        Parameters
        ----------
        scanner : DriveScanner
            Configured, unopened scanner pointing at the evidence medium.
        output_dir : str
            Directory to write recovered files into.  Must be on a different
            physical device than the scan target (enforced).
        progress_callback : callable | None
            Called as ``progress_callback(bytes_scanned, total_bytes,
            carved_count)`` after processing each chunk.  Runs in the same
            thread as the carver — keep it non-blocking.
        file_callback : callable | None
            Called with each CarvedFile right after it has been saved, in the
            same thread.  It must not raise.

        Returns
        -------
        list[CarvedFile]
            Metadata for every successfully recovered file, in discovery order.

        Raises
        ------
        SafetyViolationError
            If *output_dir* is on the same device as the scan target.
        PermissionError
            If the process lacks privileges to open the block device.
        OSError
            For any lower-level I/O failure.
        """
        # ── Pre-flight checks ──────────────────────────────────────────────
        self._assert_safe_output(scanner, output_dir)
        owner = invoking_user()
        make_export_dir(output_dir, owner)
        # Re-resolve after directory creation in case the path crossed a mount
        # point or symlink boundary between preflight and export setup.
        self._assert_safe_output(scanner, output_dir)
        required_overlap = max(self._max_header_len, self._max_footer_len) - 1
        if scanner.overlap_size < required_overlap:
            raise ValueError(
                f"Scanner overlap ({scanner.overlap_size} B) is too small for the "
                f"active signatures; at least {required_overlap} B is required."
            )

        total_bytes:  int = scanner.get_total_size()   # -1 if unknowable
        self.last_scan_cancelled = False
        self.write_errors, self.skipped_small, self.skipped_incomplete = [], 0, 0
        bytes_scanned: int = 0
        carved_files: List[CarvedFile] = []

        pending: Optional[_StreamBuffer] = None   # bytes not yet fully searched
        scan_from:   int = 0       # absolute offset where searching continues
        waiting:     bool = False  # a candidate needs more data
        candidate:   int = -1      # absolute offset of the waiting candidate
        retry_size:  int = 0       # bytes it needs before being parsed again
        zip_skip_to: int = 0       # end of an incomplete archive already saved
        file_counter: int = 1      # next number to use in a filename

        log.info(
            "carve_stream started  target='%s'  output='%s'  total=%s",
            scanner.target_path, output_dir,
            _bytes_to_human(total_bytes) if total_bytes > 0 else "unknown",
        )
        t_start = time.monotonic()

        # UI throttle state — track last callback time and bytes milestone
        _last_ui_t:     float = t_start
        _last_ui_bytes: int   = 0

        def _maybe_notify(force: bool = False) -> None:
            """Dispatch progress_callback when the throttle window has elapsed.

            The callback is fired if *either* of the following is true:
              - ``force`` is set (e.g. at scan completion)
              - at least ``UI_UPDATE_INTERVAL_MS`` seconds have passed since
                the last dispatch, AND at least ``UI_UPDATE_INTERVAL_BYTES``
                have been scanned since the last dispatch.

            This decouples the GUI render rate from the I/O rate, preventing
            CustomTkinter's main thread from being starved by frequent redraws.
            """
            nonlocal _last_ui_t, _last_ui_bytes
            if progress_callback is None:
                return
            now = time.monotonic()
            bytes_since = bytes_scanned - _last_ui_bytes
            time_since  = now - _last_ui_t
            if force or (time_since >= UI_UPDATE_INTERVAL_MS and bytes_since >= UI_UPDATE_INTERVAL_BYTES):
                progress_callback(bytes_scanned, total_bytes, len(carved_files))
                _last_ui_t     = now
                _last_ui_bytes = bytes_scanned

        def _write_file(ext: str, offset: int, data: bytearray, intact: bool) -> None:
            """Hash *data*, write it to a new file and record it.

            Files known to be damaged get "_suspect" in their name.
            """
            nonlocal file_counter
            md5, sha256 = _hash_bytes(data)
            fpath = ""
            created = False
            suffix = "" if intact else "_suspect"
            try:
                # O_EXCL makes creation fail instead of truncating an existing file.
                while True:
                    fname = f"recovered_{file_counter:05d}{suffix}.{ext}"
                    fpath = os.path.join(output_dir, fname)
                    try:
                        fd = os.open(
                            fpath,
                            os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_BINARY", 0),
                            0o600,
                        )
                        break
                    except FileExistsError:
                        file_counter += 1
                created = True
                with os.fdopen(fd, "wb") as fout:
                    fout.write(data)
                    if owner is not None:
                        hand_over(fout.fileno(), owner)
            except OSError as exc:
                log.error("Failed to write carved file '%s': %s", fpath, exc)
                self.write_errors.append(f"{ext.upper()} at 0x{offset:08X}: {exc}")
                if created:
                    try:
                        os.unlink(fpath)
                    except OSError:
                        pass
                return

            if intact and ext in _ZIP_FAMILY and not _zip_contents_ok(fpath):
                intact = False
                renamed = f"recovered_{file_counter:05d}_suspect.{ext}"
                target = os.path.join(output_dir, renamed)
                if not os.path.exists(target):
                    try:
                        os.rename(fpath, target)
                        fname, fpath = renamed, target
                    except OSError as exc:
                        log.warning("Could not rename '%s': %s", fpath, exc)

            file_counter += 1
            cf = CarvedFile(
                name        = fname,
                file_type   = ext.upper(),
                offset_hex  = f"0x{offset:08X}",
                offset_int  = offset,
                size_bytes  = len(data),
                human_size  = _bytes_to_human(len(data)),
                export_path = fpath,
                md5         = md5,
                sha256      = sha256,
                intact      = intact,
            )
            carved_files.append(cf)
            log.info(
                "Carved: %s  %s  @ %s  md5=%s",
                fname, cf.human_size, cf.offset_hex, md5[:8] + "…",
            )
            if file_callback is not None:
                file_callback(cf)
            _maybe_notify()

        def _next_header(index: int) -> Tuple[int, Optional[bytes]]:
            """Return the earliest header at or after *index*, longest first."""
            best_pos, best_header = -1, None
            for header in self._sorted_headers:
                pos = pending.find(header, index)
                if pos != -1 and (best_header is None or pos < best_pos):
                    best_pos, best_header = pos, header
            return best_pos, best_header

        def _drain(final: bool, keep_truncated: bool = True, only_one: bool = False) -> None:
            """Recover everything that can be decided from the pending bytes.

            final          — no more bytes will follow the pending ones
            keep_truncated — write files that were cut off by the end of data
            only_one       — finish the waiting candidate, then return
            """
            nonlocal scan_from, waiting, candidate, retry_size, zip_skip_to
            if pending is None or (only_one and not waiting):
                return
            waiting = False
            while True:
                if self.stop_flag and not only_one:
                    self.last_scan_cancelled = True
                    break

                size = len(pending.data)
                start, header = _next_header(scan_from - pending.base)
                if header is None:
                    # A header may still be split across the end of the data.
                    scan_from = max(scan_from, pending.end - self._max_header_len + 1)
                    break
                offset = pending.base + start
                if not final and start + self._max_header_len > size:
                    # Wait: a longer, more specific header may match here.
                    scan_from, waiting = offset, True
                    break

                ext, footer = self._header_map[header]
                if ext in _ZIP_FAMILY and offset < zip_skip_to:
                    scan_from = offset + 1
                    continue
                if offset != candidate:
                    candidate, retry_size = offset, 0

                parser = DELIMITERS.get(ext)
                cap = FORMAT_MAX_BYTES[ext] if parser else _GENERIC_MAX_BYTES
                available = size - start
                capped = available >= cap
                if not final and not capped and available < retry_size:
                    scan_from, waiting = offset, True
                    break

                limit = min(size, start + cap)
                if parser:
                    result = parser(
                        pending.data, start, limit, final or capped, capped, pending.find
                    )
                else:
                    result = _delimit_by_footer(
                        pending, start, header, footer, limit, final or capped, capped
                    )
                if result.status == NEED_MORE:
                    # Doubling keeps the total parsing cost linear.
                    retry_size = available * 2
                    scan_from, waiting = offset, True
                    break

                log.debug("%s @ 0x%08X: %s — %s", ext, offset, result.status, result.message)
                if result.status == ACCEPT:
                    if ext in _ZIP_FAMILY and result.resume < result.end:
                        zip_skip_to = pending.base + result.end
                    length = result.end - start
                    if length < MIN_FILE_BYTES:
                        self.skipped_small += 1
                        log.debug("Discarding %d B fragment", length)
                    elif result.truncated and not capped and not keep_truncated:
                        self.skipped_incomplete += 1
                        log.warning(
                            "Discarding incomplete %s candidate at 0x%X: the source "
                            "bytes that follow it are unavailable.", ext, offset,
                        )
                    else:
                        _write_file(
                            ext, offset, pending.data[start:result.end], result.intact
                        )
                scan_from = pending.base + result.resume
                if only_one:
                    break
            pending.discard_before(scan_from)

        # ── Main streaming loop ───────────────────────────────────────────
        # Each window repeats the tail of the previous one.  Only the fresh
        # part is appended, so `pending` is one contiguous run of the source
        # and absolute offsets are simply pending.base + index.
        try:
            for chunk_offset, chunk in scanner.read_blocks():
                if self.stop_flag:
                    log.info("Stop flag set — halting carver at offset %d.", chunk_offset)
                    self.last_scan_cancelled = True
                    break

                # A source read error leaves a real gap in the byte stream.
                # Never join bytes on opposite sides of that gap into one file.
                if pending is not None and chunk_offset > pending.end:
                    _drain(final=True, keep_truncated=False)
                    pending = None
                if pending is None:
                    pending = _StreamBuffer(chunk_offset)
                    scan_from = chunk_offset
                    waiting = False
                fresh = chunk[pending.end - chunk_offset:]
                bytes_scanned += len(fresh)

                # Fast path for zeroed or erased regions.  The retained tail
                # must be blank too, in case a header is split across it.
                if not waiting and _is_blank_chunk(fresh) and _is_blank_chunk(pending.data):
                    fresh_end = pending.end + len(fresh)
                    keep = min(self._max_header_len - 1, len(fresh))
                    pending = _StreamBuffer(fresh_end - keep)
                    pending.data += fresh[len(fresh) - keep:]
                    scan_from = pending.base
                else:
                    pending.data += fresh
                    _drain(final=False)
                _maybe_notify()

        except ScanReadError as exc:
            _drain(final=True, keep_truncated=False)
            raise CarveScanFailure(
                str(exc), list(carved_files), tuple(scanner.unreadable_ranges)
            ) from exc
        finally:
            scanner.close()

        if self.last_scan_cancelled:
            _drain(final=True, keep_truncated=False, only_one=True)
        else:
            _drain(final=True)

        # Final forced UI update so the GUI reaches 100 %
        _maybe_notify(force=True)

        elapsed = time.monotonic() - t_start
        speed_mib = (bytes_scanned / (1024 * 1024)) / max(elapsed, 1e-9)
        log.info(
            "carve_stream complete  duration=%.1fs  speed=%.1f MiB/s  bytes=%s  files=%d",
            elapsed, speed_mib, _bytes_to_human(bytes_scanned), len(carved_files),
        )

        return carved_files
