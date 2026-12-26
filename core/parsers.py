"""
smart_autopsy/core/parsers.py
══════════════════════════════════════════════════════════════════════════════
Module 2a — Format-Aware Structural Parsers
Smart Autopsy | Digital Forensics Platform

Each ``delimit_*`` function is given a buffer and the index of a file header.
It walks the format's internal structure to find where that file really ends,
and tells the carver where to resume searching.  Knowing the true end is what
lets the carver recover files that sit directly after one another.

Streaming API (used by the carver)
──────────────────────────────────
    delimit_xxx(buf, start, limit, final, capped, find) -> ParseResult

    buf    : bytes-like buffer holding the candidate
    start  : index of the header in *buf*
    limit  : index one past the last byte the parser may look at
    final  : True when no more bytes will ever be supplied for this candidate
    capped : True when *limit* is the format's size cap, not the end of data
    find   : find(needle, index) -> index or -1, searching *buf*

Convenience API
───────────────
    carve_png / carve_jpeg / carve_pdf / carve_mp3 / carve_gif / carve_zip
        (buf, offset, max_bytes) -> (bytes | None, status_message)

Global policy
─────────────
    MIN_FILE_BYTES = 4096.  Smaller payloads are discarded as fragments.
    FORMAT_MAX_BYTES holds the per-format size caps.

Author : Smart Autopsy Engineering Team
Python : 3.9+
"""

from __future__ import annotations

import logging
import re
import struct
import zlib
from typing import Callable, NamedTuple, Optional, Tuple

log = logging.getLogger("smart_autopsy.parsers")

# ─────────────────────────────────────────────────────────────────────────────
# Global constants
# ─────────────────────────────────────────────────────────────────────────────

MIN_FILE_BYTES: int = 4096     # 4 KiB hard minimum — discard below this

# Per-format upper-bound caps.  Keys match the extensions in carver.py.
FORMAT_MAX_BYTES: dict = {
    "png":  100 * 1024 * 1024,
    "jpg":   50 * 1024 * 1024,
    "pdf":  250 * 1024 * 1024,
    "mp3":  150 * 1024 * 1024,
    "gif":  100 * 1024 * 1024,
    "zip":  100 * 1024 * 1024,
    "docx": 100 * 1024 * 1024,
}

# Largest single-format cap.
MAX_FILE_BYTES: int = max(FORMAT_MAX_BYTES.values())  # 250 MiB

CarveResult = Tuple[Optional[bytes], str]
FindFunc = Callable[[bytes, int], int]

# ─────────────────────────────────────────────────────────────────────────────
# Parser result
# ─────────────────────────────────────────────────────────────────────────────

NEED_MORE = "need_more"   # undecided; call again with more data
ACCEPT = "accept"         # buf[start:end] is a file
REJECT = "reject"         # not a file


class ParseResult(NamedTuple):
    """Outcome of delimiting one candidate.

    ``resume`` is where header searching continues.  It equals ``end`` for a
    file whose end is certain, and falls just after ``start`` otherwise, so an
    uncertain candidate can never hide the files that follow it.
    ``truncated`` marks files that simply ran out of input.  ``intact`` is False
    when the structure shows that part of the file is missing or wrong.
    """

    status: str
    message: str
    end: int = 0
    resume: int = 0
    truncated: bool = False
    intact: bool = True


def _more() -> ParseResult:
    return ParseResult(NEED_MORE, "more data required")


def _reject(start: int, message: str) -> ParseResult:
    return ParseResult(REJECT, message, start, start + 1)


def _intact(end: int, message: str) -> ParseResult:
    return ParseResult(ACCEPT, message, end, end)


def _damaged(start: int, end: int, message: str, truncated: bool = False) -> ParseResult:
    return ParseResult(ACCEPT, message, end, start + 1, truncated, False)


# ══════════════════════════════════════════════════════════════════════════════
# PNG
# ══════════════════════════════════════════════════════════════════════════════

_PNG_HEADER: bytes = b"\x89PNG\r\n\x1a\n"
_PNG_CHUNK_TYPE_RE: re.Pattern = re.compile(rb"[A-Za-z]{4}")


def delimit_png(buf, start: int, limit: int, final: bool,
                capped: bool, find: FindFunc) -> ParseResult:
    """Walk PNG chunks, verifying each CRC, until IEND."""
    if buf[start:start + 8] != _PNG_HEADER:
        return _reject(start, "header mismatch")

    pos = start + 8
    chunks = 0
    while True:
        if pos + 12 > limit:
            break
        length = struct.unpack_from(">I", buf, pos)[0]
        if not _PNG_CHUNK_TYPE_RE.match(buf, pos + 4, pos + 8):
            if chunks == 0:
                return _reject(start, "first chunk type invalid")
            return _damaged(start, pos, f"invalid chunk type after {chunks} chunks")
        chunk_end = pos + 12 + length
        if chunk_end - start > FORMAT_MAX_BYTES["png"]:
            return _reject(start, f"chunk length {length:,} B exceeds the size cap")
        if chunk_end > limit:
            break

        stored = struct.unpack_from(">I", buf, chunk_end - 4)[0]
        if zlib.crc32(buf[pos + 4:chunk_end - 4]) & 0xFFFFFFFF != stored:
            if chunks == 0:
                return _reject(start, "first chunk CRC invalid")
            return _damaged(start, chunk_end, f"CRC mismatch after {chunks} chunks")
        chunks += 1
        is_end = buf[pos + 4:pos + 8] == b"IEND"
        pos = chunk_end
        if is_end:
            return _intact(pos, f"IEND reached, {chunks} chunks")

    if not final:
        return _more()
    return _reject(start, "truncated before IEND")


# ══════════════════════════════════════════════════════════════════════════════
# JPEG
# ══════════════════════════════════════════════════════════════════════════════

# In scan data, 0xFF is followed by 0x00 (stuffing), 0xFF (fill) or RST0-RST7.
# Anything else is a real marker.
_JPEG_SCAN_MARKER_RE: re.Pattern = re.compile(rb"\xff[^\x00\xff\xd0-\xd7]", re.DOTALL)

# Segments that may legally sit between the scans of a multi-scan JPEG.
_JPEG_BETWEEN_SCANS: frozenset = frozenset(
    {0xC4, 0xCC, 0xDA, 0xDB, 0xDC, 0xDD, 0xFE, *range(0xE0, 0xF0)}
)


def delimit_jpeg(buf, start: int, limit: int, final: bool,
                 capped: bool, find: FindFunc) -> ParseResult:
    """Walk JPEG segments and every scan (progressive files have several)."""
    if buf[start:start + 2] != b"\xff\xd8":
        return _reject(start, "SOI marker missing")

    def ran_out() -> ParseResult:
        if not final:
            return _more()
        return _damaged(start, limit, "truncated before EOI", truncated=True)

    pos = start + 2
    while True:
        # ── Marker segment ────────────────────────────────────────────────
        if pos + 2 > limit:
            return ran_out()
        if buf[pos] != 0xFF:
            return _damaged(start, pos, "lost marker sync")
        while pos < limit and buf[pos] == 0xFF:
            pos += 1
        if pos >= limit:
            return ran_out()
        marker = buf[pos]
        pos += 1
        if marker == 0xD9:
            return _intact(pos, "EOI reached")
        if marker == 0x01 or 0xD0 <= marker <= 0xD7:
            continue
        if marker < 0xC0 or marker == 0xD8:
            return _damaged(start, pos - 2, f"unexpected marker 0x{marker:02X}")
        if pos + 2 > limit:
            return ran_out()
        length = struct.unpack_from(">H", buf, pos)[0]
        if length < 2:
            return _reject(start, f"invalid segment length {length}")
        pos += length
        if marker != 0xDA:
            continue

        # ── Entropy-coded scan data ───────────────────────────────────────
        damaged = False
        while True:
            match = _JPEG_SCAN_MARKER_RE.search(buf, pos, limit) if pos < limit else None
            if match is None:
                return ran_out()
            pos = match.start()
            code = buf[pos + 1]
            if code == 0xD9:
                if damaged:
                    return _damaged(start, pos + 2, "EOI reached after damaged scan data")
                return _intact(pos + 2, "EOI reached")
            if code == 0xD8:
                return _damaged(start, pos, "another JPEG starts before EOI")
            if code in _JPEG_BETWEEN_SCANS and not damaged:
                break   # parse it as a segment
            damaged = True
            pos += 2


# ══════════════════════════════════════════════════════════════════════════════
# PDF
# ══════════════════════════════════════════════════════════════════════════════

_PDF_HEADER_RE: re.Pattern = re.compile(rb"%PDF-[0-9]\.[0-9]")
_PDF_EOF_MARKER: bytes = b"%%EOF"
_PDF_STRUCTURAL_KEYWORDS: tuple = (b"obj", b"endobj", b"xref", b"startxref", b"%%EOF")
_PDF_MIN_KEYWORDS: int = 4
_PDF_LOOKAHEAD: int = 64

# What follows an %%EOF that is not the last one: the body of a linearized
# file, an incremental update, or the rest of a stream holding another PDF.
_PDF_CONTINUES_RE: re.Pattern = re.compile(
    rb"\s*(?:\d+\s+\d+\s+obj|xref|startxref|endstream|%BeginExifTool)"
)
_PDF_STARTXREF_RE: re.Pattern = re.compile(rb"startxref\s+(\d{1,12})\s*$")
_PDF_XREF_TARGET_RE: re.Pattern = re.compile(rb"\s*(?:xref|\d+\s+\d+\s+obj)")


def delimit_pdf(buf, start: int, limit: int, final: bool,
                capped: bool, find: FindFunc) -> ParseResult:
    """End at the first %%EOF that is not followed by more of the same PDF."""
    if start + 8 > limit and not final:
        return _more()
    if not _PDF_HEADER_RE.match(buf, start, limit):
        return _reject(start, "header pattern mismatch")

    def has_structure(end: int) -> bool:
        present = sum(buf.find(kw, start, end) != -1 for kw in _PDF_STRUCTURAL_KEYWORDS)
        return present >= _PDF_MIN_KEYWORDS

    pos = start + 8
    last_end = 0
    while True:
        eof = find(_PDF_EOF_MARKER, pos)
        if eof == -1 or eof + 5 > limit:
            break
        pos = eof + 5
        if pos + _PDF_LOOKAHEAD > limit and not final:
            return _more()

        end = pos   # keep the newline that terminates the marker
        if buf[end:min(end + 2, limit)] == b"\r\n":
            end += 2
        elif buf[end:min(end + 1, limit)] in (b"\r", b"\n"):
            end += 1
        if _PDF_CONTINUES_RE.match(buf, pos, min(pos + _PDF_LOOKAHEAD, limit)):
            last_end = end
            continue

        # startxref must point at a cross-reference section of this document.
        # If it does not, the %%EOF may belong to a different PDF.
        ref = _PDF_STARTXREF_RE.search(buf[max(start, eof - 64):eof])
        target = int(ref.group(1)) if ref else None
        verified = target is not None and bool(
            _PDF_XREF_TARGET_RE.match(buf, min(start + target, eof), eof)
        )
        if target is not None:
            other = find(b"%PDF-", start + 5)
            if start < other < eof and _PDF_XREF_TARGET_RE.match(
                    buf, min(other + target, eof), eof):
                end, verified = other, False   # it fits the later PDF
        if not has_structure(end):
            return _reject(start, "structural keywords missing")
        if verified:
            return _intact(end, "%%EOF reached")
        return _damaged(start, end, "cross-reference offset does not match")

    if not final:
        return _more()
    if last_end and has_structure(last_end):
        return _damaged(start, last_end, "final %%EOF missing", truncated=True)
    return _reject(start, "%%EOF not found")


# ══════════════════════════════════════════════════════════════════════════════
# MP3
# ══════════════════════════════════════════════════════════════════════════════

_MP3_MIN_FRAME_RUN: int = 3
_MP3_SYNC_WINDOW: int = 64 * 1024   # search range for audio after an ID3 tag

# Layer III bitrates (kbps) and sample rates, indexed by frame-header bits.
_MPEG1_L3_BITRATES: tuple = (
    0, 32, 40, 48, 56, 64, 80, 96, 112, 128, 160, 192, 224, 256, 320, 0
)
_MPEG2_L3_BITRATES: tuple = (
    0, 8, 16, 24, 32, 40, 48, 56, 64, 80, 96, 112, 128, 144, 160, 0
)
_MPEG1_SAMPLE_RATES: tuple = (44100, 48000, 32000, 0)
_MPEG2_SAMPLE_RATES: tuple = (22050, 24000, 16000, 0)


def _parse_mp3_frame_header(buf, pos: int) -> Optional[int]:
    """Return the length of the MPEG-1/2 Layer III frame at *pos*, or None."""
    if pos + 4 > len(buf):
        return None
    b1, b2 = buf[pos + 1], buf[pos + 2]
    if buf[pos] != 0xFF or (b1 & 0xE0) != 0xE0 or (b1 >> 1) & 0x03 != 1:
        return None

    version = (b1 >> 3) & 0x03
    if version == 3:
        bitrates, rates, factor = _MPEG1_L3_BITRATES, _MPEG1_SAMPLE_RATES, 144
    elif version == 2:
        bitrates, rates, factor = _MPEG2_L3_BITRATES, _MPEG2_SAMPLE_RATES, 72
    else:
        return None

    bitrate = bitrates[b2 >> 4]
    rate = rates[(b2 >> 2) & 0x03]
    if not bitrate or not rate:
        return None
    return factor * bitrate * 1000 // rate + ((b2 >> 1) & 0x01)


def _walk_mp3_frames(buf, pos: int, limit: int) -> Tuple[int, int, int, bool]:
    """Return (frame count, end, start of last frame, reached the limit)."""
    frames = 0
    last = pos
    while pos + 4 <= limit:
        length = _parse_mp3_frame_header(buf, pos)
        if length is None:
            return frames, pos, last, False
        if pos + length > limit:
            return frames, limit, pos, True
        frames += 1
        last = pos
        pos += length
    return frames, pos, last, True


def delimit_mp3(buf, start: int, limit: int, final: bool,
                capped: bool, find: FindFunc) -> ParseResult:
    """Follow consecutive MPEG frames, optionally preceded by an ID3v2 tag."""
    if start + 10 > limit:
        return _more() if not final else _reject(start, "too short")

    audio = start
    window = 1   # untagged audio must begin exactly at the header
    if buf[start:start + 3] == b"ID3":
        size = buf[start + 6:start + 10]
        if buf[start + 3] not in (2, 3, 4) or buf[start + 4] == 0xFF \
                or any(b & 0x80 for b in size):
            return _reject(start, "malformed ID3 header")
        audio = start + 10 + (size[0] << 21 | size[1] << 14 | size[2] << 7 | size[3])
        window = _MP3_SYNC_WINDOW
        if audio - start > FORMAT_MAX_BYTES["mp3"]:
            return _reject(start, "ID3 tag exceeds the size cap")

    pos = audio
    while pos < min(audio + window, limit):
        if window > 1:
            pos = buf.find(b"\xff", pos, min(audio + window, limit))
            if pos == -1:
                break
        frames, end, last, at_limit = _walk_mp3_frames(buf, pos, limit)
        if at_limit and not final:
            return _more()
        if frames >= _MP3_MIN_FRAME_RUN:
            # Resume inside the last frame: if the audio was cut short, that
            # frame's stated length overlaps the start of the next file.
            # Resuming any earlier would match the remaining frames again.
            whole = last + (_parse_mp3_frame_header(buf, last) or 0) <= limit
            return ParseResult(
                ACCEPT, f"{frames} frames", end, last + 4, at_limit, whole
            )
        pos += 1

    if not final and limit < audio + window:
        return _more()
    return _reject(start, "no run of valid MPEG frames")


# ══════════════════════════════════════════════════════════════════════════════
# GIF
# ══════════════════════════════════════════════════════════════════════════════

def delimit_gif(buf, start: int, limit: int, final: bool,
                capped: bool, find: FindFunc) -> ParseResult:
    """Walk GIF blocks until the trailer.

    The trailer bytes ``00 3B`` also occur inside compressed image data, so
    searching for them directly would cut most larger files short.
    """
    if buf[start:start + 6] not in (b"GIF87a", b"GIF89a"):
        return _reject(start, "header mismatch")

    def color_table(flags: int) -> int:
        return 3 << ((flags & 0x07) + 1) if flags & 0x80 else 0

    images = 0
    pos = start + 13
    if pos <= limit:
        pos += color_table(buf[start + 10])
        while pos < limit:
            block = buf[pos]
            if block == 0x3B:
                if not images:
                    return _reject(start, "no image data")
                # GIF has no checksums, so a cut-off file can reach a stray
                # trailer byte in later data.  Keep searching from the start.
                return ParseResult(
                    ACCEPT, f"trailer reached, {images} image(s)", pos + 1, start + 1
                )
            if block == 0x21:
                data = pos + 2
            elif block == 0x2C:
                if pos + 10 > limit:
                    break
                data = pos + 11 + color_table(buf[pos + 9])
                images += 1
            else:
                if not images:
                    return _reject(start, "invalid block")
                return _damaged(start, pos, f"invalid block after {images} image(s)")
            while data < limit and buf[data]:
                data += buf[data] + 1
            pos = data + 1   # past the zero-length terminator

    if not final:
        return _more()
    if capped or not images:
        return _reject(start, "trailer not found")
    return _damaged(start, limit, "truncated before trailer", truncated=True)


# ══════════════════════════════════════════════════════════════════════════════
# ZIP / DOCX
# ══════════════════════════════════════════════════════════════════════════════

_ZIP_LOCAL: bytes = b"PK\x03\x04"
_ZIP_EOCD: bytes = b"PK\x05\x06"
_ZIP_EOCD_LEN: int = 22


def delimit_zip(buf, start: int, limit: int, final: bool,
                capped: bool, find: FindFunc) -> ParseResult:
    """Find the end-of-central-directory record that belongs to this archive.

    The record is 22 bytes plus a comment, and it states where the archive
    began.  That separates our own record from those of nested or later ZIPs.
    """
    if buf[start:start + 4] != _ZIP_LOCAL:
        return _reject(start, "header mismatch")

    other = 0   # start of the first complete archive found after ours
    pos = start + 4
    while True:
        eocd = find(_ZIP_EOCD, pos)
        if eocd == -1 or eocd + _ZIP_EOCD_LEN > limit:
            break
        pos = eocd + 4
        disk, _, _, entries, cd_size, cd_offset, comment = struct.unpack_from(
            "<HHHHIIH", buf, eocd + 4
        )
        end = eocd + _ZIP_EOCD_LEN + comment
        distance = eocd - start
        expected = cd_offset + cd_size

        if 0xFFFFFFFF in (cd_size, cd_offset) or entries == 0xFFFF:
            # ZIP64: the real offsets are in a separate record.
            if buf[eocd - 20:eocd - 16] == b"PK\x06\x07":
                record = start + struct.unpack_from("<Q", buf, eocd - 12)[0]
                if record < eocd and buf[record:record + 4] == b"PK\x06\x06":
                    expected = distance
        if expected == distance:
            if end > limit:
                if not final:
                    return _more()
                return _damaged(start, limit, "truncated comment", truncated=True)
            return _intact(end, f"archive complete, {entries} entries")

        if disk or not entries:
            continue
        if expected < distance and buf[eocd - expected:eocd - expected + 4] == _ZIP_LOCAL:
            other = other or eocd - expected   # a nested or later archive
            continue
        # Our beginning is missing, or the archive is fragmented.
        # Stop short of any intact archive so that it is recovered separately.
        return _damaged(start, other or min(end, limit), "archive is incomplete")

    if not final:
        return _more()
    if capped:
        return _reject(start, "end record not found")
    if other:
        return _damaged(start, other, "another archive starts before the end record")
    return _damaged(start, limit, "truncated before end record", truncated=True)


# ══════════════════════════════════════════════════════════════════════════════
# Convenience wrappers
# ══════════════════════════════════════════════════════════════════════════════

DELIMITERS: dict = {
    "png":  delimit_png,
    "jpg":  delimit_jpeg,
    "pdf":  delimit_pdf,
    "mp3":  delimit_mp3,
    "gif":  delimit_gif,
    "zip":  delimit_zip,
    "docx": delimit_zip,
}


def _carve(ext: str, buf: bytes, offset: int, max_bytes: Optional[int]) -> CarveResult:
    cap = max_bytes if max_bytes is not None else FORMAT_MAX_BYTES[ext]
    limit = min(len(buf), offset + cap)
    result = DELIMITERS[ext](
        buf, offset, limit, True, limit - offset >= cap, buf.find
    )
    label = f"{ext.upper()}@0x{offset:08X}: {result.message}"
    if result.status != ACCEPT:
        return None, label
    size = result.end - offset
    if size < MIN_FILE_BYTES:
        return None, f"{label} — discarded, {size} B < {MIN_FILE_BYTES} B minimum"
    return bytes(buf[offset:result.end]), f"{label} ({size:,} B)"


def carve_png(buf: bytes, offset: int = 0, max_bytes: Optional[int] = None) -> CarveResult:
    """Extract the PNG at *offset*."""
    return _carve("png", buf, offset, max_bytes)


def carve_jpeg(buf: bytes, offset: int = 0, max_bytes: Optional[int] = None) -> CarveResult:
    """Extract the JPEG at *offset*."""
    return _carve("jpg", buf, offset, max_bytes)


def carve_pdf(buf: bytes, offset: int = 0, max_bytes: Optional[int] = None) -> CarveResult:
    """Extract the PDF at *offset*."""
    return _carve("pdf", buf, offset, max_bytes)


def carve_mp3(buf: bytes, offset: int = 0, max_bytes: Optional[int] = None) -> CarveResult:
    """Extract the MP3 at *offset*."""
    return _carve("mp3", buf, offset, max_bytes)


def carve_gif(buf: bytes, offset: int = 0, max_bytes: Optional[int] = None) -> CarveResult:
    """Extract the GIF at *offset*."""
    return _carve("gif", buf, offset, max_bytes)


def carve_zip(buf: bytes, offset: int = 0, max_bytes: Optional[int] = None) -> CarveResult:
    """Extract the ZIP-based archive at *offset*."""
    return _carve("zip", buf, offset, max_bytes)
