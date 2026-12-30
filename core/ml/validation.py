"""Final, independent check of a reconstructed file.

A candidate is accepted only if the format's own checksums cover its contents
and all of them match.  Any doubt means rejection.
"""

from __future__ import annotations

import io
import struct
import zipfile
import zlib
from typing import List, NamedTuple, Optional, Tuple

from ..parsers import ACCEPT, delimit_png, delimit_zip

MAX_UNPACKED_BYTES = 1024 * 1024 * 1024
_PIECE = 1 << 20   # decompressed bytes handled at a time


class Validation(NamedTuple):
    ok: bool
    file_type: str = ""
    checks: Tuple[str, ...] = ()   # what was proven
    reason: str = ""               # why it was rejected


# ─────────────────────────────────────────────────────────────────────────────
# PNG
# ─────────────────────────────────────────────────────────────────────────────

_CHANNELS = {0: 1, 2: 3, 3: 1, 4: 2, 6: 4}
_DEPTHS = {0: (1, 2, 4, 8, 16), 2: (8, 16), 3: (1, 2, 4, 8), 4: (8, 16), 6: (8, 16)}
_ADAM7 = ((0, 0, 8, 8), (4, 0, 8, 8), (0, 4, 4, 8), (2, 0, 4, 4),
          (0, 2, 2, 4), (1, 0, 2, 2), (0, 1, 1, 2))


class PngImageData:
    """Checks a PNG's chunks in order as they become known.

    The compressed image must decode to exactly the size that the header
    promises, every row must start with a valid filter byte, and the zlib
    checksum over the whole image must match.
    """

    def __init__(self) -> None:
        self.expected = 0            # decoded size in bytes; 0 before IHDR
        self.stride = 0              # bytes per row, or 0 if interlaced
        self.decoded = 0
        self._zlib = None
        self._closed = False         # a different chunk followed the image data

    def copy(self) -> "PngImageData":
        other = PngImageData()
        other.__dict__.update(self.__dict__)
        if self._zlib is not None:
            other._zlib = self._zlib.copy()
        return other

    def _header(self, data: bytes) -> bool:
        if len(data) != 13:
            return False
        width, height, depth, color, method, filtering, interlace = struct.unpack(">IIBBBBB", data)
        if not width or not height or depth not in _DEPTHS.get(color, ()) \
                or method or filtering or interlace > 1:
            return False
        bits = depth * _CHANNELS[color]
        if interlace:
            for x, y, dx, dy in _ADAM7:
                columns = (width - x + dx - 1) // dx
                rows = (height - y + dy - 1) // dy
                if columns > 0 and rows > 0:
                    self.expected += rows * ((columns * bits + 7) // 8 + 1)
        else:
            self.stride = (width * bits + 7) // 8 + 1
            self.expected = height * self.stride
        return self.expected <= MAX_UNPACKED_BYTES

    def chunk(self, kind: bytes, data: bytes) -> bool:
        """Take the next chunk.  Returns False if it cannot belong here."""
        if not self.expected:
            return kind == b"IHDR" and self._header(data)
        if kind == b"IHDR":
            return False
        if kind == b"IEND":
            return not data and self._zlib is not None and self._zlib.eof \
                and self.decoded == self.expected
        if kind != b"IDAT":
            self._closed = self._closed or self._zlib is not None
            return True
        if self._closed:
            return False
        if self._zlib is None:
            self._zlib = zlib.decompressobj()
        try:
            more = bool(data)
            while more:
                out = self._zlib.decompress(data, _PIECE)
                if self.stride and out[-self.decoded % self.stride::self.stride].translate(
                        None, b"\x00\x01\x02\x03\x04"):
                    return False
                self.decoded += len(out)
                if self._zlib.unused_data or self.decoded > self.expected:
                    return False
                data = self._zlib.unconsumed_tail
                more = bool(data) or len(out) == _PIECE   # output may be pending
        except zlib.error:
            return False
        return True


def validate_png(data: bytes) -> Validation:
    result = delimit_png(data, 0, len(data), True, False, data.find)
    if result.status != ACCEPT or not result.intact or result.end != len(data):
        return Validation(False, reason=f"PNG structure: {result.message}")
    image = PngImageData()
    pos = 8
    while pos < len(data):
        length = struct.unpack_from(">I", data, pos)[0]
        if not image.chunk(data[pos + 4:pos + 8], data[pos + 8:pos + 8 + length]):
            return Validation(False, reason=f"PNG image data is not valid at byte {pos:,}")
        pos += 12 + length
    return Validation(True, "PNG", (
        "every chunk CRC-32 matches",
        "image data decodes to exactly the size stated in the header",
        "zlib Adler-32 over the whole image matches",
    ))


# ─────────────────────────────────────────────────────────────────────────────
# ZIP / DOCX
# ─────────────────────────────────────────────────────────────────────────────

class ZipEntry(NamedTuple):
    """One record of a ZIP central directory."""

    name: bytes
    flags: int
    method: int
    stamp: int
    crc: int
    packed: int
    size: int
    offset: int   # of the local header


def parse_central_directory(data: bytes, count: int) -> Optional[List[ZipEntry]]:
    """Return the entries, or None unless *data* is exactly *count* valid records."""
    entries = []
    pos = 0
    for _ in range(count):
        if data[pos:pos + 4] != b"PK\x01\x02" or pos + 46 > len(data):
            return None
        flags, method, stamp, crc, packed, size, n, m, k, _, _, _, offset = \
            struct.unpack_from("<HHIIIIHHHHHII", data, pos + 8)
        name = data[pos + 46:pos + 46 + n]
        pos += 46 + n + m + k
        if pos > len(data) or not n or 0xFFFFFFFF in (packed, size, offset):
            return None
        entries.append(ZipEntry(name, flags, method, stamp, crc, packed, size, offset))
    return entries if pos == len(data) else None


class EntryCheck:
    """Checks the bytes from one local header up to the next, as they arrive."""

    def __init__(self, entry: ZipEntry, length: int) -> None:
        self.entry = entry
        self._left = length          # bytes of this region not seen yet
        self._head = b""             # local header, until complete
        self._packed: Optional[int] = None   # compressed bytes still expected
        self._tail = b""
        self._crc = self._size = 0
        self._inflate = zlib.decompressobj(-15) if entry.method == 8 else None

    def copy(self) -> "EntryCheck":
        other = EntryCheck.__new__(EntryCheck)
        other.__dict__.update(self.__dict__)
        if self._inflate is not None:
            other._inflate = self._inflate.copy()
        return other

    def _header(self) -> bool:
        """Compare the local header with the central directory."""
        entry = self.entry
        signature, _, flags, method, stamp, crc, packed, size, n, _ = \
            struct.unpack_from("<IHHHIIIIHH", self._head)
        sizes = (crc, packed, size)
        return (signature == 0x04034B50 and (flags, method, stamp)
                == (entry.flags, entry.method, entry.stamp)
                and self._head[30:30 + n] == entry.name
                and (sizes == (entry.crc, entry.packed, entry.size)
                     or bool(flags & 8) and sizes == (0, 0, 0)))

    def feed(self, data: bytes) -> bool:
        """Take the next bytes.  Returns False once they cannot be right."""
        data = data[:self._left]
        self._left -= len(data)
        if self._packed is None:
            self._head += data
            need = 30
            if len(self._head) >= 30:
                need += sum(struct.unpack_from("<HH", self._head, 26))
            if len(self._head) < need:
                return self._head[:4] == b"PK\x03\x04"[:len(self._head)]
            self._head, data = self._head[:need], self._head[need:]
            if not self._header():
                return False
            self._packed = self.entry.packed
        body, rest = data[:self._packed], data[self._packed:]
        self._packed -= len(body)
        self._tail += rest
        if len(self._tail) > 16:
            return False
        if self._inflate is None:
            self._crc = zlib.crc32(body, self._crc)
            self._size += len(body)
            return True
        try:
            more = bool(body)
            while more:
                out = self._inflate.decompress(body, _PIECE)
                self._crc = zlib.crc32(out, self._crc)
                self._size += len(out)
                if self._size > self.entry.size or self._inflate.unused_data:
                    return False
                body = self._inflate.unconsumed_tail
                more = bool(body) or len(out) == _PIECE
        except zlib.error:
            return False
        return True

    def done(self) -> bool:
        """Whether the whole region was seen and matches its checksum."""
        entry = self.entry
        values = struct.pack("<III", entry.crc, entry.packed, entry.size)
        trailers = (values, b"PK\x07\x08" + values) if entry.flags & 8 else (b"",)
        return (self._left == 0 and self._packed == 0
                and (self._inflate is None or self._inflate.eof)
                and self._crc == entry.crc and self._size == entry.size
                and self._tail in trailers)


def checkable(entries: List[ZipEntry]) -> Optional[str]:
    """Return why the archive cannot be verified completely, or None."""
    if any(entry.flags & 0x2041 for entry in entries):
        return "the archive is encrypted, so its contents cannot be verified"
    if any(entry.method not in (0, 8) for entry in entries):
        return "the archive uses a compression method that cannot be verified"
    if any(entry.method == 0 and entry.packed != entry.size for entry in entries):
        return "the central directory is inconsistent"
    if sum(entry.size for entry in entries) > MAX_UNPACKED_BYTES:
        return "the archive unpacks to more than the verification limit"
    return None


def validate_zip(data: bytes) -> Validation:
    result = delimit_zip(data, 0, len(data), True, False, data.find)
    if result.status != ACCEPT or not result.intact or result.end != len(data):
        return Validation(False, reason=f"ZIP structure: {result.message}")
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            start, comment = archive.start_dir, len(archive.comment)
            names = set(archive.namelist())
            count = len(archive.infolist())
            entries = parse_central_directory(data[start:len(data) - 22 - comment], count)
            if not entries:
                return Validation(False, reason="the central directory is not valid")
            problem = checkable(entries)
            if problem:
                return Validation(False, reason=problem)
            broken = archive.testzip()
    except (zipfile.BadZipFile, zlib.error, EOFError, OSError, ValueError,
            RuntimeError, NotImplementedError) as exc:
        return Validation(False, reason=f"the archive cannot be read: {exc}")
    if broken is not None:
        return Validation(False, reason=f"CRC-32 mismatch in {broken}")

    # The entries must cover everything up to the directory, without gaps.
    entries.sort(key=lambda entry: entry.offset)
    ends = [entry.offset for entry in entries[1:]] + [start]
    if entries[0].offset:
        return Validation(False, reason="there is unverified data before the first entry")
    for entry, end in zip(entries, ends):
        check = EntryCheck(entry, end - entry.offset)
        if not check.feed(data[entry.offset:end]) or not check.done():
            return Validation(False, reason="an entry does not match the central directory")
    docx = {"[Content_Types].xml", "word/document.xml"} <= names
    return Validation(True, "DOCX" if docx else "ZIP", (
        f"CRC-32 of all {len(entries)} entries matches",
        "every local header agrees with the central directory",
        "the entries cover the whole file without gaps",
    ))
