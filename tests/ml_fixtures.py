"""Synthetic files and fragmented disk images for the ML tests."""

from __future__ import annotations

import io
import os
import random
import shutil
import struct
import tempfile
import zipfile
import zlib
from typing import Dict, List, Sequence, Tuple

LABELS = ("jpg", "png", "zip", "docx", "txt", "gif", "pdf", "mp3", "exe")


def noise(size: int, seed: int) -> bytes:
    return random.Random(seed).randbytes(size)


def png(seed: int = 1, width: int = 120, height: int = 100, idat: int = 8192,
        extra: Sequence[Tuple[bytes, bytes]] = (), level: int = 6, first: int = 0) -> bytes:
    """An RGB image of random pixels, with *idat* bytes in each IDAT chunk.

    *first* sets a different size for the first IDAT chunk.
    """
    def chunk(kind: bytes, data: bytes) -> bytes:
        return struct.pack(">I", len(data)) + kind + data \
            + struct.pack(">I", zlib.crc32(kind + data))

    pixels = noise(width * 3 * height, seed)
    rows = b"".join(bytes([n % 5]) + pixels[n * width * 3:(n + 1) * width * 3]
                    for n in range(height))
    packed = zlib.compress(rows, level)
    return b"\x89PNG\r\n\x1a\n" + chunk(
        b"IHDR", struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    ) + b"".join(chunk(kind, data) for kind, data in extra) + b"".join(
        chunk(b"IDAT", part) for part in ([packed[:first]] if first else [])
        + [packed[at:at + idat] for at in range(first, len(packed), idat)]
    ) + chunk(b"IEND", b"")


def archive(seed: int = 1, sizes: Sequence[int] = (9000, 15000, 700, 22000),
            method: int = zipfile.ZIP_DEFLATED, docx: bool = False, stream: bool = False) -> bytes:
    """A ZIP file; *stream* writes data descriptors instead of sizes up front."""
    words = [noise(6, seed * 1000 + n).hex() for n in range(4000)]
    pick = random.Random(seed)
    names = [f"folder/file_{n}.txt" for n in range(len(sizes))]
    if docx:
        names[:2] = ["[Content_Types].xml", "word/document.xml"]

    class Forward(io.BytesIO):
        def seekable(self) -> bool:
            return False

        def seek(self, *_):
            raise io.UnsupportedOperation

        def tell(self):
            raise io.UnsupportedOperation

    out = Forward() if stream else io.BytesIO()
    with zipfile.ZipFile(out, "w", method) as target:
        for name, size in zip(names, sizes):
            text = " ".join(pick.choice(words) for _ in range(size // 13 + 1))[:size]
            target.writestr(zipfile.ZipInfo(name, (2026, 1, 2, 3, 4, 6)), text, method)
    return out.getvalue()


class Image:
    """A disk image that is filled with unrelated data between the fragments."""

    def __init__(self, blocks: int, seed: int = 99, block: int = 4096, phase: int = 0) -> None:
        self.block, self.phase = block, phase
        self.data = bytearray(noise(blocks * block + phase, seed))

    def offset(self, position: int) -> int:
        return position * self.block + self.phase

    def put(self, content: bytes, pieces: Sequence[Tuple[int, int]]) -> List[Tuple[int, int, int]]:
        """Store *content* as (cluster position, cluster count) pieces.

        The last count may be larger than needed.  Returns the expected
        (file offset, disk offset, length) of each piece.
        """
        expected, at = [], 0
        for position, count in pieces:
            part = content[at:at + count * self.block]
            start = self.offset(position)
            assert part and start + len(part) <= len(self.data)
            self.data[start:start + len(part)] = part
            expected.append((at, start, len(part)))
            at += len(part)
        assert at == len(content), "the pieces do not cover the file"
        return expected


class FakeModel:
    """Stands in for FiFTy: labels a block by its first bytes, or as *default*."""

    def __init__(self, block_size: int = 4096, default: str = "jpg") -> None:
        self.block_size, self.labels, self.default = block_size, LABELS, default
        self.seen = 0
        self.rules: Dict[bytes, str] = {b"\x89PNG": "png", b"PK\x03\x04": "zip"}

    def identity(self) -> dict:
        return {"name": "FiFTy", "version": "test", "file": "fake.h5", "sha256": "00",
                "scenario": 1, "classes": len(LABELS), "block_size": self.block_size,
                "source": "test", "license": "test", "backend": "test", "path": "fake.h5"}

    def predict(self, data: bytes):
        import numpy as np

        count = len(data) // self.block_size
        self.seen += count
        scores = np.full((count, len(LABELS)), 0.02, np.float32)
        for n in range(count):
            label = self.rules.get(data[n * self.block_size:n * self.block_size + 4], self.default)
            scores[n, LABELS.index(label)] = 0.8
        return scores


class TempDir:
    """Temporary folder that is removed when the test ends."""

    def __init__(self, test) -> None:
        self.path = tempfile.mkdtemp(prefix="sa_ml_")
        test.addCleanup(shutil.rmtree, self.path, True)

    def file(self, name: str, data: bytes) -> str:
        path = os.path.join(self.path, name)
        with open(path, "wb") as handle:
            handle.write(data)
        return path
