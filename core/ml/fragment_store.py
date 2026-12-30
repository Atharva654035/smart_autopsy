"""Disk-backed store of the source blocks that are waiting for analysis.

Classification is much slower than reading, so blocks are copied to a
temporary workspace on the export drive instead of being held in memory or
read from the evidence again.  Blocks keep their absolute source offset and
are appended in physical order.  Memory use is about 30 bytes per block.
"""

from __future__ import annotations

import logging
import mmap
import os
import shutil
import threading
from array import array
from bisect import bisect_left, bisect_right
from typing import Any, Dict, Iterator, List, Optional, Tuple

log = logging.getLogger("smart_autopsy.ml.store")

TOP_CLASSES = 3                          # scores kept for each block
CLASSIFIED, EXCLUDED, PADDING = 1, 2, 4  # flags
_SPACE_CHECK_BYTES = 64 * 1024 * 1024


class FragmentStore:
    """Blocks of one scan, addressed by slot number or by source offset."""

    def __init__(self, folder: str, block_size: int, max_bytes: int, reserve_bytes: int) -> None:
        self.folder = folder
        self.block_size = block_size
        self.max_blocks = max_bytes // block_size
        self.reserve_bytes = reserve_bytes
        self.path = os.path.join(folder, "blocks.bin")

        self.offsets = array("q")        # source offset of each slot, ascending
        self.flags = bytearray()
        self.classes = array("B")        # TOP_CLASSES label numbers per slot
        self.scores = array("f")
        self.count = 0                   # slots that are completely written

        self.blank_blocks = 0            # padding: never classified
        self.padding_kept = 0            # blank blocks that are stored all the same
        self.incomplete_blocks = 0       # cut by a read gap or the end of data
        self.not_stored = 0              # refused because the workspace was full

        self._lock = threading.Lock()
        self._next: Optional[int] = None   # source offset of the next new byte
        self._tail = b""                   # start of a block that is not complete
        self._since_check = 0
        self._full = False
        self._map: Optional[mmap.mmap] = None

        os.mkdir(folder, 0o700)
        try:
            self._writer = open(self.path, "xb", buffering=0)
            self._reader = open(self.path, "rb", buffering=0)
        except OSError:
            self.close()
            raise

    # ── Filling (scan thread) ─────────────────────────────────────────────

    def feed(self, window_offset: int, window: bytes) -> None:
        """Take one scanner window.  Its overlap with earlier windows is skipped."""
        if self._next is None or window_offset > self._next:
            self.end_segment()           # never join data across a gap
            self._next = window_offset
        fresh = window[self._next - window_offset:]
        data = self._tail + fresh
        base = self._next - len(self._tail)
        self._next += len(fresh)

        size = self.block_size
        pos = -base % size               # blocks sit on a fixed grid
        if pos + size > len(data):
            self._tail = data
            return
        if pos:
            self.incomplete_blocks += 1
        run = pos
        while pos + size <= len(data):
            block = data[pos:pos + size]
            if block[16:] == block[:-16]:   # one short pattern repeated: padding
                self.blank_blocks += 1
                self._append(base + run, data[run:pos])
                self._keep_padding(base + pos, block)
                run = pos + size
            pos += size
        self._append(base + run, data[run:pos])
        self._tail = data[pos:]

    def end_segment(self) -> None:
        """Drop a block that was cut off by a gap or by the end of the data."""
        if self._tail:
            self.incomplete_blocks += 1
            self._tail = b""

    def _append(self, offset: int, data: bytes, flag: int = 0) -> None:
        size = self.block_size
        wanted = len(data) // size
        if not wanted:
            return
        if not self._full and (not self.count or self._since_check >= _SPACE_CHECK_BYTES):
            self._since_check = 0
            if shutil.disk_usage(self.folder).free < self.reserve_bytes:
                self._full = True
        room = 0 if self._full else min(wanted, self.max_blocks - self.count)
        if room < wanted:
            if not self.not_stored:
                log.warning("The fragment workspace is full; later blocks are not analysed.")
            self.not_stored += wanted - room
        if not room:
            return
        view = memoryview(data)[:room * size]
        self._since_check += len(view)
        while view:
            view = view[self._writer.write(view):]
        with self._lock:
            self.offsets.extend(range(offset, offset + room * size, size))
            self.flags.extend(bytes([flag]) * room)
            self.classes.extend(bytes(room * TOP_CLASSES))
            self.scores.extend([0.0] * (room * TOP_CLASSES))
            self.count += room
            self.padding_kept += room if flag else 0

    def _keep_padding(self, offset: int, block: bytes) -> None:
        """Store a blank block if it directly follows data.

        Files start at a 512-byte sector, not always on the grid of larger blocks.
        Then the last cluster of a file can reach into the blank block after it.
        """
        if (self.block_size <= 512 or self._full or not 0 < self.count < self.max_blocks
                or self.offsets[-1] != offset - self.block_size or self.flags[-1] & PADDING):
            return
        self._append(offset, block, PADDING)

    def exclude(self, start: int, end: int) -> None:
        """Exclude blocks that lie completely inside a file already accounted for."""
        with self._lock:
            first = bisect_left(self.offsets, start)
            last = bisect_right(self.offsets, end - self.block_size)
            for slot in range(first, last):
                self.flags[slot] |= EXCLUDED

    # ── Classification (worker thread) ────────────────────────────────────

    def pending(self, first: int, limit: int) -> Tuple[List[int], bytes, int]:
        """Return (slots, their data, next slot) for blocks still to classify."""
        size = self.block_size
        with self._lock:
            last = min(self.count, first + limit)
            slots = [slot for slot in range(first, last) if not self.flags[slot]]
        if not slots:
            return [], b"", last
        self._reader.seek(first * size)
        data = b""
        while len(data) < (last - first) * size:
            part = self._reader.read((last - first) * size - len(data))
            if not part:
                raise OSError("the fragment workspace was shortened")
            data += part
        if len(slots) != last - first:
            data = b"".join(data[(slot - first) * size:(slot - first + 1) * size]
                            for slot in slots)
        return slots, data, last

    def set_classes(self, slot: int, classes: List[int], scores: List[float]) -> None:
        at = slot * TOP_CLASSES
        with self._lock:
            self.classes[at:at + TOP_CLASSES] = array("B", classes)
            self.scores[at:at + TOP_CLASSES] = array("f", scores)
            self.flags[slot] |= CLASSIFIED

    def top(self, slot: int) -> List[Tuple[int, float]]:
        """Return the best (label number, score) pairs of a classified block."""
        at = slot * TOP_CLASSES
        return list(zip(self.classes[at:at + TOP_CLASSES], self.scores[at:at + TOP_CLASSES]))

    def fragment(self, slot: int, labels: Tuple[str, ...], source: str,
                 investigation: Optional[str]) -> Dict[str, Any]:
        """Return the full metadata record of one classified block."""
        (best, score), *others = self.top(slot)
        offset = self.offsets[slot]
        return {
            "fragment_id": f"F{offset // self.block_size:010d}",
            "source": source,
            "offset": offset,
            "block_size": self.block_size,
            "predicted_type": labels[best],
            "score": round(score, 4),
            "alternatives": [[labels[number], round(value, 4)] for number, value in others],
            "readability": "readable",    # unreadable areas never become blocks
            "investigation_id": investigation,
        }

    # ── Random access (after the scan) ────────────────────────────────────

    def seal(self) -> None:
        """End writing and open the data for random access."""
        self.end_segment()
        self._writer.close()
        if self.count and self._map is None:
            self._map = mmap.mmap(self._reader.fileno(), self.count * self.block_size,
                                  access=mmap.ACCESS_READ)

    @property
    def data(self) -> mmap.mmap:
        if self._map is None:
            raise ValueError("the fragment store has no sealed data")
        return self._map

    def slot_at(self, offset: int) -> Optional[int]:
        """Return the slot that holds the source byte at *offset*, if stored."""
        slot = bisect_right(self.offsets, offset) - 1
        if slot < 0 or offset >= self.offsets[slot] + self.block_size:
            return None
        return slot

    def read(self, offset: int, length: int) -> Optional[bytes]:
        """Return source bytes, or None unless every one is stored and unclaimed."""
        if length <= 0:
            return b""
        first, last = self.slot_at(offset), self.slot_at(offset + length - 1)
        if first is None or last is None \
                or self.offsets[last] - self.offsets[first] != (last - first) * self.block_size \
                or any(self.flags[slot] & EXCLUDED for slot in range(first, last + 1)):
            return None
        at = first * self.block_size + offset - self.offsets[first]
        return self.data[at:at + length]

    def find_all(self, needle: bytes) -> Iterator[int]:
        """Yield the source offset of each occurrence in unclaimed data."""
        at = self.data.find(needle) if self.count else -1
        while at != -1:
            offset = self.offsets[at // self.block_size] + at % self.block_size
            if self.read(offset, len(needle)) == needle:   # not joined across a gap
                yield offset
            at = self.data.find(needle, at + 1)

    def close(self) -> None:
        """Delete the workspace."""
        for name in ("_map", "_reader", "_writer"):
            handle = getattr(self, name, None)
            if handle is not None:
                try:
                    handle.close()
                except (OSError, BufferError) as exc:
                    log.warning("Could not close the fragment workspace: %s", exc)
        self._map = None
        try:
            if os.path.exists(self.path):
                os.unlink(self.path)
            os.rmdir(self.folder)
        except OSError as exc:
            log.warning("Could not delete the fragment workspace %s: %s", self.folder, exc)
