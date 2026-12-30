"""Reassembles fragmented PNG, ZIP and DOCX files from stored blocks.

A file is followed from its header, cluster by cluster.  Where the data stops
matching, other stored clusters are tried, and one is used only if the format's
own checksum then matches:

  PNG       CRC-32 of the chunk that crosses the break
  ZIP/DOCX  positions, names and CRC-32 values from the central directory

Model predictions only decide which clusters are tried first.  They are never a
reason to accept one, and neither is lying next to each other on the disk.

A file system may use smaller clusters than the blocks that were classified, so
a file that cannot be completed is tried again with clusters down to 512 bytes.

Limits that keep the search small: at most one break inside a single PNG chunk
or ZIP entry (any number per file), a time limit for each file, and a limit on
alternatives.  No bytes are ever made up.  If two different files would both
pass, neither is reported.
"""

from __future__ import annotations

import hashlib
import logging
import struct
import time
import zlib
from dataclasses import dataclass, replace
from typing import Any, Callable, Dict, Iterator, List, Optional, Sequence, Set, Tuple

from ..parsers import FORMAT_MAX_BYTES, MIN_FILE_BYTES
from .fragment_store import EXCLUDED, FragmentStore
from .validation import (
    EntryCheck, PngImageData, Validation, ZipEntry, checkable, parse_central_directory,
    validate_png, validate_zip,
)

log = logging.getLogger("smart_autopsy.ml.reconstruction")

SUPPORTED_TYPES = ("PNG", "ZIP", "DOCX")
VALIDATED, INCONCLUSIVE, CONTIGUOUS = "validated", "inconclusive", "contiguous"

SECONDS_PER_FILE = 60.0
MAX_BRANCHES = 64          # alternatives followed at one break
_SECTOR = 512              # file systems start clusters at a sector boundary

_PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
_PNG_CHUNKS = (
    b"IDAT", b"IEND", b"PLTE", b"tRNS", b"cHRM", b"gAMA", b"iCCP", b"sBIT", b"sRGB", b"cICP",
    b"mDCV", b"cLLI", b"tEXt", b"zTXt", b"iTXt", b"bKGD", b"hIST", b"pHYs", b"sPLT", b"eXIf",
    b"tIME", b"acTL", b"fcTL", b"fdAT", b"iDOT", b"caBX", b"oFFs", b"pCAL", b"sCAL", b"sTER",
)
# With this much of a chunk already known, a CRC match cannot be explained by
# a chunk of some other image that happens to start at the same position.
_STRONG_PREFIX = 8


class Cancelled(Exception):
    """The user stopped the analysis."""


class _GiveUp(Exception):
    """The search limit for one file was reached."""


@dataclass(frozen=True)
class Attempt:
    """Outcome of trying to reassemble one file."""

    kind: str                      # PNG or ZIP while searching, final type afterwards
    status: str
    start_offset: Optional[int]    # source offset of the file header
    reason: str
    method: str = ""
    data: bytes = b""              # only for validated files
    extents: Tuple[Dict[str, int], ...] = ()   # file offset, disk offset, length
    checks: Tuple[str, ...] = ()
    verified_bytes: int = 0        # how far the file could be followed
    retry: bool = False            # smaller clusters may still give a result


# ─────────────────────────────────────────────────────────────────────────────
# CRC-32 arithmetic
# ─────────────────────────────────────────────────────────────────────────────
# crc(A + B) == shift(crc(A), len(B)) ^ crc(B), where shift is linear over bits.
# So the CRC of every possible combination of clusters follows from one CRC per
# cluster, without reading the data again.

def _square(matrix: List[int]) -> List[int]:
    return [_times(matrix, column) for column in matrix]


def _times(matrix: Sequence[int], value: int) -> int:
    result, bit = 0, 0
    while value:
        if value & 1:
            result ^= matrix[bit]
        value >>= 1
        bit += 1
    return result


def _powers() -> List[List[int]]:
    matrix = [0xEDB88320] + [1 << bit for bit in range(31)]   # one zero bit
    for _ in range(3):
        matrix = _square(matrix)                               # one zero byte
    result = []
    for _ in range(32):
        result.append(matrix)
        matrix = _square(matrix)
    return result


_POWERS = _powers()


def crc_shift(crc: int, length: int) -> int:
    """Return what *crc* contributes once *length* more bytes follow it."""
    power = 0
    while length:
        if length & 1:
            crc = _times(_POWERS[power], crc)
        length >>= 1
        power += 1
    return crc


def _shift_table(length: int) -> Any:
    """Return lookup tables that apply crc_shift to a whole array."""
    import numpy as np

    columns = [crc_shift(1 << bit, length) for bit in range(32)]
    return np.array([[_times(columns[8 * byte:8 * byte + 8], value) for value in range(256)]
                     for byte in range(4)], np.uint32)


def _shift_all(table: Any, crcs: Any) -> Any:
    return (table[0][crcs & 255] ^ table[1][(crcs >> 8) & 255]
            ^ table[2][(crcs >> 16) & 255] ^ table[3][crcs >> 24])


# ─────────────────────────────────────────────────────────────────────────────
# Clusters
# ─────────────────────────────────────────────────────────────────────────────

class _Clusters:
    """All completely stored clusters of one size whose offset has the same alignment.

    A cluster is as large as a block or smaller.  Its position follows the file's
    header, because a partition does not have to start on the block grid.
    """

    def __init__(self, store: FragmentStore, size: int, phase: int, preferred: Any) -> None:
        import numpy as np

        block = store.block_size
        offsets = np.array(store.offsets, np.int64)
        inside = np.arange(phase, block, size)      # cluster starts within a block
        at = (np.arange(store.count)[:, None] * block + inside).ravel()
        first, last = at // block, (at + size - 1) // block
        # A cluster that reaches into the next block needs that block to be adjacent.
        whole = last < store.count
        whole[whole] = (offsets[last[whole]] - offsets[first[whole]]
                        == (last[whole] - first[whole]) * block)
        at, first, last = at[whole], first[whole], last[whole]
        self.store, self.phase, self.size = store, phase, size
        self.disk = offsets[first] + at % block     # source offset of each cluster
        self.at = at                                # its position in the store
        self.first, self.last = first.astype(np.int32), last.astype(np.int32)   # its slots
        self.count = len(at)
        self.raw = np.frombuffer(store.data, np.uint8)
        self.view = memoryview(store.data)
        self.preferred = preferred[first] | preferred[last]
        self._crcs = None
        self.refresh()

    def refresh(self) -> None:
        """Recalculate which clusters are still free to use."""
        import numpy as np

        claimed = (np.frombuffer(bytes(self.store.flags), np.uint8) & EXCLUDED) != 0
        self.free = ~(claimed[self.first] | claimed[self.last])
        # run[i]: how many free clusters end at i without a gap between them
        index = np.arange(self.count)
        breaks = np.ones(self.count, bool)
        breaks[1:] = np.diff(self.disk) != self.size
        starts = np.maximum.accumulate(np.where(breaks, index, 0)) if self.count else index
        used = np.maximum.accumulate(np.where(self.free, -1, index)) if self.count else index
        self.run = index - np.maximum(starts - 1, used)

    def release(self) -> None:
        self.view.release()
        self.raw = None

    def find(self, offset: int) -> Optional[int]:
        """Return the free cluster that starts at source *offset*."""
        import numpy as np

        index = int(np.searchsorted(self.disk, offset))
        if index < self.count and self.disk[index] == offset and self.free[index]:
            return index
        return None

    def following(self, index: int, count: int) -> int:
        """Return how many of the next *count* clusters continue *index* directly."""
        end = min(index + count, self.count - 1)
        while end > index and self.run[end] <= end - index:
            end -= 1 if self.run[end] == 0 else int(self.run[end])
        return end - index

    def bytes(self, index: int, start: int = 0, stop: Optional[int] = None) -> memoryview:
        at = int(self.at[index])
        return self.view[at + start:at + (self.size if stop is None else stop)]

    @property
    def crcs(self) -> Any:
        """CRC-32 of each whole cluster."""
        import numpy as np

        if self._crcs is None:
            self._crcs = np.fromiter(
                (zlib.crc32(self.view[at:at + self.size]) for at in self.at.tolist()),
                np.uint32, self.count)
        return self._crcs


class _Path:
    """The clusters chosen so far, in file order."""

    def __init__(self, first: int) -> None:
        self.items = [first]
        self.used = {first}

    def cut(self, length: int) -> None:
        self.used.difference_update(self.items[length:])
        del self.items[length:]

    def extend(self, items: Sequence[int]) -> bool:
        """Add clusters.  A cluster cannot occur twice in one file."""
        if len(set(items)) != len(items) or not self.used.isdisjoint(items):
            return False
        self.items.extend(items)
        self.used.update(items)
        return True


# ─────────────────────────────────────────────────────────────────────────────
# Search shared by both formats
# ─────────────────────────────────────────────────────────────────────────────

class _Search:
    """Depth-first search for the cluster order of one file."""

    method = ""
    kind = ""

    def __init__(self, clusters: _Clusters, first: int, tick: Callable[[], None]) -> None:
        self.clusters = clusters
        self.size = clusters.size
        self.path = _Path(first)
        self.start = int(clusters.disk[first])
        self.tick = tick                 # raises Cancelled or _GiveUp
        self.solutions: List[Tuple[Tuple[int, ...], int]] = []
        self.limited = False             # some alternatives were not followed
        self.reached = 0                 # verified length of the best partial path
        self.best: List[int] = [first]

    def root(self) -> Any:
        raise NotImplementedError

    def options(self, state: Any) -> Iterator[Tuple[List[int], Any]]:
        """Yield (clusters to add, next state) for a state that is not final."""
        raise NotImplementedError

    def verified(self, state: Any) -> int:
        """Return how many bytes of the file are verified in *state*."""
        raise NotImplementedError

    def complete(self, state: Any) -> bool:
        raise NotImplementedError

    def assemble(self, items: Sequence[int], length: int) -> bytes:
        return b"".join(self.clusters.bytes(index) for index in items)[:length]

    def run(self) -> None:
        """Fill ``solutions`` with every different file that can be completed."""
        digests: Set[bytes] = set()
        root = self.root()
        stack = [(len(self.path.items), self.options(root))]
        while stack:
            self.tick()
            length, options = stack[-1]
            self.path.cut(length)
            step = next(options, None)
            if step is None:
                stack.pop()
                continue
            items, state = step
            if not self.path.extend(items):
                continue
            done = self.verified(state)
            if done > self.reached:
                self.reached, self.best = done, list(self.path.items)
            if not self.complete(state):
                stack.append((len(self.path.items), self.options(state)))
                continue
            digest = hashlib.sha256(self.assemble(self.path.items, done)).digest()
            if digest not in digests:
                digests.add(digest)
                self.solutions.append((tuple(self.path.items), done))
                if len(self.solutions) > 1:
                    return               # ambiguous: no need to look further

    def nearest(self, items: Any) -> List[int]:
        """Order clusters by distance on the disk, following ones first."""
        here = int(self.clusters.disk[self.path.items[-1]])
        ordered = sorted(items, key=lambda index: (
            self.clusters.disk[index] < here, abs(int(self.clusters.disk[index]) - here)))
        if len(ordered) > MAX_BRANCHES:
            self.limited = True
        return ordered[:MAX_BRANCHES]

    def distinct(self, choices: Sequence[Tuple[List[int], Any]]) -> Iterator[Tuple[List[int], Any]]:
        """Drop choices whose clusters have the same contents as an earlier one."""
        seen: Set[bytes] = set()
        for items, state in choices:
            digest = hashlib.sha256()
            for index in items:
                digest.update(self.clusters.bytes(index))
            if digest.digest() not in seen:
                seen.add(digest.digest())
                yield items, state


# ─────────────────────────────────────────────────────────────────────────────
# PNG
# ─────────────────────────────────────────────────────────────────────────────

class _PngSearch(_Search):
    """State: (file offset of the next chunk, image checks so far, finished)."""

    kind = "PNG"
    method = "PNG chunk CRC-32 matching with continuous image decoding"

    def root(self) -> Any:
        return 8, PngImageData(), False

    def verified(self, state: Any) -> int:
        return state[0]

    def complete(self, state: Any) -> bool:
        return state[2]

    def _known(self, start: int, stop: int) -> bytes:
        """Return file bytes from the chosen clusters."""
        first, last = start // self.size, (stop - 1) // self.size
        data = b"".join(self.clusters.bytes(index) for index in self.path.items[first:last + 1])
        return data[start - first * self.size:stop - first * self.size]

    def options(self, state: Any) -> Iterator[Tuple[List[int], Any]]:
        offset, image, _ = state
        available = len(self.path.items) * self.size - offset
        if available < 8:
            # The next chunk header is cut by, or starts at, a cluster boundary.
            head = self._known(offset, offset + available) if available else b""
            for index in self._header_clusters(head):
                yield [index], state
            return
        length, kind = struct.unpack(">I4s", self._known(offset, offset + 8))
        end = offset + 12 + length
        if end > FORMAT_MAX_BYTES["png"] or not kind.isalpha():
            return
        needed = (end - 1) // self.size + 1 - len(self.path.items)
        choices = [[]] if needed <= 0 else self._chunk_clusters(offset, end, needed)
        for items in choices:
            if not self.path.extend(items):
                continue
            body = self._known(offset + 4, end)
            self.path.cut(len(self.path.items) - len(items))
            if zlib.crc32(body[:-4]) != int.from_bytes(body[-4:], "big"):
                continue
            following = image.copy()
            if following.chunk(kind, body[4:-4]):
                yield items, (end, following, kind == b"IEND")

    def _header_clusters(self, head: bytes) -> Iterator[int]:
        """Yield clusters that could continue a chunk header starting with *head*."""
        import numpy as np

        clusters = self.clusters
        last = self.path.items[-1]
        adjacent = last + 1 if clusters.following(last, 1) else None
        missing = 8 - len(head)
        columns = [np.full(clusters.count, value, np.uint32) for value in head]
        columns += [clusters.raw[clusters.at + i].astype(np.uint32) for i in range(missing)]
        length = columns[0] << 24 | columns[1] << 16 | columns[2] << 8 | columns[3]
        kind = columns[4] << 24 | columns[5] << 16 | columns[6] << 8 | columns[7]
        known = np.array([int.from_bytes(name, "big") for name in _PNG_CHUNKS], np.uint32)
        fits = np.isin(kind, known) & (length < FORMAT_MAX_BYTES["png"]) & clusters.free
        if adjacent is not None:
            yield adjacent          # may be a chunk type that is not in the list
            fits[adjacent] = False
        for tier in (clusters.preferred, ~clusters.preferred):
            choices = [([index], None) for index in self.nearest(np.flatnonzero(fits & tier).tolist())]
            for items, _ in self.distinct(choices):
                yield items[0]

    def _chunk_clusters(self, offset: int, end: int, needed: int) -> Iterator[List[int]]:
        """Yield cluster lists that make the chunk at *offset* match its CRC."""
        clusters, size = self.clusters, self.size
        last = self.path.items[-1]
        known = len(self.path.items) * size
        crc_at = end - 4                          # file offset of the stored CRC
        joined = clusters.following(last, needed)

        # Everything directly after the current cluster, if it matches.
        crc = zlib.crc32(self._known(offset + 4, min(known, crc_at)))
        prefix = [crc]                            # CRC with 0, 1, 2 … joined clusters
        for step in range(1, joined + 1):
            stop = min(size, crc_at - known - (step - 1) * size)
            crc = zlib.crc32(clusters.bytes(last + step, 0, max(stop, 0)), crc)
            prefix.append(crc)
        if joined == needed:
            items = list(range(last + 1, last + 1 + needed))
            tail = b"".join(clusters.bytes(index) for index in ([last] + items)[-2:])
            stored = tail[len(tail) - (known + needed * size - crc_at):][:4]
            if int.from_bytes(stored, "big") == prefix[needed]:
                yield items
                if known - offset - 8 >= _STRONG_PREFIX:
                    return

        for tier in (clusters.preferred, ~clusters.preferred):
            found = self._jumps(prefix, joined, needed, known, crc_at, tier & clusters.free)
            matched = False
            for items, _ in self.distinct(found):
                matched = True
                yield items
            if matched and known - offset - 8 >= _STRONG_PREFIX:
                return

    def _jumps(self, prefix: List[int], joined: int, needed: int, known: int, crc_at: int,
               allowed: Any) -> List[Tuple[List[int], None]]:
        """Find runs of clusters elsewhere that complete the chunk.

        The chunk still needs *needed* clusters.  The first ones may follow the
        current cluster directly; the others are one unbroken run somewhere
        else that ends in an *allowed* cluster.
        """
        import numpy as np

        clusters, size = self.clusters, self.size
        last = self.path.items[-1]
        # The stored CRC starts in the last cluster, or just before it ends there.
        tail = crc_at - known - (needed - 1) * size       # data bytes in the last cluster
        split = tail < 0                                  # CRC itself is cut in two
        found: List[Tuple[int, int]] = []                 # (end cluster, run length)

        if split:
            # Only the end of the CRC is missing after needed - 1 clusters.
            if joined >= needed - 1:
                before = last + needed - 1
                expected = prefix[needed - 1].to_bytes(4, "big")
                if clusters.bytes(before, size + tail) == expected[:-tail]:
                    fits = allowed.copy()
                    for i, value in enumerate(expected[-tail:]):
                        fits &= clusters.raw[clusters.at + i] == value
                    found += [(index, 1) for index in np.flatnonzero(fits).tolist()]
            ends = np.flatnonzero(allowed & (clusters.run >= 2))
            data_ends, part, extra = ends - 1, size + tail, 1
            pieces = [clusters.raw[clusters.at[ends - 1] + size + i] if i < 0
                      else clusters.raw[clusters.at[ends] + i] for i in range(tail, tail + 4)]
        else:
            ends = np.flatnonzero(allowed)
            data_ends, part, extra = ends, tail, 0
            pieces = [clusters.raw[clusters.at[ends] + tail + i] for i in range(4)]

        if len(ends):
            stored = np.zeros(len(ends), np.uint32)
            for piece in pieces:
                stored = stored << 8 | piece.astype(np.uint32)
            view = clusters.view
            partial = np.fromiter(
                (zlib.crc32(view[at:at + part]) for at in clusters.at[data_ends].tolist()),
                np.uint32, len(ends))
            self.tick()
            by_part, by_size = _shift_table(part), _shift_table(size)
            whole = np.zeros(clusters.count, np.uint32)    # CRC of the clusters before
            for run in range(1 + extra, needed + 1):
                self.tick()
                full = run - 1 - extra                     # whole data clusters in the run
                if full:
                    shifted = np.zeros(clusters.count, np.uint32)
                    shifted[1:] = _shift_all(by_size, whole[:-1])
                    whole = shifted ^ clusters.crcs
                if needed - run > joined:
                    continue
                before = whole[np.maximum(data_ends - 1, 0)] if full else np.zeros(len(ends), np.uint32)
                crc = crc_shift(prefix[needed - run], full * size + part)
                match = (_shift_all(by_part, before) ^ partial ^ np.uint32(crc)) == stored
                match &= clusters.run[ends] >= run
                found += [(index, run) for index in ends[match].tolist()]

        lengths: Dict[int, List[int]] = {}
        for index, run in found:
            lengths.setdefault(index, []).append(run)
        return [
            (list(range(last + 1, last + 1 + needed - run)) + list(range(index - run + 1, index + 1)),
             None)
            for index in self.nearest(lengths) for run in lengths[index]
        ]


# ─────────────────────────────────────────────────────────────────────────────
# ZIP / DOCX
# ─────────────────────────────────────────────────────────────────────────────

@dataclass(frozen=True)
class _ZipPlan:
    """What the end of an archive says about the whole of it."""

    entries: Tuple[ZipEntry, ...]     # by offset
    directory: int                    # file offset of the central directory
    length: int                       # of the whole file
    directory_disk: int               # source offset of the central directory


class _ZipSearch(_Search):
    """State: number of entries verified so far."""

    kind = "ZIP"
    method = "ZIP central directory positions with CRC-32 of every entry"

    def __init__(self, clusters: _Clusters, first: int, tick: Callable[[], None],
                 plan: _ZipPlan, headers: Dict[int, List[int]]) -> None:
        super().__init__(clusters, first, tick)
        self.plan = plan
        self.headers = headers        # source offsets of local headers, by position in cluster
        self.directory_cluster = clusters.find(
            plan.directory_disk - plan.directory % clusters.size)

    def root(self) -> Any:
        return 0

    def verified(self, state: Any) -> int:
        entries = self.plan.entries
        if state == len(entries):
            return self.plan.length
        return entries[state].offset

    def complete(self, state: Any) -> bool:
        return state == len(self.plan.entries)

    def options(self, state: Any) -> Iterator[Tuple[List[int], Any]]:
        plan, size = self.plan, self.size
        entry = plan.entries[state]
        final = state + 1 == len(plan.entries)
        end = plan.directory if final else plan.entries[state + 1].offset
        check = EntryCheck(entry, end - entry.offset)
        have = len(self.path.items)
        # Up to and including the cluster where the next header starts.
        needed = end // size + 1 - have
        if needed <= 0:
            if final and self.path.items[-1] != self.directory_cluster:
                return
            if self._check(check, entry.offset % size, self.path.items[entry.offset // size:]):
                yield from self._finish([], state, final)
            return
        if self.directory_cluster is None:
            return
        inside = self.path.items[entry.offset // size:]
        if not self._feed(check, entry.offset % size, inside):
            return
        found = []
        for target in self._targets(end, needed, None if final else plan.entries[state + 1]):
            for items in self._splits(check, needed, target):
                found.append((items, None))
                break                 # the checksum matches: other splits are the same data
        for items, _ in self.distinct(found):
            yield from self._finish(items, state, final)

    def _finish(self, items: List[int], state: int, final: bool) -> Iterator[Tuple[List[int], Any]]:
        if final:
            # The directory was read as one piece, so its clusters are adjacent.
            count = (self.plan.length - 1) // self.size - self.plan.directory // self.size
            if self.clusters.following(self.directory_cluster, count) < count:
                return
            items = items + list(range(self.directory_cluster + 1,
                                       self.directory_cluster + 1 + count))
        yield items, state + 1

    def _targets(self, end: int, needed: int, entry: Optional[ZipEntry]) -> List[int]:
        """Return clusters that can hold the header at file offset *end*."""
        if entry is None:
            return [self.directory_cluster]
        clusters, last = self.clusters, self.path.items[-1]
        found = []
        if clusters.following(last, needed) == needed:
            found.append(last + needed)
        position = end % self.size
        others = []
        for offset in self.headers.get((clusters.phase + position) % self.size, ()):
            index = clusters.find(offset - position)
            if index is not None and index not in found and index not in self.path.used \
                    and self._names(index, position, entry):
                others.append(index)
        return found + self.nearest(others)

    def _names(self, index: int, position: int, entry: ZipEntry) -> bool:
        """Whether the local header in this cluster is the one for *entry*."""
        head = bytes(self.clusters.bytes(index, position))
        fixed = struct.pack("<HHI", entry.flags, entry.method, entry.stamp)
        return (head[6:14] == fixed[:len(head[6:14])]
                and head[30:30 + len(entry.name)] == entry.name[:max(len(head) - 30, 0)])

    def _feed(self, check: EntryCheck, start: int, items: Sequence[int]) -> bool:
        for index in items:
            self.tick()
            if not check.feed(bytes(self.clusters.bytes(index, start))):
                return False
            start = 0
        return True

    def _check(self, check: EntryCheck, start: int, items: Sequence[int]) -> bool:
        return self._feed(check, start, items) and check.done()

    def _splits(self, check: EntryCheck, needed: int, target: int) -> Iterator[List[int]]:
        """Yield ways to reach *target* with one break that match the checksum."""
        clusters, last = self.clusters, self.path.items[-1]
        before = check.copy()         # after the clusters that follow directly
        joined = clusters.following(last, needed - 1)
        for step in range(joined + 1):
            if step and not self._feed(before, 0, [last + step]):
                return
            run = needed - step
            if clusters.run[target] < run:
                continue
            items = list(range(target - run + 1, target + 1))
            if self._check(before.copy(), 0, items):
                yield list(range(last + 1, last + 1 + step)) + items


# ─────────────────────────────────────────────────────────────────────────────
# Engine
# ─────────────────────────────────────────────────────────────────────────────

class Reconstructor:
    """Tries to reassemble every fragmented file whose header was stored.

    preferred  — boolean array: blocks to try first, from the predictions
    recovered  — source offsets of files that were already recovered intact
    """

    def __init__(
        self, store: FragmentStore, types: Sequence[str], preferred: Any,
        recovered: Set[int], cancelled: Callable[[], bool],
        seconds_per_file: float = SECONDS_PER_FILE,
    ) -> None:
        self.store = store
        self.types = frozenset(types)
        self.preferred = preferred
        self.recovered = recovered
        self.cancelled = cancelled
        self.seconds = seconds_per_file
        self._clusters: Dict[Tuple[int, int], _Clusters] = {}
        self._ends: List[int] = []               # where the pieces of proven files end
        self.sizes = [store.block_size]          # cluster sizes, in the order they are tried
        while self.sizes[-1] > _SECTOR:
            self.sizes.append(self.sizes[-1] // 2)

    # ── Shared helpers ────────────────────────────────────────────────────

    def _view(self, size: int, offset: int) -> _Clusters:
        """Return the clusters of *size* bytes that are aligned with *offset*."""
        key = size, offset % size
        if key not in self._clusters:
            if len(self._clusters) >= len(self.sizes) + 1:   # each one needs memory
                self._clusters.pop(next(iter(self._clusters))).release()
            self._clusters[key] = _Clusters(self.store, *key, self.preferred)
        return self._clusters[key]

    def _each_size(self, solve: Callable[[int], Attempt]) -> Attempt:
        """Try one cluster size after the other until the outcome is clear."""
        best = None
        for size in self.sizes:
            attempt = solve(size)
            if attempt.status != INCONCLUSIVE:
                return self._claim(attempt)
            if best is None or attempt.verified_bytes >= best.verified_bytes:
                best = attempt
            if not attempt.retry:
                break
        return best

    def _limit(self) -> Callable[[], None]:
        deadline = time.monotonic() + self.seconds

        def tick() -> None:
            if self.cancelled():
                raise Cancelled
            if time.monotonic() > deadline:
                raise _GiveUp

        return tick

    def close(self) -> None:
        for clusters in self._clusters.values():
            clusters.release()
        self._clusters.clear()

    # ── Finding files ─────────────────────────────────────────────────────

    def run(self, on_total: Callable[[int], None] = lambda _: None) -> Iterator[Attempt]:
        """Yield one Attempt for each file header or archive end found."""
        if not self.store.count:
            return
        images = [offset for offset in self.store.find_all(_PNG_SIGNATURE)
                  if offset % _SECTOR == 0 and offset not in self.recovered] \
            if "PNG" in self.types else []
        archives = list(self.store.find_all(b"PK\x05\x06")) \
            if self.types & {"ZIP", "DOCX"} else []
        on_total(len(images) + len(archives))
        for offset in images:
            yield self._png(offset)
        if archives:
            headers = list(self.store.find_all(b"PK\x03\x04"))
            for offset in archives:
                yield self._zip(offset, headers)
        # Nothing more is searched, so these blocks count as accounted for too.
        size = self.store.block_size
        for end in self._ends:
            slot = self.store.slot_at(end - 1)
            if slot is not None:
                self.store.exclude(self.store.offsets[slot], self.store.offsets[slot] + size)

    def _png(self, offset: int) -> Attempt:
        tick = self._limit()

        def solve(size: int) -> Attempt:
            clusters = self._view(size, offset)
            first = clusters.find(offset)
            if first is None:
                return Attempt("PNG", INCONCLUSIVE, offset,
                               "Its first cluster was not stored completely.", retry=True)
            return self._solve(_PngSearch(clusters, first, tick), validate_png)

        return self._each_size(solve)

    def _zip(self, end_record: int, headers: List[int]) -> Attempt:
        def no(reason: str, retry: bool = False) -> Attempt:
            return Attempt("ZIP", INCONCLUSIVE, None, reason, retry=retry)

        store = self.store
        record = store.read(end_record, 22)
        if record is None:
            return no(f"The archive end record at 0x{end_record:X} was not stored completely.")
        disk, _, _, count, cd_size, cd_offset, comment = struct.unpack_from("<HHHHIIH", record, 4)
        directory_disk = end_record - cd_size
        length = cd_offset + cd_size + 22 + comment
        where = f"The archive that ends at 0x{end_record:X}"
        if end_record - cd_size - cd_offset in self.recovered:
            return Attempt("ZIP", CONTIGUOUS, end_record - cd_size - cd_offset,
                           "Already recovered in one piece.")
        if disk or not count or count == 0xFFFF or length > FORMAT_MAX_BYTES["zip"]:
            return no(f"{where} is empty, too large or of an unsupported kind.")
        directory = store.read(directory_disk, cd_size) if directory_disk >= 0 else None
        if directory is None or store.read(end_record, 22 + comment) is None:
            return no(f"{where} has a central directory that was not stored completely.")
        entries = parse_central_directory(directory, count)
        if entries is None:
            return no(f"{where} has a damaged or fragmented central directory.")
        problem = checkable(entries)
        if problem:
            return no(f"{where} cannot be verified: {problem}.")
        entries.sort(key=lambda entry: entry.offset)
        offsets = [entry.offset for entry in entries] + [cd_offset]
        if offsets[0] or any(a >= b for a, b in zip(offsets, offsets[1:])):
            return no(f"{where} has an unsupported layout.")
        if (directory_disk - cd_offset) % _SECTOR:
            return no(f"{where} does not start at a sector boundary.")
        plan = _ZipPlan(tuple(entries), cd_offset, length, directory_disk)
        tick = self._limit()

        def solve(size: int) -> Attempt:
            clusters = self._view(size, directory_disk - cd_offset)
            by_position: Dict[int, List[int]] = {}
            for header in headers:
                by_position.setdefault(header % size, []).append(header)
            attempts = []
            for header in by_position.get(clusters.phase, ()):
                first = clusters.find(header)
                if first is None or header in self.recovered:
                    continue
                search = _ZipSearch(clusters, first, tick, plan, by_position)
                if search._names(first, 0, entries[0]):
                    attempts.append(search)
            if not attempts:
                return no(f"{where} has no stored beginning that matches its central directory.",
                          retry=True)
            if len(attempts) > MAX_BRANCHES:
                return no(f"{where} has too many possible beginnings.")
            results = [self._solve(search, validate_zip) for search in attempts]
            good = [item for item in results if item.status != INCONCLUSIVE]
            if len({item.data for item in good}) > 1:
                return no(f"{where} fits more than one beginning, so the result is ambiguous.")
            if good:
                return good[0]
            best = max(results, key=lambda item: item.verified_bytes)
            return replace(best, retry=all(item.retry for item in results))

        return self._each_size(solve)

    # ── Solving one file ──────────────────────────────────────────────────

    def _solve(self, search: _Search, validate: Callable[[bytes], Validation]) -> Attempt:
        def no(reason: str, retry: bool = False) -> Attempt:
            return Attempt(
                search.kind, INCONCLUSIVE, search.start, reason, search.method,
                extents=self._extents(search.clusters, search.best, max(search.reached, 1)),
                verified_bytes=search.reached, retry=retry)

        try:
            search.run()
        except _GiveUp:
            search.limited = True
        if len(search.solutions) > 1:
            return no("More than one different file passes every check, so the order of "
                      "the fragments is ambiguous.")
        if search.limited:
            return no("The search limit was reached before the order of the fragments "
                      "could be established.")
        if not search.solutions:
            return no(f"No stored fragment continues the file after its first "
                      f"{search.reached:,} verified bytes.", retry=True)
        items, length = search.solutions[0]
        data = search.assemble(items, length)
        extents = self._extents(search.clusters, items, length)
        result = validate(data)
        if not result.ok:
            return no(f"The assembled file failed the final check: {result.reason}.")
        if result.file_type not in self.types:
            return no(f"The file type {result.file_type} was not selected for this scan.")
        if len(data) < MIN_FILE_BYTES:
            return no("The file is smaller than the minimum size for recovery.")
        if len(extents) == 1:
            return Attempt(result.file_type, CONTIGUOUS, search.start,
                           "The file is stored in one piece.", data=data, extents=extents)
        return Attempt(
            result.file_type, VALIDATED, search.start, "All checks passed.", search.method,
            data, extents, result.checks, length)

    def _claim(self, attempt: Attempt) -> Attempt:
        """Keep the blocks of a proven file from being used for any other.

        The block where the file ends stays available, because another file can
        start there if the real clusters are small.
        """
        for extent in attempt.extents:
            end = extent["disk_offset"] + extent["length"]
            self.store.exclude(extent["disk_offset"], end)
            self._ends.append(end)
        for clusters in self._clusters.values():
            clusters.refresh()
        return attempt

    @staticmethod
    def _extents(clusters: _Clusters, items: Sequence[int],
                 length: int) -> Tuple[Dict[str, int], ...]:
        """Describe *items* as runs of adjacent source bytes."""
        size = clusters.size
        extents: List[Dict[str, int]] = []
        for number, index in enumerate(items):
            start = number * size
            part = min(size, length - start)
            if part <= 0:
                break
            disk = int(clusters.disk[index])
            if extents and extents[-1]["disk_offset"] + extents[-1]["length"] == disk:
                extents[-1]["length"] += part
            else:
                extents.append({"file_offset": start, "disk_offset": disk, "length": part})
        return tuple(extents)
