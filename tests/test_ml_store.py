"""Acquisition of fragments: offsets, block sizes, gaps, padding and limits."""

from __future__ import annotations

import errno
import os
import unittest
from unittest import mock

from core.ml.fragment_store import EXCLUDED, PADDING, FragmentStore
from core.ml.pipeline import AnalysisScanner
from core.scanner import DriveScanner
from tests.ml_fixtures import TempDir, noise
from tests.test_scan_errors import FaultReader


class StoreCase(unittest.TestCase):
    def store(self, block: int = 4096, max_bytes: int = 1 << 30, reserve: int = 0) -> FragmentStore:
        folder = TempDir(self)
        store = FragmentStore(os.path.join(folder.path, "work"), block, max_bytes, reserve)
        self.addCleanup(store.close)
        return store

    def scan(self, data: bytes, store: FragmentStore, chunk: int = 65536, failures=None):
        """Read *data* through the real scanner and return what the carver sees."""
        path = TempDir(self).file("image.dd", data)
        analysis = mock.Mock(feed=store.feed)
        scanner = AnalysisScanner(analysis, target_path=path, chunk_size=chunk)
        if failures:
            scanner._fh = FaultReader(data, failures)
        windows = list(scanner.read_blocks())
        scanner.close()
        store.seal()
        return windows, scanner, path


class TestBlocks(StoreCase):
    def test_offsets_and_contents_for_both_block_sizes(self):
        data = noise(300_000, 1)
        for block in (512, 4096):
            for chunk in (4096, 65536, 10_000):   # the last one is not block-aligned
                with self.subTest(block=block, chunk=chunk):
                    store = self.store(block)
                    self.scan(data, store, chunk)
                    count = len(data) // block
                    self.assertEqual(list(store.offsets), [n * block for n in range(count)])
                    self.assertEqual(store.data[:], data[:count * block])
                    self.assertEqual(store.incomplete_blocks, 1 if len(data) % block else 0)

    def test_overlapping_windows_are_not_stored_twice(self):
        data = noise(64 * 4096, 2)
        store = self.store()
        windows, _, _ = self.scan(data, store, 8192)
        self.assertGreater(sum(len(window) for _, window in windows), len(data))
        self.assertEqual(store.count, 64)
        self.assertEqual(len(set(store.offsets)), 64)

    def test_the_carver_receives_the_same_stream_as_without_analysis(self):
        data = noise(200_000, 3)
        windows, _, path = self.scan(data, self.store())
        scanner = DriveScanner(path, chunk_size=65536)
        self.assertEqual(windows, list(scanner.read_blocks()))
        scanner.close()

    def test_only_the_first_padding_block_after_data_is_kept(self):
        data = (noise(4096, 4) + bytes(8192) + b"\xff" * 4096 + b"\xde\xad\xbe\xef" * 1024
                + noise(4096, 5))
        store = self.store()
        self.scan(data, store)
        self.assertEqual(list(store.offsets), [0, 4096, 5 * 4096])
        self.assertEqual(list(store.flags), [0, PADDING, 0])
        self.assertEqual(store.padding_kept, 1)
        slots, content, _ = store.pending(0, 10)        # padding is never classified
        self.assertEqual((slots, content), ([0, 2], data[:4096] + data[-4096:]))
        self.assertEqual(store.blank_blocks, 4)

    def test_data_is_never_joined_across_an_unreadable_region(self):
        data = noise(40 * 4096, 6)
        store = self.store()
        # The second read fails: bytes 10,000 to 19,999 are missing.
        _, scanner, _ = self.scan(data, store, 10_000, {2: errno.EIO})
        self.assertEqual([(item.offset, item.length) for item in scanner.unreadable_ranges],
                         [(10_000, 10_000)])
        self.assertEqual(list(store.offsets[:3]), [0, 4096, 20_480])
        for slot, offset in enumerate(store.offsets):
            self.assertEqual(store.data[slot * 4096:slot * 4096 + 4096], data[offset:offset + 4096])
        self.assertIsNone(store.read(4096, 8192))
        self.assertEqual(store.incomplete_blocks, 2)

    def test_workspace_limit_and_free_space_reserve(self):
        data = noise(50 * 4096, 7)
        store = self.store(max_bytes=20 * 4096)
        self.scan(data, store)
        self.assertEqual((store.count, store.not_stored), (20, 30))
        store = self.store(reserve=1 << 62)
        self.scan(data, store)
        self.assertEqual((store.count, store.not_stored), (0, 50))

    def test_excluded_blocks_are_not_read_or_classified_again(self):
        data = noise(10 * 4096, 8)
        store = self.store()
        self.scan(data, store)
        store.exclude(4096 + 100, 4096 * 5)     # only whole blocks inside the range
        self.assertEqual([n for n in range(10) if store.flags[n] & EXCLUDED], [2, 3, 4])
        slots, content, position = store.pending(0, 10)
        self.assertEqual((slots, position), ([0, 1, 5, 6, 7, 8, 9], 10))
        self.assertEqual(content, data[:8192] + data[5 * 4096:])
        self.assertIsNone(store.read(4096, 8192))

    def test_fragment_metadata(self):
        store = self.store()
        self.scan(bytes(8192) + noise(4096, 9), store)
        store.set_classes(0, [1, 2, 0], [0.75, 0.125, 0.0625])
        self.assertEqual(store.fragment(0, ("jpg", "png", "zip"), "/dev/sdz", "INV-1"), {
            "fragment_id": "F0000000002", "source": "/dev/sdz", "offset": 8192,
            "block_size": 4096, "predicted_type": "png", "score": 0.75,
            "alternatives": [["zip", 0.125], ["jpg", 0.0625]],
            "readability": "readable", "investigation_id": "INV-1",
        })

    def test_the_workspace_is_deleted(self):
        store = self.store()
        self.scan(noise(8192, 1), store)
        self.assertTrue(os.path.exists(store.path))
        store.close()
        self.assertFalse(os.path.exists(store.folder))


if __name__ == "__main__":
    unittest.main()
