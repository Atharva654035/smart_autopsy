"""Controlled-reader tests for partial and failed scans."""

from __future__ import annotations

import errno
import io
import os
import shutil
import tempfile
import time
import unittest
from unittest import mock

from core.carver import CarveScanFailure, FileCarver
from core.scanner import (
    MAX_CONSECUTIVE_READ_ERRORS,
    DriveScanner,
    ScanReadError,
)
from tests.test_sliding_window import _TestCarver, _write_temp_file


class FaultReader:
    """Seekable reader that raises configured errors on selected read calls."""

    def __init__(self, data: bytes, failures: dict[int, int]) -> None:
        self.buffer = io.BytesIO(data)
        self.failures = failures
        self.calls = 0

    def read(self, size: int) -> bytes:
        self.calls += 1
        if self.calls in self.failures:
            code = self.failures[self.calls]
            raise OSError(code, os.strerror(code))
        return self.buffer.read(size)

    def seek(self, offset: int) -> int:
        return self.buffer.seek(offset)

    def close(self) -> None:
        self.buffer.close()


class TestScannerReadErrors(unittest.TestCase):
    def _scanner(self, data: bytes, failures: dict[int, int]) -> tuple[DriveScanner, str]:
        path = _write_temp_file(data)
        scanner = DriveScanner(path, chunk_size=4096, overlap_size=32)
        scanner._fh = FaultReader(data, failures)
        return scanner, path

    def test_read_error_before_recovery_is_recorded_and_scan_continues(self) -> None:
        scanner, path = self._scanner(b"A" * 12288, {1: errno.EIO})
        try:
            windows = list(scanner.read_blocks())
            self.assertEqual([offset for offset, _ in windows], [4096, 8160])
            self.assertEqual(len(scanner.unreadable_ranges), 1)
            self.assertEqual((scanner.unreadable_ranges[0].offset,
                              scanner.unreadable_ranges[0].length), (0, 4096))
        finally:
            scanner.close()
            os.remove(path)

    def test_fatal_device_error_is_not_skipped(self) -> None:
        scanner, path = self._scanner(b"A" * 12288, {1: errno.ENODEV})
        try:
            with self.assertRaises(ScanReadError):
                list(scanner.read_blocks())
            self.assertEqual(len(scanner.unreadable_ranges), 1)
            self.assertEqual(scanner.unreadable_ranges[0].offset, 0)
        finally:
            scanner.close()
            os.remove(path)

    def test_consecutive_eio_errors_have_a_finite_retry_limit(self) -> None:
        failures = {call: errno.EIO for call in range(1, MAX_CONSECUTIVE_READ_ERRORS + 2)}
        scanner, path = self._scanner(b"A" * (4096 * 32), failures)
        try:
            with self.assertRaises(ScanReadError):
                list(scanner.read_blocks())
            self.assertEqual(len(scanner.unreadable_ranges), MAX_CONSECUTIVE_READ_ERRORS + 1)
            self.assertEqual(scanner._fh.calls, MAX_CONSECUTIVE_READ_ERRORS + 1)
        finally:
            scanner.close()
            os.remove(path)


class TestCarverReadErrors(unittest.TestCase):
    HEADER = b"TEST"
    FOOTER = b"DONE"
    SIGNATURES = [("test", [(HEADER, FOOTER)])]
    CHUNK = 4096

    def _candidate(self, marker: bytes = b"x") -> bytes:
        return self.HEADER + marker * (self.CHUNK + 4) + self.FOOTER

    def _scan(self, data: bytes, failures: dict[int, int]):
        path = _write_temp_file(data)
        output = tempfile.mkdtemp(prefix="sa_read_errors_")
        scanner = DriveScanner(path, chunk_size=self.CHUNK, overlap_size=32)
        scanner._fh = FaultReader(data, failures)
        try:
            result = _TestCarver(signatures=self.SIGNATURES).carve_stream(scanner, output)
            return result, scanner.unreadable_ranges
        finally:
            scanner.close()
            os.remove(path)
            shutil.rmtree(output, ignore_errors=True)

    def test_read_error_before_recovery_returns_no_fabricated_files(self) -> None:
        result, ranges = self._scan(b"\x00" * (self.CHUNK * 4), {1: errno.EIO})
        self.assertEqual(result, [])
        self.assertEqual([(item.offset, item.length) for item in ranges], [(0, self.CHUNK)])

    def test_results_before_error_are_preserved_and_later_data_is_scanned(self) -> None:
        first = self._candidate(b"a")
        second = self._candidate(b"b")
        data = first + b"\x00" * (self.CHUNK * 4 - len(first)) + second
        results, ranges = self._scan(data, {4: errno.EIO})
        self.assertEqual(len(results), 2)
        self.assertEqual([item.offset_int for item in results], [0, 4 * self.CHUNK])
        self.assertEqual([(item.offset, item.length) for item in ranges], [(3 * self.CHUNK, self.CHUNK)])

    def test_successful_continuation_after_recoverable_error(self) -> None:
        candidate = self._candidate(b"c")
        data = b"\x00" * self.CHUNK + candidate + b"\x00" * self.CHUNK
        results, ranges = self._scan(data, {1: errno.EIO})
        self.assertEqual(len(results), 1)
        self.assertEqual(results[0].offset_int, self.CHUNK)
        self.assertEqual([(item.offset, item.length) for item in ranges], [(0, self.CHUNK)])

    def test_multiple_read_errors_continue_and_report_each_range(self) -> None:
        first = self._candidate(b"a")
        second = self._candidate(b"b")
        data = first + b"\x00" * (3 * self.CHUNK - len(first)) + second
        data += b"\x00" * (3 * self.CHUNK)
        results, ranges = self._scan(data, {3: errno.EIO, 6: errno.EIO})
        self.assertEqual(len(results), 2)
        self.assertEqual([item.offset for item in ranges], [2 * self.CHUNK, 5 * self.CHUNK])
        self.assertTrue(all(item.length == self.CHUNK for item in ranges))

    def test_fatal_error_keeps_prior_carved_results(self) -> None:
        first = self._candidate(b"a")
        data = first + b"\x00" * (self.CHUNK * 4)
        path = _write_temp_file(data)
        output = tempfile.mkdtemp(prefix="sa_fatal_read_")
        scanner = DriveScanner(path, chunk_size=self.CHUNK, overlap_size=32)
        scanner._fh = FaultReader(data, {3: errno.ENODEV})
        try:
            with self.assertRaises(CarveScanFailure) as raised:
                _TestCarver(signatures=self.SIGNATURES).carve_stream(scanner, output)
            self.assertEqual(len(raised.exception.recovered_files), 1)
            self.assertEqual(raised.exception.unreadable_ranges[0].offset, 2 * self.CHUNK)
        finally:
            scanner.close()
            os.remove(path)
            shutil.rmtree(output, ignore_errors=True)

    def test_cancelled_scan_is_marked_cancelled(self) -> None:
        data = b"\x00" * (self.CHUNK * 3)
        path = _write_temp_file(data)
        output = tempfile.mkdtemp(prefix="sa_cancelled_")
        carver = _TestCarver(signatures=self.SIGNATURES)
        carver.stop_flag = True
        try:
            carver.carve_stream(DriveScanner(path, chunk_size=self.CHUNK), output)
            self.assertTrue(carver.last_scan_cancelled)
        finally:
            os.remove(path)
            shutil.rmtree(output, ignore_errors=True)


class TestGuiPartialResultReporting(unittest.TestCase):
    def _app(self):
        from gui.dashboard import SmartAutopsyApp

        app = SmartAutopsyApp.__new__(SmartAutopsyApp)
        app._is_scanning = True
        app._btn_start = mock.Mock()
        app._btn_stop = mock.Mock()
        app._progress = mock.Mock()
        app._status_var = mock.Mock()
        app._table_count_label = mock.Mock()
        app._session_start = time.monotonic()
        app._add_table_row = mock.Mock()
        return SmartAutopsyApp, app

    def test_partial_scan_keeps_results_visible_and_warns_with_ranges(self) -> None:
        SmartAutopsyApp, app = self._app()
        recovered = mock.sentinel.recovered_file
        unreadable = mock.Mock(offset=8192, length=4096, error="I/O error")

        with mock.patch("gui.dashboard.messagebox.showwarning") as warning:
            SmartAutopsyApp._on_scan_complete(
                app, [recovered], None, "partial", (unreadable,)
            )

        app._add_table_row.assert_called_once_with(recovered)
        app._table_count_label.configure.assert_called_with(text="1 files recovered")
        self.assertIn("Partial scan", app._status_var.set.call_args.args[0])
        warning.assert_called_once()
        self.assertIn("0x2000 + 4096 bytes", warning.call_args.args[1])

    def test_cancelled_scan_is_reported_without_claiming_completion(self) -> None:
        SmartAutopsyApp, app = self._app()
        recovered = mock.sentinel.recovered_file
        SmartAutopsyApp._on_scan_complete(app, [recovered], None, "cancelled")
        app._add_table_row.assert_called_once_with(recovered)
        self.assertIn("cancelled", app._status_var.set.call_args.args[0])
        self.assertIn("not fully scanned", app._status_var.set.call_args.args[0])


if __name__ == "__main__":
    unittest.main()
