"""Diagnostics tests, using synthetic scan records and one synthetic scan."""

from __future__ import annotations

import errno
import os
import shutil
import tempfile
import unittest
from unittest import mock

from core.diagnostics import CONFIRMED, CRITICAL, INFO, POSSIBLE, WARNING, diagnose
from core.scanner import DriveScanner, UnreadableRange
from tests.test_carving_recovery import PAD, _jpeg
from tests.test_report import _file, _record
from tests.test_sliding_window import _TestCarver

ALL_TYPES = ("JPG", "PDF", "PNG", "ZIP", "MP3", "GIF", "DOCX")


def _diagnose(files=(_file(1),), **changes):
    changes.setdefault("file_types", ALL_TYPES)
    result = diagnose(_record(files, **changes))
    return result, {item.code: item for item in result.findings}


class TestDiagnosis(unittest.TestCase):
    def test_clean_scan_reports_no_problems(self):
        result, found = _diagnose()
        self.assertEqual(result.health, "Good")
        self.assertEqual(list(found), ["full_coverage"])
        self.assertEqual(result.next_steps, ("No action is needed.",))

    def test_failed_scan(self):
        result, found = _diagnose(status="failed", error="Input/output error",
                                  bytes_scanned=250_000)
        self.assertEqual(result.health, "Serious problems")
        self.assertEqual(result.findings[0].code, "scan_failed")
        self.assertEqual(found["scan_failed"].severity, CRITICAL)
        self.assertIn("Input/output error", found["scan_failed"].detail)
        self.assertIn("25.0%", found["scan_failed"].detail)
        self.assertIn("ddrescue", result.next_steps[0])
        self.assertNotIn("full_coverage", found)
        self.assertIn("sudo", _diagnose(status="failed", error="Permission denied.")[0].next_steps[0])

    def test_cancelled_scan(self):
        result, found = _diagnose(status="cancelled", bytes_scanned=500_000)
        self.assertEqual((result.health, found["scan_cancelled"].severity),
                         ("Needs attention", WARNING))
        self.assertIn("50.0%", found["scan_cancelled"].detail)
        self.assertIn("stopped before the end", found["missing_files"].detail)

    def test_unreadable_areas(self):
        for length, severity in ((4096, WARNING), (400_000, CRITICAL)):
            result, found = _diagnose(
                status="partial", bytes_scanned=1_000_000 - length,
                unreadable_ranges=(UnreadableRange(0, length, "EIO"),))
            self.assertEqual(found["unreadable_regions"].severity, severity)
            self.assertIn("EIO", found["unreadable_regions"].detail)
            self.assertEqual(found["read_error_cause"].certainty, POSSIBLE)
            self.assertNotIn("incomplete_coverage", found)

    def test_source_that_ended_early(self):
        result, found = _diagnose(bytes_scanned=600_000)
        self.assertEqual((result.health, found["incomplete_coverage"].severity),
                         ("Needs attention", WARNING))
        self.assertIn("size_unknown", _diagnose(source_size=None)[1])

    def test_unsaved_damaged_and_skipped_files(self):
        result, found = _diagnose(
            files=(_file(1), _file(2, intact=False)), skipped_small=3, skipped_incomplete=1,
            write_errors=("JPG at 0x00000000: [Errno 28] No space left on device",))
        self.assertEqual(found["files_not_saved"].severity, CRITICAL)
        self.assertIn("Free some space", result.next_steps[0])
        self.assertIn("1 of 2", found["suspect_files"].detail)
        self.assertEqual(found["suspect_cause"].certainty, POSSIBLE)
        self.assertEqual((found["small_skipped"].severity, found["incomplete_skipped"].severity),
                         (INFO, WARNING))
        severities = [item.severity for item in result.findings]
        self.assertEqual(severities, sorted(severities, key=(CRITICAL, WARNING, INFO).index))

    def test_no_files_and_unselected_types(self):
        result, found = _diagnose(files=(), file_types=("JPG",))
        self.assertEqual(result.health, "Good")
        self.assertEqual(found["no_files"].certainty, CONFIRMED)
        self.assertEqual(found["missing_files"].certainty, POSSIBLE)
        self.assertIn("PDF", found["types_not_searched"].detail)

    def test_missing_information_is_not_invented(self):
        result, found = _diagnose(files=(), status=None, bytes_scanned=None, source_size=None)
        self.assertIn("status_unknown", found)
        _, found = _diagnose(files=(), status="failed", error=None, bytes_scanned=None)
        self.assertIn("No error message was recorded", found["scan_failed"].detail)
        self.assertIn("not known", found["scan_failed"].detail)

    def test_engine_reports_unsaved_files(self):
        root = tempfile.mkdtemp(prefix="sa_diag_")
        self.addCleanup(shutil.rmtree, root, ignore_errors=True)
        image = os.path.join(root, "image.dd")
        with open(image, "wb") as handle:
            handle.write(PAD + _jpeg() + PAD + _jpeg() + PAD)
        real_open, attempts = os.open, []

        def fail_once(path, *args):
            attempts.append(path)
            if len(attempts) == 1:
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_open(path, *args)

        carver, saved = _TestCarver(), []
        with mock.patch("core.carver.os.open", fail_once):
            results = carver.carve_stream(
                DriveScanner(image), os.path.join(root, "out"), file_callback=saved.append)
        self.assertEqual((len(results), saved), (1, results))
        self.assertEqual(len(carver.write_errors), 1)
        self.assertIn("No space left", carver.write_errors[0])


if __name__ == "__main__":
    unittest.main()
