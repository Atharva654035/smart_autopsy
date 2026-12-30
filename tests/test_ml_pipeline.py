"""The whole analysis, from a disk image to exports, audit log and reports."""

from __future__ import annotations

import csv
import errno
import hashlib
import json
import os
import threading
import time
import unittest
from datetime import datetime
from unittest import mock

from core import audit
from core.audit import AuditLog
from core.carver import FileCarver
from core.diagnostics import HEALTH_GOOD, diagnose
from core.ml import pipeline
from core.ml.fifty_adapter import MLUnavailable
from core.ml.pipeline import FragmentAnalysis
from core.report import CaseInfo, ScanRecord, build_report, generate_report
from core.safety import SafetyCheckError
from core.scanner import DriveScanner
from tests.ml_fixtures import FakeModel, Image, TempDir, archive, png
from tests.test_scan_errors import FaultReader

try:
    import numpy as np
except ImportError:
    np = None

TYPES = ("JPG", "PDF", "PNG", "ZIP", "MP3", "GIF", "DOCX")


@unittest.skipIf(np is None, "numpy is not installed")
class PipelineCase(unittest.TestCase):
    def setUp(self):
        self.folder = TempDir(self)
        self.output = os.path.join(self.folder.path, "out")
        self.checks = [self.patch(name + ".assess_source_output")
                       for name in ("core.carver", "core.report", "core.ml.pipeline")]
        for check in self.checks:
            check.return_value.summary = "ok"
        self.log = AuditLog(os.path.join(self.folder.path, "audit.jsonl"))
        self.key = self.log.begin("test")

    def patch(self, target, **options):
        patcher = mock.patch(target, **options)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def image(self):
        """An image with a fragmented PNG, a fragmented DOCX and a whole PNG."""
        image = Image(200)
        self.png, self.docx, self.whole = png(1), archive(2, docx=True), png(3)
        self.png_pieces = image.put(self.png, [(10, 4), (40, 9)])
        self.docx_pieces = image.put(self.docx, [(80, 3), (60, 9)])
        image.put(self.whole, [(120, 99)])
        return image

    def analysis(self, path, fake=None, **options):
        fake = fake or FakeModel()
        options.setdefault("load_model", lambda key: fake)
        options.setdefault("reserve_bytes", 0)
        return FragmentAnalysis(
            path, self.output, options.pop("types", TYPES), self.key,
            on_event=lambda *a, **details: self.log.record(self.key, *a, **details), **options)

    def run_scan(self, analysis, path, failures=None, data=b""):
        """Run the real carver with the analysis attached, as the window does."""
        analysis.start()
        carver = FileCarver()
        scanner = analysis.scanner(target_path=path, chunk_size=65536)
        if failures:
            scanner._fh = FaultReader(data, failures)
        try:
            return carver.carve_stream(scanner, self.output,
                                       file_callback=analysis.file_recovered)
        finally:
            analysis.scan_finished(carver.last_scan_cancelled)
            analysis.join(60)
            self.assertFalse(analysis.running)

    def carve_only(self, path):
        folder = os.path.join(self.folder.path, "plain")
        files = FileCarver().carve_stream(DriveScanner(path, chunk_size=65536), folder)
        return [(item.name, item.offset_int, item.sha256, item.intact) for item in files]

    def events(self):
        return [(entry["event"], entry["result"]) for entry in self.log.history(self.key).entries]

    def leftovers(self):
        return [name for name in os.listdir(self.output) if name.startswith(".")]


class TestEndToEnd(PipelineCase):
    def test_fragmented_files_are_rebuilt_and_conventional_results_do_not_change(self):
        path = self.folder.file("image.dd", bytes(self.image().data))
        before = hashlib.sha256(open(path, "rb").read()).hexdigest()
        analysis = self.analysis(path)
        files = self.run_scan(analysis, path)
        summary = analysis.summary

        self.assertEqual([(f.name, f.offset_int, f.sha256, f.intact) for f in files],
                         self.carve_only(path))
        self.assertEqual(hashlib.sha256(open(path, "rb").read()).hexdigest(), before)

        self.assertEqual(summary["status"], "completed", summary["message"])
        rebuilt = {item["file_type"]: item for item in summary["reconstructed_files"]}
        self.assertEqual(rebuilt.keys(), {"PNG", "DOCX"})
        for kind, content, pieces in (("PNG", self.png, self.png_pieces),
                                      ("DOCX", self.docx, self.docx_pieces)):
            item = rebuilt[kind]
            with open(item["location"], "rb") as handle:
                saved = handle.read()
            self.assertEqual(saved, content)
            self.assertEqual((item["md5"], item["sha256"]), (
                hashlib.md5(content).hexdigest(), hashlib.sha256(content).hexdigest()))
            self.assertEqual([tuple(part.values()) for part in item["fragments"]], pieces)
            self.assertEqual(item["fragment_count"], len(item["classification_evidence"]))
        self.assertEqual(self.leftovers(), [])

        # One row for each classified block, with its absolute offset.
        listed = summary["classification"]["fragment_list"]
        with open(listed["location"], newline="") as handle:
            rows = list(csv.DictReader(handle))
        self.assertEqual(len(rows), summary["coverage"]["blocks_analyzed"])
        self.assertEqual(len({row["offset"] for row in rows}), len(rows))
        self.assertTrue(all(int(row["offset"]) % 4096 == 0 for row in rows))
        self.assertEqual({row["investigation_id"] for row in rows}, {self.key})

        events = self.events()
        for event in (audit.ML_MODEL, audit.ML_CLASSIFICATION, audit.ML_RECONSTRUCTION,
                      audit.ML_EXPORT, audit.ML_ANALYSIS_ENDED):
            self.assertIn((event, audit.SUCCESS), events)
        exported = [e["details"] for e in self.log.history(self.key).entries
                    if e["event"] == audit.ML_EXPORT]
        self.assertEqual({e["sha256"] for e in exported},
                         {item["sha256"] for item in rebuilt.values()})
        self.assertEqual(self.log.history(self.key).missing_entries, 0)

    def test_512_byte_blocks(self):
        image = Image(400, block=512)
        content = png(1, 80, 60)
        pieces = image.put(content, [(20, 9), (100, 99)])
        path = self.folder.file("image.dd", bytes(image.data))
        analysis = self.analysis(path, FakeModel(512), model="512")
        self.run_scan(analysis, path)
        (item,) = analysis.summary["reconstructed_files"]
        self.assertEqual([tuple(part.values()) for part in item["fragments"]], pieces)

    def test_scan_without_anything_to_reassemble_says_why(self):
        image = Image(100)
        image.put(png(3), [(20, 99)])                # in one piece: already recovered
        path = self.folder.file("image.dd", bytes(image.data))
        for types, expected in ((TYPES, "no start of a fragmented PNG"),
                                (("JPG", "PNG"), "Not selected for this scan: ZIP, DOCX."),
                                (("JPG",), "PNG, ZIP and DOCX were not selected")):
            with self.subTest(types=types):
                analysis = self.analysis(path, types=types)
                self.run_scan(analysis, path)
                self.assertEqual(analysis.summary["status"], "completed")
                self.assertEqual(analysis.summary["reconstruction"]["attempts"], 0)
                self.assertIn(expected, analysis.summary["message"])
                record = ScanRecord(path, file_types=types, ml=analysis.summary)
                self.assertIn(expected, " ".join(
                    finding.detail for finding in diagnose(record).findings))

    def test_different_types_are_counted_and_listed(self):
        path = self.folder.file("image.dd", bytes(self.image().data))
        analysis = self.analysis(path)
        self.run_scan(analysis, path)
        kinds = analysis.summary["classification"]
        self.assertGreater(kinds["predicted_types"]["jpg"], 100)
        self.assertEqual({run["type"] for run in kinds["candidate_runs"]}, {"JPG"})
        # Blocks of recovered and rebuilt files are not waiting for anything.
        offsets = [(run["offset"], run["offset"] + run["blocks"] * 4096)
                   for run in kinds["candidate_runs"]]
        for _, start, length in self.png_pieces + self.docx_pieces:
            self.assertFalse(any(a < start + length and start < b for a, b in offsets))

    def test_unreadable_region_is_passed_on_and_not_bridged(self):
        image = self.image()
        data = bytes(image.data)
        path = self.folder.file("image.dd", data)
        analysis = self.analysis(path)
        self.run_scan(analysis, path, {3: errno.EIO}, data)      # 128 to 192 KiB
        kinds = [item["file_type"] for item in analysis.summary["reconstructed_files"]]
        self.assertEqual(kinds, ["DOCX"])
        self.assertIn("PNG", [item["file_type"]
                              for item in analysis.summary["inconclusive_attempts"]])

    def test_existing_files_are_not_overwritten(self):
        path = self.folder.file("image.dd", bytes(self.image().data))
        os.mkdir(self.output)
        existing = os.path.join(self.output, "ml_reconstructed_00001.png")
        with open(existing, "wb") as handle:
            handle.write(b"keep")
        analysis = self.analysis(path)
        self.run_scan(analysis, path)
        with open(existing, "rb") as handle:
            self.assertEqual(handle.read(), b"keep")
        self.assertIn("ml_reconstructed_00002.png",
                      [item["filename"] for item in analysis.summary["reconstructed_files"]])


class TestProblems(PipelineCase):
    def setUp(self):
        super().setUp()
        self.path = self.folder.file("image.dd", bytes(self.image().data))

    def test_missing_model_leaves_the_scan_alone(self):
        def missing(key):
            raise MLUnavailable("not installed")

        analysis = self.analysis(self.path, load_model=missing)
        files = self.run_scan(analysis, self.path)
        self.assertEqual([(f.name, f.offset_int, f.sha256, f.intact) for f in files],
                         self.carve_only(self.path))
        self.assertEqual((analysis.summary["status"], analysis.summary["message"]),
                         ("unavailable", "not installed"))
        self.assertIn((audit.ML_MODEL, audit.FAILURE), self.events())
        self.assertEqual(self.leftovers(), [])

    def test_inference_errors(self):
        model = FakeModel()
        model.predict = mock.Mock(side_effect=RuntimeError("bad"))
        analysis = self.analysis(self.path, model)
        files = self.run_scan(analysis, self.path)
        self.assertEqual(len(files), len(self.carve_only(self.path)))
        self.assertEqual(analysis.summary["status"], "failed")
        self.assertEqual(analysis.summary["reconstructed_files"], [])
        self.assertIn((audit.ML_ANALYSIS_ENDED, audit.FAILURE), self.events())
        self.assertEqual(self.leftovers(), [])

    def test_one_failed_batch_is_counted_and_the_rest_continues(self):
        model, original = FakeModel(), FakeModel().predict
        model.predict = mock.Mock(side_effect=[RuntimeError("bad")] + [mock.DEFAULT] * 99,
                                  wraps=original)
        analysis = self.analysis(self.path, model)
        self.run_scan(analysis, self.path)
        self.assertEqual(analysis.summary["status"], "completed")
        self.assertGreater(analysis.summary["coverage"]["blocks_failed"], 0)
        self.assertEqual(len(analysis.summary["reconstructed_files"]), 2)

    def test_workspace_errors_do_not_stop_the_scan(self):
        with mock.patch.object(pipeline.FragmentStore, "feed", side_effect=OSError("disk full")):
            analysis = self.analysis(self.path)
            files = self.run_scan(analysis, self.path)
        self.assertEqual(len(files), len(self.carve_only(self.path)))
        self.assertEqual(analysis.summary["status"], "failed")
        self.assertIn("disk full", analysis.summary["message"])

    def test_nothing_is_written_if_the_destination_is_not_safe(self):
        analysis = self.analysis(self.path)
        os.mkdir(self.output)
        self.checks[2].side_effect = SafetyCheckError("same disk")
        self.run_scan(analysis, self.path)
        self.assertEqual(analysis.summary["status"], "failed")
        self.assertFalse([name for name in os.listdir(self.output) if "ml_" in name])

    def test_export_is_checked_again_and_failures_are_recorded(self):
        self.checks[1].side_effect = SafetyCheckError("same disk")    # used before each export
        analysis = self.analysis(self.path)
        self.run_scan(analysis, self.path)
        self.assertEqual(analysis.summary["reconstructed_files"], [])
        self.assertEqual(len(analysis.summary["reconstruction"]["export_errors"]), 3)
        self.assertIn((audit.ML_EXPORT, audit.FAILURE), self.events())
        self.assertFalse([name for name in os.listdir(self.output) if "ml_" in name])

    def test_replaced_device_blocks_the_export(self):
        analysis = self.analysis(self.path, device={"path": self.path, "serial": "A"})
        with mock.patch("core.report.validate_physical_source",
                        return_value={"path": self.path, "serial": "B"}):
            self.run_scan(analysis, self.path)
        self.assertEqual(analysis.summary["reconstructed_files"], [])

    def test_cancel_during_classification(self):
        reached, release = threading.Event(), threading.Event()
        model, original = FakeModel(), FakeModel().predict

        def slow(data):
            reached.set()
            release.wait(10)
            return original(data)

        model.predict = slow
        analysis = self.analysis(self.path, model)
        analysis.start()
        # The scan itself is not held up by a model that does not answer.
        scanner = analysis.scanner(target_path=self.path, chunk_size=65536)
        files = FileCarver().carve_stream(scanner, self.output)
        self.assertTrue(files)
        self.assertTrue(reached.wait(10))
        self.assertTrue(analysis.running)
        analysis.scan_finished()
        analysis.cancel()
        release.set()
        analysis.join(10)
        self.assertEqual(analysis.summary["status"], "cancelled")
        self.assertEqual(analysis.summary["reconstructed_files"], [])
        self.assertIn((audit.ML_ANALYSIS_ENDED, audit.CANCELLED), self.events())
        self.assertEqual(self.leftovers(), [])

    def test_cancelled_scan_cancels_the_analysis(self):
        analysis = self.analysis(self.path)
        analysis.start()
        analysis.scan_finished(cancelled=True)
        analysis.join(10)
        self.assertEqual(analysis.summary["status"], "cancelled")

    def test_workspace_limit_is_reported(self):
        analysis = self.analysis(self.path, max_bytes=50 * 4096)
        self.run_scan(analysis, self.path)
        self.assertEqual(analysis.summary["coverage"]["blocks_stored"], 50)
        self.assertEqual(analysis.summary["coverage"]["blocks_beyond_workspace_limit"], 150)


class TestReports(PipelineCase):
    def record(self, **changes):
        now = datetime.now().astimezone()
        values = dict(source_path="/evidence/image.dd", output_dir=self.output, file_types=TYPES,
                      started_at=now, finished_at=now, duration_seconds=1.0, status="completed",
                      source_size=819_200, bytes_scanned=819_200, investigation_id=self.key)
        values.update(changes)
        return ScanRecord(**values)

    def summary(self):
        path = self.folder.file("image.dd", bytes(self.image().data))
        analysis = self.analysis(path)
        self.run_scan(analysis, path)
        return analysis.summary

    def test_pdf_and_json(self):
        summary = self.summary()
        summary["inconclusive_attempts"] = [{
            "file_type": "PNG", "start_offset": 4096, "reason": "Nothing <fits> & more",
            "verified_bytes": 100, "fragments": []}]
        history = self.log.history(self.key)
        paths = generate_report(self.record(ml=summary), CaseInfo(), ("pdf", "json"),
                                self.output, history)
        with open(paths[0], "rb") as handle:
            self.assertTrue(handle.read().startswith(b"%PDF"))
        with open(paths[1], encoding="ascii") as handle:
            report = json.load(handle)
        self.assertEqual(report["report"]["schema_version"], "1.2")
        self.assertEqual(report["recovered_files"], [])      # never mixed with ML results
        items = report["ml_analysis"]["reconstructed_files"]
        self.assertEqual(len(items), 2)
        for item in items:
            for key in ("filename", "file_type", "fragments", "fragment_count",
                        "classification_evidence", "reconstruction_method", "validation_status",
                        "md5", "sha256", "missing_or_damaged_regions"):
                self.assertIn(key, item)
        self.assertTrue(any("not a probability" in notice for notice in report["notices"]))

    def test_unavailable_analysis_is_reported_without_changing_the_scan_health(self):
        analysis = self.analysis("x", load_model=mock.Mock(side_effect=MLUnavailable("missing")))
        analysis.start()
        analysis.scan_finished()
        analysis.join(10)
        os.mkdir(self.output)
        record = self.record(ml=analysis.summary)
        self.assertEqual(diagnose(record).health, HEALTH_GOOD)
        self.assertIn("ml_not_complete", [item.code for item in diagnose(record).findings])
        self.assertEqual(len(generate_report(record, CaseInfo(), ("pdf", "json"), self.output)), 2)

    def test_report_without_analysis_is_unchanged(self):
        report = build_report(self.record(), CaseInfo(), datetime.now().astimezone())
        self.assertNotIn("ml_analysis", report)
        self.assertEqual(report["report"]["schema_version"], "1.1")
        self.assertNotIn("ML", json.dumps(report["notices"]))


class TestWindow(PipelineCase):
    """Runs the real window code, without drawing a window."""

    def setUp(self):
        super().setUp()
        from gui import dashboard

        self.dashboard = dashboard
        self.path = self.folder.file("image.dd", bytes(self.image().data))
        self.box = self.patch("gui.dashboard.messagebox")
        self.box.askokcancel.return_value = True
        self.patch("gui.dashboard.assess_source_output").return_value.summary = "ok"
        self.model = FakeModel()
        self.patch("core.ml.pipeline.RESERVE_BYTES", new=0)
        original = pipeline.FragmentAnalysis
        self.patch("core.ml.pipeline.FragmentAnalysis", new=lambda *a, **k: original(
            *a, load_model=lambda key: self.model, reserve_bytes=0, **k))
        self.app = app = dashboard.SmartAutopsyApp.__new__(dashboard.SmartAutopsyApp)
        for name in ("_btn_start", "_btn_stop", "_btn_report", "_btn_diagnosis", "_tree",
                     "_progress", "_table_count_label", "_health_label", "_stats_var",
                     "_dest_warn", "destroy", "_btn_ml", "_ml_progress", "_ml_check", "_ml_menu",
                     "_ml_label"):
            setattr(app, name, mock.Mock())
        app._tree.get_children.return_value = []
        app._audit, app._drives, app._is_scanning = self.log, [], False
        app._target_var = mock.Mock(get=lambda: self.path)
        app._dest_var = mock.Mock(get=lambda: self.output)
        app._status_var = mock.Mock(get=lambda: "")
        app._type_vars = {name: mock.Mock(get=lambda: True)
                          for name in ("JPEG", "PDF", "PNG", "ZIP", "MP3", "GIF", "DOCX")}
        self.enabled = True
        app._ml_var = mock.Mock(get=lambda: self.enabled)
        app._ml_model_var = mock.Mock(get=lambda: "4096-byte blocks")
        self.calls = []
        app.after = lambda delay, function, *args: self.calls.append((function, args))

    def pump(self, until, seconds=30):
        """Run the window's queued callbacks until *until* is true."""
        deadline = time.monotonic() + seconds
        while not until():
            self.assertLess(time.monotonic(), deadline, "timed out")
            if self.calls:
                function, args = self.calls.pop(0)
                function(*args)
            else:
                time.sleep(0.005)

    def states(self, name):
        return [call.kwargs["state"] for call in getattr(self.app, name).configure.call_args_list
                if "state" in call.kwargs]

    def rows(self):
        return [call.kwargs["values"] for call in self.app._tree.insert.call_args_list]

    def test_enabled(self):
        app = self.app
        app._start_scan()
        self.assertTrue(app._ml_active)
        self.pump(lambda: app._ml_active is False)
        self.assertEqual(app._scan_record.status, "completed")
        self.assertEqual(len(app._scan_record.ml["reconstructed_files"]), 2)
        kinds = [row[2] for row in self.rows()]
        self.assertEqual(kinds.count("Conventional"), len(app._scan_record.files))
        self.assertEqual(kinds.count("ML-assisted"), 2)
        self.assertGreater(kinds.count("ML fragment"), 0)
        for name in ("_btn_start", "_btn_report"):
            self.assertEqual(self.states(name)[-2:], ["disabled", "normal"])
        events = self.log.history(app._scan_record.investigation_id).entries
        (status,) = [e for e in events if e["event"] == audit.ML_STATUS]
        self.assertTrue(status["details"]["enabled"])
        self.assertTrue(self.dashboard.MLResultsDialog._lines(app._scan_record.ml))

    def test_disabled(self):
        self.enabled = False
        with mock.patch.object(self.dashboard, "DriveScanner", wraps=DriveScanner) as plain:
            self.app._start_scan()
            self.pump(lambda: self.app._scan_record.status is not None)
            self.assertEqual(plain.call_count, 1)
        self.assertIsNone(self.app._ml)
        self.assertIsNone(self.app._scan_record.ml)
        self.assertEqual({row[2] for row in self.rows()}, {"Conventional"})
        self.assertFalse([name for name in os.listdir(self.output) if "ml_" in name])
        self.assertEqual([(f.name, f.offset_int, f.sha256, f.intact)
                          for f in self.app._scan_record.files], self.carve_only(self.path))
        self.assertEqual((self.states("_btn_start")[-1], self.states("_btn_report")[-1]),
                         ("normal", "normal"))

    def test_window_stays_responsive_and_stop_and_close_work(self):
        release, original = threading.Event(), self.model.predict

        def slow(data):
            release.wait(10)
            return original(data)

        self.model.predict = slow
        app = self.app
        app._start_scan()
        # The scan result is shown while the model has not answered once.
        self.pump(lambda: app._scan_record.status is not None)
        self.assertTrue(app._ml_active)
        self.assertGreater(len(self.rows()), 0)
        self.assertIn("classifying", str(app._ml_label.configure.call_args_list))
        app._on_close()
        app.destroy.assert_not_called()
        release.set()
        self.pump(lambda: app.destroy.called)
        self.assertEqual(self.leftovers(), [])
        self.assertEqual(self.log.history(
            self.log.investigations()[0][0]["investigation_id"]).entries[-1]["event"],
            audit.INVESTIGATION_ENDED)


if __name__ == "__main__":
    unittest.main()
