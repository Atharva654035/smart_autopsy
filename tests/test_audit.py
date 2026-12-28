"""Audit log tests.  Every log lives in a temporary folder."""

from __future__ import annotations

import json
import os
import shutil
import tempfile
import threading
import unittest
from unittest import mock

from core import audit
from core.audit import AuditLog
from core.report import CaseInfo, ReportError, ScanRecord
from core.safety import SafetyCheckError
from tests.test_carving_recovery import PAD, _jpeg


class _TempLog(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="sa_audit_")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.path = os.path.join(self.root, "state", "audit.jsonl")
        self.log = AuditLog(self.path)

    def _raw(self) -> bytes:
        with open(self.path, "rb") as handle:
            return handle.read()


class TestAuditLog(_TempLog):
    def test_entry_has_every_required_field(self):
        key = self.log.begin("Started")
        self.log.record(key, audit.SOURCE_SELECTED, audit.SUCCESS, "Chosen", path="/dev/sdb")
        entry = self.log.history(key).entries[1]
        self.assertEqual(set(entry), {"timestamp", "investigation_id", "sequence", "event",
                                      "result", "description", "details"})
        self.assertRegex(entry["timestamp"], r"^\d{4}-\d\d-\d\dT[\d:.]+[+-]\d\d:\d\d$")
        self.assertEqual((entry["investigation_id"], entry["event"], entry["result"]),
                         (key, "SOURCE_SELECTED", "SUCCESS"))
        self.assertEqual(entry["details"], {"path": "/dev/sdb"})
        with self.assertRaises(ValueError):
            self.log.record(key, audit.SCAN_STARTED, "MAYBE", "")

    def test_history_survives_restart_and_is_only_appended(self):
        key = self.log.begin("Started")
        before = self._raw()
        again = AuditLog(self.path)
        again.record(key, audit.SCAN_STARTED, audit.SUCCESS, "Scanning")
        self.assertTrue(self._raw().startswith(before))
        history = AuditLog(self.path).history(key)
        self.assertEqual([e["sequence"] for e in history.entries], [1, 2])
        self.assertEqual(history.missing_entries, 0)

    def test_investigations_are_kept_apart(self):
        first, second = self.log.begin("A"), self.log.begin("B")
        self.assertNotEqual(first, second)
        self.log.record(first, audit.SOURCE_SELECTED, audit.SUCCESS, "x", path="/one.dd")
        self.log.record(second, audit.SCAN_FAILED, audit.FAILURE, "y")
        self.assertEqual([e["event"] for e in self.log.history(first).entries],
                         ["INVESTIGATION_STARTED", "SOURCE_SELECTED"])
        summaries, _ = self.log.investigations()
        self.assertEqual([(i["investigation_id"], i["source"], i["results"]["FAILURE"])
                          for i in summaries], [(second, None, 1), (first, "/one.dd", 0)])

    def test_order_is_kept_with_several_threads(self):
        key = self.log.begin("Started")

        def work(number):
            for item in range(25):
                self.log.record(key, audit.FILE_RECOVERED, audit.SUCCESS, "f", w=number, i=item)

        threads = [threading.Thread(target=work, args=(n,)) for n in range(4)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join()
        entries = self.log.history(key).entries
        self.assertEqual([e["sequence"] for e in entries], list(range(1, 102)))
        times = [e["timestamp"] for e in entries]
        self.assertEqual(times, sorted(times))
        for number in range(4):
            self.assertEqual([e["details"]["i"] for e in entries
                              if e["details"].get("w") == number], list(range(25)))

    def test_damaged_and_missing_entries_are_reported(self):
        key = self.log.begin("Started")
        for name in ("a", "b"):
            self.log.record(key, audit.FILE_RECOVERED, audit.SUCCESS, name)
        lines = self._raw().splitlines(keepends=True)
        with open(self.path, "wb") as handle:   # entry 2 removed, last line cut off
            handle.write(lines[0] + lines[2] + b'{"timestamp": "20')
        reopened = AuditLog(self.path)
        self.assertTrue(reopened.record(key, audit.SCAN_COMPLETED, audit.SUCCESS, "end"))
        history = reopened.history(key)
        self.assertEqual([e["sequence"] for e in history.entries], [1, 3, 4])
        self.assertEqual((history.missing_entries, history.unreadable_lines), (1, 1))

    def test_failed_write_is_reported_and_leaves_a_gap(self):
        key = self.log.begin("Started")
        with mock.patch("core.audit.os.open", side_effect=OSError("No space left")):
            self.assertFalse(self.log.record(key, audit.SCAN_STARTED, audit.SUCCESS, "x"))
        self.assertIn("No space left", self.log.last_error)
        self.assertEqual(self.log.history(key).missing_entries, 1)

    def test_interrupted_scan_is_closed_at_next_start(self):
        crashed, finished = self.log.begin("A"), self.log.begin("B")
        for key in (crashed, finished):
            self.log.record(key, audit.SCAN_STARTED, audit.SUCCESS, "x")
        self.log.record(finished, audit.SCAN_COMPLETED, audit.SUCCESS, "x")
        with mock.patch("core.audit._process_running", return_value=True):
            self.assertEqual(AuditLog(self.path).close_interrupted(), [])
        self.assertEqual(AuditLog(self.path).close_interrupted(), [crashed])
        entries = AuditLog(self.path).history(crashed).entries
        self.assertEqual([(e["event"], e["result"]) for e in entries[-2:]],
                         [("SCAN_FAILED", "FAILURE"), ("INVESTIGATION_ENDED", "FAILURE")])
        self.assertEqual(AuditLog(self.path).close_interrupted(), [])

    def test_events_also_reach_the_terminal_log(self):
        with self.assertLogs("smart_autopsy.audit", "WARNING") as logs:
            self.log.record("INV-1", audit.SCAN_FAILED, audit.FAILURE, "Disk removed")
        self.assertIn("Disk removed", logs.output[0])


class TestGuiEvents(_TempLog):
    """Runs the real scan code of the window, without drawing a window."""

    def setUp(self):
        super().setUp()
        from gui import dashboard

        self.dashboard = dashboard
        self.image = os.path.join(self.root, "image.dd")
        with open(self.image, "wb") as handle:
            handle.write(PAD + _jpeg() + PAD)
        self.output = os.path.join(self.root, "out")
        self.box = self._patch("gui.dashboard.messagebox")
        self.box.askokcancel.return_value = True
        for target in ("gui.dashboard", "core.carver", "core.report"):
            self._patch(target + ".assess_source_output").return_value.summary = "ok"
        self.app = app = dashboard.SmartAutopsyApp.__new__(dashboard.SmartAutopsyApp)
        for name in ("_btn_start", "_btn_stop", "_btn_report", "_btn_diagnosis", "_tree",
                     "_progress", "_status_var", "_table_count_label", "_health_label",
                     "_stats_var", "_dest_warn", "_add_table_row", "destroy"):
            setattr(app, name, mock.Mock())
        app._tree.get_children.return_value = []
        app._audit, app._drives, app._is_scanning = self.log, [], False
        app._target_var = mock.Mock(get=lambda: self.image)
        app._dest_var = mock.Mock(get=lambda: self.output)
        app._type_vars = {"JPEG": mock.Mock(get=lambda: True)}
        self.calls = []
        app.after = lambda delay, function, *args: self.calls.append((function, args))

    def _patch(self, target, **options):
        patcher = mock.patch(target, **options)
        self.addCleanup(patcher.stop)
        return patcher.start()

    def _scan(self):
        self.app._start_scan()
        self.app._scan_thread.join(30)
        while self.calls:
            function, args = self.calls.pop(0)
            function(*args)

    def _events(self, key=None):
        key = key or self.log.investigations()[0][0]["investigation_id"]
        return [(e["event"], e["result"]) for e in self.log.history(key).entries]

    def test_successful_scan_report_and_close(self):
        self._scan()
        record = self.app._scan_record
        self.assertEqual((record.status, len(record.files)), ("completed", 1))
        dialog = mock.Mock(_record=record, _audit=self.log)
        worker = self.dashboard.ReportDialog._worker
        worker(dialog, CaseInfo("C-1"), ["pdf", "json"], self.output)
        with mock.patch("gui.dashboard.generate_report", side_effect=ReportError("disk full")):
            worker(dialog, CaseInfo(), ["pdf"], self.output)
        self.app._on_close()
        self.app.destroy.assert_called_once()
        self.assertEqual(self._events(), [
            ("INVESTIGATION_STARTED", "SUCCESS"), ("SOURCE_SELECTED", "SUCCESS"),
            ("SAFETY_CHECK", "SUCCESS"), ("SCAN_STARTED", "SUCCESS"),
            ("FILE_RECOVERED", "SUCCESS"), ("HASHES_CALCULATED", "SUCCESS"),
            ("SCAN_COMPLETED", "SUCCESS"), ("FILES_EXPORTED", "SUCCESS"),
            ("DIAGNOSTICS_RUN", "SUCCESS"), ("REPORT_GENERATED", "SUCCESS"),
            ("REPORT_GENERATED", "FAILURE"), ("INVESTIGATION_ENDED", "SUCCESS"),
        ])
        entries = {e["event"]: e["details"]
                   for e in self.log.history(record.investigation_id).entries}
        item = record.files[0]
        self.assertEqual(entries["FILE_RECOVERED"], {
            "filename": item.name, "file_type": "JPG", "size_bytes": item.size_bytes,
            "disk_offset": item.offset_hex, "location": item.export_path})
        self.assertEqual(entries["HASHES_CALCULATED"]["sha256"], item.sha256)

        path = next(os.path.join(self.output, name) for name in os.listdir(self.output)
                    if name.endswith(".json"))
        with open(path, encoding="utf-8") as handle:
            data = json.load(handle)
        self.assertEqual(data["investigation"]["investigation_id"], record.investigation_id)
        self.assertEqual(data["audit_history"]["entries"][-1]["event"], "DIAGNOSTICS_RUN")

    def test_second_scan_ends_the_first_investigation(self):
        self._scan()
        first = self.app._scan_record.investigation_id
        self._scan()
        second = self.app._scan_record.investigation_id
        self.assertNotEqual(first, second)
        self.assertEqual(self._events(first)[-1], ("INVESTIGATION_ENDED", "SUCCESS"))
        self.assertNotIn("INVESTIGATION_ENDED", [event for event, _ in self._events(second)])

    def test_refused_and_declined_scans_are_recorded(self):
        self.box.askokcancel.return_value = False
        self.app._start_scan()
        self.assertEqual(self._events()[-2:], [
            ("SCAN_CANCELLED", "CANCELLED"), ("INVESTIGATION_ENDED", "CANCELLED")])
        self.app._dest_warn.cget.return_value = "Unsafe destination"
        with mock.patch("gui.dashboard.assess_source_output",
                        side_effect=SafetyCheckError("same disk")):
            self.app._start_scan()
        self.assertEqual(self._events()[-2:], [
            ("SAFETY_CHECK", "FAILURE"), ("INVESTIGATION_ENDED", "FAILURE")])

    def test_unmounted_device_check_is_recorded(self):
        with mock.patch("gui.dashboard.is_block_device_path", return_value=True), \
                mock.patch("gui.dashboard.validate_physical_source",
                           side_effect=SafetyCheckError("sdb is mounted")):
            self.app._start_scan()
        entries = self.log.history(
            self.log.investigations()[0][0]["investigation_id"]).entries
        self.assertEqual(entries[1]["details"]["kind"], "physical_device")
        self.assertEqual((entries[2]["result"], entries[2]["description"]),
                         ("FAILURE", "sdb is mounted"))

    def test_unexpected_failure_keeps_saved_files(self):
        def break_after_file(item):
            type(self.app)._on_file_saved(self.app, item)
            raise RuntimeError("boom")

        self.app._on_file_saved = break_after_file
        self._scan()
        record = self.app._scan_record
        self.assertEqual((record.status, len(record.files)), ("failed", 1))
        self.assertIn(("SCAN_FAILED", "FAILURE"), self._events())
        self.assertEqual(self.app._diagnosis.health, "Serious problems")

    def test_closing_during_a_scan(self):
        self.app._is_scanning = True
        self.app._carver = mock.Mock(stop_flag=False)
        key = self.log.begin("x")
        self.app._scan_record = ScanRecord(source_path=self.image, investigation_id=key)
        self.app._on_close()
        self.assertTrue(self.app._carver.stop_flag)
        self.app.destroy.assert_not_called()
        self.app._on_close()   # the user insists
        self.app.destroy.assert_called_once()
        self.assertEqual(self._events(key)[-2:], [
            ("SCAN_CANCELLED", "CANCELLED"), ("INVESTIGATION_ENDED", "CANCELLED")])


if __name__ == "__main__":
    unittest.main()
