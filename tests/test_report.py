"""Report tests.  All evidence is synthetic and lives in temporary folders."""

from __future__ import annotations

import errno
import hashlib
import json
import os
import re
import shutil
import tempfile
import time
import unittest
from datetime import datetime, timedelta, timezone
from unittest import mock

from reportlab import platypus

from core import report
from core.audit import AuditHistory
from core.carver import CarvedFile
from core.report import CaseInfo, ReportError, ScanRecord, build_report, generate_report
from core.safety import SafetyCheckError
from core.scanner import UnreadableRange

START = datetime(2026, 1, 2, 3, 4, 5, tzinfo=timezone(timedelta(hours=5, minutes=30)))
DEVICE = {
    "path": "/dev/sdb", "type": "disk", "transport": "usb", "vendor": "ACME",
    "model": "Stick", "serial": "SN1", "physical_path": "/dev/sdb",
    "major_minor": "8:16", "size_bytes": "1000",
}


def _file(number: int, **changes) -> CarvedFile:
    seed = str(number).encode()
    values = dict(
        name=f"recovered_{number:05d}.jpg", file_type="JPG",
        offset_hex=f"0x{number * 4096:08X}", offset_int=number * 4096,
        size_bytes=5000 + number, human_size="4.9 KiB",
        export_path=f"/export/recovered_{number:05d}.jpg",
        md5=hashlib.md5(seed).hexdigest(), sha256=hashlib.sha256(seed).hexdigest(),
    )
    values.update(changes)
    return CarvedFile(**values)


def _record(files=(), **changes) -> ScanRecord:
    values = dict(
        source_path="/evidence/image.dd", output_dir="/export", file_types=("JPG", "PDF"),
        started_at=START, finished_at=START + timedelta(seconds=90),
        duration_seconds=90.25, status="completed", source_size=1_000_000,
        bytes_scanned=1_000_000, files=tuple(files),
    )
    values.update(changes)
    return ScanRecord(**values)


def _audit(count: int, **changes) -> AuditHistory:
    return AuditHistory(tuple({
        "timestamp": f"2026-01-02T03:04:05.{n:03d}+05:30", "investigation_id": "INV-1",
        "sequence": n, "event": "FILE_RECOVERED", "result": "SUCCESS",
        "description": f"Audit event {n}", "details": {"filename": f"audited_{n}.jpg"},
    } for n in range(1, count + 1)), **changes)


def _pdf_text(record: ScanRecord, case: CaseInfo = CaseInfo(), audit=None):
    """Return (pdf bytes, everything that was laid out as text)."""
    texts = []
    original = platypus.Paragraph

    def recording(text, *args, **kwargs):
        texts.append(re.sub(r"<[^>]+>", " ", text))
        return original(text, *args, **kwargs)

    with mock.patch.object(platypus, "Paragraph", recording):
        data = report.render_pdf(build_report(record, case, START, audit))
    return data, "\n".join(texts)


def _page_count(pdf: bytes) -> int:
    return len(re.findall(rb"/Type\s*/Page\b", pdf))


class TestContent(unittest.TestCase):
    def test_json_has_all_recorded_information(self):
        files = [_file(1), _file(2, intact=False), _file(3, file_type="PDF")]
        bad = UnreadableRange(offset=8192, length=4096, error="I/O error")
        data = json.loads(report.render_json(build_report(
            _record(files, status="partial", unreadable_ranges=(bad,)),
            CaseInfo("CASE-7", "A. Analyst", "line 1\n  line 2 é"), START,
        )))
        self.assertEqual(data["case"], {
            "case_id": "CASE-7", "investigator": "A. Analyst", "notes": "line 1\n  line 2 é",
        })
        self.assertEqual(data["report"]["generated_at"], "2026-01-02T03:04:05+05:30")
        self.assertEqual(data["scan"]["completed_at"], "2026-01-02T03:05:35+05:30")
        self.assertEqual(data["scan"]["duration_seconds"], 90.25)
        self.assertEqual(data["scan"]["bytes_scanned"], 1_000_000)
        self.assertEqual(data["scan"]["unreadable_regions"],
                         [{"offset": 8192, "length": 4096, "error": "I/O error"}])
        self.assertEqual(data["summary"], {
            "total_recovered_files": 3,
            "by_recovery_status": {"OK": 2, "Suspect": 1},
            "by_file_type": {"JPG": 2, "PDF": 1},
            "total_recovered_bytes": 15006, "files_not_saved": 0,
            "small_fragments_skipped": None, "incomplete_files_skipped": None,
        })
        self.assertEqual(data["recovered_files"][1], {
            "filename": files[1].name, "file_type": "JPG", "size_bytes": 5002,
            "disk_offset": 8192, "disk_offset_hex": "0x00002000",
            "recovery_status": "Suspect", "md5": files[1].md5,
            "sha256": files[1].sha256, "location": files[1].export_path,
        })

    def test_pdf_shows_the_same_information(self):
        files = [_file(1), _file(2, intact=False)]
        pdf, text = _pdf_text(_record(files, device=DEVICE, source_path="/dev/sdb"),
                              CaseInfo("CASE-7", "A. Analyst", "First note"))
        self.assertTrue(pdf.startswith(b"%PDF-"))
        for expected in (
            "CASE-7", "A. Analyst", "First note", "Physical device", "/dev/sdb", "ACME",
            "SN1", "2026-01-02T03:04:05+05:30", "2026-01-02T03:05:35+05:30", "00:01:30.250",
            "1,000,000 bytes", "Suspect", "0x00002000", "5,002 bytes",
            files[0].md5, files[0].sha256, files[1].sha256, files[1].export_path,
        ):
            self.assertIn(expected, text)

    def test_empty_scan(self):
        data = build_report(_record(), CaseInfo(), START)
        self.assertEqual(data["recovered_files"], [])
        self.assertEqual(data["summary"]["total_recovered_files"], 0)
        self.assertIn("No files were recovered.", _pdf_text(_record())[1])

    def test_missing_metadata_is_unavailable(self):
        record = ScanRecord(source_path="/evidence/image.dd", files=(CarvedFile(name="a.jpg"),))
        data = build_report(record, CaseInfo(notes="  \n"), START)
        self.assertEqual(set(data["case"].values()), {None})
        for key in ("status", "started_at", "completed_at", "duration_seconds", "bytes_scanned"):
            self.assertIsNone(data["scan"][key], key)
        self.assertIsNone(data["source"]["size_bytes"])
        entry = data["recovered_files"][0]
        for key in ("file_type", "size_bytes", "disk_offset", "disk_offset_hex",
                    "md5", "sha256", "location"):
            self.assertIsNone(entry[key], key)
        self.assertIn(report.UNAVAILABLE, _pdf_text(record)[1])

        offset_zero = build_report(_record([_file(0)]), CaseInfo(), START)
        self.assertEqual(offset_zero["recovered_files"][0]["disk_offset"], 0)

    def test_long_names_and_many_files_span_pages(self):
        files = [_file(n) for n in range(1, 151)]
        files[3] = _file(4, name="n" * 250 + ".jpg", export_path="/" + "long folder/" * 330)
        pdf, text = _pdf_text(_record(files), CaseInfo(notes="A long note. " * 2000))
        self.assertGreater(_page_count(pdf), 10)
        self.assertTrue(all(item.sha256 in text for item in files))
        self.assertIn("n" * 250, text)

    def test_markup_and_unsupported_characters_are_safe(self):
        name = "<b>&\x07\U0001F600.jpg"
        _, text = _pdf_text(_record([_file(1, name=name)]), CaseInfo("<i>", "नाम", "</para>"))
        self.assertIn("\\u{1F600}", text)
        self.assertIn("&lt;/para&gt;", text)
        data = json.loads(report.render_json(build_report(
            _record([_file(1, name=name, export_path="/x/\udcff")]), CaseInfo("", "नाम"), START)))
        self.assertEqual(data["recovered_files"][0]["filename"], name)
        self.assertEqual(data["recovered_files"][0]["location"], "/x/\udcff")
        self.assertEqual(data["case"]["investigator"], "नाम")

    def test_no_legal_claims(self):
        notices = " ".join(build_report(_record(), CaseInfo(), START)["notices"])
        self.assertIn("makes no claim of legal admissibility", notices)


class TestInvestigationSections(unittest.TestCase):
    def test_pdf_and_json_agree_on_audit_and_diagnostics(self):
        record = _record([_file(1)], investigation_id="INV-1", status="cancelled",
                         bytes_scanned=400_000)
        audit = _audit(3, missing_entries=2)
        data = json.loads(report.render_json(build_report(record, CaseInfo(), START, audit)))
        self.assertEqual(data["investigation"], {
            "investigation_id": "INV-1", "started_at": "2026-01-02T03:04:05.001+05:30"})
        self.assertEqual(data["audit_history"]["entries"], list(audit.entries))
        self.assertEqual(data["diagnostics"]["health"], "Needs attention")

        _, text = _pdf_text(record, audit=audit)
        for expected in ("INV-1", "Audit event 3", "audited_2.jpg", "Needs attention",
                         "2 audit entries of this investigation are missing", "not tamper-proof",
                         *(item["title"] for item in data["diagnostics"]["findings"]),
                         *data["diagnostics"]["recommended_next_steps"]):
            self.assertIn(expected, text)

    def test_unreadable_audit_history_is_unavailable(self):
        data = build_report(_record(), CaseInfo(), START)
        self.assertIsNone(data["audit_history"])
        self.assertIn("The audit history could not be read for this report.", data["notices"])


class TestBranding(unittest.TestCase):
    def _draws(self, files):
        """Return (pages, [(page, width, height, opacity)] of every image drawn)."""
        from reportlab.pdfgen.canvas import Canvas

        draws, original = [], Canvas.drawImage

        def recording(canvas, image, x, y, width, height, **options):
            draws.append((canvas.getPageNumber(), width, height,
                          canvas._extgstate.getValue("ca") or 1))
            return original(canvas, image, x, y, width, height, **options)

        with mock.patch.object(Canvas, "drawImage", recording):
            pdf, text = _pdf_text(_record(files), audit=_audit(60))
        return pdf, text, draws

    def test_logo_and_watermark_on_every_page(self):
        from PIL import Image

        pdf, _, draws = self._draws([_file(n) for n in range(1, 41)])
        pages = _page_count(pdf)
        self.assertGreater(pages, 3)
        with Image.open(report.LOGO_PATH) as logo:
            aspect = logo.width / logo.height
        for page in range(1, pages + 1):
            here = [item for item in draws if item[0] == page]
            self.assertEqual(sorted(item[3] < 0.1 for item in here), [False, True], page)
        for _, width, height, _ in draws:
            self.assertAlmostEqual(width / height, aspect, places=2)
        # Stored once per size, not once per page.
        self.assertLessEqual(len(re.findall(rb"/Subtype\s*/Image", pdf)), 4)

    def test_every_page_is_numbered(self):
        from reportlab.pdfgen.canvas import Canvas

        with mock.patch.object(Canvas, "drawRightString", autospec=True) as draw:
            pdf = _pdf_text(_record([_file(n) for n in range(1, 41)]))[0]
        labels = [c.args[3] for c in draw.call_args_list if c.args[3].startswith("Page ")]
        pages = _page_count(pdf)
        self.assertEqual(labels, [f"Page {n} of {pages}" for n in range(1, pages + 1)])

    def test_missing_logo_falls_back_to_the_name(self):
        with mock.patch.object(report, "LOGO_PATH", "/missing/logo.png"):
            pdf, _, draws = self._draws([])
        self.assertTrue(pdf.startswith(b"%PDF-"))
        self.assertEqual(draws, [])


class TestExport(unittest.TestCase):
    def setUp(self):
        self.root = tempfile.mkdtemp(prefix="sa_report_")
        self.addCleanup(shutil.rmtree, self.root, ignore_errors=True)
        self.source = os.path.join(self.root, "image.dd")
        with open(self.source, "wb") as handle:
            handle.write(b"synthetic image")
        self.output = os.path.join(self.root, "reports")

    def _allow_same_disk(self):
        """Test folders share one disk, which the real check rightly refuses."""
        patcher = mock.patch("core.report.assess_source_output")
        self.addCleanup(patcher.stop)
        return patcher.start()

    def test_formats_and_repeat_exports_never_overwrite(self):
        self._allow_same_disk()
        record = _record([_file(1)], source_path=self.source)
        with mock.patch("core.report.datetime") as clock:
            clock.now.return_value = START
            first = generate_report(record, CaseInfo("A/B: 1"), ("json", "pdf"), self.output)
            second = generate_report(record, CaseInfo("A/B: 1"), ("json",), self.output)
        self.assertEqual([os.path.basename(p) for p in first + second], [
            "SmartAutopsy_Report_A_B_1_20260102_030405.pdf",
            "SmartAutopsy_Report_A_B_1_20260102_030405.json",
            "SmartAutopsy_Report_A_B_1_20260102_030405_2.json",
        ])
        with open(first[1], encoding="utf-8") as handle:
            self.assertEqual(json.load(handle)["case"]["case_id"], "A/B: 1")
        with open(first[0], "rb") as handle:
            self.assertTrue(handle.read().rstrip().endswith(b"%%EOF"))

    def test_evidence_is_untouched_and_hashes_are_copied(self):
        self._allow_same_disk()
        evidence = os.path.join(self.root, "recovered_00001.jpg")
        with open(evidence, "wb") as handle:
            handle.write(b"recovered bytes")
        before = os.stat(evidence)
        # These hashes do not match the file, so recalculating would show.
        item = _file(1, export_path=evidence, md5="0" * 32, sha256="F" * 64)
        path, = generate_report(
            _record([item], source_path=self.source), CaseInfo(), ("json",), self.root)
        with open(path, encoding="utf-8") as handle:
            entry = json.load(handle)["recovered_files"][0]
        self.assertEqual((entry["md5"], entry["sha256"]), ("0" * 32, "F" * 64))
        after = os.stat(evidence)
        self.assertEqual((before.st_size, before.st_mtime_ns), (after.st_size, after.st_mtime_ns))
        with open(evidence, "rb") as handle:
            self.assertEqual(handle.read(), b"recovered bytes")

    def test_destination_on_source_storage_is_refused(self):
        with self.assertRaisesRegex(ReportError, "protect the evidence"):
            generate_report(_record(source_path=self.source), CaseInfo(), ("json",), self.output)
        self.assertFalse(os.path.exists(self.output))

    def test_changed_or_missing_source_device_is_refused(self):
        self._allow_same_disk()
        record = _record(source_path="/dev/sdb", device=DEVICE)
        other = dict(DEVICE, serial="ANOTHER")
        for outcome in ({"return_value": other}, {"side_effect": SafetyCheckError("gone")}):
            with self.subTest(outcome=outcome), \
                    mock.patch("core.report.validate_physical_source", **outcome):
                with self.assertRaises(ReportError):
                    generate_report(record, CaseInfo(), ("json",), self.output)
                self.assertFalse(os.path.exists(self.output))
        with mock.patch("core.report.validate_physical_source", return_value=dict(DEVICE)):
            self.assertEqual(len(generate_report(record, CaseInfo(), ("json",), self.output)), 1)

    def test_invalid_destinations_and_formats(self):
        record = _record(source_path=self.source)
        for formats, destination in (((), self.output), (("pdf",), "  ")):
            with self.assertRaises(ReportError):
                generate_report(record, CaseInfo(), formats, destination)
        self._allow_same_disk()
        with self.assertRaises(ReportError):   # a file, not a folder
            generate_report(record, CaseInfo(), ("json",), self.source)

    def test_failed_write_leaves_nothing_behind(self):
        self._allow_same_disk()
        real_open = os.open

        def disk_full(path, *args):
            if str(path).endswith(".json"):
                raise OSError(errno.ENOSPC, "No space left on device")
            return real_open(path, *args)

        with mock.patch("core.report.os.open", disk_full):
            with self.assertRaisesRegex(ReportError, "No space left"):
                generate_report(_record(source_path=self.source), CaseInfo(),
                                ("pdf", "json"), self.output)
        self.assertEqual(os.listdir(self.output), [])

    def test_missing_pdf_library_is_explained(self):
        self._allow_same_disk()
        with mock.patch.dict("sys.modules", {"reportlab.platypus": None}):
            with self.assertRaisesRegex(ReportError, "reportlab"):
                generate_report(_record(source_path=self.source), CaseInfo(), ("pdf",), self.output)


class TestGui(unittest.TestCase):
    def _complete(self, *args, scanned=500, total=1000):
        from gui.dashboard import SmartAutopsyApp

        app = SmartAutopsyApp.__new__(SmartAutopsyApp)
        for name in ("_btn_start", "_btn_stop", "_btn_report", "_progress", "_status_var",
                     "_table_count_label", "_add_table_row", "_health_label", "_btn_diagnosis"):
            setattr(app, name, mock.Mock())
        app._session_start = time.monotonic() - 5
        app._carver = None
        app._bytes_scanned, app._total_bytes = scanned, total
        app._scan_record = ScanRecord(source_path="/evidence/image.dd", started_at=START)
        with mock.patch("gui.dashboard.messagebox"):
            app._on_scan_complete(*args)
        app._btn_report.configure.assert_called_once_with(state="normal")
        return app._scan_record

    def test_finished_scan_is_recorded(self):
        bad = UnreadableRange(0, 4096, "I/O error")
        record = self._complete([_file(1)], None, "partial", (bad,))
        self.assertEqual((record.status, record.bytes_scanned, record.source_size),
                         ("partial", 500, 1000))
        self.assertEqual((record.started_at, record.files, record.unreadable_ranges),
                         (START, (_file(1, timestamp=record.files[0].timestamp),), (bad,)))
        self.assertGreaterEqual(record.duration_seconds, 5)
        self.assertIsNotNone(record.finished_at)

    def test_scan_that_failed_to_start_has_unknown_sizes(self):
        record = self._complete([], "Permission denied", "failed", scanned=0, total=-1)
        self.assertIsNone(record.bytes_scanned)
        self.assertIsNone(record.source_size)
        self.assertEqual(record.error, "Permission denied")

    def test_dialog_worker_reports_success_and_errors(self):
        from gui.dashboard import ReportDialog

        dialog = mock.Mock()
        for outcome, expected in (
            ({"return_value": ["/r/a.pdf"]}, (["/r/a.pdf"], None)),
            ({"side_effect": ReportError("why")}, ([], "why")),
        ):
            with mock.patch("gui.dashboard.generate_report", **outcome):
                ReportDialog._worker(dialog, CaseInfo(), ["pdf"], "/r")
            dialog.after.assert_called_with(0, dialog._finished, *expected)

        with mock.patch("gui.dashboard.messagebox") as box:
            ReportDialog._finished(dialog, ["/r/a.pdf"], None)
            self.assertIn("/r/a.pdf", box.showinfo.call_args.args[1])
            ReportDialog._finished(dialog, [], "why")
            self.assertEqual(box.showerror.call_args.args[1], "why")


if __name__ == "__main__":
    unittest.main()
