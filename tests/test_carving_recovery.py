"""Recovery tests: every file must be found, whole, and with its exact bytes."""

from __future__ import annotations

import errno
import io
import os
import random
import shutil
import struct
import tempfile
import unittest
import zipfile
from unittest import mock

from PIL import Image

from core.carver import FileCarver
from core.parsers import carve_gif, carve_jpeg, carve_mp3, carve_pdf, carve_zip
from core.scanner import DriveScanner, is_ewf_image
from tests.test_scan_errors import FaultReader
from tests.test_sliding_window import _TestCarver, _make_minimal_png, _write_temp_file

PAD = b"\x00" * 10_000


def _noise_image(size: int = 200, seed: int = 1) -> Image.Image:
    return Image.frombytes("RGB", (size, size), random.Random(seed).randbytes(size * size * 3))


def _jpeg(**options) -> bytes:
    out = io.BytesIO()
    _noise_image().save(out, "JPEG", **options)
    return out.getvalue()


def _gif() -> bytes:
    out = io.BytesIO()
    _noise_image(700).convert("P").save(out, "GIF")
    return out.getvalue()


def _zip(names=("a.bin", "b.bin"), comment: bytes = b"", payload: bytes = b"z" * 6000) -> bytes:
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w") as archive:
        for name in names:
            archive.writestr(name, payload)
        archive.comment = comment
    return out.getvalue()


def _pdf(body: bytes = b"") -> bytes:
    head = b"%PDF-1.4\n1 0 obj\n<<>>\nstream\n" + b"p" * 5000 + body + b"\nendstream\nendobj\n"
    return head + b"xref\n0 1\ntrailer\n<<>>\nstartxref\n%d\n%%%%EOF\n" % len(head)


def _mp3(frames: int = 20) -> bytes:
    return (b"\xff\xfb\x90\x00" + b"\x55" * 413) * frames


def _carve(data: bytes, chunk_size: int = 65536, failures=None, carver=None):
    """Return [(type, offset, bytes)] and the file names."""
    path = _write_temp_file(data)
    output = tempfile.mkdtemp(prefix="sa_recovery_")
    try:
        scanner = DriveScanner(path, chunk_size=chunk_size)
        if failures:
            scanner._fh = FaultReader(data, failures)
        found = []
        results = (carver or _TestCarver()).carve_stream(scanner, output)
        for item in results:
            with open(item.export_path, "rb") as handle:
                found.append((item.file_type, item.offset_int, handle.read()))
        return found, [item.name for item in results]
    finally:
        shutil.rmtree(output, ignore_errors=True)
        os.remove(path)


class TestNeighbouringFiles(unittest.TestCase):
    def test_every_file_is_recovered_exactly_at_any_chunk_size(self):
        files = [
            ("JPG", _jpeg()), ("PNG", _make_minimal_png()),
            ("JPG", _jpeg(progressive=True)), ("PDF", _pdf()), ("GIF", _gif()),
            ("ZIP", _zip()), ("MP3", _mp3()), ("PDF", _pdf()), ("ZIP", _zip(comment=b"note")),
            ("PNG", _make_minimal_png()),
        ]
        for gap in (b"", PAD):
            data, expected = b"", []
            for kind, content in files:
                data += gap
                expected.append((kind, len(data), content))
                data += content
            for chunk_size in (4096, 65536, 2 * 1024 * 1024):
                with self.subTest(gap=len(gap), chunk_size=chunk_size):
                    found, names = _carve(data, chunk_size)
                    self.assertEqual([f[:2] for f in found], [e[:2] for e in expected])
                    self.assertEqual(found, expected)
                    self.assertEqual(
                        [name.split(".")[0] for name in names],
                        [f"recovered_{n:05d}" for n in range(1, len(files) + 1)],
                    )

    def test_stray_headers_do_not_hide_files(self):
        png = _make_minimal_png()
        for stray in (
            b"\xff\xfb", b"ID3\x04\x00\x00\x7f\x7f\x7f\x7f", b"ID3\x04\x00\x00\x07\x7f\x7f\x7f",
            b"%PDF-1.4", b"PK\x03\x04", b"PK\x03\x04\x14\x00\x06\x00",
            b"GIF89a", b"\xff\xd8\xff\xe0", b"\x89PNG\r\n\x1a\n",
        ):
            with self.subTest(stray=stray):
                found, _ = _carve(PAD + stray + PAD + png + PAD)
                self.assertIn(("PNG", len(PAD) * 2 + len(stray), png), found)

    def test_file_after_truncated_file_of_same_type(self):
        for kind, whole in (("JPG", _jpeg()), ("PDF", _pdf()), ("ZIP", _zip())):
            with self.subTest(kind=kind):
                cut = whole[: len(whole) - 1000]
                found, _ = _carve(cut + whole)
                self.assertIn((kind, len(cut), whole), found)

    def test_file_after_mp3_cut_inside_a_frame(self):
        png = _make_minimal_png()
        cut = _mp3()[:-100]
        found, _ = _carve(cut + png + PAD)
        self.assertIn(("PNG", len(cut), png), found)

    def test_files_between_truncated_pdf_and_unrelated_eof(self):
        png = _make_minimal_png()
        cut = _pdf()[:-20]
        found, _ = _carve(cut + png + PAD + b"%%EOF" + PAD)
        self.assertIn(("PNG", len(cut), png), found)

    def test_pdf_cut_after_its_xref_before_a_similar_pdf(self):
        whole, png = _pdf(), _make_minimal_png()
        cut = whole[:-3]
        found, _ = _carve(cut + png + whole + PAD)
        self.assertIn(("PNG", len(cut), png), found)
        self.assertIn(("PDF", len(cut) + len(png), whole), found)

    def test_intact_zip_between_damaged_ones(self):
        whole = _zip()
        found, _ = _carve(whole[:-1000] + whole + whole[100:])
        self.assertIn(("ZIP", len(whole) - 1000, whole), found)

    def test_buffered_files_survive_a_read_error(self):
        # The stray PDF header is still waiting for data when the error occurs.
        png = _make_minimal_png()
        data = (b"%PDF-1.4" + PAD + png).ljust(65536, b"\x00") + b"\x00" * 65536
        found, _ = _carve(data, failures={2: errno.EIO})
        self.assertEqual(found, [("PNG", 8 + len(PAD), png)])


class TestExactFileEnds(unittest.TestCase):
    def test_recovered_zip_opens(self):
        data, _ = carve_zip(_zip(comment=b"hello") + PAD)
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            self.assertIsNone(archive.testzip())
            self.assertEqual(archive.comment, b"hello")

    def test_nested_zip_does_not_end_the_outer_one(self):
        outer = _zip(names=("inner.zip", "other.zip"), payload=_zip())
        self.assertEqual(carve_zip(outer + PAD)[0], outer)

    def test_zip_missing_its_start_is_saved_once(self):
        tail = _zip(names=[f"{n}.bin" for n in range(6)])[100:]
        found, _ = _carve(PAD + tail + PAD)
        self.assertEqual(len(found), 1)

    def test_progressive_jpeg(self):
        image = _jpeg(progressive=True)
        self.assertEqual(carve_jpeg(image + PAD)[0], image)

    def test_gif_with_trailer_bytes_inside_image_data(self):
        image = _gif()
        self.assertLess(image.find(b"\x00\x3b"), len(image) - 2)
        self.assertEqual(carve_gif(image + PAD)[0], image)

    def test_pdf_incremental_update_and_embedded_pdf(self):
        updated = _pdf() + b"9 0 obj\n<<>>\nendobj\nxref\nstartxref\n0\n%%EOF\n"
        self.assertEqual(carve_pdf(updated + PAD)[0], updated)
        outer = _pdf(body=_pdf())
        self.assertEqual(carve_pdf(outer + PAD)[0], outer)

    def test_mp3_with_id3_and_mpeg2_frames(self):
        tag = b"ID3\x04\x00\x00\x00\x00\x02\x00" + b"\x00" * 256
        # MPEG-2 Layer III, 64 kbps at 22.05 kHz: 72 * 64000 / 22050 = 208 bytes.
        audio = tag + (b"\xff\xf3\x80\x00" + b"\x55" * 204) * 30
        self.assertEqual(carve_mp3(audio + PAD)[0], audio)


class TestCondition(unittest.TestCase):
    def test_only_damaged_files_are_marked_suspect(self):
        for whole in (_jpeg(), _zip(), _pdf(), _gif(), _mp3(), _make_minimal_png()):
            _, names = _carve(PAD + whole + PAD)
            self.assertEqual([n for n in names if "_suspect" in n], [])
        _, names = _carve(PAD + _jpeg()[:-3000] + PAD)
        self.assertEqual(names, ["recovered_00001_suspect.jpg"])

    def test_zip_with_overwritten_contents_is_suspect(self):
        damaged = bytearray(_zip())
        damaged[1000:2000] = b"\x11" * 1000
        found, names = _carve(PAD + bytes(damaged) + PAD)
        self.assertEqual(names, ["recovered_00001_suspect.zip"])
        self.assertEqual(found[0][2], bytes(damaged))


class TestOwnership(unittest.TestCase):
    USER = (1000, 1001, "/home/kali")

    def test_files_and_new_folders_go_to_the_sudo_user(self):
        root = tempfile.mkdtemp(prefix="sa_owner_")
        image = _write_temp_file(_make_minimal_png())
        output = os.path.join(root, "new", "export")
        try:
            with mock.patch("core.carver.invoking_user", return_value=self.USER), \
                    mock.patch("core.ownership.os.chown", create=True) as chown, \
                    mock.patch.object(FileCarver, "_assert_safe_output"):
                results = FileCarver().carve_stream(DriveScanner(image), output)
            self.assertEqual(len(results), 1)
            targets = [call.args[0] for call in chown.call_args_list]
            self.assertEqual(targets[:2], [os.path.join(root, "new"), output])
            self.assertIsInstance(targets[2], int)   # the recovered file
            self.assertTrue(all(c.args[1:] == (1000, 1001) for c in chown.call_args_list))
        finally:
            shutil.rmtree(root, ignore_errors=True)
            os.remove(image)

    def test_sudo_user_is_detected(self):
        from core import ownership

        entry = mock.Mock(pw_uid=1000, pw_gid=1001, pw_dir="/home/kali")
        pwd = mock.Mock(getpwuid=mock.Mock(return_value=entry))
        with mock.patch.dict("sys.modules", {"pwd": pwd}), \
                mock.patch.object(os, "geteuid", lambda: 0, create=True):
            with mock.patch.dict(os.environ, {"SUDO_UID": "1000"}):
                self.assertEqual(ownership.invoking_user(), self.USER)
                self.assertTrue(ownership.default_export_dir().startswith("/home/kali"))
            with mock.patch.dict(os.environ, {"SUDO_UID": "0", "PKEXEC_UID": ""}):
                self.assertIsNone(ownership.invoking_user())


class TestStopping(unittest.TestCase):
    def test_stop_keeps_files_already_found(self):
        png = _make_minimal_png()
        carver = _TestCarver()
        path = _write_temp_file(png + PAD * 100)
        output = tempfile.mkdtemp(prefix="sa_stop_")
        scanner = DriveScanner(path, chunk_size=65536)
        blocks = scanner.read_blocks

        def stop_after_first():
            for number, block in enumerate(blocks()):
                carver.stop_flag = number > 0
                yield block

        try:
            with mock.patch.object(scanner, "read_blocks", stop_after_first):
                results = carver.carve_stream(scanner, output)
            self.assertEqual(len(results), 1)
            self.assertTrue(carver.last_scan_cancelled)
        finally:
            shutil.rmtree(output, ignore_errors=True)
            os.remove(path)


class TestGuiScanInputs(unittest.TestCase):
    def _start(self, target: str, ticked: bool):
        from gui import dashboard

        app = dashboard.SmartAutopsyApp.__new__(dashboard.SmartAutopsyApp)
        app._target_var = mock.Mock(get=lambda: target)
        app._dest_var = mock.Mock(get=lambda: "out")
        app._type_vars = {"JPEG": mock.Mock(get=lambda: ticked)}
        app._check_dest_safety = mock.Mock(return_value=False)
        app._dest_warn = mock.Mock()
        with mock.patch.object(dashboard.messagebox, "showerror") as error:
            app._start_scan()
        return app, error.call_args.args[0]

    def test_no_types_selected_is_refused(self):
        path = _write_temp_file(b"raw image")
        try:
            app, title = self._start(path, ticked=False)
            self.assertEqual(title, "No File Types Selected")
            app, title = self._start(path, ticked=True)
            self.assertEqual(title, "Safety Violation")   # got past the type check
            self.assertEqual([ext for ext, _ in app._selected_signatures()], ["jpg"])
        finally:
            os.remove(path)

    def test_e01_image_is_refused(self):
        path = _write_temp_file(b"EVF\x09\x0d\x0a\xff\x00" + b"\x00" * 100)
        try:
            self.assertTrue(is_ewf_image(path))
            _, title = self._start(path, ticked=True)
            self.assertEqual(title, "Unsupported Image Format")
        finally:
            os.remove(path)


if __name__ == "__main__":
    unittest.main()
