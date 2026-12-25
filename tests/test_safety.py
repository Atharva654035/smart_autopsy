"""Synthetic-file tests for storage preflight and collision-safe exports."""

from __future__ import annotations

import os
import shutil
import tempfile
import unittest
from unittest import mock

from core.safety import SafetyCheckError, assess_source_output
from core.safety import _sysfs_devices
from core.scanner import DriveScanner
from tests.test_sliding_window import _TestCarver, _make_minimal_png, _write_temp_file


class TestStoragePreflight(unittest.TestCase):
    def setUp(self) -> None:
        self.root = tempfile.mkdtemp(prefix="sa_safety_")
        self.source = os.path.join(self.root, "image.raw")
        with open(self.source, "wb") as handle:
            handle.write(b"synthetic image")

    def tearDown(self) -> None:
        shutil.rmtree(self.root, ignore_errors=True)

    def test_same_filesystem_destination_is_rejected(self):
        destination = os.path.join(self.root, "output")
        os.mkdir(destination)
        with mock.patch(
            "core.safety._identity",
            side_effect=[(frozenset({"same-disk"}), 100),
                         (frozenset({"same-disk"}), 100)],
        ):
            with self.assertRaisesRegex(SafetyCheckError, "Unsafe destination"):
                assess_source_output(self.source, destination)

    def test_existing_export_directory_is_checked_directly(self):
        destination = os.path.join(self.root, "output")
        os.mkdir(destination)
        with mock.patch(
            "core.safety._identity",
            side_effect=[(frozenset({"disk-source"}), 100),
                         (frozenset({"disk-output"}), 200)],
        ) as identity:
            assessment = assess_source_output(self.source, destination)

        self.assertEqual(assessment.destination, os.path.abspath(destination))
        self.assertEqual(identity.call_args_list[1].args[0], os.path.realpath(destination))

    def test_nonexistent_export_directory_uses_existing_parent(self):
        destination = os.path.join(self.root, "new-output")
        with mock.patch(
            "core.safety._identity",
            side_effect=[(frozenset({"disk-source"}), 100),
                         (frozenset({"disk-output"}), 200)],
        ) as identity:
            assessment = assess_source_output(self.source, destination)

        self.assertEqual(assessment.destination, os.path.abspath(destination))
        self.assertEqual(identity.call_args_list[1].args[0], os.path.realpath(self.root))

    def test_multiple_nonexistent_parent_directories_are_resolved(self):
        destination = os.path.join(self.root, "one", "two", "three")
        with mock.patch(
            "core.safety._identity",
            side_effect=[(frozenset({"disk-source"}), 100),
                         (frozenset({"disk-output"}), 200)],
        ) as identity:
            assessment = assess_source_output(self.source, destination)

        self.assertEqual(assessment.destination, os.path.abspath(destination))
        self.assertEqual(identity.call_args_list[1].args[0], os.path.realpath(self.root))

    def test_existing_non_directory_destination_is_rejected(self):
        destination = os.path.join(self.root, "output-file")
        with open(destination, "wb") as handle:
            handle.write(b"not a directory")
        with mock.patch(
            "core.safety._identity",
            side_effect=[(frozenset({"disk-source"}), 100),
                         (frozenset({"disk-output"}), 200)],
        ):
            with self.assertRaisesRegex(SafetyCheckError, "not a directory"):
                assess_source_output(self.source, destination)

    def test_inaccessible_destination_parent_is_rejected(self):
        destination = os.path.join(self.root, "missing", "output")
        with mock.patch(
            "core.safety._identity",
            side_effect=[(frozenset({"disk-source"}), 100),
                         (frozenset({"disk-output"}), 200)],
        ), mock.patch("core.safety.os.access", return_value=False):
            with self.assertRaisesRegex(SafetyCheckError, "not writable"):
                assess_source_output(self.source, destination)

    def test_source_partition_relationship_is_rejected(self):
        source_devices = frozenset({"/sys/devices/disk-a"})
        destination_partition = frozenset({"/sys/devices/disk-a"})
        with mock.patch(
            "core.safety._identity",
            side_effect=[(source_devices, 100), (destination_partition, 200)],
        ):
            with self.assertRaisesRegex(SafetyCheckError, "Unsafe destination"):
                assess_source_output(self.source, self.root)

    def test_unknown_device_identity_fails_closed(self):
        with mock.patch(
            "core.safety._identity", side_effect=SafetyCheckError("no sysfs mapping")
        ):
            with self.assertRaisesRegex(SafetyCheckError, "uncertain"):
                assess_source_output(self.source, self.root)

    def test_unwritable_output_is_rejected(self):
        with mock.patch(
            "core.safety._identity",
            side_effect=[(frozenset({"disk-source"}), 100),
                         (frozenset({"disk-output"}), 200)],
        ), mock.patch("core.safety.os.access", return_value=False):
            with self.assertRaisesRegex(SafetyCheckError, "not writable"):
                assess_source_output(self.source, self.root)

    def test_separate_devices_return_preflight_summary(self):
        with mock.patch(
            "core.safety._identity",
            side_effect=[(frozenset({"disk-source"}), 100),
                         (frozenset({"disk-output"}), 200)],
        ):
            assessment = assess_source_output(self.source, self.root)
        self.assertIn("Storage safety check passed", assessment.summary)
        self.assertEqual(assessment.destination_devices, frozenset({"disk-output"}))

    def test_sysfs_partition_resolves_to_parent_disk(self):
        sysroot = os.path.join(self.root, "sys")
        disk = os.path.join(sysroot, "devices", "disk-a")
        partition = os.path.join(disk, "disk-a1")
        dev_links = os.path.join(sysroot, "dev", "block")
        os.makedirs(partition)
        os.makedirs(dev_links)
        with open(os.path.join(disk, "dev"), "w", encoding="ascii") as handle:
            handle.write("8:0")
        with open(os.path.join(partition, "dev"), "w", encoding="ascii") as handle:
            handle.write("8:1")
        with open(os.path.join(partition, "partition"), "w", encoding="ascii") as handle:
            handle.write("1")
        try:
            os.symlink(disk, os.path.join(dev_links, "8:0"))
            os.symlink(partition, os.path.join(dev_links, "8:1"))
        except (OSError, NotImplementedError) as exc:
            self.skipTest(f"symlink creation is unavailable: {exc}")

        actual = _sysfs_devices(os.makedev(8, 1), sysroot)
        self.assertEqual(actual, frozenset({os.path.realpath(disk)}))


class TestCollisionSafeExport(unittest.TestCase):
    def test_existing_recovery_name_is_preserved(self):
        source_path = _write_temp_file(_make_minimal_png())
        output_dir = tempfile.mkdtemp(prefix="sa_collision_")
        existing_path = os.path.join(output_dir, "recovered_00001.png")
        with open(existing_path, "wb") as handle:
            handle.write(b"keep existing contents")
        try:
            scanner = DriveScanner(source_path)
            results = _TestCarver().carve_stream(scanner, output_dir)
            self.assertEqual(len(results), 1)
            self.assertEqual(results[0].name, "recovered_00002.png")
            with open(existing_path, "rb") as handle:
                self.assertEqual(handle.read(), b"keep existing contents")
        finally:
            os.remove(source_path)
            shutil.rmtree(output_dir, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
