"""Mocked block-device inventory and acquisition-safeguard tests."""

from __future__ import annotations

import json
import os
import stat
import tempfile
import unittest
from types import SimpleNamespace
from unittest import mock

from core.safety import SafetyCheckError
from core.scanner import (
    DriveScanner,
    _make_device_number,
    list_physical_drives,
    physical_device_snapshot,
    validate_physical_source,
)


def _lsblk_payload(mounted: bool = False) -> str:
    return json.dumps({
        "blockdevices": [{
            "name": "sdb",
            "path": "/dev/sdb",
            "size": 32000000000,
            "type": "disk",
            "model": "Flash Drive",
            "vendor": "Example",
            "tran": "usb",
            "serial": "USB123",
            "mountpoints": [None],
            "maj:min": "8:16",
            "ro": False,
            "children": [{
                "name": "sdb1",
                "path": "/dev/sdb1",
                "size": 31999000000,
                "type": "part",
                "model": None,
                "vendor": None,
                "tran": "",
                "serial": None,
                "mountpoints": ["/media/user/USB"] if mounted else [None],
                "maj:min": "8:17",
                "ro": False,
            }],
        }]
    })


def _record(
    *, mounted: bool = False, system: bool = False,
    mount_known: bool = True, system_known: bool = True,
) -> dict:
    return {
        "name": "sdb",
        "path": "/dev/sdb",
        "size_bytes": "32000000000",
        "capacity_known": True,
        "human_size": "29.80 GiB",
        "type": "disk",
        "physical_path": "/dev/sdb",
        "physical_mountpoints": ("/media/user/USB",) if mounted else (),
        "mounted": mounted,
        "mount_status_known": mount_known,
        "major_minor": "8:16",
        "serial": "USB123",
        "vendor": "Example",
        "model": "Flash Drive",
        "transport": "usb",
        "is_usb": True,
        "identity_known": True,
        "is_system": system,
        "system_status_known": system_known,
    }


class TestDeviceDiscovery(unittest.TestCase):
    def test_usb_device_and_mounts_on_child_partitions_are_detected(self) -> None:
        with mock.patch(
            "core.scanner.subprocess.run",
            return_value=SimpleNamespace(stdout=_lsblk_payload(mounted=True)),
        ), mock.patch("core.scanner.system_backing_devices", return_value=frozenset({"sys-root"})), \
             mock.patch(
                 "core.scanner.block_device_backing_devices",
                 side_effect=lambda path: frozenset({"sys-usb"}) if path == "/dev/sdb"
                 else frozenset({"sys-usb"}),
             ):
            devices = list_physical_drives()

        disk, partition = devices
        self.assertTrue(disk["is_usb"])
        self.assertEqual(disk["vendor"], "Example")
        self.assertEqual(disk["model"], "Flash Drive")
        self.assertTrue(disk["mounted"])
        self.assertEqual(disk["physical_mountpoints"], ("/media/user/USB",))
        self.assertTrue(partition["mounted"])
        self.assertEqual(partition["physical_path"], "/dev/sdb")
        self.assertTrue(partition["is_usb"])
        self.assertEqual(partition["serial"], "USB123")


class TestPhysicalSourceValidation(unittest.TestCase):
    def _validate(self, record: dict):
        info = SimpleNamespace(
            st_mode=stat.S_IFBLK | 0o600,
            st_rdev=_make_device_number(8, 16),
        )
        with mock.patch("core.scanner.os.stat", return_value=info), mock.patch(
            "core.scanner.os.path.realpath", return_value="/dev/sdb"
        ), mock.patch("core.scanner.list_physical_drives", return_value=[record]):
            return validate_physical_source("/dev/sdb")

    def test_mounted_physical_source_is_rejected_with_manual_unmount_guidance(self) -> None:
        with self.assertRaisesRegex(SafetyCheckError, "Unmount them manually"):
            self._validate(_record(mounted=True))

    def test_unmounted_physical_source_is_accepted(self) -> None:
        result = self._validate(_record())
        self.assertEqual(result["path"], "/dev/sdb")

    def test_running_system_disk_is_rejected(self) -> None:
        with self.assertRaisesRegex(SafetyCheckError, "running system"):
            self._validate(_record(system=True))

    def test_unknown_mount_or_system_metadata_fails_safely(self) -> None:
        with self.assertRaisesRegex(SafetyCheckError, "Mount status.*unknown"):
            self._validate(_record(mount_known=False))
        with self.assertRaisesRegex(SafetyCheckError, "system disk.*could not be identified"):
            self._validate(_record(system_known=False))

    def test_missing_identity_metadata_is_rejected(self) -> None:
        record = _record()
        record["identity_known"] = False
        with self.assertRaisesRegex(SafetyCheckError, "identity.*missing or changed"):
            self._validate(record)

    def test_unknown_capacity_is_rejected(self) -> None:
        record = _record()
        record["capacity_known"] = False
        with self.assertRaisesRegex(SafetyCheckError, "Capacity.*unknown"):
            self._validate(record)


class TestReadOnlyAndImageOpening(unittest.TestCase):
    def test_physical_source_is_opened_read_only_after_revalidation(self) -> None:
        record = _record()
        scanner = DriveScanner.__new__(DriveScanner)
        scanner.target_path = "/dev/sdb"
        scanner.is_block_device = True
        scanner._expected_device_identity = physical_device_snapshot(record)
        scanner._fd = None
        scanner._fh = None
        info = SimpleNamespace(
            st_mode=stat.S_IFBLK | 0o600, st_rdev=_make_device_number(8, 16)
        )
        with mock.patch("core.scanner.validate_physical_source", return_value=record), \
             mock.patch("core.scanner.os.open", return_value=123) as open_device, \
             mock.patch("core.scanner.os.fstat", return_value=info):
            scanner._open()

        flags = open_device.call_args.args[1]
        self.assertFalse(flags & os.O_WRONLY)
        self.assertFalse(flags & os.O_RDWR)

    def test_device_identity_change_before_open_is_rejected(self) -> None:
        original = _record()
        changed = dict(original)
        changed["serial"] = "REPLACED-DEVICE"
        scanner = DriveScanner.__new__(DriveScanner)
        scanner.target_path = "/dev/sdb"
        scanner.is_block_device = True
        scanner._expected_device_identity = physical_device_snapshot(original)
        scanner._fd = None
        scanner._fh = None
        with mock.patch("core.scanner.validate_physical_source", return_value=changed), \
             mock.patch("core.scanner.os.open") as open_device:
            with self.assertRaisesRegex(SafetyCheckError, "identity changed"):
                scanner._open()
        open_device.assert_not_called()

    def test_disk_image_opening_remains_supported(self) -> None:
        with tempfile.NamedTemporaryFile(delete=False) as image:
            image.write(b"image bytes")
            path = image.name
        try:
            scanner = DriveScanner(path, expected_source_is_block_device=False)
            self.assertFalse(scanner.is_block_device)
            windows = list(scanner.read_blocks())
            self.assertEqual(windows[0][1], b"image bytes")
        finally:
            scanner.close()
            os.remove(path)

    def test_confirmed_physical_source_cannot_become_an_image_path(self) -> None:
        with tempfile.NamedTemporaryFile(delete=False) as image:
            path = image.name
        try:
            with self.assertRaisesRegex(SafetyCheckError, "Source type changed"):
                DriveScanner(path, expected_source_is_block_device=True)
        finally:
            os.remove(path)


class TestPhysicalConfirmation(unittest.TestCase):
    def test_confirmation_names_path_capacity_and_write_protection_limit(self) -> None:
        from gui.dashboard import SmartAutopsyApp

        with mock.patch("gui.dashboard.messagebox.askokcancel", return_value=True) as confirm:
            accepted = SmartAutopsyApp._confirm_physical_device(_record(), "Output is separate.")

        self.assertTrue(accepted)
        title, body = confirm.call_args.args
        self.assertEqual(title, "Confirm Physical Source Device")
        self.assertIn("/dev/sdb", body)
        self.assertIn("32000000000 bytes", body)
        self.assertIn("does not provide hardware-level write protection", body)


if __name__ == "__main__":
    unittest.main()
