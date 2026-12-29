"""Tests for the runtime log file location and creation."""

from __future__ import annotations

import logging
import os
import stat
import tempfile
import unittest
from unittest import mock

from core import applog

USER = (1000, 1001, os.path.join(os.sep, "home", "kali"))


class TestAppLog(unittest.TestCase):
    def setUp(self):
        folder = tempfile.TemporaryDirectory(prefix="sa_log_")
        self.addCleanup(folder.cleanup)
        self.path = os.path.join(folder.name, "new", "state", "app.log")

    def _write(self, message):
        handler = applog.open_log_handler(self.path)
        try:
            handler.emit(logging.LogRecord("t", logging.INFO, "", 0, message, None, None))
        finally:
            handler.stream.close()

    def test_location_is_the_real_users_home(self):
        with mock.patch.object(applog, "invoking_user", return_value=USER):
            self.assertTrue(applog.default_log_path().startswith(USER[2] + os.sep))
        with mock.patch.object(applog, "invoking_user", return_value=None):
            self.assertTrue(applog.default_log_path().startswith(os.path.expanduser("~")))

    def test_creates_folders_and_appends(self):
        self._write("first \u2014")
        self._write("second")
        with open(self.path, encoding="utf-8") as handle:
            self.assertEqual(handle.read().splitlines(), ["first \u2014", "second"])
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(os.stat(self.path).st_mode), 0o600)

    def test_new_file_and_folders_go_to_the_real_user(self):
        with mock.patch.object(applog, "invoking_user", return_value=USER), \
                mock.patch("core.ownership.os.chown", create=True) as chown:
            self._write("first")
            self.assertEqual(chown.call_count, 3)   # two new folders and the file
            self.assertTrue(all(c.args[1:] == USER[:2] for c in chown.call_args_list))
            self._write("second")
            self.assertEqual(chown.call_count, 3)   # an existing log is left alone

    def test_unwritable_location_raises_oserror(self):
        blocker = os.path.dirname(os.path.dirname(self.path))
        with open(blocker, "w", encoding="utf-8"):
            pass
        with self.assertRaises(OSError):
            applog.open_log_handler(self.path)


if __name__ == "__main__":
    unittest.main()
