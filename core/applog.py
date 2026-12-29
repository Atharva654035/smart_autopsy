"""Runtime log file, kept in the user's home and never beside the program.

An installed copy lives in a system folder that normal users cannot write to.
"""

from __future__ import annotations

import logging
import os
from typing import Optional

from .ownership import hand_over, invoking_user, make_export_dir


def default_log_path() -> str:
    """Return the log location in the real user's home, even under sudo."""
    user = invoking_user()
    home = user[2] if user else os.path.expanduser("~")
    return os.path.join(home, ".local", "state", "smart_autopsy", "smart_autopsy.log")


def open_log_handler(path: Optional[str] = None) -> logging.Handler:
    """Return a handler that appends to the log file.  Raises OSError."""
    path = path or default_log_path()
    owner = invoking_user()
    folder = os.path.dirname(path)
    if not os.path.isdir(folder):
        make_export_dir(folder, owner)
    # Possibly root writing in a user's folder, so never follow a symlink.
    fd = os.open(
        path,
        os.O_WRONLY | os.O_CREAT | os.O_APPEND | getattr(os, "O_NOFOLLOW", 0),
        0o600,
    )
    if os.fstat(fd).st_size == 0:
        hand_over(fd, owner)
    return logging.StreamHandler(os.fdopen(fd, "a", encoding="utf-8"))
