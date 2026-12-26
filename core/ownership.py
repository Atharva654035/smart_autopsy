"""Give files created under ``sudo`` back to the user who started the app.

Scanning a physical disk needs root, so recovered files would otherwise belong
to root and the investigator's own applications could not open them.
"""

from __future__ import annotations

import logging
import os
from typing import List, Optional, Tuple

log = logging.getLogger("smart_autopsy.ownership")


def invoking_user() -> Optional[Tuple[int, int, str]]:
    """Return (uid, gid, home) of the user behind sudo/pkexec, or None."""
    if getattr(os, "geteuid", lambda: -1)() != 0:
        return None
    uid = os.environ.get("SUDO_UID") or os.environ.get("PKEXEC_UID") or ""
    if not uid.isdigit() or int(uid) == 0:
        return None
    import pwd  # POSIX only

    try:
        entry = pwd.getpwuid(int(uid))
    except KeyError:
        return None
    return entry.pw_uid, entry.pw_gid, entry.pw_dir


def default_export_dir() -> str:
    """Return the export folder in the real user's home, even under sudo."""
    user = invoking_user()
    home = user[2] if user else os.path.expanduser("~")
    return os.path.join(home, "smart_autopsy_exports")


def hand_over(target, user: Optional[Tuple[int, int, str]]) -> None:
    """Change the owner of *target* (path or descriptor) to *user*, if any."""
    if user is None:
        return
    try:
        os.chown(target, user[0], user[1])
    except OSError as exc:
        # FAT/exFAT and some shared folders have no per-file owner.
        log.debug("Could not change owner of %s: %s", target, exc)


def make_export_dir(path: str, user: Optional[Tuple[int, int, str]]) -> None:
    """Create *path* and hand over only the folders created here."""
    created: List[str] = []
    current = os.path.abspath(path)
    while not os.path.exists(current):
        created.append(current)
        current = os.path.dirname(current)
    os.makedirs(path, exist_ok=True)
    for folder in reversed(created):
        hand_over(folder, user)
