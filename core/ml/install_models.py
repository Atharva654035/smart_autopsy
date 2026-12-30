"""Install the pretrained FiFTy models.  Run by hand, never by the application.

    python3 -m core.ml.install_models                 download from GitHub (about 8 MB)
    python3 -m core.ml.install_models --from FOLDER   copy from a FiFTy checkout (offline)

Every file must match its known SHA-256.
"""

from __future__ import annotations

import argparse
import hashlib
import os
import sys
import urllib.request
from typing import List, Optional

from ..ownership import hand_over, invoking_user, make_export_dir
from .fifty_adapter import (
    LABELS_FILE, LABELS_SHA256, MODELS, SOURCE_COMMIT, SOURCE_URL, user_model_dir,
)

_RAW = SOURCE_URL.replace("github.com", "raw.githubusercontent.com") + "/" + SOURCE_COMMIT
FILES = {   # path in the FiFTy repository: SHA-256
    "LICENSE": "6f3e2e19b71383cc3ee4b91e0450522f865bc2cb52331a74f4aacc0faf3978d2",
    f"fifty/utilities/{LABELS_FILE}": LABELS_SHA256,
    **{f"fifty/utilities/models/{spec.filename}": spec.sha256 for spec in MODELS.values()},
}


def _fetch(path: str, folder: Optional[str]) -> bytes:
    if folder is not None:
        with open(os.path.join(folder, *path.split("/")), "rb") as handle:
            data = handle.read()
        # Git on Windows may check text files out with CRLF line endings.
        return data.replace(b"\r\n", b"\n") if path == "LICENSE" else data
    with urllib.request.urlopen(f"{_RAW}/{path}", timeout=60) as response:
        return response.read(64 * 1024 * 1024)


def install(destination: str, folder: Optional[str] = None) -> None:
    """Install every file into *destination*, or raise OSError."""
    owner = invoking_user()
    make_export_dir(destination, owner)
    for path, sha256 in FILES.items():
        name = "LICENSE.FiFTy" if path == "LICENSE" else os.path.basename(path)
        target = os.path.join(destination, name)
        data = _fetch(path, folder)
        if hashlib.sha256(data).hexdigest() != sha256:
            raise OSError(f"{path} does not match its known SHA-256, so it was not installed.")
        partial = target + ".part"
        with open(partial, "wb") as handle:
            handle.write(data)
        os.replace(partial, target)
        hand_over(target, owner)
        print(f"installed {target}")


def main(arguments: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Install the pretrained FiFTy models.")
    parser.add_argument("--from", dest="folder", help="FiFTy checkout to copy from")
    parser.add_argument("--dest", default=user_model_dir(), help="default: %(default)s")
    options = parser.parse_args(arguments)
    try:
        install(options.dest, options.folder)
    except OSError as exc:
        print(f"The models were not installed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
