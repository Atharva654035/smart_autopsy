"""Fail-closed source and recovery-destination checks.

On Linux, filesystem device numbers are mapped through sysfs so partitions
and device-mapper/RAID relationships can be compared with the source disk.
For ordinary image files, the containing filesystem is treated as the source.
"""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import FrozenSet, Set, Tuple


class SafetyCheckError(RuntimeError):
    """Raised when source/destination separation cannot be proven safe."""


@dataclass(frozen=True)
class SafetyAssessment:
    source: str
    destination: str
    source_devices: FrozenSet[str]
    destination_devices: FrozenSet[str]
    summary: str


def _existing_path(path: str) -> Tuple[str, str]:
    """Return (requested destination, nearest existing parent path)."""
    candidate = os.path.abspath(os.path.expanduser(path))
    requested = candidate
    while not os.path.exists(candidate):
        parent, leaf = os.path.split(candidate)
        if not leaf or parent == candidate:
            raise SafetyCheckError(f"Cannot resolve destination path: {path}")
        candidate = parent
    return requested, os.path.realpath(candidate)


def _sysfs_devices(dev_number: int, sysfs_root: str = "/sys") -> FrozenSet[str]:
    """Return leaf block-device identities backing a Linux device number."""
    major, minor = os.major(dev_number), os.minor(dev_number)
    start = Path(sysfs_root) / "dev" / "block" / f"{major}:{minor}"
    if not start.exists():
        raise SafetyCheckError(
            f"Linux cannot map device {major}:{minor} through sysfs; refusing scan."
        )

    visited: Set[str] = set()

    def walk(node: Path) -> Set[str]:
        resolved = str(node.resolve(strict=True))
        if resolved in visited:
            return set()
        visited.add(resolved)

        slaves_dir = Path(resolved) / "slaves"
        slaves = list(slaves_dir.iterdir()) if slaves_dir.is_dir() else []
        if slaves:
            leaves: Set[str] = set()
            for slave in slaves:
                leaves.update(walk(slave))
            if not leaves:
                raise SafetyCheckError(f"Cannot resolve backing devices for {node}.")
            return leaves

        # A partition is backed by its containing whole-disk device.
        if (Path(resolved) / "partition").exists():
            parent = Path(resolved).parent
            if not (parent / "dev").exists():
                raise SafetyCheckError(f"Cannot resolve parent disk for {node}.")
            return walk(parent)

        # A loop device has a backing file. Resolve that file's filesystem too.
        backing = Path(resolved) / "loop" / "backing_file"
        if backing.exists():
            backing_name = backing.read_text(encoding="utf-8").strip()
            if backing_name:
                backing_path = backing_name if backing_name.startswith("/") else "/" + backing_name
                backing_stat = os.stat(backing_path)
                if os.name == "posix" and sysfs_root == "/sys":
                    return set(_sysfs_devices(backing_stat.st_dev, sysfs_root))
                raise SafetyCheckError("Cannot resolve loop backing file in test sysfs.")

        return {resolved}

    devices = walk(start)
    if not devices:
        raise SafetyCheckError(f"No physical backing device found for {major}:{minor}.")
    return frozenset(devices)


def block_device_backing_devices(path: str, sysfs_root: str = "/sys") -> FrozenSet[str]:
    """Return backing-device identities for a block-device node."""
    info = os.stat(path)
    if not stat.S_ISBLK(info.st_mode):
        raise SafetyCheckError(f"Selected source is not a block device: {path}")
    return _sysfs_devices(info.st_rdev, sysfs_root)


def system_backing_devices(sysfs_root: str = "/sys") -> FrozenSet[str]:
    """Resolve block devices backing root and common system mountpoints."""
    devices: Set[str] = set()
    for target in ("/", "/boot", "/usr", "/var"):
        try:
            result = subprocess.run(
                ["findmnt", "--noheadings", "--raw", "--output", "MAJ:MIN", "--target", target],
                capture_output=True,
                text=True,
                check=True,
            )
        except (OSError, subprocess.CalledProcessError) as exc:
            if target == "/":
                raise SafetyCheckError(
                    f"Cannot identify the running system disk with findmnt: {exc}"
                ) from exc
            continue

        value = result.stdout.strip().splitlines()
        if not value:
            if target == "/":
                raise SafetyCheckError(
                    "findmnt did not report a device for the running system root."
                )
            continue
        try:
            major_text, minor_text = value[0].strip().split(":", 1)
            major, minor = int(major_text), int(minor_text)
            # Non-block pseudo-filesystems (for example tmpfs under /var) do
            # not identify a candidate physical source device.
            if major == 0 and target != "/":
                continue
            device_number = os.makedev(major, minor)
        except (ValueError, OSError) as exc:
            raise SafetyCheckError(
                f"Invalid system mount identity from findmnt for {target}: {value[0]!r}"
            ) from exc
        try:
            devices.update(_sysfs_devices(device_number, sysfs_root))
        except SafetyCheckError:
            if target == "/":
                raise
    if not devices:
        raise SafetyCheckError("No block device could be mapped for the running system.")
    return frozenset(devices)


def _identity(path: str, sysfs_root: str = "/sys") -> Tuple[FrozenSet[str], int]:
    info = os.stat(path)
    if os.name == "nt" or sysfs_root != "/sys":
        # Portable image-file path and injectable sysfs tests use st_dev.
        return frozenset({f"filesystem:{info.st_dev}"}), info.st_dev
    if stat.S_ISBLK(info.st_mode):
        return _sysfs_devices(info.st_rdev, sysfs_root), info.st_dev
    return _sysfs_devices(info.st_dev, sysfs_root), info.st_dev


def assess_source_output(
    source_path: str,
    output_dir: str,
    *,
    sysfs_root: str = "/sys",
) -> SafetyAssessment:
    """Prove source and output are on separate storage, or fail closed."""
    source = os.path.realpath(source_path)
    destination, existing_destination = _existing_path(output_dir)
    try:
        source_devices, source_fs = _identity(source, sysfs_root)
        destination_devices, destination_fs = _identity(existing_destination, sysfs_root)
    except (OSError, SafetyCheckError) as exc:
        raise SafetyCheckError(f"Storage identity is uncertain: {exc}") from exc

    if source_fs == destination_fs or source_devices.intersection(destination_devices):
        raise SafetyCheckError(
            "Unsafe destination: the output directory is on the source storage "
            "device or one of its partitions. Choose a separate physical drive."
        )

    if os.path.exists(destination) and not os.path.isdir(destination):
        raise SafetyCheckError(f"Output path is not a directory: {output_dir}")
    if not os.access(existing_destination, os.W_OK | os.X_OK):
        raise SafetyCheckError(
            f"Output location is not writable/searchable by this user: {existing_destination}"
        )

    source_label = ", ".join(sorted(source_devices))
    output_label = ", ".join(sorted(destination_devices))
    summary = (
        "Storage safety check passed.\n"
        f"Source: {source}\nBacking device(s): {source_label}\n"
        f"Output: {destination}\nBacking device(s): {output_label}\n"
        "The source and output resolve to separate storage."
    )
    return SafetyAssessment(source, destination, source_devices, destination_devices, summary)
