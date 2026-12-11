from __future__ import annotations

import os
import stat
import zipfile
from pathlib import Path

MAX_ARCHIVE_BYTES = 30 * 1024 * 1024
MAX_EXTRACTED_BYTES = 120 * 1024 * 1024
MAX_FILES = 5000


class UnsafeArchive(ValueError):
    pass


def _safe_destination(root: Path, member_name: str) -> Path:
    destination = (root / member_name).resolve()
    root_resolved = root.resolve()
    if root_resolved not in destination.parents and destination != root_resolved:
        raise UnsafeArchive(f"Path traversal rejected: {member_name}")
    return destination


def safe_extract_zip(zip_path: Path, destination: Path) -> None:
    if zip_path.stat().st_size > MAX_ARCHIVE_BYTES:
        raise UnsafeArchive("Archive exceeds upload limit")

    total_size = 0
    count = 0
    with zipfile.ZipFile(zip_path) as archive:
        for info in archive.infolist():
            count += 1
            if count > MAX_FILES:
                raise UnsafeArchive("Archive contains too many files")

            total_size += info.file_size
            if total_size > MAX_EXTRACTED_BYTES:
                raise UnsafeArchive("Expanded archive exceeds limit")

            # Reject Unix symlink entries instead of following them.
            mode = (info.external_attr >> 16) & 0xFFFF
            if mode and stat.S_ISLNK(mode):
                raise UnsafeArchive(f"Symlink rejected: {info.filename}")

            target = _safe_destination(destination, info.filename)
            if info.is_dir():
                target.mkdir(parents=True, exist_ok=True)
                continue

            target.parent.mkdir(parents=True, exist_ok=True)
            with archive.open(info, "r") as src, target.open("wb") as dst:
                while True:
                    chunk = src.read(1024 * 1024)
                    if not chunk:
                        break
                    dst.write(chunk)
