#!/usr/bin/env python3
"""Safe, atomic SEC//OPS project backup helpers."""

from __future__ import annotations

import os
import tempfile
import zipfile
from datetime import datetime
from pathlib import Path


BACKUP_PREFIX = "secops-portal-backup-"
LATEST_BACKUP_NAME = "secops-portal-backup-latest.zip"
EXCLUDED_DIRECTORIES = {".agents", ".aws", ".codex", ".git", "__pycache__", "backups"}
EXCLUDED_FILENAMES = {".env", ".env.local", "api-secrets.json", "api-secrets.key"}
EXCLUDED_SUFFIXES = {".key", ".log", ".pem", ".pyc"}


def project_files(project_root: Path) -> list[Path]:
    """Return regular project files while excluding caches, secrets, and old backups."""

    files: list[Path] = []

    for path in project_root.rglob("*"):
        relative = path.relative_to(project_root)

        if any(part in EXCLUDED_DIRECTORIES or part.startswith(".") for part in relative.parts):
            continue

        if path.is_symlink() or not path.is_file():
            continue

        if path.name in EXCLUDED_FILENAMES or path.suffix.lower() in EXCLUDED_SUFFIXES:
            continue

        if path.name.startswith(BACKUP_PREFIX) and path.suffix.lower() == ".zip":
            continue

        if path.name.startswith(".secops-backup-"):
            continue

        files.append(path)

    return sorted(files, key=lambda path: path.relative_to(project_root).as_posix())


def latest_backup_file(project_root: Path) -> Path | None:
    """Return the newest dated backup, excluding the stable latest alias."""

    candidates = [
        path
        for path in project_root.glob(f"{BACKUP_PREFIX}*.zip")
        if path.name != LATEST_BACKUP_NAME and path.is_file() and not path.is_symlink()
    ]
    return max(candidates, key=lambda path: (path.stat().st_mtime_ns, path.name), default=None)


def update_latest_alias(project_root: Path, backup: Path) -> None:
    """Atomically repoint the compatibility alias when the filesystem permits symlinks."""

    alias = project_root / LATEST_BACKUP_NAME
    temporary_alias = project_root / f".{LATEST_BACKUP_NAME}.{os.getpid()}.tmp"

    try:
        temporary_alias.unlink(missing_ok=True)
        temporary_alias.symlink_to(backup.name)
        os.replace(temporary_alias, alias)
    except OSError:
        temporary_alias.unlink(missing_ok=True)


def create_project_backup(project_root: Path) -> Path:
    """Create a fresh atomic ZIP of the project and update the stable latest alias."""

    project_root = project_root.resolve()
    files = project_files(project_root)
    timestamp = datetime.now().strftime("%Y-%m-%d-%H%M%S")
    backup = project_root / f"{BACKUP_PREFIX}{timestamp}.zip"

    if backup.exists():
        timestamp = datetime.now().strftime("%Y-%m-%d-%H%M%S-%f")
        backup = project_root / f"{BACKUP_PREFIX}{timestamp}.zip"

    descriptor, temporary_name = tempfile.mkstemp(
        prefix=".secops-backup-",
        suffix=".tmp",
        dir=project_root,
    )
    os.close(descriptor)
    temporary = Path(temporary_name)

    try:
        with zipfile.ZipFile(
            temporary,
            mode="w",
            compression=zipfile.ZIP_DEFLATED,
            compresslevel=9,
            strict_timestamps=False,
        ) as archive:
            for path in files:
                archive.write(path, path.relative_to(project_root))

        os.replace(temporary, backup)
        update_latest_alias(project_root, backup)
        return backup
    finally:
        temporary.unlink(missing_ok=True)
