"""Publish a complete local file without truncating an existing copy on failure."""

import os
from contextlib import suppress
from pathlib import Path
from tempfile import NamedTemporaryFile


def atomic_write_text(path: Path, text: str, *, default_mode: int = 0o644) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    staged = None
    try:
        with NamedTemporaryFile(mode="w", encoding="utf-8", dir=path.parent, delete=False) as tmp:
            staged = Path(tmp.name)
            tmp.write(text)
            tmp.flush()
            os.fsync(tmp.fileno())
        staged.chmod(path.stat().st_mode & 0o777 if path.exists() else default_mode)
        staged.replace(path)
    finally:
        if staged is not None:
            with suppress(FileNotFoundError):
                staged.unlink()
