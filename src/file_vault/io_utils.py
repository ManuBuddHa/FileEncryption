import os
import tempfile
from pathlib import Path

from file_vault.crypto import VaultError

DEFAULT_MAX_FILE_SIZE = 100 * 1024 * 1024  # 100MB


class FileIOError(VaultError):
    """Raised when reading or writing a file falls safely"""


def read_file_bytes(path: Path, max_bytes: int = DEFAULT_MAX_FILE_SIZE) -> bytes:
    if not path.exists():
        raise FileIOError(f"File not found: '{path}'")
    if not path.is_file():
        raise FileIOError(f"Path is not a regular file: '{path}'")

    size = path.stat().st_size
    if size > max_bytes:
        raise FileIOError(
            f"File '{path}' is {size} bytes, exceeding the {max_bytes}-byte limit."
        )
    try:
        return path.read_bytes()
    except OSError as exc:
        raise FileIOError(f"Could not read file {path}:{exc}") from exc


def write_file_atomic(
    path: Path,
    data: bytes,
    *,
    overwrite: bool = False,
    restrict_permissions: bool = False,
) -> None:
    """Write bytes to a file atomically using a temp file and os.replace."""
    if path.exists() and not overwrite:
        raise FileIOError(
            f"Refusing to overwrite existing file '{path}'. Use --force to overwrite."
        )

    # Make sure the parent directory exists before creating a temp file in it
    path.parent.mkdir(parents=True, exist_ok=True)

    temp_path: Path | None = None
    try:
        with tempfile.NamedTemporaryFile(
            mode="wb",
            dir=path.parent,
            delete=False,
        ) as tmp:
            temp_path = Path(tmp.name)
            tmp.write(data)
            tmp.flush()
            os.fsync(tmp.fileno())

        if restrict_permissions:
            # Owner read/write only on POSIX; Windows manages access via ACLs
            os.chmod(temp_path, 0o600)

        os.replace(temp_path, path)
    except OSError as exc:
        if temp_path is not None and temp_path.exists():
            temp_path.unlink(missing_ok=True)
        raise FileIOError(f"Could not write file '{path}': {exc}") from exc
