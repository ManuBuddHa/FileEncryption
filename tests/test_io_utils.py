from pathlib import Path
from unittest.mock import patch

import pytest

from file_vault.io_utils import FileIOError, read_file_bytes, write_file_atomic


def test_atomic_write_and_read_round_trip(tmp_path: Path) -> None:
    target = tmp_path / "notes.txt"
    payload = b"systems engineering notes"

    write_file_atomic(target, payload)

    assert target.exists()
    assert read_file_bytes(target) == payload


def test_overwrite_protection_blocks_by_default(tmp_path: Path) -> None:
    target = tmp_path / "secret.key"
    write_file_atomic(target, b"key-one")

    with pytest.raises(FileIOError, match="Refusing to overwrite"):
        write_file_atomic(target, b"key-two")

    assert target.read_bytes() == b"key-one"


def test_overwrite_force_replaces_existing_file(tmp_path: Path) -> None:
    target = tmp_path / "secret.key"
    write_file_atomic(target, b"key-one")

    write_file_atomic(target, b"key-two", overwrite=True)

    assert target.read_bytes() == b"key-two"


def test_file_size_guard_rejects_oversized_file(tmp_path: Path) -> None:
    target = tmp_path / "large.bin"
    target.write_bytes(b"a" * 64)

    with pytest.raises(FileIOError, match="exceeding the 32-byte limit"):
        read_file_bytes(target, max_bytes=32)


def test_atomic_write_cleans_up_temp_file_on_replace_failure(tmp_path: Path) -> None:
    target = tmp_path / "out.enc"

    with (
        patch("file_vault.io_utils.os.replace", side_effect=OSError("disk error")),
        pytest.raises(FileIOError, match="Could not write file"),
    ):
        write_file_atomic(target, b"ciphertext")

    assert not target.exists()
    # No leftover temporary files in the directory
    assert list(tmp_path.iterdir()) == []


def test_missing_file_raises_file_io_error(tmp_path: Path) -> None:
    with pytest.raises(FileIOError, match="File not found"):
        read_file_bytes(tmp_path / "missing.txt")
