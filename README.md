# file-vault

Authenticated file encryption CLI built on Python and Fernet (`cryptography`), structured with a `src/` layout, atomic file writes, overwrite protection, and automated `pytest` coverage.

## Project Layout

- `src/file_vault/crypto.py` — Key generation, Fernet encrypt/decrypt helpers, and custom `VaultError` hierarchy.
- `src/file_vault/io_utils.py` — File-size guards, overwrite checks, and atomic writes via `tempfile` + `os.replace`.
- `src/file_vault/cli.py` — `argparse` subcommands (`keygen`, `encrypt`, `decrypt`), `stderr` logging, and exit codes.
- `tests/` — Unit tests for cryptographic invariants and safe file I/O.

## Setup (Windows PowerShell)

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"