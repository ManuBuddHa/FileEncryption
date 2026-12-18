import argparse
import logging
from pathlib import Path

from file_vault.crypto import VaultError, decrypt_bytes, encrypt_bytes, generate_key
from file_vault.io_utils import read_file_bytes, write_file_atomic

logger = logging.getLogger("file_vault")


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="file-vault",
        description="Authenticated file encryption CLI built on Fernet.",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # Subcommand: keygen
    keygen_parser = subparsers.add_parser(
        "keygen", help="Generate a new Fernet secret key."
    )
    keygen_parser.add_argument(
        "--out",
        type=Path,
        default=Path("secret.key"),
        help="Destination path for the key file (default: secret.key).",
    )
    keygen_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite the key file if it already exists.",
    )

    # Subcommand: encrypt
    encrypt_parser = subparsers.add_parser(
        "encrypt", help="Encrypt a file using a Fernet key."
    )
    encrypt_parser.add_argument("input", type=Path, help="Path to the input file.")
    encrypt_parser.add_argument(
        "--key", type=Path, required=True, help="Path to the Fernet key file."
    )
    encrypt_parser.add_argument(
        "--out",
        type=Path,
        help="Destination path (default: <input>.enc).",
    )
    encrypt_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite the output file if it already exists.",
    )

    # Subcommand: decrypt
    decrypt_parser = subparsers.add_parser(
        "decrypt", help="Decrypt a Fernet-encrypted file."
    )
    decrypt_parser.add_argument(
        "input", type=Path, help="Path to the encrypted input file."
    )
    decrypt_parser.add_argument(
        "--key", type=Path, required=True, help="Path to the Fernet key file."
    )
    decrypt_parser.add_argument(
        "--out",
        type=Path,
        required=True,
        help="Destination path for the decrypted file.",
    )
    decrypt_parser.add_argument(
        "--force",
        action="store_true",
        help="Overwrite the output file if it already exists.",
    )

    return parser


def _handle_keygen(args: argparse.Namespace) -> None:
    key = generate_key()
    write_file_atomic(
        args.out,
        key,
        overwrite=args.force,
        restrict_permissions=True,
    )
    logger.info("Generated new key at '%s'.", args.out)


def _handle_encrypt(args: argparse.Namespace) -> None:
    out_path = args.out or Path(f"{args.input}.enc")
    key = read_file_bytes(args.key)
    plaintext = read_file_bytes(args.input)
    ciphertext = encrypt_bytes(plaintext, key)
    write_file_atomic(out_path, ciphertext, overwrite=args.force)
    logger.info("Encrypted '%s' -> '%s'.", args.input, out_path)


def _handle_decrypt(args: argparse.Namespace) -> None:
    key = read_file_bytes(args.key)
    ciphertext = read_file_bytes(args.input)
    plaintext = decrypt_bytes(ciphertext, key)
    write_file_atomic(args.out, plaintext, overwrite=args.force)
    logger.info("Decrypted '%s' -> '%s'.", args.input, args.out)


def main(argv: list[str] | None = None) -> int:
    logging.basicConfig(level=logging.INFO, format="%(levelname)s: %(message)s")
    parser = _build_parser()
    args = parser.parse_args(argv)

    handlers = {
        "keygen": _handle_keygen,
        "encrypt": _handle_encrypt,
        "decrypt": _handle_decrypt,
    }

    try:
        handlers[args.command](args)
        return 0
    except VaultError as exc:
        logger.error("%s", exc)
        return 1


if __name__ == "__main__":
    raise SystemExit(main())
