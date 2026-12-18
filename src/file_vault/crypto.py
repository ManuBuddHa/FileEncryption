from cryptography.fernet import Fernet, InvalidToken


class VaultError(Exception):
    """Base exception for all file_vault errors."""


class DecryptionError(VaultError):
    """Raised when decryption fails due to a wrong key or tampered data."""


class InvalidKeyError(VaultError):
    """Raised when the provided key is not a valid Fernet key."""


def generate_key() -> bytes:
    """Return a newly generated URL-safe base64-encoded 32-byte Fernet key."""
    return Fernet.generate_key()


def _create_fernet(key: bytes) -> Fernet:
    """Helper to build a Fernet instance and translate bad-key errors."""
    try:
        return Fernet(key)
    except (ValueError, TypeError) as exc:
        raise InvalidKeyError("The provided key is not a valid Fernet key.") from exc


def encrypt_bytes(data: bytes, key: bytes) -> bytes:
    """Encrypt raw bytes using the provided Fernet key."""
    fernet = _create_fernet(key)
    return fernet.encrypt(data)


def decrypt_bytes(token: bytes, key: bytes) -> bytes:
    """Decrypt Fernet token bytes using the provided key."""
    fernet = _create_fernet(key)
    try:
        return fernet.decrypt(token)
    except InvalidToken as exc:
        raise DecryptionError("Wrong key or corrupted/tampered file.") from exc
