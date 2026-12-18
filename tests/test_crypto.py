import pytest

from file_vault.crypto import (
    DecryptionError,
    InvalidKeyError,
    decrypt_bytes,
    encrypt_bytes,
    generate_key,
)


def test_round_trip_encryption() -> None:
    key = generate_key()
    original = b"Hello, Systems Engineering!"
    ciphertext = encrypt_bytes(original, key)

    assert ciphertext != original
    assert decrypt_bytes(ciphertext, key) == original


def test_empty_bytes_round_trip() -> None:
    key = generate_key()
    ciphertext = encrypt_bytes(b"", key)
    assert decrypt_bytes(ciphertext, key) == b""


def test_decrypt_with_wrong_key_raises() -> None:
    key_1 = generate_key()
    key_2 = generate_key()
    ciphertext = encrypt_bytes(b"top secret", key_1)

    with pytest.raises(DecryptionError):
        decrypt_bytes(ciphertext, key_2)


def test_tampered_ciphertext_raises() -> None:
    key = generate_key()
    ciphertext = bytearray(encrypt_bytes(b"do not alter", key))
    # Flip a single byte in the middle of the token
    ciphertext[len(ciphertext) // 2] ^= 0x01

    with pytest.raises(DecryptionError):
        decrypt_bytes(bytes(ciphertext), key)


def test_invalid_key_raises() -> None:
    with pytest.raises(InvalidKeyError):
        encrypt_bytes(b"data", b"not-a-valid-key")
