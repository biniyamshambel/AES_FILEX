"""AES_FILEX test suite: real AES-256-GCM operations, tamper detection and API."""

from __future__ import annotations

import os

import pytest
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from fastapi.testclient import TestClient

from app.crypto import (
    AUTHENTICATION_ERROR,
    KEY_SIZE,
    MAX_FILE_SIZE,
    NONCE_SIZE,
    TAG_SIZE,
    AuthenticationError,
    InvalidContainerError,
    b64url,
    decrypt_bytes,
    encrypt_bytes,
    generate_key,
    generate_nonce,
    inspect_container,
    key_fingerprint,
    normalize_key,
)
from app.main import app

client = TestClient(app)


# --------------------------------------------------------------------------- #
# 1. Successful encryption / byte-for-byte decryption
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("size", [0, 1, 15, 16, 17, 1024, 64 * 1024])
@pytest.mark.parametrize("name", ["student_records.pdf", "résumé — 2026.docx", "../evil/notes.txt"])
def test_encrypt_decrypt_roundtrip_is_byte_exact(size: int, name: str):
    plaintext = os.urandom(size)
    result = encrypt_bytes(plaintext, name)

    assert len(result.key) == KEY_SIZE
    assert len(result.nonce) == NONCE_SIZE
    assert len(result.meta.tag) == TAG_SIZE
    assert result.container.startswith(b"AESFXENC")
    assert result.meta.plaintext_size == size
    assert result.meta.nonce == result.nonce
    assert len(result.container) == result.meta.container_size

    recovered, recovered_name, meta = decrypt_bytes(result.container, result.key)
    assert recovered == plaintext, "decrypted bytes must match the original byte-for-byte"
    assert recovered_name == name.split("/")[-1]
    assert meta.original_name == recovered_name


def test_ciphertext_does_not_contain_plaintext():
    plaintext = b"CONFIDENTIAL student record: Jane Doe, grade A"
    result = encrypt_bytes(plaintext, "record.txt")
    assert plaintext not in result.container
    assert result.container.count(plaintext[:10]) == 0


def test_known_aes_256_gcm_test_vector():
    """NIST vector proves real AES-256-GCM (empty plaintext, zero key/nonce)."""
    sealed = AESGCM(bytes(32)).encrypt(bytes(12), b"", None)
    assert sealed.hex() == "530f8afbc74536b9a963b4f1c4cb738b"


# --------------------------------------------------------------------------- #
# 2. Wrong key
# --------------------------------------------------------------------------- #

def test_wrong_key_fails_authentication_and_releases_no_plaintext():
    result = encrypt_bytes(b"highly confidential data" * 10, "secret.txt")
    wrong_key = generate_key()
    assert wrong_key != result.key
    with pytest.raises(AuthenticationError, match="Authentication Failed"):
        decrypt_bytes(result.container, wrong_key)


def test_slightly_different_key_fails():
    key = generate_key()
    result = encrypt_bytes(b"data", "data.bin", key=key)
    tampered_key = bytes([key[0] ^ 1]) + key[1:]
    with pytest.raises(AuthenticationError):
        decrypt_bytes(result.container, tampered_key)


# --------------------------------------------------------------------------- #
# 3 & 4. Modified ciphertext / authentication tag
# --------------------------------------------------------------------------- #

def test_modified_ciphertext_fails_authentication():
    result = encrypt_bytes(b"A" * 512, "report.pdf")
    container = bytearray(result.container)
    # Flip one ciphertext byte (not inside the header).
    header_end = 12 + len(result.meta.original_name.encode()) + NONCE_SIZE + 4
    container[header_end + 5] ^= 0x01
    with pytest.raises(AuthenticationError, match="Authentication Failed"):
        decrypt_bytes(bytes(container), result.key)


def test_modified_authentication_tag_fails_authentication():
    result = encrypt_bytes(b"B" * 512, "report.pdf")
    container = bytearray(result.container)
    container[-1] ^= 0xFF
    with pytest.raises(AuthenticationError, match="Authentication Failed"):
        decrypt_bytes(bytes(container), result.key)


def test_truncated_tag_fails_authentication():
    result = encrypt_bytes(b"payload", "payload.bin")
    with pytest.raises((AuthenticationError, InvalidContainerError)):
        decrypt_bytes(result.container[:-1], result.key)


# --------------------------------------------------------------------------- #
# 5. Modified associated data (header)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize("field", ["filename", "nonce", "length"])
def test_modified_header_fails_authentication(field: str):
    result = encrypt_bytes(b"authenticated header" * 4, "header.txt")
    container = bytearray(result.container)
    name_len = int.from_bytes(container[10:12], "big")
    if field == "filename":
        container[12] ^= 0x20
    elif field == "nonce":
        container[12 + name_len] ^= 0x01
    else:
        length_offset = 12 + name_len + NONCE_SIZE
        container[length_offset + 3] ^= 0x01  # declared length no longer matches the data
        container.append(0x00)           # keep structure valid so AAD tag must catch it
    with pytest.raises(AuthenticationError, match="Authentication Failed"):
        decrypt_bytes(bytes(container), result.key)


# --------------------------------------------------------------------------- #
# 6. Invalid containers
# --------------------------------------------------------------------------- #

def test_invalid_containers_are_rejected():
    key = generate_key()
    good = encrypt_bytes(b"valid", "valid.txt").container

    cases = [
        b"not an aes file at all, just some random bytes........",
        good[:20],                       # truncated
        b"BADFXENC" + good[8:],           # bad magic
        good[:8] + bytes([9]) + good[9:],  # unsupported version
        good[:9] + bytes([1]) + good[10:], # unsupported flags
        good[:-3],                       # length mismatch
    ]
    for case in cases:
        with pytest.raises(InvalidContainerError):
            decrypt_bytes(case, key)


def test_inspect_exposes_metadata_but_no_key_or_plaintext():
    secret = b"the plaintext must never appear in metadata"
    result = encrypt_bytes(secret, "student_records.pdf")
    meta = inspect_container(result.container).to_dict()
    assert meta["version"] == 1
    assert meta["originalName"] == "student_records.pdf"
    assert meta["plaintextSize"] == len(secret)
    assert meta["nonceSizeBits"] == 96
    assert meta["tagSizeBits"] == 128
    assert meta["nonceB64"] == b64url(result.nonce)
    assert secret.hex().upper() not in meta["ciphertextPreviewHex"]
    assert "key" not in {k.lower() for k in meta}


# --------------------------------------------------------------------------- #
# 7. Empty file
# --------------------------------------------------------------------------- #

def test_empty_file_roundtrip():
    result = encrypt_bytes(b"", "empty.txt")
    recovered, name, meta = decrypt_bytes(result.container, result.key)
    assert recovered == b""
    assert name == "empty.txt"
    assert meta.plaintext_size == 0
    assert len(result.meta.tag) == TAG_SIZE


# --------------------------------------------------------------------------- #
# 8. Large file within supported limits
# --------------------------------------------------------------------------- #

def test_large_file_within_limit():
    size = 8 * 1024 * 1024
    plaintext = os.urandom(size)
    result = encrypt_bytes(plaintext, "large_archive.bin")
    assert decrypt_bytes(result.container, result.key)[0] == plaintext
    assert result.meta.container_size == len(result.container)

    with pytest.raises(ValueError, match="size limit"):
        encrypt_bytes(b"0" * (MAX_FILE_SIZE + 1), "too_big.bin")


# --------------------------------------------------------------------------- #
# 9. Different file types (content-based, extension-independent)
# --------------------------------------------------------------------------- #

@pytest.mark.parametrize(
    "name,data",
    [
        ("photo.png", b"\x89PNG\r\n\x1a\n" + os.urandom(300)),
        ("student_records.pdf", b"%PDF-1.4\n" + os.urandom(400)),
        ("archive.zip", b"PK\x03\x04" + os.urandom(500)),
        ("notes.txt", "Student: Jane Doe\nGrade: A\n".encode()),
        ("no_extension", bytes(range(256))),
    ],
)
def test_different_file_types_roundtrip(name: str, data: bytes):
    result = encrypt_bytes(data, name)
    assert decrypt_bytes(result.container, result.key)[0] == data


# --------------------------------------------------------------------------- #
# 10. Secure randomness, nonce uniqueness and key handling
# --------------------------------------------------------------------------- #

def test_keys_and_nonces_are_unique_and_correctly_sized():
    keys = {generate_key() for _ in range(100)}
    nonces = {generate_nonce() for _ in range(100)}
    assert len(keys) == 100
    assert len(nonces) == 100
    assert all(len(k) == 32 for k in keys)
    assert all(len(n) == 12 for n in nonces)


def test_nonce_uniqueness_across_encryptions_with_same_key():
    key = generate_key()
    nonces = [encrypt_bytes(b"same plaintext", "same.txt", key=key).nonce for _ in range(200)]
    assert len(set(nonces)) == 200


def test_key_format_parsing():
    key = generate_key()
    assert normalize_key(key) == key
    assert normalize_key(b64url(key)) == key
    assert normalize_key(b64url(key) + "==") == key
    assert normalize_key(key.hex()) == key
    assert key_fingerprint(key) == key_fingerprint(b64url(key))
    with pytest.raises(ValueError):
        normalize_key("short")
    with pytest.raises(ValueError):
        normalize_key(b64url(os.urandom(16)))


# --------------------------------------------------------------------------- #
# HTTP API integration
# --------------------------------------------------------------------------- #

def test_api_encrypt_inspect_and_decrypt_success():
    payload = b"%PDF-1.4 confidential academic record" + os.urandom(128)
    key = b64url(generate_key())

    encrypted = client.post(
        "/api/encrypt",
        files={"file": ("student_records.pdf", payload, "application/pdf")},
        data={"key": key},
    )
    assert encrypted.status_code == 200
    assert encrypted.content.startswith(b"AESFXENC")
    assert encrypted.headers["x-aesfilex-original-size"] == str(len(payload))
    assert len(encrypted.headers["x-aesfilex-tag"]) >= 20

    meta_response = client.post(
        "/api/inspect",
        files={"file": ("student_records.pdf.fxenc", encrypted.content)},
    )
    assert meta_response.status_code == 200
    meta = meta_response.json()
    assert meta["originalName"] == "student_records.pdf"
    assert meta["plaintextSize"] == len(payload)

    decrypted = client.post(
        "/api/decrypt",
        files={"file": ("student_records.pdf.fxenc", encrypted.content)},
        data={"key": key},
    )
    assert decrypted.status_code == 200
    assert decrypted.content == payload
    assert decrypted.headers["x-aesfilex-tag-verified"] == "true"


def test_api_wrong_key_returns_exact_authentication_message():
    payload = b"confidential"
    encrypted = client.post(
        "/api/encrypt",
        files={"file": ("notes.txt", payload)},
        data={"key": b64url(generate_key())},
    )
    wrong = b64url(generate_key())
    response = client.post(
        "/api/decrypt",
        files={"file": ("notes.txt.fxenc", encrypted.content)},
        data={"key": wrong},
    )
    assert response.status_code == 400
    assert response.json()["error"] == "AUTHENTICATION_FAILED"
    assert response.json()["message"] == AUTHENTICATION_ERROR
    assert response.content.find(payload) == -1


def test_api_rejects_invalid_input_and_health():
    assert client.get("/api/health").json()["algorithm"] == "AES-256-GCM"
    bad_key = client.post(
        "/api/encrypt", files={"file": ("x.txt", b"x")}, data={"key": "invalid"}
    )
    assert bad_key.status_code == 400
    bad_file = client.post(
        "/api/decrypt", files={"file": ("x.fxenc", b"garbage")}, data={"key": b64url(generate_key())}
    )
    assert bad_file.status_code == 400
