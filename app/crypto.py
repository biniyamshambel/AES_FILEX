"""
AES_FILEX cryptographic core.

This module performs real AES-256-GCM authenticated encryption using the
maintained `cryptography` library.  It contains no simulated cryptography.

Container format (version 1), big-endian fields:

    offset  size  field
    0       8     magic            b"AESFXENC"
    8       1     version          0x01
    9       1     flags            0x00 (reserved)
    10      2     name length      uint16, bytes of UTF-8 original filename
    12      N     original filename (basename only, sanitized)
    12+N    12    nonce            96-bit, unique per encryption
    24+N    4     plaintext length uint32
    28+N    M     ciphertext || authentication tag (tag = final 16 bytes)

The complete header (everything before the ciphertext) is supplied as
AES-GCM associated data (AAD).  The 128-bit tag therefore authenticates the
version, filename, nonce and length as well as the ciphertext itself.
"""

from __future__ import annotations

import base64
import hashlib
import re
import secrets
import struct
import threading
from dataclasses import dataclass
from typing import Union

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

MAGIC = b"AESFXENC"
VERSION = 1
FLAGS = 0

KEY_SIZE = 32          # 256 bits
NONCE_SIZE = 12        # 96 bits
TAG_SIZE = 16          # 128 bits
MAX_FILE_SIZE = 25 * 1024 * 1024   # 25 MiB demo limit
MAX_NAME_BYTES = 255
MIN_CONTAINER_SIZE = 10 + 2 + 0 + NONCE_SIZE + 4 + TAG_SIZE

AUTHENTICATION_ERROR = (
    "Authentication Failed: The supplied key is incorrect or the encrypted "
    "file has been modified."
)


# --------------------------------------------------------------------------- #
# Exceptions
# --------------------------------------------------------------------------- #

class InvalidContainerError(ValueError):
    """Raised when a container is malformed, truncated or unsupported."""


class AuthenticationError(Exception):
    """Raised when GCM tag verification fails. No plaintext is released."""


# --------------------------------------------------------------------------- #
# Result / metadata types
# --------------------------------------------------------------------------- #

@dataclass(frozen=True)
class ContainerMeta:
    """Public metadata extracted from a container (never includes the key)."""

    version: int
    flags: int
    original_name: str
    plaintext_size: int
    nonce: bytes
    tag: bytes
    ciphertext_size: int
    container_size: int
    ciphertext_preview_hex: str = ""

    def to_dict(self) -> dict:
        return {
            "format": "AES_FILEX",
            "version": self.version,
            "flags": self.flags,
            "originalName": self.original_name,
            "plaintextSize": self.plaintext_size,
            "nonceSizeBits": len(self.nonce) * 8,
            "tagSizeBits": len(self.tag) * 8,
            "nonceB64": b64url(self.nonce),
            "nonceHex": self.nonce.hex().upper(),
            "tagB64": b64url(self.tag),
            "tagHex": self.tag.hex().upper(),
            "ciphertextSize": self.ciphertext_size,
            "containerSize": self.container_size,
            "ciphertextPreviewHex": self.ciphertext_preview_hex,
        }


@dataclass(frozen=True)
class EncryptionResult:
    container: bytes
    key: bytes
    nonce: bytes
    meta: ContainerMeta


# --------------------------------------------------------------------------- #
# Encoding helpers
# --------------------------------------------------------------------------- #

def b64url(data: bytes) -> str:
    """Base64url without padding."""
    return base64.urlsafe_b64encode(data).decode("ascii").rstrip("=")


def unb64url(value: str, expected_size: int | None = None) -> bytes:
    """Decode a base64url string (padding optional)."""
    text = re.sub(r"\s+", "", str(value)).strip()
    if not text or not re.fullmatch(r"[A-Za-z0-9_-]+={0,2}", text):
        raise ValueError("Value must be base64url encoded.")
    try:
        raw = base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))
    except Exception as exc:  # pragma: no cover - defensive
        raise ValueError("Value is not valid base64url.") from exc
    if expected_size is not None and len(raw) != expected_size:
        raise ValueError(
            f"Value must decode to exactly {expected_size} bytes "
            f"(got {len(raw)})."
        )
    return raw


def normalize_key(key: Union[bytes, bytearray, str]) -> bytes:
    """Accept raw 32 bytes, base64url or 64-character hex keys."""
    if isinstance(key, (bytes, bytearray)):
        raw = bytes(key)
    else:
        text = re.sub(r"\s+", "", str(key)).strip()
        if re.fullmatch(r"[0-9a-fA-F]{64}", text):
            raw = bytes.fromhex(text)
        else:
            raw = unb64url(text)
    if len(raw) != KEY_SIZE:
        raise ValueError(
            f"AES-256 requires a {KEY_SIZE}-byte key (got {len(raw)} bytes)."
        )
    return raw


def generate_key() -> bytes:
    """Generate a cryptographically secure 256-bit AES key."""
    return secrets.token_bytes(KEY_SIZE)


def key_fingerprint(key: Union[bytes, bytearray, str]) -> str:
    """Non-reversible short identifier for a key (safe to display/log)."""
    return hashlib.sha256(normalize_key(key)).hexdigest()[:16].upper()


# --------------------------------------------------------------------------- #
# Nonce handling
# --------------------------------------------------------------------------- #

_used_nonces: set[bytes] = set()
_nonce_lock = threading.Lock()


def _register_nonce(key: bytes, nonce: bytes) -> bytes:
    """Register a (key, nonce) pair; regenerate on collision."""
    identity = hashlib.sha256(key).digest() + nonce
    with _nonce_lock:
        while identity in _used_nonces:
            nonce = secrets.token_bytes(NONCE_SIZE)
            identity = hashlib.sha256(key).digest() + nonce
        _used_nonces.add(identity)
    return nonce


def generate_nonce(key: bytes | None = None) -> bytes:
    """Generate a unique 96-bit nonce from a secure random source."""
    nonce = secrets.token_bytes(NONCE_SIZE)
    if key is not None:
        nonce = _register_nonce(normalize_key(key), nonce)
    return nonce


# --------------------------------------------------------------------------- #
# Container construction / parsing
# --------------------------------------------------------------------------- #

def sanitize_filename(name: str) -> str:
    """Reduce a filename to a safe UTF-8 basename (path traversal defence)."""
    text = str(name or "").replace("\\", "/").split("/")[-1]
    text = "".join(ch for ch in text if ch.isprintable() and ch not in "\r\n\t")
    text = text.strip()
    encoded = text.encode("utf-8", "ignore")[:MAX_NAME_BYTES]
    result = encoded.decode("utf-8", "ignore").strip()
    return result or "file"


def build_header(original_name: str, nonce: bytes, plaintext_size: int) -> bytes:
    name = sanitize_filename(original_name).encode("utf-8")
    if len(name) > MAX_NAME_BYTES:
        raise ValueError("Original filename is too long.")
    if len(nonce) != NONCE_SIZE:
        raise ValueError(f"Nonce must be {NONCE_SIZE} bytes.")
    if not 0 <= plaintext_size <= 0xFFFFFFFF:
        raise ValueError("Plaintext size is out of range.")
    return (
        MAGIC
        + bytes((VERSION, FLAGS))
        + struct.pack(">H", len(name))
        + name
        + nonce
        + struct.pack(">I", plaintext_size)
    )


def _parse_container(container: bytes):
    """Return (header, nonce, plaintext_size, name, ciphertext, tag)."""
    if not isinstance(container, (bytes, bytearray)):
        raise InvalidContainerError("Encrypted file must be binary data.")
    data = bytes(container)
    if len(data) < MIN_CONTAINER_SIZE:
        raise InvalidContainerError("File is too short to be an AES_FILEX container.")
    if data[:8] != MAGIC:
        raise InvalidContainerError("Unrecognised file format (missing AES_FILEX header).")
    if data[8] != VERSION:
        raise InvalidContainerError(f"Unsupported container version: {data[8]}.")
    if data[9] != FLAGS:
        raise InvalidContainerError("Unsupported container flags.")

    name_len = struct.unpack(">H", data[10:12])[0]
    offset = 12
    end_of_header = offset + name_len + NONCE_SIZE + 4
    if end_of_header + TAG_SIZE > len(data):
        raise InvalidContainerError("Container header is truncated.")

    raw_name = data[offset:offset + name_len]
    offset += name_len
    name = sanitize_filename(raw_name.decode("utf-8", "ignore"))
    nonce = data[offset:offset + NONCE_SIZE]
    offset += NONCE_SIZE
    plaintext_size = struct.unpack(">I", data[offset:offset + 4])[0]
    offset += 4

    header = data[:offset]
    ciphertext = data[offset:]
    if plaintext_size > MAX_FILE_SIZE:
        raise InvalidContainerError("Declared plaintext size exceeds the supported limit.")
    if len(ciphertext) != plaintext_size + TAG_SIZE:
        raise InvalidContainerError("Container length does not match its header.")

    return header, nonce, plaintext_size, name, ciphertext, ciphertext[-TAG_SIZE:]


def inspect_container(container: bytes) -> ContainerMeta:
    """Read public metadata only. Does not require or reveal the key/plaintext."""
    header, nonce, size, name, ciphertext, tag = _parse_container(container)
    return ContainerMeta(
        version=VERSION,
        flags=FLAGS,
        original_name=name,
        plaintext_size=size,
        nonce=nonce,
        tag=tag,
        ciphertext_size=len(ciphertext) - TAG_SIZE,
        container_size=len(container),
        ciphertext_preview_hex=ciphertext[:32].hex().upper(),
    )


# --------------------------------------------------------------------------- #
# Core operations
# --------------------------------------------------------------------------- #

def encrypt_bytes(
    plaintext: bytes | bytearray,
    original_name: str,
    key: Union[bytes, bytearray, str] | None = None,
    nonce: bytes | None = None,
) -> EncryptionResult:
    """Encrypt file bytes with AES-256-GCM and return the container."""
    if not isinstance(plaintext, (bytes, bytearray)):
        raise TypeError("Plaintext must be bytes.")
    if len(plaintext) > MAX_FILE_SIZE:
        raise ValueError(
            f"File exceeds the {MAX_FILE_SIZE // (1024 * 1024)} MiB size limit."
        )

    aes_key = generate_key() if key is None else normalize_key(key)
    if nonce is None:
        nonce = generate_nonce(aes_key)
    else:
        if len(nonce) != NONCE_SIZE:
            raise ValueError(f"Nonce must be {NONCE_SIZE} bytes.")
        nonce = _register_nonce(aes_key, bytes(nonce))

    header = build_header(original_name, nonce, len(plaintext))
    # AESGCM.encrypt returns ciphertext || 128-bit authentication tag.
    sealed = AESGCM(aes_key).encrypt(nonce, bytes(plaintext), header)
    container = header + sealed

    meta = ContainerMeta(
        version=VERSION,
        flags=FLAGS,
        original_name=sanitize_filename(original_name),
        plaintext_size=len(plaintext),
        nonce=nonce,
        tag=sealed[-TAG_SIZE:],
        ciphertext_size=len(sealed) - TAG_SIZE,
        container_size=len(container),
    )
    return EncryptionResult(container=container, key=aes_key, nonce=nonce, meta=meta)


def decrypt_bytes(
    container: bytes | bytearray,
    key: Union[bytes, bytearray, str],
) -> tuple[bytes, str, ContainerMeta]:
    """
    Verify the GCM tag and decrypt the container.

    Raises AuthenticationError (with no plaintext output) if the tag does not
    verify, which covers wrong keys and any modification of the container.
    """
    aes_key = normalize_key(key)
    header, nonce, expected_size, name, ciphertext, _tag = _parse_container(container)
    try:
        plaintext = AESGCM(aes_key).decrypt(nonce, ciphertext, header)
    except InvalidTag as exc:
        raise AuthenticationError(AUTHENTICATION_ERROR) from exc
    if len(plaintext) != expected_size:  # defensive; GCM tag already binds length
        raise InvalidContainerError("Decrypted size does not match container header.")
    return plaintext, name, inspect_container(container)
