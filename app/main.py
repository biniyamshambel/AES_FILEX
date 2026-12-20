"""
AES_FILEX FastAPI backend.

The server performs the AES-256-GCM operations through `app.crypto`.  Keys are
never written to disk and are never logged.  For this local demonstration the
API is served over loopback; see README.md for transport-security notes.
"""

from __future__ import annotations

import logging
from pathlib import Path
from urllib.parse import quote

from fastapi import FastAPI, File, Form, Request, UploadFile
from fastapi.responses import FileResponse, JSONResponse, Response
from fastapi.staticfiles import StaticFiles

from . import __version__
from .crypto import (
    MAX_FILE_SIZE,
    AuthenticationError,
    InvalidContainerError,
    b64url,
    decrypt_bytes,
    encrypt_bytes,
    generate_key,
    inspect_container,
    key_fingerprint,
    normalize_key,
    sanitize_filename,
)

logger = logging.getLogger("aes_filex")
logging.basicConfig(level=logging.INFO, format="%(levelname)s %(name)s: %(message)s")

BASE_DIR = Path(__file__).resolve().parent.parent
STATIC_DIR = BASE_DIR / "static"
SAMPLE_PDF = STATIC_DIR / "assets" / "student_records.pdf"

app = FastAPI(
    title="AES_FILEX API",
    description="AES-256-GCM authenticated file encryption for a local university demonstration.",
    version=__version__,
)
app.mount("/static", StaticFiles(directory=STATIC_DIR), name="static")


def _error(status: int, code: str, message: str) -> JSONResponse:
    return JSONResponse(status_code=status, content={"error": code, "message": message})


async def _read_upload(upload: UploadFile, request: Request) -> bytes:
    """Read an upload into memory with a size guard; no temp files are used."""
    declared = request.headers.get("content-length")
    if declared and declared.isdigit() and int(declared) > MAX_FILE_SIZE + 1_000_000:
        raise InvalidContainerError("Uploaded file exceeds the supported size limit.")
    data = await upload.read(MAX_FILE_SIZE + 1)
    if len(data) > MAX_FILE_SIZE:
        raise InvalidContainerError(
            f"File exceeds the {MAX_FILE_SIZE // (1024 * 1024)} MiB size limit."
        )
    return data


def _attachment(data: bytes, filename: str, headers: dict[str, str]) -> Response:
    safe = sanitize_filename(filename)
    response_headers = {
        "Content-Disposition": f"attachment; filename*=UTF-8''{quote(safe)}",
        "X-Content-Type-Options": "nosniff",
        **headers,
    }
    return Response(content=data, media_type="application/octet-stream", headers=response_headers)


# --------------------------------------------------------------------------- #
# Pages
# --------------------------------------------------------------------------- #

@app.get("/", include_in_schema=False)
def index() -> FileResponse:
    return FileResponse(STATIC_DIR / "index.html", media_type="text/html")


@app.get("/api/health")
def health() -> dict:
    return {
        "status": "ok",
        "product": "AES_FILEX",
        "version": __version__,
        "algorithm": "AES-256-GCM",
        "keyBits": 256,
        "nonceBits": 96,
        "tagBits": 128,
        "maxFileBytes": MAX_FILE_SIZE,
    }


@app.get("/api/sample", include_in_schema=False)
def sample_file() -> FileResponse:
    """The real sample PDF used by the university scenario simulation."""
    return FileResponse(
        SAMPLE_PDF,
        media_type="application/pdf",
        filename="student_records.pdf",
    )


# --------------------------------------------------------------------------- #
# API
# --------------------------------------------------------------------------- #

@app.post("/api/key")
def api_generate_key() -> dict:
    """Generate a fresh 256-bit key client-side-friendly (base64url, no padding)."""
    key = generate_key()
    return {
        "key": b64url(key),
        "keySizeBits": len(key) * 8,
        "fingerprint": key_fingerprint(key),
    }


@app.post("/api/encrypt")
async def api_encrypt(
    request: Request,
    file: UploadFile = File(...),
    key: str = Form(...),
) -> Response:
    try:
        aes_key = normalize_key(key)
        plaintext = await _read_upload(file, request)
        result = encrypt_bytes(plaintext, file.filename or "file", key=aes_key)
    except (ValueError, InvalidContainerError) as exc:
        logger.info("Encryption rejected: %s", exc)
        return _error(400, "INVALID_INPUT", str(exc))
    except Exception:
        logger.exception("Unexpected encryption failure")
        return _error(500, "ENCRYPTION_ERROR", "Encryption could not be completed.")

    logger.info(
        "Encrypted %d bytes for '%s' (nonce fingerprint %s)",
        len(plaintext),
        sanitize_filename(file.filename or "file"),
        result.meta.nonce.hex().upper()[:8],
    )
    return _attachment(
        result.container,
        f"{sanitize_filename(file.filename or 'file')}.fxenc",
        {
            "X-AESFILEX-Version": str(result.meta.version),
            "X-AESFILEX-Original-Name": quote(result.meta.original_name),
            "X-AESFILEX-Original-Size": str(result.meta.plaintext_size),
            "X-AESFILEX-Nonce": b64url(result.meta.nonce),
            "X-AESFILEX-Tag": b64url(result.meta.tag),
            "X-AESFILEX-Key-Fingerprint": key_fingerprint(aes_key),
        },
    )


@app.post("/api/decrypt")
async def api_decrypt(
    request: Request,
    file: UploadFile = File(...),
    key: str = Form(...),
) -> Response:
    try:
        aes_key = normalize_key(key)   # validated before reading the container
        container = await _read_upload(file, request)
        plaintext, original_name, meta = decrypt_bytes(container, aes_key)
    except AuthenticationError:
        logger.info("Decryption rejected: authentication tag verification failed")
        return _error(
            400,
            "AUTHENTICATION_FAILED",
            "Authentication Failed: The supplied key is incorrect or the encrypted "
            "file has been modified.",
        )
    except (ValueError, InvalidContainerError) as exc:
        logger.info("Decryption rejected: %s", exc)
        return _error(400, "INVALID_CONTAINER", str(exc))
    except Exception:
        logger.exception("Unexpected decryption failure")
        return _error(500, "DECRYPTION_ERROR", "Decryption could not be completed.")

    logger.info(
        "Authenticated decryption succeeded for '%s' (%d bytes)",
        original_name,
        len(plaintext),
    )
    return _attachment(
        plaintext,
        original_name,
        {
            "X-AESFILEX-Original-Name": quote(original_name),
            "X-AESFILEX-Original-Size": str(len(plaintext)),
            "X-AESFILEX-Nonce": b64url(meta.nonce),
            "X-AESFILEX-Tag-Verified": "true",
        },
    )


@app.post("/api/inspect")
async def api_inspect(request: Request, file: UploadFile = File(...)) -> JSONResponse:
    """Extract public container metadata. No key required, no plaintext returned."""
    try:
        container = await _read_upload(file, request)
        meta = inspect_container(container)
    except (ValueError, InvalidContainerError) as exc:
        logger.info("Inspection rejected: %s", exc)
        return _error(400, "INVALID_CONTAINER", str(exc))
    except Exception:
        logger.exception("Unexpected inspection failure")
        return _error(500, "INSPECTION_ERROR", "Metadata could not be extracted.")
    return JSONResponse(content=meta.to_dict())
