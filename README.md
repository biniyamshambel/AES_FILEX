# AES_FILEX

**AES-Based File Encryption and Decryption System**

A working web application that demonstrates real AES-256-GCM authenticated encryption of files. It is designed for a live university demonstration: upload a confidential file, generate a 256-bit key, encrypt the actual bytes, download the encrypted container, later supply the key, verify the authentication tag, and restore the original file byte-for-byte.
## 🚀 Live Demo

Try AES_FILEX directly in your browser:

**[🌐 Launch AES_FILEX – Live Application](https://aes-filex.onrender.com/)**

Explore the application and experience AES-256-GCM file encryption and decryption through a practical demonstration.
> **Scope:** This is an educational local demonstration, not a production-ready service for university-wide deployment. See [Limitations](#limitations).

---

## 1. Project overview

AES_FILEX connects block-cipher theory to a practical file-protection workflow. Every cryptographic operation uses the maintained `cryptography` library (`AESGCM`) — nothing is simulated, mocked or hand-rolled.

The interface contains five sections:

| Section | Purpose |
| --- | --- |
| **Dashboard** | Live session statistics and recent activity derived from actual operations, quick actions, and a security summary. |
| **File Encryption** | Drag-and-drop upload, browser-generated AES-256 key, real AES-256-GCM encryption, metadata report, encrypted download and optional key export. |
| **File Decryption** | Container inspection without a key, key entry/import, authenticated decryption, byte-exact restoration, and explicit authentication-failure handling. |
| **Real-World Scenario** | Interactive six-stage demonstration protecting `student_records.pdf`: readable file → encryption → ciphertext → storage → authentication → restoration. Uses real PDF bytes and real crypto at every stage. |
| **How AES-256-GCM Works** | Educational explanation with a workflow diagram, key/nonce/tag concepts, AES block size and round counts, and a DES/ECB comparison. |

## 2. Project objectives

1. Encrypt and decrypt real file bytes using AES-256-GCM.
2. Demonstrate a 256-bit key, a unique 96-bit nonce and a 128-bit authentication tag.
3. Detect wrong keys and any modification of ciphertext or metadata.
4. Make the cryptographic process understandable to a non-specialist lecturer.
5. Handle binary files safely, with validation and no plaintext persistence.
6. Provide an automated test suite proving correctness and tamper detection.

## 3. Technologies used

- **Backend:** Python 3, FastAPI, Uvicorn, `python-multipart`
- **Cryptography:** `cryptography` → `AESGCM` (AES-256-GCM, 12-byte nonce, 16-byte tag)
- **Frontend:** Vanilla HTML, CSS and JavaScript (no build step), Web Crypto API for client-side key generation and SHA-256 hashing, inline SVG icons
- **Testing:** pytest, FastAPI `TestClient` (HTTPX)

## 4. System architecture

```
Browser (static SPA, served by FastAPI)
  ├─ UI / drag-drop / progress / session stats (sessionStorage)
  ├─ Key generation: crypto.getRandomValues()  → 32 bytes, memory only
  └─ fetch(FormData)  ──localhost──▶  FastAPI API
                                       ├─ app/main.py     endpoints, validation, headers
                                       └─ app/crypto.py   AESGCM + container format
                                            └─ no files written, no keys logged
```

- The frontend is served at `/` and assets at `/static/`.
- Files are held in memory for the duration of a request; there is no database and no temporary-file storage.
- Keys are generated in the browser, kept in a JavaScript variable, and sent only with an encrypt/decrypt request. They are never placed in browser storage, server storage or application logs.
- Only non-secret metadata (nonce, tag, filename, sizes) is returned to and displayed by the UI.

### API endpoints

| Method | Path | Description |
| --- | --- | --- |
| `GET` | `/` | Application interface |
| `GET` | `/api/health` | Engine status and algorithm parameters |
| `GET` | `/api/sample` | Real sample `student_records.pdf` used by the scenario |
| `POST` | `/api/key` | Generate a secure 256-bit key (base64url) — API convenience endpoint |
| `POST` | `/api/encrypt` | multipart `file` + form `key` → `.fxenc` bytes with metadata headers |
| `POST` | `/api/decrypt` | multipart `file` + form `key` → original bytes, or authentication error |
| `POST` | `/api/inspect` | multipart `file` → public metadata only; no key required |

## 5. AES-256-GCM explanation

AES is a **symmetric** 128-bit block cipher: encryption and decryption use the same secret key. AES-256 uses a 256-bit key and **14 rounds** (AES-128 uses 10, AES-192 uses 12); all variants operate on 128-bit blocks.

**GCM is the mode of operation**, not a replacement for the block cipher. It runs the AES block cipher in counter mode to encrypt data of any length, and simultaneously computes a **Galois/Counter Mode authentication tag**. This gives *authenticated encryption*: confidentiality **and** integrity/authenticity.

- **Key:** 32 bytes (256 bits), generated with a cryptographically secure random source.
- **Nonce:** 12 bytes (96 bits). It is not secret but must **never be reused with the same key**. AES_FILEX generates a fresh nonce per operation and registers `(SHA-256(key), nonce)` pairs in-process to force regeneration on collision.
- **Tag:** 16 bytes (128 bits). Verification fails for a wrong key or any change to ciphertext or authenticated header data, and **no plaintext is released**.

The complete container header is passed as GCM **associated data (AAD)**, so the format version, original filename, nonce and declared length are authenticated too.

## 6. Encrypted file format (`.fxenc` v1)

All multi-byte integers are **big-endian**.

| Offset | Size | Field | Notes |
| --- | ---: | --- | --- |
| `0` | 8 | Magic | ASCII `AESFXENC` |
| `8` | 1 | Version | `0x01` |
| `9` | 1 | Flags | `0x00` (reserved) |
| `10` | 2 | Name length | `uint16`, bytes of UTF-8 filename |
| `12` | N | Original filename | Sanitised basename, N ≤ 255 |
| `12+N` | 12 | Nonce | 96 bits, unique per encryption |
| `24+N` | 4 | Plaintext length | `uint32`, ≤ 25 MiB |
| `28+N` | M | Ciphertext ‖ Tag | Tag is the final 16 bytes; M = plaintext length + 16 |

`AAD = container[0 : 28+N]` (the entire header). `AESGCM.encrypt()` returns ciphertext with the 128-bit tag appended, so the two are stored together. Decryption splits the final 16 bytes as the tag, verifies against the header AAD, and only then returns plaintext.

**Key format:** keys are handled as base64url without padding (43 characters for 32 bytes). The API also accepts padded base64url and 64-character hexadecimal keys.

## 7. Encryption workflow

1. User selects a file (≤ 25 MiB); the browser displays its name, size and MIME type.
2. Browser generates a 32-byte key with `crypto.getRandomValues()`; a non-reversible SHA-256 fingerprint is shown, the key itself is masked by default.
3. Backend validates the key and reads the upload into memory (no temp files).
4. A fresh 96-bit nonce is generated; the header is built with the sanitised filename and plaintext length.
5. `AESGCM(key).encrypt(nonce, plaintext, header)` produces ciphertext + 128-bit tag.
6. Header + sealed bytes form the `.fxenc` container, returned as a download with metadata headers.
7. Session statistics and activity are updated from the real operation.

## 8. Decryption workflow

1. User selects a `.fxenc` container; `/api/inspect` parses the header and displays format, original filename, sizes, nonce and tag — **no key needed and no plaintext returned**.
2. User pastes the base64url/hex key or imports a `.key` file.
3. Backend validates key and container structure, extracts nonce and tag, and calls `AESGCM(key).decrypt(nonce, ciphertext, header)`.
4. If verification fails, the API returns HTTP 400 with:
   `Authentication Failed: The supplied key is incorrect or the encrypted file has been modified.`
   No partially decrypted data is returned.
5. On success, the original bytes are returned with the original filename, verified in the UI with SHA-256, and offered for download.

## 9. Security considerations

**Implemented**

- Cryptographically secure key and nonce generation (`secrets.token_bytes` server-side API; `crypto.getRandomValues` in the browser).
- Real authenticated encryption with `cryptography` AESGCM, 256-bit key / 96-bit nonce / 128-bit tag.
- Header authenticated as AAD, binding version, filename, nonce and length to the tag.
- Nonce uniqueness enforced in-process; no hardcoded keys.
- No secret keys in logs: the server logs only sizes, sanitised filenames and status. No plaintext is logged.
- No secret keys stored in plaintext on the server or in browser storage; files are processed in memory, never written to a temp file.
- Path-traversal defence: filenames are reduced to a sanitised basename for both storage metadata and download headers.
- Size validation (25 MiB), structural container validation, input validation, and clear error messages.
- Authentication failure releases no plaintext.

**Key exposure / transport note**

The browser generates the key and sends it in the request body to the local API for the encrypt/decrypt operation. Any server-side cryptography requires the key to reach the server, so the key is briefly present in process memory and in the HTTP request. This is acceptable for a **local loopback demonstration**; it is why the app is bound to `127.0.0.1` by default. For any real deployment, require HTTPS/TLS, consider performing AES-GCM entirely in the browser with Web Crypto (so the key never leaves the device), add authentication and rate limiting, and use a reviewed key-management process. Do not expose this API publicly as-is.

## 10. Installation instructions

Dependencies (already available in the demonstration environment) are listed in `requirements.txt`:

```bash
cd AES_FILEX
python3 -m venv .venv
source .venv/bin/activate
pip install -r requirements.txt
```

If the system uses externally managed Python packages, either use the venv above or install with your distribution's approved method.

The sample PDF is committed at `static/assets/student_records.pdf`. To regenerate it:

```bash
python3 tools/make_sample_pdf.py
```

## 11. Execution instructions

```bash
cd AES_FILEX
uvicorn app.main:app --host 127.0.0.1 --port 8765
# or: python3 -m uvicorn app.main:app --host 127.0.0.1 --port 8765
```

Open **http://127.0.0.1:8765/** in a browser. Interactive API documentation is at `http://127.0.0.1:8765/docs`.

### Automatic startup (no manual restart needed)

A user systemd service is installed at `~/.config/systemd/user/aes-filex.service`. It starts at boot, restarts automatically if it stops, and is already enabled:

```bash
systemctl --user status aes-filex.service     # check
systemctl --user restart aes-filex.service    # restart
systemctl --user stop aes-filex.service       # stop
journalctl --user -u aes-filex.service -f     # live logs
```

`loginctl enable-linger jovial` has also been set, so the server runs even before you log in. Keep using `./run.sh` only if you want a temporary foreground instance instead.

Suggested live demo path:
1. Dashboard → review live stats and security summary.
2. Encrypt File → upload `student_records.pdf`, generate key, encrypt, download both artifacts.
3. Decrypt File → inspect metadata, enter the correct key, download restored PDF; then try a wrong key and observe the exact authentication error.
4. Real-World Scenario → **Run full demonstration** (shows correct and wrong-key verification plus SHA-256 byte comparison).
5. How AES-256-GCM Works → walk through the concepts.

## 12. Testing instructions

```bash
cd AES_FILEX
python3 -m pytest -q
```

The suite (46 tests) verifies:

1. Successful encryption and byte-for-byte decryption across multiple sizes.
2. Successful decryption with the correct key.
3. Wrong key → `AuthenticationError` with the required message.
4. Modified ciphertext → authentication failure.
5. Modified authentication tag → authentication failure.
6. Invalid/malformed/truncated containers → structured rejection.
7. Empty file round-trip.
8. Large file (8 MiB) within the 25 MiB limit, plus rejection above the limit.
9. Different file types (PDF, PNG, ZIP, text, no extension, arbitrary binary).
10. Nonce uniqueness across 200 encryptions with the same key; key uniqueness and format parsing.
11. Modified header fields (filename, nonce, length) → tag failure, proving AAD binding.
12. NIST AES-256-GCM test vector proving real AES-GCM output.
13. HTTP API integration: encrypt → inspect → decrypt, wrong-key error, invalid input, health check.

Manual verification performed during development: a real PDF was encrypted through the API, decrypted, and matched with `sha256sum`; wrong-key and tampered-ciphertext requests returned the exact authentication message; the UI was exercised in headless Chromium across desktop and mobile widths with no JavaScript errors or horizontal overflow.

## 13. Limitations

- Local, single-user demonstration. No accounts, sessions on the server, access control or persistent storage.
- Keys are transported to the backend and exist in process memory during an operation; the API is not intended for public exposure.
- No TLS is configured; the app is intended to run on `127.0.0.1`.
- 25 MiB file limit; very large files are outside the demonstration scope.
- Nonce tracking is in-process only; it does not persist across server restarts (random 96-bit nonces make collisions negligible, but a production system would require durable key/nonce management).
- No enterprise key management, HSM, PKI, multi-party exchange or compliance certification.
- The application does not implement the AES primitive itself; it relies on the audited `cryptography` library.
- DES appears only as an educational comparison, never as an operational cipher.

## 14. Future improvements

- Pure client-side Web Crypto encryption/decryption mode so keys never leave the browser.
- User accounts, role-based access and audited encrypted-file listings (as described in the project planning document).
- HTTPS deployment with TLS and rate limiting.
- Streaming encryption for large files and resumable uploads.
- Durable key escrow / hardware-backed key management and documented key rotation.
- Expanded visualisation of AES rounds and GCM counter mode with animated, step-through internals.
