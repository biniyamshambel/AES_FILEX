"""Generate the small, valid PDF used by the university scenario demo.

Run: python3 tools/make_sample_pdf.py
No third-party PDF library is required. The generated file is real PDF bytes,
so the simulation encrypts and decrypts a genuine document.
"""

from __future__ import annotations

from pathlib import Path

OUTPUT = Path(__file__).resolve().parent.parent / "static" / "assets" / "student_records.pdf"


def esc(text: str) -> str:
    return text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")


def make_pdf() -> bytes:
    lines = [
        ("CONFIDENTIAL - ACADEMIC RECORDS", 20),
        ("Department of Computer Science", 11),
        ("University Student Records - Semester II, 2025/2026", 11),
        ("", 0),
        ("STUDENT ID      NAME                    COURSE                  GRADE", 9),
        ("--------------------------------------------------------------------", 9),
        ("2023-CS-014     Abel Tesfaye            Cryptography              A", 9),
        ("2023-CS-021     Maria Gonzalez          Network Security          A-", 9),
        ("2023-CS-037     Daniel Okafor           Secure Software           B+", 9),
        ("2023-CS-042     Amina Hassan            Digital Forensics         A", 9),
        ("2023-CS-058     Jun Park                Applied Cryptography      B", 9),
        ("", 0),
        ("Note: This document contains personally identifiable information.", 9),
        ("It must be stored encrypted at rest and shared only with", 9),
        ("authorized staff. Unauthorized disclosure is prohibited.", 9),
    ]

    parts = ["BT", "/F1 20 Tf", "50 780 Td", "16 TL"]
    for text, size in lines:
        parts.append(f"/F1 {size} Tf")
        parts.append(f"({esc(text)}) Tj")
        parts.append("T*")
    parts.append("ET")
    content = "\n".join(parts).encode("latin-1")

    objects = [
        b"<< /Type /Catalog /Pages 2 0 R >>",
        b"<< /Type /Pages /Kids [3 0 R] /Count 1 >>",
        b"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
        b"/Resources << /Font << /F1 4 0 R >> >> /Contents 5 0 R >>",
        b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>",
        b"<< /Length " + str(len(content)).encode() + b" >>\nstream\n"
        + content + b"\nendstream",
    ]

    out = bytearray(b"%PDF-1.4\n")
    offsets = []
    for number, obj in enumerate(objects, start=1):
        offsets.append(len(out))
        out += f"{number} 0 obj\n".encode() + obj + b"\nendobj\n"

    xref_start = len(out)
    out += f"xref\n0 {len(objects) + 1}\n".encode()
    out += b"0000000000 65535 f \n"
    for offset in offsets:
        out += f"{offset:010d} 00000 n \n".encode()
    out += (
        f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
        f"startxref\n{xref_start}\n%%EOF\n"
    ).encode()
    return bytes(out)


if __name__ == "__main__":
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    OUTPUT.write_bytes(make_pdf())
    print(f"Wrote {OUTPUT} ({OUTPUT.stat().st_size} bytes)")
