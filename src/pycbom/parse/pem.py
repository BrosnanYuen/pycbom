"""PEM parsing (RFC 7468) for certificates, keys and other blocks."""

from __future__ import annotations

import base64
import binascii
import re
from dataclasses import dataclass

PEM_RE = re.compile(
    r"-----BEGIN ([A-Z0-9][A-Z0-9 .]*)-----[ \t]*\r?\n(.*?)-----END \1-----[ \t]*(?:\r?\n|$)",
    re.S,
)


@dataclass
class PemBlock:
    label: str
    der: bytes | None
    text: str
    headers: dict[str, str]
    start: int
    end: int
    encrypted: bool
    error: str | None = None

    @property
    def readable(self) -> bool:
        return self.der is not None and self.error is None


def _decode_body(body: str) -> tuple[bytes | None, dict[str, str], str | None]:
    headers: dict[str, str] = {}
    lines = body.splitlines()
    # RFC 1421 headers end at first blank line (or first line without ':')
    i = 0
    while i < len(lines):
        line = lines[i].strip()
        if line == "":
            i += 1
            break
        if ":" in line:
            k, v = line.split(":", 1)
            headers[k.strip()] = v.strip()
            i += 1
        else:
            break
    payload = "\n".join(lines[i:])
    payload_clean = re.sub(r"[ \t\r\n]", "", payload)
    if not payload_clean:
        return b"", headers, None
    try:
        der = base64.b64decode(payload_clean, validate=True)
        return der, headers, None
    except (binascii.Error, ValueError) as exc:
        # Some real-world PEM blocks have stray whitespace; retry leniently only
        # if the strict decode failed (record error otherwise).
        try:
            der = base64.b64decode(payload_clean)
            if der:
                return der, headers, f"non-canonical base64: {exc}"
        except Exception:
            pass
        return None, headers, "malformed base64"


def parse_pem_blocks(text: str) -> list[PemBlock]:
    blocks: list[PemBlock] = []
    for m in PEM_RE.finditer(text):
        label = m.group(1).strip()
        body = m.group(2)
        der, headers, err = _decode_body(body)
        encrypted = "ENCRYPTED" in label or headers.get("Proc-Type", "").find("ENCRYPTED") >= 0
        blocks.append(PemBlock(label=label, der=der, text=m.group(0), headers=headers,
                               start=m.start(), end=m.end(), encrypted=encrypted, error=err))
    return blocks


def has_pem(text: str) -> bool:
    return "-----BEGIN " in text and "-----END " in text


def pem_line_of(text: str, pos: int) -> tuple[int, int]:
    line = text.count("\n", 0, pos) + 1
    last_nl = text.rfind("\n", 0, pos)
    return line, pos - last_nl
