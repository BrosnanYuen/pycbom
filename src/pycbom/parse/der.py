"""Minimal pure-Python ASN.1 DER/BER reader used for certificates and keys.

Lenient: accepts BER non-minimal lengths and indefinite-length encodings
(practical for legacy certificates), and never evaluates or executes data.
"""

from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Iterator


class DerError(ValueError):
    pass


@dataclass(frozen=True)
class Node:
    tag: int
    cls: int  # 0 universal, 1 application, 2 context, 3 private
    constructed: bool
    start: int
    content_start: int
    content_end: int
    end: int

    @property
    def tag_number(self) -> int:
        return self.tag

    def raw(self, data: bytes) -> bytes:
        return data[self.start:self.end]

    def content(self, data: bytes) -> bytes:
        return data[self.content_start:self.content_end]


def read_node(data: bytes, offset: int = 0) -> Node:
    n = len(data)
    if offset >= n:
        raise DerError("unexpected end of data")
    start = offset
    first = data[offset]
    offset += 1
    cls = (first >> 6) & 0x03
    constructed = bool(first & 0x20)
    tag = first & 0x1F
    if tag == 0x1F:
        tag = 0
        while True:
            if offset >= n:
                raise DerError("truncated high-tag-number")
            b = data[offset]
            offset += 1
            tag = (tag << 7) | (b & 0x7F)
            if not (b & 0x80):
                break
    if offset >= n:
        raise DerError("truncated length")
    length_byte = data[offset]
    offset += 1
    if length_byte == 0x80:
        # indefinite length (BER)
        if not constructed:
            raise DerError("indefinite length on primitive")
        content_start = offset
        p = offset
        while True:
            if p + 1 < n and data[p] == 0 and data[p + 1] == 0:
                content_end = p
                end = p + 2
                break
            if p >= n:
                raise DerError("unterminated indefinite length")
            child = read_node(data, p)
            p = child.end
        return Node(tag, cls, constructed, start, content_start, content_end, end)
    if length_byte & 0x80:
        num = length_byte & 0x7F
        if num == 0 or num > 8 or offset + num > n:
            raise DerError("invalid long-form length")
        length = int.from_bytes(data[offset:offset + num], "big")
        offset += num
    else:
        length = length_byte
    content_start = offset
    content_end = content_start + length
    if content_end > n:
        raise DerError("length exceeds available data")
    return Node(tag, cls, constructed, start, content_start, content_end, content_end)


def children(data: bytes, node: Node) -> list[Node]:
    out: list[Node] = []
    p = node.content_start
    end = node.content_end
    while p < end:
        if p + 1 < end and data[p] == 0 and data[p + 1] == 0:
            # EOC terminator inside indefinite content
            p += 2
            continue
        if p >= len(data):
            break
        child = read_node(data, p)
        if child.end > end and not node_is_indefinite(data, node):
            raise DerError("child exceeds parent")
        out.append(child)
        p = child.end
    return out


def node_is_indefinite(data: bytes, node: Node) -> bool:
    return node.end - 2 == node.content_end or (node.end >= 2 and data[node.end - 2:node.end] == b"\x00\x00")


def iter_tree(data: bytes, node: Node) -> Iterator[Node]:
    yield node
    if node.constructed:
        try:
            for child in children(data, node):
                yield from iter_tree(data, child)
        except DerError:
            return


def decode_oid(data: bytes, node: Node) -> str:
    raw = node.content(data) if node else data
    if not raw:
        return ""
    first = raw[0]
    if first < 40:
        a, b = 0, first
    elif first < 80:
        a, b = 1, first - 40
    else:
        a, b = 2, first - 80
    parts = [a, b]
    val = 0
    for byte in raw[1:]:
        val = (val << 7) | (byte & 0x7F)
        if not (byte & 0x80):
            if val.bit_length() > 256:
                raise DerError("OID arc too large")
            parts.append(val)
            val = 0
    return ".".join(str(x) for x in parts)


def decode_int(data: bytes, node: Node | None, raw: bytes | None = None) -> int:
    b = raw if raw is not None else (node.content(data) if node is not None else b"")
    if not b:
        return 0
    return int.from_bytes(b, "big", signed=True)


def decode_uint(data: bytes, node: Node | None, raw: bytes | None = None) -> int:
    b = raw if raw is not None else (node.content(data) if node is not None else b"")
    if not b:
        return 0
    return int.from_bytes(b, "big", signed=False)


def decode_bit_string(data: bytes, node: Node) -> tuple[int, bytes]:
    b = node.content(data)
    if not b:
        return 0, b""
    unused = b[0]
    return unused, b[1:]


def decode_string(data: bytes, node: Node) -> str:
    raw = node.content(data)
    tag = node.tag
    if tag == 0x1E:  # BMPString UTF-16BE
        return raw.decode("utf-16-be", errors="replace")
    if tag == 0x1C:  # UniversalString UTF-32BE
        return raw.decode("utf-32-be", errors="replace")
    if tag in (0x0C,):  # UTF8String
        return raw.decode("utf-8", errors="replace")
    return raw.decode("latin-1", errors="replace")


def decode_time(data: bytes, node: Node) -> datetime:
    raw = node.content(data).decode("ascii", errors="replace").strip()
    try:
        if node.tag == 0x17:  # UTCTime YYMMDDHHMMSSZ
            if raw.endswith("Z"):
                yy = int(raw[0:2])
                year = 2000 + yy if yy < 50 else 1900 + yy
                dt = datetime.strptime(raw[:12], "%y%m%d%H%M%S").replace(year=year, tzinfo=timezone.utc)
                return dt
            # offset form
            yy = int(raw[0:2])
            year = 2000 + yy if yy < 50 else 1900 + yy
            dt = datetime.strptime(raw[:12], "%y%m%d%H%M%S").replace(year=year)
            tz_sign = 1 if raw[-5] == "+" else -1
            off = tz_sign * (int(raw[-4:-2]) * 60 + int(raw[-2:]))
            from datetime import timedelta
            return (dt - timedelta(minutes=off)).replace(tzinfo=timezone.utc)
        if node.tag == 0x18:  # GeneralizedTime YYYYMMDDHHMMSS[.fff]Z
            s = raw.rstrip("Z")
            if "." in s:
                s = s.split(".")[0]
            dt = datetime.strptime(s[:14], "%Y%m%d%H%M%S")
            return dt.replace(tzinfo=timezone.utc)
    except Exception:
        pass
    # fallback: return epoch-ish? Better raise
    raise DerError(f"invalid time {raw!r}")


def rfc3339(dt: datetime) -> str:
    return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
