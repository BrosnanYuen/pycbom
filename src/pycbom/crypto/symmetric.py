"""Minimal pure-Python AES/DES/PKCS#12 decryption helpers for container scanning.

Only used to unwrap plaintext certificate bags from password-less/empty-password
PKCS#12 containers. Implements the standard FIPS-197 AES inverse cipher, FIPS
46-3 DES/3DES inverse cipher, PBKDF2 via hashlib, and the RFC 7292 Appendix B
PKCS#12 KDF.
"""

from __future__ import annotations

import hashlib

# ---------------------------------------------------------------------------
# AES inverse cipher (FIPS-197), 128/192/256-bit keys
# ---------------------------------------------------------------------------

_SBOX = [
    0x63,0x7c,0x77,0x7b,0xf2,0x6b,0x6f,0xc5,0x30,0x01,0x67,0x2b,0xfe,0xd7,0xab,0x76,
    0xca,0x82,0xc9,0x7d,0xfa,0x59,0x47,0xf0,0xad,0xd4,0xa2,0xaf,0x9c,0xa4,0x72,0xc0,
    0xb7,0xfd,0x93,0x26,0x36,0x3f,0xf7,0xcc,0x34,0xa5,0xe5,0xf1,0x71,0xd8,0x31,0x15,
    0x04,0xc7,0x23,0xc3,0x18,0x96,0x05,0x9a,0x07,0x12,0x80,0xe2,0xeb,0x27,0xb2,0x75,
    0x09,0x83,0x2c,0x1a,0x1b,0x6e,0x5a,0xa0,0x52,0x3b,0xd6,0xb3,0x29,0xe3,0x2f,0x84,
    0x53,0xd1,0x00,0xed,0x20,0xfc,0xb1,0x5b,0x6a,0xcb,0xbe,0x39,0x4a,0x4c,0x58,0xcf,
    0xd0,0xef,0xaa,0xfb,0x43,0x4d,0x33,0x85,0x45,0xf9,0x02,0x7f,0x50,0x3c,0x9f,0xa8,
    0x51,0xa3,0x40,0x8f,0x92,0x9d,0x38,0xf5,0xbc,0xb6,0xda,0x21,0x10,0xff,0xf3,0xd2,
    0xcd,0x0c,0x13,0xec,0x5f,0x97,0x44,0x17,0xc4,0xa7,0x7e,0x3d,0x64,0x5d,0x19,0x73,
    0x60,0x81,0x4f,0xdc,0x22,0x2a,0x90,0x88,0x46,0xee,0xb8,0x14,0xde,0x5e,0x0b,0xdb,
    0xe0,0x32,0x3a,0x0a,0x49,0x06,0x24,0x5c,0xc2,0xd3,0xac,0x62,0x91,0x95,0xe4,0x79,
    0xe7,0xc8,0x37,0x6d,0x8d,0xd5,0x4e,0xa9,0x6c,0x56,0xf4,0xea,0x65,0x7a,0xae,0x08,
    0xba,0x78,0x25,0x2e,0x1c,0xa6,0xb4,0xc6,0xe8,0xdd,0x74,0x1f,0x4b,0xbd,0x8b,0x8a,
    0x70,0x3e,0xb5,0x66,0x48,0x03,0xf6,0x0e,0x61,0x35,0x57,0xb9,0x86,0xc1,0x1d,0x9e,
    0xe1,0xf8,0x98,0x11,0x69,0xd9,0x8e,0x94,0x9b,0x1e,0x87,0xe9,0xce,0x55,0x28,0xdf,
    0x8c,0xa1,0x89,0x0d,0xbf,0xe6,0x42,0x68,0x41,0x99,0x2d,0x0f,0xb0,0x54,0xbb,0x16,
]
_INV_SBOX = [0] * 256
for _i, _v in enumerate(_SBOX):
    _INV_SBOX[_v] = _i
_RCON = [0x01,0x02,0x04,0x08,0x10,0x20,0x40,0x80,0x1b,0x36]


def _mul(a: int, b: int) -> int:
    res = 0
    for _ in range(8):
        if b & 1:
            res ^= a
        hi = a & 0x80
        a = (a << 1) & 0xFF
        if hi:
            a ^= 0x1B
        b >>= 1
    return res


def _aes_key_schedule(key: bytes) -> list[list[int]]:
    nk = len(key) // 4
    nr = {4: 10, 6: 12, 8: 14}[nk]
    w = [list(key[i:i + 4]) for i in range(0, len(key), 4)]
    for i in range(nk, 4 * (nr + 1)):
        temp = w[i - 1][:]
        if i % nk == 0:
            temp = temp[1:] + temp[:1]
            temp = [_SBOX[x] for x in temp]
            temp[0] ^= _RCON[(i // nk) - 1]
        elif nk > 6 and i % nk == 4:
            temp = [_SBOX[x] for x in temp]
        w.append([w[i - nk][j] ^ temp[j] for j in range(4)])
    return w


def _aes_decrypt_block(block: bytes, w: list[list[int]], nr: int) -> bytes:
    s = [[block[r + 4 * c] for c in range(4)] for r in range(4)]  # state[r][c]
    def add_rk(rnd: int) -> None:
        for c in range(4):
            for r in range(4):
                s[r][c] ^= w[4 * rnd + c][r]
    def inv_shift_rows() -> None:
        for r in range(1, 4):
            s[r] = s[r][-r:] + s[r][:-r]
    def inv_sub_bytes() -> None:
        for r in range(4):
            for c in range(4):
                s[r][c] = _INV_SBOX[s[r][c]]
    def inv_mix_columns() -> None:
        for c in range(4):
            a0, a1, a2, a3 = s[0][c], s[1][c], s[2][c], s[3][c]
            s[0][c] = _mul(a0, 14) ^ _mul(a1, 11) ^ _mul(a2, 13) ^ _mul(a3, 9)
            s[1][c] = _mul(a0, 9) ^ _mul(a1, 14) ^ _mul(a2, 11) ^ _mul(a3, 13)
            s[2][c] = _mul(a0, 13) ^ _mul(a1, 9) ^ _mul(a2, 14) ^ _mul(a3, 11)
            s[3][c] = _mul(a0, 11) ^ _mul(a1, 13) ^ _mul(a2, 9) ^ _mul(a3, 14)
    add_rk(nr)
    for rnd in range(nr - 1, 0, -1):
        inv_shift_rows()
        inv_sub_bytes()
        add_rk(rnd)
        inv_mix_columns()
    inv_shift_rows()
    inv_sub_bytes()
    add_rk(0)
    return bytes(s[r][c] for c in range(4) for r in range(4))


def aes_cbc_decrypt(key: bytes, iv: bytes, ct: bytes) -> bytes:
    if len(key) not in (16, 24, 32):
        raise ValueError("unsupported AES key length")
    if len(iv) != 16 or len(ct) % 16:
        raise ValueError("invalid AES-CBC input")
    w = _aes_key_schedule(key)
    nr = {16: 10, 24: 12, 32: 14}[len(key)]
    out = bytearray()
    prev = iv
    for i in range(0, len(ct), 16):
        blk = ct[i:i + 16]
        dec = _aes_decrypt_block(blk, w, nr)
        out.extend(bytes(a ^ b for a, b in zip(dec, prev)))
        prev = blk
    return bytes(out)


# ---------------------------------------------------------------------------
# DES / triple-DES CBC decryption (FIPS 46-3)
# ---------------------------------------------------------------------------

_IP = [58,50,42,34,26,18,10,2,60,52,44,36,28,20,12,4,62,54,46,38,30,22,14,6,64,56,48,40,32,24,16,8,
       57,49,41,33,25,17,9,1,59,51,43,35,27,19,11,3,61,53,45,37,29,21,13,5,63,55,47,39,31,23,15,7]
_FP = [40,8,48,16,56,24,64,32,39,7,47,15,55,23,63,31,38,6,46,14,54,22,62,30,37,5,45,13,53,21,61,29,
       36,4,44,12,52,20,60,28,35,3,43,11,51,19,59,27,34,2,42,10,50,18,58,26,33,1,41,9,49,17,57,25]
_E = [32,1,2,3,4,5,4,5,6,7,8,9,8,9,10,11,12,13,12,13,14,15,16,17,16,17,18,19,20,21,20,21,
      22,23,24,25,24,25,26,27,28,29,28,29,30,31,32,1]
_P = [16,7,20,21,29,12,28,17,1,15,23,26,5,18,31,10,2,8,24,14,32,27,3,9,19,13,30,6,22,11,4,25]
_PC1 = [57,49,41,33,25,17,9,1,58,50,42,34,26,18,10,2,59,51,43,35,27,19,11,3,60,52,44,36,
        63,55,47,39,31,23,15,7,62,54,46,38,30,22,14,6,61,53,45,37,29,21,13,5,28,20,12,4]
_PC2 = [14,17,11,24,1,5,3,28,15,6,21,10,23,19,12,4,26,8,16,7,27,20,13,2,
        41,52,31,37,47,55,30,40,51,45,33,48,44,49,39,56,34,53,46,42,50,36,29,32]
_SHIFTS = [1,1,2,2,2,2,2,2,1,2,2,2,2,2,2,1]
_SBOXES = [
    [[14,4,13,1,2,15,11,8,3,10,6,12,5,9,0,7],[0,15,7,4,14,2,13,1,10,6,12,11,9,5,3,8],[4,1,14,8,13,6,2,11,15,12,9,7,3,10,5,0],[15,12,8,2,4,9,1,7,5,11,3,14,10,0,6,13]],
    [[15,1,8,14,6,11,3,4,9,7,2,13,12,0,5,10],[3,13,4,7,15,2,8,14,12,0,1,10,6,9,11,5],[0,14,7,11,10,4,13,1,5,8,12,6,9,3,2,15],[13,8,10,1,3,15,4,2,11,6,7,12,0,5,14,9]],
    [[10,0,9,14,6,3,15,5,1,13,12,7,11,4,2,8],[13,7,0,9,3,4,6,10,2,8,5,14,12,11,15,1],[13,6,4,9,8,15,3,0,11,1,2,12,5,10,14,7],[1,10,13,0,6,9,8,7,4,15,14,3,11,5,2,12]],
    [[7,13,14,3,0,6,9,10,1,2,8,5,11,12,4,15],[13,8,11,5,6,15,0,3,4,7,2,12,1,10,14,9],[10,6,9,0,12,11,7,13,15,1,3,14,5,2,8,4],[3,15,0,6,10,1,13,8,9,4,5,11,12,7,2,14]],
    [[2,12,4,1,7,10,11,6,8,5,3,15,13,0,14,9],[14,11,2,12,4,7,13,1,5,0,15,10,3,9,8,6],[4,2,1,11,10,13,7,8,15,9,12,5,6,3,0,14],[11,8,12,7,1,14,2,13,6,15,0,9,10,4,5,3]],
    [[12,1,10,15,9,2,6,8,0,13,3,4,14,7,5,11],[10,15,4,2,7,12,9,5,6,1,13,14,0,11,3,8],[9,14,15,5,2,8,12,3,7,0,4,10,1,13,11,6],[4,3,2,12,9,5,15,10,11,14,1,7,6,0,8,13]],
    [[4,11,2,14,15,0,8,13,3,12,9,7,5,10,6,1],[13,0,11,7,4,9,1,10,14,3,5,12,2,15,8,6],[1,4,11,13,12,3,7,14,10,15,6,8,0,5,9,2],[6,11,13,8,1,4,10,7,9,5,0,15,14,2,3,12]],
    [[13,2,8,4,6,15,11,1,10,9,3,14,5,0,12,7],[1,15,13,8,10,3,7,4,12,5,6,11,0,14,9,2],[7,11,4,1,9,12,14,2,0,6,10,13,15,3,5,8],[2,1,14,7,4,10,8,13,15,12,9,0,3,5,6,11]],
]


def _permute(bits: list[int], table: list[int]) -> list[int]:
    return [bits[i - 1] for i in table]


def _bytes_to_bits(data: bytes) -> list[int]:
    out = []
    for b in data:
        for i in range(7, -1, -1):
            out.append((b >> i) & 1)
    return out


def _bits_to_bytes(bits: list[int]) -> bytes:
    out = bytearray()
    for i in range(0, len(bits), 8):
        v = 0
        for b in bits[i:i + 8]:
            v = (v << 1) | b
        out.append(v)
    return bytes(out)


def _des_subkeys(key: bytes) -> list[list[int]]:
    kbits = _bytes_to_bits(key)
    k56 = _permute(kbits, _PC1)
    c, d = k56[:28], k56[28:]
    subkeys = []
    for sh in _SHIFTS:
        c = c[sh:] + c[:sh]
        d = d[sh:] + d[:sh]
        subkeys.append(_permute(c + d, _PC2))
    return subkeys


def _des_block(block: bytes, subkeys: list[list[int]]) -> bytes:
    bits = _permute(_bytes_to_bits(block), _IP)
    l, r = bits[:32], bits[32:]
    for k in subkeys:
        er = _permute(r, _E)
        x = [a ^ b for a, b in zip(er, k)]
        sout = []
        for i in range(8):
            chunk = x[i * 6:(i + 1) * 6]
            row = (chunk[0] << 1) | chunk[5]
            col = (chunk[1] << 3) | (chunk[2] << 2) | (chunk[3] << 1) | chunk[4]
            val = _SBOXES[i][row][col]
            sout.extend([(val >> 3) & 1, (val >> 2) & 1, (val >> 1) & 1, val & 1])
        f = _permute(sout, _P)
        l, r = r, [a ^ b for a, b in zip(l, f)]
    return _bits_to_bytes(_permute(r + l, _FP))


def des_cbc_decrypt(key: bytes, iv: bytes, ct: bytes, *, triple: bool = False) -> bytes:
    if triple:
        if len(key) != 24:
            raise ValueError("3DES key must be 24 bytes")
        k1, k2, k3 = key[:8], key[8:16], key[16:24]
        s1, s2, s3 = _des_subkeys(k1), _des_subkeys(k2), _des_subkeys(k3)
    else:
        if len(key) != 8:
            raise ValueError("DES key must be 8 bytes")
        s1 = _des_subkeys(key)
    if len(iv) != 8 or len(ct) % 8:
        raise ValueError("invalid DES-CBC input")
    out = bytearray()
    prev = iv
    rev1 = list(reversed(s1))
    if triple:
        rev2 = list(reversed(s2))
        rev3 = list(reversed(s3))
    for i in range(0, len(ct), 8):
        blk = ct[i:i + 8]
        if triple:
            # 3DES EDE decrypt (OpenSSL key order K1||K2||K3): D_K1(E_K2(D_K3(C)))
            dec = _des_block(blk, rev3)
            dec = _des_block(dec, s2)
            dec = _des_block(dec, rev1)
        else:
            dec = _des_block(blk, rev1)
        out.extend(bytes(a ^ b for a, b in zip(dec, prev)))
        prev = blk
    return bytes(out)


# ---------------------------------------------------------------------------
# KDFs / padding
# ---------------------------------------------------------------------------

def pbkdf2(password: bytes, salt: bytes, iterations: int, dklen: int, hash_name: str = "sha1") -> bytes:
    return hashlib.pbkdf2_hmac(hash_name.lower().replace("-", ""), password, salt, iterations, dklen)


def pkcs12_kdf(password: bytes, salt: bytes, iterations: int, id_byte: int, nbytes: int,
               hash_name: str = "sha1") -> bytes:
    """RFC 7292 Appendix B key/IV derivation (BMPString password)."""
    digestmod = hashlib.new(hash_name.lower().replace("-", ""))
    u = digestmod.digest_size
    v = digestmod.block_size
    if not salt:
        S = b""
    else:
        S = (salt * ((v * ((len(salt) + v - 1) // v) + len(salt) - 1) // len(salt)))[:v * ((len(salt) + v - 1) // v)]
    if not password:
        P = b""
    else:
        P = (password * ((v * ((len(password) + v - 1) // v) + len(password) - 1) // len(password)))[:v * ((len(password) + v - 1) // v)]
    I = bytearray(S + P)
    D = bytes([id_byte]) * v
    c = (nbytes + u - 1) // u
    out = bytearray()
    for _ in range(c):
        A = hashlib.new(hash_name.lower().replace("-", ""), D + bytes(I)).digest()
        for _ in range(max(0, iterations - 1)):
            A = hashlib.new(hash_name.lower().replace("-", ""), A).digest()
        out.extend(A)
        B = (A * ((v * ((len(A) + v - 1) // v) + len(A) - 1) // len(A)))[:v * ((len(A) + v - 1) // v)]
        if I:
            add = int.from_bytes(B, "big") + 1
            for j in range(0, len(I), v):
                blk = int.from_bytes(I[j:j + v], "big")
                blk = (blk + add) % (1 << (8 * min(v, len(I) - j)))
                I[j:j + v] = blk.to_bytes(min(v, len(I) - j), "big")
    return bytes(out[:nbytes])


def unpad_pkcs7(data: bytes, block_size: int) -> bytes:
    if not data or len(data) % block_size:
        raise ValueError("invalid padded data")
    pad = data[-1]
    if pad < 1 or pad > block_size or data[-pad:] != bytes([pad]) * pad:
        raise ValueError("bad PKCS#7 padding")
    return data[:-pad]


def bmp_password(password: str | bytes) -> bytes:
    if isinstance(password, str):
        password = password.encode("utf-16-be")
    # RFC 7292 BMPString encoding with trailing NUL; empty password is two NUL bytes.
    return password + b"\x00\x00"
