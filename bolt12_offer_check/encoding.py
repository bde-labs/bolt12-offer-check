from __future__ import annotations

BECH32_CHARSET = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l'
ASCII_WHITESPACE = frozenset(' \t\n\r\v\f')


def decode_offer(raw: str) -> bytes:
    if not raw or any(ord(c) > 127 for c in raw):
        raise ValueError('empty or non-ASCII offer')
    if any('a' <= c <= 'z' for c in raw) and any('A' <= c <= 'Z' for c in raw):
        raise ValueError('mixed case offer')
    s = raw.lower()
    joined = []
    i = 0
    while i < len(s):
        c = s[i]
        if c == '+':
            if i == 0 or s[i - 1] not in BECH32_CHARSET:
                raise ValueError('invalid joiner')
            i += 1
            while i < len(s) and s[i] in ASCII_WHITESPACE:
                i += 1
            if i == len(s) or s[i] not in BECH32_CHARSET:
                raise ValueError('invalid joiner')
            continue
        if c in ASCII_WHITESPACE:
            raise ValueError('unexpected whitespace')
        joined.append(c)
        i += 1
    s = ''.join(joined)
    if not s.startswith('lno1'):
        raise ValueError('expected lno1 prefix')
    acc = bits = 0
    out = bytearray()
    for c in s[4:]:
        if c not in BECH32_CHARSET:
            raise ValueError('invalid bech32 character')
        acc = (acc << 5) | BECH32_CHARSET.index(c)
        bits += 5
        if bits >= 8:
            bits -= 8
            out.append((acc >> bits) & 255)
            acc &= (1 << bits) - 1
    if bits > 4 or acc:
        raise ValueError('invalid padding')
    return bytes(out)


def read_bigsize(data: bytes, offset: int):
    if offset >= len(data):
        raise ValueError('truncated BigSize')
    prefix = data[offset]
    offset += 1
    if prefix < 253:
        return prefix, offset
    size, minimum = {253: (2, 253), 254: (4, 65536), 255: (8, 4294967296)}[prefix]
    if offset + size > len(data):
        raise ValueError('truncated BigSize')
    value = int.from_bytes(data[offset:offset + size], 'big')
    if value < minimum:
        raise ValueError('non-minimal BigSize')
    return value, offset + size
