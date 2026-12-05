from __future__ import annotations

P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F


def is_valid_secp256k1_point(raw: bytes) -> bool:
    if len(raw) != 33 or raw[0] not in (2, 3):
        return False
    x = int.from_bytes(raw[1:], 'big')
    if x >= P:
        return False
    rhs = (pow(x, 3, P) + 7) % P
    y = pow(rhs, (P + 1) // 4, P)
    return rhs != 0 and y * y % P == rhs
