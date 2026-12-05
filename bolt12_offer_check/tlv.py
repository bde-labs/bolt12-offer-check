from __future__ import annotations

from .encoding import read_bigsize

NAMES = {2: 'offer_chains', 4: 'offer_metadata', 6: 'offer_currency', 8: 'offer_amount', 10: 'offer_description', 12: 'offer_features', 14: 'offer_absolute_expiry', 16: 'offer_paths', 18: 'offer_issuer', 20: 'offer_quantity_max', 22: 'offer_issuer_id'}


def walk(data, add):
    fields = []
    offset = 0
    previous = None
    while offset < len(data):
        try:
            kind, offset = read_bigsize(data, offset)
            length, offset = read_bigsize(data, offset)
            if offset + length > len(data):
                raise ValueError('truncated TLV value')
        except ValueError as exc:
            add('tlv-stream', 'error', str(exc))
            return fields, False
        value = data[offset:offset + length]
        offset += length
        fields.append((kind, value))
        if previous is not None and kind <= previous:
            add('tlv-stream', 'error', 'TLV types are not strictly ascending')
        previous = kind
        if not (1 <= kind <= 79 or 1000000000 <= kind <= 1999999999):
            add('tlv-stream', 'error', 'TLV type %d is outside offer ranges' % kind)
        elif kind not in NAMES:
            add('tlv-stream', 'error' if kind % 2 == 0 else 'info', 'unknown TLV type %d' % kind)
    return fields, True
