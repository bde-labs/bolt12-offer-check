from __future__ import annotations

import re
import time
import unicodedata
from .secp256k1 import is_valid_secp256k1_point
from .tlv import NAMES


def check_paths(data):
    if not data:
        raise ValueError('empty paths')
    pos = 0
    def take(n):
        nonlocal pos
        if pos + n > len(data):
            raise ValueError('truncated path')
        result = data[pos:pos+n]
        pos += n
        return result
    def point(raw):
        if not is_valid_secp256k1_point(raw):
            raise ValueError('invalid path point')
    while pos < len(data):
        tag = take(1)[0]
        if tag in (0, 1):
            take(8)
        elif tag in (2, 3):
            point(bytes([tag]) + take(32))
        else:
            raise ValueError('invalid first node tag')
        point(take(33))
        hops = take(1)[0]
        if not hops:
            raise ValueError('path has no hops')
        for _ in range(hops):
            point(take(33))
            size = int.from_bytes(take(2), 'big')
            take(size)


def check_fields(fields, add, now=None):
    current_time = int(time.time()) if now is None else now
    present = {kind for kind, _ in fields}
    decoded = []
    text_fields = []
    for kind, value in fields:
        name = NAMES.get(kind, 'unknown')
        item = {'type': kind, 'name': name, 'value': value.hex()}
        decoded.append(item)
        def error(message):
            add('offer-fields', 'error', message)
        if kind == 2 and (not value or len(value) % 32):
            error('offer_chains must contain one or more 32-byte chains')
        if kind in (8, 14, 20):
            if len(value) > 8 or (value and value[0] == 0):
                error(name + ' is not a minimal tu64')
            else:
                item['value'] = int.from_bytes(value, 'big')
                if kind == 8 and item['value'] == 0:
                    error('offer_amount must be positive')
                if kind == 14 and current_time > item['value']:
                    error('offer_absolute_expiry has passed')
        if kind == 12:
            if value and value[0] == 0:
                error('offer_features is not minimally encoded (leading zero byte)')
            bits = [n for n in range(len(value)*8) if n % 2 == 0 and (value[-1-n//8] & (1 << (n % 8)))]
            if bits:
                error('offer_features has unknown even bits: ' + ', '.join(map(str, bits)))
        if kind == 16:
            try:
                check_paths(value)
            except ValueError as exc:
                error('offer_paths: ' + str(exc))
        if kind == 22 and not is_valid_secp256k1_point(value):
            error('offer_issuer_id is not a valid secp256k1 point')
        if kind in (6, 10, 18):
            text_fields.append((kind, name, value, item))
    if 8 in present and 10 not in present:
        add('offer-fields', 'error', 'offer_amount requires offer_description')
    if 6 in present and 8 not in present:
        add('offer-fields', 'error', 'offer_currency requires offer_amount')
    if 16 not in present and 22 not in present:
        add('offer-fields', 'error', 'offer requires offer_issuer_id or offer_paths')
    for kind, name, value, item in text_fields:
        try:
            text = value.decode('utf-8', 'strict')
        except UnicodeDecodeError:
            add('text-safety', 'error', name + ' is not valid UTF-8')
            continue
        item['value'] = text
        if kind == 6:
            if not re.fullmatch(r'[A-Z]{3}', text, flags=re.ASCII):
                add('text-safety', 'warn', "offer_currency %r is not three ASCII uppercase letters" % text)
        else:
            for ch in text:
                category = unicodedata.category(ch)
                if category in ('Cc', 'Cf', 'Cs', 'Co', 'Zl', 'Zp'):
                    add('text-safety', 'error', '%s contains disallowed Unicode category %s character U+%04X' % (name, category, ord(ch)))
                elif category == 'Cn':
                    add('text-safety', 'warn', '%s contains unassigned Unicode category Cn character U+%04X' % (name, ord(ch)))
    return decoded
