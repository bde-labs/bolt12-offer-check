from __future__ import annotations

import json
from pathlib import Path
import unicodedata


class FixtureError(ValueError):
    pass


def safe_text(text):
    """Escape control, format, surrogate, and line/paragraph separator characters."""
    return ''.join(ascii(ch)[1:-1] if unicodedata.category(ch) in ('Cc', 'Cf', 'Cs', 'Zl', 'Zp') else ch for ch in text)


def _pairs(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise FixtureError('duplicate JSON key: ' + safe_text(key))
        result[key] = value
    return result


def _constant(value):
    raise FixtureError('invalid JSON constant: ' + value)


def _decode(data):
    try:
        return data.decode('utf-8', 'strict')
    except UnicodeDecodeError as exc:
        raise FixtureError('invalid UTF-8') from exc


def parse_json_bytes(data):
    try:
        root = json.loads(_decode(data), object_pairs_hook=_pairs, parse_constant=_constant)
    except (ValueError, RecursionError) as exc:
        raise FixtureError('invalid JSON: ' + str(exc)) from exc
    if type(root) is not list:
        raise FixtureError('fixture root must be a list')
    result = []
    for entry in root:
        if type(entry) is not dict:
            raise FixtureError('fixture entry must be an object')
        keys = set(entry)
        if {'name', 'bolt12'} <= keys and keys <= {'name', 'bolt12', 'expect', 'expect_reason'}:
            name, offer = entry['name'], entry['bolt12']
            expect, reason = entry.get('expect'), entry.get('expect_reason')
            if expect not in ('valid', 'invalid', None) or reason not in ('string-format', 'tlv-stream', 'offer-fields', 'text-safety', None) or (reason is not None and expect != 'invalid'):
                raise FixtureError('invalid expectation')
        elif {'description', 'bolt12', 'valid'} <= keys and keys <= {'description', 'bolt12', 'valid', 'fields', 'field info'}:
            name, offer = entry['description'], entry['bolt12']
            if type(entry['valid']) is not bool or ('fields' in entry and type(entry['fields']) is not list) or ('field info' in entry and type(entry['field info']) is not str):
                raise FixtureError('invalid upstream entry')
            expect, reason = ('valid' if entry['valid'] else 'invalid'), None
        elif keys == {'comment', 'string', 'valid'}:
            name, offer = entry['comment'], entry['string']
            if type(entry['valid']) is not bool:
                raise FixtureError('invalid upstream entry')
            expect, reason = ('valid' if entry['valid'] else 'invalid'), None
        else:
            raise FixtureError('invalid fixture schema')
        if type(name) is not str or not name or type(offer) is not str:
            raise FixtureError('invalid fixture name or offer')
        result.append({'name': name, 'bolt12': offer, 'expect': expect, 'expect_reason': reason})
    return result


def parse_text_bytes(data):
    lines = [line[:-1] if line.endswith('\r') else line for line in _decode(data).split('\n')]
    result = []
    i = 0
    while i < len(lines):
        line = lines[i]
        i += 1
        if not line.strip(' \t') or line.lstrip(' \t').startswith('#'):
            continue
        start = i
        chunks = [line]
        while chunks[-1].rstrip(' \t').endswith('+') and i < len(lines):
            if lines[i].lstrip(' \t').startswith('#'):
                break
            chunks.append(lines[i] if lines[i].strip(' \t') else '')
            i += 1
            while chunks[-1].strip(' \t') == '' and i < len(lines) and not lines[i].lstrip(' \t').startswith('#'):
                chunks[-1] = ''
                chunks.append(lines[i])
                i += 1
        result.append({'name': 'line-%d' % start, 'bolt12': '\n'.join(chunks), 'expect': None, 'expect_reason': None})
    return result


def load_file(path_str: str):
    try:
        data = Path(path_str).read_bytes()
    except OSError as exc:
        raise FixtureError(str(exc)) from exc
    return parse_json_bytes(data) if path_str.endswith('.json') else parse_text_bytes(data)
