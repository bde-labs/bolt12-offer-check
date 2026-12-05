from __future__ import annotations

import argparse
from dataclasses import asdict
import json
import sys
import unicodedata
from .checker import check_offer
from .loader import FixtureError, load_file, safe_text

NOTE = 'Unassigned (Cn) character warnings depend on the Python runtime unicodedata.unidata_version; BOLT 1 allows readers to warn or reject Cn.'


def _text_name(name):
    return safe_text(name)


def _seconds(value):
    if not value.isascii() or not value.isdigit():
        raise argparse.ArgumentTypeError('must be a non-negative integer number of seconds')
    return int(value)


def main(argv=None):
    parser = argparse.ArgumentParser(description='Check offline BOLT 12 offer fixtures')
    parser.add_argument('--json', action='store_true')
    parser.add_argument('--unicode-version-note', action='store_true')
    parser.add_argument('--now', type=_seconds, metavar='SECONDS', help='reference UNIX time for offer_absolute_expiry (default: current time)')
    parser.add_argument('files', metavar='FILE', nargs='+')
    args = parser.parse_args(argv)
    results = []
    try:
        for filename in args.files:
            for index, case in enumerate(load_file(filename)):
                report = check_offer(case['bolt12'], now=args.now)
                expect, reason = case['expect'], case['expect_reason']
                matched = report.valid if expect != 'invalid' else (not report.valid and (reason is None or any(f.check_id == reason and f.severity == 'error' for f in report.findings)))
                results.append({'file': filename, 'index': index, 'name': case['name'], 'valid': report.valid, 'expect': expect, 'expect_reason': reason, 'matched_expect': matched, 'findings': [asdict(f) for f in report.findings], 'fields': report.fields})
    except FixtureError as exc:
        print(safe_text(str(exc)), file=sys.stderr)
        return 2
    if args.json:
        output = {'unicode_version': unicodedata.unidata_version, 'summary': {'total': len(results), 'valid': sum(r['valid'] for r in results), 'invalid': sum(not r['valid'] for r in results), 'passed': sum(r['matched_expect'] for r in results)}, 'results': results}
        if args.unicode_version_note:
            output['unicode_version_note'] = NOTE
        print(json.dumps(output, ensure_ascii=True))
    else:
        for result in results:
            finding = next((f for severity in ('error', 'warn', 'info') for f in result['findings'] if f['severity'] == severity), {'check_id': 'ok', 'severity': 'info', 'message': 'valid offer'})
            suffix = ''
            if not result['matched_expect']:
                expected = result['expect']
                if result['expect_reason'] is not None:
                    expected += ':' + result['expect_reason']
                suffix = ' [MISMATCH expected=%s]' % expected
            print('%s:%s: %s %s: %s%s' % (result['file'], _text_name(result['name']), finding['check_id'], finding['severity'], finding['message'], suffix))
        print('unicode-version: ' + unicodedata.unidata_version)
        if args.unicode_version_note:
            print('unicode-version-note: ' + NOTE)
    return 0 if all(r['matched_expect'] for r in results) else 1
