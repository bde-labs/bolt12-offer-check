from __future__ import annotations

import contextlib
import hashlib
import io
import json
from pathlib import Path
import tempfile
import unittest
import unicodedata
from unittest.mock import patch

from bolt12_offer_check import check_offer
from bolt12_offer_check.cli import main
from bolt12_offer_check.encoding import BECH32_CHARSET
from bolt12_offer_check.loader import FixtureError, parse_json_bytes, parse_text_bytes, load_file
from bolt12_offer_check.secp256k1 import P

# Fixed reference time for replaying permanent vectors: the upstream commit
# date, 2026-10-19T00:00:00Z. The "with expiry" vector expires in 2035.
VECTOR_TIME = 1792368000
AFTER_VECTOR_EXPIRY = 2082758400  # 2036-01-01T00:00:00Z

POINT = bytes.fromhex('02eec7245d6b7d2ccb30380bfbe2a3648cd7a942653f5aa340edcea1f283686619')


def offer(data):
    bits = ''.join(format(b, '08b') for b in data)
    bits += '0' * (-len(bits) % 5)
    return 'lno1' + ''.join(BECH32_CHARSET[int(bits[i:i+5], 2)] for i in range(0, len(bits), 5))


def tlv(kind, value):
    return bytes([kind, len(value)]) + value


def run_cli(args):
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        try:
            code = main(args)
        except SystemExit as exc:
            code = exc.code
    return code, out.getvalue(), err.getvalue()


class Tests(unittest.TestCase):
    def has(self, report, check, severity='error'):
        return any(f.check_id == check and f.severity == severity for f in report.findings)

    def vectors(self, path, digest, count):
        self.assertEqual(hashlib.sha256(Path(path).read_bytes()).hexdigest(), digest)
        cases = load_file(path)
        self.assertEqual(len(cases), count)
        for case in cases:
            with self.subTest(name=case['name']):
                self.assertEqual(check_offer(case['bolt12'], now=VECTOR_TIME).valid, case['expect'] == 'valid')

    def test_upstream_offers_vectors_all_match(self):
        self.vectors('vectors/offers-test.json', 'd30991bbd31105f87b583e1d4168a9beb8b7f9cf2b23c729597428e0dce832c7', 53)

    def test_upstream_format_vectors_all_match(self):
        self.vectors('vectors/format-string-test.json', 'a88e3098b3afee8cd31bf1091d76f2f265f5f0e2e397f56fc2eef8da7e3f131d', 12)

    def test_oct_2026_vectors_all_match(self):
        cases = load_file('vectors/oct-2026-rules.json')
        self.assertEqual(len(cases), 10)
        for c in cases:
            r = check_offer(c['bolt12'], now=VECTOR_TIME)
            self.assertEqual(r.valid, c['expect'] == 'valid', c['name'])
            if c['expect_reason']:
                self.assertTrue(self.has(r, c['expect_reason']))
        for c in cases[-2:]:
            self.assertTrue(self.has(check_offer(c['bolt12']), 'text-safety', 'warn'))

    def test_vectors_replay_with_frozen_time_after_expiry(self):
        with patch('time.time', return_value=AFTER_VECTOR_EXPIRY):
            self.test_upstream_offers_vectors_all_match()
            self.test_upstream_format_vectors_all_match()
            self.test_oct_2026_vectors_all_match()
            files = ['vectors/offers-test.json', 'vectors/format-string-test.json', 'vectors/oct-2026-rules.json']
            code, out, err = run_cli(['--now', str(VECTOR_TIME)] + files)
            self.assertEqual((code, err), (0, ''))
            self.assertNotIn('MISMATCH', out)
            code, out, _ = run_cli(files)
            self.assertEqual(code, 1)
            self.assertIn('offer_absolute_expiry has passed [MISMATCH expected=valid]', out)
        for bad in ('-1', '1.5', 'soon', '\u0661'):
            code, out, err = run_cli(['--now', bad, 'samples/clean.txt'])
            self.assertEqual((code, out), (2, ''))

    def test_duplicate_key_error_is_escaped(self):
        for key, shown in [('\\u001b[2J', '\\x1b[2J'), ('\\u202e', '\\u202e'), ('\\u2028', '\\u2028'), ('\\ud800', '\\ud800'), ('plain', 'plain')]:
            data = ('[{"name": "x", "bolt12": "lno1", "%s": 1, "%s": 2}]' % (key, key)).encode()
            with self.subTest(key=key):
                with self.assertRaises(FixtureError) as ctx:
                    parse_json_bytes(data)
                message = str(ctx.exception)
                self.assertEqual(message, 'invalid JSON: duplicate JSON key: ' + shown)
                self.assertTrue(message.isprintable())
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'dup.json'
            path.write_bytes(b'[{"\\u001b[2J": 1, "\\u001b[2J": 2}]')
            code, out, err = run_cli([str(path)])
        self.assertEqual((code, out), (2, ''))
        self.assertNotIn('\x1b', err)
        self.assertIn('duplicate JSON key: \\x1b[2J', err)

    def test_padding_over_4_bits_rejected(self):
        for n in (1, 3, 6):
            self.assertTrue(self.has(check_offer('lno1' + 'q'*n), 'string-format'))

    def test_nonzero_padding_bits_rejected(self):
        for n in (2, 4, 5, 7):
            self.assertTrue(self.has(check_offer('lno1' + 'q'*(n-1) + 'p'), 'string-format'))

    def test_string_format_branches(self):
        for s in ('', 'Lno1qq', 'lnr1qq', 'lno1qo', 'lno1+q', 'lno+q1qq', 'lno1qq ', 'lno1é', 'lno1qq++q', 'lno1qq+ o'):
            self.assertTrue(self.has(check_offer(s), 'string-format'), s)
        self.assertTrue(self.has(check_offer('lno1'), 'offer-fields'))

    def test_tlv_stream_branches(self):
        cases = [bytes.fromhex(x) for x in ('fd0001', 'fe00000001', 'ff0000000000000001', '01fd0001', '01fe00000001', '01ff0000000000000001', 'fd', '01', '0102ff', '0000', '5000', 'fe7735940000')]
        cases += [tlv(1,b'') + tlv(1,b''), tlv(3,b'') + tlv(1,b'')]
        for data in cases:
            self.assertTrue(self.has(check_offer(offer(data)), 'tlv-stream'), data.hex())
        for data in cases[:9]:
            self.assertFalse(self.has(check_offer(offer(data)), 'offer-fields'))

    def test_unknown_odd_kept_unknown_even_rejected(self):
        for kind in (1, 24):
            r = check_offer(offer(tlv(kind,b'') + tlv(22,POINT) if kind < 22 else tlv(22,POINT) + tlv(kind,b'')))
            self.assertEqual(r.valid, kind == 1)
            self.assertTrue(self.has(r, 'tlv-stream', 'info' if kind == 1 else 'error'))

    def test_bad_point_rejected_not_just_prefix(self):
        bad = bytes([2]) + bytes(32)
        high = bytes([2]) + P.to_bytes(32, 'big')
        for point in (bad, high):
            for data in (tlv(22,point), tlv(16,point+POINT+b'\x01'+POINT+b'\x00\x00'), tlv(16,POINT+point+b'\x01'+POINT+b'\x00\x00'), tlv(16,POINT+POINT+b'\x01'+point+b'\x00\x00')):
                self.assertTrue(self.has(check_offer(offer(data)), 'offer-fields'))

    def test_offer_field_branches(self):
        base = tlv(22, POINT)
        bad = [tlv(2,b''), tlv(2,b'x'), tlv(6,b'USD'), tlv(16,b''), tlv(16,POINT+POINT+b'\x00'), tlv(16,POINT+POINT+b'\x01'+POINT), tlv(16,b'\x04'), tlv(12,b'\x01')]
        for data in bad:
            self.assertTrue(self.has(check_offer(offer(data+base)), 'offer-fields'), data.hex())
        for amount, message in ((b'\x00', 'offer_amount is not a minimal tu64'),
                                (b'\x01'*9, 'offer_amount is not a minimal tu64'),
                                (b'', 'offer_amount must be positive')):
            report = check_offer(offer(tlv(8, amount)+tlv(10,b'description')+base))
            self.assertTrue(any(f.check_id == 'offer-fields' and f.severity == 'error'
                                and f.message == message for f in report.findings))
        report = check_offer(offer(tlv(8,b'\x01')+base))
        self.assertTrue(any(f.check_id == 'offer-fields' and f.severity == 'error'
                            and f.message == 'offer_amount requires offer_description'
                            for f in report.findings))
        self.assertTrue(self.has(check_offer(offer(b'')), 'offer-fields'))
        # Expired offer_absolute_expiry (including empty/0 encoding) is rejected.
        self.assertTrue(self.has(check_offer(offer(tlv(14, b'') + base)), 'offer-fields'))
        self.assertTrue(self.has(check_offer(offer(tlv(14, (1000).to_bytes(2, 'big')) + base), now=1001), 'offer-fields'))
        self.assertTrue(check_offer(offer(tlv(14, (1000).to_bytes(2, 'big')) + base), now=1000).valid)
        for data in (tlv(20,b''), tlv(12,b''), tlv(12,b'\x02')):
            self.assertTrue(check_offer(offer(data+base)).valid)

    def text_case(self, kind, content):
        return check_offer(offer(tlv(kind,content) + tlv(22,POINT)))

    def test_rlo_u202e_in_description_rejected(self):
        r = self.text_case(10, '\u202e'.encode())
        self.assertTrue(self.has(r, 'text-safety'))
        self.assertIn('U+202E', r.findings[0].message)

    def test_newline_in_description_rejected(self):
        r = self.text_case(10, b'\n')
        self.assertIn('U+000A', r.findings[0].message)

    def test_line_separator_in_issuer_rejected(self):
        for kind, char in ((18,'\u2028'), (18,'\u2029'), (10,'\ue000')):
            r = self.text_case(kind, char.encode())
            self.assertTrue(self.has(r, 'text-safety'))
            self.assertIn('U+%04X' % ord(char), r.findings[0].message)

    def test_text_safety_warnings_and_utf8_errors(self):
        for kind in (6,10,18):
            for raw in (b'\xff', b'\xed\xa0\x80'):
                self.assertTrue(self.has(self.text_case(kind,raw), 'text-safety'))
        r = self.text_case(10, '\u0378'.encode())
        self.assertTrue(r.valid and self.has(r, 'text-safety', 'warn'))
        r = check_offer(offer(tlv(6,b'usd')+tlv(8,b'\x01')+tlv(10,b'x')+tlv(22,POINT)))
        self.assertTrue(r.valid and self.has(r, 'text-safety', 'warn'))
        # Stage 3 offer-fields findings must precede Stage 4 text-safety findings.
        both = check_offer(offer(tlv(6, b'\xff')))
        self.assertEqual([f.check_id for f in both.findings], ['offer-fields', 'offer-fields', 'text-safety'])
        with patch('bolt12_offer_check.cli.load_file', return_value=[{'name': 'both', 'bolt12': offer(tlv(6, b'\xff')), 'expect': None, 'expect_reason': None}]):
            code, out, _ = run_cli(['fake'])
            self.assertEqual(code, 1)
            self.assertIn('fake:both: offer-fields error:', out)

    def test_features_leading_zero_rejected(self):
        for val in (b'\x00', b'\x00\x02'):
            self.assertTrue(self.has(check_offer(offer(tlv(12,val)+tlv(22,POINT))), 'offer-fields'))

    def test_plus_continuation_lines_joined(self):
        raw = offer(tlv(22,POINT))
        cases = parse_text_bytes(('# hi\n\n'+raw[:10]+'+\n\n'+raw[10:]+'\n').encode())
        self.assertEqual(len(cases), 1)
        self.assertTrue(check_offer(cases[0]['bolt12']).valid)
        for c in ('\v', '\f', '\u2028'):
            self.assertTrue(self.has(check_offer(parse_text_bytes((raw+c+raw).encode())[0]['bolt12']), 'string-format'))
        self.assertEqual(parse_text_bytes(b' # hi\n\n'), [])
        self.assertEqual(parse_json_bytes(b'[]'), [])

    def test_bad_fixture_exit_2(self):
        for args in ([], ['--unknown'], ['missing-file'], ['samples/malformed.json']):
            self.assertEqual(run_cli(args)[0], 2)
        for data in (b'[{"name":"a","name":"b","bolt12":""}]', b'[NaN]', b'\xff', b'[{"name":"a","bolt12":"","expect":"valid","expect_reason":"text-safety"}]'):
            with self.assertRaises(FixtureError):
                parse_json_bytes(data)
        with self.assertRaises(FixtureError):
            parse_text_bytes(b'\xff')

    def test_cli_clean_sample_exit_0(self):
        code, out, _ = run_cli(['samples/clean.txt'])
        self.assertEqual(code, 0)
        self.assertIn(unicodedata.unidata_version, out)
        code, out, _ = run_cli(['--json','--unicode-version-note','samples/clean.txt'])
        self.assertEqual(code, 0)
        result = json.loads(out)
        self.assertEqual(result['unicode_version'], unicodedata.unidata_version)
        self.assertIn('unicode_version_note', result)
        self.assertTrue(result['results'][0]['fields'])
        cases = parse_json_bytes(b'[{"name":"\\ud800\\u202e\\nname","bolt12":"' + offer(tlv(22, POINT)).encode('ascii') + b'"}]')
        output = io.BytesIO()
        with io.TextIOWrapper(output, encoding='utf-8', errors='strict') as stream:
            with patch('bolt12_offer_check.cli.load_file', return_value=cases), contextlib.redirect_stdout(stream):
                self.assertEqual(main(['fixture.json']), 0)
            stream.flush()
            self.assertIn(b'fixture.json:\\ud800\\u202e\\nname: ok info: valid offer\n', output.getvalue())

    def test_cli_bad_sample_exit_1(self):
        self.assertEqual(run_cli(['samples/bad.txt'])[0], 1)
        for case in ({'name':'x', 'bolt12':offer(tlv(22,POINT)), 'expect':'invalid'}, {'name':'x','bolt12':offer(tlv(1,b'')+tlv(22,POINT)), 'expect':'invalid','expect_reason':'tlv-stream'}, {'name':'x','bolt12':offer(tlv(10,'\u0378'.encode())), 'expect':'invalid','expect_reason':'text-safety'}, {'name':'x','bolt12':offer(tlv(1,b'')), 'expect':'invalid','expect_reason':'tlv-stream'}):
            case.setdefault('expect_reason', None)
            with patch('bolt12_offer_check.cli.load_file', return_value=[case]):
                self.assertEqual(run_cli(['fake'])[0], 1)
