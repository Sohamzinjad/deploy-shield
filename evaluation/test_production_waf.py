"""Tests for bounded ModSecurity audit parsing and sensitive-header filtering."""
import io
import unittest
from normalize_production_waf import transactions
from normalize_attack_benchmark import parse_request


class ProductionWafTests(unittest.TestCase):
    def test_complete_record_preserves_signal_without_retaining_secrets(self):
        data = (b'--abc-A--\nmetadata\n--abc-B--\nGET /api/x HTTP/1.1\n'
                b'Cookie: secret-cookie\nAuthorization: secret-token\nUser-Agent: demo\n'
                b'--abc-C--\nrequest-body\n--abc-H--\nMessage: [id "942100"]\n--abc-Z--\n')
        result = list(transactions(io.BytesIO(data)))
        self.assertEqual(len(result), 1)
        header, body, sql, oversized = result[0]
        self.assertTrue(sql); self.assertFalse(oversized)
        req = parse_request(header.decode().rstrip('\r\n') + '\n\n' + body.decode().rstrip('\r\n'))
        self.assertEqual(req['body'], 'request-body')
        self.assertEqual(req['headers'], {'user-agent': 'demo'})
        self.assertNotIn('secret', str(req))

    def test_incomplete_or_mismatched_record_is_not_yielded(self):
        data = b'--a-A--\n--a-B--\nGET / HTTP/1.1\n--b-Z--\n'
        self.assertEqual(list(transactions(io.BytesIO(data))), [])

    def test_oversized_header_is_marked(self):
        data = b'--a-A--\n--a-B--\n' + b'x' * 65537 + b'\n--a-Z--\n'
        self.assertTrue(list(transactions(io.BytesIO(data)))[0][3])


if __name__ == '__main__': unittest.main()
