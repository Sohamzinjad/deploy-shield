import tempfile
import unittest
from pathlib import Path
from import_csic import parse_records
from benchmark_csic import wilson


class ImportTests(unittest.TestCase):
    def test_requests_preserve_query_body_and_labels(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'sample.txt'
            path.write_text('GET http://localhost/a?q=1 HTTP/1.1\nHost: localhost\n\n\nPOST /b HTTP/1.1\nContent-Type: text/plain\n\nhello\n', encoding='ascii')
            rows = list(parse_records(path, 'normal'))
            self.assertEqual(len(rows), 2)
            self.assertEqual(rows[0]['url'], '/a?q=1')
            self.assertEqual(rows[1]['body'], 'hello')
            self.assertEqual(rows[1]['original_label'], 'normal')

    def test_rejects_malformed_header(self):
        with tempfile.TemporaryDirectory() as d:
            path = Path(d) / 'bad.txt'
            path.write_text('GET / HTTP/1.1\nbad header\n\n', encoding='ascii')
            with self.assertRaises(ValueError): list(parse_records(path, 'normal'))

    def test_wilson_interval(self):
        lower, upper = wilson(0, 100)
        self.assertAlmostEqual(lower, 0)
        self.assertGreater(upper, 0.03)
        self.assertIsNone(wilson(0, 0))


if __name__ == '__main__': unittest.main()
