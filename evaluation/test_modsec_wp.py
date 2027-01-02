"""Validate safe sampling and overlap handling in the ModSec-WP importer."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from openpyxl import Workbook
import normalize_modsec_wp as importer


def selected_target(prefix):
    for i in range(10000):
        url = f'/{prefix}/{i}'
        sample = json.dumps(('GET', url, '', ''), ensure_ascii=True, separators=(',', ':')).encode()
        if hashlib.sha256(sample).digest()[0] < 16: return url
    raise AssertionError('No sampled target')


class ModSecWPTests(unittest.TestCase):
    def test_filters_overlap_duplicates_conflicts_and_private_fields(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            normal, attack, conflict, overlap = (selected_target(x) for x in ('normal', 'attack', 'conflict', 'prior'))
            dirs = []
            for i in range(4):
                folder = root / f'prior{i}'; folder.mkdir(); dirs.append(folder)
                source = folder / 'independent-http.jsonl'
                source.write_text(json.dumps({'method': 'GET', 'url': overlap if i == 0 else f'/past/{i}', 'body': '', 'headers': {}}) + '\n')
                (folder / 'manifest.json').write_text(json.dumps({'files': [{'name': source.name, 'sha256': hashlib.sha256(source.read_bytes()).hexdigest()}]}))
            wb = Workbook(); ws = wb.active
            ws.title = 'Sheet1'
            ws.append(['request_line_method', 'request_line_url', 'request_useragent', 'request_body', 'label', 'remote_address', 'response_body'])
            for url, label in [(normal, 'normal'), (attack, 'sqli'), (attack, 'sqli'), (conflict, 'normal'), (conflict, 'sqli'), (overlap, 'sqli')]:
                ws.append(['GET', url, None, None, label, 'private-ip', 'private-response'])
            source = root / 'input.xlsx'; wb.save(source); wb.close()
            out = root / 'out'
            argv = ['normalize_modsec_wp.py', '--source', str(source), '--out-dir', str(out)]
            for folder in dirs: argv.extend(['--exclude-source-dir', str(folder)])
            with patch.object(importer, 'SHA256', hashlib.sha256(source.read_bytes()).hexdigest()), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                importer.main()
            result = [json.loads(line) for line in (out / 'independent-http.jsonl').read_text().splitlines()]
            counts = json.loads((out / 'manifest.json').read_text())['counts']
            self.assertEqual({(r['url'], r['label']) for r in result}, {(normal, 'benign'), (attack, 'malicious')})
            self.assertEqual(counts['duplicate_inspected_request'], 2)
            self.assertEqual(counts['conflicting_label_request'], 1)
            self.assertEqual(counts['development_request_overlap'], 1)
            self.assertNotIn('private-ip', (out / 'independent-http.jsonl').read_text())
            self.assertNotIn('private-response', (out / 'independent-http.jsonl').read_text())


if __name__ == '__main__': unittest.main()
