"""Test paired capture normalization, source separation, and privacy."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tempfile
import unittest
from unittest.mock import patch
from zipfile import ZipFile
import normalize_causalis_capture as importer


class CausalisCaptureTests(unittest.TestCase):
    def test_filters_conflicts_overlaps_and_sensitive_fields(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); dirs = []
            for i in range(4):
                folder = root / f'prior{i}'; folder.mkdir(); dirs.append(folder)
                source = folder / 'independent-http.jsonl'
                source.write_text(json.dumps({'method': 'GET', 'url': '/prior' if i == 0 else f'/past/{i}', 'body': '', 'headers': {}}) + '\n')
                (folder / 'manifest.json').write_text(json.dumps({'files': [{'name': source.name, 'sha256': hashlib.sha256(source.read_bytes()).hexdigest()}]}))
            def web(path):
                return {'client_ip': 'private-ip', 'request': {'method': 'GET', 'url': 'http://site.test' + path, 'body': '', 'headers': {'User-Agent': 'ua', 'Authorization': 'secret-token', 'Cookie': 'secret-cookie'}}}
            def api(path):
                return {'private': 'private-ip', 'log': f'private-ip - "GET {path} HTTP/1.1" 200'}
            datasets = {'website': ([web('/normal'), web('/conflict')], [web('/attack'), web('/attack'), web('/conflict'), web('/prior')]),
                        'api': ([api('/api/normal'), api('/api/conflict')], [api('/api/attack'), api('/api/attack'), api('/api/conflict'), api('/prior')])}
            inner = io.BytesIO()
            with ZipFile(inner, 'w') as z:
                for group, members in importer.MEMBERS.items():
                    for (name, _), rows in zip(members, datasets[group]): z.writestr(name, ''.join(json.dumps(r) + '\n' for r in rows))
            archive = root / 'input.zip'
            with ZipFile(archive, 'w') as z: z.writestr(importer.INNER, inner.getvalue())
            out = root / 'out'; argv = ['normalize_causalis_capture.py', '--source', str(archive), '--out-dir', str(out)]
            for folder in dirs: argv.extend(['--exclude-source-dir', str(folder)])
            with patch.object(importer, 'SHA256', hashlib.sha256(archive.read_bytes()).hexdigest()), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                importer.main()
            for group, expected in [('website', {'/normal', '/attack'}), ('api', {'/api/normal', '/api/attack'})]:
                path = out / group / 'independent-http.jsonl'; rows = [json.loads(s) for s in path.read_text().splitlines()]
                counts = json.loads((out / group / 'manifest.json').read_text())['counts']
                self.assertEqual({x['url'] for x in rows}, expected)
                self.assertEqual(counts['conflicting_label_request'], 1)
                self.assertEqual(counts['development_request_overlap'], 1)
                for secret in ('private-ip', 'secret-token', 'secret-cookie'): self.assertNotIn(secret, path.read_text())

    def test_compressed_body_is_not_inspected(self):
        record = {'request': {'method': 'POST', 'url': 'http://site.test/api/x', 'body': 'secret',
                              'headers': {'Content-Type': 'text/plain', 'Content-Encoding': 'gzip'}}}
        self.assertEqual(importer.website_request(record)['body'], '')


if __name__ == '__main__': unittest.main()
