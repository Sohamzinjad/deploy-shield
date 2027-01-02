"""Test API corpus normalization, overlap handling and sensitive-field removal."""
import contextlib
import hashlib
import io
import json
from pathlib import Path
import sys
import tarfile
import tempfile
import unittest
from unittest.mock import patch
import pandas as pd
import normalize_independent_api as importer


class IndependentAPITests(unittest.TestCase):
    def test_filters_sensitive_fields_overlaps_and_conflicting_labels(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); dirs = []
            for i in range(4):
                folder = root / f'prior{i}'; folder.mkdir(); dirs.append(folder)
                source = folder / 'independent-http.jsonl'
                source.write_text(json.dumps({'method': 'GET', 'url': '/prior' if i == 0 else f'/past/{i}', 'body': '', 'headers': {}}) + '\n')
                (folder / 'manifest.json').write_text(json.dumps({'files': [{'name': source.name, 'sha256': hashlib.sha256(source.read_bytes()).hexdigest()}]}))
            def row(path, label, family=None, method='GET', body='', encoding=None):
                headers = {'user-agent': 'test', 'authorization': 'secret-token', 'cookie': 'secret-cookie'}
                if encoding: headers['content-encoding'] = encoding
                return {'http_method': method, 'url_path_raw': path, 'url_query': '', 'headers': json.dumps(headers),
                        'request_body': body, 'app': 'vampi', 'label': label, 'attack_family': family, 'src_ip': 'private-ip'}
            records = [row('/normal', 'benign'), row('/attack', 'attack', 'sqli'), row('/attack', 'attack', 'sqli'),
                       row('/conflict', 'benign'), row('/conflict', 'attack', 'sqli'), row('/prior', 'attack', 'sqli'),
                       row('/unsupported', 'attack', 'scan', method='TRACE'), row('/compressed', 'attack', 'sqli', body='secret-body', encoding='gzip')]
            parquet = io.BytesIO(); pd.DataFrame(records).to_parquet(parquet, index=False); data = parquet.getvalue()
            archive = root / 'input.tar.gz'
            with tarfile.open(archive, 'w:gz') as tar:
                member = tarfile.TarInfo(importer.MEMBER); member.size = len(data); tar.addfile(member, io.BytesIO(data))
            out = root / 'out'; argv = ['normalize_independent_api.py', '--source', str(archive), '--out-dir', str(out)]
            for folder in dirs: argv.extend(['--exclude-source-dir', str(folder)])
            with patch.object(importer, 'SHA256', hashlib.sha256(archive.read_bytes()).hexdigest()), patch.object(sys, 'argv', argv), contextlib.redirect_stdout(io.StringIO()):
                importer.main()
            result = [json.loads(line) for line in (out / 'independent-http.jsonl').read_text().splitlines()]
            counts = json.loads((out / 'manifest.json').read_text())['counts']
            self.assertEqual({r['url'] for r in result}, {'/normal', '/attack', '/compressed'})
            self.assertEqual(counts['development_request_overlap'], 1)
            self.assertEqual(counts['conflicting_label_request'], 1)
            self.assertEqual(counts['invalid_or_unsupported'], 1)
            self.assertEqual(counts['body_not_inspected'], 1)
            serialized = (out / 'independent-http.jsonl').read_text()
            for secret in ('secret-token', 'secret-cookie', 'private-ip', 'secret-body'):
                self.assertNotIn(secret, serialized)


if __name__ == '__main__': unittest.main()
