"""Normalize a pinned API challenge dataset for offline feature scoring."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess

REVISION = '9494785a35dfa447bedddd80c0bb3fff3f0f464a'
ARCHIVE_SHA256 = '29af96d8f701370aa12b3ca770ed23bb0963d76fe2506aa642a8f50350aa32f9'
SOURCE = 'https://github.com/ArielCyber/Cisco_Ariel_Uni_API_security_challenge'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', required=True, type=Path)
    p.add_argument('--out-dir', required=True, type=Path)
    args = p.parse_args()
    revision = subprocess.check_output(['git', '-C', str(args.repo), 'rev-parse', 'HEAD'], text=True).strip()
    archive = args.repo / 'Datasets/dataset_1_train.7z'
    if revision != REVISION or hashlib.sha256(archive.read_bytes()).hexdigest() != ARCHIVE_SHA256:
        raise ValueError('Unexpected API dataset revision or archive checksum')
    raw = subprocess.check_output(['bsdtar', '-xOf', str(archive), 'dataset_1_train.json'])
    records = json.loads(raw)
    rows, counts = [], Counter()
    for item in records:
        try:
            req = item['request']
            method, url, body, headers = req['method'], req['url'], req['body'], req['headers']
            if not all(isinstance(x, str) for x in (method, url, body)) or not isinstance(headers, dict):
                raise ValueError('Invalid request fields')
            selected = {str(k).lower(): v for k, v in headers.items() if str(k).lower() in
                        ('user-agent', 'content-type', 'accept') and isinstance(v, str)}
            category = req.get('Attack_Tag', 'Benign')
            if not isinstance(category, str) or not category: raise ValueError('Invalid label')
            label = 'benign' if category == 'Benign' else 'malicious'
            rows.append({'method': method, 'url': url, 'body': body, 'headers': selected,
                         'label': label, 'category': category})
            counts[label] += 1
        except (KeyError, TypeError, ValueError):
            counts['invalid'] += 1
    if not rows: raise ValueError('No valid API requests')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'archive_sha256': ARCHIVE_SHA256,
                'dataset_kind': 'api_dataset', 'license': 'No repository license identified; do not redistribute',
                'counts': dict(counts), 'note': 'API challenge dataset with source labels; responses and sensitive headers excluded',
                'files': [{'name': out.name, 'sha256': hashlib.sha256(out.read_bytes()).hexdigest()}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
