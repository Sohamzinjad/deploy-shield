"""Normalize a pinned API challenge dataset for offline feature scoring."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess

REVISION = '9494785a35dfa447bedddd80c0bb3fff3f0f464a'
ARCHIVE_SHA256 = 'c55265fdf2fe87752691d067da8df33a3cc8d044aec52fe4ef57f046f1a48b6b'
SOURCE = 'https://github.com/ArielCyber/Cisco_Ariel_Uni_API_security_challenge'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', required=True, type=Path)
    p.add_argument('--exclude-source-dir', required=True, type=Path)
    p.add_argument('--out-dir', required=True, type=Path)
    args = p.parse_args()
    revision = subprocess.check_output(['git', '-C', str(args.repo), 'rev-parse', 'HEAD'], text=True).strip()
    archive = args.repo / 'Datasets/dataset_2_train.7z'
    if revision != REVISION or hashlib.sha256(archive.read_bytes()).hexdigest() != ARCHIVE_SHA256:
        raise ValueError('Unexpected API dataset revision or archive checksum')
    prior_manifest = json.loads((args.exclude_source_dir / 'manifest.json').read_text())
    prior_file = args.exclude_source_dir / 'independent-http.jsonl'
    if not any(item['name'] == prior_file.name and item['sha256'] == hashlib.sha256(prior_file.read_bytes()).hexdigest() for item in prior_manifest['files']):
        raise ValueError('Invalid prior API source')
    prior = {(r['method'], r['url'], r['body']) for r in (json.loads(line) for line in prior_file.read_text().splitlines())}
    raw = subprocess.check_output(['bsdtar', '-xOf', str(archive), 'dataset_2_train.json'])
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
            if (method, url, body) in prior:
                counts['prior_api_exact_overlap'] += 1
                continue
            sample_key = json.dumps([method, url, body], ensure_ascii=True, separators=(',', ':')).encode()
            if hashlib.sha256(sample_key).digest()[0] >= 8:
                counts['not_sampled'] += 1
                continue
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
                'excluded_prior_manifest_sha256': hashlib.sha256((args.exclude_source_dir / 'manifest.json').read_bytes()).hexdigest(), 'dataset_kind': 'api_dataset', 'sampling': 'SHA-256 of method, URL, body first byte < 8', 'license': 'No repository license identified; do not redistribute',
                'counts': dict(counts), 'note': 'API challenge dataset 2 train sample with source labels; same publisher as earlier data, responses and sensitive headers excluded',
                'files': [{'name': out.name, 'sha256': hashlib.sha256(out.read_bytes()).hexdigest()}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
