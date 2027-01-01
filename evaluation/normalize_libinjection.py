"""Normalize pinned libinjection positive/negative samples for offline scoring."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import quote

import pandas as pd
from payload_overlap import payload_key, training_payload_keys

REVISION = '40946c5c6a0800a6d6c77d829635e66a6353a934'
SOURCE = 'https://github.com/libinjection/libinjection'


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        while chunk := f.read(1024 * 1024): h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', type=Path, required=True)
    p.add_argument('--exclude-source-dir', type=Path, action='append', required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if len(args.exclude_source_dir) < 4: p.error('At least four development sources must be excluded')
    revision = subprocess.check_output(['git', '-C', str(args.repo), 'rev-parse', 'HEAD'], text=True).strip()
    if revision != REVISION or subprocess.check_output(['git', '-C', str(args.repo), 'status', '--porcelain'], text=True).strip():
        raise ValueError('Expected clean pinned libinjection checkout')
    excluded, manifests = set(), []
    for directory in args.exclude_source_dir:
        mf = directory / 'manifest.json'
        source = json.loads(mf.read_text())
        manifests.append(digest(mf))
        for item in source['files']:
            path = directory / item['name']
            if path.name != 'independent-http.jsonl' or digest(path) != item['sha256']:
                raise ValueError('Unexpected development source or checksum')
            data = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            excluded.update(r['payload_key'] for r in data if r.get('payload_key'))
            excluded.update(training_payload_keys(pd.DataFrame(data)))
    if len(set(manifests)) != len(manifests): raise ValueError('Development sources must be distinct')
    paths = sorted((args.repo / 'data').glob('sqli-*.txt')) + sorted((args.repo / 'data').glob('xss*.txt')) + sorted((args.repo / 'data').glob('false_*.txt'))
    counts, entries, labels = Counter(), {}, defaultdict(set)
    for path in paths:
        label = 'benign' if path.name.startswith('false_') else 'malicious'
        category = 'benign' if label == 'benign' else ('sqli' if path.name.startswith('sqli-') else 'xss')
        with path.open('rb') as f:
            for line in f:
                try:
                    raw = line.rstrip(b'\r\n')
                    if not raw or len(raw) > 4096:
                        counts['empty_or_too_long'] += 1
                        continue
                    if hashlib.sha256(raw).digest()[0] >= 64:
                        counts['not_sampled'] += 1
                        continue
                    value = raw.decode('utf-8')
                    key = payload_key(value)
                    if not key: continue
                    if key in excluded:
                        counts['development_payload_overlap'] += 1
                        continue
                    labels[key].add(label)
                    if key in entries: counts['duplicate_payload'] += 1
                    else: entries[key] = (value, label, category)
                except UnicodeError:
                    counts['invalid_encoding'] += 1
    rows = []
    for key, (value, label, category) in entries.items():
        if len(labels[key]) != 1:
            counts['conflicting_labels'] += 1
            continue
        rows.append({'method': 'GET', 'url': '/search?q=' + quote(value, safe=''), 'body': '',
                     'headers': {'accept': 'text/html'}, 'label': label, 'category': category, 'payload_key': key})
        counts[label] += 1
    if not rows: raise ValueError('No usable source examples')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'license': 'BSD-3-Clause repository; review constituent terms',
                'sample': 'SHA-256 of source line first byte < 64; normalized payload deduplication',
                'excluded_development_manifest_sha256': manifests, 'counts': dict(counts),
                'note': 'Source-labeled regression values wrapped as synthetic GET queries; family overlap remains possible',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
