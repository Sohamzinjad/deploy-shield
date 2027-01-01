"""Normalize a pinned XSS payload corpus for offline paired scoring."""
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

REVISION = '17241cafedba2833d8206934c06fcaa0184289e5'
SHA256 = 'e2066cf19015c5169330487bd86f0803042b3fe0da287ac39798852d52fab5cb'
SOURCE = 'https://github.com/fmereani/Cross-Site-Scripting-XSS'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', type=Path, required=True)
    p.add_argument('--exclude-source-dir', type=Path, action='append', required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if len(args.exclude_source_dir) < 4: p.error('At least four development sources must be excluded')
    revision = subprocess.check_output(['git', '-C', str(args.repo), 'rev-parse', 'HEAD'], text=True).strip()
    path = args.repo / 'XSSDataSets/Payloads.csv'
    if revision != REVISION or digest(path) != SHA256: raise ValueError('Unexpected XSS source revision or checksum')
    excluded, manifests = set(), []
    for directory in args.exclude_source_dir:
        mf = directory / 'manifest.json'
        source = json.loads(mf.read_text())
        manifests.append(digest(mf))
        for item in source['files']:
            source_path = directory / item['name']
            if source_path.name != 'independent-http.jsonl' or digest(source_path) != item['sha256']:
                raise ValueError('Unexpected development source or checksum')
            data = [json.loads(line) for line in source_path.read_text().splitlines() if line.strip()]
            excluded.update(r['payload_key'] for r in data if r.get('payload_key'))
            excluded.update(training_payload_keys(pd.DataFrame(data)))
    if len(set(manifests)) != len(manifests): raise ValueError('Development sources must be distinct')
    data = pd.read_csv(path, encoding='utf-8', encoding_errors='replace', dtype=str, keep_default_na=False)
    if set(data.columns) != {'Payloads', 'Class'}: raise ValueError('Unexpected source schema')
    counts, entries, labels = Counter(), {}, defaultdict(set)
    for row in data.itertuples(index=False):
        value, category = row.Payloads, row.Class
        if category not in ('Benign', 'Malicious') or not value or '\ufffd' in value or len(value) > 4096:
            counts['invalid_or_too_long'] += 1
            continue
        key = payload_key(value)
        if not key: counts['empty'] += 1; continue
        if int(key[:2], 16) >= 64:
            counts['not_sampled'] += 1
            continue
        if key in excluded:
            counts['development_payload_overlap'] += 1
            continue
        label = 'benign' if category == 'Benign' else 'malicious'
        labels[key].add(label)
        if key in entries: counts['duplicate_payload'] += 1
        else: entries[key] = (value, label)
    rows = []
    for key, (value, label) in entries.items():
        if len(labels[key]) != 1:
            counts['conflicting_labels'] += 1
            continue
        rows.append({'method': 'GET', 'url': '/search?q=' + quote(value, safe=''), 'body': '',
                     'headers': {'accept': 'text/html'}, 'label': label, 'category': 'xss' if label == 'malicious' else 'benign',
                     'payload_key': key})
        counts[label] += 1
    if not rows: raise ValueError('No usable source values')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'source_sha256': SHA256,
                'license': 'MIT repository; review constituent source terms',
                'sample': 'normalized payload SHA-256 first byte < 64; deduplicated with label conflicts excluded',
                'excluded_development_manifest_sha256': manifests, 'counts': dict(counts),
                'note': 'Source-labeled values wrapped as synthetic GET queries; family independence unverified',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
