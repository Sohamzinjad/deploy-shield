"""Normalize pinned MGM payloads for offline scoring, excluding known development values."""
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

REVISION = 'eb606fd212c7a00edb95666e150c0044a217aa44'
SOURCE = 'https://github.com/openappsec/mgm-web-attack-payloads'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', required=True, type=Path)
    p.add_argument('--exclude-source-dir', action='append', required=True, type=Path)
    p.add_argument('--out-dir', required=True, type=Path)
    args = p.parse_args()
    if len(args.exclude_source_dir) < 3: p.error('At least three development sources must be excluded')
    revision = subprocess.check_output(['git', '-C', str(args.repo), 'rev-parse', 'HEAD'], text=True).strip()
    if revision != REVISION or subprocess.check_output(['git', '-C', str(args.repo), 'status', '--porcelain'], text=True).strip():
        raise ValueError('Expected a clean pinned MGM checkout')
    excluded, manifests = set(), []
    for directory in args.exclude_source_dir:
        manifest = directory / 'manifest.json'
        data = json.loads(manifest.read_text())
        manifests.append(digest(manifest))
        for item in data['files']:
            path = directory / item['name']
            if path.name != item['name'] or digest(path) != item['sha256']:
                raise ValueError('Development source checksum mismatch')
            if path.name != 'independent-http.jsonl': raise ValueError('Expected normalized HTTP development source')
            rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            excluded.update(r['payload_key'] for r in rows if r.get('payload_key'))
            excluded.update(training_payload_keys(pd.DataFrame(rows)))
    if len(set(manifests)) != len(manifests): raise ValueError('Development sources must be distinct')
    counts, entries, labels = Counter(), [], defaultdict(set)
    for path in sorted((args.repo / 'nuclei/payloads').glob('*/*.txt')):
        if path.name not in ('true-positives.txt', 'false-positives.txt'): continue
        label = 'malicious' if path.name.startswith('true-') else 'benign'
        for value in path.read_text(errors='strict').splitlines():
            if not value or len(value) > 4096:
                counts['empty_or_too_long'] += 1
                continue
            key = payload_key(value)
            if not key: continue
            if key in excluded:
                counts['development_payload_overlap'] += 1
                continue
            entries.append((key, value, label, path.parent.name))
            labels[key].add(label)
    rows, seen = [], set()
    for key, value, label, category in entries:
        if len(labels[key]) != 1:
            counts['conflicting_source_labels'] += 1
            continue
        if key in seen:
            counts['duplicate_payload'] += 1
            continue
        seen.add(key)
        rows.append({'method': 'GET', 'url': '/search?q=' + quote(value, safe=''), 'body': '',
                     'headers': {'accept': 'text/html'}, 'label': label, 'category': category, 'payload_key': key})
        counts[label] += 1
    if not rows: raise ValueError('No usable payloads')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'license': 'Mixed constituent licenses; do not redistribute without review',
                'excluded_development_manifest_sha256': manifests, 'counts': dict(counts),
                'note': 'Synthetic GET values. Known shared sources remain; exact exclusions do not establish family independence.',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
