"""Normalize a pinned, synthetic WAF-fingerprinting payload source for offline scoring."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import quote

import pandas as pd
from payload_overlap import payload_key, training_payload_keys

REVISION = 'ca413b4b7de741867632c3dadd4f112ec2750b4d'
SHA256 = '4ae2c054e2c3ac05cd63745a809bec645095c28a47c26d16d879acc4df770c05'
SOURCE = f'https://huggingface.co/datasets/darkknight25/WAF_DETECTION_DATASET/resolve/{REVISION}/WAF_DETECTION_DATASET.jsonl'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--exclude-source-dir', type=Path, action='append', required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if digest(args.source) != SHA256: raise ValueError('Unexpected source checksum')
    if len(args.exclude_source_dir) < 4: p.error('At least four development sources must be excluded')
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
    rows, seen, counts = [], set(), Counter()
    for line in args.source.read_text().splitlines():
        try:
            entry = json.loads(line)
            value = entry['payload']
            if not isinstance(value, str) or not value or len(value) > 4096: raise ValueError('Invalid payload')
            key = payload_key(value)
            if not key: raise ValueError('Empty payload')
            if key in excluded:
                counts['development_payload_overlap'] += 1
                continue
            if key in seen:
                counts['duplicate_payload'] += 1
                continue
            seen.add(key)
            rows.append({'method': 'GET', 'url': '/search?q=' + quote(value, safe=''), 'body': '',
                         'headers': {'accept': 'text/html'}, 'label': 'malicious', 'category': 'source_attack', 'payload_key': key})
            counts['malicious'] += 1
        except (KeyError, TypeError, ValueError):
            counts['invalid'] += 1
    if not rows: raise ValueError('No valid payloads')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'source_sha256': SHA256,
                'license': 'MIT as stated by source; review constituent terms',
                'excluded_development_manifest_sha256': manifests, 'counts': dict(counts),
                'note': 'Source-labeled payloads wrapped as synthetic GET queries; labels and family independence unverified',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
