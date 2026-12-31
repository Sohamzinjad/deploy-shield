"""Wrap pinned source parameter values as synthetic GET requests, not replay traffic."""
import argparse
import hashlib
import json
import os
from collections import Counter
from pathlib import Path
from urllib.parse import quote
import pandas as pd
from fetch_http_params import EXPECTED_SHA256, REVISION, URL
from payload_overlap import payload_key


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if hashlib.sha256(args.source.read_bytes()).hexdigest() != EXPECTED_SHA256:
        raise ValueError('Unexpected source checksum')
    df = pd.read_csv(args.source, dtype=str, keep_default_na=False)
    counts = Counter()
    rows = []
    for record in df.itertuples(index=False):
        if (record.label not in ('norm', 'anom') or record.attack_type not in ('norm', 'sqli', 'xss', 'cmdi', 'path-traversal') or
            (record.label == 'norm') != (record.attack_type == 'norm')):
            counts['invalid'] += 1
            continue
        key = payload_key(record.payload)
        if not key:
            counts['invalid'] += 1
            continue
        label = 'benign' if record.label == 'norm' else 'malicious'
        rows.append({'method': 'GET', 'url': '/search?q=' + quote(record.payload, safe=''), 'body': '',
                     'headers': {'accept': 'text/html'}, 'label': label, 'category': record.attack_type,
                     'payload_key': key})
        counts[label] += 1
    if not rows: raise ValueError('No usable parameter values')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': URL, 'revision': REVISION, 'source_sha256': EXPECTED_SHA256,
                'license': 'MIT repository; check constituent source terms', 'normalization_counts': dict(counts),
                'note': 'Parameter values wrapped in synthetic GET requests; not captured traffic',
                'files': [{'name': out.name, 'sha256': hashlib.sha256(out.read_bytes()).hexdigest()}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
