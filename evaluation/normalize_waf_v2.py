"""Normalize a pinned, provenance-limited WAF dataset sample for offline scoring."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path

import pandas as pd
from normalize_wamm import values
from payload_overlap import payload_key, training_payload_keys

REVISION = 'b035dc17f875f1f732c10654709abed66a4e9742'
SHA256 = '8a9fb198761f9646cf346e465387a5da1ec26fe1057c69879e265f2b1980095b'
SOURCE = f'https://huggingface.co/datasets/puyang2025/waf_data_v2/resolve/{REVISION}/heldout.parquet'
ALLOWED_HEADERS = {'user-agent', 'accept', 'content-type', 'content-encoding'}


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as f:
        while chunk := f.read(1024 * 1024): h.update(chunk)
    return h.hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--exclude-source-dir', type=Path, action='append', required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if digest(args.source) != SHA256: raise ValueError('Unexpected WAF source checksum')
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
    data = pd.read_parquet(args.source, columns=['method', 'url', 'body', 'headers', 'label'])
    counts, records, labels = Counter(), {}, defaultdict(set)
    for row in data.itertuples(index=False):
        try:
            if not all(isinstance(v, str) for v in (row.method, row.url, row.body, row.headers, row.label)):
                raise ValueError('Invalid row')
            if row.label not in ('normal', 'anomalous'): raise ValueError('Unknown label')
            sample_key = hashlib.sha256(json.dumps([row.method, row.url, row.body, row.headers], ensure_ascii=True).encode()).digest()
            if sample_key[0] >= 32:
                counts['not_sampled'] += 1
                continue
            headers = {}
            for line in row.headers.replace('\r\n', '\n').splitlines():
                if ':' not in line: continue
                name, value = line.split(':', 1)
                name = name.strip().lower()
                if name in ALLOWED_HEADERS:
                    headers[name] = headers[name] + ', ' + value.strip() if name in headers else value.strip()
            request = {'method': row.method, 'url': row.url, 'body': row.body, 'headers': headers,
                       'label': 'benign' if row.label == 'normal' else 'malicious', 'category': row.label}
            if any(payload_key(v) in excluded for v in values(request)):
                counts['development_payload_overlap'] += 1
                continue
            key = hashlib.sha256(json.dumps([request['method'], request['url'], headers, request['body']], sort_keys=True).encode()).hexdigest()
            labels[key].add(request['label'])
            if key in records: counts['duplicate_request'] += 1
            else: records[key] = request
        except (ValueError, TypeError, UnicodeError):
            counts['invalid'] += 1
    rows = []
    for key, request in records.items():
        if len(labels[key]) != 1:
            counts['conflicting_labels'] += 1
            continue
        rows.append(request)
        counts[request['label']] += 1
    if not rows: raise ValueError('No usable WAF requests')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'source_sha256': SHA256, 'dataset_kind': 'mixed_http',
                'license': 'MIT as stated by source; review underlying data terms',
                'sample': 'SHA-256 of original request first byte < 32; deduplicated after normalization',
                'excluded_development_manifest_sha256': manifests, 'counts': dict(counts),
                'note': 'Publisher provenance is underspecified; exact checks do not prove family independence',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
