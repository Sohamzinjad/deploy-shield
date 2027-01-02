"""Normalize a pinned external labeled raw-request train-designated split for offline scoring."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import pandas as pd
from normalize_attack_benchmark import parse_request
from normalize_microdata import values
from payload_overlap import payload_key, training_payload_keys

SOURCE = 'https://huggingface.co/datasets/vyykaaa/dataset-web-attack'
REVISION = 'd13754ff3408c64aa0e2d73e6fabbcac4f335ddc'
SHA256 = '1ad38735b843a3f795f40be84b9f7aa7ff2116d9f64c4f07a7e18d17509df964'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--exclude-source-dir', type=Path, action='append', required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if digest(args.source) != SHA256: raise ValueError('Unexpected test source checksum')
    if len(args.exclude_source_dir) < 4: p.error('At least four development sources are required')
    excluded_values, excluded_requests, manifests = set(), set(), []
    for directory in args.exclude_source_dir:
        mf = directory / 'manifest.json'
        source = json.loads(mf.read_text())
        manifests.append(digest(mf))
        for item in source['files']:
            path = directory / item['name']
            if path.name != 'independent-http.jsonl' or digest(path) != item['sha256']:
                raise ValueError('Invalid development source')
            rows = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            excluded_requests.update((r['method'], r['url'], r['body']) for r in rows)
            excluded_values.update(r['payload_key'] for r in rows if r.get('payload_key'))
            excluded_values.update(training_payload_keys(pd.DataFrame(rows)))
    if len(set(manifests)) != len(manifests): raise ValueError('Development sources must be distinct')
    counts, entries, labels = Counter(), {}, defaultdict(set)
    data = pd.read_parquet(args.source, columns=['raw_request', 'label', 'attack_type'])
    for item in data.itertuples(index=False):
        try:
            if item.label not in ('normal', 'anomalous') or not isinstance(item.raw_request, str):
                counts['invalid_label'] += 1; continue
            if hashlib.sha256(item.raw_request.encode('utf-8')).digest()[0] >= 16:
                counts['not_sampled'] += 1; continue
            request = parse_request(item.raw_request)
            key = (request['method'], request['url'], request['body'])
            if key in excluded_requests:
                counts['development_request_overlap'] += 1; continue
            if any(payload_key(v) in excluded_values for v in values(request)):
                counts['development_payload_overlap'] += 1; continue
            label = 'benign' if item.label == 'normal' else 'malicious'
            category = str(item.attack_type) if isinstance(item.attack_type, str) else 'unspecified'
            labels[key].add(label)
            if key in entries: counts['duplicate_request'] += 1
            else: entries[key] = {**request, 'label': label, 'category': category}
        except (ValueError, TypeError):
            counts['parse_error'] += 1
    rows = []
    for key, row in entries.items():
        if len(labels[key]) != 1:
            counts['conflicting_label_request'] += 1; continue
        rows.append(row); counts[row['label']] += 1
    if not rows: raise ValueError('No requests survived normalization')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'source_sha256': SHA256,
                'license': 'not stated; review constituent terms before redistribution',
                'counts': dict(counts), 'excluded_development_manifest_sha256': manifests,
                'note': 'Train-designated split scored only; request SHA-256 first byte <16; unverified labels and semantic-family independence; method/url/body deduplication',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
