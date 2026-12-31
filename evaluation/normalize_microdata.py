"""Normalize a deterministic sample of pinned synthetic HTTP requests for offline evaluation."""
import argparse
import base64
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit

import pandas as pd
from normalize_attack_benchmark import parse_request
from payload_overlap import json_strings, payload_key, training_payload_keys

REVISION = '6428f0c213737478aee09300c9566741dc6ec13a'
SHA256 = '59d5f6060279d6edefd5cb94eee8f9ea99d5d476916a8afa17f565b1b6b19937'
SOURCE = f'https://huggingface.co/datasets/neuroX3/MicroData/resolve/{REVISION}/data/test/test-00000.parquet'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def values(request):
    url, body = request['url'], request['body']
    out = [v for _, v in parse_qsl(urlsplit(url).query, keep_blank_values=True)]
    if body: out.append(body)
    try: out.extend(json_strings(json.loads(body)))
    except (ValueError, TypeError): out.extend(v for _, v in parse_qsl(body, keep_blank_values=True))
    return [v for v in out if len(v.strip()) >= 8]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--exclude-source-dir', action='append', type=Path, required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if digest(args.source) != SHA256: raise ValueError('Unexpected source checksum')
    if len(args.exclude_source_dir) < 3: p.error('At least three development sources must be excluded')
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
    df = pd.read_parquet(args.source, columns=['raw_bytes_b64', 'label', 'family', 'source'])
    counts, rows, seen = Counter(), [], set()
    for item in df.itertuples(index=False):
        if item.source != 'synthetic':
            counts['other_source'] += 1
            continue
        try:
            raw = base64.b64decode(item.raw_bytes_b64, validate=True)
            key = hashlib.sha256(raw).digest()
            if key[0] >= 32:
                counts['not_sampled'] += 1
                continue
            if key in seen:
                counts['duplicate_raw'] += 1
                continue
            seen.add(key)
            if item.label not in (0, 1): raise ValueError('Invalid label')
            request = parse_request(raw.decode('utf-8'))
            if any(payload_key(v) in excluded for v in values(request)):
                counts['development_payload_overlap'] += 1
                continue
            request['label'] = 'benign' if item.label == 0 else 'malicious'
            request['category'] = str(item.family)
            rows.append(request)
            counts[request['label']] += 1
        except (ValueError, TypeError, UnicodeDecodeError):
            counts['invalid'] += 1
    if not rows: raise ValueError('No valid source requests')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'source_sha256': SHA256,
                'sample': 'source=synthetic, SHA-256 of raw request first byte < 32, deduplicated',
                'license': 'Review source and constituent licenses; do not redistribute',
                'excluded_development_manifest_sha256': manifests, 'counts': dict(counts),
                'note': 'Synthetic labeled requests; exact value exclusion does not prove family independence',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
