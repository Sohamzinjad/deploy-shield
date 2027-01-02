"""Normalize a pinned API endpoint-string dataset for offline paired scoring."""
import argparse
from collections import Counter
import csv
import hashlib
import json
import os
from pathlib import Path
import pandas as pd
from evaluate_external import request_key, target
from normalize_microdata import values
from payload_overlap import payload_key, training_payload_keys

SOURCE = 'https://github.com/mouna23/API-attack-detection-with-AI'
REVISION = '9c7d58c6aa81bec55fff9fe5c117068d67404639'
SHA256 = 'f0ad6be345d9c06581f2d17594de5c433e7668257e8178c62bb8459e5035c8d0'


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--exclude-source-dir', type=Path, action='append', required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if digest(args.source) != SHA256: raise ValueError('Unexpected source checksum')
    if len(args.exclude_source_dir) < 5: p.error('At least five development sources required')
    prior_values, prior_requests, manifests = set(), set(), []
    for directory in args.exclude_source_dir:
        mf = directory / 'manifest.json'; source = json.loads(mf.read_text()); manifests.append(digest(mf))
        for item in source['files']:
            path = directory / item['name']
            if digest(path) != item['sha256']: raise ValueError('Invalid prior source')
            if path.name == 'independent-http.jsonl':
                records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            elif path.suffix == '.json':
                records = [{**r, 'body': r.get('data') or ''} for r in json.loads(path.read_text())]
            else: raise ValueError('Unsupported prior source format')
            prior_requests.update(request_key(r['method'].upper(), target(r['url']), r['body']) for r in records)
            prior_values.update(r['payload_key'] for r in records if r.get('payload_key'))
            prior_values.update(training_payload_keys(pd.DataFrame(records)))
    if len(set(manifests)) != len(manifests): raise ValueError('Prior sources must be distinct')
    counts, rows, seen = Counter(), [], set()
    with args.source.open(encoding='utf-8', newline='') as f:
        for r in csv.DictReader(f):
            if r['label'] not in ('benign', 'sql_injection'):
                counts['excluded_other_class'] += 1; continue
            url = r['text']
            if not url.startswith('/') or len(url) > 8192 or '\n' in url or '\r' in url:
                counts['invalid_target'] += 1; continue
            req = {'method': 'GET', 'url': url, 'body': '', 'headers': {}}
            if request_key('GET', target(url), '') in prior_requests:
                counts['development_request_overlap'] += 1; continue
            if any(payload_key(v) in prior_values for v in values(req)):
                counts['development_payload_overlap'] += 1; continue
            if url in seen: counts['duplicate_target'] += 1; continue
            seen.add(url)
            label = 'benign' if r['label'] == 'benign' else 'malicious'
            rows.append({**req, 'label': label, 'category': r['label']}); counts[label] += 1
    if not rows: raise ValueError('No inputs survived')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'source_sha256': SHA256,
                'license': 'not stated in repository metadata; review source terms before reuse',
                'dataset_kind': 'api_dataset', 'counts': dict(counts),
                'excluded_development_manifest_sha256': manifests,
                'note': 'API-oriented generated or collected endpoint strings; GET is assumed, no bodies or headers. Labels are source claims; excluded XSS class. Unknown upstream overlap.',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
