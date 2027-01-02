"""Normalize a pinned, provenance-uncertain HTTP dataset for offline scoring."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import pandas as pd
from evaluate_external import request_key, target
from normalize_causalis_capture import website_request
from normalize_microdata import values
from payload_overlap import payload_key, training_payload_keys

SOURCE = 'https://huggingface.co/datasets/puyang2025/waf_data_v2'
REVISION = 'b035dc17f875f1f732c10654709abed66a4e9742'
SHA256 = '5ca60150e6ee9f5140d2d86e70f183123c10eb55966b915a7817b78a84073a33'


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--exclude-source-dir', type=Path, action='append', required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if digest(args.source) != SHA256: raise ValueError('Unexpected source checksum')
    if len(args.exclude_source_dir) < 6: p.error('At least six development sources required')
    previous, prior_requests, manifests = set(), set(), []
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
            previous.update(r['payload_key'] for r in records if r.get('payload_key'))
            previous.update(training_payload_keys(pd.DataFrame(records)))
    if len(set(manifests)) != len(manifests): raise ValueError('Prior sources must be distinct')
    df = pd.read_parquet(args.source).fillna('')
    counts, candidates, labels = Counter(), {}, defaultdict(set)
    for raw in df.to_dict('records'):
        try:
            if raw['label'] not in ('normal', 'anomalous'): raise ValueError('label')
            headers = {}
            for line in str(raw['headers']).splitlines():
                name, sep, val = line.partition(':')
                if sep and name.strip().lower() in ('user-agent', 'accept', 'content-type', 'content-encoding'):
                    headers[name.strip().lower()] = val.strip()
            req = website_request({'request': {'method': raw['method'], 'url': raw['url'], 'body': raw['body'], 'headers': headers}})
            if not req['url'].startswith('/') or len(req['url']) > 8192: raise ValueError('target')
            key = (req['method'], req['url'], req['body'], tuple(sorted(req['headers'].items())))
            label = 'benign' if raw['label'] == 'normal' else 'malicious'
            labels[key].add(label)
            candidates[key] = req
        except (ValueError, TypeError, KeyError): counts['invalid'] += 1
    buckets = defaultdict(list)
    for key, req in candidates.items():
        if len(labels[key]) != 1: counts['conflicting_label'] += 1; continue
        label = next(iter(labels[key]))
        api = '/api/' in req['url'].split('?', 1)[0].lower()
        hashed = hashlib.sha256(json.dumps(key, ensure_ascii=True).encode()).hexdigest()
        buckets[(api, label)].append((hashed, req))
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    for group in ('website', 'api'):
        rows, group_counts = [], Counter()
        for label in ('benign', 'malicious'):
            for _, req in sorted(buckets[(group == 'api', label)], key=lambda r:r[0]):
                if len([x for x in rows if x['label'] == label]) >= (2000 if group == 'website' else 1000): break
                if request_key(req['method'], req['url'], req['body']) in prior_requests:
                    group_counts['development_request_overlap'] += 1; continue
                if any(payload_key(v) in previous for v in values(req)):
                    group_counts['development_payload_overlap'] += 1; continue
                rows.append({**req, 'label': label, 'category': 'source_' + label}); group_counts[label] += 1
        if not rows: continue
        directory = args.out_dir / group; directory.mkdir(mode=0o700)
        out = directory / 'independent-http.jsonl'; fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'w') as f:
            for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
        manifest = {'source': SOURCE, 'revision': REVISION, 'source_sha256': SHA256, 'license': 'MIT per dataset card',
                    'dataset_kind': 'api_dataset' if group == 'api' else 'mixed_http',
                    'sampling': 'unique requests sorted by SHA-256; up to 2000 per website label or 1000 per API label; API is path substring /api/',
                    'counts': dict(group_counts), 'global_counts': dict(counts), 'excluded_development_manifest_sha256': manifests,
                    'note': 'Publisher gives no upstream provenance; source and labels are not independently verified. No claim of family independence.',
                    'files': [{'name': out.name, 'sha256': digest(out)}]}
        fd = os.open(directory / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
        print(group, dict(group_counts))


if __name__ == '__main__': main()
