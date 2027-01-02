"""Normalize a pinned independently collected API testbed corpus for offline scoring."""
import argparse
from collections import Counter, defaultdict
import hashlib
import io
import json
import os
from pathlib import Path
import tarfile
import pandas as pd
from evaluate_external import request_key, target
from additional_indicators import MAX_BODY_BYTES, TEXT_TYPE
from normalize_microdata import values
from payload_overlap import payload_key, training_payload_keys

SOURCE = 'https://github.com/aziz-abibulaiev/web-attack-detector/releases/tag/v1.0.0'
SHA256 = '9126e43da413bee16cb543a8d0b9187819d312303f83c83e57d8bda3b1ecfd86'
MEMBER = 'data/corpus/labelled/testbed.parquet'
METHODS = {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'}


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--exclude-source-dir', type=Path, action='append', required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if digest(args.source) != SHA256: raise ValueError('Unexpected API corpus checksum')
    if len(args.exclude_source_dir) < 4: p.error('At least four development sources required')
    prior_values, prior_requests, manifests = set(), set(), []
    for directory in args.exclude_source_dir:
        mf = directory / 'manifest.json'; source = json.loads(mf.read_text()); manifests.append(digest(mf))
        for item in source['files']:
            path = directory / item['name']
            if path.name != 'independent-http.jsonl' or digest(path) != item['sha256']: raise ValueError('Invalid prior source')
            records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            prior_requests.update(request_key(r['method'].upper(), target(r['url']), r['body']) for r in records)
            prior_values.update(r['payload_key'] for r in records if r.get('payload_key'))
            prior_values.update(training_payload_keys(pd.DataFrame(records)))
    if len(set(manifests)) != len(manifests): raise ValueError('Prior sources must be distinct')
    with tarfile.open(args.source, 'r:gz') as archive:
        info = archive.getmember(MEMBER)
        if not info.isfile() or info.size > 10000000: raise ValueError('Invalid archive member')
        with archive.extractfile(info) as f:
            frame = pd.read_parquet(io.BytesIO(f.read()), columns=['http_method', 'url_path_raw', 'url_query', 'headers', 'request_body', 'app', 'label', 'attack_family'])
    counts, entries, labels, categories = Counter(), {}, defaultdict(set), defaultdict(set)
    for row in frame.itertuples(index=False):
        try:
            method, path, query, raw_headers, body, app, label, category = row
            if not all(isinstance(v, str) for v in (method, path, query, raw_headers, body, app, label)):
                raise ValueError('Invalid field type')
            method = method.upper()
            if method not in METHODS or not path.startswith('/') or '?' in path or query.startswith('?') or app not in ('crapi', 'vampi'):
                raise ValueError('Invalid method, URL or application')
            if label not in ('benign', 'attack'): raise ValueError('Invalid source label')
            url = target(path + ('?' + query if query else ''))
            if len(url) > 8192: raise ValueError('Target too long')
            h = json.loads(raw_headers)
            if not isinstance(h, dict): raise ValueError('Invalid headers')
            normalized = {str(k).lower(): v for k, v in h.items() if isinstance(v, str)}
            selected = {k: normalized[k][:4096] for k in ('user-agent', 'accept', 'content-type') if k in normalized}
            ctype = normalized.get('content-type', '').lower()
            content_encoding = normalized.get('content-encoding', 'identity').strip().lower()
            prefix = body.encode('utf-8')[:MAX_BODY_BYTES]
            body = prefix.decode('utf-8', errors='replace')
            unlabeled = not ctype and '\x00' not in body and body.encode('utf-8') == prefix
            if content_encoding != 'identity' or (not unlabeled and not TEXT_TYPE.match(ctype)):
                if body: counts['body_not_inspected'] += 1
                body = ''
            req = {'method': method, 'url': url, 'body': body, 'headers': selected}
            if request_key(method, url, body) in prior_requests:
                counts['development_request_overlap'] += 1; continue
            if any(payload_key(v) in prior_values for v in values(req)):
                counts['development_payload_overlap'] += 1; continue
            label = 'benign' if label == 'benign' else 'malicious'
            category = 'benign' if label == 'benign' else (category if isinstance(category, str) and category else 'unknown_attack')
            key = (method, url, body, tuple(sorted(selected.items())))
            labels[key].add(label); categories[key].add(category)
            if key in entries: counts['duplicate_inspected_request'] += 1
            else: entries[key] = {**req, 'label': label, 'category': category}
        except (ValueError, TypeError, UnicodeError, json.JSONDecodeError): counts['invalid_or_unsupported'] += 1
    rows = []
    for key, row in entries.items():
        if len(labels[key]) != 1: counts['conflicting_label_request'] += 1; continue
        if len(categories[key]) != 1: row['category'] = 'ambiguous_attack'
        rows.append(row); counts[row['label']] += 1; counts['category_' + row['category']] += 1
    if not rows: raise ValueError('No requests survived normalization')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'source_sha256': SHA256, 'license': 'Repository code MIT; review testbed data terms before redistribution',
                'dataset_kind': 'api_dataset', 'counts': dict(counts), 'excluded_development_manifest_sha256': manifests,
                'note': 'Separately collected crAPI/VAmPI lab traffic, campaign-derived labels; request-field deduplication; only gateway-selected fields retained. Family overlap and production representativeness unverified.',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
