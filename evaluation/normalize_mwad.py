"""Normalize the pinned MWAD URI-only lab data for offline paired scoring."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
from urllib.parse import urlsplit
import pandas as pd
from normalize_microdata import values
from payload_overlap import payload_key, training_payload_keys

SOURCE = 'https://github.com/paul12345-cyber/Multimodal-web-attack-Dataset'
REVISION = 'a7a19c525bfa94095120c7fa5731ccf33bf2022e'
SHA256 = 'cdcaa60587a707b16023471d500c99dd2efb82e4ccfa69ad7ae36e844809a743'


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--exclude-source-dir', type=Path, action='append', required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if digest(args.source) != SHA256: raise ValueError('Unexpected lab dataset checksum')
    if len(args.exclude_source_dir) < 4: p.error('At least four development sources required')
    excluded_values, excluded_requests, manifests = set(), set(), []
    for directory in args.exclude_source_dir:
        manifest_path = directory / 'manifest.json'; manifest = json.loads(manifest_path.read_text())
        manifests.append(digest(manifest_path))
        for item in manifest['files']:
            path = directory / item['name']
            if path.name != 'independent-http.jsonl' or digest(path) != item['sha256']: raise ValueError('Invalid development source')
            records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            excluded_requests.update((r['method'], r['url'], r['body']) for r in records)
            excluded_values.update(r['payload_key'] for r in records if r.get('payload_key'))
            excluded_values.update(training_payload_keys(pd.DataFrame(records)))
    if len(set(manifests)) != len(manifests): raise ValueError('Development sources must be distinct')
    counts, entries, labels = Counter(), {}, defaultdict(set)
    data = pd.read_csv(args.source)
    if list(data.columns) != ['URI', 'label']: raise ValueError('Unexpected source schema')
    for item in data.itertuples(index=False):
        try:
            if item.label not in (0, 1) or not isinstance(item.URI, str): raise ValueError('Invalid row')
            parsed = urlsplit('http://' + item.URI)
            if parsed.hostname != 'test.com': raise ValueError('Unexpected source host')
            url = (parsed.path or '/') + ('?' + parsed.query if parsed.query else '')
            request = {'method': 'GET', 'url': url, 'body': '', 'headers': {}}
            key = (request['method'], url, '')
            if key in excluded_requests: counts['development_request_overlap'] += 1; continue
            if any(payload_key(v) in excluded_values for v in values(request)):
                counts['development_payload_overlap'] += 1; continue
            label = 'benign' if item.label == 0 else 'malicious'
            labels[key].add(label)
            if key in entries: counts['duplicate_request'] += 1
            else: entries[key] = {**request, 'label': label, 'category': 'sqli' if label == 'malicious' else 'benign'}
        except (ValueError, TypeError): counts['invalid'] += 1
    rows = []
    for key, row in entries.items():
        if len(labels[key]) != 1: counts['conflicting_label_request'] += 1; continue
        rows.append(row); counts[row['label']] += 1
    if not rows: raise ValueError('No requests survived')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'source_sha256': SHA256,
                'license': 'MIT repository; review dataset and constituent terms',
                'counts': dict(counts), 'excluded_development_manifest_sha256': manifests,
                'note': 'Lab-generated URI-only data: assumed GET, omitted fragment; source labels; SQLMap family overlap possible',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
