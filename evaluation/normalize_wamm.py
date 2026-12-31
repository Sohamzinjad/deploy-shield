"""Normalize a pinned WAMM dataset sample for offline paired evaluation."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import lzma
import os
from pathlib import Path
import sqlite3
import tempfile
from urllib.parse import parse_qsl, urlsplit

import pandas as pd
from normalize_attack_benchmark import parse_request
from payload_overlap import json_strings, payload_key, training_payload_keys

REVISION = '2783eab560c4355f5976a57fc2e97a2e6c5c79a1'
SHA256 = '2631c31b8f4bdc389365274e6f22d9753534ef1e2eab52f3d1fd20c4f6bc65c9'
SOURCE = f'https://github.com/CyShield-Security-R-D/WAMM-Dataset-Repository/blob/{REVISION}/DS_Augmented_v2.db.xz'


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def values(request):
    body = request['body']
    out = [v for _, v in parse_qsl(urlsplit(request['url']).query, keep_blank_values=True)]
    if body: out.append(body)
    try: out.extend(json_strings(json.loads(body)))
    except (ValueError, TypeError): out.extend(v for _, v in parse_qsl(body, keep_blank_values=True))
    return [v for v in out if len(v.strip()) >= 8]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--archive', type=Path, required=True)
    p.add_argument('--exclude-source-dir', type=Path, action='append', required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if digest(args.archive) != SHA256: raise ValueError('Unexpected WAMM archive checksum')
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
    counts, records, labels = Counter(), {}, defaultdict(set)
    with tempfile.TemporaryDirectory(prefix='deployshield-wamm-') as tmp:
        db = Path(tmp) / 'data.db'
        with lzma.open(args.archive, 'rb') as source, db.open('wb') as out:
            total = 0
            while chunk := source.read(1024 * 1024):
                total += len(chunk)
                if total > 1_100_000_000: raise ValueError('Unexpectedly large archive')
                out.write(chunk)
        with sqlite3.connect(f'file:{db}?mode=ro&immutable=1', uri=True) as conn:
            for text, category in conn.execute('SELECT col1, col2 FROM combined_data'):
                try:
                    if not isinstance(text, str) or not isinstance(category, str): raise ValueError('Invalid row')
                    raw_key = hashlib.sha256(text.encode('utf-8')).digest()
                    if raw_key[0] >= 32:
                        counts['not_sampled'] += 1
                        continue
                    request = parse_request(text)
                    if any(payload_key(v) in excluded for v in values(request)):
                        counts['development_payload_overlap'] += 1
                        continue
                    if ' - ' not in category: raise ValueError('Invalid category')
                    label = 'benign' if category == '000 - Normal' else 'malicious'
                    request.update({'label': label, 'category': category})
                    key = hashlib.sha256(json.dumps([request['method'], request['url'], request['headers'], request['body']],
                                                  sort_keys=True).encode()).hexdigest()
                    labels[key].add(label)
                    if key in records:
                        counts['duplicate_request'] += 1
                    else:
                        records[key] = request
                except (ValueError, TypeError, UnicodeError):
                    counts['invalid'] += 1
    rows = []
    for key, request in records.items():
        if len(labels[key]) != 1:
            counts['conflicting_source_labels'] += 1
            continue
        rows.append(request)
        counts[request['label']] += 1
    if not rows: raise ValueError('No valid source requests')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'archive_sha256': SHA256,
                'dataset_kind': 'mixed_http',
                'license': 'CC BY 4.0 as stated by repository; review underlying sources',
                'sample': 'SHA-256 of source request first byte < 32; deduplicated after normalization',
                'excluded_development_manifest_sha256': manifests, 'counts': dict(counts),
                'note': 'Source labels and review claims; exact overlap filtering does not prove family independence',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
