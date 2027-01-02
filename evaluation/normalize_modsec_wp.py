"""Normalize a pinned WordPress ModSecurity research dataset for offline scoring."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import pandas as pd
from openpyxl import load_workbook
from evaluate_external import target, request_key
from normalize_microdata import values
from payload_overlap import payload_key, training_payload_keys

SOURCE = 'https://zenodo.org/records/21872151'
SHA256 = 'f959c79e185502b03206f6fdeb29306a65571394c2f009dda503d43ba306d16d'
CATEGORIES = {'normal', 'sqli', 'xss', 'fileinclusion-ldf', 'rce', 'bruteforce'}
METHODS = {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'}


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--exclude-source-dir', type=Path, action='append', required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if digest(args.source) != SHA256: raise ValueError('Unexpected source checksum')
    if len(args.exclude_source_dir) < 4: p.error('At least four development sources required')
    prior_values, prior_requests, manifests = set(), set(), []
    for directory in args.exclude_source_dir:
        mf = directory / 'manifest.json'; manifest = json.loads(mf.read_text())
        manifests.append(digest(mf))
        for item in manifest['files']:
            path = directory / item['name']
            if path.name != 'independent-http.jsonl' or digest(path) != item['sha256']:
                raise ValueError('Invalid development source')
            records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            prior_requests.update(request_key(r['method'].upper(), target(r['url']), r['body']) for r in records)
            prior_values.update(r['payload_key'] for r in records if r.get('payload_key'))
            prior_values.update(training_payload_keys(pd.DataFrame(records)))
    if len(set(manifests)) != len(manifests): raise ValueError('Development sources must be distinct')
    counts, entries, labels = Counter(), {}, defaultdict(set)
    workbook = load_workbook(args.source, read_only=True, data_only=True)
    try:
        if workbook.sheetnames != ['Sheet1']: raise ValueError('Unexpected workbook sheets')
        rows = workbook.active.iter_rows(values_only=True)
        header = next(rows); required = ('request_line_method', 'request_line_url', 'request_useragent', 'request_body', 'label')
        if len(set(header)) != len(header) or any(k not in header for k in required): raise ValueError('Unexpected workbook columns')
        indexes = {name: header.index(name) for name in required}
        for row in rows:
            try:
                method, raw_url, ua, body, category = (row[indexes[k]] for k in required)
                if not isinstance(method, str) or not isinstance(raw_url, str) or not isinstance(category, str): raise ValueError('Bad field')
                method, category = method.upper(), category.strip().lower()
                if method not in METHODS or category not in CATEGORIES: raise ValueError('Bad method or label')
                if body is None: body = ''
                if ua is None: ua = ''
                if not isinstance(body, str) or not isinstance(ua, str): raise ValueError('Bad body or user agent')
                url = target(raw_url)
                if not url.startswith('/') or len(url) > 8192: raise ValueError('Bad target')
                inspected = {'method': method, 'url': url, 'body': body, 'headers': {'user-agent': ua} if ua else {}}
                key = (method, url, body, ua)
                sample = json.dumps(key, ensure_ascii=True, separators=(',', ':')).encode()
                if hashlib.sha256(sample).digest()[0] >= 16:
                    counts['not_sampled'] += 1; continue
                if request_key(method, url, body) in prior_requests:
                    counts['development_request_overlap'] += 1; continue
                if any(payload_key(v) in prior_values for v in values(inspected)):
                    counts['development_payload_overlap'] += 1; continue
                label = 'benign' if category == 'normal' else 'malicious'
                labels[key].add(label)
                if key in entries: counts['duplicate_inspected_request'] += 1
                else: entries[key] = {**inspected, 'label': label, 'category': category}
            except (ValueError, TypeError, IndexError): counts['invalid'] += 1
    finally:
        workbook.close()
    selected = []
    for key, row in entries.items():
        if len(labels[key]) != 1: counts['conflicting_label_request'] += 1; continue
        selected.append(row); counts[row['label']] += 1
        counts['category_' + row['category']] += 1
    if not selected: raise ValueError('No requests survived')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in selected: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'source_sha256': SHA256, 'license': 'CC-BY-4.0 as stated by source',
                'sample': 'SHA-256 of method/target/body/user-agent first byte <16; deduplicated',
                'counts': dict(counts), 'excluded_development_manifest_sha256': manifests,
                'note': 'Separate controlled WordPress testbed; source labels use scenarios, regex and expert review. Content-Type unavailable; absent is assumed. Exact overlap does not establish family independence.',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
