"""Normalize a pinned ECML/PKDD 2007 test source for offline scoring."""
import argparse
from collections import Counter, defaultdict
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess

import pandas as pd
from normalize_attack_benchmark import parse_request
from normalize_wamm import values
from payload_overlap import payload_key, training_payload_keys

REVISION = '424c6e1c1951570473d9d6c0227eaaac6fdd6d02'
FILE_SHA256 = 'f1b79ffbe51b271a55545fb4caf1f4edd97e3514a835ade64f875245a9bb4116'
SOURCE = 'https://github.com/msudol/Web-Application-Attack-Datasets'
CLASSES = {'Valid', 'XSS', 'SqlInjection', 'LdapInjection', 'XPathInjection', 'PathTransversal', 'OsCommanding', 'SSI'}


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', type=Path, required=True)
    p.add_argument('--exclude-source-dir', type=Path, action='append', required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if len(args.exclude_source_dir) < 4: p.error('At least four development sources must be excluded')
    revision = subprocess.check_output(['git', '-C', str(args.repo), 'rev-parse', 'HEAD'], text=True).strip()
    source_path = args.repo / 'OriginalDataSets/ecml_pkdd/dataset_ecml_pkdd_train_test/xml_test.txt'
    if revision != REVISION or digest(source_path) != FILE_SHA256:
        raise ValueError('Unexpected ECML revision or source checksum')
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
    current, ident, category = [], None, None
    with source_path.open(encoding='utf-8', errors='strict') as f:
        for line in f:
            line = line.rstrip('\r\n')
            start = re.fullmatch(r'Start - Id: (\d+)', line)
            end = re.fullmatch(r'End - Id: (\d+)', line)
            if start:
                if ident is not None: raise ValueError('Unexpected nested record')
                ident, category, current = start.group(1), None, []
            elif end and ident is not None:
                if end.group(1) != ident: raise ValueError('Mismatched record boundaries')
                try:
                    if category not in CLASSES: raise ValueError('Unknown source category')
                    request = parse_request('\n'.join(current))
                    if any(payload_key(v) in excluded for v in values(request)):
                        counts['development_payload_overlap'] += 1
                    else:
                        request.update({'label': 'benign' if category == 'Valid' else 'malicious', 'category': category})
                        key = hashlib.sha256(json.dumps([request['method'], request['url'], request['headers'], request['body']],
                                                      sort_keys=True).encode()).hexdigest()
                        labels[key].add(request['label'])
                        if key in records: counts['duplicate_request'] += 1
                        else: records[key] = request
                except (ValueError, TypeError, UnicodeError):
                    counts['invalid_' + (category if category in CLASSES else 'unknown')] += 1
                ident, category, current = None, None, []
            elif ident is not None and category is None and line.startswith('class: '):
                category = line[7:].strip()
            elif ident is not None:
                current.append(line)
    if ident is not None: raise ValueError('Incomplete source record')
    rows = []
    for key, request in records.items():
        if len(labels[key]) != 1:
            counts['conflicting_labels'] += 1
            continue
        rows.append(request)
        counts[request['label']] += 1
    if not rows: raise ValueError('No valid source requests')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'source_sha256': FILE_SHA256,
                'license': 'Repository GPL-3.0; original dataset terms require review; do not redistribute',
                'excluded_development_manifest_sha256': manifests, 'counts': dict(counts),
                'note': 'Historical generated benchmark; exact value checks do not establish family independence',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
