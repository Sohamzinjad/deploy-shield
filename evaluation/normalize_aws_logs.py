"""Normalize pinned AWS fictional webserver logs for offline false-positive scoring."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path

SHA256 = 'ef16aaf6df03a035853df9a262edb5ece6954b8f742968c174178e7da3949229'
SOURCE = 'https://github.com/aws-samples/sample-webserver-logs-dataset'
REVISION = 'e0114267b3b8c6c039196474c139afd394da24c8'


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--input', type=Path, required=True)
    p.add_argument('--prior-api-source', type=Path, action='append', required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if sha(args.input) != SHA256: raise ValueError('Unexpected AWS source checksum')
    prior, prior_manifests = set(), []
    for source in args.prior_api_source:
        manifest = json.loads((source / 'manifest.json').read_text())
        path = source / 'independent-http.jsonl'
        if not any(f['name'] == path.name and f['sha256'] == sha(path) for f in manifest['files']):
            raise ValueError('Invalid prior API source')
        prior_manifests.append(sha(source / 'manifest.json'))
        for line in path.read_text().splitlines():
            r = json.loads(line); prior.add((r['method'], r['url'], r['body']))
    if len(set(prior_manifests)) < 2: raise ValueError('Two distinct earlier API sources required')
    groups, seen, counts = {'api': [], 'website': []}, set(), Counter()
    for line in args.input.read_text().splitlines():
        if not line.startswith('{"log_id"'): continue
        r = json.loads(line)
        method, path = r['method'], r['path']
        if not isinstance(method, str) or not isinstance(path, str) or not path.startswith('/'):
            counts['invalid'] += 1; continue
        key = (method, path, '')
        if key in prior: counts['prior_api_overlap'] += 1; continue
        if key in seen: counts['duplicate'] += 1; continue
        seen.add(key)
        group = 'api' if path.startswith('/api/') else 'website'
        groups[group].append({'method': method, 'url': path, 'body': '', 'headers': {},
                              'label': 'benign', 'category': 'synthetic_normal'})
        counts[group] += 1
    for group, rows in groups.items():
        if not rows: raise ValueError('Missing group: ' + group)
        directory = args.out_dir / group
        directory.mkdir(mode=0o700, parents=True, exist_ok=False)
        path = directory / 'independent-http.jsonl'
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'w') as f:
            for row in rows: f.write(json.dumps(row) + '\n')
        manifest = {'source': SOURCE, 'revision': REVISION, 'source_sha256': SHA256,
                    'license': 'MIT-0, as stated in repository', 'group': group,
                    'dataset_kind': 'api_dataset' if group == 'api' else 'synthetic',
                    'excluded_prior_manifest_sha256': prior_manifests, 'counts': dict(counts),
                    'note': 'Fictional generated access logs: method/path only, no request body or attack labels; deduplicated',
                    'files': [{'name': path.name, 'sha256': sha(path)}]}
        fd = os.open(directory / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(dict(counts))


if __name__ == '__main__': main()
