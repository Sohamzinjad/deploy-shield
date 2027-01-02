"""Normalize a pinned Indonesian organization website access-log sample for offline scoring."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
import zipfile

SOURCE = 'https://zenodo.org/records/20001206'
REVISION = '20001206'
SHA256 = '1429caba2803c3e8c90e9fb287bc04f6f8249f8bb34712b39127044e134d631f'
REQUEST = re.compile(r'"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) (\S+) HTTP/\d(?:\.\d)?"')


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if digest(args.source) != SHA256: raise ValueError('Unexpected organization-x archive checksum')
    counts, seen, rows = Counter(), set(), []
    with zipfile.ZipFile(args.source) as archive:
        lines = archive.read('organization-x/log/apache2/web-access.log').decode('utf-8', errors='replace').splitlines()
        for line in lines:
            match = REQUEST.search(line)
            if not match: counts['unparseable_or_unsupported'] += 1; continue
            method, target = match.groups()
            if not target.startswith('/') or len(target) > 8192 or '\ufffd' in target:
                counts['invalid_target'] += 1; continue
            key = (method, target)
            if key in seen: counts['duplicate'] += 1; continue
            seen.add(key)
            # The evaluator requires a label; it must not be interpreted as ground truth.
            rows.append({'method': method, 'url': target, 'body': '', 'headers': {},
                         'label': 'benign', 'category': 'unlabeled_access_log'})
    if not rows: raise ValueError('No requests survived')
    counts['selected_unique'] = len(rows)
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'source_sha256': SHA256,
                'license': 'MIT, per Zenodo record',
                'sampling': 'all parseable distinct method/target pairs from one named log file', 'counts': dict(counts),
                'note': 'Unlabeled website access logs: evaluator benign label is a placeholder, not ground truth; IPs, timestamps and user agents omitted',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
