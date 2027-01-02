"""Normalize an unlabeled, pinned CDSL website access-log sample for offline scoring."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re

SOURCE = 'https://github.com/cdsl-research/website-access-logs-public'
REVISION = '0a6b6a3bf8500e0735b73be6b023b5e8072bfe7e'
SHA256 = '2866ad5425682412b1d41b3cf5959ed72a4507d6ab7af05d30def44c05cfaddd'
REQUEST = re.compile(r'"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) (\S+) HTTP/\d(?:\.\d)?"')


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if digest(args.source) != SHA256: raise ValueError('Unexpected CDSL access-log checksum')
    counts, seen, rows = Counter(), set(), []
    with args.source.open('r', encoding='utf-8', errors='replace') as f:
        for line in f:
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
                'license': 'not stated in repository metadata; review source terms before reuse',
                'sampling': 'all parseable distinct method/target pairs from one named log file', 'counts': dict(counts),
                'note': 'Unlabeled 2023 website access logs: evaluator benign label is a placeholder, not ground truth; IPs, timestamps and user agents omitted',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
