"""Normalize an unlabeled, pinned NASA access-log sample for offline scoring."""
import argparse
from collections import Counter
import gzip
import hashlib
import json
import os
from pathlib import Path
import re

SOURCE = 'https://github.com/lucas91batista/nasa-log-analysis'
REVISION = 'eec5635a826032f0f9fb6634a8496234b2e1038f'
SHA256 = '14995aed0ba4558ab832613ebea9a3ef2d87cb4297fc67f5694e0032bbb6b788'
REQUEST = re.compile(r'"(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS) (\S+) HTTP/\d(?:\.\d)?"')


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if digest(args.source) != SHA256: raise ValueError('Unexpected NASA access-log checksum')
    counts, seen, rows = Counter(), set(), []
    with gzip.open(args.source, 'rt', encoding='utf-8', errors='replace') as f:
        for line in f:
            match = REQUEST.search(line)
            if not match: counts['unparseable_or_unsupported'] += 1; continue
            method, target = match.groups()
            if not target.startswith('/') or len(target) > 8192 or '\ufffd' in target:
                counts['invalid_target'] += 1; continue
            key = (method, target)
            key_bytes = json.dumps(key, ensure_ascii=True, separators=(',', ':')).encode()
            if hashlib.sha256(key_bytes).digest()[0] >= 8:
                counts['not_sampled'] += 1; continue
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
                'license': 'repository mirror; review NASA source terms before redistribution',
                'sampling': 'distinct method/target SHA-256 first byte < 8', 'counts': dict(counts),
                'note': 'Unlabeled 1995 historical access logs: evaluator benign label is a placeholder, not ground truth; IPs/timestamps omitted',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
