"""Convert a pinned GoTestWAF corpus into offline synthetic query examples."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import quote

import yaml
from payload_overlap import payload_key

REVISION = '5daeba073823a57e79ba922beef0c2d92a8dd776'
SOURCE = 'https://github.com/wallarm/gotestwaf'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', required=True, type=Path)
    p.add_argument('--out-dir', required=True, type=Path)
    args = p.parse_args()
    revision = subprocess.check_output(['git', '-C', str(args.repo), 'rev-parse', 'HEAD'], text=True).strip()
    if revision != REVISION or subprocess.check_output(['git', '-C', str(args.repo), 'status', '--porcelain'], text=True).strip():
        raise ValueError('Expected clean checkout of pinned GoTestWAF revision')
    files = sorted((args.repo / 'testcases/owasp').glob('*.yml')) + [args.repo / 'testcases/false-pos/texts.yml']
    rows, counts, skipped = [], Counter(), []
    for path in files:
        try:
            obj = yaml.safe_load(path.read_text())
        except yaml.YAMLError:
            skipped.append(str(path.relative_to(args.repo)))
            continue
        label = 'benign' if path.parent.name == 'false-pos' else 'malicious'
        for value in obj['payload']:
            if not isinstance(value, str) or not value or len(value) > 4096:
                counts['invalid_or_too_long'] += 1
                continue
            key = payload_key(value)
            rows.append({'method': 'GET', 'url': '/search?q=' + quote(value, safe=''), 'body': '',
                         'headers': {'accept': 'text/html'}, 'label': label,
                         'category': path.stem, 'payload_key': key})
            counts[label] += 1
    if not rows: raise ValueError('No valid payloads')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'license': 'MIT; check constituent payload terms',
                'input_files': [str(p.relative_to(args.repo)) for p in files], 'skipped_invalid_yaml': skipped, 'counts': dict(counts),
                'note': 'Payloads wrapped as synthetic GET values; original encoders and placements are not reproduced',
                'files': [{'name': out.name, 'sha256': hashlib.sha256(out.read_bytes()).hexdigest()}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
