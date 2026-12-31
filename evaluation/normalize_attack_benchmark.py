"""Parse the pinned independent synthetic HTTP corpus into private JSONL."""
import argparse
import hashlib
import json
import os
import re
from collections import Counter
from pathlib import Path
import pandas as pd

from fetch_attack_benchmark import EXPECTED_SHA256, REVISION, URL

REQUEST_LINE = re.compile(r'^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)\s+(\S+)\s+HTTP/\d(?:\.\d)?$')
ALLOWED_HEADERS = {'user-agent', 'accept', 'content-type', 'content-encoding'}


def parse_request(text):
    if not isinstance(text, str): raise ValueError('not text')
    text = text.replace('\r\n', '\n')
    head, sep, body = text.partition('\n\n')
    lines = head.split('\n')
    match = REQUEST_LINE.fullmatch(lines[0])
    if not match: raise ValueError('bad request line')
    headers = {}
    for line in lines[1:]:
        if not line: continue
        if ':' not in line: raise ValueError('bad header')
        name, value = line.split(':', 1)
        name = name.strip().lower()
        if not re.fullmatch(r"[!#$%&'*+.^_`|~0-9a-z-]+", name): raise ValueError('bad header name')
        if name in ALLOWED_HEADERS:
            headers[name] = headers[name] + ', ' + value.strip() if name in headers else value.strip()
    return {'method': match.group(1), 'url': match.group(2), 'headers': headers, 'body': body if sep else ''}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source', type=Path, required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    if hashlib.sha256(args.source.read_bytes()).hexdigest() != EXPECTED_SHA256:
        raise ValueError('Unexpected source checksum')
    data = pd.read_parquet(args.source, columns=['text', 'label'])
    rows, counts = [], Counter()
    for record in data.itertuples(index=False):
        try:
            if record.label not in ('benign', 'malicious'): raise ValueError('bad label')
            request = parse_request(record.text)
            request['label'] = record.label
            rows.append(request)
            counts[record.label] += 1
        except (ValueError, TypeError):
            counts['invalid'] += 1
            counts['invalid_' + (record.label if record.label in ('benign', 'malicious') else 'unknown')] += 1
    if not rows: raise ValueError('No valid HTTP requests')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': URL, 'revision': REVISION, 'source_sha256': EXPECTED_SHA256,
                'license': 'MIT, as stated by dataset card', 'parse_counts': dict(counts),
                'files': [{'name': out.name, 'sha256': hashlib.sha256(out.read_bytes()).hexdigest()}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
