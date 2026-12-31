"""Convert CSIC HTTP text files to a held-out JSONL benchmark.

Pass normalTrafficTest.txt and anomalousTrafficTest.txt explicitly. Do not
add the output to model training or redistribute it without checking terms.
"""
import argparse
import hashlib
import json
import re
from pathlib import Path
from urllib.parse import urlsplit

REQUEST = re.compile(r'^(GET|POST|PUT|DELETE|HEAD|OPTIONS|PATCH) (\S+) HTTP/\d(?:\.\d)?\r?$', re.M)


def digest(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def parse_records(path, label):
    text = path.read_bytes().decode('latin-1')
    matches = list(REQUEST.finditer(text))
    if not matches:
        raise ValueError(f'No HTTP request lines found in {path}')
    if text[:matches[0].start()].strip():
        raise ValueError(f'Unexpected text before first request in {path}')
    for i, match in enumerate(matches):
        chunk = text[match.end():matches[i + 1].start() if i + 1 < len(matches) else len(text)]
        chunk = chunk.lstrip('\r\n')
        parts = re.split(r'\r?\n\r?\n', chunk, maxsplit=1)
        if len(parts) != 2:
            raise ValueError(f'{path}: malformed headers at record {i + 1}')
        headers = {}
        for line in parts[0].splitlines():
            if ':' not in line:
                raise ValueError(f'{path}: malformed header at record {i + 1}')
            key, value = line.split(':', 1)
            headers[key.strip().lower()] = value.strip()
        target = match.group(2)
        if target.startswith(('http://', 'https://')):
            parsed = urlsplit(target)
            target = (parsed.path or '/') + ('?' + parsed.query if parsed.query else '')
        yield {'method': match.group(1), 'url': target, 'headers': headers,
               'body': parts[1].rstrip('\r\n'), 'source': path.name,
               'original_label': label, 'record_id': f'{path.name}:{i + 1}'}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--normal', type=Path, required=True)
    ap.add_argument('--anomalous', type=Path, required=True)
    ap.add_argument('--out', type=Path, required=True)
    args = ap.parse_args()
    records = [*parse_records(args.normal, 'normal'), *parse_records(args.anomalous, 'anomalous')]
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open('x', encoding='utf-8') as f:
        for record in records:
            f.write(json.dumps(record, ensure_ascii=True) + '\n')
    manifest = {'sources': [{'name': p.name, 'sha256': digest(p)} for p in (args.normal, args.anomalous)],
                'records': len(records), 'sha256': digest(args.out),
                'labels': {label: sum(r['original_label'] == label for r in records)
                           for label in ('normal', 'anomalous')}}
    manifest_path = args.out.with_suffix(args.out.suffix + '.manifest.json')
    with manifest_path.open('x', encoding='utf-8') as f:
        json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__':
    main()
