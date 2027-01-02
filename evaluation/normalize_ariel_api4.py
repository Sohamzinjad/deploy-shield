"""Normalize a pinned API challenge dataset for offline feature scoring."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import subprocess

REVISION = '9494785a35dfa447bedddd80c0bb3fff3f0f464a'
ARCHIVE_SHA256 = '414ac6d36fb67b1a60fa9584aa319a0c396f72391e632ec4d1cef32b6a03946a'
SOURCE = 'https://github.com/ArielCyber/Cisco_Ariel_Uni_API_security_challenge'


def stream_records(archive):
    """Stream a bounded JSON array from the verified archive without loading it all."""
    proc = subprocess.Popen(['bsdtar', '-xOf', str(archive), 'dataset_4_train.json'], stdout=subprocess.PIPE, text=True, encoding='utf-8')
    decoder = json.JSONDecoder()
    buffer, eof, started, ended = '', False, False, False
    while not ended:
        if not eof and len(buffer) < 1048576:
            chunk = proc.stdout.read(1048576)
            if chunk: buffer += chunk
            else: eof = True
        buffer = buffer.lstrip()
        if not started:
            if not buffer.startswith('['): raise ValueError('Expected JSON array')
            buffer, started = buffer[1:], True
            continue
        if buffer.startswith(','):
            buffer = buffer[1:].lstrip()
        if buffer.startswith(']'):
            ended = True
            break
        try:
            record, end = decoder.raw_decode(buffer)
            buffer = buffer[end:]
            yield record
        except json.JSONDecodeError:
            if eof or len(buffer) > 16 * 1024 * 1024: raise ValueError('Invalid or oversized JSON record')
            chunk = proc.stdout.read(1048576)
            if chunk: buffer += chunk
            else: eof = True
    if not ended or buffer[1:].strip() or proc.stdout.read().strip() or proc.wait() != 0:
        raise ValueError('Invalid archive or trailing JSON')


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--repo', required=True, type=Path)
    p.add_argument('--exclude-source-dir', required=True, type=Path, action='append')
    p.add_argument('--out-dir', required=True, type=Path)
    args = p.parse_args()
    revision = subprocess.check_output(['git', '-C', str(args.repo), 'rev-parse', 'HEAD'], text=True).strip()
    archive = args.repo / 'Datasets/dataset_4_train.7z'
    if revision != REVISION or hashlib.sha256(archive.read_bytes()).hexdigest() != ARCHIVE_SHA256:
        raise ValueError('Unexpected API dataset revision or archive checksum')
    if len(args.exclude_source_dir) < 2: p.error('At least two prior API sources required')
    prior, prior_hashes = set(), []
    for directory in args.exclude_source_dir:
        manifest_path = directory / 'manifest.json'
        manifest = json.loads(manifest_path.read_text())
        prior_file = directory / 'independent-http.jsonl'
        if not any(item['name'] == prior_file.name and item['sha256'] == hashlib.sha256(prior_file.read_bytes()).hexdigest() for item in manifest['files']):
            raise ValueError('Invalid prior source')
        prior_hashes.append(hashlib.sha256(manifest_path.read_bytes()).hexdigest())
        prior.update((r['method'], r['url'], r['body']) for r in (json.loads(line) for line in prior_file.read_text().splitlines()))
    if len(set(prior_hashes)) != len(prior_hashes): raise ValueError('Prior sources must be distinct')
    records = stream_records(archive)
    rows, counts = [], Counter()
    for item in records:
        try:
            req = item['request']
            method, url, body, headers = req['method'], req['url'], req['body'], req['headers']
            if not all(isinstance(x, str) for x in (method, url, body)) or not isinstance(headers, dict):
                raise ValueError('Invalid request fields')
            selected = {str(k).lower(): v for k, v in headers.items() if str(k).lower() in
                        ('user-agent', 'content-type', 'accept') and isinstance(v, str)}
            if (method, url, body) in prior:
                counts['prior_api_exact_overlap'] += 1
                continue
            sample_key = json.dumps([method, url, body], ensure_ascii=True, separators=(',', ':')).encode()
            if hashlib.sha256(sample_key).digest()[0] >= 2:
                counts['not_sampled'] += 1
                continue
            category = req.get('Attack_Tag', 'Benign')
            if not isinstance(category, str) or not category: raise ValueError('Invalid label')
            label = 'benign' if category == 'Benign' else 'malicious'
            rows.append({'method': method, 'url': url, 'body': body, 'headers': selected,
                         'label': label, 'category': category})
            counts[label] += 1
        except (KeyError, TypeError, ValueError):
            counts['invalid'] += 1
    if not rows: raise ValueError('No valid API requests')
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'revision': REVISION, 'archive_sha256': ARCHIVE_SHA256,
                'excluded_prior_manifest_sha256': prior_hashes, 'dataset_kind': 'api_dataset', 'sampling': 'SHA-256 of method, URL, body first byte < 2', 'license': 'No repository license identified; do not redistribute',
                'counts': dict(counts), 'note': 'API challenge dataset 4 train sample with source labels; same publisher as earlier data, responses and sensitive headers excluded',
                'files': [{'name': out.name, 'sha256': hashlib.sha256(out.read_bytes()).hexdigest()}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
