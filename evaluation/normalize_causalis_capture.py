"""Normalize independently collected website/API lab captures for paired offline scoring."""
import argparse
from collections import Counter, defaultdict
import hashlib
import io
import json
import os
from pathlib import Path
import re
from zipfile import ZipFile
import pandas as pd
from additional_indicators import MAX_BODY_BYTES, TEXT_TYPE
from evaluate_external import request_key, target
from normalize_microdata import values
from payload_overlap import payload_key, training_payload_keys

SOURCE = 'https://github.com/Threat-Sleuth/CAUSALIS'
REVISION = '27fa8a8667422742b67ebc9e7619bdc0b4c9717b'
SHA256 = '59caa47eaa232cd6441df40aa07e8613f3788f0cad12c6e238d30a25c4454250'
INNER = 'Experimento 240726/LOGS.240726.zip'
MEMBERS = {
    'website': (('LOGS.240726/http_normalidad_utc.log', 'benign'), ('LOGS.240726/http_pentesting_utc.log', 'malicious')),
    'api': (('LOGS.240726/restful_api_normalidad.20260724.log', 'benign'), ('LOGS.240726/restful_api_pentesting.20260724.log', 'malicious')),
}
REQUEST = re.compile(r'"(GET|POST|PUT|PATCH|DELETE|HEAD|OPTIONS) (\S+) HTTP/\d(?:\.\d)?"')
METHODS = {'GET', 'POST', 'PUT', 'PATCH', 'DELETE', 'HEAD', 'OPTIONS'}


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def website_request(record):
    req = record.get('request')
    if not isinstance(req, dict): raise ValueError('Missing request')
    method, raw_url, body, headers = (req.get(k) for k in ('method', 'url', 'body', 'headers'))
    if not all(isinstance(v, str) for v in (method, raw_url, body)) or not isinstance(headers, dict): raise ValueError('Invalid website request')
    method = method.upper()
    if method not in METHODS: raise ValueError('Unsupported method')
    url = target(raw_url)
    normalized = {str(k).lower(): v for k, v in headers.items() if isinstance(v, str)}
    selected = {k: normalized[k][:4096] for k in ('user-agent', 'accept', 'content-type') if k in normalized}
    ctype = normalized.get('content-type', '').lower()
    encoding = normalized.get('content-encoding', 'identity').strip().lower()
    prefix = body.encode('utf-8')[:MAX_BODY_BYTES]
    body = prefix.decode('utf-8', errors='replace')
    unlabeled = not ctype and '\x00' not in body and body.encode('utf-8') == prefix
    if encoding != 'identity' or (not unlabeled and not TEXT_TYPE.match(ctype)): body = ''
    return {'method': method, 'url': url, 'body': body, 'headers': selected}


def api_request(record):
    log = record.get('log')
    if not isinstance(log, str): raise ValueError('Missing API log line')
    match = REQUEST.search(log)
    if not match: raise ValueError('Missing API request line')
    method, raw_url = match.groups()
    return {'method': method, 'url': target(raw_url), 'body': '', 'headers': {}}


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
        mf = directory / 'manifest.json'; source = json.loads(mf.read_text()); manifests.append(digest(mf))
        for item in source['files']:
            path = directory / item['name']
            if path.name != 'independent-http.jsonl' or digest(path) != item['sha256']: raise ValueError('Invalid prior source')
            records = [json.loads(line) for line in path.read_text().splitlines() if line.strip()]
            prior_requests.update(request_key(r['method'].upper(), target(r['url']), r['body']) for r in records)
            prior_values.update(r['payload_key'] for r in records if r.get('payload_key'))
            prior_values.update(training_payload_keys(pd.DataFrame(records)))
    if len(set(manifests)) != len(manifests): raise ValueError('Prior sources must be distinct')
    with ZipFile(args.source) as outer:
        info = outer.getinfo(INNER)
        if info.file_size > 5000000: raise ValueError('Unexpected nested archive size')
        with outer.open(info) as raw, ZipFile(io.BytesIO(raw.read())) as archive:
            for group, members in MEMBERS.items():
                counts, entries, labels = Counter(), {}, defaultdict(set)
                for name, label in members:
                    member = archive.getinfo(name)
                    if member.file_size > 12000000: raise ValueError('Unexpected member size')
                    with archive.open(member) as f:
                        for line in f:
                            try:
                                if len(line) > 1048576: counts['oversized'] += 1; continue
                                record = json.loads(line)
                                if not isinstance(record, dict): raise ValueError('Invalid record')
                                req = website_request(record) if group == 'website' else api_request(record)
                                if not req['url'].startswith('/') or len(req['url']) > 8192: raise ValueError('Invalid target')
                                if request_key(req['method'], req['url'], req['body']) in prior_requests:
                                    counts['development_request_overlap'] += 1; continue
                                if any(payload_key(v) in prior_values for v in values(req)):
                                    counts['development_payload_overlap'] += 1; continue
                                key = (req['method'], req['url'], req['body'], tuple(sorted(req['headers'].items())))
                                labels[key].add(label)
                                if key in entries: counts['duplicate_inspected_request'] += 1
                                else: entries[key] = {**req, 'label': label, 'category': 'normal_window' if label == 'benign' else 'pentest_window'}
                            except (ValueError, TypeError, UnicodeError, json.JSONDecodeError): counts['invalid_or_unparseable'] += 1
                rows = []
                for key, row in entries.items():
                    if len(labels[key]) != 1: counts['conflicting_label_request'] += 1; continue
                    rows.append(row); counts[row['label']] += 1
                if not rows: raise ValueError('No inputs survived for ' + group)
                directory = args.out_dir / group; directory.mkdir(mode=0o700, parents=True, exist_ok=False)
                out = directory / 'independent-http.jsonl'
                fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, 'w') as f:
                    for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
                manifest = {'source': SOURCE, 'revision': REVISION, 'source_sha256': SHA256,
                            'license': 'not stated in repository metadata; review data terms before reuse',
                            'dataset_kind': 'api_dataset' if group == 'api' else 'mixed_http',
                            'counts': dict(counts), 'excluded_development_manifest_sha256': manifests,
                            'note': 'Separate controlled lab; labels inferred from normal/pentest capture file, not verified per request. API logs provide method/target only; website headers/body are source text. Deduplicated and conflict-filtered.',
                            'files': [{'name': out.name, 'sha256': digest(out)}]}
                fd = os.open(directory / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
                with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
                print(group, dict(counts))


if __name__ == '__main__': main()
