"""Normalize three pinned days of anonymized production WAF audit logs for offline scoring."""
import argparse
from collections import Counter
import hashlib
import json
import os
from pathlib import Path
import re
from zipfile import ZipFile
import pandas as pd
from evaluate_external import request_key, target
from normalize_attack_benchmark import parse_request
from normalize_microdata import values
from payload_overlap import payload_key, training_payload_keys

SOURCE = 'https://zenodo.org/records/17178461'
SHA256 = '3c4c976f58cd2da61a543a237ede770529ceee59cdb09295a5998d420a8b30b8'
MEMBERS = tuple(f'0{i}-Aug-2025/modsec_audit.anon.log' for i in (1, 2, 3))
SECTION = re.compile(rb'^--([A-Za-z0-9]+)-([A-Z])--\r?\n?$')
SQL_RULE = re.compile(rb'\[id "942\d{3}"\]')


def digest(path): return hashlib.sha256(path.read_bytes()).hexdigest()


def transactions(stream):
    """Keep request sections bounded; yield only complete audit transactions."""
    current, section, request, body, sql_rule, oversized = None, None, bytearray(), bytearray(), False, False
    for line in stream:
        mark = SECTION.match(line)
        if mark:
            ident, section = mark.groups()
            if section == b'A':
                current, request, body, sql_rule, oversized = ident, bytearray(), bytearray(), False, False
            elif current != ident:
                current, section = None, None
            elif section == b'Z':
                yield bytes(request), bytes(body), sql_rule, oversized
                current, section = None, None
            continue
        if current is None: continue
        if section == b'B':
            if len(request) + len(line) <= 65536: request.extend(line)
            else: oversized = True
        elif section == b'C':
            if len(body) + len(line) <= 65536: body.extend(line)
            else: oversized = True
        elif section == b'H' and SQL_RULE.search(line): sql_rule = True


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
    counts, entries = Counter(), {}
    with ZipFile(args.source) as archive:
        for name in MEMBERS:
            info = archive.getinfo(name)
            if info.file_size > 30000000: raise ValueError('Unexpected member size')
            with archive.open(info) as f:
                for raw_headers, raw_body, sql_rule, oversized in transactions(f):
                    try:
                        if oversized: counts['oversized'] += 1; continue
                        raw = raw_headers.decode('utf-8', errors='strict').rstrip('\r\n') + '\n\n' + raw_body.decode('utf-8', errors='strict').rstrip('\r\n')
                        req = parse_request(raw); req['url'] = target(req['url'])
                        if not req['url'].startswith('/') or len(req['url']) > 8192: raise ValueError('Invalid target')
                        ua = req['headers'].get('user-agent', ''); ctype = req['headers'].get('content-type', '')
                        encoding = req['headers'].get('content-encoding', '')
                        key = (req['method'], req['url'], req['body'], ua, ctype, encoding)
                        encoded = json.dumps(key, ensure_ascii=True, separators=(',', ':')).encode()
                        # Keep every 942xxx-labeled event; hash-sample other events.
                        if not sql_rule and hashlib.sha256(encoded).digest()[0] >= 32:
                            counts['not_sampled'] += 1; continue
                        if request_key(req['method'], req['url'], req['body']) in prior_requests:
                            counts['development_request_overlap'] += 1; continue
                        if any(payload_key(v) in prior_values for v in values(req)):
                            counts['development_payload_overlap'] += 1; continue
                        if key in entries:
                            counts['duplicate_inspected_request'] += 1
                            entries[key]['category'] = 'waf_sqli_rule' if sql_rule or entries[key]['category'] == 'waf_sqli_rule' else 'waf_other_rule'
                        else: entries[key] = {**req, 'label': 'malicious', 'category': 'waf_sqli_rule' if sql_rule else 'waf_other_rule'}
                    except (UnicodeError, ValueError, TypeError): counts['invalid'] += 1
    rows = list(entries.values())
    if not rows: raise ValueError('No requests survived normalization')
    for row in rows: counts[row['category']] += 1
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    out = args.out_dir / 'independent-http.jsonl'
    fd = os.open(out, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f:
        for row in rows: f.write(json.dumps(row, ensure_ascii=True) + '\n')
    manifest = {'source': SOURCE, 'source_sha256': SHA256, 'license': 'CC-BY-4.0 as stated by source',
                'members': MEMBERS, 'sample': 'All 942xxx rule-tagged events, otherwise SHA-256 of inspected request fields first byte <32; deduplicated',
                'counts': dict(counts), 'excluded_development_manifest_sha256': manifests,
                'note': 'Production WAF-blocked-only traffic. Malicious is a source WAF label, not independently verified; SQL category denotes rule IDs 942xxx, not confirmed SQLi.',
                'files': [{'name': out.name, 'sha256': digest(out)}]}
    fd = os.open(args.out_dir / 'manifest.json', os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
