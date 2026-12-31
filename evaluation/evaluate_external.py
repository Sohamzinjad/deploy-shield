"""Score pinned public web traffic and synthetic WAF requests without replaying them."""
import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlencode, urlsplit

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'ml-service'))
from features import extract_for_columns, model_feature_columns
from train import augment_benign_training, augment_command_training, load_dataset, sha256, website_training_rows, waf_development_rows


def request_key(method, url, body):
    return hashlib.sha256(json.dumps([method, url, body], ensure_ascii=True).encode()).digest()


def target(raw):
    parsed = urlsplit(raw)
    if parsed.scheme and parsed.scheme not in ('http', 'https'):
        raise ValueError('Unsupported scheme')
    if parsed.scheme and not parsed.netloc:
        raise ValueError('Absolute URL has no host')
    path = parsed.path or '/'
    return path + ('?' + parsed.query if parsed.query else '')


def api_like(url, headers):
    path = urlsplit(url).path.lower()
    content_type = next((str(v).lower() for k, v in headers.items() if str(k).lower() == 'content-type'), '')
    return '/api/' in path or path.endswith('/api') or 'graphql' in path or 'json' in content_type


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-dir', type=Path, required=True)
    p.add_argument('--dataset', type=Path, required=True)
    p.add_argument('--candidate-dir', type=Path, required=True)
    p.add_argument('--website-training-dir', type=Path)
    p.add_argument('--waf-development', type=Path, help='Original training-only WAF source for overlap checks')
    p.add_argument('--validation-report', type=Path, required=True)
    p.add_argument('--compare-candidate-dir', type=Path)
    p.add_argument('--compare-validation-report', type=Path)
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    source = json.loads((args.source_dir / 'manifest.json').read_text())
    for item in source['files']:
        if Path(item['name']).name != item['name'] or sha256(args.source_dir / item['name']) != item['sha256']:
            raise ValueError('Invalid external source filename or checksum')
    model_path = args.candidate_dir / 'candidate.pkl'
    split_path = args.candidate_dir / 'splits.json'
    split = json.loads(split_path.read_text())
    val = json.loads(args.validation_report.read_text())
    if (sha256(args.dataset) != split['dataset_sha256'] or val['split_sha256'] != sha256(split_path)
        or val['dataset_sha256'] != split['dataset_sha256'] or val['model_sha256'] != sha256(model_path)
        or val['selection_split'] != 'validation'):
        raise ValueError('Candidate, data, split and validation report must match')
    if split.get('training_code_sha256') != sha256(ROOT / 'ml-service/train.py'):
        raise ValueError('Training code changed; cannot reconstruct training samples for overlap checks')
    bundle = joblib.load(model_path)  # Only use trusted candidate files.
    if bundle.get('split_sha256') != sha256(split_path):
        raise ValueError('Candidate split mismatch')
    columns = model_feature_columns(bundle)
    dataset = load_dataset(args.dataset)
    training = dataset[dataset['group_id'].isin(split['groups']['train'])]
    count = split.get('model_parameters', {}).get('augment_benign', 0)
    training = augment_benign_training(training, count, split['seed'])
    training = augment_command_training(training, split.get('model_parameters', {}).get('augment_command', 0), split['seed'])
    website_training = split.get('website_training')
    if website_training:
        if not args.website_training_dir:
            raise ValueError('Website training directory required for overlap checks')
        websites, metadata = website_training_rows(args.website_training_dir, website_training['per_site'], split['seed'])
        if metadata != website_training:
            raise ValueError('Website training source does not match candidate manifest')
        train_names = {f['name'] for f in metadata['files']}
        eval_names = {f['name'] for f in source['files']}
        if train_names & eval_names:
            raise ValueError('Website source files overlap training')
        training = pd.concat([training, websites], ignore_index=True)
    waf_training = split.get('waf_development')
    excluded_source_names = set()
    if waf_training:
        if not args.waf_development or sha256(args.waf_development) != waf_training['sha256']:
            raise ValueError('Matching WAF development source required for overlap checks')
        excluded_source_names = {item['name'] for item in source['files'] if item['sha256'] == waf_training['sha256']}
        waf = waf_development_rows(args.waf_development, waf_training['repetitions'])
        reserved = set(map(tuple, dataset.loc[~dataset['group_id'].isin(split['groups']['train']), ['method', 'url', 'body']].itertuples(index=False, name=None)))
        keep = [key not in reserved for key in waf[['method', 'url', 'body']].itertuples(index=False, name=None)]
        waf = waf.loc[keep]
        if len(waf) != waf_training['fit_rows']:
            raise ValueError('WAF training reconstruction does not match candidate manifest')
        training = pd.concat([training, waf], ignore_index=True)
    train_keys = {request_key(r.method, r.url, r.body) for r in training.itertuples()}
    all_rows, rejected = [], Counter()
    for item in source['files']:
        file = args.source_dir / item['name']
        if file.name in excluded_source_names:
            rejected['training_source_file'] += 1
            continue
        synthetic = file.name in ('waf-bench.jsonl', 'independent-http.jsonl')
        records = [json.loads(line) for line in file.read_text().splitlines() if line.strip()] if synthetic else json.loads(file.read_text())
        for record in records:
            try:
                method = record['method'].upper()
                headers = record['headers']
                if not isinstance(headers, dict): raise ValueError('Invalid headers')
                if synthetic:
                    if record['label'] not in ('benign', 'malicious'): raise ValueError('Unknown label')
                    if file.name == 'independent-http.jsonl':
                        url = target(record['url'])
                    else:
                        query = urlencode(record['query'], doseq=True)
                        url = target(record['path'] + ('?' + query if query else ''))
                    body, label = record['body'] or '', record['label']
                else:
                    url, body, label = target(record['url']), record['data'], 'benign'
                if not isinstance(body, str): raise ValueError('Invalid body')
                if request_key(method, url, body) in train_keys:
                    rejected['exact_train_overlap'] += 1
                    continue
                all_rows.append({'source': file.name, 'kind': 'synthetic' if synthetic else 'recorded',
                                 'label': label, 'api_like': api_like(url, headers),
                                 'features': extract_for_columns(method, url, headers, body, columns)})
            except (KeyError, TypeError, ValueError, AttributeError):
                rejected['invalid'] += 1
    if not all_rows: raise ValueError('No evaluable requests')
    x = pd.DataFrame([r['features'] for r in all_rows])[columns]
    clf = bundle['model']
    probabilities = clf.predict_proba(x)
    best = probabilities.argmax(axis=1)
    classes = clf.classes_[best]
    scores = np.round(probabilities[np.arange(len(best)), best], 4)
    threshold = float(val['selected']['threshold'])
    flagged = (classes != 'benign') & (scores >= threshold)
    baseline_flagged = None
    baseline_model_sha256 = None
    if bool(args.compare_candidate_dir) != bool(args.compare_validation_report):
        raise ValueError('Both comparison candidate and validation report are required')
    if args.compare_candidate_dir:
        compare_path = args.compare_candidate_dir / 'candidate.pkl'
        compare_split_path = args.compare_candidate_dir / 'splits.json'
        compare_split = json.loads(compare_split_path.read_text())
        compare_val = json.loads(args.compare_validation_report.read_text())
        if (compare_split['dataset_sha256'] != split['dataset_sha256'] or
            compare_split['groups'] != split['groups'] or compare_split['seed'] != split['seed'] or
            {k: v for k, v in compare_split['model_parameters'].items() if k != 'augment_command'} !=
                {k: v for k, v in split['model_parameters'].items() if k != 'augment_command'} or
            compare_split['model_parameters'].get('augment_command', 0) != 0 or
            compare_split.get('website_training') != split.get('website_training') or
            compare_split.get('waf_development') is not None or
            compare_split.get('training_code_sha256') != split.get('training_code_sha256') or
            compare_val.get('model_sha256') != sha256(compare_path) or
            compare_val.get('split_sha256') != sha256(compare_split_path) or
            compare_val.get('dataset_sha256') != split['dataset_sha256'] or compare_val.get('selection_split') != 'validation'):
            raise ValueError('Comparison candidate is not the matching no-WAF-training baseline')
        baseline = joblib.load(compare_path)
        if model_feature_columns(baseline) != columns or baseline.get('split_sha256') != sha256(compare_split_path):
            raise ValueError('Comparison candidate feature schema or split mismatch')
        base_probs = baseline['model'].predict_proba(x)
        base_best = base_probs.argmax(axis=1)
        base_scores = np.round(base_probs[np.arange(len(base_best)), base_best], 4)
        baseline_flagged = (baseline['model'].classes_[base_best] != 'benign') & (base_scores >= float(compare_val['selected']['threshold']))
        baseline_model_sha256 = sha256(compare_path)
    groups = []
    selectors = [('all', lambda r: True), ('api_like', lambda r: r['api_like']),
                 ('other', lambda r: not r['api_like'])]
    for kind in ('recorded', 'synthetic'):
        for label in ('benign', 'malicious'):
            for name, selector in selectors:
                ix = [i for i, r in enumerate(all_rows) if r['kind'] == kind and r['label'] == label and selector(r)]
                if ix:
                    n = int(flagged[ix].sum())
                    entry = {'dataset': kind, 'label': label, 'subset': name, 'flagged': n, 'total': len(ix), 'rate': n / len(ix)}
                    if baseline_flagged is not None:
                        entry.update({'baseline_flagged': int(baseline_flagged[ix].sum()),
                                      'newly_flagged': int((flagged[ix] & ~baseline_flagged[ix]).sum()),
                                      'no_longer_flagged': int((~flagged[ix] & baseline_flagged[ix]).sum())})
                    groups.append(entry)
    by_site = []
    for name in sorted({r['source'] for r in all_rows if r['kind'] == 'recorded'}):
        ix = [i for i, r in enumerate(all_rows) if r['source'] == name]
        by_site.append({'source': name, 'total': len(ix), 'flagged': int(flagged[ix].sum())})
    report = {'model_sha256': sha256(model_path), 'source_manifest_sha256': sha256(args.source_dir / 'manifest.json'),
              'training_dataset_sha256': sha256(args.dataset), 'validation_sha256': sha256(args.validation_report),
              'threshold': threshold, 'comparison_model_sha256': baseline_model_sha256,
              'comparison_threshold': float(compare_val['selected']['threshold']) if baseline_flagged is not None else None,
              'groups': groups, 'recorded_by_site': by_site, 'excluded': dict(rejected),
              'limitations': ['Recorded benign labels are source claims, not individually verified.',
                              'API-like means path or content-type heuristic, not verified API behavior.',
                              'Synthetic corpus labels are source claims; parsing exclusions may be biased.',
                              'Exact request overlap check excludes method, target and body matches only; related variants may overlap.',
                              'Direct feature scoring does not validate live gateway forwarding or production traffic.']}
    with args.out.open('x') as f: json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))


if __name__ == '__main__': main()
