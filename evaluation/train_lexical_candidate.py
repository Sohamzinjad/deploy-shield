"""Train a separate offline lexical candidate on explicitly exposed development data."""
import argparse
import hashlib
import json
from pathlib import Path
import sys

import joblib
import numpy as np
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'ml-service'))
from train import load_dataset, sha256, website_training_rows
from lexical_input import request_text


def request_key(method, url, body):
    return hashlib.sha256(json.dumps([method, url, body], ensure_ascii=True).encode()).hexdigest()


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--source-dir', type=Path, required=True)
    p.add_argument('--dataset', type=Path, required=True)
    p.add_argument('--base-candidate-dir', type=Path, required=True)
    p.add_argument('--website-training-dir', type=Path, required=True)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    split_path = args.base_candidate_dir / 'splits.json'
    split = json.loads(split_path.read_text())
    if sha256(args.dataset) != split['dataset_sha256'] or sha256(ROOT / 'ml-service/train.py') != split['training_code_sha256']:
        raise ValueError('Base dataset or training code mismatch')
    source_manifest = args.source_dir / 'manifest.json'
    source = json.loads(source_manifest.read_text())
    data = []
    for item in source['files']:
        path = args.source_dir / item['name']
        if path.name != 'independent-http.jsonl' or sha256(path) != item['sha256']:
            raise ValueError('Unexpected lexical training source or checksum')
        data.extend(json.loads(line) for line in path.read_text().splitlines() if line.strip())
    df = load_dataset(args.dataset)
    reserved = {request_key(row.method, row.url, row.body) for row in df.itertuples()
                if row.group_id not in split['groups']['train']}
    records = [r for r in data if request_key(r['method'], r['url'], r['body']) not in reserved]
    website, metadata = website_training_rows(args.website_training_dir, split['website_training']['per_site'], split['seed'])
    if metadata != split['website_training']:
        raise ValueError('Website training source mismatch')
    records.extend({'method': row.method, 'url': row.url, 'headers': json.loads(row.headers), 'body': row.body, 'label': 'benign'}
                   for row in website.itertuples())
    if any(r.get('label') not in ('benign', 'malicious') or not isinstance(r.get('headers'), dict) for r in records):
        raise ValueError('Invalid lexical training row')
    texts = [request_text(r['method'], r['url'], r['headers'], r['body']) for r in records]
    labels = np.array([int(r['label'] == 'malicious') for r in records])
    vectorizer = HashingVectorizer(analyzer='char', ngram_range=(3, 5), n_features=2**18,
                                   alternate_sign=False, dtype=np.float32, norm='l2')
    model = SGDClassifier(loss='log_loss', class_weight='balanced', alpha=0.00001, max_iter=15, tol=0.001, random_state=42)
    model.fit(vectorizer.transform(texts), labels)
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    bundle_path = args.out_dir / 'candidate.pkl'
    joblib.dump({'vectorizer': vectorizer, 'model': model}, bundle_path)
    manifest = {'model_sha256': sha256(bundle_path), 'source_manifest_sha256': sha256(source_manifest),
                'base_split_sha256': sha256(split_path), 'dataset_sha256': split['dataset_sha256'],
                'website_training': metadata, 'source_rows': len(data), 'source_rows_excluded_reserved': len(data) - (len(records) - len(website)),
                'training_rows': len(records), 'benign_rows': int((labels == 0).sum()), 'malicious_rows': int((labels == 1).sum()),
                'input_code_sha256': sha256(Path(__file__).with_name('lexical_input.py')),
                'input_dependency_sha256': sha256(Path(__file__).with_name('additional_indicators.py')),
                'training_code_sha256': sha256(Path(__file__)),
                'warning': 'Offline experiment only; training source is exposed development data; scores are not calibrated.'}
    (args.out_dir / 'manifest.json').write_text(json.dumps(manifest, indent=2) + '\n')
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
