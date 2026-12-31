"""Select a candidate threshold exclusively on the recorded validation groups."""
import argparse
import json
from pathlib import Path
import joblib
import numpy as np
from train import features, load_dataset, sha256
from decision_scores import decision_scores, model_policy

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dataset', type=Path, required=True)
    p.add_argument('--candidate-dir', type=Path, required=True)
    p.add_argument('--max-fpr', type=float, required=True)
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    if not 0 <= args.max_fpr <= 1: p.error('--max-fpr must be between 0 and 1')
    manifest_path = args.candidate_dir / 'splits.json'
    manifest = json.loads(manifest_path.read_text())
    if manifest.get('feature_code_sha256') != sha256(Path(__file__).with_name('features.py')):
        raise ValueError('Feature extractor changed since candidate was trained')
    bundle = joblib.load(args.candidate_dir / 'candidate.pkl')  # trusted files only
    if manifest.get('decision_code_sha256') and (manifest['decision_code_sha256'] != sha256(Path(__file__).with_name('decision_scores.py')) or bundle.get('decision_code_sha256') != manifest['decision_code_sha256']):
        raise ValueError('Decision scorer changed since candidate was trained')
    if sha256(args.dataset) != manifest['dataset_sha256'] or bundle.get('dataset_sha256') != manifest['dataset_sha256'] or bundle.get('split_sha256') != sha256(manifest_path):
        raise ValueError('Dataset, candidate and split manifest do not match')
    groups = manifest['groups']
    if any(set(groups[a]) & set(groups[b]) for a, b in [('train', 'validation'), ('train', 'test'), ('validation', 'test')]):
        raise ValueError('Split groups overlap')
    df = load_dataset(args.dataset)
    df = df[df['group_id'].isin(groups['validation'])]
    y = df['label'].to_numpy()
    if not (y == 'benign').any() or not (y != 'benign').any():
        raise ValueError('Validation requires benign and attack groups')
    clf = bundle['model']
    probabilities = clf.predict_proba(features(df))
    labels, scores, eligible = decision_scores(probabilities, clf.classes_, model_policy(bundle))
    rows = []
    for t in np.arange(.30, 1.001, .05):
        flagged = eligible & (scores >= round(t, 2))
        rows.append({'threshold': round(float(t), 2), 'fpr': float(flagged[y == 'benign'].mean()),
                     'attack_flag_rate': float(flagged[y != 'benign'].mean())})
    eligible = [r for r in rows if r['fpr'] <= args.max_fpr]
    if not eligible: raise ValueError('No validation threshold meets the requested false-positive budget')
    chosen = max(eligible, key=lambda r: (r['attack_flag_rate'], -r['threshold']))
    report = {'dataset_sha256': manifest['dataset_sha256'], 'split_sha256': sha256(manifest_path),
              'model_sha256': sha256(args.candidate_dir / 'candidate.pkl'), 'selection_split': 'validation',
              'max_fpr': args.max_fpr, 'validation_rows': len(df), 'decision_policy': bundle.get('decision_policy', 'argmax'),
              'selected': chosen, 'sweep': rows}
    with args.out.open('x') as f: json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))

if __name__ == '__main__': main()
