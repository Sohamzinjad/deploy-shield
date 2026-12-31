"""Evaluate one validated candidate on the reserved test groups; never tune here."""
import argparse
import json
from pathlib import Path
import joblib
import numpy as np
from sklearn.metrics import classification_report, confusion_matrix
from train import features, load_dataset, sha256
from decision_scores import decision_scores, model_policy


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dataset', type=Path, required=True)
    p.add_argument('--candidate-dir', type=Path, required=True)
    p.add_argument('--validation-report', type=Path, required=True)
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    manifest_path = args.candidate_dir / 'splits.json'
    model_path = args.candidate_dir / 'candidate.pkl'
    manifest = json.loads(manifest_path.read_text())
    if manifest.get('feature_code_sha256') != sha256(Path(__file__).with_name('features.py')):
        raise ValueError('Feature extractor changed since candidate was trained')
    validation = json.loads(args.validation_report.read_text())
    bundle = joblib.load(model_path)  # trusted files only
    if manifest.get('decision_code_sha256') and (manifest['decision_code_sha256'] != sha256(Path(__file__).with_name('decision_scores.py')) or bundle.get('decision_code_sha256') != manifest['decision_code_sha256']):
        raise ValueError('Decision scorer changed since candidate was trained')
    if (sha256(args.dataset) != manifest['dataset_sha256'] or
        bundle.get('dataset_sha256') != manifest['dataset_sha256'] or
        bundle.get('split_sha256') != sha256(manifest_path) or
        validation.get('dataset_sha256') != manifest['dataset_sha256'] or
        validation.get('split_sha256') != sha256(manifest_path) or
        validation.get('model_sha256') != sha256(model_path) or
        validation.get('selection_split') != 'validation'):
        raise ValueError('Dataset, split, model and validation report must match')
    groups = manifest['groups']
    if any(set(groups[a]) & set(groups[b]) for a, b in [('train', 'validation'), ('train', 'test'), ('validation', 'test')]):
        raise ValueError('Split groups overlap')
    df = load_dataset(args.dataset)
    df = df[df['group_id'].isin(groups['test'])]
    clf = bundle['model']
    probabilities = clf.predict_proba(features(df))
    labels, scores, eligible = decision_scores(probabilities, clf.classes_, model_policy(bundle))
    pred = np.where(eligible & (scores >= validation['selected']['threshold']), labels, 'benign')
    actual = df['label'].to_numpy()
    labels_order = sorted(set(actual) | set(pred))
    report = {'dataset_sha256': manifest['dataset_sha256'], 'split_sha256': sha256(manifest_path),
              'model_sha256': sha256(model_path), 'validation_sha256': sha256(args.validation_report),
              'threshold': validation['selected']['threshold'], 'test_rows': len(df),
              'classification_report': classification_report(actual, pred, output_dict=True, zero_division=0),
              'confusion_labels': labels_order,
              'confusion_matrix': confusion_matrix(actual, pred, labels=labels_order).tolist(),
              'note': 'Held-out synthetic group test; not evidence of real-world accuracy.'}
    with args.out.open('x') as f: json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))


if __name__ == '__main__': main()
