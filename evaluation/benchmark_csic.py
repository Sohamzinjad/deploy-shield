"""Evaluate a trusted existing model on imported CSIC data; never trains."""
import argparse
import hashlib
import json
import math
import platform
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'ml-service'))


def wilson(n, total):
    if not total:
        return None
    z = 1.96
    p = n / total
    d = 1 + z*z/total
    center = (p + z*z/(2*total))/d
    margin = z * math.sqrt(p*(1-p)/total + z*z/(4*total*total))/d
    return [max(0, center-margin), min(1, center+margin)]


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dataset', type=Path, required=True)
    p.add_argument('--model', type=Path, default=ROOT / 'ml-service/models/baseline.pkl')
    p.add_argument('--threshold', type=float, default=0.30)
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    if not 0 <= args.threshold <= 1:
        p.error('threshold must be between 0 and 1')
    import joblib
    import pandas as pd
    import sklearn
    from features import model_feature_columns, extract_for_columns
    # Pickle/joblib can execute code: only load a trusted model artifact.
    bundle = joblib.load(args.model)
    columns = model_feature_columns(bundle)
    rows = [json.loads(line) for line in args.dataset.read_text(encoding='utf-8').splitlines() if line.strip()]
    if not rows or any(r['original_label'] not in ('normal', 'anomalous') for r in rows):
        raise ValueError('Expected non-empty CSIC normal/anomalous records')
    x = pd.DataFrame([extract_for_columns(r['method'], r['url'], r['headers'], r['body'], columns) for r in rows])[columns]
    clf = bundle['model']
    probs = clf.predict_proba(x)
    best = probs.argmax(axis=1)
    # Service rounds confidence to four decimals before gateway comparison.
    scores = [round(float(probs[i, j]), 4) for i, j in enumerate(best)]
    labels = [str(clf.classes_[j]).lower() for j in best]
    results = []
    for threshold in sorted(set([args.threshold, 0.3, 0.5, 0.8, 0.95])):
        for group in ('normal', 'anomalous'):
            indexes = [i for i, r in enumerate(rows) if r['original_label'] == group]
            count = sum(labels[i] != 'benign' and scores[i] >= threshold for i in indexes)
            results.append({'threshold': threshold, 'group': group, 'flagged': count, 'total': len(indexes),
                            'rate': count/len(indexes) if indexes else None, 'wilson_95': wilson(count, len(indexes))})
    breakdown = []
    for dimension, value_fn in [('method', lambda r: r['method']), ('body', lambda r: 'present' if r['body'] else 'empty')]:
        for value in sorted({value_fn(r) for r in rows}):
            for group in ('normal', 'anomalous'):
                ix = [i for i, r in enumerate(rows) if r['original_label'] == group and value_fn(r) == value]
                flagged = sum(labels[i] != 'benign' and scores[i] >= args.threshold for i in ix)
                breakdown.append({'dimension': dimension, 'value': value, 'group': group, 'flagged': flagged, 'total': len(ix)})
    report = {'model_sha256': hashlib.sha256(args.model.read_bytes()).hexdigest(),
              'dataset_sha256': hashlib.sha256(args.dataset.read_bytes()).hexdigest(),
              'python': platform.python_version(), 'sklearn': sklearn.__version__, 'pandas': pd.__version__,
              'classes': list(map(str, clf.classes_)), 'features': columns,
              'model_provenance': {'training_dataset_sha256': bundle.get('dataset_sha256'),
                                   'split_sha256': bundle.get('split_sha256'),
                                   'note': 'Bundle metadata only; independently verify provenance'},
              'limitations': ['Anomalous is not equivalent to malicious; flag rate is not attack recall.',
                              'Direct model inputs retain dataset headers and body; gateway input differs.',
                              'Threshold sweep is descriptive; do not tune on this held-out dataset.'],
              'results': results, 'breakdown_at_configured_threshold': breakdown}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open('x', encoding='utf-8') as f:
        json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))


if __name__ == '__main__':
    main()
