"""Train a candidate model using provenance-grouped data, without deploying it."""
import argparse
import hashlib
import json
import random
from pathlib import Path
import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from features import FEATURE_COLUMNS_V2, extract_for_columns

REQUIRED = ['method', 'url', 'headers', 'body', 'label', 'group_id']

def sha256(path):
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()

def load_dataset(path):
    df = pd.read_csv(path, dtype=str, keep_default_na=False)
    if any(c not in df.columns for c in REQUIRED):
        raise ValueError('Dataset requires method, url, headers, body, label and provenance group_id; regenerate or provide reviewed groups')
    if df.empty or (df['label'].str.strip() == '').any() or (df['group_id'].str.strip() == '').any():
        raise ValueError('Labels and group_id must be non-empty')
    if 'benign' not in set(df['label']) or df['label'].nunique() < 2:
        raise ValueError('Dataset must include benign and at least one attack label')
    if (df.groupby('group_id')['label'].nunique() > 1).any():
        raise ValueError('Each provenance group must have a single label')
    keys = ['method', 'url', 'headers', 'body']
    if (df.groupby(keys, dropna=False)['label'].nunique() > 1).any() or (df.groupby(keys, dropna=False)['group_id'].nunique() > 1).any():
        raise ValueError('Identical requests have conflicting labels or group_ids; reconcile before splitting')
    return df.drop_duplicates(subset=keys + ['label', 'group_id']).reset_index(drop=True)

def split_groups(df, seed=42):
    rng = random.Random(seed)
    parts = {'train': [], 'validation': [], 'test': []}
    for label in sorted(df['label'].unique()):
        groups = sorted(df.loc[df['label'] == label, 'group_id'].unique().tolist())
        if len(groups) < 3:
            raise ValueError(f'Label {label!r} needs at least three distinct provenance groups')
        rng.shuffle(groups)
        n_test = max(1, round(len(groups) * 0.15))
        n_val = max(1, round(len(groups) * 0.15))
        parts['test'].extend(groups[:n_test])
        parts['validation'].extend(groups[n_test:n_test+n_val])
        parts['train'].extend(groups[n_test+n_val:])
    return {name: sorted(values) for name, values in parts.items()}

def features(df):
    return pd.DataFrame([extract_for_columns(r.method, r.url, r.headers, r.body, FEATURE_COLUMNS_V2)
                         for r in df.itertuples()])[FEATURE_COLUMNS_V2]

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dataset', type=Path, required=True)
    p.add_argument('--output-dir', type=Path, required=True, help='New empty directory for candidate and manifest')
    p.add_argument('--seed', type=int, default=42)
    args = p.parse_args()
    df = load_dataset(args.dataset)
    groups = split_groups(df, args.seed)
    mask = df['group_id'].isin(groups['train'])
    clf = RandomForestClassifier(n_estimators=200, min_samples_leaf=2, random_state=args.seed,
                                 class_weight='balanced', n_jobs=-1)
    clf.fit(features(df[mask]), df.loc[mask, 'label'])
    args.output_dir.mkdir(parents=True, exist_ok=False)
    manifest = {'dataset_sha256': sha256(args.dataset), 'seed': args.seed, 'groups': groups,
                'counts': {s: int(df['group_id'].isin(g).sum()) for s, g in groups.items()},
                'grouping': 'provided provenance group_id; no guarantee of semantic similarity',
                'sklearn_version': sklearn.__version__, 'feature_columns': FEATURE_COLUMNS_V2,
                'feature_code_sha256': sha256(Path(__file__).with_name('features.py'))}
    manifest_path = args.output_dir / 'splits.json'
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
    bundle = {'model': clf, 'feature_columns': FEATURE_COLUMNS_V2, 'classes': clf.classes_.tolist(),
              'model_version': '3.0.0-header-features', 'dataset_sha256': manifest['dataset_sha256'],
              'split_sha256': sha256(manifest_path), 'feature_code_sha256': manifest['feature_code_sha256']}
    joblib.dump(bundle, args.output_dir / 'candidate.pkl')
    print(json.dumps(manifest['counts'], indent=2))
    print('Candidate saved; validation and test were not used for fitting. No model was deployed.')

if __name__ == '__main__': main()
