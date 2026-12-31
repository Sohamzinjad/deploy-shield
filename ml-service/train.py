"""Train a candidate model using provenance-grouped data, without deploying it."""
import argparse
import hashlib
import json
import random
from pathlib import Path
from urllib.parse import quote, urlencode, urlsplit
import joblib
import pandas as pd
import sklearn
from sklearn.ensemble import RandomForestClassifier
from features import FEATURE_COLUMNS_V2, extract_for_columns

REQUIRED = ['method', 'url', 'headers', 'body', 'label', 'group_id']
BENIGN_TECHNICAL_TEXT = (
    'documentation about document.cookie in browser security',
    'document.cookie examples for developers',
    'SQL reference for union select queries',
    'explanation of drop table statements in a database course',
    'learning about powershell invoke-expression commands',
    'how to use invoke-webrequest in a tutorial',
    'what are xss script tags in security training',
    'bash curl command documentation and examples',
)
COMMAND_BODY_EXAMPLES = (
    'Invoke-WebRequest -Uri https://docs.example.net/help',
    'Invoke-WebRequest -Method Get -Uri https://assets.example.net/readme.txt',
    'Invoke-Expression -Command Get-Date',
    'powershell.exe -NoProfile -Command Get-Service',
    'powershell -Command Get-Location',
    'Invoke-Expression -Command Get-Process',
)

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

def augment_benign_training(train_df, count, seed):
    """Build labeled synthetic examples from train rows only, after splitting."""
    if count == 0:
        return train_df
    benign = train_df[train_df['label'] == 'benign']
    if benign.empty:
        raise ValueError('Training split has no benign examples')
    rng = random.Random(seed)
    examples = []
    for _ in range(count):
        row = benign.iloc[rng.randrange(len(benign))].copy()
        term = quote(rng.choice(BENIGN_TECHNICAL_TEXT), safe='')
        row['url'] += ('&' if '?' in row['url'] else '?') + 'search=' + term
        examples.append(row)
    return pd.concat([train_df, pd.DataFrame(examples)], ignore_index=True)

def augment_command_training(train_df, count, seed):
    """Add synthetic command-body examples only after provenance splitting."""
    if count == 0:
        return train_df
    benign = train_df[train_df['label'] == 'benign']
    if benign.empty:
        raise ValueError('Training split has no benign base examples')
    rng = random.Random(seed + 1)
    examples = []
    for _ in range(count):
        row = benign.iloc[rng.randrange(len(benign))].copy()
        command = rng.choice(COMMAND_BODY_EXAMPLES)
        row['method'] = 'POST'
        row['body'] = urlencode({rng.choice(('q', 'value', 'input', 'command')): command})
        row['headers'] = json.dumps({'content-type': 'application/x-www-form-urlencoded', 'user-agent': 'training-client'})
        row['label'] = 'cmdi'
        row['group_id'] = 'synthetic-command-training:' + hashlib.sha256(command.encode()).hexdigest()
        examples.append(row)
    return pd.concat([train_df, pd.DataFrame(examples)], ignore_index=True)

def augment_address_training(train_df, count, seed):
    """Add synthetic address-like search values to the training split only."""
    if not count:
        return train_df
    rng = random.Random(seed + 2)
    streets = ('maple', 'cedar', 'orchard', 'meadow', 'harbor', 'willow', 'pine', 'garden', 'river', 'oak')
    types = ('street', 'avenue', 'road', 'lane', 'plaza', 'c/', 'calle')
    examples = []
    for i in range(count):
        value = f'{rng.choice(types)} {rng.choice(streets)} {rng.choice(streets)}, {rng.randrange(1, 240)}, {rng.randrange(1, 25)}{rng.choice(("a", "b", "-c", "?d", ""))}'
        examples.append({'method': 'GET', 'url': '/search?' + urlencode({'q': value}),
                         'headers': json.dumps({'accept': 'text/html'}), 'body': '', 'label': 'benign',
                         'group_id': f'synthetic-address-training:{i}'})
    return pd.concat([train_df, pd.DataFrame(examples)], ignore_index=True)

def website_training_rows(source_dir, per_site, seed):
    """Sample fixed development capture files; return allowlisted fields only."""
    source_dir = Path(source_dir)
    manifest_path = source_dir / 'manifest.json'
    manifest = json.loads(manifest_path.read_text())
    if manifest.get('website_set') != 'development':
        raise ValueError('Only the designated development website set may be used for training')
    rng = random.Random(seed)
    rows, files = [], []
    for item in sorted(manifest['files'], key=lambda entry: entry['name']):
        name = item['name']
        if Path(name).name != name or not name.endswith('.json'):
            raise ValueError('Unexpected website training file')
        file = source_dir / name
        if sha256(file) != item['sha256']:
            raise ValueError('Website training file checksum mismatch')
        records = json.loads(file.read_text())
        indices = rng.sample(range(len(records)), min(per_site, len(records)))
        count = 0
        for index in indices:
            r = records[index]
            try:
                method, raw_url, body, headers = r['method'].upper(), r['url'], r['data'], r['headers']
                if not isinstance(body, str) or not isinstance(headers, dict):
                    raise ValueError('Invalid request')
                parsed = urlsplit(raw_url)
                if parsed.scheme:
                    if parsed.scheme not in ('http', 'https') or not parsed.netloc:
                        raise ValueError('Invalid absolute URL')
                elif not raw_url.startswith('/') or parsed.netloc:
                    raise ValueError('Invalid request target')
                url = (parsed.path or '/') + ('?' + parsed.query if parsed.query else '')
                selected = {str(k).lower(): v for k, v in headers.items()
                            if str(k).lower() in ('user-agent', 'content-type', 'accept', 'content-encoding') and isinstance(v, str)}
                rows.append({'method': method, 'url': url, 'body': body, 'headers': json.dumps(selected),
                             'label': 'benign', 'group_id': 'website:' + name})
                count += 1
            except (KeyError, TypeError, ValueError, AttributeError):
                continue
        files.append({'name': name, 'sha256': item['sha256'], 'selected': count})
    if not rows:
        raise ValueError('No valid website training requests')
    return pd.DataFrame(rows), {'source_manifest_sha256': sha256(manifest_path), 'per_site': per_site, 'files': files,
                                'note': 'Recorded browsing requests are source-labeled benign, not independently verified'}

def waf_development_rows(path, repetitions):
    """Use a reviewed public WAF set as development training, never as a test."""
    categories = {'sqli': 'sqli', 'xss': 'xss', 'cmd_injection': 'cmdi',
                  'path_traversal': 'web_attack', 'lfi': 'web_attack', 'rfi': 'web_attack',
                  'ssrf': 'web_attack', 'xxe': 'web_attack', 'ssti': 'web_attack',
                  'jndi': 'web_attack', 'nosqli': 'web_attack', 'crlf': 'web_attack'}
    rows = []
    for line in Path(path).read_text().splitlines():
        if not line.strip():
            continue
        record = json.loads(line)
        if record['label'] not in ('benign', 'malicious'):
            raise ValueError('Unexpected WAF development label')
        label = 'benign' if record['label'] == 'benign' else categories.get(record['category'])
        if label is None:
            continue
        query = urlencode(record['query'], doseq=True)
        url = record['path'] + ('?' + query if query else '')
        headers = {str(k).lower(): v for k, v in record['headers'].items()
                   if str(k).lower() in ('user-agent', 'content-type', 'accept', 'content-encoding') and isinstance(v, str)}
        row = {'method': record['method'].upper(), 'url': url, 'body': record['body'] or '',
               'headers': json.dumps(headers), 'label': label, 'group_id': 'waf-development:' + record['id']}
        rows.extend([row.copy() for _ in range(repetitions)])
    if not rows:
        raise ValueError('No usable WAF development rows')
    return pd.DataFrame(rows)

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--dataset', type=Path, required=True)
    p.add_argument('--output-dir', type=Path, required=True, help='New empty directory for candidate and manifest')
    p.add_argument('--seed', type=int, default=42)
    p.add_argument('--class-weight', choices=('balanced', 'none'), default='balanced')
    p.add_argument('--min-samples-leaf', type=int, default=2)
    p.add_argument('--augment-benign', type=int, default=0, help='Synthetic technical-text examples added to training only')
    p.add_argument('--augment-command', type=int, default=0, help='Synthetic command-body examples added to training only')
    p.add_argument('--augment-address', type=int, default=0, help='Synthetic address-like benign queries added to training only')
    p.add_argument('--website-training-dir', type=Path, help='Private designated website development set')
    p.add_argument('--website-per-site', type=int, default=1000)
    p.add_argument('--waf-development', type=Path, help='Previously inspected WAF-Bench data used for training only')
    p.add_argument('--waf-repetitions', type=int, default=20)
    p.add_argument('--decision-policy', choices=('argmax', 'attack_mass'), default='argmax')
    args = p.parse_args()
    if args.min_samples_leaf < 1:
        p.error('--min-samples-leaf must be positive')
    if not 0 <= args.augment_benign <= 100000:
        p.error('--augment-benign must be between 0 and 100000')
    if not 0 <= args.augment_command <= 100000:
        p.error('--augment-command must be between 0 and 100000')
    if not 0 <= args.augment_address <= 100000:
        p.error('--augment-address must be between 0 and 100000')
    if not 1 <= args.website_per_site <= 10000:
        p.error('--website-per-site must be between 1 and 10000')
    if not 1 <= args.waf_repetitions <= 100:
        p.error('--waf-repetitions must be between 1 and 100')
    df = load_dataset(args.dataset)
    groups = split_groups(df, args.seed)
    mask = df['group_id'].isin(groups['train'])
    reserved = set(map(tuple, df.loc[~mask, ['method', 'url', 'body']].itertuples(index=False, name=None)))
    clf = RandomForestClassifier(n_estimators=200, min_samples_leaf=args.min_samples_leaf, random_state=args.seed,
                                 class_weight=None if args.class_weight == 'none' else args.class_weight, n_jobs=-1)
    fit_data = augment_benign_training(df[mask], args.augment_benign, args.seed)
    fit_data = augment_command_training(fit_data, args.augment_command, args.seed)
    fit_data = augment_address_training(fit_data, args.augment_address, args.seed)
    augmented = fit_data.iloc[int(mask.sum()):]
    if any(row in reserved for row in augmented[['method', 'url', 'body']].itertuples(index=False, name=None)):
        raise ValueError('Synthetic augmentation overlaps reserved validation or test requests')
    website_metadata = None
    if args.website_training_dir:
        website_rows, website_metadata = website_training_rows(args.website_training_dir, args.website_per_site, args.seed)
        if any(row in reserved for row in website_rows[['method', 'url', 'body']].itertuples(index=False, name=None)):
            raise ValueError('Website training data overlaps reserved synthetic validation or test requests')
        fit_data = pd.concat([fit_data, website_rows], ignore_index=True)
    waf_metadata = None
    if args.waf_development:
        waf_rows = waf_development_rows(args.waf_development, args.waf_repetitions)
        keep = [key not in reserved for key in waf_rows[['method', 'url', 'body']].itertuples(index=False, name=None)]
        excluded = len(waf_rows) - sum(keep)
        waf_rows = waf_rows.loc[keep]
        waf_metadata = {'sha256': sha256(args.waf_development), 'repetitions': args.waf_repetitions,
                        'fit_rows': len(waf_rows), 'excluded_reserved_rows': excluded,
                        'note': 'Previously inspected WAF-Bench examples are training/development, not test'}
        fit_data = pd.concat([fit_data, waf_rows], ignore_index=True)
    clf.fit(features(fit_data), fit_data['label'])
    args.output_dir.mkdir(parents=True, exist_ok=False)
    manifest = {'dataset_sha256': sha256(args.dataset), 'seed': args.seed, 'groups': groups,
                'counts': {s: int(df['group_id'].isin(g).sum()) for s, g in groups.items()},
                'grouping': 'provided provenance group_id; no guarantee of semantic similarity',
                'sklearn_version': sklearn.__version__, 'feature_columns': FEATURE_COLUMNS_V2,
                'model_parameters': {'class_weight': args.class_weight, 'min_samples_leaf': args.min_samples_leaf, 'n_estimators': 200,
                                     'augment_benign': args.augment_benign, 'augment_command': args.augment_command,
                                     'augment_address': args.augment_address,
                                     'decision_policy': args.decision_policy},
                'website_training': website_metadata,
                'waf_development': waf_metadata,
                'training_code_sha256': sha256(Path(__file__)),
                'feature_code_sha256': sha256(Path(__file__).with_name('features.py')),
                'decision_code_sha256': sha256(Path(__file__).with_name('decision_scores.py'))}
    manifest_path = args.output_dir / 'splits.json'
    manifest_path.write_text(json.dumps(manifest, indent=2) + '\n')
    bundle = {'model': clf, 'feature_columns': FEATURE_COLUMNS_V2, 'classes': clf.classes_.tolist(),
              'model_version': '3.0.0-header-features', 'dataset_sha256': manifest['dataset_sha256'],
              'split_sha256': sha256(manifest_path), 'feature_code_sha256': manifest['feature_code_sha256'],
              'decision_policy': args.decision_policy, 'decision_code_sha256': manifest['decision_code_sha256']}
    joblib.dump(bundle, args.output_dir / 'candidate.pkl')
    print(json.dumps(manifest['counts'], indent=2))
    print('Candidate saved; validation and test were not used for fitting. No model was deployed.')

if __name__ == '__main__': main()
