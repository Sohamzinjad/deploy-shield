"""Run a small, pinned CRS request corpus through the existing classifier."""
import argparse
import hashlib
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'ml-service'))
COMMIT = 'b8531dd5b73cff9adf30bc3f05cc393c25cbd3f2'
CASES = {'941100': [1, 3, 4], '942100': [1, 2], '932120': [1, 2, 4]}


def load_cases(path):
    import yaml
    actual = subprocess.check_output(['git', '-C', str(path), 'rev-parse', 'HEAD'], text=True).strip()
    if actual != COMMIT or subprocess.check_output(['git', '-C', str(path), 'status', '--porcelain'], text=True).strip():
        raise ValueError('CRS checkout must be clean and at pinned commit ' + COMMIT)
    cases = []
    for rule, ids in CASES.items():
        files = list((path / 'tests/regression/tests').glob(f'*/{rule}.yaml'))
        if len(files) != 1:
            raise ValueError('Expected one file for rule ' + rule)
        doc = yaml.safe_load(files[0].read_text())
        for test_id in ids:
            found = [t for t in doc['tests'] if t['test_id'] == test_id]
            if len(found) != 1 or len(found[0]['stages']) != 1:
                raise ValueError(f'Unexpected test shape: {rule}/{test_id}')
            stage = found[0]['stages'][0]
            log = stage['output']['log']
            expected = 'match' if int(rule) in log.get('expect_ids', []) else 'no_match' if int(rule) in log.get('no_expect_ids', []) else None
            if expected is None:
                raise ValueError(f'Missing rule expectation: {rule}/{test_id}')
            inp = stage['input']
            cases.append({'id': f'{rule}/{test_id}', 'rule_expectation': expected,
                          'description': found[0].get('desc', ''),
                          'request': {'method': inp['method'], 'url': inp['uri'],
                                      'headers': inp.get('headers', {}), 'body': str(inp.get('data', ''))}})
    return cases


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--crs', type=Path, required=True)
    p.add_argument('--model', type=Path, default=ROOT / 'ml-service/models/baseline.pkl')
    p.add_argument('--threshold', type=float, default=0.3)
    p.add_argument('--out', type=Path, required=True)
    p.add_argument('--baseline', type=Path, help='Optional approved behavior snapshot to compare')
    args = p.parse_args()
    if not 0 <= args.threshold <= 1: p.error('threshold must be between 0 and 1')
    import joblib
    import pandas as pd
    from features import model_feature_columns, extract_for_columns
    from decision_scores import decision_scores, model_policy
    cases = load_cases(args.crs)
    bundle = joblib.load(args.model)  # Trusted local artifacts only.
    columns = model_feature_columns(bundle)
    classifier = bundle['model']
    x = pd.DataFrame([extract_for_columns(**r['request'], columns=columns) for r in cases])[columns]
    probabilities = classifier.predict_proba(x)
    labels, scores, eligible = decision_scores(probabilities, classifier.classes_, model_policy(bundle))
    for i, case in enumerate(cases):
        label, score = str(labels[i]).lower(), float(scores[i])
        case['model'] = {'label': label, 'confidence': score, 'would_block': bool(eligible[i]) and score >= args.threshold}
        del case['request']
    model_hash = hashlib.sha256(args.model.read_bytes()).hexdigest()
    report = {'crs_commit': COMMIT, 'model_sha256': model_hash, 'threshold': args.threshold, 'cases': cases,
              'note': 'CRS rule expectations are contextual, not model ground truth. Results are descriptive.'}
    args.out.parent.mkdir(parents=True, exist_ok=True)
    with args.out.open('x', encoding='utf-8') as f: json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))
    if args.baseline:
        baseline = json.loads(args.baseline.read_text())
        actual = {c['id']: {'label': c['model']['label'], 'would_block': c['model']['would_block']} for c in cases}
        if baseline['model_sha256'] != model_hash or baseline['threshold'] != args.threshold or baseline['cases'] != actual:
            raise SystemExit('CRS baseline mismatch: inspect the report before accepting changes')


if __name__ == '__main__': main()
