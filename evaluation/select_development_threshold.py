"""Select an experimental threshold using explicitly declared development reports."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'ml-service'))
from train import sha256


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--validation-report', type=Path, required=True)
    p.add_argument('--development-report', type=Path, action='append', required=True)
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    if len(args.development_report) < 2: p.error('At least two separate development sources are required')
    validation = json.loads(args.validation_report.read_text())
    if validation.get('selection_split') != 'validation': raise ValueError('Expected validation report')
    reports = [json.loads(path.read_text()) for path in args.development_report]
    source_hashes = [r.get('source_manifest_sha256') for r in reports]
    if None in source_hashes or len(set(source_hashes)) != len(source_hashes): raise ValueError('Development sources must be distinct')
    grids = []
    for report in reports:
        if (report.get('model_sha256') != validation['model_sha256'] or
            report.get('validation_sha256') != sha256(args.validation_report) or
            report.get('training_dataset_sha256') != validation['dataset_sha256'] or
            not report.get('development_sweep') or not report.get('comparison_model_sha256')):
            raise ValueError('Development report does not match validation candidate or lacks a comparison')
        grids.append({row['threshold']: row for row in report['development_sweep']})
    if len({r['comparison_model_sha256'] for r in reports}) != 1:
        raise ValueError('Development reports must compare the same reference model')
    eligible = []
    for threshold in sorted(set.intersection(*(set(g) for g in grids))):
        # Increasing the validation-selected cutoff preserves its validation FPR bound.
        if threshold < validation['selected']['threshold']: continue
        rows = [g[threshold] for g in grids]
        # A higher total recall can hide attacks that the reference detected but
        # the candidate misses. Missing paired counts is not evidence of safety.
        if all(row.get('baseline_malicious_lost') == 0 and
               row['benign_flagged'] <= row['baseline_benign_flagged'] for row in rows):
            eligible.append({'threshold': threshold, 'malicious_flagged': sum(row['malicious_flagged'] for row in rows),
                             'source_counts': rows})
    if not eligible or max(row['malicious_flagged'] for row in eligible) == 0:
        raise ValueError('No eligible threshold or no labeled malicious development examples')
    chosen = max(eligible, key=lambda row: (row['malicious_flagged'], row['threshold']))
    out = {'model_sha256': validation['model_sha256'], 'dataset_sha256': validation['dataset_sha256'],
           'split_sha256': validation['split_sha256'], 'selection_split': 'development',
           'decision_policy': validation.get('decision_policy', 'argmax'),
           'validation_sha256': sha256(args.validation_report),
           'development_source_manifest_hashes': source_hashes,
           'development_report_sha256': [sha256(path) for path in args.development_report],
           'selected': chosen,
           'warning': 'Development selection is not independent evidence or a production operating point.'}
    with args.out.open('x') as f: json.dump(out, f, indent=2)
    print(json.dumps(out, indent=2))


if __name__ == '__main__': main()
