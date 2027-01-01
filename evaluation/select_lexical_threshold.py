"""Select an offline lexical cutoff with zero new benign flags on development sources."""
import argparse
import json
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'ml-service'))
from train import sha256


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--development-report', type=Path, action='append', required=True)
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    if len(args.development_report) < 2: p.error('At least two development sources are required')
    reports = [json.loads(path.read_text()) for path in args.development_report]
    source_hashes = [r.get('source_manifest_sha256') for r in reports]
    if None in source_hashes or len(set(source_hashes)) != len(source_hashes): raise ValueError('Development sources must be distinct')
    for key in ('lexical_model_sha256', 'lexical_training_source_manifest_sha256', 'lexical_baseline_fingerprint'):
        if not reports[0].get(key) or any(r.get(key) != reports[0][key] for r in reports): raise ValueError('Development report mismatch')
    if any(not r.get('lexical_development_mode') or not r.get('lexical_development_sweep') or not r.get('compare_with_refinement') for r in reports):
        raise ValueError('Reports must be paired lexical development sweeps')
    grids = [{row['threshold']: row for row in r['lexical_development_sweep']} for r in reports]
    eligible = []
    for threshold in sorted(set.intersection(*(set(g) for g in grids))):
        rows = [g[threshold] for g in grids]
        if all(row['new_benign_flagged'] == 0 for row in rows):
            eligible.append({'threshold': threshold, 'new_malicious_flagged': sum(r['new_malicious_flagged'] for r in rows),
                             'source_counts': rows})
    if not eligible or max(r['new_malicious_flagged'] for r in eligible) == 0:
        raise ValueError('No cutoff adds attacks without new benign flags on every development source')
    chosen = max(eligible, key=lambda r: (r['new_malicious_flagged'], r['threshold']))
    result = {'lexical_model_sha256': reports[0]['lexical_model_sha256'],
              'lexical_training_source_manifest_sha256': reports[0]['lexical_training_source_manifest_sha256'],
              'baseline_fingerprint': reports[0]['lexical_baseline_fingerprint'],
              'development_source_manifest_hashes': source_hashes,
              'development_report_sha256': [sha256(path) for path in args.development_report],
              'selected': chosen, 'warning': 'Development selection is not independent evidence or a production cutoff.'}
    with args.out.open('x') as f: json.dump(result, f, indent=2)
    print(json.dumps(result, indent=2))


if __name__ == '__main__': main()
