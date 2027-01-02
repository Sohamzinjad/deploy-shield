"""Score pinned public web traffic and synthetic WAF requests without replaying them."""
import argparse
import hashlib
import json
import sys
from collections import Counter
from pathlib import Path
from urllib.parse import urlencode, urlsplit, parse_qsl

import joblib
import numpy as np
import pandas as pd

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / 'ml-service'))
from features import extract_for_columns, model_feature_columns
from decision_scores import decision_scores, model_policy
from train import augment_address_training, augment_benign_training, augment_command_training, load_dataset, sha256, website_training_rows, waf_development_rows
from payload_overlap import payload_key, training_payload_keys
from shadow_indicators import indicators
from additional_indicators import indicators as extra_indicators
from refinement_indicators import indicators as refinement_indicators
from structural_indicators import indicators as structural_indicators
from sqli_indicators import indicators as sqli_indicators
from boolean_sqli_indicators import indicators as boolean_sqli_indicators
from numeric_sqli_indicators import indicators as numeric_sqli_indicators
from sqli_probe_indicators import indicators as sqli_probe_indicators
from sqli_boolean_probe import indicators as sqli_boolean_probe
from sqli_quote_probe import indicators as sqli_quote_probe
from sqli_control_probe import indicators as sqli_control_probe
from sqli_order_probe import indicators as sqli_order_probe
from sqli_having_probe import indicators as sqli_having_probe
from sqli_case_probe import indicators as sqli_case_probe
from sqli_comment_probe import indicators as sqli_comment_probe
from sqli_function_probe import indicators as sqli_function_probe
from sqli_path_probe import indicators as sqli_path_probe
from lexical_input import request_text
from normalize_wamm import values as request_values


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
    try:
        wp_rest_query = any(k.lower() == 'rest_route' and v.startswith('/')
                            for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True, max_num_fields=256))
    except ValueError:
        wp_rest_query = False
    return (wp_rest_query or '/api/' in path or path.endswith('/api') or '/wp-json/' in path or
            path.endswith('/wp-json') or path.endswith('/xmlrpc.php') or
            path.endswith('/wp-admin/admin-ajax.php') or 'graphql' in path or 'json' in content_type)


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
    p.add_argument('--rescue-candidate-dir', type=Path, help='Experimental training-subset model; offline scoring only')
    p.add_argument('--rescue-threshold', type=float, help='Frozen additional attack score threshold')
    p.add_argument('--rescue-development-manifest', type=Path, action='append', default=[], help='Sources used to choose rescue threshold')
    p.add_argument('--rescue-development-mode', action='store_true', help='Mark source as development while choosing rescue threshold')
    p.add_argument('--shadow-indicators', action='store_true', help='Apply experimental offline URL indicators')
    p.add_argument('--shadow-development-mode', action='store_true', help='Mark indicator selection as development')
    p.add_argument('--shadow-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--compare-with-rescue', action='store_true', help='Compare against the primary candidate plus its rescue model')
    p.add_argument('--extra-indicators', action='store_true', help='Apply offline bounded URL/body indicators')
    p.add_argument('--extra-development-mode', action='store_true')
    p.add_argument('--extra-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--compare-with-shadow', action='store_true', help='Include the existing URL indicators in the comparison')
    p.add_argument('--refinement-indicators', action='store_true', help='Apply additional offline indicators')
    p.add_argument('--refinement-development-mode', action='store_true')
    p.add_argument('--refinement-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--compare-with-extra', action='store_true', help='Include prior URL/body indicators in comparison')
    p.add_argument('--compare-with-refinement', action='store_true', help='Include prior refinement indicators in comparison')
    p.add_argument('--lexical-candidate-dir', type=Path, help='Offline lexical experiment bundle')
    p.add_argument('--lexical-source-dir', type=Path, help='Original lexical training source for overlap checks')
    p.add_argument('--lexical-development-mode', action='store_true', help='Report a development-only lexical cutoff sweep')
    p.add_argument('--lexical-selection-report', type=Path, help='Frozen development-selected lexical cutoff')
    p.add_argument('--aux-lexical-candidate-dir', type=Path, help='Second offline lexical experiment')
    p.add_argument('--aux-lexical-source-dir', type=Path, help='Second lexical training source for overlap checks')
    p.add_argument('--aux-lexical-development-mode', action='store_true')
    p.add_argument('--aux-lexical-selection-report', type=Path)
    p.add_argument('--structural-indicators', action='store_true', help='Apply bounded structural signals offline')
    p.add_argument('--structural-development-mode', action='store_true')
    p.add_argument('--structural-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--sqli-indicators', action='store_true')
    p.add_argument('--sqli-development-mode', action='store_true')
    p.add_argument('--sqli-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--boolean-sqli-indicators', action='store_true')
    p.add_argument('--boolean-sqli-development-mode', action='store_true')
    p.add_argument('--boolean-sqli-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--numeric-sqli-indicators', action='store_true')
    p.add_argument('--numeric-sqli-development-mode', action='store_true')
    p.add_argument('--numeric-sqli-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--sqli-probe-indicators', action='store_true')
    p.add_argument('--sqli-probe-development-mode', action='store_true')
    p.add_argument('--sqli-probe-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--sqli-boolean-probe', action='store_true')
    p.add_argument('--sqli-boolean-probe-development-mode', action='store_true')
    p.add_argument('--sqli-boolean-probe-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--sqli-quote-probe', action='store_true')
    p.add_argument('--sqli-quote-probe-development-mode', action='store_true')
    p.add_argument('--sqli-quote-probe-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--sqli-control-probe', action='store_true')
    p.add_argument('--sqli-control-probe-development-mode', action='store_true')
    p.add_argument('--sqli-control-probe-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--sqli-order-probe', action='store_true')
    p.add_argument('--sqli-order-probe-development-mode', action='store_true')
    p.add_argument('--sqli-order-probe-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--sqli-having-probe', action='store_true')
    p.add_argument('--sqli-having-probe-development-mode', action='store_true')
    p.add_argument('--sqli-having-probe-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--sqli-case-probe', action='store_true')
    p.add_argument('--sqli-case-probe-development-mode', action='store_true')
    p.add_argument('--sqli-case-probe-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--sqli-comment-probe', action='store_true')
    p.add_argument('--sqli-comment-probe-development-mode', action='store_true')
    p.add_argument('--sqli-comment-probe-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--sqli-function-probe', action='store_true')
    p.add_argument('--sqli-function-probe-development-mode', action='store_true')
    p.add_argument('--sqli-function-probe-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--sqli-path-probe', action='store_true')
    p.add_argument('--sqli-path-probe-development-mode', action='store_true')
    p.add_argument('--sqli-path-probe-development-manifest', type=Path, action='append', default=[])
    p.add_argument('--development-sweep', action='store_true', help='Inspect thresholds on development data only; never use on a final holdout')
    p.add_argument('--out', type=Path, required=True)
    args = p.parse_args()
    source = json.loads((args.source_dir / 'manifest.json').read_text())
    if (args.shadow_indicators or args.extra_indicators or args.refinement_indicators or args.structural_indicators or args.sqli_indicators or args.boolean_sqli_indicators or args.numeric_sqli_indicators or args.sqli_probe_indicators or args.sqli_boolean_probe or args.sqli_quote_probe or args.sqli_control_probe or args.sqli_order_probe or args.sqli_having_probe or args.sqli_case_probe or args.sqli_comment_probe or args.sqli_function_probe or args.sqli_path_probe) and args.development_sweep:
        raise ValueError('Primary threshold sweep does not include shadow indicators')
    shadow_hashes = [sha256(path) for path in args.shadow_development_manifest]
    if args.shadow_indicators and not args.shadow_development_mode:
        if len(set(shadow_hashes)) < 2: raise ValueError('Final shadow scoring requires development manifests')
        if sha256(args.source_dir / 'manifest.json') in shadow_hashes:
            raise ValueError('Shadow development source cannot be reused as an independent test')
    extra_hashes = [sha256(path) for path in args.extra_development_manifest]
    if args.extra_indicators and not args.extra_development_mode:
        if len(set(extra_hashes)) < 2: raise ValueError('Final extra scoring requires development manifests')
        if sha256(args.source_dir / 'manifest.json') in extra_hashes:
            raise ValueError('Extra development source cannot be reused as an independent test')
    refinement_hashes = [sha256(path) for path in args.refinement_development_manifest]
    if args.refinement_indicators and not args.refinement_development_mode:
        if len(set(refinement_hashes)) < 2: raise ValueError('Final refinement scoring requires development manifests')
        if sha256(args.source_dir / 'manifest.json') in refinement_hashes:
            raise ValueError('Refinement development source cannot be reused as an independent test')
    structural_hashes = [sha256(path) for path in args.structural_development_manifest]
    if args.structural_indicators and not args.structural_development_mode:
        if len(set(structural_hashes)) < 2: raise ValueError('Final structural scoring requires development manifests')
        if sha256(args.source_dir / 'manifest.json') in structural_hashes:
            raise ValueError('Structural development source cannot be reused as an independent test')
    sqli_hashes = [sha256(path) for path in args.sqli_development_manifest]
    if args.sqli_indicators:
        if not args.structural_indicators or not args.compare_candidate_dir or not args.compare_validation_report:
            raise ValueError('SQLi scoring requires the structural baseline and comparison model')
        if not args.sqli_development_mode:
            if len(set(sqli_hashes)) < 2: raise ValueError('Final SQLi scoring requires development manifests')
            if sha256(args.source_dir / 'manifest.json') in sqli_hashes:
                raise ValueError('SQLi development source cannot be reused as an independent test')
    boolean_hashes = [sha256(path) for path in args.boolean_sqli_development_manifest]
    if args.boolean_sqli_indicators:
        if not args.sqli_indicators: raise ValueError('Boolean SQLi scoring requires the prior SQLi baseline')
        if not args.boolean_sqli_development_mode:
            if len(set(boolean_hashes)) < 2: raise ValueError('Final Boolean SQLi scoring requires development manifests')
            if sha256(args.source_dir / 'manifest.json') in boolean_hashes:
                raise ValueError('Boolean SQLi development source cannot be reused as an independent test')
    numeric_hashes = [sha256(path) for path in args.numeric_sqli_development_manifest]
    if args.numeric_sqli_indicators:
        if not args.boolean_sqli_indicators: raise ValueError('Numeric SQLi scoring requires the prior Boolean SQLi baseline')
        if not args.numeric_sqli_development_mode:
            if len(set(numeric_hashes)) < 2: raise ValueError('Final numeric SQLi scoring requires development manifests')
            if sha256(args.source_dir / 'manifest.json') in numeric_hashes:
                raise ValueError('Numeric SQLi development source cannot be reused as an independent test')
    probe_hashes = [sha256(path) for path in args.sqli_probe_development_manifest]
    if args.sqli_probe_indicators:
        if not args.numeric_sqli_indicators: raise ValueError('SQLi probe scoring requires the numeric SQLi baseline')
        if not args.sqli_probe_development_mode:
            if len(set(probe_hashes)) < 2: raise ValueError('Final SQLi probe scoring requires development manifests')
            if sha256(args.source_dir / 'manifest.json') in probe_hashes:
                raise ValueError('SQLi probe development source cannot be reused as an independent test')
    boolean_probe_hashes = [sha256(path) for path in args.sqli_boolean_probe_development_manifest]
    if args.sqli_boolean_probe:
        if not args.sqli_probe_indicators: raise ValueError('Boolean probe scoring requires the prior SQLi probe baseline')
        if not args.sqli_boolean_probe_development_mode:
            if len(set(boolean_probe_hashes)) < 2: raise ValueError('Final Boolean probe scoring requires development manifests')
            if sha256(args.source_dir / 'manifest.json') in boolean_probe_hashes:
                raise ValueError('Boolean probe development source cannot be reused as an independent test')
    quote_probe_hashes = [sha256(path) for path in args.sqli_quote_probe_development_manifest]
    if args.sqli_quote_probe:
        if not args.sqli_boolean_probe: raise ValueError('Quote probe scoring requires the prior Boolean probe baseline')
        if not args.sqli_quote_probe_development_mode:
            if len(set(quote_probe_hashes)) < 2: raise ValueError('Final quote probe scoring requires development manifests')
            if sha256(args.source_dir / 'manifest.json') in quote_probe_hashes:
                raise ValueError('Quote probe development source cannot be reused as an independent test')
    control_probe_hashes = [sha256(path) for path in args.sqli_control_probe_development_manifest]
    if args.sqli_control_probe:
        if not args.sqli_quote_probe: raise ValueError('Control probe scoring requires the prior quote probe baseline')
        if not args.sqli_control_probe_development_mode:
            if len(set(control_probe_hashes)) < 2: raise ValueError('Final control probe scoring requires development manifests')
            if sha256(args.source_dir / 'manifest.json') in control_probe_hashes:
                raise ValueError('Control probe development source cannot be reused as an independent test')
    order_hashes = [sha256(path) for path in args.sqli_order_probe_development_manifest]
    if args.sqli_order_probe:
        if not args.sqli_control_probe: raise ValueError('Order probe scoring requires the prior control probe baseline')
        if not args.sqli_order_probe_development_mode:
            if len(set(order_hashes)) < 2: raise ValueError('Final order probe scoring requires development manifests')
            if sha256(args.source_dir / 'manifest.json') in order_hashes:
                raise ValueError('Order probe development source cannot be reused as an independent test')
    having_hashes = [sha256(path) for path in args.sqli_having_probe_development_manifest]
    if args.sqli_having_probe:
        if not args.sqli_order_probe: raise ValueError('Having probe scoring requires the prior order probe baseline')
        if not args.sqli_having_probe_development_mode:
            if len(set(having_hashes)) < 2: raise ValueError('Final having probe scoring requires development manifests')
            if sha256(args.source_dir / 'manifest.json') in having_hashes:
                raise ValueError('Having probe development source cannot be reused as an independent test')
    case_hashes = [sha256(path) for path in args.sqli_case_probe_development_manifest]
    if args.sqli_case_probe:
        if not args.sqli_having_probe: raise ValueError('Case probe scoring requires the prior having probe baseline')
        if not args.sqli_case_probe_development_mode:
            if len(set(case_hashes)) < 2: raise ValueError('Final case probe scoring requires development manifests')
            if sha256(args.source_dir / 'manifest.json') in case_hashes:
                raise ValueError('Case probe development source cannot be reused as an independent test')
    comment_hashes = [sha256(path) for path in args.sqli_comment_probe_development_manifest]
    if args.sqli_comment_probe:
        if not args.sqli_case_probe: raise ValueError('Comment probe scoring requires the prior case probe baseline')
        if not args.sqli_comment_probe_development_mode:
            if len(set(comment_hashes)) < 2: raise ValueError('Final comment probe scoring requires development manifests')
            if sha256(args.source_dir / 'manifest.json') in comment_hashes:
                raise ValueError('Comment probe development source cannot be reused as an independent test')
    function_hashes = [sha256(path) for path in args.sqli_function_probe_development_manifest]
    if args.sqli_function_probe:
        if not args.sqli_comment_probe: raise ValueError('Function probe scoring requires the prior comment probe baseline')
        if not args.sqli_function_probe_development_mode:
            if len(set(function_hashes)) < 2: raise ValueError('Final function probe scoring requires development manifests')
            if sha256(args.source_dir / 'manifest.json') in function_hashes:
                raise ValueError('Function probe development source cannot be reused as an independent test')
    path_hashes = [sha256(path) for path in args.sqli_path_probe_development_manifest]
    if args.sqli_path_probe:
        if not args.sqli_function_probe: raise ValueError('Path probe scoring requires the prior function probe baseline')
        if not args.sqli_path_probe_development_mode:
            if len(set(path_hashes)) < 2: raise ValueError('Final path probe scoring requires development manifests')
            if sha256(args.source_dir / 'manifest.json') in path_hashes:
                raise ValueError('Path probe development source cannot be reused as an independent test')
    for item in source['files']:
        if Path(item['name']).name != item['name'] or sha256(args.source_dir / item['name']) != item['sha256']:
            raise ValueError('Invalid external source filename or checksum')
    model_path = args.candidate_dir / 'candidate.pkl'
    split_path = args.candidate_dir / 'splits.json'
    split = json.loads(split_path.read_text())
    val = json.loads(args.validation_report.read_text())
    if (sha256(args.dataset) != split['dataset_sha256'] or val['split_sha256'] != sha256(split_path)
        or val['dataset_sha256'] != split['dataset_sha256'] or val['model_sha256'] != sha256(model_path)
        or val['selection_split'] not in ('validation', 'development')):
        raise ValueError('Candidate, data, split and validation report must match')
    if val['selection_split'] == 'development' and sha256(args.source_dir / 'manifest.json') in val.get('development_source_manifest_hashes', []):
        raise ValueError('Development source cannot be reused as an independent test')
    if split.get('training_code_sha256') != sha256(ROOT / 'ml-service/train.py'):
        raise ValueError('Training code changed; cannot reconstruct training samples for overlap checks')
    bundle = joblib.load(model_path)  # Only use trusted candidate files.
    if bundle.get('split_sha256') != sha256(split_path):
        raise ValueError('Candidate split mismatch')
    columns = model_feature_columns(bundle)
    if bool(args.lexical_candidate_dir) != bool(args.lexical_source_dir):
        raise ValueError('Lexical model and original training source are both required')
    lexical_manifest = None
    lexical_keys, lexical_values = set(), set()
    if args.lexical_candidate_dir:
        lexical_manifest = json.loads((args.lexical_candidate_dir / 'manifest.json').read_text())
        lex_source_manifest = args.lexical_source_dir / 'manifest.json'
        lex_model_path = args.lexical_candidate_dir / 'candidate.pkl'
        if (lexical_manifest['model_sha256'] != sha256(lex_model_path) or
            lexical_manifest['source_manifest_sha256'] != sha256(lex_source_manifest) or
            lexical_manifest['base_split_sha256'] != sha256(split_path) or
            lexical_manifest['dataset_sha256'] != split['dataset_sha256'] or
            lexical_manifest.get('website_training') != split.get('website_training') or
            lexical_manifest['input_code_sha256'] != sha256(ROOT / 'evaluation/lexical_input.py') or
            lexical_manifest['input_dependency_sha256'] != sha256(ROOT / 'evaluation/additional_indicators.py') or
            lexical_manifest['training_code_sha256'] != sha256(ROOT / 'evaluation/train_lexical_candidate.py')):
            raise ValueError('Lexical model provenance mismatch')
        lex_source = json.loads(lex_source_manifest.read_text())
        lex_rows = []
        for item in lex_source['files']:
            path = args.lexical_source_dir / item['name']
            if path.name != 'independent-http.jsonl' or sha256(path) != item['sha256']:
                raise ValueError('Invalid lexical training source')
            lex_rows.extend(json.loads(line) for line in path.read_text().splitlines() if line.strip())
        lexical_keys = {request_key(r['method'].upper(), target(r['url']), r['body']) for r in lex_rows}
        lexical_values = training_payload_keys(pd.DataFrame(lex_rows))
        if args.lexical_development_mode == bool(args.lexical_selection_report):
            raise ValueError('Choose lexical development mode or a frozen selection report')
        if args.lexical_development_mode and not args.compare_with_refinement:
            raise ValueError('Lexical selection requires comparison with the complete prior candidate')
        if sha256(args.source_dir / 'manifest.json') == lexical_manifest['source_manifest_sha256']:
            raise ValueError('Lexical training source cannot be evaluated as an independent source')
    if bool(args.aux_lexical_candidate_dir) != bool(args.aux_lexical_source_dir):
        raise ValueError('Auxiliary lexical model and training source are both required')
    if not args.aux_lexical_candidate_dir and (args.aux_lexical_development_mode or args.aux_lexical_selection_report):
        raise ValueError('Auxiliary scoring requires an auxiliary candidate')
    aux_manifest = None
    if args.aux_lexical_candidate_dir:
        if not args.lexical_candidate_dir or not args.lexical_selection_report or args.lexical_development_mode:
            raise ValueError('Auxiliary scoring requires a frozen prior lexical candidate')
        if args.aux_lexical_development_mode == bool(args.aux_lexical_selection_report):
            raise ValueError('Choose auxiliary development mode or a frozen selection report')
        aux_manifest = json.loads((args.aux_lexical_candidate_dir / 'manifest.json').read_text())
        aux_source_manifest = args.aux_lexical_source_dir / 'manifest.json'
        aux_path = args.aux_lexical_candidate_dir / 'candidate.pkl'
        if (aux_manifest['model_sha256'] != sha256(aux_path) or
            aux_manifest['source_manifest_sha256'] != sha256(aux_source_manifest) or
            aux_manifest['base_split_sha256'] != sha256(split_path) or
            aux_manifest['dataset_sha256'] != split['dataset_sha256'] or
            aux_manifest.get('website_training') != split.get('website_training') or
            aux_manifest['input_code_sha256'] != sha256(ROOT / 'evaluation/lexical_input.py') or
            aux_manifest['input_dependency_sha256'] != sha256(ROOT / 'evaluation/additional_indicators.py') or
            aux_manifest['training_code_sha256'] != sha256(ROOT / 'evaluation/train_lexical_candidate.py')):
            raise ValueError('Auxiliary lexical model provenance mismatch')
        if sha256(args.source_dir / 'manifest.json') == aux_manifest['source_manifest_sha256']:
            raise ValueError('Auxiliary lexical training source cannot be evaluated')
        aux_source = json.loads(aux_source_manifest.read_text())
        aux_rows = []
        for item in aux_source['files']:
            path = args.aux_lexical_source_dir / item['name']
            if path.name != 'independent-http.jsonl' or sha256(path) != item['sha256']:
                raise ValueError('Invalid auxiliary lexical training source')
            aux_rows.extend(json.loads(line) for line in path.read_text().splitlines() if line.strip())
        lexical_keys.update(request_key(r['method'].upper(), target(r['url']), r['body']) for r in aux_rows)
        lexical_values.update(training_payload_keys(pd.DataFrame(aux_rows)))
    dataset = load_dataset(args.dataset)
    training = dataset[dataset['group_id'].isin(split['groups']['train'])]
    count = split.get('model_parameters', {}).get('augment_benign', 0)
    training = augment_benign_training(training, count, split['seed'])
    training = augment_command_training(training, split.get('model_parameters', {}).get('augment_command', 0), split['seed'])
    training = augment_address_training(training, split.get('model_parameters', {}).get('augment_address', 0), split['seed'])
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
    training_values = None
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
                if args.lexical_candidate_dir and request_key(method, url, body) in lexical_keys:
                    rejected['lexical_exact_train_overlap'] += 1
                    continue
                if args.lexical_candidate_dir and any(payload_key(value) in lexical_values for value in request_values({'url': url, 'body': body})):
                    rejected['lexical_payload_train_overlap'] += 1
                    rejected['lexical_payload_train_overlap_' + label] += 1
                    continue
                if 'payload_key' in record:
                    values = [v for k, v in parse_qsl(urlsplit(url).query, keep_blank_values=True) if k == 'q']
                    if len(values) != 1 or payload_key(values[0]) != record['payload_key']:
                        raise ValueError('Invalid payload fingerprint')
                    if training_values is None:
                        training_values = training_payload_keys(training)
                    if record['payload_key'] in training_values:
                        rejected['payload_train_overlap'] += 1
                        rejected['payload_train_overlap_' + label] += 1
                        continue
                declared_kind = source.get('dataset_kind')
                kind = declared_kind if synthetic and declared_kind in ('api_dataset', 'mixed_http') else ('synthetic' if synthetic else 'recorded')
                all_rows.append({'source': file.name, 'kind': kind,
                                 'label': label, 'api_like': kind == 'api_dataset' or api_like(url, headers),
                                 'category': record.get('category') if synthetic else None,
                                 'payload_key': record.get('payload_key'),
                                 'shadow_indicators': indicators(url) if args.shadow_indicators else None,
                                 'extra_indicators': extra_indicators(url, headers, body) if args.extra_indicators else None,
                                 'refinement_indicators': refinement_indicators(url, headers, body) if args.refinement_indicators else None,
                                 'structural_indicators': structural_indicators(url, headers, body) if args.structural_indicators else None,
                                 'sqli_indicators': sqli_indicators(url, headers, body) if args.sqli_indicators else None,
                                 'boolean_sqli_indicators': boolean_sqli_indicators(url, headers, body) if args.boolean_sqli_indicators else None,
                                 'numeric_sqli_indicators': numeric_sqli_indicators(url, headers, body) if args.numeric_sqli_indicators else None,
                                 'sqli_probe_indicators': sqli_probe_indicators(url, headers, body) if args.sqli_probe_indicators else None,
                                 'sqli_boolean_probe': sqli_boolean_probe(url, headers, body) if args.sqli_boolean_probe else None,
                                 'sqli_quote_probe': sqli_quote_probe(url, headers, body) if args.sqli_quote_probe else None,
                                 'sqli_control_probe': sqli_control_probe(url, headers, body) if args.sqli_control_probe else None,
                                 'sqli_order_probe': sqli_order_probe(url, headers, body) if args.sqli_order_probe else None,
                                 'sqli_having_probe': sqli_having_probe(url, headers, body) if args.sqli_having_probe else None,
                                 'sqli_case_probe': sqli_case_probe(url, headers, body) if args.sqli_case_probe else None,
                                 'sqli_comment_probe': sqli_comment_probe(url, headers, body) if args.sqli_comment_probe else None,
                                 'sqli_function_probe': sqli_function_probe(url, headers, body) if args.sqli_function_probe else None,
                                 'sqli_path_probe': sqli_path_probe(url, headers, body) if args.sqli_path_probe else None,
                                 'lexical_text': request_text(method, url, headers, body) if args.lexical_candidate_dir else None,
                                 'features': extract_for_columns(method, url, headers, body, columns)})
            except (KeyError, TypeError, ValueError, AttributeError):
                rejected['invalid'] += 1
    if not all_rows: raise ValueError('No evaluable requests')
    x = pd.DataFrame([r['features'] for r in all_rows])[columns]
    clf = bundle['model']
    probabilities = clf.predict_proba(x)
    classes, scores, eligible = decision_scores(probabilities, clf.classes_, model_policy(bundle))
    threshold = float(val['selected']['threshold'])
    flagged = eligible & (scores >= threshold)
    rescue_model_sha256 = None
    rescue_flags = None
    if bool(args.rescue_candidate_dir) != (args.rescue_threshold is not None):
        raise ValueError('Rescue candidate and threshold must be supplied together')
    if args.rescue_candidate_dir:
        if args.development_sweep or not 0 <= args.rescue_threshold <= 1:
            raise ValueError('Rescue threshold must be in [0,1] and cannot use the primary threshold sweep')
        development_hashes = [sha256(path) for path in args.rescue_development_manifest]
        if not args.rescue_development_mode and len(set(development_hashes)) < 2:
            raise ValueError('Final rescue scoring requires at least two development manifests')
        if sha256(args.source_dir / 'manifest.json') in development_hashes:
            raise ValueError('Rescue development source cannot be reused as an independent test')
        rescue_path = args.rescue_candidate_dir / 'candidate.pkl'
        rescue_split_path = args.rescue_candidate_dir / 'splits.json'
        rescue_split = json.loads(rescue_split_path.read_text())
        rp, cp = rescue_split['model_parameters'], split['model_parameters']
        if (rescue_split['dataset_sha256'] != split['dataset_sha256'] or
            rescue_split['groups'] != split['groups'] or rescue_split['seed'] != split['seed'] or
            {k: v for k, v in rp.items() if k != 'augment_address'} !=
            {k: v for k, v in cp.items() if k != 'augment_address'} or
            rp.get('augment_address', 0) != 0 or
            any(rescue_split.get(k) != split.get(k) for k in ('training_code_sha256', 'website_training', 'waf_development'))):
            raise ValueError('Rescue training must be the verified address-free subset')
        rescue = joblib.load(rescue_path)
        if rescue.get('split_sha256') != sha256(rescue_split_path) or model_feature_columns(rescue) != columns:
            raise ValueError('Rescue candidate feature schema or split mismatch')
        rescue_probs = rescue['model'].predict_proba(x)
        _, rescue_scores, rescue_eligible = decision_scores(rescue_probs, rescue['model'].classes_, model_policy(rescue))
        rescue_flags = rescue_eligible & (rescue_scores >= args.rescue_threshold)
        flagged |= rescue_flags
        rescue_model_sha256 = sha256(rescue_path)
    shadow_flags = None
    if args.shadow_indicators:
        shadow_flags = np.array([any(r['shadow_indicators'].values()) for r in all_rows], dtype=bool)
        flagged |= shadow_flags
    extra_flags = None
    if args.extra_indicators:
        extra_flags = np.array([any(r['extra_indicators'].values()) for r in all_rows], dtype=bool)
        flagged |= extra_flags
    refinement_flags = None
    if args.refinement_indicators:
        refinement_flags = np.array([any(r['refinement_indicators'].values()) for r in all_rows], dtype=bool)
        flagged |= refinement_flags
    baseline_flagged = None
    baseline_model_sha256 = None
    if bool(args.compare_candidate_dir) != bool(args.compare_validation_report):
        raise ValueError('Both comparison candidate and validation report are required')
    if args.compare_candidate_dir:
        compare_path = args.compare_candidate_dir / 'candidate.pkl'
        compare_split_path = args.compare_candidate_dir / 'splits.json'
        compare_split = json.loads(compare_split_path.read_text())
        compare_val = json.loads(args.compare_validation_report.read_text())
        if (not args.development_sweep and compare_val.get('selection_split') == 'development' and
                sha256(args.source_dir / 'manifest.json') in compare_val.get('development_source_manifest_hashes', [])):
            raise ValueError('Comparison development source cannot be reused as an independent test')
        compare_params = compare_split['model_parameters']
        candidate_params = split['model_parameters']
        same_training = ({k: v for k, v in compare_params.items() if k != 'decision_policy'} ==
                         {k: v for k, v in candidate_params.items() if k != 'decision_policy'} and
                         compare_split.get('waf_development') == split.get('waf_development'))
        subset_training = ({k: v for k, v in compare_params.items() if k not in ('augment_command', 'augment_address', 'decision_policy')} ==
                           {k: v for k, v in candidate_params.items() if k not in ('augment_command', 'augment_address', 'decision_policy')} and
                           compare_params.get('augment_command', 0) == 0 and compare_split.get('waf_development') is None)
        address_subset = ({k: v for k, v in compare_params.items() if k not in ('augment_address', 'decision_policy')} ==
                          {k: v for k, v in candidate_params.items() if k not in ('augment_address', 'decision_policy')} and
                          compare_params.get('augment_address', 0) == 0 and
                          compare_split.get('waf_development') == split.get('waf_development'))
        if (compare_split['dataset_sha256'] != split['dataset_sha256'] or
            compare_split['groups'] != split['groups'] or compare_split['seed'] != split['seed'] or
            not (same_training or subset_training or address_subset) or
            compare_split.get('website_training') != split.get('website_training') or
            compare_split.get('training_code_sha256') != split.get('training_code_sha256') or
            compare_val.get('model_sha256') != sha256(compare_path) or
            compare_val.get('split_sha256') != sha256(compare_split_path) or
            compare_val.get('dataset_sha256') != split['dataset_sha256'] or compare_val.get('selection_split') not in ('validation', 'development')):
            raise ValueError('Comparison candidate training sources are not a verified subset of candidate training')
        baseline = joblib.load(compare_path)
        if model_feature_columns(baseline) != columns or baseline.get('split_sha256') != sha256(compare_split_path):
            raise ValueError('Comparison candidate feature schema or split mismatch')
        base_probs = baseline['model'].predict_proba(x)
        _, base_scores, base_eligible = decision_scores(base_probs, baseline['model'].classes_, model_policy(baseline))
        baseline_flagged = base_eligible & (base_scores >= float(compare_val['selected']['threshold']))
        if args.compare_with_rescue:
            if rescue_flags is None or sha256(compare_path) != sha256(model_path) or float(compare_val['selected']['threshold']) != threshold:
                raise ValueError('Rescue comparison requires the matching primary model and threshold')
            baseline_flagged |= rescue_flags
        if args.compare_with_shadow:
            if not args.compare_with_rescue or shadow_flags is None:
                raise ValueError('Shadow comparison requires the matching rescue comparison and URL indicators')
            baseline_flagged |= shadow_flags
        if args.compare_with_extra:
            if not args.compare_with_shadow or extra_flags is None:
                raise ValueError('Extra comparison requires the matching shadow comparison and body indicators')
            baseline_flagged |= extra_flags
        if args.compare_with_refinement:
            if not args.compare_with_extra or refinement_flags is None:
                raise ValueError('Refinement comparison requires the complete prior candidate')
            baseline_flagged |= refinement_flags
        baseline_model_sha256 = sha256(compare_path)
    elif args.compare_with_rescue or args.compare_with_shadow or args.compare_with_extra or args.compare_with_refinement:
        raise ValueError('Rescue comparison requires a comparison model')
    lexical_scores, lexical_threshold, lexical_baseline_fingerprint = None, None, None
    if args.lexical_candidate_dir:
        if baseline_flagged is None or not args.compare_with_refinement:
            raise ValueError('Lexical scoring requires comparison with the complete prior candidate')
        fingerprint_data = {'model': sha256(model_path), 'threshold': threshold,
                            'rescue': rescue_model_sha256, 'rescue_threshold': args.rescue_threshold,
                            'shadow': sha256(ROOT / 'evaluation/shadow_indicators.py'),
                            'extra': sha256(ROOT / 'evaluation/additional_indicators.py'),
                            'refinement': sha256(ROOT / 'evaluation/refinement_indicators.py')}
        lexical_baseline_fingerprint = hashlib.sha256(json.dumps(fingerprint_data, sort_keys=True).encode()).hexdigest()
        if args.lexical_development_mode:
            lexical_threshold = 0.99
        else:
            lex_selection = json.loads(args.lexical_selection_report.read_text())
            lex_development_sources = lex_selection.get('development_source_manifest_hashes', [])
            if (lex_selection.get('lexical_model_sha256') != lexical_manifest['model_sha256'] or
                lex_selection.get('lexical_training_source_manifest_sha256') != lexical_manifest['source_manifest_sha256'] or
                lex_selection.get('baseline_fingerprint') != lexical_baseline_fingerprint or
                len(set(lex_development_sources)) < 2 or
                (not (args.aux_lexical_development_mode or args.structural_development_mode) and sha256(args.source_dir / 'manifest.json') in lex_development_sources)):
                raise ValueError('Lexical selection mismatch or reused development source')
            lexical_threshold = float(lex_selection['selected']['threshold'])
            if not 0 <= lexical_threshold <= 1: raise ValueError('Invalid lexical threshold')
        lex_bundle = joblib.load(args.lexical_candidate_dir / 'candidate.pkl')
        lex_model = lex_bundle['model']
        lex_x = lex_bundle['vectorizer'].transform([r['lexical_text'] for r in all_rows])
        lexical_scores = np.round(lex_model.predict_proba(lex_x)[:, list(lex_model.classes_).index(1)], 4)
        lexical_flags = lexical_scores >= lexical_threshold
        flagged |= lexical_flags
    aux_scores, aux_threshold, aux_baseline_fingerprint = None, None, None
    if args.aux_lexical_candidate_dir:
        baseline_flagged |= lexical_flags
        aux_fingerprint_data = {'baseline': lexical_baseline_fingerprint, 'lexical_model': lexical_manifest['model_sha256'],
                                'lexical_threshold': lexical_threshold}
        aux_baseline_fingerprint = hashlib.sha256(json.dumps(aux_fingerprint_data, sort_keys=True).encode()).hexdigest()
        if args.aux_lexical_development_mode:
            aux_threshold = 0.99
        else:
            aux_selection = json.loads(args.aux_lexical_selection_report.read_text())
            aux_development_sources = aux_selection.get('development_source_manifest_hashes', [])
            if (aux_selection.get('aux_model_sha256') != aux_manifest['model_sha256'] or
                aux_selection.get('aux_training_source_manifest_sha256') != aux_manifest['source_manifest_sha256'] or
                aux_selection.get('baseline_fingerprint') != aux_baseline_fingerprint or
                len(set(aux_development_sources)) < 2 or
                (not args.structural_development_mode and sha256(args.source_dir / 'manifest.json') in aux_development_sources)):
                raise ValueError('Auxiliary selection mismatch or reused development source')
            aux_threshold = float(aux_selection['selected']['threshold'])
            if not 0 <= aux_threshold <= 1: raise ValueError('Invalid auxiliary threshold')
        aux_bundle = joblib.load(args.aux_lexical_candidate_dir / 'candidate.pkl')
        aux_model = aux_bundle['model']
        aux_x = aux_bundle['vectorizer'].transform([r['lexical_text'] for r in all_rows])
        aux_scores = np.round(aux_model.predict_proba(aux_x)[:, list(aux_model.classes_).index(1)], 4)
        aux_flags = aux_scores >= aux_threshold
        flagged |= aux_flags
        if args.structural_indicators:
            baseline_flagged |= aux_flags
    elif args.structural_indicators:
        raise ValueError('Structural scoring requires the complete prior auxiliary candidate')
    if args.structural_indicators:
        flagged |= np.array([any(r['structural_indicators'].values()) for r in all_rows], dtype=bool)
    if args.sqli_indicators:
        baseline_flagged = flagged.copy()
        flagged |= np.array([any(r['sqli_indicators'].values()) for r in all_rows], dtype=bool)
    if args.boolean_sqli_indicators:
        baseline_flagged = flagged.copy()
        flagged |= np.array([any(r['boolean_sqli_indicators'].values()) for r in all_rows], dtype=bool)
    if args.numeric_sqli_indicators:
        baseline_flagged = flagged.copy()
        flagged |= np.array([any(r['numeric_sqli_indicators'].values()) for r in all_rows], dtype=bool)
    if args.sqli_probe_indicators:
        baseline_flagged = flagged.copy()
        flagged |= np.array([any(r['sqli_probe_indicators'].values()) for r in all_rows], dtype=bool)
    if args.sqli_boolean_probe:
        baseline_flagged = flagged.copy()
        flagged |= np.array([any(r['sqli_boolean_probe'].values()) for r in all_rows], dtype=bool)
    if args.sqli_quote_probe:
        baseline_flagged = flagged.copy()
        flagged |= np.array([any(r['sqli_quote_probe'].values()) for r in all_rows], dtype=bool)
    if args.sqli_control_probe:
        baseline_flagged = flagged.copy()
        flagged |= np.array([any(r['sqli_control_probe'].values()) for r in all_rows], dtype=bool)
    if args.sqli_order_probe:
        baseline_flagged = flagged.copy()
        flagged |= np.array([any(r['sqli_order_probe'].values()) for r in all_rows], dtype=bool)
    if args.sqli_having_probe:
        baseline_flagged = flagged.copy()
        flagged |= np.array([any(r['sqli_having_probe'].values()) for r in all_rows], dtype=bool)
    if args.sqli_case_probe:
        baseline_flagged = flagged.copy()
        flagged |= np.array([any(r['sqli_case_probe'].values()) for r in all_rows], dtype=bool)
    if args.sqli_comment_probe:
        baseline_flagged = flagged.copy()
        flagged |= np.array([any(r['sqli_comment_probe'].values()) for r in all_rows], dtype=bool)
    if args.sqli_function_probe:
        baseline_flagged = flagged.copy()
        flagged |= np.array([any(r['sqli_function_probe'].values()) for r in all_rows], dtype=bool)
    if args.sqli_path_probe:
        baseline_flagged = flagged.copy()
        flagged |= np.array([any(r['sqli_path_probe'].values()) for r in all_rows], dtype=bool)
    groups = []
    selectors = [('all', lambda r: True), ('api_like', lambda r: r['api_like']),
                 ('other', lambda r: not r['api_like'])]
    for kind in ('recorded', 'synthetic', 'api_dataset', 'mixed_http'):
        for label in ('benign', 'malicious'):
            for name, selector in selectors:
                ix = [i for i, r in enumerate(all_rows) if r['kind'] == kind and r['label'] == label and selector(r)]
                if ix:
                    n = int(flagged[ix].sum())
                    entry = {'dataset': kind, 'label': label, 'subset': name, 'flagged': n, 'total': len(ix), 'rate': n / len(ix)}
                    if baseline_flagged is not None:
                        lost = baseline_flagged[ix] & ~flagged[ix]
                        entry.update({'baseline_flagged': int(baseline_flagged[ix].sum()),
                                      'newly_flagged': int((flagged[ix] & ~baseline_flagged[ix]).sum()),
                                      'no_longer_flagged': int(lost.sum()),
                                      'lost_signal_ineligible': int((lost & ~eligible[ix]).sum()),
                                      'lost_below_threshold': int((lost & eligible[ix]).sum())})
                    if any(all_rows[i]['payload_key'] for i in ix):
                        first_by_key = {}
                        for i in ix:
                            key = all_rows[i]['payload_key']
                            if key is not None and key not in first_by_key:
                                first_by_key[key] = i
                        unique_ix = list(first_by_key.values())
                        entry.update({'unique_payloads': len(unique_ix), 'unique_payloads_flagged': int(flagged[unique_ix].sum())})
                        if baseline_flagged is not None:
                            entry['unique_payloads_baseline_flagged'] = int(baseline_flagged[unique_ix].sum())
                    groups.append(entry)
    by_site = []
    for name in sorted({r['source'] for r in all_rows if r['kind'] == 'recorded'}):
        ix = [i for i, r in enumerate(all_rows) if r['source'] == name]
        by_site.append({'source': name, 'total': len(ix), 'flagged': int(flagged[ix].sum())})
    by_category = []
    for name in sorted({str(r['category']) for r in all_rows if r['category'] is not None}):
        ix = [i for i, r in enumerate(all_rows) if str(r['category']) == name]
        api_ix = [i for i in ix if all_rows[i]['api_like']]
        entry = {'category': name, 'total': len(ix), 'flagged': int(flagged[ix].sum()),
                 'api_like_total': len(api_ix), 'api_like_flagged': int(flagged[api_ix].sum())}
        if baseline_flagged is not None:
            entry['baseline_flagged'] = int(baseline_flagged[ix].sum())
            entry['newly_flagged'] = int((flagged[ix] & ~baseline_flagged[ix]).sum())
            entry['api_like_baseline_flagged'] = int(baseline_flagged[api_ix].sum())
            entry['api_like_newly_flagged'] = int((flagged[api_ix] & ~baseline_flagged[api_ix]).sum())
        by_category.append(entry)
    near_threshold = []
    for label in ('benign', 'malicious'):
        for predicted in sorted(set(classes) - {'benign'}):
            ix = [i for i, r in enumerate(all_rows) if r['label'] == label and classes[i] == predicted
                  and not flagged[i] and max(0, threshold - 0.05) <= scores[i] < threshold]
            if ix:
                entry = {'label': label, 'predicted_class': str(predicted), 'count': len(ix)}
                if baseline_flagged is not None:
                    entry['baseline_flagged'] = int(baseline_flagged[ix].sum())
                near_threshold.append(entry)
    report = {'model_sha256': sha256(model_path), 'source_manifest_sha256': sha256(args.source_dir / 'manifest.json'),
              'training_dataset_sha256': sha256(args.dataset), 'validation_sha256': sha256(args.validation_report),
              'threshold': threshold, 'decision_policy': model_policy(bundle), 'comparison_model_sha256': baseline_model_sha256,
              'rescue_model_sha256': rescue_model_sha256, 'rescue_threshold': args.rescue_threshold,
              'rescue_development_mode': args.rescue_development_mode,
              'rescue_development_manifest_hashes': [sha256(p) for p in args.rescue_development_manifest],
              'compare_with_rescue': args.compare_with_rescue, 'shadow_indicators': args.shadow_indicators,
              'shadow_code_sha256': sha256(ROOT / 'evaluation/shadow_indicators.py') if args.shadow_indicators else None,
              'shadow_development_mode': args.shadow_development_mode,
              'shadow_development_manifest_hashes': shadow_hashes,
              'compare_with_shadow': args.compare_with_shadow, 'extra_indicators': args.extra_indicators,
              'extra_code_sha256': sha256(ROOT / 'evaluation/additional_indicators.py') if args.extra_indicators else None,
              'extra_development_mode': args.extra_development_mode, 'extra_development_manifest_hashes': extra_hashes,
              'compare_with_extra': args.compare_with_extra, 'refinement_indicators': args.refinement_indicators,
              'refinement_code_sha256': sha256(ROOT / 'evaluation/refinement_indicators.py') if args.refinement_indicators else None,
              'refinement_development_mode': args.refinement_development_mode, 'refinement_development_manifest_hashes': refinement_hashes,
              'compare_with_refinement': args.compare_with_refinement,
              'lexical_model_sha256': lexical_manifest['model_sha256'] if lexical_manifest else None,
              'lexical_training_source_manifest_sha256': lexical_manifest['source_manifest_sha256'] if lexical_manifest else None,
              'lexical_baseline_fingerprint': lexical_baseline_fingerprint, 'lexical_threshold': lexical_threshold,
              'lexical_development_mode': args.lexical_development_mode,
              'aux_model_sha256': aux_manifest['model_sha256'] if aux_manifest else None,
              'aux_training_source_manifest_sha256': aux_manifest['source_manifest_sha256'] if aux_manifest else None,
              'aux_baseline_fingerprint': aux_baseline_fingerprint, 'aux_threshold': aux_threshold,
              'aux_lexical_development_mode': args.aux_lexical_development_mode,
              'structural_indicators': args.structural_indicators,
              'structural_code_sha256': sha256(ROOT / 'evaluation/structural_indicators.py') if args.structural_indicators else None,
              'structural_development_mode': args.structural_development_mode,
              'structural_development_manifest_hashes': structural_hashes,
              'sqli_indicators': args.sqli_indicators,
              'sqli_code_sha256': sha256(ROOT / 'evaluation/sqli_indicators.py') if args.sqli_indicators else None,
              'sqli_development_mode': args.sqli_development_mode,
              'sqli_development_manifest_hashes': sqli_hashes,
              'boolean_sqli_indicators': args.boolean_sqli_indicators,
              'boolean_sqli_code_sha256': sha256(ROOT / 'evaluation/boolean_sqli_indicators.py') if args.boolean_sqli_indicators else None,
              'boolean_sqli_development_mode': args.boolean_sqli_development_mode,
              'boolean_sqli_development_manifest_hashes': boolean_hashes,
              'numeric_sqli_indicators': args.numeric_sqli_indicators,
              'numeric_sqli_code_sha256': sha256(ROOT / 'evaluation/numeric_sqli_indicators.py') if args.numeric_sqli_indicators else None,
              'numeric_sqli_development_mode': args.numeric_sqli_development_mode,
              'numeric_sqli_development_manifest_hashes': numeric_hashes,
              'sqli_probe_indicators': args.sqli_probe_indicators,
              'sqli_probe_code_sha256': sha256(ROOT / 'evaluation/sqli_probe_indicators.py') if args.sqli_probe_indicators else None,
              'sqli_probe_development_mode': args.sqli_probe_development_mode,
              'sqli_probe_development_manifest_hashes': probe_hashes,
              'sqli_boolean_probe': args.sqli_boolean_probe,
              'sqli_boolean_probe_code_sha256': sha256(ROOT / 'evaluation/sqli_boolean_probe.py') if args.sqli_boolean_probe else None,
              'sqli_boolean_probe_development_mode': args.sqli_boolean_probe_development_mode,
              'sqli_boolean_probe_development_manifest_hashes': boolean_probe_hashes,
              'sqli_quote_probe': args.sqli_quote_probe,
              'sqli_quote_probe_code_sha256': sha256(ROOT / 'evaluation/sqli_quote_probe.py') if args.sqli_quote_probe else None,
              'sqli_quote_probe_development_mode': args.sqli_quote_probe_development_mode,
              'sqli_quote_probe_development_manifest_hashes': quote_probe_hashes,
              'sqli_control_probe': args.sqli_control_probe,
              'sqli_control_probe_code_sha256': sha256(ROOT / 'evaluation/sqli_control_probe.py') if args.sqli_control_probe else None,
              'sqli_control_probe_development_mode': args.sqli_control_probe_development_mode,
              'sqli_control_probe_development_manifest_hashes': control_probe_hashes,
              'sqli_order_probe': args.sqli_order_probe,
              'sqli_order_probe_code_sha256': sha256(ROOT / 'evaluation/sqli_order_probe.py') if args.sqli_order_probe else None,
              'sqli_order_probe_development_mode': args.sqli_order_probe_development_mode,
              'sqli_order_probe_development_manifest_hashes': order_hashes,
              'sqli_having_probe': args.sqli_having_probe,
              'sqli_having_probe_code_sha256': sha256(ROOT / 'evaluation/sqli_having_probe.py') if args.sqli_having_probe else None,
              'sqli_having_probe_development_mode': args.sqli_having_probe_development_mode,
              'sqli_having_probe_development_manifest_hashes': having_hashes,
              'sqli_case_probe': args.sqli_case_probe,
              'sqli_case_probe_code_sha256': sha256(ROOT / 'evaluation/sqli_case_probe.py') if args.sqli_case_probe else None,
              'sqli_case_probe_development_mode': args.sqli_case_probe_development_mode,
              'sqli_case_probe_development_manifest_hashes': case_hashes,
              'sqli_comment_probe': args.sqli_comment_probe,
              'sqli_comment_probe_code_sha256': sha256(ROOT / 'evaluation/sqli_comment_probe.py') if args.sqli_comment_probe else None,
              'sqli_comment_probe_development_mode': args.sqli_comment_probe_development_mode,
              'sqli_comment_probe_development_manifest_hashes': comment_hashes,
              'sqli_function_probe': args.sqli_function_probe,
              'sqli_function_probe_code_sha256': sha256(ROOT / 'evaluation/sqli_function_probe.py') if args.sqli_function_probe else None,
              'sqli_function_probe_development_mode': args.sqli_function_probe_development_mode,
              'sqli_function_probe_development_manifest_hashes': function_hashes,
              'sqli_path_probe': args.sqli_path_probe,
              'sqli_path_probe_code_sha256': sha256(ROOT / 'evaluation/sqli_path_probe.py') if args.sqli_path_probe else None,
              'sqli_path_probe_development_mode': args.sqli_path_probe_development_mode,
              'sqli_path_probe_development_manifest_hashes': path_hashes,
              'comparison_threshold': float(compare_val['selected']['threshold']) if baseline_flagged is not None else None,
              'groups': groups, 'recorded_by_site': by_site, 'synthetic_by_category': by_category,
              'near_threshold': near_threshold, 'excluded': dict(rejected),
              'limitations': ['Recorded benign labels are source claims, not individually verified.',
                              'API-like means path or content-type heuristic, not verified API behavior.',
                              'Synthetic corpus labels are source claims; parsing exclusions may be biased.',
                              'Exact request overlap check excludes method, target and body matches only; related variants may overlap.',
                              'When supplied, exact normalized payload overlap is excluded; semantic variants may still overlap.',
                              'Unique payload counts use case-folded decoded values and the first request per value; they are not semantic-family counts.',
                              'Direct feature scoring does not validate live gateway forwarding or production traffic.']}
    if args.development_sweep:
        if baseline_flagged is None:
            raise ValueError('Development sweep requires a comparison model')
        benign = np.array([r['label'] == 'benign' for r in all_rows])
        malicious = ~benign
        report['development_sweep'] = [
            {'threshold': round(float(t), 2),
             'benign_flagged': int((eligible & (scores >= round(float(t), 2)) & benign).sum()),
             'malicious_flagged': int((eligible & (scores >= round(float(t), 2)) & malicious).sum()),
             'baseline_malicious_lost': int((baseline_flagged & ~(eligible & (scores >= round(float(t), 2))) & malicious).sum()),
             'new_benign_flagged': int((~baseline_flagged & eligible & (scores >= round(float(t), 2)) & benign).sum()),
             'baseline_benign_flagged': int((baseline_flagged & benign).sum()),
             'baseline_malicious_flagged': int((baseline_flagged & malicious).sum())}
            for t in np.arange(0.30, 1.001, 0.01)]
        report['limitations'].append('Development sweep uses this source for threshold selection; it is no longer an independent test.')
    if args.lexical_development_mode:
        labels = np.array([r['label'] for r in all_rows])
        report['lexical_development_sweep'] = [
            {'threshold': round(float(t), 2),
             'new_benign_flagged': int(((lexical_scores >= round(float(t), 2)) & ~baseline_flagged & (labels == 'benign')).sum()),
             'new_malicious_flagged': int(((lexical_scores >= round(float(t), 2)) & ~baseline_flagged & (labels == 'malicious')).sum())}
            for t in np.arange(.50, 1.001, .01)]
        report['limitations'].append('Lexical sweep uses this source for development, not independent testing.')
    if args.aux_lexical_development_mode:
        labels = np.array([r['label'] for r in all_rows])
        report['aux_development_sweep'] = [
            {'threshold': round(float(t), 2),
             'new_benign_flagged': int(((aux_scores >= round(float(t), 2)) & ~baseline_flagged & (labels == 'benign')).sum()),
             'new_malicious_flagged': int(((aux_scores >= round(float(t), 2)) & ~baseline_flagged & (labels == 'malicious')).sum())}
            for t in np.arange(.50, 1.001, .01)]
        report['limitations'].append('Auxiliary lexical sweep uses this source for development, not independent testing.')
    with args.out.open('x') as f: json.dump(report, f, indent=2)
    print(json.dumps(report, indent=2))


if __name__ == '__main__': main()
