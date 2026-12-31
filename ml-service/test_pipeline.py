import json
import tempfile
import unittest
import subprocess
import sys
from pathlib import Path
import pandas as pd
import numpy as np
from unittest.mock import patch
from features import FEATURE_COLUMNS, FEATURE_COLUMNS_V2, extract_for_columns, model_feature_columns
from decision_scores import decision_scores, model_policy
from train import augment_address_training, augment_benign_training, augment_command_training, load_dataset, sha256, split_groups, website_training_rows, waf_development_rows
from data import gen_dataset


class PipelineTests(unittest.TestCase):
    def test_address_augmentation_is_reproducible_and_training_only(self):
        train = pd.DataFrame([{'method': 'GET', 'url': '/', 'headers': '{}', 'body': '',
                               'label': 'benign', 'group_id': 'train'}])
        out = augment_address_training(train, 20, 42)
        self.assertEqual(len(train), 1)
        self.assertEqual(len(out), 21)
        self.assertEqual(set(out.label), {'benign'})
        self.assertEqual(out.to_dict('records'), augment_address_training(train, 20, 42).to_dict('records'))
        self.assertEqual(augment_address_training(train, 0, 42).to_dict('records'), train.to_dict('records'))

    def test_experimental_attack_mass_scoring_and_live_guard(self):
        probs = np.array([[0.3, 0.36, 0.34], [0.8, 0.1, 0.1]])
        labels, scores, eligible = decision_scores(probs, ['benign', 'cmdi', 'xss'], 'attack_mass')
        self.assertEqual(labels.tolist(), ['cmdi', 'cmdi'])
        self.assertEqual(scores.tolist(), [0.7, 0.2])
        self.assertTrue(eligible.all())
        with self.assertRaisesRegex(ValueError, 'different decision scorer'):
            model_policy({'decision_policy': 'attack_mass'})
        import main
        with patch.object(main.os.path, 'exists', return_value=True), patch.object(main.joblib, 'load', return_value={
            'feature_columns': FEATURE_COLUMNS, 'decision_policy': 'attack_mass'}):
            main.load_model()
            self.assertIsNone(main.loaded_model_bundle)

    def test_command_augmentation_is_train_only_and_reproducible(self):
        train = pd.DataFrame([{'method': 'GET', 'url': '/search', 'headers': '{}', 'body': '',
                               'label': 'benign', 'group_id': 'train-benign'}])
        out = augment_command_training(train, 5, 42)
        self.assertEqual(len(train), 1)
        self.assertEqual(len(out), 6)
        self.assertTrue(all(value == 'cmdi' for value in out.label.iloc[1:]))
        self.assertEqual(out.to_dict('records'), augment_command_training(train, 5, 42).to_dict('records'))

    def test_waf_development_maps_categories_and_strips_credentials(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'waf.jsonl'
            records = [
                {'id': 'one', 'label': 'malicious', 'category': 'ssrf', 'method': 'GET', 'path': '/fetch',
                 'query': {'url': 'https://example.invalid'}, 'body': None, 'headers': {'Authorization': 'secret'}},
                {'id': 'two', 'label': 'malicious', 'category': 'scanner', 'method': 'GET', 'path': '/',
                 'query': {}, 'body': None, 'headers': {}},
            ]
            path.write_text(''.join(json.dumps(row) + '\n' for row in records))
            data = waf_development_rows(path, 2)
            self.assertEqual(len(data), 2)
            self.assertEqual(set(data.label), {'web_attack'})
            self.assertEqual(json.loads(data.iloc[0].headers), {})

    def test_augmentation_uses_only_training_rows(self):
        train = pd.DataFrame([{'method': 'GET', 'url': '/search', 'headers': '{}', 'body': '',
                               'label': 'benign', 'group_id': 'train-benign'}])
        out = augment_benign_training(train, 5, 42)
        self.assertEqual(len(out), 6)
        self.assertEqual(set(out.group_id), {'train-benign'})
        self.assertEqual(len(train), 1)
        self.assertTrue(all('search=' in value for value in out.url.iloc[1:]))

    def test_website_training_removes_sensitive_headers_and_checks_hash(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            source = root / 'site.json'
            source.write_text(json.dumps([{'method': 'GET', 'url': '/api/items?q=1', 'data': '',
                                            'headers': {'User-Agent': 'client', 'Authorization': 'secret', 'Cookie': 'secret'}}]))
            manifest = {'website_set': 'development', 'files': [{'name': 'site.json', 'sha256': sha256(source)}]}
            (root / 'manifest.json').write_text(json.dumps(manifest))
            rows, meta = website_training_rows(root, 10, 42)
            self.assertEqual(len(rows), 1)
            self.assertEqual(json.loads(rows.iloc[0].headers), {'user-agent': 'client'})
            self.assertEqual(meta['files'][0]['selected'], 1)
            source.write_text('[]')
            with self.assertRaisesRegex(ValueError, 'checksum'): website_training_rows(root, 10, 42)

    def test_end_to_end_splits_validation_and_test(self):
        directory = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rows = [{'method': 'GET', 'url': f'/{label}/{group}/{i}', 'headers': '{}', 'body': '',
                     'label': label, 'group_id': f'{label}-{group}'}
                    for label in ('benign', 'sqli') for group in range(5) for i in range(3)]
            dataset, candidate = root / 'data.csv', root / 'candidate'
            pd.DataFrame(rows).to_csv(dataset, index=False)
            run = lambda *args: subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True)
            trained = run(directory / 'train.py', '--dataset', dataset, '--output-dir', candidate)
            self.assertEqual(trained.returncode, 0, trained.stderr)
            manifest = json.loads((candidate / 'splits.json').read_text())
            validation, result = root / 'validation.json', root / 'test.json'
            selected = run(directory / 'threshold_sweep.py', '--dataset', dataset, '--candidate-dir', candidate,
                           '--max-fpr', '1', '--out', validation)
            self.assertEqual(selected.returncode, 0, selected.stderr)
            tested = run(directory / 'evaluate_test.py', '--dataset', dataset, '--candidate-dir', candidate,
                         '--validation-report', validation, '--out', result)
            self.assertEqual(tested.returncode, 0, tested.stderr)
            self.assertEqual(json.loads(result.read_text())['test_rows'], manifest['counts']['test'])
            self.assertEqual(json.loads(validation.read_text())['validation_rows'], manifest['counts']['validation'])
            with dataset.open('a') as f: f.write('\n')
            changed = run(directory / 'threshold_sweep.py', '--dataset', dataset, '--candidate-dir', candidate,
                          '--max-fpr', '1', '--out', root / 'bad.json')
            self.assertNotEqual(changed.returncode, 0)
            self.assertIn('do not match', changed.stderr)

    def test_groups_are_disjoint_reproducible_and_keep_classes(self):
        df = pd.DataFrame([{'label': label, 'group_id': f'{label}-{i}'}
                           for label in ('benign', 'sqli', 'xss') for i in range(10) for _ in range(2)])
        groups = split_groups(df)
        self.assertEqual(groups, split_groups(df))
        for a, b in [('train', 'validation'), ('train', 'test'), ('validation', 'test')]:
            self.assertFalse(set(groups[a]) & set(groups[b]))
        for g in groups.values():
            self.assertEqual(set(df[df.group_id.isin(g)].label), {'benign', 'sqli', 'xss'})

    def test_rejects_missing_or_conflicting_groups(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'data.csv'
            pd.DataFrame([{'method': 'GET', 'url': '/', 'headers': '{}', 'body': '', 'label': 'benign'}]).to_csv(path, index=False)
            with self.assertRaisesRegex(ValueError, 'group_id'): load_dataset(path)
            rows = [{'method': 'GET', 'url': '/', 'headers': '{}', 'body': '', 'label': 'benign', 'group_id': g} for g in ('a', 'b')]
            rows.append({'method': 'GET', 'url': '/attack', 'headers': '{}', 'body': '', 'label': 'sqli', 'group_id': 'attack'})
            pd.DataFrame(rows).to_csv(path, index=False)
            with self.assertRaisesRegex(ValueError, 'conflicting'): load_dataset(path)

    def test_header_features_allowlisted_and_legacy_schema_supported(self):
        headers = {'User-Agent': '<script>alert(1)</script>', 'Authorization': '<script>alert(1)</script>', 'Content-Type': 'application/json'}
        v2 = extract_for_columns('POST', '/', json.dumps(headers), '{"x":1}', FEATURE_COLUMNS_V2)
        self.assertGreater(v2['header_xss_pattern_count'], 0)
        safe = extract_for_columns('POST', '/', {'Authorization': '<script>alert(1)</script>'}, '', FEATURE_COLUMNS_V2)
        self.assertEqual(safe['header_xss_pattern_count'], 0)
        self.assertEqual(model_feature_columns({'feature_columns': FEATURE_COLUMNS}), FEATURE_COLUMNS)
        with self.assertRaisesRegex(ValueError, 'different feature extractor'):
            model_feature_columns({'feature_columns': FEATURE_COLUMNS_V2, 'feature_code_sha256': 'wrong'})
        self.assertGreater(extract_for_columns('POST', '/', {}, '<script>', FEATURE_COLUMNS_V2)['body_length'], 0)
        self.assertEqual(extract_for_columns('POST', '/', {'content-type': 'application/octet-stream'}, '<script>', FEATURE_COLUMNS_V2)['body_length'], 0)
        cmd = extract_for_columns('GET', '/?q=Invoke-WebRequest', {}, '', FEATURE_COLUMNS_V2)
        self.assertEqual(cmd['cmd_powershell_pattern_count'], 1)
        encoded = extract_for_columns('GET', '/', {'user-agent': '%3Csvg%3Ascript%3Ehi%3C%2Fsvg%3Ascript%3E'}, '', FEATURE_COLUMNS_V2)
        self.assertGreater(encoded['header_xss_pattern_count'], 0)
        compressed = extract_for_columns('POST', '/', {'content-type': 'application/json', 'content-encoding': 'gzip'}, '<script>', FEATURE_COLUMNS_V2)
        self.assertEqual(compressed['body_length'], 0)
        clipped = extract_for_columns('POST', '/', {'content-type': 'text/plain'}, 'x' * 70000, FEATURE_COLUMNS_V2)
        self.assertEqual(clipped['body_length'], 65536)

    def test_generator_preserves_payload_group_in_header_only_gets(self):
        gen_dataset.rng.seed(13)
        payload = '<svg:script>confirm(3)</svg:script>'
        rows = [gen_dataset.make_attack_row('xss', [payload]) for _ in range(300)]
        self.assertEqual(len({r['group_id'] for r in rows}), 1)
        header_gets = [r for r in rows if r['method'] == 'GET' and
                       ('script' in json.loads(r['headers']).get('user-agent', '').lower())]
        self.assertTrue(header_gets)
        self.assertTrue(all(payload not in r['url'] for r in header_gets))


if __name__ == '__main__': unittest.main()
