import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import pandas as pd
import joblib
from sklearn.feature_extraction.text import HashingVectorizer
from sklearn.linear_model import SGDClassifier
from evaluate_external import api_like, request_key, target
from train import sha256
from normalize_attack_benchmark import parse_request
from payload_overlap import payload_key, training_payload_keys
from shadow_indicators import indicators
from normalize_microdata import values as microdata_values
from additional_indicators import indicators as extra_indicators
from refinement_indicators import indicators as refinement_indicators
from lexical_input import request_text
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
from normalize_wamm import values as wamm_values


class ExternalInputTests(unittest.TestCase):
    def test_path_probe_only_inspects_bounded_path(self):
        attack = "/books/v1/) or ('x'='x"
        self.assertTrue(sqli_path_probe(attack, {}, '')['quoted_path_boolean'])
        self.assertTrue(sqli_path_probe('/books/v1/%29%20or%20%28%27x%27%3D%27x', {}, '')['quoted_path_boolean'])
        self.assertFalse(any(sqli_path_probe('/books?q=' + attack, {}, '').values()))
        self.assertFalse(any(sqli_path_probe('/', {'cookie': attack}, attack).values()))
        self.assertFalse(any(sqli_path_probe('/' + 'x' * 8192 + attack, {}, '').values()))
        self.assertFalse(any(sqli_path_probe("/books/) or ('x'='y", {}, '').values()))

    def test_function_probe_bounds_and_field_separation(self):
        attack = "' UNION ALL SELECT CHAR(113)"
        blob = 'and 1=like(char(1),upper(hex(randomblob(9))))'
        self.assertTrue(sqli_function_probe('/?q=%27+union+all+select+char%28113%29', {}, '')['union_char'])
        self.assertTrue(sqli_function_probe('/', {'content-type': 'text/plain'}, blob)['blob_expression'])
        self.assertFalse(any(sqli_function_probe('/', {'cookie': attack}, '').values()))
        self.assertFalse(any(sqli_function_probe('/', {'content-type': 'application/octet-stream'}, attack).values()))
        self.assertFalse(any(sqli_function_probe('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, attack).values()))
        self.assertFalse(any(sqli_function_probe('/', {'content-type': 'text/plain'}, 'x' * 65536 + attack).values()))
        self.assertFalse(any(sqli_function_probe('/?q=and', {'content-type': 'text/plain'}, 'like(char(1),upper(hex(randomblob(9))))').values()))
        self.assertFalse(any(sqli_function_probe('/?q=select+char', {}, '').values()))

    def test_comment_probe_respects_input_bounds(self):
        attack = "') AND 12=34--"
        self.assertTrue(sqli_comment_probe('/?q=%27%29+AND+12%3D34--', {}, '')['comment_comparison'])
        self.assertTrue(sqli_comment_probe('/', {'content-type': 'application/x-www-form-urlencoded'}, 'q=%27%29+AND+12%3D34--')['comment_comparison'])
        self.assertFalse(any(sqli_comment_probe('/', {'cookie': attack}, '').values()))
        self.assertFalse(any(sqli_comment_probe('/', {'content-type': 'application/octet-stream'}, attack).values()))
        self.assertFalse(any(sqli_comment_probe('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, attack).values()))
        self.assertFalse(any(sqli_comment_probe('/', {'content-type': 'text/plain'}, 'x' * 65536 + attack).values()))
        self.assertFalse(any(sqli_comment_probe('/?q=and+12%3D34', {}, '').values()))

    def test_case_probe_respects_input_bounds(self):
        attack = "and (select (case when (1=2) then 1 end))"
        self.assertTrue(sqli_case_probe('/?q=and+%28select+%28case+when+%281%3D2%29+then+1', {}, '')['numeric_case'])
        self.assertTrue(sqli_case_probe('/', {'content-type': 'application/x-www-form-urlencoded'}, 'q=and+%28select+%28case+when+1%3D2+then+1')['numeric_case'])
        self.assertFalse(any(sqli_case_probe('/', {'cookie': attack}, '').values()))
        self.assertFalse(any(sqli_case_probe('/', {'content-type': 'application/octet-stream'}, attack).values()))
        self.assertFalse(any(sqli_case_probe('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, attack).values()))
        self.assertFalse(any(sqli_case_probe('/', {'content-type': 'text/plain'}, 'x' * 65536 + attack).values()))
        self.assertFalse(any(sqli_case_probe('/?q=case+when+normal+then+1', {}, '').values()))

    def test_having_probe_respects_input_bounds(self):
        attack = "group by t.x having 1=1"
        self.assertTrue(sqli_having_probe('/?q=group+by+t.x+having+1%3D1', {}, '')['qualified_having'])
        self.assertTrue(sqli_having_probe('/', {'content-type': 'application/x-www-form-urlencoded'}, 'q=group+by+t.x+having+1%3D1')['qualified_having'])
        self.assertFalse(any(sqli_having_probe('/', {'cookie': attack}, '').values()))
        self.assertFalse(any(sqli_having_probe('/', {'content-type': 'application/octet-stream'}, attack).values()))
        self.assertFalse(any(sqli_having_probe('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, attack).values()))
        self.assertFalse(any(sqli_having_probe('/', {'content-type': 'text/plain'}, 'x' * 65536 + attack).values()))
        self.assertFalse(any(sqli_having_probe('/?q=group+by+t.x+having+1%3D2', {}, '').values()))

    def test_order_probe_respects_input_bounds(self):
        attack = "' order by 1,2"
        self.assertTrue(sqli_order_probe('/?q=%27+order+by+1%2C2', {}, '')['ordering'])
        self.assertTrue(sqli_order_probe('/', {'content-type': 'application/x-www-form-urlencoded'}, 'q=%27+group+by+t.x+having+1%3D%271')['grouping'])
        self.assertFalse(any(sqli_order_probe('/', {'cookie': attack}, '').values()))
        self.assertFalse(any(sqli_order_probe('/', {'content-type': 'application/octet-stream'}, attack).values()))
        self.assertFalse(any(sqli_order_probe('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, attack).values()))
        self.assertFalse(any(sqli_order_probe('/', {'content-type': 'text/plain'}, 'x' * 65536 + attack).values()))
        self.assertFalse(any(sqli_order_probe('/?q=order+by+1%2C2', {}, '').values()))

    def test_control_probe_respects_input_bounds(self):
        attack = "if(1=1) select 7 else drop function f"
        self.assertTrue(sqli_control_probe('/?q=if%281%3D1%29+select+7+else+drop+function+f', {}, '')['control_flow'])
        self.assertTrue(sqli_control_probe('/', {'content-type': 'application/x-www-form-urlencoded'}, 'q=%27+group+by+t.x+having+%271%3D1')['group_having'])
        self.assertFalse(any(sqli_control_probe('/', {'cookie': attack}, '').values()))
        self.assertFalse(any(sqli_control_probe('/', {'content-type': 'application/octet-stream'}, attack).values()))
        self.assertFalse(any(sqli_control_probe('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, attack).values()))
        self.assertFalse(any(sqli_control_probe('/', {'content-type': 'text/plain'}, 'x' * 65536 + attack).values()))
        self.assertFalse(any(sqli_control_probe('/?q=if%281%3D2%29+select+7+else+drop+function+f', {}, '').values()))

    def test_sqli_quote_probe_bounded_query_and_headers(self):
        attack = "''' UNION SELECT"
        self.assertTrue(sqli_quote_probe('/?q=%27%27%27+UNION+SELECT', {}, '')['quote_sql'])
        self.assertTrue(sqli_quote_probe('/', {'content-type': 'application/x-www-form-urlencoded'}, 'q=%27%27%27+SELECT')['quote_sql'])
        self.assertFalse(any(sqli_quote_probe('/', {'cookie': attack}, '').values()))
        self.assertFalse(any(sqli_quote_probe('/', {'content-type': 'application/octet-stream'}, attack).values()))
        self.assertFalse(any(sqli_quote_probe('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, attack).values()))
        self.assertFalse(any(sqli_quote_probe('/', {'content-type': 'text/plain'}, 'x' * 65536 + attack).values()))
        self.assertFalse(any(sqli_quote_probe('/?q=%27%27+SELECT', {}, '').values()))

    def test_sqli_boolean_probe_is_bounded_and_excludes_headers(self):
        attack = "' and 17=17"
        self.assertTrue(sqli_boolean_probe('/?q=%27+and+17%3D17', {}, '')['quoted_boolean'])
        self.assertTrue(sqli_boolean_probe('/', {'content-type': 'application/x-www-form-urlencoded'}, 'q=%27+group+by+x+having+1%3D1')['quoted_group'])
        self.assertFalse(any(sqli_boolean_probe('/', {'cookie': attack}, '').values()))
        self.assertFalse(any(sqli_boolean_probe('/', {'content-type': 'application/octet-stream'}, attack).values()))
        self.assertFalse(any(sqli_boolean_probe('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, attack).values()))
        self.assertFalse(any(sqli_boolean_probe('/', {'content-type': 'text/plain'}, 'x' * 65536 + attack).values()))
        self.assertFalse(any(sqli_boolean_probe('/?q=%27+and+17%3D18', {}, '').values()))

    def test_sqli_probe_query_decoding_and_boundaries(self):
        attack = "' ORDER BY 1--"
        self.assertTrue(sqli_probe_indicators('/?q=%27+ORDER+BY+1--', {}, '')['order_probe'])
        self.assertTrue(sqli_probe_indicators('/', {'content-type': 'application/x-www-form-urlencoded'}, 'q=%27+ORDER+BY+1--')['order_probe'])
        self.assertFalse(any(sqli_probe_indicators('/%27+ORDER+BY+1--', {}, '').values()))
        self.assertFalse(any(sqli_probe_indicators('/', {'cookie': attack}, '').values()))
        self.assertFalse(any(sqli_probe_indicators('/', {'content-type': 'application/octet-stream'}, attack).values()))
        self.assertFalse(any(sqli_probe_indicators('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, attack).values()))
        self.assertFalse(any(sqli_probe_indicators('/', {'content-type': 'text/plain'}, 'x' * 65536 + attack).values()))
        self.assertFalse(any(sqli_probe_indicators('/?q=order+by+1', {}, '').values()))

    def test_numeric_sqli_signal_respects_text_boundaries(self):
        attack = "false or 42=42 --"
        self.assertTrue(numeric_sqli_indicators('/?q=false%20or%2042%3D42%20--', {}, '')['numeric_tautology'])
        self.assertTrue(numeric_sqli_indicators('/', {'content-type': 'text/plain'}, attack)['numeric_tautology'])
        self.assertFalse(any(numeric_sqli_indicators('/', {'cookie': attack}, '').values()))
        self.assertFalse(any(numeric_sqli_indicators('/', {'content-type': 'application/octet-stream'}, attack).values()))
        self.assertFalse(any(numeric_sqli_indicators('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, attack).values()))
        self.assertFalse(any(numeric_sqli_indicators('/', {'content-type': 'text/plain'}, 'x' * 65536 + attack).values()))
        self.assertFalse(any(numeric_sqli_indicators('/?q=false%20or%2042%3D43%20--', {}, '').values()))

    def test_boolean_sqli_signals_bound_content_and_exclude_headers(self):
        attack = "x' or 'abc'='abc"
        self.assertTrue(boolean_sqli_indicators('/?q=x%27%20or%20%27abc%27%3D%27abc', {}, '')['quoted_tautology'])
        self.assertTrue(boolean_sqli_indicators('/', {'content-type': 'text/plain'}, attack)['quoted_tautology'])
        self.assertFalse(any(boolean_sqli_indicators('/', {'cookie': attack}, '').values()))
        self.assertFalse(any(boolean_sqli_indicators('/', {'content-type': 'application/octet-stream'}, attack).values()))
        self.assertFalse(any(boolean_sqli_indicators('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, attack).values()))
        self.assertFalse(any(boolean_sqli_indicators('/', {'content-type': 'text/plain'}, 'x' * 65536 + attack).values()))
        self.assertFalse(any(boolean_sqli_indicators("/?q=x' or 'abc'='different", {}, '').values()))

    def test_sqli_signals_are_bounded_and_exclude_sensitive_inputs(self):
        attack = "1 union all select 1,2"
        self.assertTrue(sqli_indicators('/?q=1%20union%20all%20select%201%2C2', {}, '')['union_select'])
        self.assertTrue(sqli_indicators('/', {'content-type': 'application/json'}, 'select x from information_schema.tables')['system_select'])
        self.assertTrue(sqli_indicators('/', {'content-type': 'text/plain'}, 'where x=1 and sleep(5)')['conditional_delay'])
        self.assertFalse(any(sqli_indicators('/', {'cookie': attack}, '').values()))
        self.assertFalse(any(sqli_indicators('/', {'content-type': 'application/octet-stream'}, attack).values()))
        self.assertFalse(any(sqli_indicators('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, attack).values()))
        self.assertFalse(any(sqli_indicators('/', {'content-type': 'text/plain'}, 'x' * 65536 + attack).values()))
        self.assertFalse(any(sqli_indicators('/?q=select%20your%20favorite%20union', {}, '').values()))

    def test_structural_signals_are_bounded_and_exclude_sensitive_inputs(self):
        self.assertTrue(structural_indicators('/?x=%3Cinput%20onfocus%3Dalert(document.cookie)%3E', {}, '')['event_call'])
        self.assertFalse(structural_indicators('/?x=%3Cbutton%20onclick%3Dconfirm(%221%22)%3E', {}, '')['event_call'])
        self.assertTrue(structural_indicators('/?x=%24%28whoami%7Cxxd%29', {}, '')['command_substitution'])
        self.assertTrue(structural_indicators('/?x=data:text/html;base64,PHNjcmlwdD5hbGVydCgxKTwvc2NyaXB0Pg==', {}, '')['embedded_script'])
        self.assertFalse(any(structural_indicators('/', {'cookie': '<input onfocus=alert(document.cookie)>'}, '').values()))
        self.assertFalse(any(structural_indicators('/', {'content-type': 'application/octet-stream'}, '<input onfocus=alert(document.cookie)>').values()))
        self.assertFalse(any(structural_indicators('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, '<input onfocus=alert(document.cookie)>').values()))
        self.assertFalse(any(structural_indicators('/', {'content-type': 'text/plain'}, 'x' * 65536 + '<input onfocus=alert(document.cookie)>').values()))

    def test_lexical_input_excludes_credentials_and_unsupported_bodies(self):
        text = request_text('GET', '/?q=%253Ctag%253E', {'authorization': 'secret', 'cookie': 'secret'}, '')
        self.assertNotIn('secret', text)
        self.assertIn('<tag>', text)
        self.assertNotIn('payload', request_text('POST', '/', {'content-type': 'application/octet-stream'}, 'payload'))
        self.assertNotIn('payload', request_text('POST', '/', {'content-type': 'application/json', 'content-encoding': 'gzip'}, 'payload'))
        self.assertNotIn('payload', request_text('POST', '/', {'content-type': 'text/plain'}, 'x' * 4096 + 'payload'))

    def test_lexical_selector_enforces_paired_benign_constraint(self):
        code = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reports = []
            for i in range(2):
                path = root / f'dev{i}.json'
                path.write_text(json.dumps({'source_manifest_sha256': f'source{i}', 'lexical_model_sha256': 'model',
                    'lexical_training_source_manifest_sha256': 'training', 'lexical_baseline_fingerprint': 'baseline',
                    'lexical_development_mode': True, 'compare_with_refinement': True,
                    'lexical_development_sweep': [
                        {'threshold': .8, 'new_benign_flagged': 1, 'new_malicious_flagged': 10},
                        {'threshold': .9, 'new_benign_flagged': 0, 'new_malicious_flagged': 5},
                        {'threshold': .95, 'new_benign_flagged': 0, 'new_malicious_flagged': 2}]}))
                reports.append(path)
            out = root / 'selected.json'
            result = subprocess.run([sys.executable, str(code / 'select_lexical_threshold.py'), '--development-report', str(reports[0]),
                                     '--development-report', str(reports[1]), '--out', str(out)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(out.read_text())['selected']['threshold'], .9)

    def test_aux_selector_rejects_new_benign_flags(self):
        code = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            reports = []
            for i in range(2):
                path = root / f'aux{i}.json'
                path.write_text(json.dumps({'source_manifest_sha256': f'source{i}', 'aux_model_sha256': 'model',
                    'aux_training_source_manifest_sha256': 'training', 'aux_baseline_fingerprint': 'baseline',
                    'aux_lexical_development_mode': True, 'aux_development_sweep': [
                        {'threshold': .8, 'new_benign_flagged': 1, 'new_malicious_flagged': 10},
                        {'threshold': .9, 'new_benign_flagged': 0, 'new_malicious_flagged': 5},
                        {'threshold': .95, 'new_benign_flagged': 0, 'new_malicious_flagged': 2}]}))
                reports.append(path)
            out = root / 'selected.json'
            result = subprocess.run([sys.executable, str(code / 'select_aux_threshold.py'), '--development-report', str(reports[0]),
                                     '--development-report', str(reports[1]), '--out', str(out)], capture_output=True, text=True)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(out.read_text())['selected']['threshold'], .9)
    def test_refinement_indicators_are_bounded_and_body_safe(self):
        self.assertTrue(refinement_indicators('/?q=userPassword%3A2.5.13.18%3A%3D123', {}, '')['ldap'])
        self.assertTrue(refinement_indicators('/?q=%5C%5Chost%5Cc%24%5Cpath', {}, '')['windows_share'])
        self.assertTrue(refinement_indicators('/?q=%7Cset%20%2Fa%2012*3', {}, '')['shell_math'])
        self.assertTrue(refinement_indicators('/?q=%3C!DOCTYPE%20x%20SYSTEM%20%22%2F%2Fhost%2Fx%22%3E', {}, '')['external_doctype'])
        self.assertFalse(any(refinement_indicators('/search?q=regular+text', {'cookie': 'userPassword:2.5.13.18:=1'}, '').values()))
        self.assertFalse(any(refinement_indicators('/', {'content-type': 'application/octet-stream'}, 'userPassword:2.5.13.18:=1').values()))
        self.assertFalse(any(refinement_indicators('/', {'content-type': 'text/plain', 'content-encoding': 'gzip'}, 'userPassword:2.5.13.18:=1').values()))
        self.assertFalse(any(refinement_indicators('/', {'content-type': 'text/plain'}, 'x' * 65536 + 'userPassword:2.5.13.18:=1').values()))

    def test_extra_indicators_respect_body_limits_and_content_type(self):
        attack = '{"q":"{{12*34}}"}'
        self.assertTrue(extra_indicators('/', {'content-type': 'application/json'}, attack)['template_arithmetic'])
        self.assertFalse(any(extra_indicators('/', {'content-type': 'application/octet-stream'}, attack).values()))
        self.assertFalse(any(extra_indicators('/', {'content-type': 'application/json', 'content-encoding': 'gzip'}, attack).values()))
        self.assertFalse(any(extra_indicators('/', {'cookie': attack}, '').values()))
        self.assertFalse(extra_indicators('/', {'content-type': 'text/plain'}, 'x' * 65536 + attack)['template_arithmetic'])
        self.assertTrue(extra_indicators('/?x=%257b%257b12%252a34%257d%257d', {}, '')['template_arithmetic'])
        self.assertTrue(extra_indicators('/', {'content-type': 'application/xml'}, '<!ENTITY x SYSTEM "file:x">')['entity_system'] is False)
        self.assertTrue(extra_indicators('/', {'content-type': 'text/xml'}, '<!ENTITY x SYSTEM "file:x">')['entity_system'])

    def test_offline_indicators_are_bounded_and_decode_iteratively(self):
        self.assertTrue(indicators('/?path=%252e%252e%252f%252e%252e%252fetc')['traversal'])
        self.assertTrue(indicators('/?x=%250d%250aSet-Cookie%3Avalue')['split_header'])
        self.assertFalse(any(indicators('/search?q=ordinary+address').values()))
        self.assertFalse(indicators('/search?q=laundry../bin')['traversal'])
        self.assertFalse(indicators('/' + 'a' * 8192 + '/../../secret')['traversal'])

    def test_microdata_overlap_values_cover_query_and_json(self):
        request = {'url': '/api?q=long+example', 'body': '{"input": "another value"}'}
        self.assertIn('long example', microdata_values(request))
        self.assertIn('another value', microdata_values(request))
        self.assertEqual(microdata_values(request), wamm_values(request))

    def test_payload_overlap_ignores_case_and_known_encoding(self):
        self.assertEqual(payload_key('SELECT%20VALUE'), payload_key('select value'))
        rows = pd.DataFrame([{'url': '/?q=SELECT%20VALUE', 'body': '', 'headers': '{}'}])
        self.assertIn(payload_key('select value'), training_payload_keys(rows))
        self.assertIsNone(payload_key(''))

    def test_development_selector_uses_only_valid_constraints(self):
        code = Path(__file__).resolve().parent
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            val = root / 'val.json'
            val.write_text(json.dumps({'selection_split': 'validation', 'model_sha256': 'model',
                                       'dataset_sha256': 'data', 'split_sha256': 'split',
                                       'selected': {'threshold': .75}, 'decision_policy': 'attack_mass'}))
            common = {'model_sha256': 'model', 'training_dataset_sha256': 'data',
                      'validation_sha256': sha256(val), 'comparison_model_sha256': 'baseline'}
            reports = []
            for i in range(2):
                p = root / f'dev{i}.json'
                p.write_text(json.dumps({**common, 'source_manifest_sha256': f'source{i}', 'development_sweep': [
                    {'threshold': .75, 'benign_flagged': 9, 'baseline_benign_flagged': 10, 'malicious_flagged': 100, 'baseline_malicious_lost': 1},
                    {'threshold': .80, 'benign_flagged': 9, 'baseline_benign_flagged': 10, 'malicious_flagged': 90, 'baseline_malicious_lost': 0},
                    {'threshold': .85, 'benign_flagged': 8, 'baseline_benign_flagged': 10, 'malicious_flagged': 80, 'baseline_malicious_lost': 0},
                ]}))
                reports.append(p)
            out = root / 'selection.json'
            r = subprocess.run([sys.executable, str(code / 'select_development_threshold.py'), '--validation-report', str(val),
                                '--development-report', str(reports[0]), '--development-report', str(reports[1]),
                                '--out', str(out)], capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            self.assertEqual(json.loads(out.read_text())['selected']['threshold'], .8)

    def test_attack_corpus_parser_preserves_body_and_drops_sensitive_headers(self):
        request = parse_request('POST /api?q=1 HTTP/1.1\r\nContent-Type: text/plain\r\nAuthorization: secret\r\n\r\nhello')
        self.assertEqual(request['url'], '/api?q=1')
        self.assertEqual(request['body'], 'hello')
        self.assertEqual(request['headers'], {'content-type': 'text/plain'})
        with self.assertRaises(ValueError): parse_request('not an HTTP request')

    def test_absolute_and_relative_request_targets(self):
        self.assertEqual(target('https://example.invalid/api/items?q=1'), '/api/items?q=1')
        self.assertEqual(target('/search?q=a'), '/search?q=a')
        with self.assertRaises(ValueError): target('ftp://example.invalid/file')

    def test_overlap_key_and_api_heuristic(self):
        self.assertEqual(request_key('GET', '/x', ''), request_key('GET', '/x', ''))
        self.assertNotEqual(request_key('GET', '/x', ''), request_key('POST', '/x', ''))
        self.assertTrue(api_like('/api/items', {}))
        self.assertTrue(api_like('/wp-json/wp/v2/posts', {}))
        self.assertTrue(api_like('/wp-json', {}))
        self.assertTrue(api_like('/?rest_route=%2Fcalendar%2Fv1%2Fevents', {}))
        self.assertFalse(api_like('/?rest_route=not-a-route', {}))
        self.assertTrue(api_like('/xmlrpc.php', {}))
        self.assertTrue(api_like('/wp-admin/admin-ajax.php', {}))
        self.assertTrue(api_like('/other', {'Content-Type': 'application/json'}))
        self.assertFalse(api_like('/about', {}))

    def test_external_report_excludes_training_overlap_and_raw_requests(self):
        root_code = Path(__file__).resolve().parent.parent
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            rows = [{'method': 'GET', 'url': f'/{label}/{group}/{i}', 'headers': '{}', 'body': '',
                     'label': label, 'group_id': f'{label}-{group}'}
                    for label in ('benign', 'sqli') for group in range(4) for i in range(2)]
            dataset, candidate = root / 'dataset.csv', root / 'candidate'
            pd.DataFrame(rows).to_csv(dataset, index=False)
            run = lambda *args: subprocess.run([sys.executable, *map(str, args)], capture_output=True, text=True)
            trained = run(root_code / 'ml-service/train.py', '--dataset', dataset, '--output-dir', candidate)
            self.assertEqual(trained.returncode, 0, trained.stderr)
            validation = root / 'validation.json'
            selected = run(root_code / 'ml-service/threshold_sweep.py', '--dataset', dataset, '--candidate-dir', candidate,
                           '--max-fpr', '1', '--out', validation)
            self.assertEqual(selected.returncode, 0, selected.stderr)
            split = json.loads((candidate / 'splits.json').read_text())
            known = next(row for row in rows if row['group_id'] in split['groups']['train'])
            source = root / 'sources'
            source.mkdir()
            site = source / 'site.json'
            site.write_text(json.dumps([{'method': known['method'], 'url': known['url'], 'headers': {}, 'data': ''},
                                        {'method': 'GET', 'url': '/secret-never-emit', 'headers': {}, 'data': ''}]))
            (source / 'manifest.json').write_text(json.dumps({'files': [{'name': 'site.json', 'sha256': sha256(site)}]}))
            report = root / 'result.json'
            evaluated = run(root_code / 'evaluation/evaluate_external.py', '--source-dir', source, '--dataset', dataset,
                            '--candidate-dir', candidate, '--validation-report', validation,
                            '--compare-candidate-dir', candidate, '--compare-validation-report', validation, '--out', report)
            self.assertEqual(evaluated.returncode, 0, evaluated.stderr)
            data = json.loads(report.read_text())
            self.assertEqual(data['excluded']['exact_train_overlap'], 1)
            self.assertEqual(data['groups'][0]['total'], 1)
            self.assertEqual(data['groups'][0]['baseline_flagged'], data['groups'][0]['flagged'])
            self.assertEqual(data['groups'][0]['newly_flagged'], 0)
            self.assertNotIn('secret-never-emit', report.read_text())
            waf = source / 'waf-bench.jsonl'
            waf.write_text(json.dumps({'id': 'a', 'label': 'malicious', 'category': 'ssrf', 'method': 'GET',
                                       'path': '/fetch', 'query': {'url': 'https://example.invalid'},
                                       'headers': {}, 'body': None}) + '\n')
            candidate2 = root / 'candidate2'
            trained2 = run(root_code / 'ml-service/train.py', '--dataset', dataset, '--output-dir', candidate2,
                           '--waf-development', waf, '--waf-repetitions', '1', '--augment-command', '2',
                           '--decision-policy', 'attack_mass')
            self.assertEqual(trained2.returncode, 0, trained2.stderr)
            validation2 = root / 'validation2.json'
            selected2 = run(root_code / 'ml-service/threshold_sweep.py', '--dataset', dataset, '--candidate-dir', candidate2,
                            '--max-fpr', '1', '--out', validation2)
            self.assertEqual(selected2.returncode, 0, selected2.stderr)
            (source / 'manifest.json').write_text(json.dumps({'files': [
                {'name': 'site.json', 'sha256': sha256(site)}, {'name': waf.name, 'sha256': sha256(waf)}]}))
            report2 = root / 'result2.json'
            compared = run(root_code / 'evaluation/evaluate_external.py', '--source-dir', source, '--dataset', dataset,
                           '--candidate-dir', candidate2, '--validation-report', validation2, '--waf-development', waf,
                           '--compare-candidate-dir', candidate, '--compare-validation-report', validation, '--out', report2)
            self.assertEqual(compared.returncode, 0, compared.stderr)
            self.assertEqual(json.loads(report2.read_text())['excluded']['training_source_file'], 1)
            candidate3 = root / 'candidate3'
            trained3 = run(root_code / 'ml-service/train.py', '--dataset', dataset, '--output-dir', candidate3,
                           '--waf-development', waf, '--waf-repetitions', '1', '--augment-command', '2',
                           '--augment-address', '4', '--decision-policy', 'attack_mass')
            self.assertEqual(trained3.returncode, 0, trained3.stderr)
            validation3 = root / 'validation3.json'
            selected3 = run(root_code / 'ml-service/threshold_sweep.py', '--dataset', dataset, '--candidate-dir', candidate3,
                            '--max-fpr', '1', '--out', validation3)
            self.assertEqual(selected3.returncode, 0, selected3.stderr)
            base_args = [root_code / 'evaluation/evaluate_external.py', '--source-dir', source, '--dataset', dataset,
                         '--candidate-dir', candidate3, '--validation-report', validation3, '--waf-development', waf,
                         '--compare-candidate-dir', candidate3, '--compare-validation-report', validation3,
                         '--rescue-candidate-dir', candidate2, '--rescue-threshold', '0']
            denied = run(*base_args, '--out', root / 'denied.json')
            self.assertNotEqual(denied.returncode, 0)
            self.assertIn('at least two development manifests', denied.stderr)
            second_manifest = root / 'other-manifest.json'
            second_manifest.write_text('{}')
            reused = run(*base_args, '--rescue-development-manifest', source / 'manifest.json',
                         '--rescue-development-manifest', second_manifest, '--out', root / 'reused.json')
            self.assertNotEqual(reused.returncode, 0)
            self.assertIn('cannot be reused', reused.stderr)
            report3 = root / 'result3.json'
            rescued = run(*base_args, '--rescue-development-mode', '--out', report3)
            self.assertEqual(rescued.returncode, 0, rescued.stderr)
            result3 = json.loads(report3.read_text())
            self.assertTrue(result3['rescue_development_mode'])
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in result3['groups']))
            self.assertEqual(result3['rescue_model_sha256'], sha256(candidate2 / 'candidate.pkl'))
            shadow = root / 'shadow.json'
            with_shadow = run(*base_args, '--rescue-development-mode', '--compare-with-rescue',
                              '--shadow-indicators', '--shadow-development-mode', '--out', shadow)
            self.assertEqual(with_shadow.returncode, 0, with_shadow.stderr)
            shadow_result = json.loads(shadow.read_text())
            self.assertTrue(shadow_result['compare_with_rescue'])
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in shadow_result['groups']))
            shadow_reused = run(*base_args, '--rescue-development-mode', '--shadow-indicators',
                                '--shadow-development-manifest', source / 'manifest.json',
                                '--shadow-development-manifest', second_manifest, '--out', root / 'shadow-reused.json')
            self.assertNotEqual(shadow_reused.returncode, 0)
            self.assertIn('Shadow development source cannot be reused', shadow_reused.stderr)
            shadow_sweep = run(*base_args, '--rescue-development-mode', '--shadow-indicators',
                               '--shadow-development-mode', '--development-sweep', '--out', root / 'shadow-sweep.json')
            self.assertNotEqual(shadow_sweep.returncode, 0)
            self.assertIn('does not include shadow indicators', shadow_sweep.stderr)
            extra = root / 'extra.json'
            tested = run(*base_args, '--rescue-development-mode', '--compare-with-rescue', '--shadow-indicators',
                         '--shadow-development-mode', '--compare-with-shadow', '--extra-indicators',
                         '--extra-development-mode', '--out', extra)
            self.assertEqual(tested.returncode, 0, tested.stderr)
            extra_result = json.loads(extra.read_text())
            self.assertTrue(extra_result['compare_with_shadow'])
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in extra_result['groups']))
            extra_reused = run(*base_args, '--rescue-development-mode', '--extra-indicators',
                               '--extra-development-manifest', source / 'manifest.json',
                               '--extra-development-manifest', second_manifest, '--out', root / 'extra-reused.json')
            self.assertNotEqual(extra_reused.returncode, 0)
            self.assertIn('Extra development source cannot be reused', extra_reused.stderr)
            final_refine = root / 'refine.json'
            refined = run(*base_args, '--rescue-development-mode', '--compare-with-rescue', '--shadow-indicators',
                          '--shadow-development-mode', '--compare-with-shadow', '--extra-indicators',
                          '--extra-development-mode', '--compare-with-extra', '--refinement-indicators',
                          '--refinement-development-mode', '--out', final_refine)
            self.assertEqual(refined.returncode, 0, refined.stderr)
            result_refine = json.loads(final_refine.read_text())
            self.assertTrue(result_refine['compare_with_extra'])
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in result_refine['groups']))
            refine_reused = run(*base_args, '--rescue-development-mode', '--refinement-indicators',
                                '--refinement-development-manifest', source / 'manifest.json',
                                '--refinement-development-manifest', second_manifest, '--out', root / 'refine-reused.json')
            self.assertNotEqual(refine_reused.returncode, 0)
            self.assertIn('Refinement development source cannot be reused', refine_reused.stderr)
            lex_source = root / 'lex-source'
            lex_source.mkdir()
            lex_file = lex_source / 'independent-http.jsonl'
            lex_file.write_text(json.dumps({'method': 'GET', 'url': '/lexical-training-only', 'body': '',
                                            'headers': {}, 'label': 'malicious'}) + '\n')
            (lex_source / 'manifest.json').write_text(json.dumps({'files': [{'name': lex_file.name, 'sha256': sha256(lex_file)}]}))
            lex_dir = root / 'lex-model'
            lex_dir.mkdir()
            vec = HashingVectorizer(analyzer='char', ngram_range=(3, 5), n_features=1024, alternate_sign=False)
            clf = SGDClassifier(loss='log_loss', random_state=42).fit(vec.transform(['benign example', 'danger example']), [0, 1])
            joblib.dump({'vectorizer': vec, 'model': clf}, lex_dir / 'candidate.pkl')
            split3 = json.loads((candidate3 / 'splits.json').read_text())
            lex_manifest = {'model_sha256': sha256(lex_dir / 'candidate.pkl'),
                            'source_manifest_sha256': sha256(lex_source / 'manifest.json'),
                            'base_split_sha256': sha256(candidate3 / 'splits.json'), 'dataset_sha256': split3['dataset_sha256'],
                            'website_training': split3.get('website_training'),
                            'input_code_sha256': sha256(root_code / 'evaluation/lexical_input.py'),
                            'input_dependency_sha256': sha256(root_code / 'evaluation/additional_indicators.py'),
                            'training_code_sha256': sha256(root_code / 'evaluation/train_lexical_candidate.py')}
            (lex_dir / 'manifest.json').write_text(json.dumps(lex_manifest))
            lex_args = [*base_args, '--rescue-development-mode', '--compare-with-rescue', '--shadow-indicators',
                        '--shadow-development-mode', '--compare-with-shadow', '--extra-indicators', '--extra-development-mode',
                        '--compare-with-extra', '--refinement-indicators', '--refinement-development-mode',
                        '--compare-with-refinement', '--lexical-candidate-dir', lex_dir, '--lexical-source-dir', lex_source]
            lex_report = root / 'lex-report.json'
            lex_run = run(*lex_args, '--lexical-development-mode', '--out', lex_report)
            self.assertEqual(lex_run.returncode, 0, lex_run.stderr)
            lex_result = json.loads(lex_report.read_text())
            self.assertTrue(lex_result['lexical_development_sweep'])
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in lex_result['groups']))
            selection = root / 'lex-selection.json'
            selection.write_text(json.dumps({'lexical_model_sha256': lex_manifest['model_sha256'],
                'lexical_training_source_manifest_sha256': lex_manifest['source_manifest_sha256'],
                'baseline_fingerprint': lex_result['lexical_baseline_fingerprint'],
                'development_source_manifest_hashes': [sha256(source / 'manifest.json'), 'unrelated'], 'selected': {'threshold': .9}}))
            lex_reused = run(*lex_args, '--lexical-selection-report', selection, '--out', root / 'lex-reused.json')
            self.assertNotEqual(lex_reused.returncode, 0)
            self.assertIn('reused development source', lex_reused.stderr)
            selected_lex = root / 'lex-selection-valid.json'
            selected_lex.write_text(json.dumps({'lexical_model_sha256': lex_manifest['model_sha256'],
                'lexical_training_source_manifest_sha256': lex_manifest['source_manifest_sha256'],
                'baseline_fingerprint': lex_result['lexical_baseline_fingerprint'],
                'development_source_manifest_hashes': ['unrelated', 'unrelated2'], 'selected': {'threshold': .9}}))
            aux_source = root / 'aux-source'
            aux_source.mkdir()
            aux_file = aux_source / 'independent-http.jsonl'
            aux_file.write_text(json.dumps({'method': 'GET', 'url': '/auxiliary-training-only', 'body': '',
                                            'headers': {}, 'label': 'malicious'}) + '\n')
            (aux_source / 'manifest.json').write_text(json.dumps({'files': [{'name': aux_file.name, 'sha256': sha256(aux_file)}]}))
            aux_dir = root / 'aux-model'
            aux_dir.mkdir()
            joblib.dump({'vectorizer': vec, 'model': clf}, aux_dir / 'candidate.pkl')
            aux_manifest = {**lex_manifest, 'model_sha256': sha256(aux_dir / 'candidate.pkl'),
                            'source_manifest_sha256': sha256(aux_source / 'manifest.json'),
                            'website_training': split3.get('website_training')}
            (aux_dir / 'manifest.json').write_text(json.dumps(aux_manifest))
            aux_args = [*lex_args, '--lexical-selection-report', selected_lex, '--aux-lexical-candidate-dir', aux_dir,
                        '--aux-lexical-source-dir', aux_source]
            aux_report = root / 'aux-report.json'
            aux_run = run(*aux_args, '--aux-lexical-development-mode', '--out', aux_report)
            self.assertEqual(aux_run.returncode, 0, aux_run.stderr)
            aux_result = json.loads(aux_report.read_text())
            self.assertTrue(aux_result['aux_development_sweep'])
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in aux_result['groups']))
            aux_selection = root / 'aux-selection.json'
            aux_selection.write_text(json.dumps({'aux_model_sha256': aux_manifest['model_sha256'],
                'aux_training_source_manifest_sha256': aux_manifest['source_manifest_sha256'],
                'baseline_fingerprint': aux_result['aux_baseline_fingerprint'],
                'development_source_manifest_hashes': [sha256(source / 'manifest.json'), 'unrelated'], 'selected': {'threshold': .9}}))
            aux_reused = run(*aux_args, '--aux-lexical-selection-report', aux_selection, '--out', root / 'aux-reused.json')
            self.assertNotEqual(aux_reused.returncode, 0)
            self.assertIn('reused development source', aux_reused.stderr)
            selected_aux = root / 'aux-selection-valid.json'
            selected_aux.write_text(json.dumps({'aux_model_sha256': aux_manifest['model_sha256'],
                'aux_training_source_manifest_sha256': aux_manifest['source_manifest_sha256'],
                'baseline_fingerprint': aux_result['aux_baseline_fingerprint'],
                'development_source_manifest_hashes': ['unrelated', 'unrelated2'], 'selected': {'threshold': .9}}))
            struct_args = [*aux_args, '--aux-lexical-selection-report', selected_aux, '--structural-indicators']
            struct_report = root / 'struct-report.json'
            struct_run = run(*struct_args, '--structural-development-mode', '--out', struct_report)
            self.assertEqual(struct_run.returncode, 0, struct_run.stderr)
            struct_result = json.loads(struct_report.read_text())
            self.assertTrue(struct_result['structural_indicators'])
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in struct_result['groups']))
            struct_reused = run(*struct_args, '--structural-development-manifest', source / 'manifest.json',
                                '--structural-development-manifest', second_manifest, '--out', root / 'struct-reused.json')
            self.assertNotEqual(struct_reused.returncode, 0)
            self.assertIn('Structural development source cannot be reused', struct_reused.stderr)
            sql_args = [*struct_args, '--structural-development-mode', '--sqli-indicators']
            sql_run = run(*sql_args, '--sqli-development-mode', '--out', root / 'sql-dev.json')
            self.assertEqual(sql_run.returncode, 0, sql_run.stderr)
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in json.loads((root / 'sql-dev.json').read_text())['groups']))
            sql_reused = run(*sql_args, '--sqli-development-manifest', source / 'manifest.json',
                             '--sqli-development-manifest', second_manifest, '--out', root / 'sql-reused.json')
            self.assertNotEqual(sql_reused.returncode, 0)
            self.assertIn('SQLi development source cannot be reused', sql_reused.stderr)
            bool_args = [*sql_args, '--sqli-development-mode', '--boolean-sqli-indicators']
            bool_run = run(*bool_args, '--boolean-sqli-development-mode', '--out', root / 'bool-dev.json')
            self.assertEqual(bool_run.returncode, 0, bool_run.stderr)
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in json.loads((root / 'bool-dev.json').read_text())['groups']))
            bool_reused = run(*bool_args, '--boolean-sqli-development-manifest', source / 'manifest.json',
                              '--boolean-sqli-development-manifest', second_manifest, '--out', root / 'bool-reused.json')
            self.assertNotEqual(bool_reused.returncode, 0)
            self.assertIn('Boolean SQLi development source cannot be reused', bool_reused.stderr)
            numeric_args = [*bool_args, '--boolean-sqli-development-mode', '--numeric-sqli-indicators']
            numeric_run = run(*numeric_args, '--numeric-sqli-development-mode', '--out', root / 'numeric-dev.json')
            self.assertEqual(numeric_run.returncode, 0, numeric_run.stderr)
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in json.loads((root / 'numeric-dev.json').read_text())['groups']))
            numeric_reused = run(*numeric_args, '--numeric-sqli-development-manifest', source / 'manifest.json',
                                 '--numeric-sqli-development-manifest', second_manifest, '--out', root / 'numeric-reused.json')
            self.assertNotEqual(numeric_reused.returncode, 0)
            self.assertIn('Numeric SQLi development source cannot be reused', numeric_reused.stderr)
            probe_args = [*numeric_args, '--numeric-sqli-development-mode', '--sqli-probe-indicators']
            probe_run = run(*probe_args, '--sqli-probe-development-mode', '--out', root / 'probe-dev.json')
            self.assertEqual(probe_run.returncode, 0, probe_run.stderr)
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in json.loads((root / 'probe-dev.json').read_text())['groups']))
            probe_reused = run(*probe_args, '--sqli-probe-development-manifest', source / 'manifest.json',
                               '--sqli-probe-development-manifest', second_manifest, '--out', root / 'probe-reused.json')
            self.assertNotEqual(probe_reused.returncode, 0)
            self.assertIn('SQLi probe development source cannot be reused', probe_reused.stderr)
            bp_args = [*probe_args, '--sqli-probe-development-mode', '--sqli-boolean-probe']
            bp_run = run(*bp_args, '--sqli-boolean-probe-development-mode', '--out', root / 'bp-dev.json')
            self.assertEqual(bp_run.returncode, 0, bp_run.stderr)
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in json.loads((root / 'bp-dev.json').read_text())['groups']))
            bp_reused = run(*bp_args, '--sqli-boolean-probe-development-manifest', source / 'manifest.json',
                            '--sqli-boolean-probe-development-manifest', second_manifest, '--out', root / 'bp-reused.json')
            self.assertNotEqual(bp_reused.returncode, 0)
            self.assertIn('Boolean probe development source cannot be reused', bp_reused.stderr)
            quote_args = [*bp_args, '--sqli-boolean-probe-development-mode', '--sqli-quote-probe']
            quote_run = run(*quote_args, '--sqli-quote-probe-development-mode', '--out', root / 'quote-dev.json')
            self.assertEqual(quote_run.returncode, 0, quote_run.stderr)
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in json.loads((root / 'quote-dev.json').read_text())['groups']))
            quote_reused = run(*quote_args, '--sqli-quote-probe-development-manifest', source / 'manifest.json',
                               '--sqli-quote-probe-development-manifest', second_manifest, '--out', root / 'quote-reused.json')
            self.assertNotEqual(quote_reused.returncode, 0)
            self.assertIn('Quote probe development source cannot be reused', quote_reused.stderr)
            control_args = [*quote_args, '--sqli-quote-probe-development-mode', '--sqli-control-probe']
            control_run = run(*control_args, '--sqli-control-probe-development-mode', '--out', root / 'control-dev.json')
            self.assertEqual(control_run.returncode, 0, control_run.stderr)
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in json.loads((root / 'control-dev.json').read_text())['groups']))
            control_reused = run(*control_args, '--sqli-control-probe-development-manifest', source / 'manifest.json',
                                 '--sqli-control-probe-development-manifest', second_manifest, '--out', root / 'control-reused.json')
            self.assertNotEqual(control_reused.returncode, 0)
            self.assertIn('Control probe development source cannot be reused', control_reused.stderr)
            order_args = [*control_args, '--sqli-control-probe-development-mode', '--sqli-order-probe']
            order_run = run(*order_args, '--sqli-order-probe-development-mode', '--out', root / 'order-dev.json')
            self.assertEqual(order_run.returncode, 0, order_run.stderr)
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in json.loads((root / 'order-dev.json').read_text())['groups']))
            order_reused = run(*order_args, '--sqli-order-probe-development-manifest', source / 'manifest.json',
                               '--sqli-order-probe-development-manifest', second_manifest, '--out', root / 'order-reused.json')
            self.assertNotEqual(order_reused.returncode, 0)
            self.assertIn('Order probe development source cannot be reused', order_reused.stderr)
            having_args = [*order_args, '--sqli-order-probe-development-mode', '--sqli-having-probe']
            having_run = run(*having_args, '--sqli-having-probe-development-mode', '--out', root / 'having-dev.json')
            self.assertEqual(having_run.returncode, 0, having_run.stderr)
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in json.loads((root / 'having-dev.json').read_text())['groups']))
            having_reused = run(*having_args, '--sqli-having-probe-development-manifest', source / 'manifest.json',
                                '--sqli-having-probe-development-manifest', second_manifest, '--out', root / 'having-reused.json')
            self.assertNotEqual(having_reused.returncode, 0)
            self.assertIn('Having probe development source cannot be reused', having_reused.stderr)
            case_args = [*having_args, '--sqli-having-probe-development-mode', '--sqli-case-probe']
            case_run = run(*case_args, '--sqli-case-probe-development-mode', '--out', root / 'case-dev.json')
            self.assertEqual(case_run.returncode, 0, case_run.stderr)
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in json.loads((root / 'case-dev.json').read_text())['groups']))
            case_reused = run(*case_args, '--sqli-case-probe-development-manifest', source / 'manifest.json',
                              '--sqli-case-probe-development-manifest', second_manifest, '--out', root / 'case-reused.json')
            self.assertNotEqual(case_reused.returncode, 0)
            self.assertIn('Case probe development source cannot be reused', case_reused.stderr)
            comment_args = [*case_args, '--sqli-case-probe-development-mode', '--sqli-comment-probe']
            comment_run = run(*comment_args, '--sqli-comment-probe-development-mode', '--out', root / 'comment-dev.json')
            self.assertEqual(comment_run.returncode, 0, comment_run.stderr)
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in json.loads((root / 'comment-dev.json').read_text())['groups']))
            comment_reused = run(*comment_args, '--sqli-comment-probe-development-manifest', source / 'manifest.json',
                                 '--sqli-comment-probe-development-manifest', second_manifest, '--out', root / 'comment-reused.json')
            self.assertNotEqual(comment_reused.returncode, 0)
            self.assertIn('Comment probe development source cannot be reused', comment_reused.stderr)
            function_args = [*comment_args, '--sqli-comment-probe-development-mode', '--sqli-function-probe']
            function_run = run(*function_args, '--sqli-function-probe-development-mode', '--out', root / 'function-dev.json')
            self.assertEqual(function_run.returncode, 0, function_run.stderr)
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in json.loads((root / 'function-dev.json').read_text())['groups']))
            function_reused = run(*function_args, '--sqli-function-probe-development-manifest', source / 'manifest.json',
                                  '--sqli-function-probe-development-manifest', second_manifest, '--out', root / 'function-reused.json')
            self.assertNotEqual(function_reused.returncode, 0)
            self.assertIn('Function probe development source cannot be reused', function_reused.stderr)
            path_args = [*function_args, '--sqli-function-probe-development-mode', '--sqli-path-probe']
            path_run = run(*path_args, '--sqli-path-probe-development-mode', '--out', root / 'path-dev.json')
            self.assertEqual(path_run.returncode, 0, path_run.stderr)
            self.assertTrue(all(g['no_longer_flagged'] == 0 for g in json.loads((root / 'path-dev.json').read_text())['groups']))
            path_reused = run(*path_args, '--sqli-path-probe-development-manifest', source / 'manifest.json',
                              '--sqli-path-probe-development-manifest', second_manifest, '--out', root / 'path-reused.json')
            self.assertNotEqual(path_reused.returncode, 0)
            self.assertIn('Path probe development source cannot be reused', path_reused.stderr)


if __name__ == '__main__': unittest.main()
