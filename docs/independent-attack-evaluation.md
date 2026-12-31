# Attack-detection experiment and independent checks

## Decision

Do not promote the experimental model. It flags the previously missed CRS command-body case, but on a separate synthetic HTTP corpus it flags fewer source-labeled malicious requests than the comparison model. Benign flags were lower on the samples checked, not guaranteed to remain lower in production. Observation mode and the deployed model remain unchanged.

## Development and model selection

The earlier CRS case `932120/2` was predicted benign despite a command-pattern feature match. Both the case and WAF-Bench were inspected in previous iterations and are **development data**, not independent tests. A threshold-only `1 - P(benign)` approach would have increased the development benign flag rate substantially at the level required to flag that case.

The experimental trainer adds 1,000 synthetic command-body examples after the synthetic split and uses the previously inspected WAF-Bench records as training-only examples (`--waf-development`, ten repetitions). A generic `web_attack` class covers selected categories outside SQLi/XSS/command injection; ambiguous scanner, sensitive-file and protocol-smuggling categories are not added. It also retains the previous 4,000 synthetic benign technical-text examples and 4,000 source-labeled benign browsing examples. The split manifest records checksums and parameters. Matching reserved synthetic requests are excluded from WAF training. Repeated requests and closely related payloads may still lead to memorization.

A reproducibly retrained no-WAF/no-command-augmentation comparison model used the same synthetic groups, feature schema, benign augmentation, website development records, seed and forest parameters. Each model's threshold was selected on the same previously used synthetic validation split with a **provisional**, not product-approved, 1% benign flag constraint: baseline 0.70, candidate 0.75. At those thresholds the candidate flagged the known CRS case as command injection with score 0.8288; two SQLi CRS cases were not flagged. CRS cases guided development and are not independent performance evidence.

## Fresh recorded browsing sample

Six additional browsing capture files from the [open-appsec legitimate request dataset](https://github.com/openappsec/waf-comparison-project) were reserved until model and threshold selection. The provider describes them as recorded website requests and states that the legitimate dataset is Apache-2.0 licensed. After conservatively excluding 115 exact training matches on method, path/query and body, the comparison was paired on the same 5,144 source-labeled benign requests:

| Result | Baseline at 0.70 | Candidate at 0.75 |
| --- | ---: | ---: |
| All recorded requests flagged | 74 / 5,144 | 50 / 5,144 |
| API-like requests flagged | 0 / 670 | 0 / 670 |

None of these recorded requests was newly flagged by the candidate. API-like is a URL/content-type heuristic, not independently verified API ground truth. Labels are the provider's claims. Captures can include shared third-party requests, near duplicates, correlated traffic and parsing differences; the six-site sample cannot prove a production false-positive rate or guarantee no newly flagged requests elsewhere.

## Separate synthetic HTTP corpus

The [notesbymuneeb synthetic HTTP dataset](https://huggingface.co/datasets/notesbymuneeb/ai-waf-dataset) states an MIT license and was not used in model selection. Its pinned source has 11,949 rows. The parser rejected 160 malformed or unsupported requests (9 labeled benign and 151 labeled malicious); the evaluator excluded another 104 exact training overlaps. These exclusions may bias the results. Different public datasets can contain related payloads, and the source labels are not independently verified.

On the remaining same 3,127 requests labeled malicious, the baseline flagged 748 and the candidate flagged 590. On 8,558 requests labeled benign, the baseline flagged 159 and the candidate flagged 94; one benign request was newly flagged by the candidate. API-like subsets and per-source details are in the private report. These are direct feature-level scores, not replay through the live gateway or proof of real-world attack recall.

## Reproduce

Use the pinned evaluation environment in `evaluation/README.md` and the grouped synthetic dataset and development browsing set in `website-api-evaluation.md`. The following commands write new private, ignored files and do not replay requests to any third-party website:

```sh
python evaluation/fetch_external.py --website-set initial-test --out-dir evaluation/private/dev-waf-source
python evaluation/fetch_external.py --website-set fresh-test --out-dir evaluation/private/fresh-web
python evaluation/fetch_attack_benchmark.py --out-dir evaluation/private/fresh-attack-raw
python evaluation/normalize_attack_benchmark.py --source evaluation/private/fresh-attack-raw/source.parquet --out-dir evaluation/private/fresh-attack
python ml-service/train.py --dataset evaluation/private/grouped.csv --output-dir evaluation/private/compare-baseline --augment-benign 4000 --website-training-dir evaluation/private/web-development --website-per-site 1000
python ml-service/train.py --dataset evaluation/private/grouped.csv --output-dir evaluation/private/attack-candidate --augment-benign 4000 --website-training-dir evaluation/private/web-development --website-per-site 1000 --augment-command 1000 --waf-development evaluation/private/dev-waf-source/waf-bench.jsonl --waf-repetitions 10
python ml-service/threshold_sweep.py --dataset evaluation/private/grouped.csv --candidate-dir evaluation/private/compare-baseline --max-fpr 0.01 --out evaluation/private/compare-validation.json
python ml-service/threshold_sweep.py --dataset evaluation/private/grouped.csv --candidate-dir evaluation/private/attack-candidate --max-fpr 0.01 --out evaluation/private/attack-validation.json
```

Run `evaluation/evaluate_external.py` separately for `fresh-web` and `fresh-attack`, passing `--dataset`, `--candidate-dir`, `--website-training-dir`, `--waf-development`, `--validation-report`, `--compare-candidate-dir`, `--compare-validation-report`, and a new `--out`. Manifests verify hashes, reconstruct both training sources, exclude exact training overlaps, and bind each validation threshold to its candidate. The raw source data and serialized candidate are intentionally ignored by Git; check dataset terms before redistribution.
