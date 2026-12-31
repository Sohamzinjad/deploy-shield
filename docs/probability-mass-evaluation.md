# Probability-mass experiment

## Decision

Do not deploy this candidate. It detected more source-labeled attack values on the fresh parameter sample, but also newly flagged 15 source-labeled benign values. This does not meet the requested no-increase condition. Observation mode and the deployed model are unchanged. The live ML service explicitly rejects candidates using the experimental `attack_mass` policy; its risk score and serving semantics require further review before any promotion.

## Investigation

On the previously evaluated synthetic HTTP corpus, the prior candidate lost 159 detections that its baseline flagged. Three had benign as the candidate's top class; 156 still had an attack class on top but that class score was below the candidate's higher 0.75 cutoff. The baseline used 0.70. The prior corpus and its results have now been used for development, not independent testing.

The experimental policy sums the model's attack-class probabilities (`1 - P(benign)`) and uses the strongest attack class as a descriptive label. The score is not proven calibrated. It uses the same trained forest as the prior argmax reference; the retrained reference and earlier candidate probabilities differed by at most 3.4e-16 on 1,000 validation rows. Neither policy is a security guarantee.

The synthetic validation sweep first established a provisional 1% false-positive ceiling. Two already-seen development sources were then used to select an experimental 0.79 cutoff: at that cutoff the new policy flagged 642 versus 590 source-labeled malicious requests on the development HTTP set, and no more total source-labeled benign requests on either development sample (84 versus 94 synthetic, 51 versus 60 recorded). The selection is adaptive development evidence and the cutoff is not a production recommendation. The reference uses its own validation-selected 0.75 cutoff.

The known CRS command-body case is flagged by both policies at their selected cutoffs; it previously guided training and is diagnostic only. The classifier's broadened `web_attack` label also requires careful review before use in a product.

## Fresh recorded website requests

Six previously unexamined capture files from the [open-appsec legitimate request dataset](https://github.com/openappsec/waf-comparison-project) were fetched after policy and threshold selection. The provider describes them as recorded browsing requests and states that the legitimate dataset is Apache-2.0 licensed. After excluding 144 exact matches against reconstructed training requests, both policies were scored on the same 8,657 source-labeled benign requests. The experimental policy flagged 127 versus 150 for the reference; none was newly flagged. Both flagged 0 of 1,273 API-like requests, where API-like is a URL/content-type heuristic, not verified API ground truth.

These are provider labels, not individual review. Captures may contain correlated requests, shared third-party traffic and near duplicates. Exact-match exclusions cannot prove independence or guarantee a production false-positive rate.

## Fresh synthetic parameter values

The pinned [HttpParamsDataset](https://github.com/Morzeux/HttpParamsDataset) repository describes parameter values drawn from public sources and lists an MIT license; constituent-source terms should be checked before redistribution. Its `payload_test.csv` was fetched after model and threshold selection and each value was wrapped as a synthetic GET query. These are not captured website or API requests. Some sources, such as FuzzDB and CSIC, may share payload families with other public corpora, so provenance independence is limited.

The evaluator conservatively excluded 171 exact normalized payload overlaps with reconstructed training values: 170 benign and one malicious. It does not detect semantic variants. On the remaining 3,920 source-labeled malicious values, the experimental policy flagged 2,136 versus 396 for the reference. On 6,264 source-labeled benign values, it flagged 45 versus 30 for the reference; all 15 additional benign flags were newly flagged by the experiment. There were 3,920 distinct normalized malicious values and 6,264 distinct normalized benign values under the evaluator's case-folding and decoding rule. Labels are source claims and test-set scores do not measure real-world recall.

This corpus is now exposed development evidence for any future iteration. Do not retune to these results and then call it independent. A future decision needs a fresh, representative and independently labeled website/API holdout, reviewed attack families, measured calibration and latency, and stronger deployment isolation.

## Reproduce

The private manifests record checksums, training sources and code hashes. `docs/independent-attack-evaluation.md` describes the grouped data and development sources. Train matching reference and candidate bundles with the same data and parameters, using `--decision-policy argmax` and `--decision-policy attack_mass` respectively. Create validation reports with `ml-service/threshold_sweep.py`; generate paired development reports using `evaluation/evaluate_external.py --development-sweep`; then pass both reports to `evaluation/select_development_threshold.py`. That selector records the two development source hashes and refuses their reuse as final test inputs.

Fetch `evaluation/fetch_external.py --website-set fresh-test-2` and `evaluation/fetch_http_params.py`, normalize parameter values with `evaluation/normalize_http_params.py`, and score them with `evaluation/evaluate_external.py` using the selection report and both candidates. Raw requests, parameter values, models and reports remain in the Git-ignored private directory. The evaluation is feature-level only and does not replay requests to third-party systems.
