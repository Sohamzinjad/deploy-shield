# Website and API-like evaluation

## Decision

Do not deploy the experimental candidate. Although the source-labeled benign browsing results improved, its attack coverage is insufficient on the small WAF benchmark and the command-related CRS case remains missed. The existing model and observation-mode configuration remain unchanged. A real deployment decision requires a product-defined false-positive budget, independently labeled website/API traffic, broader attack coverage, and stronger isolation for unknown deployments.

## Training and development

The prior candidate's development false positives were concentrated in benign technical phrases resembling attack signatures. A bounded experiment compared class weighting, leaf size, and training-only synthetic benign-text augmentation. On the reused synthetic validation split, the augmentation selected at a **provisional** 1% FPR constraint scored 0.934% FPR and 98.79% attack flag rate at 0.70. Those figures are development results: the text was designed after inspecting validation errors and cannot be treated as unbiased test metrics.

The first independently sourced website sample then flagged 1,753/6,732 requests labeled legitimate by the provider; 114/1,075 API-like requests were flagged. This exposed distribution shift, so four separate capture files from the same public source were added as training-only benign examples. The final candidate also used 4,000 training-only synthetic technical-text examples. Source labels are provider claims, not individual human verification. Selection used the existing synthetic development validation split, a provisional 1% FPR constraint, and threshold 0.70. No threshold or model was selected using the final website set.

## Final website sample

The [open-appsec legitimate request dataset](https://github.com/openappsec/waf-comparison-project) states that its recordings were made while browsing real websites and that the legitimate dataset is Apache-2.0 licensed. Six different browsing capture files were reserved for the final evaluation. The archive ETag, source file hashes, candidate hash, validation hash and parameters are recorded in private manifests and reports.

After removing 617 requests matching training examples on method, path/query and body, the candidate flagged 96/11,231 provider-labeled legitimate requests (0.85%). The API-like subset flagged 3/1,004 (0.30%). API-like is a path/content-type heuristic, not a verified API-specific ground truth. Different browsing files may share third-party requests; the exact-overlap filter does not rule out related or near-duplicate requests. Requests are correlated and the source covers only one provider's browsing captures, so neither rate establishes production performance.

The original six-site sample was inspected previously and is now development evidence, not a fresh test. On its reused subset the revised candidate flagged 72/6,611 recorded requests. The earlier 1,753/6,732 figure used a slightly different subset: 121 recorded exact overlaps were subsequently excluded, so these two raw rates are not a perfectly paired comparison.

## Attack diagnostics

The [WAF-Bench](https://huggingface.co/datasets/netgoat-ai/WAF-Bench) dataset card describes 77 hand-curated synthetic HTTP requests under CC-BY-4.0. This small benchmark was already evaluated during development and is not an untouched final test. After excluding five exact training overlaps, the candidate flagged 27/53 records labeled malicious and 2/19 labeled benign. Its attacks include classes outside the model's three attack labels; these outcomes are not a real-world detection rate.

On the previously examined CRS case `932120/2`, the candidate predicted benign with probability 0.5425 and command injection with probability 0.4433. The command pattern feature matched once, but the classifier's top class was benign. The current decision rule requires an attack class to be the top class, so merely lowering its threshold would not flag this request. The CRS cases have influenced development and are diagnostic only.

The prior synthetic test split has also been seen during prior iterations and must not be represented as untouched evidence. Its current run flagged 130/4,257 benign rows; it does not explain real-world performance.

## Reproduce

Follow `ml-training.md` for the pinned Python environment and grouped synthetic dataset, then use new output paths:

```sh
python evaluation/fetch_external.py --website-set development --out-dir evaluation/private/web-development
python evaluation/fetch_external.py --website-set final-test --out-dir evaluation/private/web-final-test
python ml-service/train.py --dataset evaluation/private/grouped.csv --output-dir evaluation/private/website-candidate --augment-benign 4000 --website-training-dir evaluation/private/web-development --website-per-site 1000
python ml-service/threshold_sweep.py --dataset evaluation/private/grouped.csv --candidate-dir evaluation/private/website-candidate --max-fpr 0.01 --out evaluation/private/website-validation.json
python evaluation/evaluate_external.py --source-dir evaluation/private/web-final-test --dataset evaluation/private/grouped.csv --candidate-dir evaluation/private/website-candidate --website-training-dir evaluation/private/web-development --validation-report evaluation/private/website-validation.json --out evaluation/private/website-final-results.json
```

The code verifies source hashes, records the pinned archive ETag and samples only designated development files. It writes recorded requests to a private ignored directory with restricted file permissions and does not replay requests to third-party websites. Keep the dataset private and check source terms before redistribution. A fresh independent holdout is needed for subsequent model selection.
