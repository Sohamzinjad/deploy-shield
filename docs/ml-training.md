# Grouped ML training workflow

The gateway remains in observation mode, and `ml-service/models/baseline.pkl` is unchanged. New candidates are not automatically deployed. Only load trusted joblib/pickle artifacts.

The old synthetic CSV has no group metadata and is rejected by the trainer. The generator now writes `group_id` based on the original attack payload, benign hard-negative string, or benign path template. This grouping only captures known provenance: similar payloads in different groups, duplicate behavior across sources, and synthetic artifacts can still make scores optimistic. Real data needs carefully reviewed group IDs for sessions and related payloads. Keep CSIC and the CRS suite out of training.

Use the Python environment described in [evaluation/README.md](../evaluation/README.md). The following example uses a 5% validation false-positive budget solely to exercise the pipeline; it is not an approved production target:

```sh
mkdir -p evaluation/private
python ml-service/data/gen_dataset.py --rows 50000 --seed 42 --out evaluation/private/grouped.csv
python ml-service/train.py --dataset evaluation/private/grouped.csv --output-dir evaluation/private/candidate-v2
python ml-service/threshold_sweep.py --dataset evaluation/private/grouped.csv --candidate-dir evaluation/private/candidate-v2 --max-fpr 0.05 --out evaluation/private/validation-v2.json
python ml-service/evaluate_test.py --dataset evaluation/private/grouped.csv --candidate-dir evaluation/private/candidate-v2 --validation-report evaluation/private/validation-v2.json --out evaluation/private/test-v2.json
```

Outputs refuse to overwrite files or candidate directories. Training fits only training groups, selection uses validation groups, and the separate final command uses test groups with the chosen threshold. Splits are deterministic and class-aware at the group level; row proportions can vary. The manifest stores dataset hash, split assignments, feature code hash, schema and scikit-learn version. Dataset, split, model, validation report and feature code are checked before evaluation. Final-test results must not be used for repeated model or threshold tuning; create a new independently held-out evaluation set for further iteration.

Feature schema v2 inspects only bounded `user-agent`, `content-type`, and `accept` headers and emits numeric pattern counts, never header values. It preserves the original request target and inspects text for JSON, form and text media types and valid UTF-8 bodies without a content type. Binary and compressed bodies are forwarded byte-for-byte but not inspected; authorization and cookie headers are never sent to the classifier. Compressed bodies emit an `[ML ALERT]` and are not decompressed, preventing decompression amplification in the gateway. Text beyond the inspection cap is forwarded unchanged but not scored, also with an alert.

`GATEWAY_MAX_BODY_BYTES` caps buffered wire bytes per request (default 10 MiB, max 100 MiB); larger requests receive HTTP 413. `ML_MAX_BODY_BYTES` limits the body prefix sent to ML (default and max 64 KiB, and no larger than the gateway cap). Reducing the ML cap changes inference relative to the default training representation. Limits apply per request, not per host: concurrency controls and streaming uploads still need a separate design. These alerts require external log monitoring. See [CRS investigation](crs-investigation.md) for diagnostic results and limitations.

Legacy model bundles retain the original feature schema. A v2 candidate must carry the matching feature-code hash and be separately evaluated and explicitly promoted before its new header features affect serving; no automatic promotion occurs. Candidates created before hash enforcement must be retrained. The grouped synthetic scores are not real-world accuracy or evidence of safety for untrusted deployments.

Optional training-only synthetic technical-text augmentation and a designated public website development set are available via `--augment-benign` and `--website-training-dir`. The full methodology, source terms, independent website results, and reasons not to deploy are in [website-api-evaluation.md](website-api-evaluation.md).

`--augment-command` and `--waf-development` add explicitly marked, previously inspected development examples to training only. Their effect and the negative independent attack comparison are documented in [independent-attack-evaluation.md](independent-attack-evaluation.md). Do not use those WAF records as a held-out test.

An offline `--decision-policy attack_mass` experiment is described in [probability-mass-evaluation.md](probability-mass-evaluation.md). The live service rejects that policy and the experiment did not satisfy the no-increase false-positive requirement. Continue using observation mode; no experimental candidate is automatically promoted.
