# ML evaluation and improvement plan

## Findings

An exploratory direct-model evaluation of CSIC at threshold 0.30 flagged 0 of 36,000 normal records and 3,332 of 25,065 anomalous records. CSIC's anomalous label includes non-malicious anomalies, so this is an anomaly flag rate, not attack recall. The dataset is old and generated for one application. The model's training provenance is unverified, and direct model inputs differ from the gateway's inputs. The dataset and local reports remain private under `evaluation/private/`.

The pinned eight-case CRS suite captures three would-block predictions among six cases with a CRS rule-match expectation; two cases with a no-match expectation were classified benign. These rule expectations are contextual and do not establish model accuracy. The classifier missed a User-Agent XSS case and two command-related cases. The feature extractor only counts headers and does not inspect their values; gateway preprocessing also limits the headers and changes parsed bodies. These gaps merit investigation, not conclusions about every attack in those categories.

The model is in observation mode. Alerts are log events and require an external monitor. This ML system does not isolate untrusted deployments; build and runtime isolation remain separate prerequisites for hosting unknown users.

## Priorities

1. **Establish a trustworthy baseline.** Record and verify dataset and artifact provenance, source and model hashes, dependencies and split assignments. The current training and threshold-sweep scripts reuse the same held-out split for selection; introduce separate grouped training, validation and final test sets. Group related payloads, templates and captured sessions to reduce leakage. Retain CSIC as a separately reported external set and do not use it to tune thresholds. Check benchmark parsing, request shape and label ambiguity before comparing runs.
2. **Align training, evaluation and serving.** Define and test the exact gateway-to-model representation for URLs, methods, headers and JSON/form bodies. Examine the User-Agent case and decide which header values can be inspected safely; constrain input size and redact secrets. Test actual gateway delivery to the classifier and upstream, including malformed inputs and outages. Re-run the baseline through both direct and gateway paths and report differences.
3. **Build better labeled data.** Curate independently reviewed attack and benign requests representative of websites and APIs, including unusual legitimate traffic and underrepresented methods. Record source, provenance, licensing, labeling method and review status. Keep related variants together within one split and preserve separate external test sources. Do not treat model predictions or all anomalous CSIC requests as ground truth. Collect live traffic only with appropriate authorization, minimization, retention controls and tenant isolation.
4. **Run bounded experiments.** Keep the current forest as a comparator and measure feature extraction time, training time, model size and inference latency. Compare a simple baseline with a small random search over forest size, depth and leaf size. Cache versioned features only after split and provenance are fixed. Evaluate any new header or body features with ablation tests, including false positives on benign inputs.
5. **Choose and validate an operating point.** On validation data, assess attack detection by verified class, precision at realistic traffic prevalence, false positives with counts and confidence intervals, probability calibration and latency. Choose a threshold against a product-defined false-positive budget, then evaluate once on untouched grouped and external tests. Report sample sizes and uncertainty; a zero observed false-positive count is not proof of zero risk.
6. **Continue observation and review.** Add privacy-conscious aggregate metrics, monitor classifier availability and latency, review sampled false positives and missed attacks, and version datasets, models and thresholds. Remain in observation mode until independent, representative evidence and an explicit product decision justify enforcement. Configure external alerts for classifier failures.

## Acceptance for the next milestone

- A reproducible training and evaluation run with distinct grouped train, validation and test data and a recorded model manifest.
- A gateway parity test suite covering websites and APIs, plus verified behavior on classifier failure.
- A report separating source datasets, label quality, counts, per-class metrics, false positives and latency. CSIC and CRS results must not be presented as production performance.
- No automatic promotion to blocking; review results before choosing a threshold or deploying a new model.
