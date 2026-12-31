# Four remaining misses and generalization check

## Decision

Do not deploy this experiment. Four narrowly scoped offline indicators recover the four previously missed GoTestWAF development cases without new source-labeled benign flags on the tested samples, but they add **zero** detections on the fresh ECML/PKDD sample. Both versions detect only 1,279 of 14,489 source-labeled attack requests there. The broader detection objective is unmet; matching four exposed cases is not evidence of general attack coverage.

The gateway and Compose configuration continue to default to observation mode. The experimental indicators are used only by the offline evaluator, the live service still rejects experimental attack-mass bundles, and no running deployment or configuration was inspected or changed.

## Investigation

The four remaining GoTestWAF cases were labeled LDAP injection, Windows-style path traversal, shell injection and XML injection. Each contained a distinct structure. The experimental indicators add bounded URL and supported-text-body checks for those four structures. They inspect only content-type and content-encoding metadata, not credential-bearing headers, and use the existing 8,192-character URL bound, 65,536-byte body bound and at most three percent-decoding passes. Bodies with unsupported content types, including `application/xml`, or non-identity content encoding remain uninspected. These signatures are narrow heuristics closely informed by the exposed cases and can flag legitimate technical content.

On the now-development GoTestWAF source, the experiment flagged 34 of 50 source-labeled attack rows versus 30 for the prior offline candidate, recovering all four known cases. Both flagged 2 of 47 benign rows. It added no benign flags in the examined Ariel/Cisco, MicroData, WAMM, MGM and previous website development samples. Those samples informed the decision and are not independent evidence.

Low detection is broader than those cases. In a diagnostic pass over the normalized WAMM development source, approximately 12,309 SQL-injection-labeled rows missed by the previous candidate included about 7,632 with at least one SQL-related model feature. A development-only experiment combining such a feature with a lower model-score cutoff of 0.70 would have added about 3,161 labeled attack flags but also 5 source-labeled benign flags in the full normalized WAMM source. That diagnostic included rows before exact training-request exclusions and is not an independent evaluation. Because it increased benign flags, the lower cutoff was rejected and was not included in the final experiment.

## Fresh source comparisons

The indicators and cutoffs were fixed before fetching the following sources. Baseline means the existing offline candidate with both prior URL and body indicators; the comparison includes its rescue model. The experiment ORs in the new signals, so it cannot lose a baseline detection on the same request, but it can add false positives.

* Six previously unexamined files from the [open-appsec browsing dataset](https://github.com/openappsec/waf-comparison-project): after 542 exact training-request exclusions, both versions flagged 3 of 9,180 provider-labeled benign requests, with zero newly flagged. Both flagged 0 of 2,069 API-like requests; API-like is a path/content-type heuristic, not verified API ground truth. Capture files can contain common third-party traffic or related requests; provider labels were not independently reviewed.
* The historical [ECML/PKDD 2007 test source](https://github.com/msudol/Web-Application-Attack-Datasets), pinned at revision `424c6e1c1951570473d9d6c0227eaaac6fdd6d02`: both versions flagged 4 of 10,316 source-labeled valid requests and 1,279 of 14,489 source-labeled attack requests, with zero new flags and zero lost flags. Neither detected any of 2,239 XPath-injection-labeled requests; both detected 5 of 2,239 SQL-injection-labeled requests. This is an old generated benchmark, not current production website or API traffic. Labels are source claims. It is separately sourced from the development sets, but common payload families or training overlap cannot be ruled out.

The ECML normalization excluded 116 records with exact known development payload values and 691 records that could not be parsed, including 184 labeled valid; there were no exact method/target/body training-request matches in the scored output. These exclusions may bias the results. Full normalized payload overlap against all training examples and semantic family overlap were not established. Among the scored ECML rows, 1,936 source-labeled attacks had a non-identity content encoding, so the gateway-compatible body-inspection policy would skip their bodies; this observation does not explain all missed attacks.

No new benign flags on these particular samples does not guarantee a production false-positive rate. The ECML results did not demonstrate a generalization gain, and the previous candidate already produced benign flags. A representative, independently reviewed and family-separated holdout, stronger model features and training, and latency and isolation validation remain necessary.

## Reproduce

Private models, datasets and reports are under Git-ignored `evaluation/private/`. The prior model, rescue and indicator setup is documented in `docs/body-indicator-experiment.md`. `evaluation/evaluate_external.py` adds the offline-only `--refinement-indicators` and `--compare-with-extra` options. Final-mode scoring requires caller-supplied development manifests, refuses the scored source if listed there, and records the indicator-code hash. Caller-supplied manifests are not proof of complete provenance.

Fetch website data with `evaluation/fetch_external.py --website-set fresh-test-8`. Check out the pinned ECML repository and run `evaluation/normalize_ecml.py`, supplying the previously inspected GoTestWAF, HttpParams, synthetic HTTP, Ariel/Cisco, MGM, MicroData and WAMM directories as `--exclude-source-dir` arguments. The script verifies the source-file checksum, strips non-allowlisted headers and removes known exact development-value overlaps. Run the evaluator with the prior candidate, rescue, shadow and extra indicators, the refinement indicators, and the corresponding comparison and development manifests. Requests are scored locally and not sent to source websites.

## Next-session prompt

> Continue from `docs/four-misses-investigation.md`. Keep observation mode on and do not deploy experimental detectors. The four exposed cases are recovered only by narrow offline signatures; the fresh ECML result shows no attack gain and low recall. Investigate generalizable feature extraction, training data and request locations, including compressed bodies and headers, with privacy and resource limits. Reject candidates that increase paired benign flags or lose attack detections, freeze the candidate before obtaining fresh representative and independently reviewed data, check payload and family overlap, report exclusions and uncertainty, run tests, and commit and push authorized changes.
