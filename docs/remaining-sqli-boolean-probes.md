# Remaining SQLi probe investigation

The previous offline candidate missed 121 of 479 source-labeled MWAD lab SQLi URIs. Ordered keyword grouping found 65 with Boolean keywords, three with UNION, seven other SELECT cases and 46 other values. These include repeated variants and incomplete probes; the labels do not establish exploitability in a deployed application. MWAD is URI-only lab traffic generated with SQLMap, not a family-independent production test.

The new offline-only Boolean probe layer recognizes narrow quoted Boolean numeric equalities and quoted GROUP BY/HAVING numeric equalities. It uses bounded URL and eligible text body inspection, decodes query/form values with their standard plus-as-space behavior, limits field parsing and does not inspect credential headers or compressed/binary bodies. This is an experimental rule addition, not model retraining. It does not change the live gateway, live ML service or observation-mode default.

## Development results

The MWAD comparison is now development data: the candidate flags 368/479 source-labeled attacks versus 358/479 before, gaining ten and leaving 111 missed; both flag 0/343 benign values. On other previously examined sources, both versions flag 47/7,105 benign website requests; 0/718 benign and 34/56 malicious API challenge requests; and 35/2,509 label-0 and 620/1,782 versus 619/1,782 label-1 values from the synthetic wrapped text corpus. That corpus's binary label mapping is inferred and its provenance is incomplete. These correlated, source-labeled development comparisons are not independent accuracy estimates. The candidate was frozen before the following scoring.

## Fresh comparisons

| Source | Previous | Candidate | Notes |
| --- | ---: | ---: | --- |
| Six new website capture files, source-labeled benign | 13/9,143 | 13/9,143 | API-like subset 0/4,265 for both |
| New labeled request split, source-labeled benign | 0/79 | 0/79 | API-like subset 0/19 for both |
| New labeled request split, source-labeled malicious | 183/470 | 184/470 | API-like subset 82/175 vs 83/175 |
| New labeled request split, SQL injection | 133/273 | 134/273 | One gained flag |

The website files use the same public archive as earlier comparisons, so shared third-party traffic and semantic overlap remain possible. The source supplies benign labels; `api_like` is a path/content-type heuristic, not a verified API ground truth. The evaluator excluded 103 exact training requests, 683 lexical training-payload matches and five lexical exact-request matches.

The new labeled split is [vyykaaa/dataset-web-attack-news](https://huggingface.co/datasets/vyykaaa/dataset-web-attack-news), pinned revision `42055cf5d3b2843791ff1943085fdbb0b87ec507`, test parquet SHA-256 `0fa376d5f07c9310099dfee8fd9cf364997673cf902b2072bfef5049be989555`. Its card does not document source provenance or a license, and another dataset from the same publisher was previously used. Source labels and request origin are unverified. Normalization removed 3,255 exact prior requests, 277 exact prior payload matches, 1,138 duplicate requests, two parse errors and one invalid label, leaving 549 records. These exclusions can bias the result; related families can still overlap. No new source-labeled benign flags were observed in the small remaining benign set, which does not establish the candidate's production false-positive rate.

The fresh test shows one added source-labeled SQLi flag on a heavily filtered, related source. It does not satisfy a genuinely independent, reviewed website and API holdout requirement. The rule remains offline. No deployed environment was inspected, and observation mode remains the source/Compose default.

## Reproduction and next steps

Use `evaluation/fetch_external.py --website-set fresh-test-17` for the pinned capture subset. `evaluation/normalize_news_test.py` validates the pinned test parquet checksum and requires repeated `--exclude-source-dir` for prior normalized datasets; raw data and reports remain in ignored private paths. Use the prior probe configuration described in [the preceding investigation](query-sqli-probe-investigation.md), adding `--sqli-boolean-probe` and repeated `--sqli-boolean-probe-development-manifest` for `external-mwad-v1`, `external-fresh-web-v16`, `external-ariel-api3-v1` and `external-truongp-v1`. A manifest reuse guard cannot establish semantic independence or completeness of declarations.

Acquire consented and independently reviewed benign and malicious website/API requests, including realistic JSON/form bodies and legitimate SQL-related text. Split by source, time and attack family, lock a holdout before further changes, then measure paired attack detection, false-positive changes and gateway behavior. Treat XML and sensitive-header visibility explicitly. Keep observation mode enabled and do not deploy the experimental rules without a separate decision.

Continuation prompt: “Read `docs/remaining-sqli-boolean-probes.md`. Obtain a genuinely independent, reviewed labeled website/API holdout and evaluate the frozen offline candidate without tuning on it. Investigate the 111 remaining lab misses on development data only. Report paired attack gains/losses, benign false positives, data overlap, and gateway limitations; keep observation mode on.”
