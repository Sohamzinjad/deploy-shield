# Remaining SQLi ordering probes

## Investigation and development

The previous offline candidate missed 99 of 479 source-labeled MWAD lab SQLi URIs. Ordered keyword buckets contained 61 Boolean-keyword fragments, one remaining SELECT case and 37 other cases including ORDER BY/GROUP BY variants. These are correlated generated probes, many incomplete; source attack labels do not establish that each is exploitable. Broadly labeling short quoted fragments as malicious would risk flagging legitimate text.

An offline-only experiment adds bounded quoted ORDER BY numeric-list/equality and quoted GROUP BY/HAVING signals. It handles query/form plus-as-space decoding and excludes credential headers and unsupported/compressed bodies. It is another rule layer, not model retraining; the gateway and live classifier are unchanged. SQL examples in legitimate text can match these patterns.

On the exposed MWAD development data, the candidate flagged 383/479 source-labeled attacks versus 380/479 before: three gained, 96 still unflagged; both flagged 0/343 source-labeled benign values. Other previously examined development sources produced identical flags: 36/6,365 benign website requests; 0/27 benign and 1,455/3,705 attacks from the prior related request split; and 35/2,509 label-0 and 620/1,782 label-1 synthetic text examples. These development sources have correlated records and unverified or inferred labels. The candidate was frozen before the comparisons below.

## Fresh comparisons

| Source | Previous | Candidate | Notes |
| --- | ---: | ---: | --- |
| Six new website files, source-labeled benign | 2/9,514 | 2/9,514 | API-like 1/3,654 in both |
| New labeled request split, source-labeled malicious | 854/4,871 | 854/4,871 | API-like 403/1,274 in both |
| New labeled request split, SQL injection | 169/400 | 169/400 | Zero gained flags |

The new website files come from the same public browsing archive as earlier tests and therefore are not proven independent; its benign labels are provider claims and API-like is a heuristic. The evaluator excluded 61 exact training requests, 519 lexical training-payload matches and one lexical exact-request match. Shared third-party and related traffic may remain.

The new request split is [vyykaaa/dataset-web-attack](https://huggingface.co/datasets/vyykaaa/dataset-web-attack), revision `d13754ff3408c64aa0e2d73e6fabbcac4f335ddc`, `train` parquet SHA-256 `1ad38735b843a3f795f40be84b9f7aa7ff2116d9f64c4f07a7e18d17509df964`. Its train designation is the publisher's; this frozen candidate did not train on this split. The same publisher's test split and another related dataset were previously examined. Its card does not describe provenance or license; source labels have not been reviewed. Normalization sampled raw requests with SHA-256 first byte <16, excluded 8,804 exact known development requests and 1,134 matching development payloads, removed five duplicate requests and counted 1,417 parse errors and 185 invalid labels. Of the 4,871 retained requests, **none** are source-labeled benign. Overlap filtering can bias the sample and does not establish family independence. API-like classification is heuristic and not verified API traffic.

The frozen candidate showed no attack gain on these fresh comparisons. The website set showed no added source-labeled benign flags, but no finite sample proves a universal false-positive constraint. Genuinely independent, reviewed and representative website/API traffic, including benign SQL-like content and labeled attacks, remains unavailable. No deployed environment was inspected; the candidate remains offline and observation mode remains the configured default.

## Reproduction and next work

`evaluation/fetch_external.py --website-set fresh-test-19` obtains the pinned capture subset. `evaluation/normalize_web_attack_train.py` verifies the pinned parquet checksum and requires repeated `--exclude-source-dir` inputs for prior normalized data. Artifacts remain in ignored private paths. To score, use the control-probe configuration described in [the prior investigation](sqli-control-flow-investigation.md), add `--sqli-order-probe` and supply repeated `--sqli-order-probe-development-manifest` for `external-mwad-v1`, `external-fresh-web-v18`, `external-news-train-v1` and `external-truongp-v1`. A manifest guard checks declared source reuse, not semantic overlap or completeness.

Further rules tailored to individual lab variants have produced diminishing gains without demonstrated independent improvement. Obtain consented, independently reviewed website and API requests with realistic benign and malicious examples, source/time/family separation and a locked holdout before further tuning. Evaluate the complete frozen candidate with paired false-positive and detection metrics, including realistic JSON/form bodies and legitimate SQL-related text. Keep observation mode enabled.

Continuation prompt: “Read `docs/sqli-order-probe-investigation.md`. Obtain and lock a genuinely independent, reviewed website/API holdout. Evaluate the frozen offline candidate with paired gains, losses and false positives, and investigate the remaining 96 lab misses only on development data. Keep observation mode on and do not deploy experimental rules without a separate decision.”
