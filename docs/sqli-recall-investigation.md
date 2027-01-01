# SQLi recall investigation (offline)

The prior candidate flagged 714 of 2,512 SQLi-labeled values in the `shengqin/web-attacks-old2` sample. Inspection of the remaining 1,798 grouped 198 containing UNION, 823 other SELECT expressions, 501 other Boolean expressions, 20 other delay expressions, and 256 remaining examples. These are ordered keyword buckets, not mutually exclusive attack families, and include generated near-duplicates. The values are source-labeled synthetic GET parameters; they have not been individually validated as exploitable. The model and its selected thresholds did not generalize to many of these variants.

This iteration adds bounded SQL-structure indicators in `evaluation/sqli_indicators.py` **only to offline scoring**. It matches narrow UNION SELECT, system-catalog SELECT, and conditional-delay patterns, using only URLs and eligible text bodies; credential headers and compressed or unsupported bodies are excluded. The candidate combines the previous structural candidate and the indicators with OR. It is a rule layer, not a retrained ML model, and does not modify the live gateway or ML service.

## Development comparison

The previous test file is now development data. On the same 2,512 SQLi-labeled values, the new candidate flagged 1,032 versus 714, a gain of 318; 1,480 remain unflagged. Across all 3,151 source-labeled attacks it flagged 1,495 versus 1,177. Both flagged 6/3,954 source-labeled benign values. On the previously inspected website set both flagged 2/6,220 benign requests, including 0/2,029 API-like requests. The candidate was frozen before the following comparisons.

## New comparisons

| Source | Previous | Candidate | Interpretation |
| --- | ---: | ---: | --- |
| Six additional website capture files, benign | 9/9,310 | 9/9,310 | Zero new source-labeled benign flags; API-like subset 0/141 for both |
| API challenge dataset 2 sample, benign | 0/2,551 | 0/2,551 | Zero new source-labeled benign flags |
| API challenge dataset 2 sample, malicious | 205/323 | 205/323 | Zero gained and zero lost |
| API challenge dataset 2 sample, SQL injection | 205/250 | 205/250 | Zero gained and zero lost |

Website files are new but from the same capture archive used earlier, with provider-claimed benign labels and a heuristic API-like classification. Scoring excluded 127 exact training-request overlaps, 302 lexical training-payload overlaps, and three lexical exact-request overlaps. Requests can be related and shared third-party traffic. The source is pinned by the fetcher ETag.

The API sample is from [Ariel/Cisco API security challenge](https://github.com/ArielCyber/Cisco_Ariel_Uni_API_security_challenge), revision `9494785a35dfa447bedddd80c0bb3fff3f0f464a`, `dataset_2_train.7z` SHA-256 `c55265fdf2fe87752691d067da8df33a3cc8d044aec52fe4ef57f046f1a48b6b`. It is randomized challenge traffic, not verified production API traffic; a previous experiment used dataset 1 from the same publisher. Normalization excluded 39,776 records with exact method, URL, and body matches against that prior API source, then selected hashes whose first byte is below 8. The retained rows can still be duplicates, correlated or semantically related. The source labels are unverified; license is not established and raw data must not be redistributed. See `evaluation/normalize_ariel_api2.py`. An independent, independently reviewed website and API holdout remains **unmet**.

## Reproduction and next work

Use the previous evaluator setup in [the structural investigation](structural-misses-investigation.md), adding `--sqli-indicators` and repeated `--sqli-development-manifest` for `external-shengqin-test-v1` and `external-fresh-web-v12`. The new website subset is `fresh-test-13` in `evaluation/fetch_external.py`. For the API sample, run `normalize_ariel_api2.py` against the pinned checkout, providing `--exclude-source-dir` for the previously normalized API source and a private output directory. Source-manifest guards do not prove semantic independence. Private datasets, raw requests, model files and reports are ignored by Git.

Do not deploy this experimental layer. The new test shows no attack improvement, and absence of new false positives on these sources cannot establish a production false-positive rate. Obtain representative independent website and API traffic with reviewed labels and family/time/source separation, freeze a holdout, then investigate SQLi misses and legitimate SQL-like inputs using development data only. Measure latency and memory and verify live gateway behavior separately. Keep observation mode enabled.

Continuation prompt: “Read `docs/sqli-recall-investigation.md`. Acquire a genuinely independent, reviewed website and API holdout, including legitimate SQL-like inputs and diverse attack families. Investigate the remaining SQLi and other misses on development data, freeze a candidate before touching the holdout, and report paired detection gains, losses and false-positive changes with overlap limitations. Keep observation mode enabled and do not deploy without a separate decision.”
