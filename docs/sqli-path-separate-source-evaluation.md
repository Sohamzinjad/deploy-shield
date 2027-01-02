# Path Boolean experiment and separate-source check

The preceding offline candidate missed 178 of 412 SQLi-campaign inputs in the crAPI/VAmPI source and 92 of 479 source-labeled MWAD lab inputs. In the campaign misses, inspection found ordinary endpoint paths, malformed strings, and SQL-like Boolean or selection expressions. The campaign's SQLi label does not establish that each request is individually an exploit. Many MWAD misses are incomplete Boolean or grouping fragments; counting them as confirmed exploitable SQLi would overstate what the input shows.

This experiment adds an **offline-only** bounded URL-path signal for a closing parenthesis, `OR`, and a parenthesized equality between repeated quoted literals. It is a lexical rule, not retraining. A legitimate discussion or example embedded in a path could match; it cannot guarantee no false positives. It only adds flags, and cannot reduce prior false positives. It reads the path independently of the query, headers, and body. It is not wired into the live model or gateway.

## Exposed development comparisons

| Source | Previous | Candidate | Benign flags, both |
| --- | ---: | ---: | ---: |
| crAPI/VAmPI SQLi-campaign inputs | 234/412 | 242/412 | 0/7,573 |
| MWAD source-labeled SQLi inputs | 387/479 | 387/479 | 0/343 |
| WordPress source-labeled attack inputs | 649/1,010 | 649/1,010 | 0/114 |
| TruongP source-labeled attack inputs | 696/1,782 | 696/1,782 | 35/2,509 |
| Generated/collected API endpoint strings, source-labeled SQLi | 2,107/4,171 | 2,109/4,171 | 0/2,234 |
| Previously evaluated website benign captures | — | — | 31/7,158 |

The new path rule adds 13 flags among 6,296 attack-campaign inputs overall (1,787 to 1,800), eight of them in the SQLi-campaign subset. It leaves 170 SQLi-campaign inputs and 92 lab inputs unflagged. Counts reflect source labels, not independently validated exploits. These data have been repeatedly inspected and tuned against; they are development results, not holdout estimates.

## Frozen candidate on a separate HTTP dataset

The candidate was frozen before scoring the separate [WAF Data v2 dataset](https://huggingface.co/datasets/puyang2025/waf_data_v2), revision `b035dc17f875f1f732c10654709abed66a4e9742`, `test.parquet` SHA-256 `5ca60150e6ee9f5140d2d86e70f183123c10eb55966b915a7817b78a84073a33`. Its card states MIT and describes HTTP methods, URLs, headers, bodies and normal/anomalous labels, but **does not identify upstream source datasets or explain label verification**. This is a separate published source; independence of collection, labels, and attack families cannot be established. Labels are publisher claims.

| Source-label group | Previous flags | Candidate flags |
| --- | ---: | ---: |
| Normal | 26/1,889 | 26/1,889 |
| Anomalous | 844/1,753 | 844/1,753 |

The normalizer parses the fixed 240,558-row test file, retaining only permitted headers and bounded eligible bodies, deduplicates inspected inputs, excludes 710 invalid records and 206 unique requests with conflicting labels, then selects up to 2,000 distinct website requests per label in SHA-256 order. It excludes 14 exact request and two normalized payload overlaps against six declared development sources. The evaluator then excludes 226 exact lexical-training overlaps and 132 lexical-training payload overlaps (11 source-normal, 121 anomalous), leaving 3,642 requests. Different exclusion rules and correlated requests can bias the sample; not every earlier development or training dataset is represented in the six-source exclusion list, and exact-overlap checks cannot rule out shared families or other reused inputs. URLs and bodies may contain sensitive data; artifacts stay under ignored private paths.

API selection was specified as `/api/` in the actual URL path. No records in this file met that condition, so **no independently sourced API test was obtained**. The evaluator's broader API-like heuristic tagged 14 website rows, but these are not verified API requests and are not treated as an API benchmark. The result demonstrates no additional detection on this separate-source sample and no additional flags on its source-normal labels; it does not prove a real-world false-positive rate or meet the requested independent website-and-API test. The previous API endpoint corpus is now development data.

Neither this experimental rule nor the previous one is deployed by these changes. Source and Compose defaults remain `observe`; actual deployed settings were not inspected. Keep observation mode while obtaining consented and independently reviewed website and API traffic, including representative JSON/form bodies, benign SQL-like discussions, verified SQLi and other attacks. Freeze source/time/family-separated final holdouts before additional tuning. Test paired false positives, attack recall, latency and gateway forwarding before any deployment decision.

## Reproduction and continuation

`evaluation/normalize_puyang_requests.py` checks the pinned input and six required distinct development manifest hashes; it writes private, normalized records and the sampling/exclusion manifest. To evaluate, use the prior setup in [the previous report](sqli-function-independent-evaluation.md), enable `--sqli-path-probe`, and provide path-development manifests for `external-independent-api-v1`, `external-mwad-v1`, `external-fresh-web-v20`, `external-modsec-wp-v1`, `external-truongp-v1`, and `external-generated-api-v1`. Run on `external-puyang-v1/website`. The hash guard only rejects declared source reuse and does not establish semantic independence.

Continuation prompt: “Read `docs/sqli-path-separate-source-evaluation.md`. Obtain separately collected and reviewed website and API requests with bodies and verified attack/benign labels; lock source/time/family-separated holdouts. Investigate the 170 remaining SQLi-campaign and 92 lab misses using development data only, and test frozen changes on those untouched holdouts. Keep observation mode on.”
