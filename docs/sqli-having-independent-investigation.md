# Remaining SQLi HAVING probes and separate WordPress test

The prior offline candidate missed 96 of 479 source-labeled MWAD lab SQLi URIs. Ordered keyword buckets contained 61 Boolean-keyword fragments, one SELECT case and 34 other cases, including ORDER BY/GROUP BY variants. These are related SQLMap-style mutations; many are incomplete fragments, and the source labels do not establish exploitability. Short fragments also overlap legitimate text. Repeated tuning to this single development corpus has produced diminishing returns.

An offline-only experiment flags a narrow `GROUP BY` qualified-column / numeric-equality `HAVING` structure in bounded eligible request text. It handles query/form plus-as-space decoding and skips credential headers and unsupported/compressed bodies. It is a rule layer, not model retraining, and legitimate SQL discussion can match it. The gateway, live model and observation-mode default are unchanged.

On exposed MWAD development data the candidate flagged 384/479 source-labeled attacks versus 383/479 before, one gained and 95 still unflagged; both flagged 0/343 benign values. Previously examined development sources also had identical results: 2/9,514 benign browsing requests, 854/4,871 attacks from the earlier related request split, and 35/2,509 label-0 and 620/1,782 label-1 synthetic text values. The latter labels are inferred. These are development results, not independent accuracy estimates. The candidate was frozen before examining the following separate testbed's records.

## Separate WordPress testbed

**Later reporting correction:** the original API-like heuristic omitted WordPress `rest_route` query parameters. See [the subsequent investigation](sqli-case-independent-api-investigation.md) for the corrected, exploratory breakdown; the detection results did not change.

The [ModSec-WP dataset on Zenodo](https://zenodo.org/records/21872151), version 2, was collected in a separate controlled WordPress research testbed. The source describes attacks and benign traffic replayed against that site; labels combine scenario traces, pattern matching and expert review of ambiguous cases. The downloaded workbook SHA-256 is `f959c79e185502b03206f6fdeb29306a65571394c2f009dda503d43ba306d16d`; the source states CC-BY-4.0. This separate collection offers a meaningful source-level check, but is not representative production traffic and does not prove semantic attack-family independence or independently validate all labels.

`normalize_modsec_wp.py` selected request hashes with first byte <16 based on method, target, body and user agent, and removed exact known overlaps. From 108,883 source rows, 100,798 were not sampled, 6,230 selected records were duplicates, 677 matched prior payloads, 53 matched prior requests, and one conflicting-label input was dropped. The remaining 1,124 distinct inspected inputs are 114 source-labeled normal and 1,010 source-labeled attacks. These selected inputs are correlated; hash selection and exclusions can bias results. The evaluator's additional training-overlap filters excluded no further records. Earlier browsing capture datasets were not all included in the normalizer's payload comparison; related variants can still overlap.

| WordPress sample | Previous | Candidate | Meaning |
| --- | ---: | ---: | --- |
| All source-labeled benign | 0/114 | 0/114 | Zero added benign flags in this small sample |
| All source-labeled attacks | 625/1,010 | 625/1,010 | Zero gained flags |
| Source-labeled SQLi | 589/818 | 589/818 | 229 SQLi cases unflagged by both |
| API-like benign | 0/5 | 0/5 | Very small subset |
| API-like attacks | 6/156 | 6/156 | Includes 106 brute-force, 31 RCE and 19 SQLi examples |
| API-like SQLi | 6/19 | 6/19 | Zero gained flags; 13 unflagged by both |

After seeing the testbed's endpoint paths, API-like reporting was extended to include WordPress `xmlrpc.php` and `wp-admin/admin-ajax.php`, in addition to `/wp-json/`, generic API paths, GraphQL and JSON content types. This is a **post-inspection, exploratory heuristic**, not verified API classification: AJAX endpoints are not necessarily APIs, and the subset has only five normal requests. The category-by-API breakdown was also added after examining paths; neither change affects detection decisions.

The workbook does not supply request Content-Type. Normalization retains the source method, URL, body and User-Agent but assumes Content-Type is absent; therefore the offline scorer may inspect a body differently from the actual gateway. Response content, WAF rule outcomes, client addresses and timestamps are not retained or used for scoring. Source records and reports stay in ignored private paths. This direct feature scoring does not exercise the live gateway.

**No independent-source attack gain was demonstrated.** The candidate added no benign flags among 114 source-labeled normal requests, but that limited sample cannot establish a production false-positive rate. API-like recall is low and the new rule gained no SQLi cases there. Do not deploy this experimental rule on these results; no deployed environment was inspected.

## Reproduction and next work

Install the pinned evaluation dependencies, including `openpyxl==3.1.5`. Download the version-2 workbook from the source, then use `evaluation/normalize_modsec_wp.py` with the workbook and repeated `--exclude-source-dir` arguments for known prior normalized sources. The importer checks the workbook checksum, filters exact known request/payload overlaps, removes duplicate/conflicting inputs and retains only selected request fields. Its separate test exercises filtering and private-field exclusion.

Use the previous frozen order-probe evaluator configuration in [the prior investigation](sqli-order-probe-investigation.md), add `--sqli-having-probe` and repeated `--sqli-having-probe-development-manifest` for `external-mwad-v1`, `external-fresh-web-v19`, `external-web-attack-train-v1` and `external-truongp-v1`. Score `external-modsec-wp-v1`; source-manifest guards reject only declared reuse and cannot prove family independence.

Avoid further per-variant tuning against the repeatedly exposed MWAD corpus. Obtain consented, independently reviewed website and API traffic with normal SQL-related inputs, realistic Content-Type headers and bodies, and source/time/attack-family separation. Lock a holdout before selecting a candidate. Investigate poor API-like recall and business-logic/brute-force categories as distinct problems; run live gateway, latency, resilience and privacy tests separately. Keep observation mode enabled.

Continuation prompt: “Read `docs/sqli-having-independent-investigation.md`. Design a source/time/family-separated benchmark with reviewed website and API traffic, realistic headers and benign SQL-related text. Investigate the separate WordPress API-like misses on development data only; freeze any candidate before testing and report paired false positives, SQLi recall and coverage limitations. Keep observation mode on and do not deploy experimental rules without a separate decision.”
