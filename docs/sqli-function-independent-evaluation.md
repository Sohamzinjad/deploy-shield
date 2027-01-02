# SQL function probe: investigation and separate-source evaluation

The previous offline candidate missed 92 of 479 source-labeled MWAD SQLi lab inputs and 186 of 412 SQLi-campaign inputs from crAPI/VAmPI. Inspection of the latter showed repeated Boolean/SQL-function forms alongside ordinary-looking paths and incomplete probes. A campaign label is not independent evidence that each request contains an exploit, so counting every ordinary campaign request as an attack would produce misleading results.

This experiment adds an **offline-only** bounded indicator for two SQL-function patterns: SQL Boolean/selection context combined with `LIKE(CHAR(...), UPPER(HEX(RANDOMBLOB(...`, and a quote followed by `UNION [ALL] SELECT CHAR(`. Inputs are restricted to bounded URL and eligible text body, with query/form decoding; credential headers, compressed and binary bodies are not inspected. Matching is performed separately on the URL, body, and decoded values so fragments from different fields cannot combine. Legitimate documentation or SQL text can still match. This is a rule added to the existing candidate, not model retraining. It is not connected to the gateway or live model.

## Exposed development comparisons

| Source | Previous | New | Benign flags, both |
| --- | ---: | ---: | ---: |
| crAPI/VAmPI SQLi-campaign inputs | 226/412 | 234/412 | 0/7,573 |
| MWAD source-labeled SQLi lab inputs | 387/479 | 387/479 | 0/343 |
| WordPress source-labeled SQLi inputs | 609/818 | 613/818 | 0/114 |
| TruongP source-labeled malicious inputs | 672/1,782 | 696/1,782 | 35/2,509 |
| Previously evaluated website benign captures | — | — | 31/7,158 |

The 178 remaining API SQLi-campaign inputs and 92 MWAD inputs are not a verified set of individually exploitable SQL injections. The candidate recovered 8/6,296 additional attack-campaign inputs overall (1,787 versus 1,779). Prior rounds repeatedly used these sources, and these are development findings, not independent estimates. The new rule only adds flags; it cannot recover a prior false positive. Zero additional benign flags in these specific samples does not guarantee zero new false positives in other traffic.

## Frozen candidate on separate sources

| Source | Previous | New | Meaning |
| --- | ---: | ---: | --- |
| Indonesian organization X access log, unlabeled targets | 1/375 | 1/375 | Flag volume only; not false-positive measurements |
| Generated/collected API endpoint strings, source-labeled benign | 0/2,234 | 0/2,234 | No additional flags in this synthetic sample |
| Generated/collected API endpoint strings, source-labeled SQLi | 2,107/4,171 | 2,107/4,171 | No additional detections; 2,064 remain unflagged |

The website source is the [Zenodo web-server-log dataset](https://zenodo.org/records/20001206), organization-x.zip SHA-256 `1429caba2803c3e8c90e9fb287bc04f6f8249f8bb34712b39127044e134d631f`, which the record lists under MIT. The fixed selection is all unique parseable method/target pairs from `organization-x/log/apache2/web-access.log`: 3,492 duplicates and four invalid targets were omitted; the evaluator excluded one exact training overlap. The archive contains pattern-based labeling rules, but they were not applied to the selected access log. The evaluator's required benign field is a **placeholder**, not ground truth. The one flagged request is not a confirmed false positive. Bodies, IPs, timestamps, user agents and responses were not retained; targets may still contain sensitive values and remain private.

The separate [API endpoint dataset](https://github.com/mouna23/API-attack-detection-with-AI), revision `9c7d58c6aa81bec55fff9fe5c117068d67404639`, `data/generated_payloads.csv` SHA-256 `f0ad6be345d9c06581f2d17594de5c433e7668257e8178c62bb8459e5035c8d0`, describes data collected from external sources or generated locally. Its license is not stated in repository metadata; review terms before reuse. This is **not captured HTTP traffic**: the normalizer assumes GET and has no bodies or headers. Source labels have not been independently reviewed. The XSS class (17,025 records) was excluded to focus this evaluation on SQLi and benign inputs. Five exact normalized payload overlaps with the five declared development sources and one additional lexical-training payload overlap were excluded. Source provenance is separate but upstream dataset reuse and related payload families cannot be ruled out; request/payload exclusion does not establish family independence.

No fresh-source detection gain is demonstrated. Neither the website logs nor the endpoint strings establish real-world false-positive rates or API/body coverage. Do not deploy this experimental signal based on these results. Gateway and Compose source defaults remain `observe`; no deployed environment was inspected.

## Reproduction and next steps

`evaluation/normalize_zenodo_logs.py` verifies the pinned archive and emits the selected private website sample. `evaluation/normalize_generated_api.py` verifies the pinned CSV, requires at least five distinct development manifests, excludes exact request/normalized-value overlaps, and writes private data with source and exclusion hashes. Use the prior evaluator setup in [the previous investigation](sqli-comment-independent-captures.md), add `--sqli-function-probe`, and provide the five function-probe development manifests for `external-independent-api-v1`, `external-mwad-v1`, `external-fresh-web-v20`, `external-modsec-wp-v1`, and `external-truongp-v1`. Hash guards rely on declared sources and do not prove family independence. Run the evaluator on each new source separately. Raw and normalized datasets, URLs, model artifacts and reports remain under ignored private paths.

Next obtain consented, independently reviewed website and API traffic with representative JSON/form bodies, genuine benign SQL-like text and confirmed attack labels. Separate by source, time and attack family, lock a holdout, and evaluate paired false positives, recall, latency and forwarding. Investigate the 2,064 missed source-labeled SQLi endpoint strings only as development data in a later experiment and test any subsequent changes on a different untouched holdout. Preserve observation mode until a separately justified deployment decision.

Continuation prompt: “Read `docs/sqli-function-independent-evaluation.md`. Build a reviewed, source/time/family-separated website and API holdout with bodies; investigate the remaining SQLi misses on development data, freeze any change before testing, report paired benign and attack outcomes, and keep observation mode on.”
