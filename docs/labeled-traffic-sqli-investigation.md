# Labeled website/API SQLi investigation

This iteration first evaluated the existing frozen Boolean candidate against a newly obtained public test split from [vyykaaa/dataset-web-attack](https://huggingface.co/datasets/vyykaaa/dataset-web-attack), revision `d13754ff3408c64aa0e2d73e6fabbcac4f335ddc`, parquet SHA-256 `e83fb730223d0a1461887aca86c3ae6c3fc6ee1b5c0c22fd6274f2a9ae169f2a`. Its card does not explain provenance or licensing; labels and family independence are unverified. Treat it as a fresh external test, not proven independent production traffic. Normalization retained only selected request headers, dropped 423 parse failures and four invalid labels, removed 170 exact development-request and 295 development-payload overlaps, and removed 2,103 duplicate requests. These exclusions can bias results; exact exclusion does not rule out related families.

Of the 2,005 remaining requests, the existing Boolean candidate and the preceding SQL candidate both flagged 6/434 source-labeled benign and 266/1,571 source-labeled attacks. On the heuristic API-like subset they both flagged 6/143 benign and 125/409 attacks. Both flagged 57/139 source-labeled `SQL_Injection` requests. No new flags were produced by the Boolean layer in this comparison. The prior source is now development data.

Inspection of exposed SQLi misses found numeric Boolean expressions, as well as XML bodies that the gateway's current text inspection policy does not support. The new offline numeric signal looks for a narrow quoted/false numeric tautology followed by a SQL comment, with the same content and size restrictions as the earlier signals. It does not change the live model or gateway. On development data it increased SQL_Injection flags from 57/139 to 62/139, added no benign flags (6/434 in both versions), and did not add API-like attack detections. It also added no benign flags on the already examined 8,264-request website set, 2,551-request API set or 6,714-request XSS corpus. These comparisons do not establish generalization.

## Frozen candidate: new comparisons

| Source | Previous | Numeric candidate | Notes |
| --- | ---: | ---: | --- |
| Website captures, benign | 18/5,632 | 18/5,632 | API-like 0/1,537 for both |
| MWAD lab URI data, benign | 0/343 | 0/343 | Source labels |
| MWAD lab URI data, SQLi | 340/479 | 340/479 | No attack gains; 139 still missed |

The website captures are six new files from the same public archive as prior tests; their labels are source claims and API-like is a heuristic. Evaluation removed 120 exact training requests, 389 lexical-payload matches, and three lexical exact-request matches. They are not proven independent or verified API traffic.

The separate [MWAD dataset](https://github.com/paul12345-cyber/Multimodal-web-attack-Dataset) is revision `a7a19c525bfa94095120c7fa5731ccf33bf2022e`, URI CSV SHA-256 `cdcaa60587a707b16023471d500c99dd2efb82e4ccfa69ad7ae36e844809a743`. The source describes SQLMap-based attacks against a lab web server; its repository is MIT-licensed, but constituent terms should be reviewed. The CSV provides URIs and labels, not full requests, methods or bodies; normalization assumes GET and drops URL fragments. It removed one exact development request, 12 exact normalized payload matches and 165 duplicate requests before scoring. SQLMap families may overlap previously examined data. This is not an independently reviewed production or API test.

No improvement was demonstrated on the new frozen-candidate lab test. There is no new independent labeled API attack holdout for the numeric signal; do not deploy it or infer a general absence of false positives. The user-requested independent website/API validation remains unmet. All scoring here is offline feature scoring, not gateway replay.

## Reproduction and next steps

`normalize_web_attack_test.py` and `normalize_mwad.py` verify pinned source checksums and require repeated `--exclude-source-dir` arguments for prior normalized development sources. `evaluation/fetch_external.py --website-set fresh-test-15` obtains the capture subset. Use the existing Boolean evaluator configuration described in [the prior investigation](api-boolean-sqli-investigation.md), adding `--numeric-sqli-indicators` and repeated `--numeric-sqli-development-manifest` for `external-web-attack-test-v1`, `external-fresh-web-v14`, `external-ariel-api2-v2` and `external-xss-corpus-v1`. Use private output directories. The source reuse guard cannot prove that a list is complete or that payload families are independent.

Next, acquire consented, reviewed website and API requests with realistic benign SQL-like strings and attack payloads, separate by source, time and attack family, and lock them before modifying the candidate. Measure paired detection, false positives, latency and gateway behavior, including explicit policy for XML and sensitive headers. Keep observation mode on.

Continuation prompt: “Read `docs/labeled-traffic-sqli-investigation.md` and `docs/project-status.md`. Obtain a genuinely independent, reviewed labeled website/API holdout, then evaluate the frozen candidate and investigate SQLi misses only on development data. Report paired gains, losses and false positives; keep observation mode on and do not deploy experimental rules without a separate decision.”
