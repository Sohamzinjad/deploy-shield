# Query-encoded SQLi probe investigation

## Investigation and development

The previous offline candidate missed 139 of 479 source-labeled SQLi URIs from the MWAD lab dataset. A simple ordered keyword grouping of those misses found 67 Boolean-expression variants, three containing UNION, seven other SELECT examples, and 62 other examples; these categories are heuristic and many are near-duplicates. Some values are incomplete probes rather than verified exploits. Their source uses SQLMap, a family also present in previous sources.

The first attempted probe patterns gained zero detections: the stored query used `+` for spaces, while the existing experimental decoding used percent-decoding without converting query/form `+` to a space. The refined offline-only probe layer parses bounded query and form values with standard plus handling, limits each parse to 256 fields, and applies narrow quoted ORDER BY/comment and quoted numeric equality patterns. It does not transform literal `+` in URL paths or JSON as spaces, read credential headers, inspect unsupported/compressed bodies, change the gateway, or retrain or deploy a model.

On exposed development data, the refined candidate flagged 358/479 MWAD attacks versus 340/479 before (18 gained, 121 still missed); both flagged 0/343 benign. It also flagged the same 18/5,632 benign website captures, 6/434 benign and 271/1,571 attacks from the prior web-attack sample, and 0/2,551 benign and 250/323 attacks from the previous API challenge sample. These are paired source-labeled counts, not independent performance estimates. The candidate was frozen before the following tests.

## Fresh comparisons

| Test | Previous | Candidate | Limitations |
| --- | ---: | ---: | --- |
| Six new website files, benign | 47/7,105 | 47/7,105 | API-like subset 0/1,921 in both; shared archive with earlier tests |
| New API challenge split, benign | 0/718 | 0/718 | Same publisher and generators as previously examined API data |
| New API challenge split, attacks | 34/56 | 34/56 | 34/34 SQLi flagged by both; no new gains |
| Separate text corpus, label 0 | 35/2,509 | 35/2,509 | Mapped as benign; synthetic query wrapping |
| Separate text corpus, label 1 | 612/1,782 | 619/1,782 | Mapped as malicious; seven new flags |

The website files came from the same public archive as earlier captures. Evaluation excluded 197 exact training-request matches, 287 lexical-payload matches and 26 lexical exact-request matches. Source benign labels are not individually verified, API-like is a heuristic, and related shared requests may remain.

The API sample comes from dataset 3 train of the [Ariel/Cisco API challenge](https://github.com/ArielCyber/Cisco_Ariel_Uni_API_security_challenge), revision `9494785a35dfa447bedddd80c0bb3fff3f0f464a`, archive SHA-256 `c3ea5f23644135a6ab1661ddcb4d426f4e815469807855126da5a910a6479d13`. This is randomized challenge data, not verified independent production traffic; prior development used datasets 1 and 2 from the same source. Normalization removed 6,020 exact request matches against the previously normalized dataset 1, sampled dataset 2, and web-attack source, then used the first byte of the method/URL/body SHA-256 (<2) for sampling. The 774 retained rows contain 149 duplicate method/URL/body records, so they are correlated. Source labels and license have not been independently verified. Eight LOG4J and 14 log-forging requests remain unflagged by both versions.

The separately hosted [truongp/web-attack-detection](https://huggingface.co/datasets/truongp/web-attack-detection) file is revision `1ff33cb48b5ee2819daaea36836494fa9aaf1556`, SHA-256 `d31cc6191584a0a5bf1d5495c9c6926a5708443b456b0e2b1dced5cee09daf7d`. Its card states MIT but does not document its constituent origins or clearly explain the binary mapping; 0→benign and 1→malicious is inferred from examples, not independently verified. The data mixes prose and request fragments, not complete consistent HTTP requests. We deterministically sampled normalized values whose SHA-256 first byte is <2, wrapped them in synthetic GET query values, removed 362 exact matches to known development payloads, deduplicated 398 records and dropped four conflicting-label values. Other invalid/empty/out-of-sample records are counted in the private manifest. Semantic family overlap and label errors remain possible; there is no confirmed SQLi category breakdown, real API traffic, or guarantee that the wrapped request has the original meaning.

This experiment shows a development gain and seven additional attack-class flags on a limited separate synthetic text comparison, with no new benign-class flags on these particular samples. It does not demonstrate improvement on the related fresh API traffic or establish an absence of false positives. A genuinely independent and reviewed website/API holdout with labeled attacks, realistic bodies and family separation remains unmet. The candidate stays offline; observation-mode defaults are unchanged. No deployed environment was inspected.

## Reproduction and next work

The website subset is `fresh-test-16` in `evaluation/fetch_external.py`. `normalize_ariel_api3.py` and `normalize_truongp.py` validate pinned input checksums and take repeated `--exclude-source-dir` inputs; preserve the private manifests and output paths. To evaluate, use the previous numeric configuration described in [the prior investigation](labeled-traffic-sqli-investigation.md), add `--sqli-probe-indicators`, and supply repeated `--sqli-probe-development-manifest` for `external-mwad-v1`, `external-fresh-web-v15`, `external-web-attack-test-v1`, and `external-ariel-api2-v2`. Guards detect declared source reuse only, not missing declarations or semantic overlap.

Obtain consented, independently reviewed website and API requests with normal and malicious labels, benign SQL discussion and realistic JSON/form bodies. Lock a source/time/family-separated holdout, measure paired detection and false-positive changes and test the live gateway separately. Assess XML, query limits, latency and abuse behavior before any deployment decision. Keep observation mode enabled.

Continuation prompt: “Read `docs/query-sqli-probe-investigation.md`. Obtain a genuinely independent, reviewed labeled website/API holdout and evaluate the frozen offline candidate without tuning on it. Investigate remaining SQLi families only on development data and report paired false positives and gains/losses. Keep observation mode on; do not deploy the experimental rules without a separate decision.”
