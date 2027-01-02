# SQLi CASE probe and independent API evaluation

The preceding offline candidate missed 95 of 479 source-labeled SQLi URIs from the repeatedly exposed MWAD lab corpus. An ordered keyword grouping found 61 Boolean fragments, one SELECT case and 33 other cases. Many are incomplete or related mutations, not 95 independently verified exploits; broadly treating them as malicious risks benign SQL discussion. The new experimental CASE signal does **not** recover any of these 95.

Inspection of the previously tested WordPress corpus revealed a separate measurement problem: WordPress REST requests can use a `rest_route` query parameter. The prior API-like heuristic missed that form. Reporting now recognizes a `rest_route` value beginning with `/`, subject to a 256-field query parsing limit. This changes only reporting, not detection or gateway behavior. Under the revised heuristic, the exposed WordPress sample includes 806/818 source-labeled SQLi inputs in the API-like subset; the prior report's 19-case estimate did not include these. Reclassification is post-inspection and heuristic, not verified API ground truth.

An offline-only CASE signal targets a bounded logical operator followed by SELECT/CASE with a numeric equality, using bounded query/form decoding and skipping credential headers and unsupported/compressed bodies. It is a rule addition, not model retraining; legitimate SQL examples could match. On the now-exposed WordPress development sample, it flags 605/818 source-labeled SQLi inputs versus 589/818 previously, with 0/114 benign flagged by both. Under the revised API heuristic it flags 605/806 SQLi inputs versus 589/806. On the exposed MWAD set both flag 384/479 attacks and 0/343 benign. On other exposed samples both flag 2/9,514 benign website captures; the synthetic text corpus has 35/2,509 label-0 flags in both and 650/1,782 versus 620/1,782 label-1 flags, with inferred labels. These are development comparisons and not independent evidence. The candidate was frozen before the fresh comparisons below.

## Fresh comparisons

| Source | Previous | Candidate | Interpretation |
| --- | ---: | ---: | --- |
| New website capture files, source-labeled benign | 31/7,158 | 31/7,158 | No added flags; API-like 9/1,471 in both |
| Separate crAPI/VAmPI testbed, benign campaign | 0/7,573 | 0/7,573 | No added benign-campaign flags |
| Separate crAPI/VAmPI testbed, attack campaign | 1,773/6,296 | 1,773/6,296 | No gained attack flags |
| Separate crAPI/VAmPI testbed, SQLi campaign | 220/412 | 220/412 | No gained SQLi flags |
| Separate production WAF, all blocked records | 6/858 | 6/858 | Selectively sampled WAF blocks, not independently confirmed attacks |
| Separate production WAF, 942xxx rule-tagged | 1/13 | 1/13 | Two API-like; both unflagged by both versions |

### Separately collected API testbed

The [frozen crAPI/VAmPI testbed corpus](https://github.com/aziz-abibulaiev/web-attack-detector/releases/tag/v1.0.0), release `v1.0.0`, has archive SHA-256 `9126e43da413bee16cb543a8d0b9187819d312303f83c83e57d8bda3b1ecfd86`. The authors describe a separate controlled capture and label records by campaign IP and time window rather than request content. Attack campaigns can contain ordinary probes; campaign labels are not independent confirmation that every request is exploitable. The 21,136 source records are correlated and use two lab applications, not representative production traffic. Public payload families may overlap previous corpora. Repository code is MIT-licensed; review data terms separately.

Normalization removed 32 exact known development requests, 294 development-payload matches, 6,805 duplicate inspected requests, 125 invalid/unsupported-method records and 11 inspected-input keys with conflicting benign/attack labels. The 13,869 retained inputs comprise 7,573 benign-campaign and 6,296 attack-campaign inputs. Of the latter, 412 have the source SQLi-family label; another 846 have multiple attack-family labels for identical inspected inputs and are reported as `ambiguous_attack`, not counted as SQLi. Exact exclusions can bias the sample and do not prove attack-family independence. All rows are marked API-dataset because they come from crAPI/VAmPI, but not every request is independently verified to exercise an API endpoint.

The importer retains only method, request target, bounded body and the same selected header names as the gateway; it omits authorization, cookies, IPs, campaign IDs, responses and other source metadata. It applies the gateway's supported text/content-encoding rules and 64 KiB body prefix. These are direct feature scores, not a replay through the live gateway. Data and reports remain in ignored private paths.

### Production WAF sample

The separately collected [production ModSecurity dataset](https://zenodo.org/records/17178461), ZIP SHA-256 `3c4c976f58cd2da61a543a237ede770529ceee59cdb09295a5998d420a8b30b8`, contains only WAF-blocked requests, not reviewed benign traffic. Source tags do not prove a request is malicious. The first three days were selected, and after the initial hash sample retained no 942xxx cases, sampling was changed **before scoring** to include all 942xxx-rule-tagged events while retaining a one-in-eight hash sample of other events. Consequently aggregate rates are not population estimates. After exact known overlaps and deduplication, 13 distinct 942xxx-tagged and 845 other blocked inputs remained. The SQL tag is based on source WAF rule IDs, not confirmed SQLi. Two 942xxx records are API-like under a heuristic. Parsing excludes invalid/oversized records and strips trailing audit-section newlines; IPs, timestamps, cookies, authorization and response data are not retained. The source states CC-BY-4.0; review terms before redistribution.

The new website files come from the same openappsec browsing archive used in earlier development, so source and semantic independence are not established. Benign labels are source claims and API-like is a heuristic. Evaluation removed 307 exact training-request matches, 207 lexical training-payload matches and 18 lexical exact-request matches.

**The candidate did not improve on either independent-source attack comparison.** No additional benign flags were observed on these particular samples, but they do not establish a production false-positive rate. The user-requested universal no-increase guarantee and representative independently reviewed production website/API validation remain unmet. Do not deploy the experimental layer based on these results; no deployed environment was inspected. Observation mode remains the source/Compose default.

## Reproduction and next work

The API importer `evaluation/normalize_independent_api.py` verifies the pinned release-archive checksum, reads only its named Parquet member, requires repeated `--exclude-source-dir` inputs and removes sensitive fields. `evaluation/normalize_production_waf.py` checks its pinned ZIP checksum and reads only the three named audit files; its parser tests cover sensitive-header filtering, incomplete records and size bounds. `evaluation/fetch_external.py --website-set fresh-test-20` obtains the browsing subset. Keep artifacts in private ignored paths.

Use the prior having-probe evaluator configuration in [the prior investigation](sqli-having-independent-investigation.md), add `--sqli-case-probe`, and supply repeated `--sqli-case-probe-development-manifest` for `external-modsec-wp-v1`, `external-mwad-v1`, `external-fresh-web-v19` and `external-truongp-v1`. Source-manifest checks only detect declared source reuse, not incomplete declarations or semantic/family overlap.

Stop tuning individual incomplete MWAD mutations as a proxy for production quality. Design grouped source/time/attack-family splits using reviewed real website and API traffic, retain a locked final holdout with realistic benign SQL-related text, and distinguish content-detectable injection from behavior-only abuse such as credential stuffing and BOLA. Investigate the independently collected API SQLi misses only after treating that testbed as development; freeze any new candidate before evaluating a new holdout. Test gateway forwarding, resilience, latency and privacy separately. Keep observation mode enabled.

Continuation prompt: “Read `docs/sqli-case-independent-api-investigation.md`. Treat the crAPI/VAmPI testbed as development. Design and lock a genuinely independent, reviewed source/time/family-separated website and API holdout, including benign SQL-related text. Investigate the remaining API SQLi and 95 MWAD misses on development data only, then report paired false positives and attack gains/losses on the locked holdout. Keep observation mode on; do not deploy experimental rules without a separate decision.”
