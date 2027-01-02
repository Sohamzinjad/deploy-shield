# Repeated-quote SQLi probe investigation

The previous candidate missed 111 of 479 source-labeled SQLi URI values in the MWAD lab corpus. A simple ordered keyword grouping found 61 containing Boolean keywords, three UNION cases, seven other SELECT cases, and 40 other cases. These are related SQLMap-style mutations and some are incomplete probes, not independently verified exploits. SQL or security documentation can contain similar syntax legitimately.

The new experimental offline-only rule recognizes at least three consecutive quotes followed by SELECT or UNION SELECT. It inspects bounded URL and eligible text body inputs and correctly treats `+` as space in query/form values; it does not inspect credential headers or unsupported/compressed bodies. The rule is ORed with the entire prior offline candidate. It is not model retraining, is not connected to the live gateway, and does not alter the observation-mode default.

## Development comparison

The MWAD source is development data. The new candidate flagged 375/479 source-labeled attacks versus 368/479 before: seven gained, leaving 104 unflagged. Both flagged 0/343 source-labeled benign values. Both also flagged 13/9,143 benign website requests from the previously examined capture set, 0/79 benign and 184/470 malicious values from the previously examined labeled split, and 35/2,509 label-0 and 620/1,782 label-1 synthetic wrapped text values. Labels and source provenance have the limitations documented in [the previous investigation](remaining-sqli-boolean-probes.md). These are development results and do not establish absence of future false positives. The candidate was frozen before the following comparisons.

## Fresh comparisons

| Source | Previous | Candidate | Interpretation |
| --- | ---: | ---: | --- |
| Historical website access-log targets, **unlabeled** | 0/480 | 0/480 | No added flags; cannot be called a false-positive rate |
| Related API challenge data, source-labeled benign | 0/716 | 0/716 | No added flags in this sample |
| Related API challenge data, source-labeled malicious | 32/72 | 32/72 | No added attack flags; 32 SQLi flagged by both |

The historical website data is the NASA Kennedy Space Center August 1995 access log, obtained from the separately published [repository mirror](https://github.com/lucas91batista/nasa-log-analysis), revision `eec5635a826032f0f9fb6634a8496234b2e1038f`, gzip SHA-256 `14995aed0ba4558ab832613ebea9a3ef2d87cb4297fc67f5694e0032bbb6b788`. Its IPs, timestamps, statuses and other fields are not retained. Normalization sampled method/target pairs by SHA-256 first byte <8, removed 75,053 duplicate selected records and retained 480 distinct targets; 1,490,760 records were not selected and 3,605 were unparseable, unsupported or invalid. The log has no reviewed security labels or request bodies and predates modern APIs. The normalizer assigns a **placeholder** benign label solely because the evaluator requires one; the reported flags cannot establish false positives. Review source terms before redistribution.

The API sample is dataset 4 train from the [Ariel/Cisco API challenge](https://github.com/ArielCyber/Cisco_Ariel_Uni_API_security_challenge), revision `9494785a35dfa447bedddd80c0bb3fff3f0f464a`, archive SHA-256 `414ac6d36fb67b1a60fa9584aa319a0c396f72391e632ec4d1cef32b6a03946a`. The source uses randomized challenge traffic, and prior development used datasets 1–3 from the same publisher. Before deterministic method/URL/body hash sampling (<2 first byte), normalization excluded 12,461 exact matches against the already-normalized API 1–3 samples and prior news split. The resulting 788 records include 97 repeated method/URL/body records and therefore are correlated. The source supplies the labels; review its license before reuse. Both versions miss 14 LOG4J and 26 log-forging records. The new rule gained zero API attack detections and the sample is not an independently sourced holdout.

No improvement was demonstrated on the fresh comparisons. A genuinely independent, reviewed and representative website/API holdout with labeled attacks remains unmet, and no finite sample proves that false positives cannot increase. The candidate remains offline; no deployed environment was inspected.

## Reproduce and continue

`normalize_nasa_logs.py` verifies the pinned mirror checksum and stores only private, sampled method/target records. `normalize_ariel_api4.py` streams the pinned API archive, verifies the source and excludes repeated `--exclude-source-dir` inputs; the included stream tests cover multiple records, a chunk boundary, truncation and trailing data. Use the prior Boolean-probe evaluator configuration in [the prior investigation](remaining-sqli-boolean-probes.md), add `--sqli-quote-probe` and repeated `--sqli-quote-probe-development-manifest` for `external-mwad-v1`, `external-fresh-web-v17`, `external-news-test-v1` and `external-truongp-v1`. Source guards only reject declared source reuse; they cannot prove semantic or family independence.

Obtain consented, independently reviewed website and API requests with realistic SQL-like benign content and labeled attacks. Split by source, time and family, lock a holdout before modifying candidates, then report paired gains, lost detections, false-positive changes and gateway behavior. Keep observation mode enabled and do not deploy experimental rules without a separate decision.

Continuation prompt: “Read `docs/repeated-quote-sqli-investigation.md`. Obtain a genuinely independent, reviewed, labeled website/API holdout. Investigate the remaining 104 lab misses on development data only, freeze a candidate before testing, and report paired detection and false-positive changes. Keep observation mode on and do not deploy experimental rules without a separate decision.”
