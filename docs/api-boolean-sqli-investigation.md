# API Boolean SQLi investigation (offline)

The prior API challenge comparison included 250 source-labeled SQL injection requests. The previous candidate flagged 205, but its added SQL syntax indicators fired on none of the 250: they target UNION SELECT, catalog queries, and conditional delays, whereas the 45 previously missed requests use a quoted Boolean equality pattern in URL query values. These source-generated variants are not 45 independent attack families, and source labels have not been individually reviewed. The earlier candidate's 73 remaining non-SQLi API misses were 32 LOG4J-labeled and 41 log-forging-labeled requests. In the 32 unique LOG4J requests, 26 contained a `${` or `jndi` marker in headers removed by API normalization; six did not match that simple header check. This does not establish exploitability and does not justify inspecting credential-bearing headers. The log-forging samples include encoded newline content, a different gap not addressed here.

This iteration adds an offline-only, bounded quoted-equality indicator for URL and eligible body text, using no credential headers. It ORs this indicator with the full prior candidate. The code does not retrain the model or change the gateway, live service, or observation-mode defaults. It can flag legitimate discussion of SQL-like text; no finite benchmark proves zero false positives.

## Development comparisons

The previously evaluated API challenge dataset 2 is now development data. The new rule flags 250/250 source-labeled SQLi values compared with 205/250 before (45 gained); both flag 0/2,551 source-labeled benign requests. It does not gain any of the 73 non-SQLi attack records. The previously inspected six-site website set has 9/9,310 source-labeled benign flags in both versions. The prior labeled payload sample has 6/3,954 benign and 1,495/3,151 attacks flagged in both versions; the prior XSS corpus has 78/6,714 benign and 2,314/3,570 attacks flagged in both. These are paired development results, not independent accuracy estimates.

## New comparisons after freezing the rule

| Source | Previous | Candidate | Scope |
| --- | ---: | ---: | --- |
| Six new website capture files, source-labeled benign | 42/8,264 | 42/8,264 | API-like subset 0/2,955 for both |
| AWS fictional logs, website paths | 1/1,282 | 1/1,282 | Unique method/path values |
| AWS fictional logs, API paths | 0/50 | 0/50 | Unique method/path values |

The new website files come from the same public archive used earlier, so source and semantic independence are not established. Labels are provider claims; API-like is a heuristic. The evaluator excluded 93 exact training requests, 358 lexical training-payload overlaps, and one lexical exact-request overlap.

The separately published [AWS synthetic webserver logs](https://github.com/aws-samples/sample-webserver-logs-dataset), revision `e0114267b3b8c6c039196474c139afd394da24c8`, file SHA-256 `ef16aaf6df03a035853df9a262edb5ece6954b8f742968c174178e7da3949229`, are fictional generated data, not production traffic. `normalize_aws_logs.py` keeps only method and path, assigns benign labels based on the source's normal log-generation description, removes exact matches to the two previously used API sources, and collapses duplicate method/path records: 8,663 of 10,000 records were duplicates. Five additional AWS website records were removed by the evaluator as training overlaps. These samples contain no bodies or labeled attacks and do not meaningfully exercise the new Boolean pattern. The API sample is especially small. Source claims and the repository's MIT-0 license should be reviewed before reuse.

The requested independent, representative website and API traffic with reviewed benign and malicious labels remains **unavailable**. The only demonstrated attack gain is on exposed development data. Do not deploy this experimental rule or infer a production false-positive rate from these tests.

## Reproduction and next work

Use the prior configuration from [the SQLi investigation](sqli-recall-investigation.md), adding `--boolean-sqli-indicators` and repeated `--boolean-sqli-development-manifest` for `external-ariel-api2-v2`, `external-fresh-web-v13`, `external-shengqin-test-v1`, and `external-xss-corpus-v1`. Use `--source-dir` and `--out` for a new private report. Website subset `fresh-test-14` is pinned by the existing source ETag. Run `normalize_aws_logs.py` on the pinned AWS file with `--prior-api-source` for the two earlier API sources. The source guard catches only declared manifest reuse, not semantic overlap. Private inputs and model artifacts are ignored by Git.

Obtain consented website and API requests with varied query parameters and JSON/form bodies, source/time/family separation and independently reviewed labels, including benign SQL discussion and meaningful SQLi cases. Freeze the candidate before accessing that holdout, report paired false-positive changes and attack gains/losses, and test the live gateway, latency and outage behavior separately. Keep observation mode enabled.

Continuation prompt: “Read `docs/api-boolean-sqli-investigation.md`. Obtain and lock representative, independently reviewed website and API traffic containing both benign SQL-like content and labeled SQLi attacks. Evaluate the existing frozen offline candidate with paired metrics, check family-level overlap, and investigate remaining coverage using development data only. Keep observation mode enabled; do not deploy without a separate decision.”
