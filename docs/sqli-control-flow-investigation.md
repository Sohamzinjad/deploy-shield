# SQLi control-flow investigation

The prior candidate missed 104 of 479 source-labeled MWAD SQLi URIs. An ordered keyword grouping found 61 Boolean-fragment cases, three other SELECT cases and 40 other cases, including ORDER BY and GROUP BY variants. These values are generated probe variants, frequently incomplete, not 104 independently validated exploits. Several could resemble legitimate SQL discussion, and previous iterations have repeatedly used this same lab corpus for development.

This iteration adds offline-only bounded signals for a narrow conditional SELECT/ELSE DROP FUNCTION pattern and a quoted GROUP BY/HAVING numeric equality. It supports bounded query and form value decoding and skips credential headers, unsupported/binary and compressed bodies. It is a rule layer, not retraining of the model; it does not alter the live gateway, service, or observation-mode default.

## Development evidence

The candidate flagged 380/479 source-labeled MWAD attacks versus 375/479 before: five additional flags, leaving 99 unflagged. Both flagged 0/343 benign values. On other exposed sources, the candidate and baseline both flagged 0/716 source-labeled benign and 32/72 attacks in API challenge dataset 4, and 35/2,509 label-0 and 620/1,782 label-1 values in the synthetic wrapped text corpus. That text corpus's binary mapping is inferred and provenance is incomplete. On 480 historical NASA website targets (unlabeled; evaluator uses a placeholder label), both flagged zero. The candidate was frozen before the fresh comparisons below.

## Fresh comparisons

| Source | Previous | Candidate | Caveats |
| --- | ---: | ---: | --- |
| New website capture files, source-labeled benign | 36/6,365 | 36/6,365 | API-like 0/965 for both; same archive as previous captures |
| New labeled request split, source-labeled benign | 0/27 | 0/27 | API-like 0/8; extremely small retained benign set |
| New labeled request split, source-labeled malicious | 1,454/3,705 | 1,455/3,705 | API-like 646/1,403 for both |
| New labeled request split, SQL injection | 982/2,097 | 983/2,097 | One gained flag outside the API-like subset |

The new website files come from the same public browsing archive as earlier comparisons. They carry source-claimed benign labels, not independently reviewed labels; API-like is a path/content-type heuristic. The evaluator excluded 318 exact training requests, 157 lexical training-payload matches and 15 lexical exact-request matches. Related shared traffic can remain.

The new request split is [vyykaaa/dataset-web-attack-news](https://huggingface.co/datasets/vyykaaa/dataset-web-attack-news), revision `42055cf5d3b2843791ff1943085fdbb0b87ec507`, source `train` parquet SHA-256 `2509ee15e92b45cdff9b0c92a07a7f53fcf5b1f04b8ae5789226ede7917e231b`. The source's train designation is not DeployShield training: this candidate was frozen before this split was scored. The publisher's test split and a related dataset have been used previously; its card does not document origin or license. Normalization excluded 44,557 exact prior requests, 3,652 exact prior payload matches, 263 duplicate requests, 11 parse errors and two invalid labels. Only 27 of 3,732 retained requests are source-labeled benign, making false-positive evidence especially weak. Related families can remain despite exact overlap filtering; source labels and licensing require review.

The frozen candidate gained one source-labeled SQLi flag on a heavily filtered related dataset, but none on its API-like subset. It did not add benign flags in these particular samples. A genuinely independent, reviewed and representative website/API holdout remains unmet; no finite sample proves a universal absence of false positives. Do not deploy the experiment based on these results. No deployed environment was inspected.

## Reproduction and next work

`evaluation/fetch_external.py --website-set fresh-test-18` obtains the new capture subset. `evaluation/normalize_news_train.py` checks the pinned parquet checksum and requires repeated `--exclude-source-dir` inputs for prior normalized datasets; artifacts remain in ignored private paths. For the comparison, use the prior quote-probe configuration from [the preceding investigation](repeated-quote-sqli-investigation.md), add `--sqli-control-probe`, and supply repeated `--sqli-control-probe-development-manifest` for `external-mwad-v1`, `external-nasa95-v1`, `external-ariel-api4-v1` and `external-truongp-v1`. Guards reject only declared source reuse and do not establish semantic independence.

Obtain consented, independently reviewed benign and malicious website/API requests, including normal SQL-related text and realistic JSON/form bodies. Split by source, time and attack family; lock the holdout before any further tuning. Measure paired attack gains/losses, benign flag changes, latency and live gateway behavior. Keep observation mode enabled.

Continuation prompt: “Read `docs/sqli-control-flow-investigation.md`. Obtain a genuinely independent, reviewed labeled website/API holdout and evaluate the frozen offline candidate without tuning on it. Investigate the remaining 99 lab misses on development data only, report paired recall and false positives with overlap limitations, and keep observation mode on.”
