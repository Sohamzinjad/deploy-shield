# Offline investigation of the 46 fingerprint misses

The previous candidate missed 46 of 490 source-labeled values in the fingerprint corpus. Source descriptions classified 19 as XSS-like and 27 as command-like; many are related variants, not 46 distinct attack families. Existing feature extraction often recognized a pattern but the model scores stayed below their selected thresholds. Source labels do not prove exploitability in the synthetic GET context.

This experiment adds bounded structural indicators to the **offline evaluator only**. It examines decoded URL and eligible text bodies, excludes credential headers and compressed/binary bodies, and limits base64 inspection. It also fixes the paired baseline to include both previously selected lexical models. The live gateway and ML model are unchanged; the gateway's observation-mode default remains unchanged. These indicators are an additional rule layer, not retraining of the model.

## Development and refinement

| Source | Previous flagged | New flagged | Meaning |
| --- | ---: | ---: | --- |
| Fingerprint attacks | 444/490 | 490/490 | All 46 exposed cases recovered on development data |
| XSS corpus attacks | 2,275/3,570 | 2,314/3,570 | 39 additional flags on development data |
| XSS corpus benign | 78/6,714 | 78/6,714 | No additional flags on development data |
| MicroData attacks | 437/1,714 | 455/1,714 | 18 additional flags on development data |
| Libinjection attacks | 26,569/40,512 | 26,577/40,512 | 8 additional flags on development data |
| Previously examined websites | 53/9,601 | 53/9,601 | No additional benign flags on development data |

The initial rule was evaluated against the XSS corpus before refinement and added 44 attack flags but also one benign flag: an ordinary button confirmation. The event-handler signal was narrowed, and the XSS corpus and website set used at that stage are therefore development data, not holdouts. All counts are source-labeled and comparisons are paired.

## New held-out sources

The revised rule was frozen before scoring these sources:

| Source | Previous flagged | New flagged | Notes |
| --- | ---: | ---: | --- |
| New website captures, benign | 2/6,220 | 2/6,220 | 2,029 API-like requests, zero flagged by either version |
| New labeled payload test, attacks | 1,171/3,151 | 1,177/3,151 | Six extra XSS flags; SQLi unchanged |
| New labeled payload test, benign | 6/3,954 | 6/3,954 | No additional source-labeled benign flags |

The website set uses six previously unexamined capture files from the same public archive as earlier tests. It excluded 327 exact training-request overlaps, 116 lexical payload overlaps, and seven lexical exact-request overlaps. Source benign labels are not individually verified; API-like is a heuristic, not proof of an API transaction. Capture files may have related traffic.

The labeled test file is [shengqin/web-attacks-old2](https://huggingface.co/datasets/shengqin/web-attacks-old2) `test.csv`, revision `e9cb8173e4ca6fdadf43d606f3a016712b2acf43`, SHA-256 `7fc15a55042cf3daf201c567332b6b6a63cf22bfca4feca10a159411fde996d8`. Its documented origins and license are unavailable; do not treat it as proven independent or redistribute it without reviewing rights. Normalization removed 1,343 exact normalized matches to 14 previously used sources and 384 duplicate rows; remaining values were wrapped in synthetic GET queries. Semantic variants can still overlap. The 3,151 attack values include 2,512 SQLi (714 detected by both versions) and 639 XSS (457 before, 463 after). Both versions leave 1,974 attacks unflagged. These labels and the GET context have not been independently validated.

A separate XSS corpus used in development is [fmereani/Cross-Site-Scripting-XSS](https://github.com/fmereani/Cross-Site-Scripting-XSS), pinned and checksum-verified by `evaluation/normalize_xss_corpus.py`; its repository license does not establish rights to all constituent data. The new test normalizer is `evaluation/normalize_shengqin_test.py`; pass the downloaded pinned CSV, distinct earlier normalized source directories using repeated `--exclude-source-dir`, and a private output directory. Dataset and evaluation artifacts remain in ignored `evaluation/private/`; no raw requests or trained models are committed.

For a paired repeat, use `evaluation/evaluate_external.py` with the existing primary, rescue, ECML lexical, WAMM lexical and prior indicator configuration described in [the previous investigation](lexical-generalization-investigation.md), plus `--structural-indicators` and repeated `--structural-development-manifest` for fingerprint, website-v10, libinjection, MicroData, MGM, XSS corpus, and website-v11. Use `--source-dir` for a new source and `--out` for its private report. The source-manifest checks prevent reuse of a declared development source but cannot establish semantic independence or verify a complete manifest list.

## Next work

Do not deploy this experimental layer based on these results. Obtain independently collected, consented and reviewed website and API request samples, with realistic malicious requests labeled by security reviewers and data split by source, time and attack family. Establish a locked benchmark before changing rules again, inspect false positives and false negatives privately, and measure per-class recall, false-positive rate, latency, resource limits, and behavior when the ML service is unavailable. Treat public payload corpora as supplements, not proof of production performance. Keep observation mode enabled.

Suggested continuation prompt: “Review `docs/structural-misses-investigation.md`. Design a locked, independently sourced website/API benchmark with reviewed labels and family-level overlap checks. Investigate the low SQLi recall using development data only, then evaluate any frozen candidate on the locked holdout, reporting paired false positives and attack recall. Keep the gateway in observation mode; do not deploy without a separate decision.”
