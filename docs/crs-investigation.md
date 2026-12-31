# CRS investigation: diagnostic candidate

The pinned CRS suite identified an encoded XSS payload in `User-Agent` and two command-related requests that the previous synthetic candidate classified benign. The original generator only placed header-only payloads on some POST/PUT requests, and no PowerShell-like command examples were available to teach the new numeric command features. The encoded XSS also used a namespace-qualified script tag not captured by the header pattern set.

The updated generator supports header-only examples on GET and DELETE, adds synthetic namespace-qualified script and command examples, and includes related benign hard negatives. The v2 extractor adds a namespace-aware header pattern. This is not proof of security: attack-like strings can be legitimate and unseen payload families remain a major gap.

## Reproducible diagnostic run

With the pinned Python environment from `evaluation/README.md`, generate 50,000 rows with seed 42, train using the grouped workflow in `ml-training.md`, select on validation with `--max-fpr 0.05`, then run the separate test, CSIC and CRS commands. The generated dataset SHA-256 was `61308cbdf5458d530277c7a8b6d7a3c4ed1d6fe9c53116f3e8df10e9a9a6b7d8`. The grouped split contained 35,575 train, 7,826 validation, and 6,449 test rows after exact-request deduplication. The test and validation data are synthetic and grouped by the generator's exact payload/template provenance, not semantic families.

The diagnostic candidate SHA-256 was `6a07ef7d6fde98925276cc0a0b37cc661e29f2a6b0a97e8ffbca23a0e8755fb3`; its feature extractor is pinned by hash in the bundle. Generated artifacts remain under the ignored `evaluation/private/` directory and are not included in Git.

The validation-only sweep selected threshold 0.60 for the example 5% false-positive budget. On the separate synthetic test set at that threshold, 190 of 4,257 benign rows were flagged, and 44 of 680 XSS rows were classified benign. These figures are not a production operating-point recommendation. The two other attack-class recalls on this synthetic set do not establish real-world detection.

At threshold 0.30, the diagnostic candidate flagged all six CRS rule-match cases and neither of the two no-match cases. At 0.60 it flagged five of six; one command body case had confidence 0.4908. CRS expectations are rule-specific, not labels of inherent maliciousness. **The cases were examined while designing the changes and are no longer independent tests.** Similar synthetic command patterns were added; do not report the suite's outcomes as unbiased accuracy or use it to select thresholds.

On the external CSIC data at 0.30, the candidate flagged 979/36,000 normal rows and 4,714/25,065 anomalous rows. At 0.60 it flagged 0/36,000 normal rows and 3,381/25,065 anomalous rows. Anomalous is not equivalent to malicious and these old, generated requests do not estimate production false-positive or recall rates. Direct model and live gateway inputs can still differ. The previous baseline at 0.30 flagged 0 normal and 3,332 anomalous rows; model schemas, training and preprocessing differ, so this is descriptive, not a controlled attribution.

The candidate and example threshold were not deployed. Gather independently reviewed website and API traffic, test held-out semantic families and run additional independent WAF cases before deciding whether to promote a model. Observation mode remains in effect, and untrusted builds/runtimes still require stronger isolation.
