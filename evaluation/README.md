# External benchmark and CRS regression suite

These tools do not train the classifier or change the gateway threshold. CSIC is held out; do not add these examples or related variants to training if retaining it as an external benchmark. CRS expectations describe individual rule behavior, not universal maliciousness. The model artifact is a pickle: load only trusted files. The included local model's training provenance is not established, so results are exploratory.

## Setup

Use Python 3.14 and create an isolated environment. The supplied model reports scikit-learn 1.9.1; other versions may not load it correctly. The pinned evaluation dependencies are separate from the service dependencies.

```sh
python3.14 -m venv .venv-evaluation
. .venv-evaluation/bin/activate
python -m pip install -r evaluation/requirements.txt
python -m unittest discover -s evaluation -p 'test_*.py' -v
```

## CSIC

Obtain `normalTrafficTest.txt` and `anomalousTrafficTest.txt` from a legitimate CSIC 2010 distribution. The IMPACT listing calls access unrestricted but does not establish commercial-use terms. Verify the original terms before commercial use or redistribution. A research mirror is https://github.com/msudol/Web-Application-Attack-Datasets; verify provenance and terms for your intended use. Keep the original files and normalized output private: the dataset contains request values, including credentials, even if generated.

```sh
python evaluation/import_csic.py --normal /path/to/normalTrafficTest.txt --anomalous /path/to/anomalousTrafficTest.txt --out evaluation/private/csic.jsonl
python evaluation/benchmark_csic.py --dataset evaluation/private/csic.jsonl --model ml-service/models/baseline.pkl --threshold 0.30 --out evaluation/private/csic-report.json
```

Both commands refuse to overwrite output. The importer validates request and header shapes, writes a source/output SHA-256 manifest, and fails on malformed records. Confirm source counts and inspect rejected files before relying on a run. Normal/anomalous are the source labels: anomalies include requests without malicious intent. Thus the anomaly flag rate is not attack recall, and the normal flag rate is not a real-world false-positive guarantee. The old, generated, single-application data are not representative of current website and API traffic. Confidence intervals quantify sampling uncertainty under their assumptions, not dataset bias.

The benchmark evaluates normalized requests directly, while the gateway applies request limits and only inspects supported text content types; live results may differ. Legacy and version 2 models use their own feature schemas. The sweep is descriptive; do not use this held-out dataset to choose a threshold. Outputs include hashes and dependency versions; inspect them before comparison.

## CRS suite

The suite uses eight selected tests from OWASP CRS at commit `b8531dd5b73cff9adf30bc3f05cc393c25cbd3f2`. CRS is Apache-2.0 licensed; its license and notices are in the upstream repository. The suite reads upstream test files rather than redistributing them.

```sh
git clone https://github.com/coreruleset/coreruleset.git /path/to/coreruleset
git -C /path/to/coreruleset checkout b8531dd5b73cff9adf30bc3f05cc393c25cbd3f2
python evaluation/crs_suite.py --crs /path/to/coreruleset --out evaluation/private/crs-report.json --baseline evaluation/crs-baseline.json
```

The checkout must be clean. The baseline captures observed behavior of the specific supplied model at threshold 0.30, including known misses; it is not a desired-security specification. A changed model or prediction fails the comparison for review, not because the old prediction was necessarily correct. Inspect the emitted report before deliberately updating the snapshot. The suite directly evaluates model inputs; gateway tests exercise forwarding and request conversion separately.

## Gateway checks

```sh
cd gateway
npm ci
npm run build
npm test
```

Observation mode logs would-block decisions and classifier failures without raw request paths or bodies. Alerts are log events; configure an external log monitor to notify operators. The gateway continues on failure or timeout in observation mode, but returns 503 in enforce mode. The deployment remains a demo and must not host unknown users until build and runtime isolation are redesigned.

For the separate website-capture and synthetic WAF-Bench workflow, including provenance, licenses, privacy precautions and limitations, see [website and API-like evaluation](../docs/website-api-evaluation.md).

The subsequent paired website and independent synthetic attack comparison is documented in [independent attack evaluation](../docs/independent-attack-evaluation.md). It did not justify candidate promotion.

The later offline decision-score investigation and fresh parameter/website comparison are in [probability-mass evaluation](../docs/probability-mass-evaluation.md). Its development-selected threshold must not be treated as a production operating point.
