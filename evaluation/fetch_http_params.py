"""Fetch a pinned parameter-value dataset for external evaluation only."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import requests

REVISION = '926670a710283f87c05b554680facf3f9530548c'
URL = f'https://raw.githubusercontent.com/Morzeux/HttpParamsDataset/{REVISION}/payload_test.csv'
EXPECTED_SHA256 = 'd8015e256ce4499c8ac7a8be8dd25de6487cf018601edf1a03a408a2c8f0e39d'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    response = requests.get(URL, timeout=60, stream=True)
    response.raise_for_status()
    chunks, size = [], 0
    for chunk in response.iter_content(65536):
        size += len(chunk)
        if size > 10_000_000: raise ValueError('Unexpectedly large source file')
        chunks.append(chunk)
    data = b''.join(chunks)
    if hashlib.sha256(data).hexdigest() != EXPECTED_SHA256:
        raise ValueError('Unexpected source checksum')
    fd = os.open(args.out_dir / 'source.csv', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f: f.write(data)
    manifest = {'source': URL, 'revision': REVISION, 'sha256': hashlib.sha256(data).hexdigest(),
                'license': 'MIT, as stated by source repository; check constituent source terms',
                'note': 'Parameter values, not complete HTTP requests; potential public-source overlap'}
    fd = os.open(args.out_dir / 'source-manifest.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
