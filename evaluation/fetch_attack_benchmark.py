"""Fetch a pinned synthetic HTTP dataset for independent scoring, not training."""
import argparse
import hashlib
import json
import os
from pathlib import Path
import requests

REVISION = '1b4d732b3c227fe2345240cbb7e6c30e936ed81b'
EXPECTED_SHA256 = '78a2aca0816824b42cfc1083d863427d10577087ac0283186c366cadbf1e6fcf'
URL = f'https://huggingface.co/datasets/notesbymuneeb/ai-waf-dataset/resolve/{REVISION}/data/train-00000-of-00001.parquet'


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out-dir', type=Path, required=True)
    args = p.parse_args()
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    response = requests.get(URL, timeout=60)
    response.raise_for_status()
    data = response.content
    if len(data) > 3_000_000 or hashlib.sha256(data).hexdigest() != EXPECTED_SHA256:
        raise ValueError('Unexpected attack benchmark size or checksum')
    fd = os.open(args.out_dir / 'source.parquet', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f: f.write(data)
    manifest = {'source': URL, 'revision': REVISION, 'sha256': EXPECTED_SHA256,
                'license': 'MIT, as stated by dataset card', 'note': 'Synthetic HTTP; held out from model selection'}
    fd = os.open(args.out_dir / 'source-manifest.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'w') as f: json.dump(manifest, f, indent=2)
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
