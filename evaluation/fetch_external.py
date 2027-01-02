"""Fetch pinned external evaluation-only website and synthetic WAF data."""
import argparse
import hashlib
import json
import os
from pathlib import Path

import requests
from remotezip import RemoteZip

ZIP_URL = 'https://downloads.openappsec.io/waf-comparison-project/legitimate.zip'
ZIP_ETAG = '7f7b53e6e8d780e4d390c8070bffce88-71'
WEBSITE_SETS = {
    'initial-test': ('apple', 'amazon', 'bbcnews', 'canva', 'booking', 'atlassian_ni'),
    'development': ('allrecipes', 'adidas', 'agoda', 'airbnb'),
    'final-test': ('asos', 'alibaba_hl', 'amazonfresh', 'beautylish', 'aliexpress_hl', 'americanas'),
    'fresh-test': ('all_jobs', 'aolsearch', 'bloomberg', 'burgeranch', 'carrefour', 'carolina_lemke'),
    'fresh-test-2': ('blueapron', 'buydig', 'bing', 'caviar', 'cafepress_ni', 'catch'),
    'fresh-test-3': ('4shared', 'ask', 'backcountry_ni', 'banggood', 'bathandbodyworks_ni', 'bilibili'),
    'fresh-test-4': ('aa_ni', 'abt_al', 'airfrance_ni', 'alm', 'aloyoga', 'b2wdigital'),
    'fresh-test-5': ('basecamp_al', 'bk_ni', 'bloomnation_al', 'boatpartssuperstore_al', 'brooklinen_mu', 'cheapoair_al'),
    'fresh-test-6': ('bergdorfgoodman_az', 'bollandbranch_mu', 'cheapoair', 'chrono24_ni', 'coolblue_ni', 'bigcommerce_hl'),
    'fresh-test-7': ('colourpop', 'coupang', 'coursera', 'crocs', 'dailymotion_al', 'daraz'),
    'fresh-test-8': ('davidjones', 'decathlon_hl', 'deliveroo_ni', 'dermstore', 'derspiegel', 'desertcar'),
    'fresh-test-9': ('desigual_hl', 'dietdoctor_mu', 'dogpile', 'dropbox_al', 'duckduckgo', 'duckyou'),
    'fresh-test-10': ('ebay', 'ecosia', 'epicgamesstore', 'epicurious', 'etsy', 'euronews'),
    'fresh-test-11': ('elcorteingle_s', 'ellesse', 'el_tiempo', 'eluniversal', 'expedia', 'extrastores'),
    'fresh-test-20': ('jamieoliver', 'jbhifi', 'jcrewfactory_az', 'jd', 'jennycraig_ni', 'justeat'),
    'fresh-test-19': ('icloud_al', 'iconmeals', 'iherb_mu', 'ikea', 'instacart_az', 'ionos_hl'),
    'fresh-test-18': ('hopper', 'hostelworld', 'hot-cinema', 'houzz_mu', 'huffpost', 'hungryroot'),
    'fresh-test-17': ('homedepot', 'hopper_al', 'hostelworld_al', 'hostgator_hl', 'hotels_al', 'hotwire_al'),
    'fresh-test-16': ('haaretz', 'harrods_az', 'h_m', 'hollandandbarrett_mu', 'hollandia', 'home_center'),
    'fresh-test-15': ('groceries_ni', 'grocerygateway', 'groupon', 'grubhub_ni', 'guess', 'guitarcenter_al'),
    'fresh-test-14': ('glossier', 'gmarket_hl', 'godaddy_hl', 'gog_al', 'googleflights', 'grailed_az'),
    'fresh-test-13': ('gamestop', 'gap_hl', 'gardengoodsdirect_mu', 'gardenoflife_mu', 'gearbest_ni', 'ghost'),
    'fresh-test-12': ('falabella', 'farfetch_az', 'farmgirlflowers_al', 'figma', 'fishpond', 'flannels_az'),
}
WAF_REVISION = '674f8bdcfc2d177beaf323cb80d3d889baaff063'
WAF_URL = f'https://huggingface.co/datasets/netgoat-ai/WAF-Bench/resolve/{WAF_REVISION}/test.jsonl'


def save_private(path, data):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, 'wb') as f:
        f.write(data)
    return {'name': path.name, 'bytes': len(data), 'sha256': hashlib.sha256(data).hexdigest()}


def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument('--out-dir', type=Path, required=True)
    p.add_argument('--website-set', choices=WEBSITE_SETS, default='initial-test')
    args = p.parse_args()
    args.out_dir.mkdir(mode=0o700, parents=True, exist_ok=False)
    head = requests.head(ZIP_URL, timeout=30)
    head.raise_for_status()
    if head.headers.get('ETag', '').strip('"') != ZIP_ETAG:
        raise ValueError('Website archive changed; review provenance before evaluating')
    files = []
    with RemoteZip(ZIP_URL, timeout=60) as archive:
        for site in WEBSITE_SETS[args.website_set]:
            member = f'Legitimate/browsing_2024_{site}.json'
            info = archive.getinfo(member)
            if info.file_size > 25_000_000:
                raise ValueError(f'Unexpectedly large archive member: {site}')
            files.append(save_private(args.out_dir / f'{site}.json', archive.read(member)))
    if args.website_set == 'initial-test':
        waf = requests.get(WAF_URL, timeout=30)
        waf.raise_for_status()
        files.append(save_private(args.out_dir / 'waf-bench.jsonl', waf.content))
    manifest = {'website_source': ZIP_URL, 'website_etag': ZIP_ETAG,
                'website_set': args.website_set,
                'website_license': 'Apache-2.0, as stated by source repository',
                'waf_source': WAF_URL, 'waf_revision': WAF_REVISION,
                'waf_license': 'CC-BY-4.0, as stated by dataset card', 'files': files}
    save_private(args.out_dir / 'manifest.json', (json.dumps(manifest, indent=2) + '\n').encode())
    print(json.dumps(manifest, indent=2))


if __name__ == '__main__': main()
