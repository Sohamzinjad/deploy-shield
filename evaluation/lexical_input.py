"""Bounded request text for experimental offline lexical scoring."""
from additional_indicators import TEXT_TYPE, decode

MAX_URL_CHARS = 4096
MAX_BODY_BYTES = 4096


def request_text(method, url, headers, body):
    """Use only type/encoding header metadata; never return header values."""
    metadata = {str(k).lower(): v[:4096] for k, v in headers.items()
                if str(k).lower() in ('content-type', 'content-encoding') and isinstance(v, str)}
    kind = metadata.get('content-type', '').lower()
    encoding = metadata.get('content-encoding', 'identity').strip().lower()
    prefix = (body or '').encode('utf-8')[:MAX_BODY_BYTES]
    text = prefix.decode('utf-8', errors='replace')
    unlabeled = not kind and '\x00' not in text and text.encode('utf-8') == prefix
    if encoding != 'identity' or (not unlabeled and not TEXT_TYPE.match(kind)):
        text = ''
    return str(method or '').upper() + '\nURL:' + decode(str(url or '')[:MAX_URL_CHARS]) + '\nBODY:' + decode(text)
