"""Bounded Boolean SQL indicators for offline paired scoring only."""
import re
from additional_indicators import MAX_BODY_BYTES, MAX_URL_CHARS, TEXT_TYPE, decode

# A quoted input followed by OR and the same quoted literal on both sides.
QUOTED_TAUTOLOGY = re.compile(r'''['"]\s+or\s+(['"])([a-z0-9_]{1,64})\1\s*=\s*\1\2(?:\1|(?=[\s&#}]|$))''', re.I)


def indicators(url, headers, body):
    metadata = {str(k).lower(): v[:4096] for k, v in headers.items()
                if str(k).lower() in ('content-type', 'content-encoding') and isinstance(v, str)}
    prefix = (body or '').encode('utf-8')[:MAX_BODY_BYTES]
    text = prefix.decode('utf-8', errors='replace')
    content_type = metadata.get('content-type', '').lower()
    unlabeled = not content_type and '\x00' not in text and text.encode('utf-8') == prefix
    if metadata.get('content-encoding', 'identity').strip().lower() != 'identity' or (not unlabeled and not TEXT_TYPE.match(content_type)):
        text = ''
    combined = decode(str(url or '')[:MAX_URL_CHARS]) + '\n' + decode(text)
    return {'quoted_tautology': bool(QUOTED_TAUTOLOGY.search(combined))}
