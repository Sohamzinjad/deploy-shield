"""Bounded SQL syntax signals for offline experiments only."""
import re
from additional_indicators import MAX_BODY_BYTES, MAX_URL_CHARS, TEXT_TYPE, decode

UNION_SELECT = re.compile(r'\bunion\s+(?:all\s+)?select\s+(?:\d+\s*,|null\s*,)', re.I)
SYSTEM_SELECT = re.compile(r'\bselect\b.{0,300}\bfrom\s+(?:information_schema\.|rdb\$|pg_catalog\.|sys\.)', re.I | re.S)
CONDITIONAL_DELAY = re.compile(r'\b(?:where|if|case)\b.{0,300}\b(?:sleep|pg_sleep|dbms_lock\s*\.\s*sleep)\s*\(\s*\d+', re.I | re.S)


def indicators(url, headers, body):
    """Inspect bounded eligible text and no sensitive headers; return booleans."""
    metadata = {str(k).lower(): v[:4096] for k, v in headers.items()
                if str(k).lower() in ('content-type', 'content-encoding') and isinstance(v, str)}
    prefix = (body or '').encode('utf-8')[:MAX_BODY_BYTES]
    text = prefix.decode('utf-8', errors='replace')
    content_type = metadata.get('content-type', '').lower()
    unlabeled = not content_type and '\x00' not in text and text.encode('utf-8') == prefix
    if metadata.get('content-encoding', 'identity').strip().lower() != 'identity' or (not unlabeled and not TEXT_TYPE.match(content_type)):
        text = ''
    combined = decode(str(url or '')[:MAX_URL_CHARS]) + '\n' + decode(text)
    return {'union_select': bool(UNION_SELECT.search(combined)),
            'system_select': bool(SYSTEM_SELECT.search(combined)),
            'conditional_delay': bool(CONDITIONAL_DELAY.search(combined))}
