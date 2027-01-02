"""Bounded SQL control-flow and grouping signals for offline experiments."""
import re
from urllib.parse import parse_qsl, urlsplit
from additional_indicators import MAX_BODY_BYTES, MAX_URL_CHARS, TEXT_TYPE, decode

CONTROL_FLOW = re.compile(r'\bif\s*\(\s*(\d{1,12})\s*=\s*\1\s*\)\s*select\s+\d{1,12}\s+else\s+drop\s+function\s+[a-z_][a-z0-9_]{0,63}\b', re.I)
GROUP_HAVING = re.compile(r'''['"]\s*group\s+by\s+(?:[a-z_][a-z0-9_]{0,63}\.)?[a-z_][a-z0-9_]{0,63}\s+having\s*['"]?(\d{1,12})\s*=\s*\1\b''', re.I)


def indicators(url, headers, body):
    metadata = {str(k).lower(): v[:4096] for k, v in headers.items()
                if str(k).lower() in ('content-type', 'content-encoding') and isinstance(v, str)}
    prefix = (body or '').encode('utf-8')[:MAX_BODY_BYTES]
    text = prefix.decode('utf-8', errors='replace')
    content_type = metadata.get('content-type', '').lower()
    unlabeled = not content_type and '\x00' not in text and text.encode('utf-8') == prefix
    if metadata.get('content-encoding', 'identity').strip().lower() != 'identity' or (not unlabeled and not TEXT_TYPE.match(content_type)):
        text = ''
    bounded_url = str(url or '')[:MAX_URL_CHARS]
    combined = decode(bounded_url) + '\n' + decode(text)
    try:
        params = parse_qsl(urlsplit(bounded_url).query, keep_blank_values=True, max_num_fields=256)
        if content_type.startswith('application/x-www-form-urlencoded'):
            params += parse_qsl(text, keep_blank_values=True, max_num_fields=256)
        combined += '\n' + '\n'.join(decode(value) for _, value in params)
    except ValueError:
        pass
    return {'control_flow': bool(CONTROL_FLOW.search(combined)), 'group_having': bool(GROUP_HAVING.search(combined))}
