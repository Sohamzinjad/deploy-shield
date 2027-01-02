"""Bounded SQL probe indicators for offline paired experiments only."""
import re
from urllib.parse import parse_qsl, urlsplit
from additional_indicators import MAX_BODY_BYTES, MAX_URL_CHARS, TEXT_TYPE, decode

ORDER_PROBE = re.compile(r'''['"]\s*order\s+by\s+\d{1,9}\s*(?:--|\#|/\*)''', re.I)
QUOTED_NUMERIC = re.compile(r'''['"]\s+or\s+(\d{1,12})\s*=\s*\1\s*['"]''', re.I)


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
    # A plus sign encodes a space in query/form values, but not in paths or JSON.
    try:
        params = parse_qsl(urlsplit(bounded_url).query, keep_blank_values=True, max_num_fields=256)
        if content_type.startswith('application/x-www-form-urlencoded'):
            params += parse_qsl(text, keep_blank_values=True, max_num_fields=256)
        combined += '\n' + '\n'.join(decode(value) for _, value in params)
    except ValueError:
        pass
    return {'order_probe': bool(ORDER_PROBE.search(combined)), 'quoted_numeric': bool(QUOTED_NUMERIC.search(combined))}
