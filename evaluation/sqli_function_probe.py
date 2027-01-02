"""Bounded SQL function-composition signal for offline experiments."""
import re
from urllib.parse import parse_qsl, urlsplit
from additional_indicators import MAX_BODY_BYTES, MAX_URL_CHARS, TEXT_TYPE, decode

BLOB_EXPRESSION = re.compile(r'\b(?:select|and|or)\b.{0,48}?\blike\s*\(\s*char\s*\([^)]{1,128}\)\s*,\s*upper\s*\(\s*hex\s*\(\s*randomblob\s*\(', re.I | re.S)
UNION_CHAR = re.compile(r"""['\"]\s*union\s+(?:all\s+)?select\s+char\s*\(""", re.I)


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
    fields = [decode(bounded_url), decode(text)]
    try:
        params = parse_qsl(urlsplit(bounded_url).query, keep_blank_values=True, max_num_fields=256)
        if content_type.startswith('application/x-www-form-urlencoded'):
            params += parse_qsl(text, keep_blank_values=True, max_num_fields=256)
        fields.extend(decode(value) for _, value in params)
    except ValueError:
        pass
    return {'blob_expression': any(BLOB_EXPRESSION.search(field) for field in fields),
            'union_char': any(UNION_CHAR.search(field) for field in fields)}
