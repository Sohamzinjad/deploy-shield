"""Bounded experimental URL/body indicators for offline paired evaluation only."""
import re
from urllib.parse import unquote

MAX_URL_CHARS = 8192
MAX_BODY_BYTES = 65536
TEXT_TYPE = re.compile(r'^(application/(json|[\w.+-]+\+json|x-www-form-urlencoded)(?:\s*;|$)|text/)', re.I)
BODY_TRAVERSAL = re.compile(r'(?:\.\.[/\\]){2,}')
TEMPLATE_ARITHMETIC = re.compile(r'(?:\{\{|#\{)\s*\d+\s*\*\s*\d+\s*\}\}?')
ENTITY_SYSTEM = re.compile(r'<!entity\s+(?:%\s*)?[\w.-]+\s+(?:system|public)\s+["\']', re.I)


def decode(text):
    for _ in range(3):
        decoded = unquote(text)
        if decoded == text: break
        text = decoded
    return text


def indicators(url, headers, body):
    """Return booleans; inspect no header values except type/encoding metadata."""
    headers = {str(k).lower(): v[:4096] for k, v in headers.items()
               if str(k).lower() in ('content-type', 'content-encoding') and isinstance(v, str)}
    encoding = headers.get('content-encoding', 'identity').strip().lower()
    content_type = headers.get('content-type', '').lower()
    prefix = (body or '').encode('utf-8')[:MAX_BODY_BYTES]
    text = prefix.decode('utf-8', errors='replace')
    unlabeled = not content_type and '\x00' not in text and text.encode('utf-8') == prefix
    if encoding != 'identity' or (not unlabeled and not TEXT_TYPE.match(content_type)):
        text = ''
    decoded_body = decode(text)
    combined = decode(str(url or '')[:MAX_URL_CHARS]) + '\n' + decoded_body
    return {'body_traversal': bool(BODY_TRAVERSAL.search(decoded_body)),
            'template_arithmetic': bool(TEMPLATE_ARITHMETIC.search(combined)),
            'entity_system': bool(ENTITY_SYSTEM.search(combined))}
