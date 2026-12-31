"""Bounded, experimental indicators for offline paired scoring only."""
import re
from additional_indicators import MAX_URL_CHARS, MAX_BODY_BYTES, TEXT_TYPE, decode

LDAP = re.compile(r'\buserpassword\s*:\s*\d+(?:\.\d+){2,}\s*:=', re.I)
WINDOWS_SHARE = re.compile(r'\\\\[^\\\s]{1,128}\\[a-z]\$\\', re.I)
SHELL_MATH = re.compile(r'\|\s*set\s+/a\s+\d+\s*\*\s*\d+', re.I)
EXTERNAL_DOCTYPE = re.compile(r'<!doctype\s+[\w.-]+\s+system\s+["\'](?:https?://|//|file:)', re.I)


def indicators(url, headers, body):
    """Return only signals; restrict body inspection to gateway-supported text."""
    headers = {str(k).lower(): v[:4096] for k, v in headers.items()
               if str(k).lower() in ('content-type', 'content-encoding') and isinstance(v, str)}
    encoding = headers.get('content-encoding', 'identity').strip().lower()
    content_type = headers.get('content-type', '').lower()
    prefix = (body or '').encode('utf-8')[:MAX_BODY_BYTES]
    text = prefix.decode('utf-8', errors='replace')
    unlabeled = not content_type and '\x00' not in text and text.encode('utf-8') == prefix
    if encoding != 'identity' or (not unlabeled and not TEXT_TYPE.match(content_type)):
        text = ''
    combined = decode(str(url or '')[:MAX_URL_CHARS]) + '\n' + decode(text)
    return {'ldap': bool(LDAP.search(combined)), 'windows_share': bool(WINDOWS_SHARE.search(combined)),
            'shell_math': bool(SHELL_MATH.search(combined)), 'external_doctype': bool(EXTERNAL_DOCTYPE.search(combined))}
