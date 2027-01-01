"""Bounded structural signals for offline paired experiments only."""
import base64
import binascii
from itertools import islice
import re
from additional_indicators import MAX_URL_CHARS, MAX_BODY_BYTES, TEXT_TYPE, decode

EVENT_CALL = re.compile(r'<[a-z][\w:-]{0,32}\b[^>]{0,1024}\bon[a-z]{3,24}\s*=\s*["\']?\s*(?:alert|prompt|confirm)\s*\(\s*(?:document\s*\.\s*(?:cookie|domain|location)\b|string\s*\.\s*fromcharcode\s*\()', re.I)
SCRIPT_CHARCODE = re.compile(r'<script\b[^>]{0,256}>[^<]{0,1024}\bstring\s*\.\s*fromcharcode\s*\(', re.I)
JS_CALL = re.compile(r'javascript\s*:\s*[\s\x00]*\s*(?:alert|prompt|confirm)\s*\(', re.I)
COMMAND_SUBSTITUTION = re.compile(r'(?:\$\(|`)\s*(?:eval\s*\(\s*)?`?\s*(?:whoami|id)\b[^`\r\n]{0,512}(?:`|\))', re.I)
DATA_HTML = re.compile(r'data:text/html;base64,([a-z0-9+/=]{8,2048})', re.I)
DATA_JS = re.compile(r'data:(?:text|application)/javascript;base64,([a-z0-9+/=]{8,2048})', re.I)
DECODED_SCRIPT = re.compile(r'<script\b[^>]{0,256}>[^<]{0,1024}\b(?:alert|prompt|confirm)\s*\(', re.I)
DECODED_CALL = re.compile(r'\b(?:alert|prompt|confirm)\s*\(', re.I)


def indicators(url, headers, body):
    """Return booleans only; no credential-bearing headers or raw text are retained."""
    metadata = {str(k).lower(): v[:4096] for k, v in headers.items()
                if str(k).lower() in ('content-type', 'content-encoding') and isinstance(v, str)}
    encoding = metadata.get('content-encoding', 'identity').strip().lower()
    content_type = metadata.get('content-type', '').lower()
    prefix = (body or '').encode('utf-8')[:MAX_BODY_BYTES]
    text = prefix.decode('utf-8', errors='replace')
    unlabeled = not content_type and '\x00' not in text and text.encode('utf-8') == prefix
    if encoding != 'identity' or (not unlabeled and not TEXT_TYPE.match(content_type)):
        text = ''
    combined = decode(str(url or '')[:MAX_URL_CHARS]) + '\n' + decode(text)
    embedded = False
    for match in islice(DATA_HTML.finditer(combined), 8):
        try:
            decoded = base64.b64decode(match.group(1), validate=True).decode('utf-8', errors='strict')
            if DECODED_SCRIPT.search(decoded):
                embedded = True
                break
        except (ValueError, UnicodeError, binascii.Error):
            continue
    if not embedded:
        for match in islice(DATA_JS.finditer(combined), 8):
            try:
                decoded = base64.b64decode(match.group(1), validate=True).decode('utf-8', errors='strict')
                if DECODED_CALL.search(decoded):
                    embedded = True
                    break
            except (ValueError, UnicodeError, binascii.Error):
                continue
    return {'event_call': bool(EVENT_CALL.search(combined)), 'script_charcode': bool(SCRIPT_CHARCODE.search(combined)),
            'javascript_call': bool(JS_CALL.search(combined)), 'command_substitution': bool(COMMAND_SUBSTITUTION.search(combined)),
            'embedded_script': embedded}
