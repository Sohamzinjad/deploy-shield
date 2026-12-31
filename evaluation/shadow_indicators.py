"""Experimental request indicators for offline evaluation; never an enforcement rule."""
import re
from urllib.parse import unquote

MAX_URL_CHARS = 8192
TRAVERSAL = re.compile(r'(?:\.\.[/\\]){2,}')
SPLIT_HEADER = re.compile(r'[\r\n]\s*(?:set-cookie|location|content-length)\s*:', re.IGNORECASE)


def indicators(url):
    """Return boolean signals only. Inspect a bounded URL, never headers or body."""
    text = str(url or '')[:MAX_URL_CHARS]
    for _ in range(3):
        decoded = unquote(text)
        if decoded == text:
            break
        text = decoded
    return {'traversal': bool(TRAVERSAL.search(text)), 'split_header': bool(SPLIT_HEADER.search(text))}
