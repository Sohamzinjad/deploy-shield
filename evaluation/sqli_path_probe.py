"""Offline signal for a quoted Boolean comparison in a URL path."""
import re
from urllib.parse import urlsplit
from additional_indicators import MAX_URL_CHARS, decode

# Require a parenthesized, repeated quoted literal after a closing parenthesis.
# This is only a lexical signal: benign discussions of SQL may also match.
PATTERN = re.compile(r'''\)\s+or\s+\(\s*(['"])([a-z0-9]{1,16})\1\s*=\s*\1\2(?:\1|(?=\s|$))''', re.I)


def indicators(url, headers, body):
    try:
        path = urlsplit(str(url or '')[:MAX_URL_CHARS]).path
    except ValueError:
        return {'quoted_path_boolean': False}
    return {'quoted_path_boolean': bool(PATTERN.search(decode(path)))}
