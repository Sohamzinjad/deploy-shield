import re
import math
import json
import hashlib
from pathlib import Path
from typing import Dict, Any, Union, List
from urllib.parse import unquote, urlparse

SPECIAL_CHARS = ["'", '"', '<', '>', ';', '--', '|', '&', '$', '%', '`']

SQLI_PATTERNS = [
    r'union\s+select',
    r"or\s+['\"]?[a-zA-Z0-9]+['\"]?\s*=\s*['\"]?[a-zA-Z0-9]+",
    r'select\s+.*from',
    r'information_schema',
    r"'--",
    r'--',
    r'drop\s+table',
    r'order\s+by',
    r'group\s+by',
    r'having\s+',
    r'xp_cmdshell',
    r'exec\s*\(',
    r';\s*select',
    r'/\*.*?\*/',           # comment obfuscation  /**/
    r'0x[0-9a-f]+',         # hex encoding
    r'char\s*\(',
    r'convert\s*\(',
    r'sleep\s*\(',
    r'benchmark\s*\(',
]

XSS_PATTERNS = [
    r'<script[^>]*>',
    r'javascript\s*:',
    r'onerror\s*=',
    r'onload\s*=',
    r'document\.cookie',
    r'eval\s*\(',
    r'alert\s*\(',
    r'<iframe',
    r'<img[^>]+src\s*=',
    r'expression\s*\(',
    r'vbscript\s*:',
    r'data\s*:\s*text/html',
]

CMD_PATTERNS = [
    r';\s*(/bin/)?(cat|rm|ls|id|uname|whoami|wget|curl|python|perl|bash|sh)\b',
    r'\|\s*(/bin/)?(cat|rm|ls|id|uname|whoami|wget|curl|python|perl|bash|sh)\b',
    r'cat\s+/etc',
    r'/etc/(passwd|shadow|hosts|environ)',
    r'/proc/self',
    r'`',
    r'\$\(',
    r'wget\s+',
    r'curl\s+',
    r'whoami\b',
    r'nc\s+-',              # netcat reverse shell
    r'python[0-9]?\s+-c',
    r'perl\s+-e',
]
V2_CMD_PATTERNS = [r'\bpowershell(?:\.exe)?\b', r'\binvoke-webrequest\b', r'\binvoke-expression\b']
V2_XSS_PATTERNS = [r'<[a-z_][\w.-]*:script\b[^>]*>']


_METHOD_LIST = ['get', 'post', 'put', 'delete', 'patch', 'head', 'options']
INSPECTED_HEADERS = ('user-agent', 'content-type', 'accept')
MAX_HEADER_VALUE_LENGTH = 4096
MAX_FEATURE_BODY_BYTES = 65536


def _iterative_unquote(s: str, max_passes: int = 3) -> str:
    """Decode percent-encoding iteratively until stable (cap at max_passes)."""
    for _ in range(max_passes):
        decoded = unquote(s)
        if decoded == s:
            break
        s = decoded
    return s


def _shannon_entropy(s: str) -> float:
    """Shannon entropy of a string (bits per character)."""
    if not s:
        return 0.0
    freq: Dict[str, int] = {}
    for c in s:
        freq[c] = freq.get(c, 0) + 1
    n = len(s)
    return -sum((count / n) * math.log2(count / n) for count in freq.values())


def _method_onehot(method: str) -> Dict[str, float]:
    m = (method or 'get').lower()
    return {f'method_{mv}': float(m == mv) for mv in _METHOD_LIST}


def parse_header_count(headers: Union[str, dict, None]) -> int:
    if not headers:
        return 0
    if isinstance(headers, dict):
        return len(headers)
    if isinstance(headers, str):
        try:
            parsed = json.loads(headers)
            if isinstance(parsed, dict):
                return len(parsed)
        except Exception:
            pass
        return headers.count(':') or 1
    return 0


def extract_features_dict(method: str, url: str, headers: Union[str, dict, None], body: str) -> Dict[str, Any]:
    url_str = _iterative_unquote(url or '')
    body_str = _iterative_unquote(body or '')
    combined_str = (url_str + ' ' + body_str).lower()

    # 1. Length features
    url_length = len(url_str)
    body_length = len(body_str)

    # 2. Path features
    try:
        parsed = urlparse(url_str)
        path_segments = [s for s in parsed.path.split('/') if s]
        path_segment_count = len(path_segments)
        query_str = parsed.query
    except Exception:
        path_segment_count = 0
        query_str = ''

    # 3. Ratio / entropy features (scale-invariant)
    total_len = len(combined_str) or 1
    non_alnum_count = sum(1 for c in combined_str if not c.isalnum() and c != ' ')
    non_alnum_ratio = non_alnum_count / total_len
    entropy_query = _shannon_entropy(query_str)
    encoded_sequence_count = len(re.findall(r'%[0-9a-fA-F]{2}', (url or '') + (body or '')))

    # 4. Special character count
    special_char_count = sum(combined_str.count(char) for char in SPECIAL_CHARS)

    # 5. Pattern matching
    sqli_pattern_count = sum(len(re.findall(pat, combined_str)) for pat in SQLI_PATTERNS)
    xss_pattern_count = sum(len(re.findall(pat, combined_str)) for pat in XSS_PATTERNS)
    cmd_pattern_count = sum(len(re.findall(pat, combined_str)) for pat in CMD_PATTERNS)

    # 6. Header count
    header_count = parse_header_count(headers)

    # 7. Method one-hot
    method_onehot = _method_onehot(method)

    feat: Dict[str, Any] = {
        'url_length': url_length,
        'body_length': body_length,
        'path_segment_count': path_segment_count,
        'non_alnum_ratio': non_alnum_ratio,
        'entropy_query': entropy_query,
        'encoded_sequence_count': encoded_sequence_count,
        'special_char_count': special_char_count,
        'sqli_pattern_count': sqli_pattern_count,
        'xss_pattern_count': xss_pattern_count,
        'cmd_pattern_count': cmd_pattern_count,
        'header_count': header_count,
    }
    feat.update(method_onehot)
    try:
        parsed_headers = json.loads(headers) if isinstance(headers, str) else headers
    except (ValueError, TypeError):
        parsed_headers = {}
    if not isinstance(parsed_headers, dict):
        parsed_headers = {}
    # Only inspect an explicit non-credential allowlist; never expose header values in features.
    selected = {str(k).lower(): str(v)[:MAX_HEADER_VALUE_LENGTH] for k, v in parsed_headers.items()
                if str(k).lower() in INSPECTED_HEADERS and isinstance(v, str)}
    header_text = _iterative_unquote(' '.join(selected.values())).lower()
    feat.update({
        'header_sqli_pattern_count': sum(len(re.findall(p, header_text)) for p in SQLI_PATTERNS),
        'header_xss_pattern_count': sum(len(re.findall(p, header_text)) for p in XSS_PATTERNS + V2_XSS_PATTERNS),
        'header_cmd_pattern_count': sum(len(re.findall(p, header_text)) for p in CMD_PATTERNS + V2_CMD_PATTERNS),
        'cmd_powershell_pattern_count': sum(len(re.findall(p, combined_str)) for p in V2_CMD_PATTERNS),
    })
    return feat


FEATURE_COLUMNS = [
    'url_length',
    'body_length',
    'path_segment_count',
    'non_alnum_ratio',
    'entropy_query',
    'encoded_sequence_count',
    'special_char_count',
    'sqli_pattern_count',
    'xss_pattern_count',
    'cmd_pattern_count',
    'header_count',
    'method_get',
    'method_post',
    'method_put',
    'method_delete',
    'method_patch',
    'method_head',
    'method_options',
]

FEATURE_COLUMNS_V2 = FEATURE_COLUMNS + [
    'header_sqli_pattern_count', 'header_xss_pattern_count', 'header_cmd_pattern_count',
    'cmd_powershell_pattern_count',
]


def model_feature_columns(bundle):
    columns = bundle.get('feature_columns')
    if columns not in (FEATURE_COLUMNS, FEATURE_COLUMNS_V2):
        raise ValueError('Unsupported model feature schema')
    if columns == FEATURE_COLUMNS_V2 and bundle.get('feature_code_sha256') != hashlib.sha256(Path(__file__).read_bytes()).hexdigest():
        raise ValueError('Model was trained with a different feature extractor')
    return columns


def extract_for_columns(method, url, headers, body, columns):
    if columns == FEATURE_COLUMNS_V2:
        try:
            headers = json.loads(headers) if isinstance(headers, str) else headers
        except (ValueError, TypeError):
            headers = {}
        if not isinstance(headers, dict):
            headers = {}
        encoding = next((str(v).strip().lower() for k, v in headers.items() if str(k).lower() == 'content-encoding'), 'identity')
        headers = {str(k).lower(): v[:MAX_HEADER_VALUE_LENGTH] for k, v in headers.items()
                   if str(k).lower() in INSPECTED_HEADERS and isinstance(v, str)}
        content_type = headers.get('content-type', '').lower()
        body_prefix = (body or '').encode('utf-8')[:MAX_FEATURE_BODY_BYTES]
        body = body_prefix.decode('utf-8', errors='replace')
        unlabeled_text = not content_type and '\x00' not in body and body.encode('utf-8') == body_prefix
        if encoding != 'identity' or (not unlabeled_text and not re.match(r'^(application/(json|[\w.+-]+\+json|x-www-form-urlencoded)(?:\s*;|$)|text/)', content_type)):
            body = ''
    return extract_features_dict(method, url, headers, body)


def extract_feature_vector(method: str, url: str, headers: Union[str, dict, None], body: str) -> List[float]:
    feat = extract_features_dict(method, url, headers, body)
    return [float(feat[col]) for col in FEATURE_COLUMNS]
