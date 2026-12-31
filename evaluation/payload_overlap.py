"""Conservative exact payload-overlap checks; not a semantic similarity test."""
import hashlib
import json
from urllib.parse import parse_qsl, unquote_plus, urlsplit


def payload_key(value):
    text = str(value).strip().lower()
    for _ in range(3):
        decoded = unquote_plus(text)
        if decoded == text: break
        text = decoded
    return hashlib.sha256(text.encode('utf-8')).hexdigest() if text else None


def json_strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for v in value.values(): yield from json_strings(v)
    elif isinstance(value, list):
        for v in value: yield from json_strings(v)


def training_payload_keys(rows):
    keys = set()
    for row in rows.itertuples():
        values = []
        try:
            values.extend(v for _, v in parse_qsl(urlsplit(row.url).query, keep_blank_values=True))
        except ValueError:
            pass
        body = row.body or ''
        values.append(body)
        try:
            values.extend(json_strings(json.loads(body)))
        except (ValueError, TypeError):
            values.extend(v for _, v in parse_qsl(body, keep_blank_values=True))
        try:
            headers = json.loads(row.headers) if isinstance(row.headers, str) else row.headers
            if isinstance(headers, dict):
                values.extend(v for k, v in headers.items() if str(k).lower() == 'user-agent' and isinstance(v, str))
        except (ValueError, TypeError):
            pass
        keys.update(key for value in values if (key := payload_key(value)) is not None)
    return keys
