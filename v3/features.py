"""URL canonicalization and URL-only features for V3."""

from collections import Counter
from dataclasses import dataclass
from ipaddress import ip_address
from math import log2, log1p
import re
from urllib.parse import urlsplit, urlunsplit

import idna
import numpy as np
import pandas as pd
from sklearn.base import BaseEstimator, TransformerMixin


ESCAPE = re.compile(r"%[0-9a-fA-F]{2}")
ENCODED_DELIMITER = re.compile(r"%(?:2F|5C|3A|3F|23|40|25)", re.IGNORECASE)
NESTED_HTTP = re.compile(r"https?(?::|%3A)(?:/|%2F){2}", re.IGNORECASE)


@dataclass(frozen=True)
class URLParts:
    scheme: str
    host: str
    authority: str
    port: int | None
    userinfo: str
    path: str
    query: str
    fragment: str
    host_is_ip: bool

    def canonical_url(self):
        return urlunsplit((self.scheme, self.authority, self.path, self.query, self.fragment))


def _escape_case(value):
    return ESCAPE.sub(lambda match: match.group().upper(), value)


def parse_url(url: str) -> URLParts:
    parsed = urlsplit(url)
    original_host = parsed.hostname.rstrip(".")
    try:
        address = ip_address(original_host)
    except ValueError:
        address = None
    if address is None:
        try:
            host = idna.encode(original_host, uts46=True).decode("ascii").rstrip(".")
        except idna.IDNAError:
            # Phase 2 validation accepts some names outside UTS #46.
            host = original_host.encode("idna").decode("ascii").lower()
    else:
        host = address.compressed
    authority = f"[{host}]" if ":" in host else host
    port = parsed.port
    if port == {"http": 80, "https": 443}[parsed.scheme]:
        port = None
    if port is not None:
        authority = f"{authority}:{port}"
    userinfo, separator, _ = parsed.netloc.rpartition("@")
    userinfo = _escape_case(userinfo)
    if separator:
        authority = f"{userinfo}@{authority}"
    return URLParts(
        parsed.scheme, host, authority, port, userinfo,
        _escape_case(parsed.path or "/"), _escape_case(parsed.query),
        _escape_case(parsed.fragment), address is not None,
    )


def normalize_url(url: str) -> str:
    return parse_url(url).canonical_url()


def _entropy(text):
    if not text:
        return 0.0
    size = len(text)
    return -sum((count / size) * log2(count / size) for count in Counter(text).values())


def _ratio_digits(text):
    return sum(char.isdigit() for char in text) / max(1, len(text))


def _lexical(parts):
    host, path, query = parts.host, parts.path, parts.query
    labels = host.split(".")
    route = parts.fragment if parts.fragment.startswith(("/", "!/")) else ""
    segments = path.strip("/").split("/") if path != "/" else []
    port = parts.port if parts.port is not None else 0
    return (
        parts.scheme == "https", parts.host_is_ip, parts.port is not None,
        bool(parts.userinfo) or "@" in parts.authority,
        log1p(port), any(label.startswith("xn--") for label in labels),
        log1p(len(host)), len(labels), len(labels[-1]), max(map(len, labels)),
        log1p(len(labels[0])), _ratio_digits(host), host.count("-"), _entropy(host),
        log1p(len(path)), len(segments), log1p(max(map(len, segments), default=0)),
        _ratio_digits(path), _entropy(path), path.count("-"), path.count("_"),
        path.count("."), path.count("@"), len(ESCAPE.findall(path)),
        len(ENCODED_DELIMITER.findall(path)), bool(NESTED_HTTP.search(path)),
        log1p(len(parts.userinfo)), _ratio_digits(parts.userinfo),
        min(query.count("&"), 12), min(len(ENCODED_DELIMITER.findall(query)), 8),
        bool(NESTED_HTTP.search(query)), bool(route), min(route.count("/"), 12),
        bool(NESTED_HTTP.search(route)),
    )


class LexicalFeatures(TransformerMixin, BaseEstimator):
    def fit(self, urls, y=None):
        return self

    def transform(self, urls):
        return np.asarray([_lexical(parse_url(url)) for url in urls], dtype=np.float32)


def character_input(url):
    parts = parse_url(url)
    # Preserve path character case while bounding variable-length inputs.
    return parts.host + " " + parts.path[:512]


def named_lexical(values):
    return pd.DataFrame(values, columns=[
        "https", "ip", "custom_port", "userinfo", "log_port", "idn",
        "log_host_length", "host_labels", "suffix_length", "max_host_label", "log_first_label",
        "host_digits", "host_hyphens", "host_entropy",
        "log_path_length", "path_depth", "log_max_segment", "path_digits", "path_entropy",
        "path_hyphens", "path_underscores", "path_dots", "path_at", "path_escapes",
        "path_encoded_delimiters", "path_nested_url", "log_userinfo_length", "userinfo_digits",
        "query_separators", "query_encoded_delimiters", "query_nested_url", "fragment_route",
        "route_depth", "route_nested_url",
    ])
