"""Canonical, bounded URL components and offline V4 feature transformers."""

from collections import Counter
from math import log1p
import re

import numpy as np
import pandas as pd
from scipy import sparse
from sklearn.base import BaseEstimator, TransformerMixin
from sklearn.feature_extraction import FeatureHasher
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.preprocessing import StandardScaler

from evaluation.url_keys import domain_group
from v3.features import ENCODED_DELIMITER, ESCAPE, NESTED_HTTP, _lexical, named_lexical, parse_url


KEY_TOKEN = re.compile(r"[^a-z0-9_.-]+")
ALPHA = re.compile(r"[A-Za-z]+")
ALNUM = re.compile(r"[A-Za-z0-9]+")
PATH_PART = re.compile(r"[^/]+")
QUERY_LIMIT = 4096
PARAMETER_LIMIT = 32
BASE_LEXICAL = 34
EXTRA_NAMES = (
    "host_has_tenant", "log_tenant_length", "log_registered_length", "path_tail_escaped",
    "query_present", "log_query_length_capped", "query_pairs", "query_key_duplicates",
    "query_empty_values", "query_nested_targets", "query_value_encodings",
    "query_long_values", "route_segments", "route_encoded_delimiters",
    "route_has_query", "route_value_encodings",
)
LEXICAL_WIDTH = BASE_LEXICAL + len(EXTRA_NAMES)


def _parameters(query):
    fields = query[:QUERY_LIMIT].split("&", PARAMETER_LIMIT)[:PARAMETER_LIMIT] if query else []
    return [(field.partition("=")[0], field.partition("=")[2]) for field in fields if field]


def _value_kind(value):
    if not value:
        return "empty"
    if NESTED_HTTP.search(value):
        return "nested_url"
    if ESCAPE.search(value):
        return "escaped"
    if value.isascii() and value.isdecimal():
        return "number"
    if ALPHA.fullmatch(value):
        return "word"
    if ALNUM.fullmatch(value):
        return "alnum"
    return "other"


def _text_view(parts):
    path = parts.path
    if len(path) > 512:
        path = path[:384] + " " + path[-128:]
    return parts.host + " " + path


def _url_row(url):
    parts = parse_url(url)
    host = parts.host
    registration = domain_group(host)
    tenant = host[:-(len(registration) + 1)] if host.endswith("." + registration) else ""
    pairs = _parameters(parts.query)
    route = parts.fragment[:QUERY_LIMIT] if parts.fragment.startswith(("/", "!/")) else ""
    route_path, _, route_query = route.partition("?")
    route_pairs = _parameters(route_query)
    tokens = []
    for key, value in pairs:
        name = KEY_TOKEN.sub("_", key[:48].lower())
        kind = _value_kind(value)
        if name:
            tokens.append(f"query_key={name}")
        tokens.append(f"query_value_kind={kind}")
    segments = PATH_PART.findall(route_path)[:12]
    for segment in segments:
        # Fragment values stay local. The branch uses coarse shapes only.
        tokens.append(f"route_segment_shape={_value_kind(segment)}")
    for _, value in route_pairs:
        tokens.append(f"route_value_shape={_value_kind(value)}")

    kinds = Counter(_value_kind(value) for _, value in pairs)
    extras = (
        bool(tenant), log1p(len(tenant)), log1p(len(registration)),
        bool(ESCAPE.search(parts.path.rsplit("/", 1)[-1])),
        bool(parts.query), log1p(min(len(parts.query), 192)), len(pairs),
        len(pairs) - len({key.lower() for key, _ in pairs}),
        kinds["empty"], kinds["nested_url"], kinds["escaped"],
        min(sum(len(value) >= 80 for _, value in pairs), 8),
        len(segments), min(len(ENCODED_DELIMITER.findall(route_path)), 8),
        bool(route_query),
        min(sum(bool(ESCAPE.search(value)) for _, value in route_pairs), 8),
    )
    return _lexical(parts) + extras, _text_view(parts), tokens


def lexical_table(values):
    names = list(named_lexical(np.empty((0, BASE_LEXICAL))).columns) + list(EXTRA_NAMES)
    return pd.DataFrame(values, columns=names)


class LexicalFeatures(TransformerMixin, BaseEstimator):
    def fit(self, urls, y=None):
        return self

    def transform(self, urls):
        values = np.asarray([_url_row(url)[0] for url in urls], dtype=np.float32)
        return lexical_table(values.reshape(-1, LEXICAL_WIDTH))


class HybridFeatures(TransformerMixin, BaseEstimator):
    """Scaled lexical, host/path character, and bounded query/route token features."""

    def __init__(self, max_features=45_000, token_width=4_096):
        self.max_features = max_features
        self.token_width = token_width

    def _assemble(self, urls, *, fit):
        values, strings, tokens = zip(*map(_url_row, urls), strict=True)
        dense = np.asarray(values, dtype=np.float32)
        if fit:
            self.scaler_ = StandardScaler().fit(dense)
            self.characters_ = TfidfVectorizer(
                analyzer="char", ngram_range=(3, 4), max_features=self.max_features,
                min_df=4, lowercase=False, dtype=np.float32, sublinear_tf=True,
            )
            char = self.characters_.fit_transform(strings)
            self.hasher_ = FeatureHasher(
                n_features=self.token_width, input_type="string", alternate_sign=False, dtype=np.float32,
            )
            self.character_width_ = char.shape[1]
        else:
            char = self.characters_.transform(strings)
        typed = self.hasher_.transform(tokens)
        # Log scaling keeps repeated keys and long routes from dominating a row.
        typed.data = np.log1p(typed.data) * np.float32(0.5)
        return sparse.hstack((self.scaler_.transform(dense), char, typed), format="csr")

    def fit(self, urls, y=None):
        self._assemble(urls, fit=True)
        return self

    def fit_transform(self, urls, y=None, **fit_params):
        return self._assemble(urls, fit=True)

    def transform(self, urls):
        return self._assemble(urls, fit=False)


class ProtocolPenalty(TransformerMixin, BaseEstimator):
    """Scale the scheme coordinate so L2 penalizes protocol dependence more heavily."""

    def __init__(self, factor=1.0):
        self.factor = factor

    def fit(self, features, y=None):
        return self

    def transform(self, features):
        if self.factor == 1.0:
            return features
        scaled = features.copy()
        scaled.data[scaled.indices == 0] *= self.factor
        return scaled
