
import pandas as pd
from urllib.parse import urlsplit


def extract_features(url):

    url_length = len(url)
    digit_count = sum(char.isdigit() for char in url)
    letter_count = sum(char.isalpha() for char in url)

    special_count = sum(
        not char.isalnum() for char in url
    )

    denominator = max(url_length, 1)

    return {
        "url_length": url_length,
        "digit_count": digit_count,
        "letter_count": letter_count,
        "has_https": int(url.lower().startswith("https://")),
        "dot_count": url.count("."),
        "hyphen_count": url.count("-"),
        "special_count": special_count,
        "digit_ratio": digit_count / denominator,
        "letter_ratio": letter_count / denominator,
        "special_ratio": special_count / denominator
    }


def extract_structure(url):

    try:
        parsed = urlsplit(
            url if "://" in url else "//" + url
        )

        hostname = parsed.hostname or ""
        path = parsed.path
        query = parsed.query
        fragment = parsed.fragment

    except ValueError:
        hostname = path = query = fragment = ""

    return {
        "domain_length": len(hostname),
        "path_length": len(path),
        "query_length": len(query),
        "has_query": int(bool(query)),
        "has_fragment": int(bool(fragment)),
        "missing_hostname": int(not hostname)
    }


def build_features(url):

    features = extract_features(url)
    features.update(extract_structure(url))

    return features


def normalize_url(url):

    parsed = urlsplit(url.strip())

    parsed = parsed._replace(
        path=parsed.path or "/"
    )

    return parsed.geturl()


def build_features_v2(url):

    return build_features(normalize_url(url))


def extract_numerical_features(urls):

    return pd.DataFrame(
        [build_features_v2(url) for url in urls]
    )


def is_valid_url(url: object) -> bool:
    from url_validation import validate_url

    return validate_url(url) is None
