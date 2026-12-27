from functools import lru_cache
from hashlib import sha256
from ipaddress import ip_address
from urllib.parse import urlsplit

import idna
import tldextract


_suffix = tldextract.TLDExtract(
    suffix_list_urls=(), cache_dir=None, include_psl_private_domains=True
)


def fingerprint(value: str) -> str:
    return sha256(value.encode("utf-8")).hexdigest()


@lru_cache(maxsize=100_000)
def ascii_hostname(host: str) -> str:
    host = host.rstrip(".").lower()
    try:
        return ip_address(host).compressed
    except ValueError:
        try:
            return idna.encode(host, uts46=True).decode("ascii")
        except idna.IDNAError:
            return host


@lru_cache(maxsize=100_000)
def domain_group(host: str) -> str:
    parts = _suffix(host)
    return parts.top_domain_under_public_suffix or host


def audit_keys(url: str) -> tuple[str, str] | None:
    """Return a conservative duplicate key and a domain group for offline auditing."""
    try:
        parsed = urlsplit(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            return None
        host = ascii_hostname(parsed.hostname)
        port = parsed.port
        userinfo, _, _ = parsed.netloc.rpartition("@")
        default_port = 443 if parsed.scheme == "https" else 80
        key = repr((
            parsed.scheme, userinfo, host, None if port == default_port else port,
            parsed.path or "/", parsed.query,
        ))
        return key, domain_group(host)
    except (UnicodeError, ValueError):
        return None
