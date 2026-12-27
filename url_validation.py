import re
from ipaddress import IPv4Address, IPv6Address
from urllib.parse import urlsplit


_INVALID_CHARACTERS = re.compile(r'[\s\x00-\x1f\x7f-\x9f\ud800-\udfff<>"{}|^\x60\\]')
_INVALID_PERCENT_ESCAPE = re.compile(r"%(?![0-9a-fA-F]{2})")
_HOST_LABEL = re.compile(r"[a-zA-Z0-9](?:[a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?")
_PORT_ERROR = "URL port must be an integer from 1 to 65535."


def _valid_hostname(hostname: str, authority: str) -> bool:
    try:
        if authority.startswith("["):
            if not re.fullmatch(r"\[[^\[\]]+\](?::[0-9]+)?", authority):
                return False
            IPv6Address(hostname)
            return True

        ascii_hostname = hostname.encode("idna").decode("ascii").removesuffix(".")
        if ascii_hostname.replace(".", "").isdigit():
            IPv4Address(ascii_hostname)
            return True

        return len(ascii_hostname) <= 253 and all(
            _HOST_LABEL.fullmatch(label) for label in ascii_hostname.split(".")
        )
    except ValueError:
        return False


def validate_url(url: object) -> str | None:
    """Return the first validation error, or None for an acceptable URL."""
    if not isinstance(url, str):
        return "URL must be a string."
    if not url.strip():
        return "URL must not be empty."
    if _INVALID_CHARACTERS.search(url):
        return "URL contains whitespace or an invalid character."
    if _INVALID_PERCENT_ESCAPE.search(url):
        return "URL contains an invalid percent escape."

    try:
        parsed = urlsplit(url)
    except ValueError:
        return "URL is malformed."

    if not parsed.scheme:
        return "URL must include an http:// or https:// scheme."
    if parsed.scheme not in ("http", "https"):
        return "URL protocol must be HTTP or HTTPS."
    hostname = parsed.hostname
    if not hostname:
        return "URL must include a hostname."
    if parsed.netloc.count("@") > 1:
        return "URL contains malformed user information."

    authority = parsed.netloc.rsplit("@", 1)[-1]
    try:
        port = parsed.port
    except ValueError:
        return _PORT_ERROR
    if port == 0 or authority.endswith(":"):
        return _PORT_ERROR
    if not _valid_hostname(hostname, authority):
        return "URL contains an invalid hostname."
    return None
