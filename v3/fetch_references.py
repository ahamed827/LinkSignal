"""Collect legitimate linked URLs from known publisher-owned documentation."""

import csv
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urljoin, urlsplit
from urllib.request import HTTPRedirectHandler, Request, build_opener


OUTPUT = Path(__file__).parent / "data" / "publisher_references.csv"
PAGES = (
    "https://docs.python.org/3.13/library/urllib.parse.html",
    "https://docs.python.org/3.13/library/logging.html",
    "https://developer.mozilla.org/en-US/docs/Web/API/URL",
    "https://developer.mozilla.org/en-US/docs/Web/HTTP/Guides/Redirections",
    "https://www.mediawiki.org/wiki/Help:Links",
    "https://www.mediawiki.org/wiki/Help:CirrusSearch",
    "https://www.w3.org/TR/WCAG22/",
    "https://docs.github.com/en/search-github/getting-started-with-searching-on-github/understanding-the-search-syntax",
    "https://www.gov.uk/search/all?keywords=education",
    "https://www.gov.uk/search/all?keywords=tax",
    "https://www.rfc-editor.org/rfc/rfc3986",
)


class Links(HTMLParser):
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.hrefs = []

    def handle_starttag(self, tag, attrs):
        if tag == "a":
            self.hrefs.extend(value for name, value in attrs if name == "href" and value)


class PublisherRedirects(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        new = urlsplit(newurl)
        if new.scheme != "https" or new.hostname != urlsplit(req.full_url).hostname:
            raise ValueError("Publisher redirect would leave the approved HTTPS host")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def main():
    rows = {}
    opener = build_opener(PublisherRedirects())
    for page in PAGES:
        host = urlsplit(page).hostname
        request = Request(page, headers={
            "User-Agent": "URLClassifierResearch/3.0 (publisher documentation reference collection)",
        })
        try:
            with opener.open(request, timeout=18) as response:
                final_url = response.geturl()
                if urlsplit(final_url).hostname != host:
                    raise ValueError("Publisher unexpectedly redirected off the approved host")
                body = response.read(4_000_001)
            if len(body) > 4_000_000:
                raise ValueError("Publisher page exceeded the snapshot limit")
            parser = Links()
            parser.feed(body.decode("utf-8", errors="replace"))
        except (OSError, ValueError) as error:
            print(f"Skipped documentation source {host}: {error}", flush=True)
            continue
        for href in [final_url, *(urljoin(final_url, href) for href in parser.hrefs)]:
            try:
                parsed = urlsplit(href)
            except ValueError:
                continue
            if parsed.scheme == "https" and parsed.hostname == host and parsed.username is None:
                if parsed.path not in ("", "/") and (parsed.query or parsed.fragment):
                    rows.setdefault(href, final_url)
    if not rows:
        raise ValueError("No suitable publisher references were acquired")
    OUTPUT.parent.mkdir(parents=True, exist_ok=True)
    with OUTPUT.open("w", encoding="utf-8", newline="") as stream:
        writer = csv.writer(stream)
        writer.writerow(["url", "label", "publisher_page"])
        for url, page in sorted(rows.items()):
            writer.writerow([url, "legitimate", page])
    print(len(rows), "publisher references", sha256(OUTPUT.read_bytes()).hexdigest(), flush=True)


if __name__ == "__main__":
    main()
