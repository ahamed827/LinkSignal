import unittest

from phishing_features import is_valid_url
from url_validation import validate_url


class URLValidationTests(unittest.TestCase):
    def test_rejects_empty_and_non_string_inputs(self):
        for value in (None, 12, True, b"https://example.com", [], {}, "", " \t\n"):
            with self.subTest(value=value):
                error = validate_url(value)
                self.assertIn("empty" if isinstance(value, str) else "string", error)
                self.assertFalse(is_valid_url(value))

    def test_rejects_missing_or_unsupported_protocols(self):
        for url, message in (
            ("example.com", "scheme"),
            ("//example.com/", "scheme"),
            ("ftp://example.com/file", "HTTP or HTTPS"),
            ("file:///example.txt", "HTTP or HTTPS"),
        ):
            with self.subTest(url=url):
                self.assertIn(message, validate_url(url))

    def test_rejects_malformed_urls(self):
        for url in (
            "https:///path",
            "https://",
            "https://[::1",
            "https://[::1]tail/",
            "https://[::1]:443:80/",
            "https://[host]/",
            "https://2001:db8::1/",
            "https://999.0.2.1/",
            "https://a..example/",
            "https://-host.example/",
            "https://host_.example/",
            "https://%65xample.com/",
            "https://user@@example.com/",
            "https://example.com\\path",
            "https://example.com/bad%zz",
            "https://example.com/bad%",
            "https://example.com/\x00path",
            "https://example.com/\ud800",
            "https://exa mple.com/",
            "https://example.com/a b",
            "https://example.com/\tpath",
            " https://example.com/ ",
        ):
            with self.subTest(url=url):
                self.assertIsNotNone(validate_url(url))

    def test_rejects_invalid_ports(self):
        for suffix in (":abc", ":70000", ":65536", ":", ":-1", ":+80", ":0", ":８０"):
            for host in ("example.com", "[2001:db8::1]"):
                url = f"https://{host}{suffix}/"
                with self.subTest(url=url):
                    self.assertIn("port", validate_url(url))
                    self.assertFalse(is_valid_url(url))

    def test_accepts_supported_urls(self):
        for url in (
            "HTTPS://EXAMPLE.COM/Case",
            "http://localhost:1/",
            "https://example.com.:65535/",
            "https://example.com:00443/",
            "http://192.0.2.25/",
            "https://[2001:db8::1]/",
            "https://[2001:db8::1]:443/",
            "https://bücher.example/",
            "https://xn--bcher-kva.example/",
            "https://user:password@example.com/a%20b?search=a%26b#section",
        ):
            with self.subTest(url=url):
                self.assertIsNone(validate_url(url))
                self.assertTrue(is_valid_url(url))
