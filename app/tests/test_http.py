"""End-to-end HTTP tests using the genuine model and a loopback Uvicorn server."""

from http.client import HTTPConnection
import json
import socket
import sys
from threading import Thread
from time import monotonic, sleep
import unittest
from unittest.mock import patch

import uvicorn

from app.main import MAX_BODY_BYTES, app


def local_network_only(event, args):
    if event in {"socket.getaddrinfo", "socket.gethostbyname", "socket.gethostbyname_ex"}:
        host = args[0]
    elif event in {"socket.connect", "socket.sendto"}:
        address = args[1]
        host = address[0] if isinstance(address, tuple) else None
    else:
        return
    if host not in (None, "127.0.0.1", "::1", "localhost"):
        raise AssertionError("The local app must never resolve or connect to a URL destination.")


class AppHTTPTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        sys.addaudithook(local_network_only)
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        cls.port = listener.getsockname()[1]
        cls.server = uvicorn.Server(uvicorn.Config(app, log_level="critical", access_log=False))
        worker = Thread(target=cls.server.run, kwargs={"sockets": [listener]}, daemon=True)
        worker.start()

        def stop():
            cls.server.should_exit = True
            worker.join(timeout=10)
            listener.close()

        cls.addClassCleanup(stop)
        deadline = monotonic() + 20
        while not cls.server.started and worker.is_alive() and monotonic() < deadline:
            sleep(0.025)
        if not cls.server.started:
            raise RuntimeError("The local app failed to start.")

    def request(self, method, path, payload=None, *, body=None, chunked=False):
        headers = {}
        if payload is not None:
            body = json.dumps(payload).encode()
        if body is not None:
            headers["Content-Type"] = "application/json"
        conn = HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body, headers, encode_chunked=chunked)
            response = conn.getresponse()
            text = response.read().decode()
            if "application/json" in response.getheader("Content-Type", ""):
                text = json.loads(text)
            return response.status, dict(response.getheaders()), text
        finally:
            conn.close()

    def test_dashboard_assets_health_and_recorded_metrics(self):
        status, headers, page = self.request("GET", "/")
        self.assertEqual(status, 200)
        self.assertIn("Check a link for phishing.", page)
        self.assertIn("Predictions do not guarantee website safety.", page)
        self.assertIn("connect-src 'self'", headers["content-security-policy"])
        for asset in ("styles.css", "app.js"):
            status, _, content = self.request("GET", "/assets/" + asset)
            self.assertEqual(status, 200)
            self.assertTrue(content)

        status, headers, health = self.request("GET", "/api/health")
        self.assertEqual(status, 200)
        self.assertEqual(health, {"status": "ready", "model_version": "4.0"})
        self.assertEqual(headers["cache-control"], "no-store")
        _, _, model = self.request("GET", "/api/model")
        self.assertEqual(model["model_name"], "Weighted LightGBM")
        self.assertEqual(model["threshold"], 0.8510928626290349)
        self.assertEqual(model["metrics"]["sample_count"], 1352)
        self.assertAlmostEqual(model["metrics"]["false_positive_rate"], 23 / 265)

    def test_single_model_score_returns_both_kinds_of_label(self):
        cases = {"https://example.com/": "Likely legitimate", "http://192.0.2.25/": "Phishing"}
        for url, expected in cases.items():
            with self.subTest(url=url):
                status, _, prediction = self.request("POST", "/api/predict", {"url": url})
                self.assertEqual(status, 200)
                self.assertEqual(prediction["url"], url)
                self.assertEqual(prediction["model_version"], "4.0")
                self.assertEqual(prediction["predicted_label"], expected)
                self.assertEqual(prediction["validation_errors"], [])
                self.assertEqual(prediction["phishing_score"] >= 0.8510928626290349, expected == "Phishing")

    def test_invalid_single_and_malformed_json(self):
        status, _, prediction = self.request("POST", "/api/predict", {"url": "https://example.com:bad/"})
        self.assertEqual(status, 422)
        self.assertIsNone(prediction["phishing_score"])
        self.assertIn("port", prediction["validation_errors"][0])

        status, _, problem = self.request("POST", "/api/predict", body=b'{"url":')
        self.assertEqual(status, 422)
        self.assertIn("valid JSON", problem["detail"])
        status, _, problem = self.request("POST", "/api/predict", {"url": 42})
        self.assertEqual(status, 422)
        self.assertIn("string", problem["detail"])

    def test_mixed_batch_preserves_order_and_rejects_invalid_items(self):
        url = "https://example.com/"
        submitted = [url, None, "ftp://example.org/", url, "https://example.com/\ud800",
                     "https://example.com/" + "a" * 4100]
        status, _, batch = self.request("POST", "/api/predict/batch", {"urls": submitted})
        self.assertEqual(status, 200)
        self.assertEqual(batch["model_version"], "4.0")
        results = batch["results"]
        self.assertEqual(len(results), len(submitted))
        self.assertEqual(results[0], results[3])
        for index in (1, 2, 4, 5):
            self.assertIsNone(results[index]["phishing_score"])
            self.assertTrue(results[index]["validation_errors"])
        self.assertEqual(results[2]["url"], submitted[2])
        self.assertIsNone(results[4]["url"])

    def test_envelope_and_streaming_size_limits(self):
        for urls in ([], ["https://example.com/"] * 101):
            with self.subTest(count=len(urls)):
                status, _, problem = self.request("POST", "/api/predict/batch", {"urls": urls})
                self.assertEqual(status, 422)
                self.assertIn("100 entries", problem["detail"])

        status, _, problem = self.request(
            "POST", "/api/predict", body=b" " * (MAX_BODY_BYTES + 1),
        )
        self.assertEqual(status, 413)
        self.assertIn("too large", problem["detail"])
        status, _, problem = self.request(
            "POST", "/api/predict", body=(b" " * 100_000 for _ in range(21)), chunked=True,
        )
        self.assertEqual(status, 413)
        self.assertIn("too large", problem["detail"])

    def test_inference_failure_returns_a_generic_error(self):
        with patch.object(app.state.classifier.predictor, "predict_batch", side_effect=RuntimeError("private details")):
            status, _, problem = self.request("POST", "/api/predict", {"url": "https://example.com"})
        self.assertEqual(status, 500)
        self.assertEqual(problem, {"detail": "Analysis failed. Please try again."})


if __name__ == "__main__":
    unittest.main()
