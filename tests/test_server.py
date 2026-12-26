import http.client
import json
import threading
import unittest

from jwks_accept.negotiation import JWKS_MEDIA, JWK_SET_MEDIA
from jwks_accept.server import make_server


class ServerTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.server = make_server("127.0.0.1", 0)
        cls.port = cls.server.server_address[1]
        cls.thread = threading.Thread(target=cls.server.serve_forever, daemon=True)
        cls.thread.start()
        cls.base = f"http://127.0.0.1:{cls.port}"

    @classmethod
    def tearDownClass(cls):
        cls.server.shutdown()
        cls.server.server_close()
        cls.thread.join(timeout=5)

    def _get(self, path="/jwks.json", accept=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            headers = {"Accept": accept} if accept is not None else {}
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            raw = resp.read()
            return resp.status, json.loads(raw.decode()), {k.lower(): v for k, v in resp.getheaders()}
        finally:
            conn.close()

    def test_legacy_request_gets_classical_only(self):
        status, body, headers = self._get(accept="application/json")
        self.assertEqual(status, 200)
        self.assertEqual([k["kid"] for k in body["keys"]], ["classic-ed25519-1", "classic-p256-1"])
        self.assertEqual(headers["content-type"], JWK_SET_MEDIA)
        self.assertEqual(headers["vary"], "Accept")

    def test_draft_accept_gets_full_set(self):
        status, body, headers = self._get(accept=JWKS_MEDIA)
        self.assertEqual(status, 200)
        self.assertEqual([k["kid"] for k in body["keys"]], ["classic-ed25519-1", "classic-p256-1", "pqc-mldsa65-1"])
        self.assertEqual(headers["content-type"], JWKS_MEDIA)
        self.assertEqual(headers["vary"], "Accept")

    def test_parameter_accept_gets_full_set(self):
        status, body, headers = self._get(accept=f"{JWK_SET_MEDIA}; processing=per-key")
        self.assertEqual(status, 200)
        self.assertEqual(len(body["keys"]), 3)
        self.assertEqual(headers["content-type"], f"{JWK_SET_MEDIA}; processing=per-key")
        self.assertEqual(headers["vary"], "Accept")

    def test_wildcard_gets_classical_only(self):
        _, body, headers = self._get(accept="*/*")
        self.assertEqual(len(body["keys"]), 2)
        self.assertEqual(headers["vary"], "Accept")

    def test_healthz_and_not_found(self):
        status, body, _ = self._get("/healthz")
        self.assertEqual((status, body), (200, {"status": "ok"}))
        status, body, _ = self._get("/nope")
        self.assertEqual((status, body), (404, {"error": "not_found"}))

    def test_post_refused(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("POST", "/jwks.json", body=b"{}", headers={"Content-Type": "application/json"})
            resp = conn.getresponse()
            self.assertEqual(resp.status, 405)
            self.assertEqual(json.loads(resp.read().decode()), {"error": "method_not_allowed"})
            self.assertEqual(resp.getheader("Allow"), "GET, HEAD")
            self.assertEqual(resp.getheader("Vary"), "Accept")
        finally:
            conn.close()
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request("DELETE", "/jwks.json")
            resp = conn.getresponse()
            self.assertEqual(resp.status, 501)
            resp.read()
            self.assertEqual(resp.getheader("Vary"), "Accept")
        finally:
            conn.close()

    def test_repeated_accept_headers_are_combined(self):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.putrequest("GET", "/jwks.json")
            conn.putheader("Accept", "application/json")
            conn.putheader("Accept", JWKS_MEDIA)
            conn.endheaders()
            resp = conn.getresponse()
            body = json.loads(resp.read().decode())
            self.assertEqual(resp.status, 200)
            self.assertEqual(resp.getheader("Content-Type"), JWKS_MEDIA)
            self.assertEqual(len(body["keys"]), 3)
        finally:
            conn.close()

    def test_security_headers_present(self):
        _, _, headers = self._get("/healthz")
        self.assertEqual(headers.get("x-content-type-options"), "nosniff")


class DemoTest(unittest.TestCase):
    def test_demo_passes(self):
        from jwks_accept.demo import run
        self.assertEqual(run(), 0)


if __name__ == "__main__":
    unittest.main()
