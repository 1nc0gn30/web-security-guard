"""Loopback + traversal + input guards for Web Security Guard Studio.

Live-server tests run on ephemeral ports (never :8125): Host allowlisting,
trusted-origin CORS echo, 1 MiB body caps, malformed-input 400s, static
traversal rejection, http(s)-only fetch targets, patch-dir guard, and
neutral security headers.
"""
import http.client
import json
import threading
import unittest
from http.server import ThreadingHTTPServer
from pathlib import Path

from web_security_guard import ui_server as US

GUARD_PORT = 18238
PUBLIC_DIR = Path("/home/zoth/NullAITech/web-security-guard/public")


class SilentHandler(US.SecurityStudioHandler):
    def log_message(self, *args):
        pass


def _raw(method, target, host="127.0.0.1", origin=None, body=None):
    conn = http.client.HTTPConnection("127.0.0.1", GUARD_PORT, timeout=10.0)
    hdrs = {"Host": host}
    if origin is not None:
        hdrs["Origin"] = origin
    data = None
    if body is not None:
        data = body if isinstance(body, bytes) else body.encode("utf-8")
        hdrs["Content-Type"] = "application/json"
        hdrs["Content-Length"] = str(len(data))
    try:
        conn.request(method, target, body=data, headers=hdrs)
        resp = conn.getresponse()
        payload = resp.read()
        headers = dict(resp.getheaders())
        status = resp.status
    except (BrokenPipeError, ConnectionResetError, http.client.HTTPException, OSError):
        status, payload, headers = "TRANSPORT-REFUSED", b"", {}
    conn.close()
    return status, headers, payload


class TestWebsecHelpers(unittest.TestCase):
    def test_trusted_hosts(self):
        self.assertTrue(US._is_trusted_host("127.0.0.1:18238"))
        self.assertTrue(US._is_trusted_host("localhost"))
        self.assertTrue(US._is_trusted_host("[::1]:18238"))
        self.assertFalse(US._is_trusted_host("evil.example"))
        self.assertFalse(US._is_trusted_host("8.8.8.8"))
        self.assertFalse(US._is_trusted_host(""))
        self.assertFalse(US._is_trusted_host(None))

    def test_safe_rel(self):
        self.assertEqual(US._safe_rel("/index.html"), "index.html")
        self.assertEqual(US._safe_rel("/"), "")
        self.assertEqual(US._safe_rel("/../../etc/passwd"), "")
        self.assertEqual(US._safe_rel("/%2e%2e/%2e%2e/etc/passwd"), "")
        self.assertEqual(US._safe_rel("/C:/Windows/win.ini"), "")

    def test_is_http_url(self):
        self.assertTrue(US._is_http_url("https://example.com/x"))
        self.assertTrue(US._is_http_url("http://127.0.0.1:8080/"))
        self.assertFalse(US._is_http_url("/etc/passwd"))
        self.assertFalse(US._is_http_url("file:///etc/passwd"))
        self.assertFalse(US._is_http_url("javascript:alert(1)"))
        self.assertFalse(US._is_http_url(None))

    def test_resolve_project_dir(self):
        import tempfile
        self.assertEqual(US._resolve_project_dir(tempfile.gettempdir()), tempfile.gettempdir())
        with self.assertRaises(US._BadInput):
            US._resolve_project_dir("/etc")
        with self.assertRaises(US._BadInput):
            US._resolve_project_dir("/root/.ssh")
        with self.assertRaises(US._BadInput):
            US._resolve_project_dir("/nonexistent-xyz-123")


class TestWebsecLiveGuards(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        def factory(*a, **k):
            return SilentHandler(*a, public_dir=PUBLIC_DIR, **k)
        cls.httpd = ThreadingHTTPServer(("127.0.0.1", GUARD_PORT), factory)
        cls.thread = threading.Thread(target=cls.httpd.serve_forever, daemon=True)
        cls.thread.start()

    @classmethod
    def tearDownClass(cls):
        cls.httpd.shutdown()

    def test_evil_host_403(self):
        status, _, _ = _raw("GET", "/health", host="evil.example")
        self.assertEqual(status, 403)
        status, _, _ = _raw("POST", "/api/audit", host="8.8.8.8", body="{}")
        self.assertEqual(status, 403)

    def test_evil_origin_post_403(self):
        status, _, payload = _raw("POST", "/api/audit", origin="https://evil.example",
                                  body=json.dumps({"url": "https://example.com"}))
        self.assertEqual(status, 403)
        self.assertIn(b"cross-origin", payload)

    def test_local_origin_post_ok(self):
        status, _, payload = _raw("POST", "/api/csp/generate", origin="http://127.0.0.1:3000",
                                  body=json.dumps({"preset": "strict"}))
        self.assertEqual(status, 200)
        self.assertIn("policy", payload.decode())

    def test_oversized_body_413(self):
        status, _, _ = _raw("POST", "/api/audit", body='{"url": "' + "x" * 1_100_000 + '"}')
        self.assertIn(status, (413, "TRANSPORT-REFUSED"))

    def test_malformed_and_nondict_400(self):
        status, _, _ = _raw("POST", "/api/audit", body="{nope")
        self.assertEqual(status, 400)
        status, _, _ = _raw("POST", "/api/audit", body="[1,2]")
        self.assertEqual(status, 400)

    def test_local_file_read_blocked(self):
        status, _, _ = _raw("POST", "/api/secrets",
                            body=json.dumps({"target": "/etc/passwd"}))
        self.assertEqual(status, 400)
        status, _, _ = _raw("POST", "/api/supply-chain",
                            body=json.dumps({"target": "/etc/hostname"}))
        self.assertEqual(status, 400)
        status, _, _ = _raw("POST", "/api/audit",
                            body=json.dumps({"url": "file:///etc/passwd"}))
        self.assertEqual(status, 400)

    def test_patch_sensitive_dir_blocked(self):
        status, _, _ = _raw("POST", "/api/patch/apply",
                            body=json.dumps({"project_dir": "/etc", "platform": "nginx", "dry_run": True}))
        self.assertEqual(status, 400)

    def test_bad_port_400(self):
        status, _, _ = _raw("POST", "/api/ssl/inspect",
                            body=json.dumps({"target": "example.com", "port": "lots"}))
        self.assertEqual(status, 400)

    def test_static_traversal_safe(self):
        status, _, payload = _raw("GET", "/../../etc/passwd")
        self.assertIn(status, (403, 404))
        self.assertNotIn(b"root:x:", payload)
        status, _, payload = _raw("GET", "/%2e%2e/%2e%2e/etc/passwd")
        self.assertIn(status, (403, 404))
        self.assertNotIn(b"root:x:", payload)

    def test_banner_and_security_headers(self):
        status, headers, _ = _raw("GET", "/api/mcp/config")
        self.assertEqual(status, 200)
        self.assertTrue(headers.get("Server", "").startswith("WebSecGuard"))
        self.assertEqual(headers.get("Access-Control-Allow-Origin"), "http://127.0.0.1")
        self.assertEqual(headers.get("Vary"), "Origin")
        self.assertIn("nosniff", headers.get("X-Content-Type-Options", ""))
        self.assertIn("frame-ancestors", headers.get("Content-Security-Policy", ""))
        self.assertNotIn("DENY", headers.get("X-Frame-Options", ""))

    def test_trusted_origin_echoed(self):
        _, headers, _ = _raw("GET", "/health", origin="http://localhost:3000")
        self.assertEqual(headers.get("Access-Control-Allow-Origin"), "http://localhost:3000")


if __name__ == "__main__":
    unittest.main()
