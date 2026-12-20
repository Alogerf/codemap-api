#!/usr/bin/env python3
"""Automated security test suite for Code Map API v2.3."""
import http.client
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.parse

REPO_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SERVER_PY = os.path.join(REPO_DIR, "server.py")


class SecurityTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.allowed = os.path.join(cls.tmp.name, "repo")
        cls.outside = os.path.join(cls.tmp.name, "outside")
        os.makedirs(cls.allowed)
        os.makedirs(cls.outside)

        # Inside allowed repo
        with open(os.path.join(cls.allowed, "app.py"), "w", encoding="utf-8") as f:
            f.write(
                "def greet(name):\n"
                "    api_key = 'sk-testsecretvalue1234567890abcdef'\n"
                "    return name\n"
            )
        with open(os.path.join(cls.allowed, ".env"), "w", encoding="utf-8") as f:
            f.write("SECRET_TOKEN=supersecretvalue123456\n")
        with open(os.path.join(cls.allowed, "huge_line.txt"), "w", encoding="utf-8") as f:
            f.write("A" * 5000 + "\n")
        with open(os.path.join(cls.allowed, "<img src=x onerror=alert(1)>.py"), "w", encoding="utf-8") as f:
            f.write("def xss():\n    return 1\n")

        # Outside allowed repo
        cls.secret_outside = os.path.join(cls.outside, "private.txt")
        with open(cls.secret_outside, "w", encoding="utf-8") as f:
            f.write("TOP_SECRET_OUTSIDE_DATA\n")

        # Symlink inside repo escaping outside
        cls.symlink_escape = os.path.join(cls.allowed, "escape.txt")
        os.symlink(cls.secret_outside, cls.symlink_escape)

        cls.port = 17788
        cls.token = "test-token-0123456789abcdef0123456789abcdef"
        env = os.environ.copy()
        env.update({
            "CODEMAP_PORT": str(cls.port),
            "CODEMAP_TOKEN": cls.token,
            "CODEMAP_ALLOWED_ROOTS": cls.allowed,
            "CODEMAP_STATE_FILE": os.path.join(cls.tmp.name, "state.json"),
            "CODEMAP_REQUIRE_AUTH": "1",
            "CODEMAP_RATE_LIMIT": "100",
        })
        cls.proc = subprocess.Popen(
            [sys.executable, SERVER_PY],
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        # Wait until healthy
        for _ in range(40):
            try:
                conn = http.client.HTTPConnection("127.0.0.1", cls.port, timeout=1)
                conn.request("GET", "/health")
                resp = conn.getresponse()
                resp.read()
                conn.close()
                if resp.status == 200:
                    return
            except OSError:
                time.sleep(0.1)
        raise RuntimeError("server did not start in time")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        try:
            cls.proc.wait(timeout=3)
        except subprocess.TimeoutExpired:
            cls.proc.kill()
        cls.tmp.cleanup()

    def req(self, method, path, headers=None, body=None):
        conn = http.client.HTTPConnection("127.0.0.1", self.port, timeout=3)
        h = {"Host": f"127.0.0.1:{self.port}"}
        if headers:
            h.update(headers)
        conn.request(method, path, body=body, headers=h)
        resp = conn.getresponse()
        rbody = resp.read().decode("utf-8", errors="replace")
        hdrs = dict(resp.getheaders())
        conn.close()
        return resp.status, hdrs, rbody

    def auth_headers(self):
        return {"X-CodeMap-Token": self.token}

    def test_health_no_path_leak(self):
        code, _, body = self.req("GET", "/health")
        self.assertEqual(code, 200)
        data = json.loads(body)
        self.assertTrue(data["ok"])
        self.assertNotIn("cached_roots", data)
        self.assertNotIn(self.allowed, body)

    def test_requires_auth(self):
        code, _, _ = self.req("GET", f"/map?root={urllib.parse.quote(self.allowed)}")
        self.assertEqual(code, 401)
        code, _, _ = self.req("GET", f"/map?root={urllib.parse.quote(self.allowed)}", {"X-CodeMap-Token": "wrong"})
        self.assertEqual(code, 401)

    def test_host_and_origin_validation(self):
        code, _, _ = self.req("GET", "/health", {"Host": "evil.example"})
        self.assertEqual(code, 403)
        code, _, _ = self.req("GET", "/health", {"Origin": "https://evil.example"})
        self.assertEqual(code, 403)

    def test_reject_non_get_methods(self):
        code, _, _ = self.req("POST", "/health", self.auth_headers())
        self.assertEqual(code, 405)

    def test_blocks_outside_and_traversal_and_symlink(self):
        for target in (
            self.secret_outside,
            os.path.join(self.allowed, "..", "outside", "private.txt"),
            self.symlink_escape,
        ):
            code, _, body = self.req(
                "GET",
                f"/file?path={urllib.parse.quote(target)}",
                self.auth_headers(),
            )
            self.assertEqual(code, 403, f"expected 403 for {target}")
            self.assertNotIn("TOP_SECRET_OUTSIDE_DATA", body)

    def test_blocks_sensitive_env_file(self):
        env_path = os.path.join(self.allowed, ".env")
        code, _, body = self.req("GET", f"/file?path={urllib.parse.quote(env_path)}", self.auth_headers())
        self.assertEqual(code, 403)
        self.assertNotIn("supersecretvalue123456", body)

    def test_redacts_secrets_in_file_slice(self):
        app_path = os.path.join(self.allowed, "app.py")
        code, _, body = self.req(
            "GET",
            f"/file?path={urllib.parse.quote(app_path)}&start=1&end=10",
            self.auth_headers(),
        )
        self.assertEqual(code, 200)
        self.assertNotIn("sk-testsecretvalue1234567890abcdef", body)
        self.assertIn("[REDACTED]", body)

    def test_caps_huge_line_length(self):
        huge = os.path.join(self.allowed, "huge_line.txt")
        code, _, body = self.req(
            "GET",
            f"/file?path={urllib.parse.quote(huge)}&start=1&end=1",
            self.auth_headers(),
        )
        self.assertEqual(code, 200)
        self.assertLessEqual(len(body), 600)

    def test_ui_csp_and_xss_escaping(self):
        code, hdrs, body = self.req(
            "GET",
            f"/ui?root={urllib.parse.quote(self.allowed)}",
            self.auth_headers(),
        )
        self.assertEqual(code, 200)
        self.assertIn("Content-Security-Policy", hdrs)
        self.assertEqual(hdrs.get("X-Content-Type-Options"), "nosniff")
        self.assertEqual(hdrs.get("X-Frame-Options"), "DENY")
        self.assertNotIn("<img src=x onerror=alert(1)>.py", body)
        self.assertIn("&lt;img src=x onerror=alert(1)&gt;.py", body)

    def test_blocks_outside_root_on_map_and_context(self):
        for ep in ("/map", "/context", "/query", "/compact"):
            code, _, _ = self.req(
                "GET",
                f"{ep}?root={urllib.parse.quote(self.outside)}&q=secret",
                self.auth_headers(),
            )
            self.assertEqual(code, 403, f"expected 403 on {ep}")

    def test_map_does_not_echo_absolute_root_path(self):
        code, _, body = self.req(
            "GET",
            f"/map?root={urllib.parse.quote(self.allowed)}&mode=ultra",
            self.auth_headers(),
        )
        self.assertEqual(code, 200)
        self.assertNotIn(self.allowed, body)

    def test_symbol_and_deps_and_redaction(self):
        code, _, body = self.req(
            "GET",
            f"/symbol?root={urllib.parse.quote(self.allowed)}&sym=greet",
            self.auth_headers(),
        )
        self.assertEqual(code, 200)
        self.assertIn("SYM greet@app.py:", body)
        self.assertIn("[REDACTED]", body)
        self.assertNotIn("sk-testsecretvalue1234567890abcdef", body)

        code, _, body = self.req(
            "GET",
            f"/deps?root={urllib.parse.quote(self.allowed)}&file=app.py",
            self.auth_headers(),
        )
        self.assertEqual(code, 200)
        self.assertIn("DEPS app.py", body)
        self.assertIn("greet:1", body)

        code, _, body = self.req(
            "GET",
            f"/deps?root={urllib.parse.quote(self.allowed)}&file={urllib.parse.quote(self.secret_outside)}",
            self.auth_headers(),
        )
        self.assertIn("ERROR:", body)

    def test_state_auth_limits_and_redaction(self):
        qroot = urllib.parse.quote(self.allowed)
        # Unauth POST blocked
        code, _, _ = self.req("POST", f"/state?root={qroot}", body=b'{"goal":"x"}')
        self.assertEqual(code, 401)
        # Oversized POST blocked
        code, _, _ = self.req("POST", f"/state?root={qroot}", self.auth_headers(), body=b"A" * 5000)
        self.assertEqual(code, 413)
        # Valid POST with secret gets redacted
        payload = json.dumps({
            "goal": "ship v3.0 with sk-testsecretvalue1234567890abcdef",
            "decisions": ["keep stdlib only"],
            "touched": ["server.py"],
            "next": "verify",
        }).encode("utf-8")
        code, _, _ = self.req("POST", f"/state?root={qroot}", self.auth_headers(), body=payload)
        self.assertEqual(code, 200)
        code, _, body = self.req("GET", f"/state?root={qroot}", self.auth_headers())
        self.assertEqual(code, 200)
        self.assertIn("GOAL: ship v3.0 with [REDACTED]", body)
        self.assertNotIn("sk-testsecretvalue1234567890abcdef", body)

    def test_squeeze_cli_compression_and_redaction(self):
        squeeze_py = os.path.join(REPO_DIR, "squeeze.py")
        noisy = "\n".join(
            ["> Task :compileJava UP-TO-DATE"] * 120
            + ["Downloading https://example.test/dep.jar"] * 50
            + ["app.py:42: ERROR: boom with sk-testsecretvalue1234567890abcdef"]
            + ["BUILD FAILED"]
        )
        res = subprocess.run(
            [sys.executable, squeeze_py, "--budget", "120"],
            input=noisy, text=True, capture_output=True, check=True,
        )
        self.assertLess(len(res.stdout), 600)
        self.assertIn("ERROR: boom with [REDACTED]", res.stdout)
        self.assertNotIn("sk-testsecretvalue1234567890abcdef", res.stdout)
        self.assertIn("BUILD FAILED", res.stdout)


if __name__ == "__main__":
    unittest.main()
