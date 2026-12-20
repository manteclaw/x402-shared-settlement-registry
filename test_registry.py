#!/usr/bin/env python3
"""Offline smoke test for registry_server.py.

Starts the server on a scratch port with a throwaway secret and a
temp SQLite file, then exercises the endpoints end to end:
health (no auth), auth refusal, record, lookup by each key type,
used-check, attempts, settlements, attempts-map and counts.

Run:  python3 -m unittest test_registry -v
No external network — the server binds localhost only.
"""
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.request
import urllib.error

HERE = os.path.dirname(os.path.abspath(__file__))
PORT = 18099
BASE = f"http://127.0.0.1:{PORT}"
SECRET = "test-secret-not-a-real-one"


def req(method, path, body=None, secret=SECRET):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data, method=method)
    if secret is not None:
        r.add_header("X-Registry-Secret", secret)
    if data:
        r.add_header("Content-Type", "application/json")
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, json.loads(resp.read())
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read())


class TestRegistry(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        env = dict(os.environ, REGISTRY_SECRET=SECRET,
                   REGISTRY_DB=os.path.join(cls.tmp, "reg.sqlite3"),
                   PORT=str(PORT))
        cls.proc = subprocess.Popen(
            [sys.executable, os.path.join(HERE, "registry_server.py")],
            env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                code, _ = req("GET", "/health", secret=None)
                if code == 200:
                    return
            except Exception:
                pass
            time.sleep(0.1)
        raise RuntimeError("server did not start")

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=5)

    def test_health_needs_no_auth(self):
        code, body = req("GET", "/health", secret=None)
        self.assertEqual(code, 200)
        self.assertTrue(body["ok"])

    def test_auth_required(self):
        code, _ = req("GET", "/counts?rail=base", secret="wrong")
        self.assertEqual(code, 401)
        code, _ = req("GET", "/counts?rail=base", secret=None)
        self.assertEqual(code, 401)

    def test_record_lookup_used_counts(self):
        rec = {"fingerprint": "fp-1", "settlement_hash": "0xabc",
               "call_id": "call-1", "ts": "2026-01-01T00:00:00Z",
               "network": "eip155:8453", "resource": "/example",
               "receipt": "{}"}
        code, body = req("POST", "/records", rec)
        self.assertEqual((code, body), (200, {"stored": True}))
        # duplicate insert is ignored, not an error
        code, body = req("POST", "/records", rec)
        self.assertEqual((code, body), (200, {"stored": False}))
        for key in ("fp-1", "call-1", "0xabc"):
            code, body = req("GET", f"/records?key={key}")
            self.assertEqual(code, 200)
            self.assertEqual(body["record"]["fingerprint"], "fp-1")
            self.assertEqual(body["record"]["rail"], "base")
        code, _ = req("GET", "/records?key=nope")
        self.assertEqual(code, 404)
        code, body = req("GET", "/used?fingerprint=fp-1")
        self.assertEqual(body, {"used": True})
        code, body = req("GET", "/used?fingerprint=fp-2")
        self.assertEqual(body, {"used": False})
        code, body = req("POST", "/attempts",
                         {"fingerprint": "fp-1", "rail": "base",
                          "epoch": 1767225600})
        self.assertEqual(body, {"noted": True})
        code, body = req("GET", "/settlements?rail=base")
        self.assertEqual(len(body["records"]), 1)
        code, body = req("GET", "/attempts-map?rail=base")
        self.assertEqual(body["attempts"], {"fp-1": 1767225600.0})
        code, body = req("GET", "/counts?rail=base")
        all_time = body["windows"]["all_time"]
        self.assertEqual(all_time["settled"], 1)
        self.assertEqual(all_time["exercised"], 1)
        # verification is client-side: reported as null, never estimated
        self.assertIsNone(all_time["receipts_verified"])


if __name__ == "__main__":
    unittest.main()
