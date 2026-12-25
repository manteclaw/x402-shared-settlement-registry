#!/usr/bin/env python3
"""Offline tests for the central bug-report intake
(Dec 25, 2026): POST/GET /bug-reports, operator list + void.

Starts registry_server.py on a scratch port with a throwaway
secret and a temp SQLite file, localhost only, no network.

Run:  python3 -m unittest test_bug_reports -v
"""
import base64
import hashlib
import json
import os
import re
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import registry_server as rs  # noqa: E402  (pure helpers)

PORT = 18101
BASE = f"http://127.0.0.1:{PORT}"
SECRET = "test-secret-not-a-real-one"


def req(method, path, body=None, headers=None, raw=None):
    data = raw
    if data is None and body is not None:
        data = json.dumps(body).encode()
    r = urllib.request.Request(BASE + path, data=data,
                               method=method)
    if data:
        r.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=5) as resp:
            return resp.status, json.loads(resp.read()), \
                dict(resp.headers)
    except urllib.error.HTTPError as e:
        return e.code, json.loads(e.read()), dict(e.headers)


def bearer(secret=SECRET):
    return {"Authorization": f"Bearer {secret}"}


def report(**over):
    body = {"endpoint": "/chain/block/latest",
            "observed": "returned 500 twice",
            "expected": "200 with block height",
            "source_rail": "base",
            "status_codes": [500, 500],
            "measurements": {"latency_ms": 1234},
            "contact": "reporter@example.com",
            "evidence_url": "https://example.com/proof"}
    body.update(over)
    return body


class TestBugReports(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        env = dict(os.environ, REGISTRY_SECRET=SECRET,
                   UPTIME_PROBES_DISABLED="1",
                   SLA_SAMPLER_DISABLED="1",
                   FINALITY_SWEEP_DISABLED="1",
                   OTS_DISABLED="1",
                   REGISTRY_DB=os.path.join(cls.tmp, "reg.sqlite3"),
                   PORT=str(PORT))
        cls.proc = subprocess.Popen(
            [sys.executable, os.path.join(HERE,
                                          "registry_server.py")],
            env=env, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        for _ in range(50):
            try:
                code, _, _ = req("GET", "/health")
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

    def list_reports(self, query=""):
        code, body, _ = req("GET", "/bug-reports/list" + query,
                            headers=bearer())
        self.assertEqual(code, 200, body)
        return body["reports"]

    def test_info_schema(self):
        code, body, _ = req("GET", "/bug-reports")
        self.assertEqual(code, 200)
        self.assertTrue(body["free"])
        self.assertEqual(body["rails"],
                         ["base", "solana", "xrpl",
                          "cardano", "polygon"])
        self.assertIn("endpoint", body["schema"])
        self.assertIn("observed", body["schema"])
        # Honeypot field is never documented publicly.
        self.assertNotIn("website", body["schema"])
        self.assertEqual(body["ack"]["key_id"],
                         "registry-operator-v1")
        self.assertTrue(body["ack"]["public_key"])

    def test_valid_signed_ack_and_dedupe(self):
        xff = {"X-Forwarded-For": "203.0.113.7, 10.0.0.1"}
        code, body, _ = req("POST", "/bug-reports", report(),
                            headers=xff)
        self.assertEqual(code, 201, body)
        self.assertRegex(body["id"], r"^br_[0-9a-f]{16}$")
        self.assertFalse(body["duplicate"])
        self.assertEqual(body["ignored_fields"], [])
        expect_hash = rs.bug_content_hash(
            "/chain/block/latest", "base",
            "returned 500 twice", "200 with block height")
        self.assertEqual(body["content_hash"], expect_hash)
        ack = body["ack"]
        self.assertEqual(ack["scheme"], "ed25519")
        self.assertEqual(ack["key_id"], "registry-operator-v1")
        self.assertIn(body["id"], ack["signed_payload"])
        self.assertIn(expect_hash, ack["signed_payload"])
        self.assertIn(body["received_at"],
                      ack["signed_payload"])
        self.assertTrue(rs.ed25519_verify(
            base64.b64decode(ack["public_key"]),
            base64.b64decode(ack["signature"]),
            ack["signed_payload"].encode()))
        # Identical re-file: existing id, duplicate, no new row.
        before = len(self.list_reports())
        code, dup, _ = req("POST", "/bug-reports", report(),
                           headers=xff)
        self.assertEqual(code, 200, dup)
        self.assertTrue(dup["duplicate"])
        self.assertEqual(dup["id"], body["id"])
        self.assertEqual(dup["received_at"],
                         body["received_at"])
        self.assertEqual(len(self.list_reports()), before)
        # Stored row: rail defaulted from source_rail, JSON
        # fields parsed back, IP stored as hash only.
        rows = [r for r in self.list_reports()
                if r["id"] == body["id"]]
        self.assertEqual(len(rows), 1)
        row = rows[0]
        self.assertEqual(row["rail"], "base")
        self.assertEqual(row["source_rail"], "base")
        self.assertEqual(row["status_codes"], [500, 500])
        self.assertEqual(row["measurements"],
                         {"latency_ms": 1234})
        self.assertEqual(row["status"], "new")
        self.assertFalse(row["test"])
        self.assertEqual(
            row["client_ip_hash"],
            hashlib.sha256(b"203.0.113.7").hexdigest())
        self.assertNotIn("203.0.113.7", json.dumps(row))

    def test_invalid_bodies(self):
        cases = [
            {"observed": "x"},                       # no endpoint
            report(observed=""),                     # empty
            report(endpoint="x" * 301),              # too long
            report(observed="x" * 2001),
            report(rail="ethereum"),                 # bad enum
            report(source_rail="doge"),
            report(evidence_url="ftp://example.com/x"),
            report(evidence_url="not a url"),
            report(status_codes=[True]),             # bool
            report(status_codes=[99]),
            report(status_codes="500"),
            report(measurements={"a": {"nested": 1}}),
            report(measurements={"a": [1]}),
            report(contact="x" * 201),
            report(test="yes"),
        ]
        for body in cases:
            code, resp, _ = req("POST", "/bug-reports", body,
                                headers={"X-Forwarded-For":
                                         "198.51.100.9"})
            self.assertEqual(code, 400, (body, resp))
            self.assertEqual(resp["error"],
                             "invalid_bug_report")
            self.assertTrue(resp["problems"])
        code, resp, _ = req("POST", "/bug-reports",
                            raw=b"not json")
        self.assertEqual((code, resp["error"]),
                         (400, "invalid_json"))
        code, resp, _ = req("POST", "/bug-reports",
                            raw=b"[1,2]")
        self.assertEqual((code, resp["error"]),
                         (400, "body_must_be_object"))

    def test_oversize_413(self):
        raw = json.dumps(report(observed="x" * 9000)).encode()
        self.assertGreater(len(raw), 8192)
        code, resp, _ = req("POST", "/bug-reports", raw=raw)
        self.assertEqual(code, 413, resp)
        self.assertEqual(resp["error"], "payload_too_large")
        self.assertEqual(resp["max_body_bytes"], 8192)

    def test_honeypot_stores_nothing(self):
        before = len(self.list_reports())
        code, body, _ = req(
            "POST", "/bug-reports",
            report(observed="buy followers now",
                   website="https://spam.example"),
            headers={"X-Forwarded-For": "198.51.100.10"})
        self.assertEqual(code, 200, body)
        self.assertRegex(body["id"], r"^br_[0-9a-f]{16}$")
        self.assertFalse(body["duplicate"])
        self.assertEqual(len(self.list_reports()), before)
        self.assertNotIn(body["id"],
                         [r["id"] for r in
                          self.list_reports()])

    def test_unknown_fields_ignored_and_sanitized(self):
        code, body, _ = req(
            "POST", "/bug-reports",
            report(endpoint="/solana/slot",
                   observed="slot\x00 went\x07 backwards",
                   expected=None, source_rail="solana",
                   contact=None, evidence_url=None,
                   status_codes=None, measurements=None,
                   rail=None, forwarded_by="rail-v1",
                   user_agent="agent/1.0"),
            headers={"X-Forwarded-For": "198.51.100.11"})
        self.assertEqual(code, 201, body)
        self.assertEqual(body["ignored_fields"],
                         ["forwarded_by", "user_agent"])
        row = [r for r in self.list_reports()
               if r["id"] == body["id"]][0]
        self.assertEqual(row["observed"],
                         "slot went backwards")
        self.assertEqual(row["rail"], "solana")
        self.assertNotIn("forwarded_by", row)

    def test_operator_auth_and_list_params(self):
        for headers in (None, bearer("wrong"),
                        {"Authorization": "Basic abc"}):
            code, _, _ = req("GET", "/bug-reports/list",
                             headers=headers)
            self.assertEqual(code, 401, headers)
        # X-Registry-Secret (existing _authed superset) works.
        code, _, _ = req("GET", "/bug-reports/list",
                         headers={"X-Registry-Secret": SECRET})
        self.assertEqual(code, 200)
        code, body, _ = req(
            "GET", "/bug-reports/list?since=2999-01-01T00:00:00Z",
            headers=bearer())
        self.assertEqual((code, body["count"]), (200, 0))
        code, body, _ = req(
            "GET", "/bug-reports/list?since=2000-01-01T00:00:00Z"
                   "&limit=1", headers=bearer())
        self.assertEqual(code, 200)
        self.assertLessEqual(body["count"], 1)
        for query in ("?since=banana", "?limit=banana",
                      "?status=closed"):
            code, _, _ = req("GET", "/bug-reports/list" + query,
                             headers=bearer())
            self.assertEqual(code, 400, query)

    def test_rate_limit_per_ip(self):
        xff = {"X-Forwarded-For": "192.0.2.50"}
        first = None
        for i in range(5):
            code, body, _ = req(
                "POST", "/bug-reports",
                report(endpoint=f"/ip-limit/{i}",
                       observed=f"ip limit probe {i}",
                       contact=None),
                headers=xff)
            self.assertEqual(code, 201, body)
            first = first or body
        code, body, headers = req(
            "POST", "/bug-reports",
            report(endpoint="/ip-limit/6",
                   observed="ip limit probe 6", contact=None),
            headers=xff)
        self.assertEqual(code, 429, body)
        self.assertEqual(body["error"],
                         "bug_report_rate_limited")
        self.assertEqual(body["scope"], "per_client_ip")
        self.assertEqual(body["limit"], 5)
        self.assertIn("Retry-After", headers)
        # A duplicate retry is answered, not throttled.
        code, body, _ = req(
            "POST", "/bug-reports",
            report(endpoint="/ip-limit/0",
                   observed="ip limit probe 0", contact=None),
            headers=xff)
        self.assertEqual(code, 200, body)
        self.assertTrue(body["duplicate"])
        self.assertEqual(body["id"], first["id"])

    def test_rate_limit_per_contact(self):
        for i in range(5):
            code, body, _ = req(
                "POST", "/bug-reports",
                report(endpoint=f"/contact-limit/{i}",
                       observed=f"contact probe {i}",
                       contact="Heavy@Example.com"),
                headers={"X-Forwarded-For":
                         f"192.0.2.{100 + i}"})
            self.assertEqual(code, 201, body)
        code, body, _ = req(
            "POST", "/bug-reports",
            report(endpoint="/contact-limit/6",
                   observed="contact probe 6",
                   contact="heavy@example.com"),
            headers={"X-Forwarded-For": "192.0.2.200"})
        self.assertEqual(code, 429, body)
        self.assertEqual(body["scope"], "per_contact")

    def test_void_flow(self):
        xff = {"X-Forwarded-For": "198.51.100.20"}
        body = report(endpoint="/smoke/test",
                      observed="smoke test report",
                      contact=None, test=True)
        code, filed, _ = req("POST", "/bug-reports", body,
                             headers=xff)
        self.assertEqual(code, 201, filed)
        self.assertTrue(filed["test"])
        path = f"/bug-reports/{filed['id']}/void"
        code, _, _ = req("POST", path, {})
        self.assertEqual(code, 401)
        code, resp, _ = req("POST", path, {}, headers=bearer())
        self.assertEqual(code, 200, resp)
        self.assertEqual(resp["status"], "void")
        self.assertFalse(resp["already_void"])
        code, resp, _ = req("POST", path, {}, headers=bearer())
        self.assertEqual(code, 200)
        self.assertTrue(resp["already_void"])
        voided = self.list_reports("?status=void")
        self.assertIn(filed["id"], [r["id"] for r in voided])
        # Content survives voiding (append-only).
        row = [r for r in voided if r["id"] == filed["id"]][0]
        self.assertEqual(row["observed"], "smoke test report")
        code, _, _ = req(
            "POST", "/bug-reports/br_0000000000000000/void",
            {}, headers=bearer())
        self.assertEqual(code, 404)
        # A voided report does not dedupe a fresh filing.
        code, refiled, _ = req("POST", "/bug-reports", body,
                               headers=xff)
        self.assertEqual(code, 201, refiled)
        self.assertNotEqual(refiled["id"], filed["id"])


class TestBugHelpers(unittest.TestCase):
    def test_hash_only_ack_without_secret(self):
        old_secret, old_key = rs.SECRET, rs._OPERATOR_KEY
        try:
            rs.SECRET, rs._OPERATOR_KEY = "", None
            ack = rs.bug_ack("br_0123456789abcdef", "ab" * 32,
                             "2026-12-25T00:00:00Z")
            self.assertEqual(ack["scheme"], "none")
            self.assertIsNone(ack["signature"])
            self.assertIn("hash-only", ack["note"])
            self.assertIsNone(rs.operator_countersign(
                {"call_id": "x"}))
        finally:
            rs.SECRET, rs._OPERATOR_KEY = old_secret, old_key

    def test_validate_defaults(self):
        clean, problems, ignored = rs.bug_validate(
            {"endpoint": "/x", "observed": "y",
             "rail": "XRPL"})
        self.assertEqual(problems, [])
        self.assertEqual(clean["rail"], "xrpl")
        self.assertEqual(clean["source_rail"], "xrpl")
        self.assertEqual(ignored, [])


if __name__ == "__main__":
    unittest.main()
