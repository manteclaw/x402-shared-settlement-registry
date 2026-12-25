#!/usr/bin/env python3
"""Dec 25, 2026 feature-ask increments: verdict semantics,
transparency/disputes, freshness, reference/key-history/
retention, agent.json + 401/404 boundary, dated neighbours."""
import base64
import hashlib
import json
import os
import subprocess
import sys
import tempfile
import time
import unittest
import urllib.error
import urllib.request

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
PORT = 18101
BASE = f"http://127.0.0.1:{PORT}"
SECRET = "test-secret-dec25"


def req(method, path, body=None, secret=SECRET, headers=None):
    data = json.dumps(body).encode() if body is not None else None
    r = urllib.request.Request(BASE + path, data=data,
                               method=method)
    if secret:
        r.add_header("X-Registry-Secret", secret)
    if data:
        r.add_header("Content-Type", "application/json")
    for k, v in (headers or {}).items():
        r.add_header(k, v)
    try:
        with urllib.request.urlopen(r, timeout=10) as resp:
            raw = resp.read()
            try:
                return resp.status, json.loads(raw)
            except Exception:
                return resp.status, raw.decode("utf-8", "replace")
    except urllib.error.HTTPError as e:
        raw = e.read()
        try:
            return e.code, json.loads(raw)
        except Exception:
            return e.code, raw.decode("utf-8", "replace")


# --- minimal Ed25519 signing (RFC 8032) for tests ---
_q = 2 ** 255 - 19
_l = 2 ** 252 + 27742317777372353535851937790883648493
_d = (-121665 * pow(121666, _q - 2, _q)) % _q
_I = pow(2, (_q - 1) // 4, _q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_d * y * y + 1, _q - 2, _q) % _q
    x = pow(xx, (_q + 3) // 8, _q)
    if (x * x - xx) % _q:
        x = x * _I % _q
    return x


_By = 4 * pow(5, _q - 2, _q) % _q
_Bx = _xrecover(_By)
if _Bx & 1:
    _Bx = _q - _Bx
_B = (_Bx, _By)


def _add(P, Q):
    x1, y1 = P
    x2, y2 = Q
    t = _d * x1 * x2 * y1 * y2 % _q
    return ((x1 * y2 + x2 * y1) * pow(1 + t, _q - 2, _q) % _q,
            (y1 * y2 + x1 * x2) * pow(1 - t, _q - 2, _q) % _q)


def _mul(P, e):
    Q = (0, 1)
    while e:
        if e & 1:
            Q = _add(Q, P)
        P = _add(P, P)
        e >>= 1
    return Q


def _encode(P):
    x, y = P
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")


def ed_keypair(seed=b"\x01" * 32):
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= 1 << 254
    return a, h[32:], _encode(_mul(_B, a))


def ed_sign(seed, msg):
    a, prefix, pub = ed_keypair(seed)
    r = int.from_bytes(
        hashlib.sha512(prefix + msg).digest(), "little") % _l
    R = _encode(_mul(_B, r))
    k = int.from_bytes(
        hashlib.sha512(R + pub + msg).digest(), "little") % _l
    S = (r + k * a) % _l
    return pub, R + S.to_bytes(32, "little")


class TestDec25(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.mkdtemp()
        env = dict(os.environ, REGISTRY_SECRET=SECRET,
                   UPTIME_PROBES_DISABLED="1",
                   OTS_DISABLED="1",
                   REGISTRY_DB=os.path.join(cls.tmp, "reg.sqlite3"),
                   PORT=str(PORT))
        cls.proc = subprocess.Popen(
            [sys.executable,
             os.path.join(HERE, "registry_server.py")],
            env=env, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL)
        for _ in range(80):
            try:
                code, _ = req("GET", "/health", secret=None)
                if code == 200:
                    break
            except Exception:
                pass
            time.sleep(0.1)
        else:
            raise RuntimeError("server did not start")
        # internal record for proof/dispute/freshness
        receipt = base64.b64encode(json.dumps({
            "amount": "10000", "asset": "USDC",
            "key_id": "op-key", "version": 2}).encode()).decode()
        code, body = req("POST", "/records", {
            "fingerprint": "dec25-fp-1",
            "settlement_hash": "0x" + "ab" * 32,
            "call_id": "dec25-call-1",
            "ts": "2026-12-25T00:00:00Z",
            "network": "eip155:8453", "resource": "/example",
            "receipt": receipt,
            "payer": "0x" + "11" * 20,
            "settlement_time": "2026-12-25T00:00:00Z",
            "reference": {"task_hash": "sha256:abc"}})
        assert code == 200 and body["stored"], body
        # tenant + key + signed receipt
        code, body = req("POST", "/v1/signup",
                         {"namespace": "dec25-tenant"},
                         secret=None)
        assert code == 201, body
        cls.tkey = body["api_key"]
        cls.th = {"X-Tenant-Key": cls.tkey}
        # grant allowance directly (wallet bind path is
        # covered elsewhere; here we test the increments)
        import sqlite3
        db = sqlite3.connect(os.path.join(cls.tmp, "reg.sqlite3"))
        db.execute("UPDATE tenants SET free_records=100,"
                   " wallet_address=? WHERE namespace=?",
                   ("0x" + "22" * 20, "dec25-tenant"))
        db.commit()
        db.close()
        pub, _ = ed_sign(b"\x02" * 32, b"x")
        cls.pub = pub
        code, body = req(
            "POST", "/v1/tenants/dec25-tenant/keys",
            {"key_id": "k1",
             "public_key": base64.b64encode(pub).decode()},
            secret=None, headers=cls.th)
        assert code == 200, body
        cls.receipt = {
            "version": 2, "key_id": "k1",
            "call_id": "dec25-tcall-1",
            "network": "eip155:8453",
            "settlement_hash": "0x" + "cd" * 32,
            "amount": "10000", "asset": "USDC",
            "recipient": "0x" + "33" * 20,
            "reference": {"task_hash": "sha256:def"}}
        import registry_server as rs
        msg = rs.canonical_receipt(cls.receipt)
        _, sig = ed_sign(b"\x02" * 32, msg)
        cls.receipt["signature"] = base64.b64encode(sig).decode()
        cls.receipt_b64 = base64.b64encode(
            json.dumps(cls.receipt).encode()).decode()

    @classmethod
    def tearDownClass(cls):
        cls.proc.terminate()
        cls.proc.wait(timeout=5)

    def test_agent_json_alias_and_404_boundary(self):
        for p in ("/agent.json", "/agent-card.json",
                  "/.well-known/agent.json"):
            code, body = req("GET", p, secret=None)
            self.assertEqual(code, 200, p)
            self.assertIn("entries", body)
        for method, p in (("GET", "/nope-xyz"),
                          ("POST", "/nope-xyz"),
                          ("DELETE", "/nope-xyz"),
                          ("GET", "/v1/tenants/dec25-tenant/nope"),
                          ("POST", "/v1/tenants/dec25-tenant/nope")):
            code, body = req(method, p, {} if method == "POST"
                             else None, secret=None)
            self.assertEqual(code, 404, (method, p, body))
            self.assertEqual(body["error"], "not_found")
        # known route without credentials is still 401
        code, _ = req("GET", "/counts?rail=base", secret=None)
        self.assertEqual(code, 401)

    def test_freshness_and_reason_tag(self):
        code, body = req("GET", "/public/freshness",
                         secret=None)
        self.assertEqual(code, 200)
        base = body["freshness"]["base"]
        self.assertGreaterEqual(base["pending_count"], 1)
        self.assertIsNotNone(
            base["oldest_pending_age_seconds"])
        self.assertIsNone(base["last_completed_backfill"])
        self.assertIn("receipt_not_found",
                      json.dumps(body["receipt_not_found_exact"]))
        code, body = req(
            "GET", "/public/status?call_id=dec25-call-1"
                   "&reason=lost_header", secret=None)
        self.assertEqual(code, 200)
        self.assertEqual(body["reference"],
                         {"task_hash": "sha256:abc"})
        self.assertIn("freshness", body)
        self.assertIn("verification_neighbour", body)
        self.assertTrue(body["not_built_yet"])
        code, body = req(
            "GET", "/public/status?call_id=dec25-call-1"
                   "&reason=bogus", secret=None)
        self.assertEqual(code, 400)

    def test_proof_and_anchoring(self):
        code, body = req("GET", "/public/proof/dec25-call-1",
                         secret=None)
        self.assertEqual(code, 200)
        self.assertTrue(body["inclusion_proof"]["available"])
        anch = body["anchoring_status"]
        self.assertFalse(
            anch["opentimestamps"]["bitcoin_anchored"])
        self.assertEqual(anch["base"]["status"],
                         "not_anchored")
        self.assertTrue(anch["scope_remainder"])
        code, body = req("GET", "/public/checkpoint/latest",
                         secret=None)
        self.assertIn("anchoring_status", body)

    def test_lightweight_challenge(self):
        payload = {"reason_code": "non_delivery",
                   "statement": "paid but nothing arrived",
                   "hand": "tester"}
        code, body = req(
            "POST", "/public/disputes/dec25-call-1/challenge",
            payload, secret=None)
        self.assertEqual(code, 201, body)
        self.assertTrue(body["settlement_unchanged"])
        code, body2 = req(
            "POST", "/public/disputes/dec25-call-1/challenge",
            payload, secret=None)
        self.assertEqual(code, 200)
        self.assertTrue(body2["duplicate"])
        self.assertEqual(body2["id"], body["id"])
        code, view = req("GET", "/public/disputes/dec25-call-1",
                         secret=None)
        self.assertEqual(len(view["challenges"]), 1)
        code, status = req(
            "GET", "/public/status?call_id=dec25-call-1",
            secret=None)
        self.assertEqual(
            status["dispute_neighbours"]["challenge_count"], 1)
        self.assertIn(
            "settlement unchanged",
            status["dispute_neighbours"]["lines"][-1])
        code, _ = req(
            "POST", "/public/disputes/nope-call/challenge",
            payload, secret=None)
        self.assertEqual(code, 404)

    def test_tenant_write_claim_reference_retention(self):
        rec = {"fingerprint": "dec25-tfp-1",
               "settlement_hash": "0x" + "cd" * 32,
               "call_id": "dec25-tcall-1",
               "ts": "2026-12-25T01:00:00Z",
               "network": "eip155:8453",
               "resource": "/example",
               "receipt": self.receipt_b64,
               "payer": "0x" + "11" * 20,
               "reference": {"task_hash": "sha256:def"},
               "claim_id": "claim-1"}
        code, body = req(
            "POST", "/v1/tenants/dec25-tenant/records", rec,
            secret=None, headers=self.th)
        self.assertEqual(code, 200, body)
        self.assertTrue(body["stored"])
        self.assertEqual(body["reference"],
                         {"task_hash": "sha256:def"})
        self.assertEqual(len(body["claim_binding_hash"]), 64)
        # replay returns original outcome
        code, body2 = req(
            "POST", "/v1/tenants/dec25-tenant/records", rec,
            secret=None, headers=self.th)
        self.assertTrue(body2["idempotent_replay"])
        self.assertEqual(body2["claim_binding_hash"],
                         body["claim_binding_hash"])
        # same claim, different body -> conflict
        bad = dict(rec, resource="/other")
        code, _ = req(
            "POST", "/v1/tenants/dec25-tenant/records", bad,
            secret=None, headers=self.th)
        self.assertEqual(code, 409)
        # retention recovery, own namespace only
        code, ret = req(
            "GET", "/v1/tenants/dec25-tenant/recovery"
                   "?fingerprint=dec25-tfp-1&reason=audit",
            secret=None, headers=self.th)
        self.assertEqual(code, 200, ret)
        self.assertEqual(
            ret["body_hash"],
            hashlib.sha256(json.dumps(
                ret["body"], sort_keys=True,
                separators=(",", ":")).encode()).hexdigest())
        code, _ = req(
            "GET", "/v1/tenants/dec25-tenant/recovery"
                   "?fingerprint=dec25-tfp-1",
            secret=None,
            headers={"X-Tenant-Key": "wrong"})
        self.assertEqual(code, 401)
        # status echoes reference + freshness
        code, st = req(
            "GET", "/v1/tenants/dec25-tenant/status"
                   "?call_id=dec25-tcall-1",
            secret=None, headers=self.th)
        self.assertEqual(st["reference"],
                         {"task_hash": "sha256:def"})
        self.assertIn("freshness", st)

    def test_verdict_semantics(self):
        code, v = req(
            "POST", "/public/tenants/dec25-tenant/verify",
            {"receipt": self.receipt,
             "payment_response": {"transaction":
                                  "0x" + "cd" * 32},
             "expected": {"recipient": "0x" + "33" * 20,
                          "amount": "10000"}},
            secret=None)
        self.assertEqual(code, 200, v)
        self.assertTrue(v["valid"])
        self.assertEqual(v["verdict_code"], "valid")
        self.assertEqual(v["checks"]["signature"]["status"],
                         "valid")
        self.assertIn(v["checks"]["payment"]["status"],
                      ("recorded_observed",
                       "recorded_unknown_finality",
                       "unknown"))
        for f in ("chain", "tx", "amount", "recipient"):
            self.assertEqual(
                v["checks"]["fields"][f]["status"], "match", f)
        self.assertTrue(
            v["checks"]["payment_response_cross_check"]
            ["match"])
        self.assertIn("verification_neighbour", v)
        self.assertEqual(v["reference"],
                         {"task_hash": "sha256:def"})
        # mismatched payment-response tx
        code, v = req(
            "POST", "/public/tenants/dec25-tenant/verify",
            {"receipt": self.receipt,
             "payment_response": "0x" + "ef" * 32},
            secret=None)
        self.assertEqual(
            v["checks"]["payment_response_cross_check"]
            ["status"], "mismatch")
        # tampered -> bad_signature / signature_mismatch
        bad = dict(self.receipt, amount="99999")
        code, v = req(
            "POST", "/public/tenants/dec25-tenant/verify",
            {"receipt": bad}, secret=None)
        self.assertFalse(v["valid"])
        self.assertEqual(v["verdict_code"], "bad_signature")
        self.assertEqual(v["signature_error_class"],
                         "signature_mismatch")
        # unknown key
        bad = dict(self.receipt, key_id="nope")
        code, v = req(
            "POST", "/public/tenants/dec25-tenant/verify",
            {"receipt": bad}, secret=None)
        self.assertEqual(v["verdict_code"], "unknown_key")
        self.assertEqual(v["signature_error_class"],
                         "unknown_key")
        # malformed signature -> transport/canonicalisation
        bad = dict(self.receipt, signature="!!!")
        code, v = req(
            "POST", "/public/tenants/dec25-tenant/verify",
            {"receipt": bad}, secret=None)
        self.assertEqual(v["signature_error_class"],
                         "transport_canonicalisation")
        # duplicate keys -> ambiguous_parse
        raw = ('{"version":2,"version":2,"key_id":"k1",'
               '"signature":"'
               + self.receipt["signature"] + '"}')
        code, v = req(
            "POST", "/public/tenants/dec25-tenant/verify",
            {"receipt": raw}, secret=None)
        self.assertEqual(v["verdict_code"], "ambiguous_parse")

    def test_key_history_and_feature_asks(self):
        code, body = req(
            "GET", "/public/tenants/dec25-tenant/key-history",
            secret=None)
        self.assertEqual(code, 200)
        events = [h["event"] for h in body["history"]]
        self.assertIn("registered", events)
        self.assertEqual(
            len(body["history"][0]["key_fingerprint"]), 64)
        code, fa = req("GET", "/feature-asks?format=json",
                       secret=None)
        self.assertEqual(fa["updated"], "2026-12-25")
        self.assertIn("receipt_not_found_exact", fa)
        for ask in fa["asks"]:
            self.assertIn("ask_logged", ask)
            self.assertIn("re_read_due", ask)
            if ask["status"] != "shipped":
                self.assertEqual(ask["re_read_due"],
                                 "2027-01-07")
        code, docs = req("GET", "/docs", secret=None)
        self.assertIn("receipt_not_found", docs)
        self.assertIn("transport_canonicalisation", docs)


if __name__ == "__main__":
    unittest.main(verbosity=2)
