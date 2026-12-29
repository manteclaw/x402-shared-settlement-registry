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
                   UPTIME_PROBES_DISABLED="1",
                   OTS_DISABLED="1",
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

    def test_internal_tenant_endpoints_reachable(self):
        # Regression (Dec 24, 2026): /tenant-stats,
        # /tenant-attribution and /observability handlers exist
        # below the _AUTHED_GET allowlist but were not in it, so
        # all three returned discovery 404 instead of 401/200.
        for path in ("/tenant-stats?hours=24",
                     "/tenant-attribution?namespace=nope-ns",
                     "/observability?hours=24"):
            code, _ = req("GET", path, secret=None)
            self.assertEqual(code, 401, path)
            code, _ = req("GET", path, secret="wrong")
            self.assertEqual(code, 401, path)
        code, body = req("GET", "/tenant-stats?hours=24")
        self.assertEqual(code, 200)
        self.assertEqual(body["window_hours"], 24.0)
        self.assertIn("real", body)
        self.assertIn("test", body)
        code, body = req(
            "GET", "/tenant-attribution?namespace=nope-ns")
        self.assertEqual(code, 200)
        self.assertEqual(body["exists"], False)
        code, body = req("GET", "/tenant-attribution")
        self.assertEqual(code, 400)
        self.assertEqual(body["error"], "namespace_required")
        code, body = req("GET", "/observability?hours=24")
        self.assertEqual(code, 200)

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

    def _mcp(self, method, params=None, mid=1):
        return req("POST", "/mcp",
                   {"jsonrpc": "2.0", "id": mid, "method": method,
                    "params": params or {}}, secret=None)

    def test_mcp_and_uptime(self):
        code, body = self._mcp("initialize", {
            "protocolVersion": "2025-03-26", "capabilities": {},
            "clientInfo": {"name": "test", "version": "0"}})
        self.assertEqual(code, 200)
        self.assertEqual(
            body["result"]["serverInfo"]["name"],
            "manteclaw-x402-registry")
        code, body = self._mcp("tools/list", mid=2)
        names = [t["name"] for t in body["result"]["tools"]]
        self.assertIn("registry_status", names)
        self.assertIn("verify_tenant_receipt", names)
        self.assertIn("rail_uptime", names)
        # no key-handling / write tools over MCP
        for banned in ("signup", "record", "topup", "used"):
            self.assertNotIn(banned, names)
        code, body = self._mcp("tools/call", {
            "name": "namespace_availability",
            "arguments": {"namespace": "some-free-name"}}, mid=3)
        self.assertFalse(body["result"]["isError"])
        self.assertTrue(
            body["result"]["structuredContent"]["available"])
        req("POST", "/records",
            {"fingerprint": "fp-mcp", "settlement_hash": "0xdef",
             "call_id": "call-mcp", "ts": "2026-01-01T00:00:00Z",
             "network": "eip155:137", "resource": "/example",
             "receipt": "{}"})
        code, body = self._mcp("tools/call", {
            "name": "settlement_status_preview",
            "arguments": {"call_id": "call-mcp"}}, mid=4)
        self.assertTrue(
            body["result"]["structuredContent"]["found"])
        # notification -> 202, empty body handled by raw request
        r = urllib.request.Request(
            BASE + "/mcp", method="POST",
            data=json.dumps(
                {"jsonrpc": "2.0",
                 "method": "notifications/initialized"}
            ).encode(),
            headers={"Content-Type": "application/json"})
        with urllib.request.urlopen(r, timeout=5) as resp:
            self.assertEqual(resp.status, 202)
            self.assertEqual(resp.read(), b"")
        code, body = req("GET", "/uptime.json", secret=None)
        self.assertEqual(code, 200)
        rails = [x["rail"] for x in body["services"]]
        self.assertEqual(rails, ["base", "solana", "xrpl",
                                 "cardano", "polygon",
                                 "registry"])
        code, body = req("GET", "/.well-known/mcp.json",
                         secret=None)
        self.assertEqual(code, 200)
        self.assertIn("rail_uptime", body["tools"])

    def test_status_widget(self):
        # Task 4/8 (Dec 23, 2026): embeddable widget, honest
        # live numbers in HTML/SVG/JSON twins, no auth.
        code, body = req("GET", "/status-widget?format=json",
                         secret=None)
        self.assertEqual(code, 200)
        self.assertEqual(body["services_total"], 6)
        self.assertIn("finalized", body["finality"])
        self.assertEqual(
            body["records"]["total"],
            body["records"]["settlements_all_rails"]
            + body["records"]["tenant_records"])
        self.assertGreaterEqual(
            body["registry_uptime_seconds"], 0)
        self.assertIn("iframe", body["embed"])
        for path, needle in (
                ("/status-widget", "Finalized"),
                ("/status-widget?theme=light", "Records stored"),
                ("/status-widget.svg", "<svg"),
                ("/status-widget?format=svg", "Finalized:")):
            with urllib.request.urlopen(
                    BASE + path, timeout=5) as resp:
                self.assertEqual(resp.status, 200)
                text = resp.read().decode()
                self.assertIn(needle, text)
                if path == "/status-widget":
                    # the one frameable page
                    self.assertIn(
                        "frame-ancestors *",
                        resp.headers.get(
                            "Content-Security-Policy", ""))

    def test_not_found_is_unknown_not_denial(self):
        # Task 2/7 (Dec 23, 2026): missing call_id/record is
        # status unknown, settled null, never a denial.
        code, body = req(
            "GET", "/public/status?call_id=no-such-call-task2",
            secret=None)
        self.assertEqual(code, 404)
        self.assertEqual(body["error"], "receipt_not_found")
        self.assertFalse(body["found"])
        self.assertEqual(body["status"], "unknown")
        self.assertIsNone(body["settled"])
        self.assertIn("not a denial", body["note"])
        self.assertIn("backfill may be incomplete", body["note"])
        self.assertIn("does not prove", body["note"])
        code, body = req("GET", "/records?key=no-such-key-task2")
        self.assertEqual(code, 404)
        self.assertEqual(body["status"], "unknown")
        self.assertIsNone(body["settled"])
        self.assertIn("not a denial", body["note"])
        code, body = self._mcp("tools/call", {
            "name": "settlement_status_preview",
            "arguments": {"call_id": "no-such-call-task2"}}, mid=9)
        out = body["result"]["structuredContent"]
        self.assertFalse(out["found"])
        self.assertEqual(out["status"], "unknown")
        self.assertIsNone(out["settled"])
        self.assertIn("not a denial", out["note"])
        # lookup UI carries the same plain wording
        with urllib.request.urlopen(
                BASE + "/receipts/lookup", timeout=5) as resp:
            page = resp.read().decode()
        self.assertIn("not found is not a denial", page)
        self.assertIn("Status unknown", page)

    def test_demo_and_signup_checklist(self):
        def raw(path):
            with urllib.request.urlopen(BASE + path,
                                        timeout=5) as resp:
                return resp.status, resp.read().decode()
        for path in ("/demo", "/sample"):
            code, body = raw(path)
            self.assertEqual(code, 200)
            self.assertIn("illustrative only", body)
            self.assertIn("not a real tenant", body)
        code, body = req("GET", "/demo.json", secret=None)
        self.assertEqual(code, 200)
        self.assertTrue(body["demo"])
        code, verdict = req(
            "POST", "/demo/verify",
            {"receipt": body["receipt"]}, secret=None)
        self.assertTrue(verdict["valid"])
        tampered = dict(body["receipt"], amount="9.99")
        code, verdict = req(
            "POST", "/demo/verify",
            {"receipt": tampered}, secret=None)
        self.assertFalse(verdict["valid"])
        # demo names are reserved, never real tenants
        code, avail = req(
            "GET", "/v1/namespaces/demo/availability",
            secret=None)
        self.assertFalse(avail["available"])
        code, page = raw("/signup")
        self.assertEqual(code, 200)
        for needle in ("Signup \u2192 first write", "ck1", "ck4",
                       "markCheck(2)", "/demo"):
            self.assertIn(needle, page)


class TestFreeClaimBinding(unittest.TestCase):
    """Free-claim binding record (Dec 23, 2026): namespace +
    wallet + root stored at bind; public form omits wallet;
    legacy rows backfilled with source='legacy'."""

    def test_bind_record_public_form_and_legacy(self):
        sys.path.insert(0, HERE)
        import registry_server as rs
        tmp = tempfile.mkdtemp()
        db = os.path.join(tmp, "reg.sqlite3")
        store = rs.Store(db)
        wallet = "0x" + "ab" * 20
        self.assertIsNotNone(store.create_tenant("claim-ns"))
        self.assertIsNone(store.free_claim_record("claim-ns"))
        bound, granted = store.bind_wallet("claim-ns", wallet)
        self.assertTrue(bound and granted)
        rec = store.free_claim_record("claim-ns")
        self.assertEqual(rec["wallet"], wallet)
        self.assertEqual(rec["records"], 100)
        self.assertEqual(rec["source"], "bind")
        self.assertEqual(
            rec["root"],
            rs.free_claim_root("claim-ns", wallet, 100,
                               rec["claimed_epoch"]))
        pub = store.free_claim_record("claim-ns", public=True)
        self.assertNotIn("wallet", pub)
        self.assertEqual(pub["root"], rec["root"])
        # allowance (owner surface) carries the full record
        self.assertEqual(
            store.tenant_allowance("claim-ns")["free_claim"]
            ["root"], rec["root"])
        # same wallet, second namespace: no second grant, and
        # the record says claimed elsewhere without naming it
        self.assertIsNotNone(store.create_tenant("claim-ns-2"))
        bound, granted = store.bind_wallet("claim-ns-2", wallet)
        self.assertTrue(bound)
        self.assertFalse(granted)
        other = store.free_claim_record("claim-ns-2")
        self.assertTrue(other["claimed_on_other_namespace"])
        self.assertNotIn("root", other)
        # legacy row (root NULL, as pre-Dec-23 claims were):
        # reopening the store backfills root, marked legacy
        legacy_wallet = "0x" + "cd" * 20
        store.create_tenant("legacy-ns")
        store._db.execute(
            "INSERT INTO free_claims (wallet, namespace, epoch)"
            " VALUES (?,?,?)",
            (legacy_wallet, "legacy-ns", 1766000000.5))
        store._db.commit()
        store2 = rs.Store(db)
        legacy = store2.free_claim_record("legacy-ns")
        self.assertEqual(legacy["source"], "legacy")
        self.assertEqual(legacy["records"], 100)
        self.assertEqual(
            legacy["root"],
            rs.free_claim_root("legacy-ns", legacy_wallet, 100,
                               1766000000.5))


class TestOnboardingNudge(unittest.TestCase):
    """Tenant onboarding nudge (Dec 23, 2026, Task 3/8):
    state-aware next step in allowance/signup/bind, signup
    checklist hint, verify-page owner hint. In-app only."""

    def test_next_step_tracks_state(self):
        sys.path.insert(0, HERE)
        import registry_server as rs
        tmp = tempfile.mkdtemp()
        store = rs.Store(os.path.join(tmp, "reg.sqlite3"))
        store.create_tenant("nudge-ns")
        ob = store.tenant_onboarding("nudge-ns")
        self.assertEqual(ob["next_step"]["id"], "bind_wallet")
        self.assertFalse(ob["complete"])
        self.assertIn("no email", ob["contact"])
        # allowance carries the same block (counts surface)
        self.assertEqual(
            store.tenant_allowance("nudge-ns")["onboarding"]
            ["next_step"]["id"], "bind_wallet")
        wallet = "0x" + "ef" * 20
        bound, granted = store.bind_wallet("nudge-ns", wallet)
        self.assertTrue(bound and granted)
        ob = store.tenant_onboarding("nudge-ns")
        self.assertEqual(
            ob["next_step"]["id"], "write_test_record")
        self.assertTrue(ob["steps"]["free_records_claimed"])
        # first record -> register receipt key is next
        store.tenant_record("nudge-ns", {
            "fingerprint": "fp-nudge", "call_id": "c-nudge",
            "settlement_hash": "0x1",
            "ts": "2026-12-23T00:00:00Z",
            "network": "eip155:8453", "resource": "/t",
            "payer": wallet, "receipt": ""})
        ob = store.tenant_onboarding("nudge-ns")
        self.assertEqual(
            ob["next_step"]["id"], "register_receipt_key")
        self.assertIn("/verify/nudge-ns",
                      ob["next_step"]["prompt"])
        # verify page names the same missing step for owner
        page = rs.verify_page(
            "nudge-ns", store.public_tenant_badge("nudge-ns"))
        self.assertIn("For the namespace owner", page)
        self.assertIn("/v1/tenants/nudge-ns/keys", page)
        # register key -> complete/live
        import base64 as _b64
        store.tenant_register_receipt_key(
            "nudge-ns", "k1",
            _b64.b64encode(b"\x01" * 32).decode())
        ob = store.tenant_onboarding("nudge-ns")
        self.assertEqual(ob["next_step"]["id"], "live")
        self.assertTrue(ob["complete"])
        # claimed-elsewhere namespace: bound, 0 allowance
        store.create_tenant("nudge-ns-2")
        store.bind_wallet("nudge-ns-2", wallet)
        self.assertEqual(
            store.tenant_onboarding("nudge-ns-2")
            ["next_step"]["id"], "top_up")
        # signup page JS consumes the onboarding block
        self.assertIn("a.onboarding", rs.SIGNUP_PAGE)
        self.assertIn("next_step.prompt", rs.SIGNUP_PAGE)



class TestProofWall(unittest.TestCase):
    """Paid-call proof wall (Dec 23, 2026, Task 5/8): snapshot
    settlements serve at /proof + /public/proof.json with honest
    labels; own-wallet records are separate + excluded; full
    payer addresses refused, tx hashes allowed."""

    @classmethod
    def setUpClass(cls):
        TestRegistry.setUpClass.__func__(cls)

    @classmethod
    def tearDownClass(cls):
        TestRegistry.tearDownClass.__func__(cls)

    def _html(self, path):
        with urllib.request.urlopen(BASE + path, timeout=5) as r:
            return r.status, r.read().decode()

    def test_proof_wall(self):
        snap = {
            "generated_at": "2026-12-23T00:00:00Z",
            "source": "test",
            "totals": {"settlements": 3, "usd": 0.03,
                       "ranked_settlements": 1, "ranked_usd": 0.01,
                       "ranked_payers": 1, "prober_settlements": 2,
                       "prober_usd": 0.02, "unknown_settlements": 1,
                       "identified_buyers": 0,
                       "task_incentivized_settlements": 0},
            "rows": [], "excluded": {},
            "settlements": [
                {"ts": "2026-12-23T01:00:00Z", "rail": "base",
                 "label": "unknown",
                 "payer_truncated": "0x20bba313…",
                 "amount_atomic": 10000, "currency": "USDC",
                 "amount_usd": 0.01, "tx": "0x" + "ab" * 32,
                 "tx_url": "https://basescan.org/tx/0x"
                           + "ab" * 32},
                {"ts": "2026-12-14T01:00:00Z", "rail": "base",
                 "label": "prober",
                 "payer_truncated": "0x171d8021…",
                 "amount_atomic": 10000, "currency": "USDC",
                 "amount_usd": 0.01, "tx": "0x" + "cd" * 32,
                 "tx_url": None},
                {"ts": "2026-12-14T00:00:00Z", "rail": "base",
                 "label": "prober",
                 "payer_truncated": "0x171d8021…",
                 "amount_atomic": 10000, "currency": "USDC",
                 "amount_usd": 0.01, "tx": "0x" + "ef" * 32,
                 "tx_url": None},
            ],
        }
        code, body = req("POST", "/payer-leaderboard", snap)
        self.assertEqual(code, 200)
        self.assertEqual(body["settlements"], 3)
        # Full EVM address anywhere is refused (tx hash is not).
        bad = dict(snap, note="0x" + "a" * 40)
        code, _ = req("POST", "/payer-leaderboard", bad)
        self.assertEqual(code, 400)
        # Own-wallet record: separate, excluded, truncated.
        import base64 as _b64
        receipt = _b64.b64encode(json.dumps(
            {"amount": "0.01", "asset": "USDC"}).encode()).decode()
        code, _ = req("POST", "/records", {
            "fingerprint": "fp-own-proof",
            "settlement_hash": "0x" + "12" * 32,
            "call_id": "c-own-proof",
            "ts": "2026-12-23T02:00:00Z", "network": "eip155:8453",
            "resource": "/chain/block/latest", "receipt": receipt,
            "payer": "0xd2cD1e4beEd4D24C8e4864e5fcd62C8492C2c983"})
        self.assertEqual(code, 200)
        code, feed = req("GET", "/public/proof.json", secret=None)
        self.assertEqual(code, 200)
        self.assertEqual(feed["totals"]["settlements"], 3)
        self.assertEqual(
            feed["breakdown_by_label"]["prober"]["settlements"], 2)
        self.assertEqual(
            feed["breakdown_by_label"]["incentivized"]
            ["settlements"], 0)
        self.assertEqual(feed["identified_buyers"], 0)
        self.assertEqual(feed["own_wallet_tests"]["count"], 1)
        self.assertTrue(
            feed["own_wallet_tests"]["excluded_from_totals"])
        self.assertNotIn("0xd2cD1e4beEd4D24C8e4864e5fcd62C8492C2c983",
                         json.dumps(feed))
        for path in ("/proof", "/proof?label=prober",
                     "/proof?label=own-wallet-test", "/payers",
                     "/llms.txt", "/.well-known/ai-catalog.json"):
            code, page = self._html(path)
            self.assertEqual(code, 200, path)
            self.assertIn("/proof", page, path)
        _, page = self._html("/proof")
        self.assertIn("reconciled", page)
        self.assertIn("identified buyers: 0", page)


class TestChangelog(unittest.TestCase):
    """Changelog (Dec 23, 2026, Task 5/8): /changelog derives from
    FEATURE_ASKS_DATA shipped/partial entries; signup prefill."""

    @classmethod
    def setUpClass(cls):
        TestRegistry.setUpClass.__func__(cls)

    @classmethod
    def tearDownClass(cls):
        TestRegistry.tearDownClass.__func__(cls)

    def test_changelog(self):
        code, d = req("GET", "/changelog?format=json", secret=None)
        self.assertEqual(code, 200)
        self.assertEqual(d["source"], "/feature-asks")
        self.assertEqual(d["counts"]["shipped"], 36)  # Dec 25, 2026 increments + OTS/Base anchor shipped
        self.assertEqual(d["counts"]["partial"], 0)
        self.assertEqual(len(d["entries"]), 36)
        dates = [e["shipped_date"] for e in d["entries"]]
        self.assertEqual(dates, sorted(dates, reverse=True))
        self.assertTrue(all(e["status"] in ("shipped", "partial")
                            for e in d["entries"]))
        with urllib.request.urlopen(BASE + "/changelog",
                                    timeout=5) as r:
            page = r.read().decode()
        self.assertIn("/feature-asks", page)
        self.assertIn("/proof", page)
        with urllib.request.urlopen(BASE + "/feature-asks",
                                    timeout=5) as r:
            self.assertIn("/changelog", r.read().decode())
        code, status = req("GET", "/status", secret=None)
        self.assertEqual(status["links"]["changelog"], "/changelog")
        with urllib.request.urlopen(BASE + "/signup",
                                    timeout=5) as r:
            signup = r.read().decode()
        self.assertIn("URLSearchParams(location.search)", signup)


class TestSla(unittest.TestCase):
    """Endpoint SLA (Dec 23, 2026, Task 5): /sla + /sla.json
    measured windows; honest insufficient/partial states."""

    @classmethod
    def setUpClass(cls):
        TestRegistry.setUpClass.__func__(cls)

    @classmethod
    def tearDownClass(cls):
        TestRegistry.tearDownClass.__func__(cls)

    def test_sla_page_and_json(self):
        # Probes disabled in the test env: current unknown,
        # zero samples, every window partial/insufficient --
        # never an invented percentage.
        code, d = req("GET", "/sla.json", secret=None)
        self.assertEqual(code, 200)
        self.assertEqual([r["rail"] for r in d["rails"]],
                         ["base", "solana", "xrpl",
                          "cardano", "polygon"])
        for r in d["rails"]:
            self.assertEqual(sorted(r["windows"]),
                             ["1h", "24h", "30d", "7d"])
            for w in r["windows"].values():
                self.assertEqual(w["samples"], 0)
                self.assertIsNone(w["success_pct"])
                self.assertTrue(w["partial"])
        self.assertIn("not a contractual SLA",
                      d["guarantee"])
        self.assertIn("Sampling", d["method"])
        with urllib.request.urlopen(BASE + "/sla",
                                    timeout=5) as resp:
            self.assertEqual(resp.status, 200)
            page = resp.read().decode()
        self.assertIn("endpoint SLA", page)
        self.assertIn("insufficient data", page)
        self.assertIn("/sla.json", page)
        code, status = req("GET", "/status", secret=None)
        self.assertEqual(status["links"]["sla"], "/sla")

    def test_uptime_probe_windows_math(self):
        import registry_server as rs
        tmp = tempfile.mkdtemp()
        store = rs.Store(os.path.join(tmp, "sla.sqlite3"))
        now = 1_800_000_000.0
        svc = lambda st: [{"rail": "base", "status": st,
                           "http_status": 200,
                           "latency_ms": 100}]
        # unknown never recorded; throttle <50s
        self.assertEqual(
            store.record_uptime_probes(now, svc("unknown")), 0)
        self.assertEqual(
            store.record_uptime_probes(now, svc("operational")), 1)
        self.assertEqual(
            store.record_uptime_probes(
                now + 10, svc("operational")), 0)
        self.assertEqual(
            store.record_uptime_probes(now + 60, svc("down")), 1)
        self.assertEqual(
            store.record_uptime_probes(
                now + 120, svc("operational")), 1)
        win = store.uptime_windows(
            now + 120, (("1h", 3600), ("30d", 30 * 86400)))
        h = win["windows"]["1h"]["base"]
        self.assertEqual(h["samples"], 3)
        self.assertEqual(h["operational"], 2)
        self.assertEqual(h["down"], 1)
        self.assertAlmostEqual(h["success_pct"], 66.667, places=3)
        self.assertTrue(h["partial"])  # sampling just began
        self.assertTrue(
            win["windows"]["30d"]["base"]["partial"])


class TestCheckpointDispute(unittest.TestCase):
    """Checkpoint anchoring + dispute neighbours (Dec 24, 2026):
    leaf-only export recomputes the root, inclusion proof
    verifies, signed dispute intake per hand, operator
    countersign, neighbour_root covers entries."""

    @classmethod
    def setUpClass(cls):
        TestRegistry.setUpClass.__func__(cls)
        import base64 as _b64
        import hashlib as _hl
        cls.b64 = _b64
        cls.hl = _hl
        # Test-only keys (private key 1 and 2; never funded).
        cls.payer = "0x7E5F4552091A69125d5DfCb7b8C2659029395Bdf"
        receipt = _b64.b64encode(json.dumps({
            "amount": "10000", "asset": "USDC",
            "key_id": "test-key"}).encode()).decode()
        for i, cid in enumerate(("ckpt-call-1", "ckpt-call-2")):
            code, body = req("POST", "/records", {
                "fingerprint": f"ckpt-fp-{i}",
                "settlement_hash": "0x" + f"{i + 1:064x}",
                "call_id": cid,
                "ts": "2026-12-24T00:00:00Z",
                "network": "eip155:8453",
                "resource": "/example?secret=query-stripped",
                "receipt": receipt,
                "payer": cls.payer,
                "settlement_time": "2026-12-24T00:00:00Z"})
            assert code == 200, body

    @classmethod
    def tearDownClass(cls):
        TestRegistry.tearDownClass.__func__(cls)

    def _sign_eip191(self, priv, message):
        # Minimal secp256k1 signing for tests (deterministic k,
        # low-s). Server recover_address is the verifier.
        import registry_server as rs
        mb = message.encode()
        digest = rs.keccak256(
            b"\x19Ethereum Signed Message:\n"
            + str(len(mb)).encode() + mb)
        z = int.from_bytes(digest, "big")
        n, p = rs._N, rs._P
        k = int.from_bytes(self.hl.sha256(
            priv.to_bytes(32, "big") + digest).digest(),
            "big") % (n - 1) + 1
        point = rs._pt_mul(k, rs._G)
        r = point[0] % n
        s = (pow(k, -1, n) * (z + r * priv)) % n
        v = 27 + (point[1] & 1)
        if s > n // 2:
            s = n - s
            v = 55 - v
        return "0x" + (r.to_bytes(32, "big")
                       + s.to_bytes(32, "big")
                       + bytes([v])).hex()

    def _entry(self, call_id, leaf_hash, prev, kind, hand,
               signer, priv=None, statement="test dispute",
               reason="not_delivered"):
        import registry_server as rs
        from datetime import datetime, timezone
        entry = {
            "version": rs.DISPUTE_VERSION,
            "call_id": call_id,
            "settlement_leaf_hash": leaf_hash,
            "settlement_unchanged": True,
            "kind": kind,
            "date": datetime.now(timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ"),
            "hand": hand,
            "signer": signer,
            "reason_code": reason if kind == "dispute_opened"
                           else None,
            "statement": statement,
            "evidence_hash": None,
            "prev_entry_hash": prev,
            "signature": {"scheme": "eip191",
                          "value": "0x" + "00" * 65},
        }
        entry["entry_hash"] = rs.dispute_entry_hash(entry)
        if priv is not None:
            entry["signature"] = {
                "scheme": "eip191",
                "value": self._sign_eip191(
                    priv,
                    rs.dispute_signing_payload(entry).decode())}
        return entry

    def _merkle(self, hashes):
        if not hashes:
            return self.hl.sha256(b"").hexdigest()
        level = list(hashes)
        while len(level) > 1:
            nxt = [self.hl.sha256(
                b"\x01" + level[i] + level[i + 1]).digest()
                for i in range(0, len(level) - 1, 2)]
            if len(level) % 2:
                nxt.append(level[-1])
            level = nxt
        return level[0].hex()

    def test_checkpoint_export_and_proof(self):
        code, body = req("GET", "/public/checkpoint/latest",
                         secret=None)
        self.assertEqual(code, 200)
        cp = body["checkpoint"]
        self.assertGreaterEqual(cp["record_count"], 2)
        self.assertEqual(cp["anchor"]["base"]["status"],
                         "not_anchored")
        # flat hemeis form present even when unanchored
        self.assertEqual(cp["anchor"]["status"], "unanchored")
        self.assertEqual(cp["anchor"]["expected_root"],
                         cp["merkle_root"])
        self.assertEqual(
            cp["anchor"]["payload_ascii"],
            body["anchor_payload_ascii"])
        self.assertEqual(body["anchoring_status"]["status"],
                         "unanchored")
        self.assertEqual(
            body["anchoring_status"]["expected_root"],
            cp["merkle_root"])
        self.assertIn("neighbour_root", cp)
        code, export = req(
            "GET", "/public/records.json?checkpoint_seq="
            + str(cp["checkpoint_seq"]), secret=None)
        self.assertEqual(code, 200)
        leaf_hashes = []
        for rec in export["records"]:
            for forbidden in ("payer", "fingerprint",
                              "receipt"):
                self.assertNotIn(forbidden, rec)
            leaf = {f: rec[f] for f in (
                "call_id", "rail", "network", "resource",
                "settlement_hash", "settlement_time",
                "amount", "asset")}
            self.assertNotIn("?", leaf["resource"] or "")
            leaf_hashes.append(self.hl.sha256(
                b"\x00" + json.dumps(
                    leaf, sort_keys=True,
                    separators=(",", ":")).encode()).digest())
        self.assertEqual(self._merkle(leaf_hashes),
                         cp["merkle_root"])
        self.assertEqual(export["anchor"]["status"],
                         "unanchored")
        self.assertEqual(export["anchor"]["expected_root"],
                         cp["merkle_root"])
        self.assertEqual(
            export["anchor"]["payload_ascii"],
            cp["anchor"]["payload_ascii"])
        code, status = req(
            "GET", "/public/status?call_id=ckpt-call-1&proof=1",
            secret=None)
        self.assertEqual(code, 200)
        proof = status["checkpoint_proof"]
        self.assertTrue(proof["available"])
        node = bytes.fromhex(proof["leaf_hash"])
        for step in proof["proof"]:
            sib = bytes.fromhex(step["hash"])
            node = self.hl.sha256(
                b"\x01" + (sib + node if step["side"] == "left"
                           else node + sib)).digest()
        self.assertEqual(node.hex(), proof["merkle_root"])
        self.assertEqual(proof["anchor"]["status"],
                         "unanchored")
        self.assertEqual(proof["anchor"]["expected_root"],
                         proof["merkle_root"])
        self.assertEqual(
            proof["anchor"]["payload_ascii"],
            cp["anchor"]["payload_ascii"])
        self.assertEqual(
            status["dispute_neighbours"]["lines"][-1],
            "Dispute neighbour: none recorded.")

    def test_dispute_intake_hands_and_neighbour_root(self):
        import registry_server as rs
        code, view = req("GET", "/public/disputes/ckpt-call-1",
                         secret=None)
        self.assertEqual(code, 200)
        self.assertEqual(view["dispute_state"], "none")
        leaf_hash = view["settlement_leaf_hash"]
        head = view["chain_head"]
        # unknown field rejected (strict schema)
        bad = self._entry("ckpt-call-1", leaf_hash, head,
                          "dispute_opened", "third_party",
                          self.payer, priv=1)
        bad["smuggled"] = "x"
        code, body = req("POST", "/public/disputes/ckpt-call-1",
                         bad, secret=None)
        self.assertEqual(code, 400)
        # bad signature rejected
        bad_sig = self._entry("ckpt-call-1", leaf_hash, head,
                              "dispute_opened", "third_party",
                              self.payer, priv=2)
        code, body = req("POST", "/public/disputes/ckpt-call-1",
                         bad_sig, secret=None)
        self.assertEqual(code, 401)
        # payer hand from non-payer rejected
        wrong_payer_addr = ("0x2B5AD5c4795c026514f8317c7a215E218DcC"
                            "D6cF")  # private key 2 address
        wrong = self._entry("ckpt-call-1", leaf_hash, head,
                            "dispute_opened", "payer",
                            wrong_payer_addr, priv=2)
        code, body = req("POST", "/public/disputes/ckpt-call-1",
                         wrong, secret=None)
        self.assertEqual(code, 401)
        # payer opens (valid)
        opened = self._entry("ckpt-call-1", leaf_hash, head,
                             "dispute_opened", "payer",
                             self.payer, priv=1,
                             statement="paid, not delivered")
        code, body = req("POST", "/public/disputes/ckpt-call-1",
                         opened, secret=None)
        self.assertEqual(code, 201, body)
        self.assertEqual(body["dispute_state"], "open")
        # idempotent replay
        code, body = req("POST", "/public/disputes/ckpt-call-1",
                         opened, secret=None)
        self.assertEqual(code, 200)
        self.assertTrue(body["already_recorded"])
        # operator resolve without secret refused
        resolve = self._entry(
            "ckpt-call-1", leaf_hash, opened["entry_hash"],
            "dispute_resolved", "operator", rs.OPERATOR_SIGNER,
            statement="refunded")
        resolve["signature"] = {"scheme": "ed25519",
                                "value": "countersign"}
        code, body = req("POST", "/public/disputes/ckpt-call-1",
                         resolve, secret=None)
        self.assertEqual(code, 403)
        # with secret: registry countersigns
        code, body = req("POST", "/public/disputes/ckpt-call-1",
                         resolve)
        self.assertEqual(code, 201, body)
        self.assertEqual(body["dispute_state"], "resolved")
        self.assertEqual(
            body["entry"]["signature"]["key_id"],
            rs.OPERATOR_SIGNER)
        # chain view: valid, signatures valid, same-size lines
        code, view = req("GET", "/public/disputes/ckpt-call-1",
                         secret=None)
        self.assertTrue(view["chain_valid"], view)
        self.assertTrue(all(e["signature_valid"]
                            for e in view["entries"]))
        self.assertIn("settlement unchanged",
                      view["lines"][1])
        # force checkpoint: neighbour_root covers both entries
        code, body = req("POST", "/checkpoints/build", {})
        self.assertEqual(code, 200)
        cp = body["checkpoint"]
        self.assertEqual(cp["neighbour_count"], 2)
        code, export = req(
            "GET", "/public/disputes.json?checkpoint_seq="
            + str(cp["checkpoint_seq"]), secret=None)
        self.assertEqual(
            self._merkle([bytes.fromhex(e["entry_hash"])
                          for e in export["entries"]]),
            cp["neighbour_root"])
        # settlement unchanged in status
        code, status = req(
            "GET", "/public/status?call_id=ckpt-call-1",
            secret=None)
        self.assertEqual(status["status"], "settled")
        self.assertEqual(
            status["dispute_neighbours"]["state"], "resolved")

    def test_zz_dispute_rate_limit(self):
        import registry_server as rs
        self.assertEqual(
            rs.RATE_LIMITS["dispute_write"]["limit"], 10)
        codes = []
        for _ in range(12):
            code, _body = req(
                "POST", "/public/disputes/ckpt-call-2",
                {"bogus": True}, secret=None)
            codes.append(code)
        self.assertIn(429, codes)


if __name__ == "__main__":
    unittest.main()
