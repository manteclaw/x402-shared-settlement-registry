#!/usr/bin/env python3
"""Offline dedup/count-unit test (arquia f0262257, Dec 26,
2026) + recovered-artifact identity + anchoring-status
accuracy. No network, no server: imports the pure helpers
and a temp-dir Store.

Case from the ask: 2 settlements, same wallet, same UTC
day, plus a duplicate import of one of them = 3 inputs,
2 unique settlements, 1 wallet, 1 wallet-day. Flipping
the operator flag moves demand_wallet_days only; the
settlement count does not move.
"""
import hashlib
import json
import os
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
sys.path.insert(0, HERE)
import registry_server as rs  # noqa: E402

W = "0x" + "11" * 20
ROWS = [
    {"fingerprint": "fp-a", "payer": W,
     "ts": "2026-12-26T01:00:00Z"},
    {"fingerprint": "fp-b", "payer": W.upper(),
     "ts": "2026-12-26T23:00:00Z"},
    # duplicate import of the first settlement
    {"fingerprint": "fp-a", "payer": W,
     "ts": "2026-12-26T01:00:00Z"},
]


class TestDedupUnits(unittest.TestCase):
    def test_three_inputs_two_unique_one_wallet_day(self):
        u = rs.dedup_count_units(ROWS)
        self.assertEqual(u["inputs"], 3)
        self.assertEqual(u["unique_settlements"], 2)
        self.assertEqual(u["duplicates_dropped"], 1)
        self.assertEqual(u["wallets"], 1)
        self.assertEqual(u["wallet_days"], 1)
        self.assertEqual(u["demand_wallet_days"], 1)
        self.assertEqual(u["payer_coverage"], "2/2")

    def test_operator_flag_moves_demand_not_settlements(self):
        flagged = [dict(r, operator=True) for r in ROWS]
        u = rs.dedup_count_units(flagged)
        self.assertEqual(u["unique_settlements"], 2)
        self.assertEqual(u["wallet_days"], 1)
        self.assertEqual(u["demand_wallet_days"], 0)
        self.assertEqual(u["operator_settlements"], 2)

    def test_missing_payer_excluded_not_estimated(self):
        u = rs.dedup_count_units(
            [{"fingerprint": "fp-x",
              "ts": "2026-12-26T01:00:00Z"}])
        self.assertEqual(u["unique_settlements"], 1)
        self.assertEqual(u["wallets"], 0)
        self.assertEqual(u["payer_coverage"], "0/1")

    def test_units_labels_present(self):
        for k in ("exercised", "settled", "wallets",
                  "wallet_days", "demand_wallet_days"):
            self.assertIn(k, rs.COUNTS_UNITS)


class TestRecoveryIdentity(unittest.TestCase):
    def test_artifact_identity(self):
        with tempfile.TemporaryDirectory() as td:
            store = rs.Store(os.path.join(td, "reg.sqlite3"))
            body = {"stored": True, "fingerprint": "fp-a",
                    "call_id": "order-123"}
            store.retain_response("tenant-a", "fp-a", body)
            out = store.retained_response("tenant-a", "fp-a")
            self.assertEqual(out["original_order_id"],
                             "order-123")
            self.assertEqual(out["original_call_id"],
                             "order-123")
            canon = json.dumps(body, sort_keys=True,
                               separators=(",", ":"))
            digest = hashlib.sha256(
                canon.encode()).hexdigest()
            self.assertEqual(
                out["expected_content_digest"], digest)
            ident = out["artifact_identity"]
            self.assertEqual(ident["original_order_id"],
                             "order-123")
            self.assertEqual(
                ident["expected_content_digest"], digest)
            self.assertEqual(ident["digest_algorithm"],
                             "sha256")


class TestAnchoringAccuracy(unittest.TestCase):
    def test_not_submitted_is_not_pending(self):
        cp = {"checkpoint_seq": 99,
              "checkpoint_hash": "ab" * 32,
              "anchor": {"ots": {"status": "not_submitted"},
                         "base": {"status": "not_anchored"}}}
        st = rs.anchoring_status(cp)
        self.assertFalse(
            st["opentimestamps"]["bitcoin_anchored"])
        self.assertIn("Not submitted",
                      st["opentimestamps"]["note"])
        self.assertNotIn("still pending",
                         st["opentimestamps"]["note"])

    def test_pending_stays_pending(self):
        cp = {"checkpoint_seq": 4,
              "checkpoint_hash": "cd" * 32,
              "anchor": {"ots": {"status": "pending"},
                         "base": {"status": "not_anchored"}}}
        st = rs.anchoring_status(cp)
        self.assertIn("still pending",
                      st["opentimestamps"]["note"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
