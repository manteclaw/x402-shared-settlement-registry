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


class TestFlatAnchorForm(unittest.TestCase):
    """anchor:{status,payload_ascii,expected_root} present
    even when unanchored (Dec 29, 2026 hemeis form)."""

    CP = {"checkpoint_seq": 11,
          "checkpoint_hash": "b5" * 32,
          "record_count": 313,
          "merkle_root": "52" * 32}
    PAYLOAD = "x402ckpt:v1:" + "b5" * 32 + ":11:313"

    def test_unanchored_present_not_absent(self):
        a = rs.ckpt_normalize_anchor(None, self.CP)
        self.assertEqual(a["status"], "unanchored")
        self.assertEqual(a["payload_ascii"], self.PAYLOAD)
        self.assertEqual(a["expected_root"], "52" * 32)
        # nested detail unchanged for existing verifiers
        self.assertEqual(a["base"]["status"], "not_anchored")
        self.assertEqual(a["base"]["payload_ascii"],
                         self.PAYLOAD)
        self.assertEqual(a["ots"]["bitcoin"]["status"],
                         "not_anchored")

    def test_pending_ots_is_unanchored(self):
        a = rs.ckpt_normalize_anchor(
            {"ots": {"status": "pending"},
             "base": {"status": "not_anchored"}}, self.CP)
        self.assertEqual(a["status"], "unanchored")

    def test_base_leg_anchored(self):
        a = rs.ckpt_normalize_anchor(
            {"base": {"status": "anchored",
                      "tx_hash": "0x" + "ab" * 32},
             "ots": {"status": "pending"}}, self.CP)
        self.assertEqual(a["status"], "anchored")
        self.assertEqual(a["payload_ascii"], self.PAYLOAD)
        self.assertEqual(a["expected_root"], "52" * 32)

    def test_ots_bitcoin_leg_anchored(self):
        a = rs.ckpt_normalize_anchor(
            {"ots": {"status": "bitcoin_anchored",
                     "bitcoin_heights": [981467]},
             "base": {"status": "not_anchored"}}, self.CP)
        self.assertEqual(a["status"], "anchored")

    def test_stale_stored_flat_fields_not_trusted(self):
        a = rs.ckpt_normalize_anchor(
            {"status": "anchored",
             "payload_ascii": "x402ckpt:v1:stale:1:1",
             "expected_root": "00" * 32,
             "base": {"status": "not_anchored",
                      "payload_ascii": "x402ckpt:v1:stale:1:1"},
             "ots": {"status": "pending"}}, self.CP)
        self.assertEqual(a["status"], "unanchored")
        self.assertEqual(a["payload_ascii"], self.PAYLOAD)
        self.assertEqual(a["expected_root"], "52" * 32)
        self.assertEqual(a["base"]["payload_ascii"],
                         self.PAYLOAD)

    def test_anchoring_status_mirrors_flat_form(self):
        cp = dict(self.CP, anchor={
            "ots": {"status": "pending"},
            "base": {"status": "not_anchored"}})
        st = rs.anchoring_status(cp)
        self.assertEqual(st["status"], "unanchored")
        self.assertEqual(st["payload_ascii"], self.PAYLOAD)
        self.assertEqual(st["expected_root"], "52" * 32)

    def test_known_checkpoint_4_reads_anchored(self):
        cp = {"checkpoint_seq": 4,
              "checkpoint_hash":
                  "c2eed8384f8a64643b9eb5f3d996c58ae8e351a"
                  "97302d7e5f992e9df84b4049d",
              "record_count": 141,
              "merkle_root": "52" * 32,
              "anchor": {"ots": {"status": "pending"},
                         "base": {"status": "not_anchored"}}}
        a = rs.ckpt_normalize_anchor(
            rs.apply_known_anchor(cp)["anchor"], cp)
        self.assertEqual(a["status"], "anchored")
        self.assertTrue(a["payload_ascii"].endswith(":4:141"))

    def test_records_export_and_checkpoint_carry_form(self):
        with tempfile.TemporaryDirectory() as td:
            store = rs.Store(os.path.join(td, "reg.sqlite3"))
            cp = store.build_checkpoint()
            self.assertEqual(cp["anchor"]["status"],
                             "unanchored")
            self.assertEqual(
                cp["anchor"]["expected_root"],
                cp["merkle_root"])
            self.assertEqual(
                cp["anchor"]["payload_ascii"],
                "x402ckpt:v1:%s:%d:%d" % (
                    cp["checkpoint_hash"],
                    cp["checkpoint_seq"],
                    cp["record_count"]))
            export = store.public_records_export(
                cp["checkpoint_seq"])
            self.assertEqual(export["anchor"]["status"],
                             "unanchored")
            self.assertEqual(
                export["anchor"]["expected_root"],
                export["merkle_root"])
            self.assertEqual(
                export["anchor"]["payload_ascii"],
                cp["anchor"]["payload_ascii"])


if __name__ == "__main__":
    unittest.main(verbosity=2)
