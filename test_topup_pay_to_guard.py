#!/usr/bin/env python3
"""Treasury audit weakness 2: TOPUP_PAY_TO must be pinned to
Alex's main wallet, fail-closed at startup and quote time.

Run: python3 -m unittest test_topup_pay_to_guard -v
Offline; imports registry_server in subprocesses with a
throwaway env so a poisoned TOPUP_PAY_TO never touches prod.
"""
import os
import subprocess
import sys
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
MAIN_WALLET = "0xea0aad6dfa33d6ea4aec842c24d2015e3a4b3175"
ATTACKER = "0x000000000000000000000000000000000000dEaD"


def run_snippet(code, extra_env=None):
    env = dict(os.environ, UPTIME_PROBES_DISABLED="1",
               OTS_DISABLED="1")
    env.pop("TOPUP_PAY_TO", None)
    env.update(extra_env or {})
    return subprocess.run(
        [sys.executable, "-c", code], cwd=HERE, env=env,
        capture_output=True, text=True, timeout=60)


class TestTopupPayToGuard(unittest.TestCase):
    def test_default_pay_to_is_main_wallet(self):
        r = run_snippet(
            "import registry_server as s;"
            "print(s.topup_requirements('test')['payTo']);"
            "print(s.dataset_requirements('drop')['payTo'])")
        self.assertEqual(r.returncode, 0, r.stderr)
        self.assertEqual(r.stdout.split(),
                         [MAIN_WALLET, MAIN_WALLET])

    def test_poisoned_env_fails_at_import(self):
        r = run_snippet("import registry_server",
                        {"TOPUP_PAY_TO": ATTACKER})
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("TOPUP_PAY_TO mismatch", r.stderr)

    def test_case_variant_of_main_wallet_ok(self):
        r = run_snippet(
            "import registry_server as s;"
            "print(s.topup_requirements('test')['payTo'])",
            {"TOPUP_PAY_TO": MAIN_WALLET.upper().replace("0X", "0x")})
        self.assertEqual(r.returncode, 0, r.stderr)

    def test_quote_time_mutation_fails_closed(self):
        r = run_snippet(
            "import registry_server as s;"
            f"s.TOPUP_PAY_TO = {ATTACKER!r};"
            "s.topup_requirements('test')")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("TOPUP_PAY_TO mismatch", r.stderr)
        r = run_snippet(
            "import registry_server as s;"
            f"s.TOPUP_PAY_TO = {ATTACKER!r};"
            "s.dataset_requirements('pass')")
        self.assertNotEqual(r.returncode, 0)
        self.assertIn("TOPUP_PAY_TO mismatch", r.stderr)


if __name__ == "__main__":
    unittest.main()
