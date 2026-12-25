#!/usr/bin/env python3
"""Receipt mutation test: reference verifier vs hosted demo verify.

Feature ask rpl_84988d2ac784837e (siliconteahouse, Dec 22, 2026):
publish a test that takes a valid signed receipt, mutates one
field at a time (amount / recipient / settlement tx / signature),
and shows every mutation is REJECTED — by an independent local
(reference) verifier implementing the published canonical-form
rules, and by the hosted registry's demo verify endpoint.

Safety: this uses ONLY the public demo receipt from
GET https://manteclaw-x402-registry.fly.dev/demo.json
(namespace demo-example, zero payer, zero settlement hash,
throwaway demo key). No real tenant data, no payment, nothing
stored: POST /demo/verify is stateless and rate-limited.
--offline skips the hosted half (embedded copy of the demo
receipt, fetched 2026-12-25) and runs the reference half only.

Canonical form (published at /.well-known/receipt-key):
  version 2: JSON of the receipt without "signature", in
             transmitted key order, separators (",", ":"),
             UTF-8. Do NOT sort keys.
  version 1: same, but keys sorted.
Signature: Ed25519, base64 in the "signature" field.

Note on "recipient": the demo receipt has no payTo field (real
rail receipts bind pay_to). The recipient mutation is therefore
tested two ways: (a) payer changed to a different address, and
(b) a payTo field injected — both alter the signed bytes and
must reject. A mutation test on a real receipt would mutate
pay_to directly; the mechanism (any signed-field change breaks
the signature) is identical.

Exit code 0 iff the unmutated receipt verifies on both halves
run and every mutation is rejected on both. Anything else is a
FAIL worth investigating, printed in full.
"""
import argparse
import base64
import copy
import hashlib
import json
import sys
import urllib.request

REGISTRY = "https://manteclaw-x402-registry.fly.dev"

# Embedded fallback (fetched from /demo.json 2026-12-25) so the
# reference half runs offline; --offline uses this, otherwise the
# live demo receipt is fetched and compared field-for-field.
DEMO_PUBLIC_KEY_B64 = "O9d4G0iFzxfD/kl4rJboy7h63AxgZ+qSnLZVpFChFtY="
DEMO_RECEIPT = {
    "version": 2, "key_id": "demo-key-1",
    "namespace": "demo-example", "call_id": "demo-call-0001",
    "network": "eip155:8453", "resource": "/demo/example",
    "amount": "0.01", "asset": "USDC",
    "payer": "0x0000000000000000000000000000000000000000",
    "settlement_hash": "0x" + "00" * 32,
    "ts": "2026-12-23T00:00:00Z", "demo": True,
    "note": "DEMO ONLY - illustrative receipt, not a real "
            "settlement or payment",
    "signature": "bVfIFrQO2lrUr3YQwkIRR0TDZs4eobItjN2qMDP0wIFJeE"
                 "j14H6yIuqPg9/6RrSTKhOHXqIeTi6WGu0UP8H4AA=="}


# --- reference verifier (published rules, verify-only) ---

def canonical_form(receipt):
    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    return json.dumps(
        unsigned, separators=(",", ":"), ensure_ascii=False,
        sort_keys=(receipt.get("version") == 1)).encode("utf-8")


def ed25519_verify(pub, sig, msg):
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PublicKey)
        from cryptography.exceptions import InvalidSignature
        try:
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, msg)
            return True
        except InvalidSignature:
            return False
    except ImportError:
        pass
    try:
        from nacl.signing import VerifyKey
        from nacl.exceptions import BadSignatureError
        try:
            VerifyKey(pub).verify(msg, sig)
            return True
        except BadSignatureError:
            return False
    except ImportError:
        pass
    return _verify_pure_python(pub, sig, msg)


# Pure-Python Ed25519 verification (RFC 8032 maths, verify-only)
# so the test has no hard dependency.
_Q = 2 ** 255 - 19
_L = 2 ** 252 + 27742317777372353535851937790883648493
_D = (-121665 * pow(121666, _Q - 2, _Q)) % _Q
_I = pow(2, (_Q - 1) // 4, _Q)


def _xrecover(y):
    xx = (y * y - 1) * pow(_D * y * y + 1, _Q - 2, _Q) % _Q
    x = pow(xx, (_Q + 3) // 8, _Q)
    if (x * x - xx) % _Q != 0:
        x = (x * _I) % _Q
    if x % 2 != 0:
        x = _Q - x
    return x


_BY = (4 * pow(5, _Q - 2, _Q)) % _Q
_B = [_xrecover(_BY) % _Q, _BY]


def _edwards(P, Q):
    x1, y1 = P
    x2, y2 = Q
    denom = pow(1 + _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    x3 = (x1 * y2 + x2 * y1) * denom % _Q
    denom = pow(1 - _D * x1 * x2 * y1 * y2, _Q - 2, _Q)
    y3 = (y1 * y2 + x1 * x2) * denom % _Q
    return [x3, y3]


def _scalarmult(P, e):
    if e == 0:
        return [0, 1]
    Q = _scalarmult(P, e // 2)
    Q = _edwards(Q, Q)
    if e & 1:
        Q = _edwards(Q, P)
    return Q


def _decode_point(s):
    y = int.from_bytes(s, "little") & ((1 << 255) - 1)
    sign = (s[31] >> 7) & 1
    x = _xrecover(y)
    if (x & 1) != sign:
        x = _Q - x
    return [x, y]


def _verify_pure_python(pub, sig, msg):
    if len(sig) != 64 or len(pub) != 32:
        return False
    try:
        R = _decode_point(sig[:32])
        A = _decode_point(pub)
    except Exception:
        return False
    S = int.from_bytes(sig[32:], "little")
    if S >= _L:
        return False
    h = int.from_bytes(
        hashlib.sha512(sig[:32] + pub + msg).digest(), "little")
    return _scalarmult(_B, S) == _edwards(R, _scalarmult(A, h))


def reference_verify(receipt, pub_b64):
    """True iff the signature verifies under the published rules."""
    try:
        sig = base64.b64decode(receipt.get("signature") or "",
                               validate=True)
        pub = base64.b64decode(pub_b64, validate=True)
    except Exception:
        return False
    if len(sig) != 64 or len(pub) != 32:
        return False
    return ed25519_verify(pub, sig, canonical_form(receipt))


# --- hosted demo verify ---

def _http_json(url, payload=None):
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode() if payload is not None
        else None,
        headers={"Content-Type": "application/json",
                 "User-Agent": "receipt-mutation-test"})
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.loads(resp.read())


def hosted_verify(receipt):
    """(valid, reason) from POST /demo/verify; stateless."""
    d = _http_json(REGISTRY + "/demo/verify", {"receipt": receipt})
    return bool(d.get("valid")), d.get("reason") or d.get("verdict")


def mutations(receipt):
    """(name, mutated_receipt) — one signed field changed each."""
    out = []
    m = copy.deepcopy(receipt)
    m["amount"] = "0.02" if receipt.get("amount") != "0.02" else "0.01"
    out.append((f"amount {receipt.get('amount')} -> {m['amount']}", m))
    m = copy.deepcopy(receipt)
    m["payer"] = "0x0000000000000000000000000000000000000001"
    out.append(("recipient-side payer -> 0x...0001", m))
    m = copy.deepcopy(receipt)
    m["payTo"] = "0x0000000000000000000000000000000000000001"
    out.append(("recipient payTo field injected 0x...0001", m))
    m = copy.deepcopy(receipt)
    m["settlement_hash"] = "0x" + "11" * 32
    out.append(("settlement_hash (tx) -> 0x1111...", m))
    m = copy.deepcopy(receipt)
    raw = bytearray(base64.b64decode(receipt["signature"]))
    raw[0] ^= 0x01
    m["signature"] = base64.b64encode(bytes(raw)).decode()
    out.append(("signature first byte flipped", m))
    m = copy.deepcopy(receipt)
    m["resource"] = "/demo/other"
    out.append(("resource -> /demo/other", m))
    return out


def main():
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--offline", action="store_true",
                    help="reference half only, embedded demo receipt")
    args = ap.parse_args()

    receipt, pub_b64 = DEMO_RECEIPT, DEMO_PUBLIC_KEY_B64
    if not args.offline:
        demo = _http_json(REGISTRY + "/demo.json")
        receipt = demo["receipt"]
        pub_b64 = demo["receipt_public_key_b64"]
        drift = receipt != DEMO_RECEIPT or pub_b64 != DEMO_PUBLIC_KEY_B64
        print(f"fetched live demo receipt from {REGISTRY}/demo.json"
              + (" (differs from embedded 2026-12-25 copy)"
                 if drift else " (matches embedded copy)"))
    else:
        print("offline: embedded demo receipt (fetched 2026-12-25)")

    failures = []

    def check(name, rcpt, expect_valid):
        ref = reference_verify(rcpt, pub_b64)
        line = (f"{name}: reference={'VALID' if ref else 'REJECT'}"
                f" (expected {'VALID' if expect_valid else 'REJECT'})")
        ok = ref == expect_valid
        if not args.offline:
            hosted, reason = hosted_verify(rcpt)
            line += (f" hosted={'VALID' if hosted else 'REJECT'}"
                     f" [{reason}]")
            ok = ok and hosted == expect_valid
        line += "  OK" if ok else "  *** FAIL ***"
        print(line)
        if not ok:
            failures.append(name)

    check("unmutated demo receipt", receipt, True)
    for name, mutated in mutations(receipt):
        check(f"mutated {name}", mutated, False)

    if failures:
        print(f"FAIL: {len(failures)} case(s) wrong: {failures}")
        return 1
    print("PASS: unmutated verifies; every mutation rejected"
          + (" (reference only)" if args.offline
             else " by both reference and hosted verify"))
    return 0


if __name__ == "__main__":
    sys.exit(main())
