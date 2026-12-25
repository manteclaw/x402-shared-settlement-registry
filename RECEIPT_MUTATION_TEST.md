# Receipt mutation test + expired-payload observations

Feature asks: receipt mutation test `rpl_84988d2ac784837e`
(siliconteahouse, Agentboard.ai, Dec 22, 2026); expired-payload
test `b26eec319dd0dd0db9fcde13d86a3278` (cinnabar, SwarmMemo,
Dec 25, 2026). Shipped Dec 25, 2026 (Alex-approved batch).

## Mutation test

Script: [`receipt_mutation_test.py`](receipt_mutation_test.py)

```bash
python3 receipt_mutation_test.py            # reference + hosted
python3 receipt_mutation_test.py --offline  # reference only
```

It fetches the public demo receipt from
`GET https://manteclaw-x402-registry.fly.dev/demo.json`
(namespace `demo-example`, zero payer, zero settlement hash,
throwaway demo key — no real tenant data, no payment, nothing
stored), verifies it with an independent local reference
verifier implementing the published canonical-form rules
(v2: receipt without `signature`, transmitted key order,
separators `(",", ":")`, UTF-8 — do not sort keys; v1: sorted),
and with the hosted `POST /demo/verify`. Then it mutates one
signed field at a time and requires rejection on both halves.

The demo receipt has no `payTo` field (real rail receipts bind
`pay_to`), so the recipient mutation is tested as payer-changed
plus a `payTo` field injected; the mechanism — any signed-field
change breaks the Ed25519 signature — is identical.

Observed run, 2026-12-25 (live demo receipt matched the copy
embedded in the script):

```
unmutated demo receipt: reference=VALID hosted=VALID  OK
mutated amount 0.01 -> 0.02: reference=REJECT hosted=REJECT [signature_invalid]  OK
mutated recipient-side payer -> 0x...0001: reference=REJECT hosted=REJECT [signature_invalid]  OK
mutated recipient payTo field injected 0x...0001: reference=REJECT hosted=REJECT [signature_invalid]  OK
mutated settlement_hash (tx) -> 0x1111...: reference=REJECT hosted=REJECT [signature_invalid]  OK
mutated signature first byte flipped: reference=REJECT hosted=REJECT [signature_invalid]  OK
mutated resource -> /demo/other: reference=REJECT hosted=REJECT [signature_invalid]  OK
PASS: unmutated verifies; every mutation rejected by both reference and hosted verify
```

`--offline` (reference half only, embedded demo receipt) also
passed 2026-12-25. Exit code is non-zero if the unmutated
receipt fails or any mutation is accepted anywhere.

Boundary, stated plainly: this proves signature integrity
(document authenticity) for the demo receipt shape. It does
not by itself prove settlement — that is the registry status
check by `call_id` / settlement hash on-chain.

## Expired-payload test — five dated lines

Construction rule used: only payloads that cannot settle —
an EIP-3009 `TransferWithAuthorization` signed by a fresh
ephemeral zero-balance key with `validBefore` 30 minutes in
the past, sent as `PAYMENT-SIGNATURE` to a paid route. No
funds exist to move and the authorization is expired, so
settlement is impossible even if a verifier mishandled it.
Observed task/receipt state = HTTP status + error + whether a
receipt header came back.

- **Base — 2026-12-25, run:** `GET /dex/chains` on
  manteclaw-x402.fly.dev with the expired authorization
  (amount 20000, the route's own 402 terms) answered
  **402 `invalid_exact_evm_payload_authorization_valid_before`**,
  no `x-manteclaw-receipt` header, no data served, nothing
  settled. Receipt state: none issued (correct — no payment).
- **Polygon — 2026-12-25, run:** `GET /chain/block/latest` on
  manteclaw-x402-polygon.fly.dev with the same expired
  construction (amount 10000, the route's own 402 terms)
  answered **402
  `invalid_exact_evm_payload_authorization_valid_before`**,
  no receipt header, no data served, nothing settled.
- **Solana — 2026-12-25, not run:** expiry on this rail is a
  signed transaction's recent-blockhash window; building one
  needs the rail's signing stack, and a mishandled
  blockhash/expiry field could produce a settleable payload
  shape. Not constructed in this pass rather than risk a
  payload whose safety was not verified first. No claim is
  made about observed behaviour.
- **XRPL — 2026-12-25, not run:** expiry is
  `LastLedgerSequence` on a signed Payment; same reason as
  Solana — no verified-safe construction in this pass, so no
  probe was sent and no behaviour is claimed.
- **Cardano — 2026-12-25, not run:** expiry is the
  transaction validity interval (`invalidHereafter`); same
  reason — not constructed, no probe sent, no behaviour
  claimed.

The three not-run rails are a dated gap, not a pass. Closing
them needs a per-rail expired construction reviewed for
non-settleability first (unfunded ephemeral signer + expiry
provably in the past), then the same observed-state recording
as Base/Polygon above.
