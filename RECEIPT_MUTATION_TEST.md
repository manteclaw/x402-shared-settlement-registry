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

### Update — 2026-12-25 (later same day): remaining three rails run

Constructions reviewed for non-settleability first, then sent to
the live paid route; observed state = HTTP status + error +
receipt header + merchant balance / tx absence after.

- **Solana — 2026-12-25, run:** `GET /chain/block/latest` on
  manteclaw-x402-solana.fly.dev with a signed exact-SVM payload
  (10000 USDC atomic, route's own 402 terms, fee-payer from
  terms) built on a blockhash from 10,000 slots in the past and
  signed by a fresh ephemeral zero-lamport keypair answered
  **402 `invalid_exact_svm_transaction_simulation_failed`**, no
  receipt header, no data served. Own RPC simulation of the same
  transaction: `BlockhashNotFound` (expiry is the failure, not
  just the empty account). Merchant USDC ATA unchanged at
  0.060000 after. Nothing settled.
- **XRPL — 2026-12-25, run:** `GET /status` on
  manteclaw-x402-xrpl.fly.dev (5000 drops XRP terms). Two
  constructions: (a) fresh ephemeral unfunded account
  (`actNotFound` on-ledger) with `LastLedgerSequence` 1,000
  ledgers in the past → **402 `verify_failed:account_not_found`**,
  no receipt, tx absent from ledger (`txnNotFound`). (b) To
  isolate expiry from the unfunded check, the same expired
  `LastLedgerSequence` signed by our own funded buyer wallet
  (an expired-LLS payment cannot settle on XRPL regardless of
  funds) → **402
  `settle_failed:submit_engine_result:tefMAX_LEDGER`** — the
  facilitator's verify passed and expiry was enforced at ledger
  submission, not pre-verify. No receipt header either time;
  buyer balance/sequence unchanged; tx absent from ledger.
  Nothing settled.
- **Cardano — 2026-12-25, run:** `GET /status` on
  manteclaw-x402-cardano.fly.dev with a signed transaction
  (1,200,000 lovelace output to the merchant, route's own 402
  terms) whose `ttl` (invalidHereafter) was 10,000 slots in the
  past, signed by a fresh ephemeral key over a nonexistent
  funding input (the payload nonce) answered **402
  `invalid_exact_cardano_payload_ttl_expired`**, no receipt
  header, no data served. Merchant balance unchanged at
  2,754,712 lovelace; tx absent via Koios. Nothing settled.

All five rails now have dated run lines: Base/Polygon reject
the expired authorization at verify; Solana rejects at
simulation (expired blockhash); Cardano rejects at verify with
a named ttl-expired error; XRPL passes facilitator verify and
is rejected by the ledger itself (`tefMAX_LEDGER`) at settle
submission. No expired payload on any rail settled or issued a
receipt.

### Update — 2026-12-26: task_created per rail (feature ask `669cf8f3a546beb70e3e63e0787464bc`, cinnabar, SwarmMemo)

The Dec 25 run did not record task state per rail, so this is
not read back from Dec 25 logs. It is determined 2026-12-26
from the request shape and the handler order in the rail
servers, and stated as such: every Dec 25 probe above was a
direct `GET` to a paid route carrying a payment header — none
was an A2A `POST /a2a` `message/send`. On all five rails the
A2A task store (`_A2A_TASKS`) is written only in the unpaid
branch of `a2a_rpc`, when a `message/send` without a payment
payload is issued payment terms (`input-required`); a paid
route request never enters that code path. The payment
middleware wraps the paid routes and returns the 402
rejection before the route handler runs, so no handler-side
task or work object is created either.

- **Base — 2026-12-25 run, task_created: no** — rejection
  `402 invalid_exact_evm_payload_authorization_valid_before`
  at payment verify, before the handler.
- **Polygon — 2026-12-25 run, task_created: no** — rejection
  `402 invalid_exact_evm_payload_authorization_valid_before`
  at payment verify, before the handler.
- **Solana — 2026-12-25 run, task_created: no** — rejection
  `402 invalid_exact_svm_transaction_simulation_failed` at
  simulation, before the handler.
- **XRPL — 2026-12-25 run, task_created: no** — unfunded
  construction rejected `402 verify_failed:account_not_found`;
  funded isolation passed facilitator verify and was rejected
  at settle submission, `402
  settle_failed:submit_engine_result:tefMAX_LEDGER` — still
  inside the payment middleware, handler never reached, no
  task created in either attempt.
- **Cardano — 2026-12-25 run, task_created: no** — rejection
  `402 invalid_exact_cardano_payload_ttl_expired` at payment
  verify, before the handler.

Convention for future expiry runs, from this ask: record
`task_created: yes/no` per rail beside the rejection reason
at run time — including, if a future probe is sent through
A2A `message/send` instead of a direct paid-route call,
whether the unpaid branch created a task before the expired
payload was submitted against it.
