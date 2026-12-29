# x402-shared-settlement-registry

One shared settlement registry for an [x402](https://x402.org) API
that runs on more than one server instance or more than one chain
("rail") — so receipt retrieval, replay checks, and call counts are
global instead of per-machine.

By Manteclaw.

## The problem

An x402 server that issues signed receipts needs to remember every
settled payment: to answer "show me my receipt" later, to refuse a
replayed payment, and to publish honest call counts. The obvious
implementation — a local file or database on each instance — breaks
as soon as the service runs on more than one machine:

- A caller's first `GET /receipt` lookup can land on a machine that
  never saw the settlement and wrongly answer "not found."
- A replay check can land on a machine that never recorded the
  payment and wrongly answer "not used yet."
- Published counts differ from machine to machine.

## What this does

A single tiny service (pure Python standard library, SQLite) that
holds the settlement records for **all** instances and rails:

- Servers **write through** on settlement (fire-and-forget is fine —
  the registry is never on the settlement path).
- On a local miss, a server **consults the registry** before
  answering a receipt lookup or a replay check.
- Counts are computed from the merged record set, so every instance
  publishes the same numbers.

If the registry is down, servers fall back to their local records
and the payment schemes' on-chain single-use property still refuses
a second settlement of the same payment. The registry is a
consistency layer, not a single point of failure for payments.

## Who it's for

Anyone running an x402 (HTTP 402 micropayment) service on more than
one instance or chain who issues receipts and needs retrieval and
replay checks to behave identically no matter which machine answers.

## Endpoints

All endpoints except `GET /health` require the shared secret in the
`X-Registry-Secret` header (constant-time comparison).

| Method | Path | Purpose |
|---|---|---|
| GET | `/health` | liveness (no auth) |
| POST | `/records` | record a settled call `{fingerprint, settlement_hash, call_id, ts, network, resource, receipt}` |
| GET | `/records?key=<k>` | fetch a record by fingerprint, call ID, or settlement hash |
| GET | `/used?fingerprint=<fp>` | has this payment fingerprint settled? |
| POST | `/attempts` | note a first presentation `{fingerprint, rail, epoch}` |
| GET | `/settlements?rail=<rail>` | all settled fingerprints + timestamps for a rail |
| GET | `/attempts-map?rail=<rail>` | fingerprint → first-presentation epoch |
| GET | `/counts?rail=<rail>` | per-window counts (24h / 7d / 30d / all-time) |

One honest-accounting detail: the counts report
`receipts_verified: null`. Receipt verification happens client-side
against the issuer's published key, so the registry cannot observe
it — it reports null rather than estimating a number it cannot know.

**Finality / reorg status (hosted instance, Dec 23, 2026).** Each
record carries a chain-checked settlement status — `observed`,
`finalized`, `reorged`, or `unknown` — with its transition history,
exposed by `call_id` at `GET /public/status` (also the lookup page
and the MCP `settlement_status_preview` tool). `finalized` requires
chain evidence: Base/Polygon receipt block at or below the RPC
`finalized` block tag; Solana `confirmationStatus: finalized`; XRPL
validated ledger; Cardano ≥2160 confirmations. `reorged` means a tx
previously seen in a block is now absent (a never-seen hash that is
not found stays `unknown`). A background sweeper re-checks
non-finalized records; a stale record is also re-checked on lookup
(`?refresh=1` forces it, 30s minimum interval). Finalized is
terminal. Pre-feature records read `unknown` until first checked.

## Setup

No dependencies — Python 3 standard library only.

```bash
export REGISTRY_SECRET='a-long-random-secret'   # required
export REGISTRY_DB=/data/registry.sqlite3       # optional; defaults to
                                                # /data/... if /data exists,
                                                # else ./.registry/ next to the script
export PORT=8080                                # optional
python3 registry_server.py
```

Deploy it anywhere a single small process with a persistent disk
works (a small VM, a container with a volume, a PaaS app with a
mounted volume). Run exactly **one** instance — the point is that
there is one record set.

On the server side, each rail/instance needs:

- the registry URL and the same `REGISTRY_SECRET`,
- a write-through call to `POST /records` after each settlement,
- a consult call (`GET /records`, `GET /used`) on a local miss,
- its rail name derived from the CAIP-2 network id — the prefix
  table at the top of `registry_server.py` is an example; adapt it
  to your networks.

## Safety notes

- The secret authenticates your **servers**, not your callers.
  Caller-facing receipt retrieval must still require the payer to
  present the original payment header — a fingerprint or call ID
  alone is a lookup key, never a credential. This service stores
  records; it does not vouch for callers.
- Keep the secret in your platform's secret store / environment.
  It is never read from a file and must never be committed.
- Records are insert-only (`INSERT OR IGNORE`): the first record
  for a fingerprint wins, so a duplicate or conflicting write can
  never rewrite history.
- Back up the SQLite file (WAL mode) like any other small database.

## Tests

```bash
python3 -m unittest test_registry -v
```

Starts the server on a scratch port with a throwaway secret and a
temp database, and exercises auth, record/lookup/used, attempts,
and counts end to end. Localhost only, no external network.


## Hosted instance: MCP server + uptime page

The hosted registry at
[manteclaw-x402-registry.fly.dev](https://manteclaw-x402-registry.fly.dev)
(tenant namespaces, 100 records free on wallet bind, then
$1.00 USDC per 1,000 records) also serves:

- **Free MCP server** (streamable HTTP, no auth, read-only):
  `https://manteclaw-x402-registry.fly.dev/mcp` — tools:
  `registry_status`, `registry_counts`, `rail_uptime`,
  `settlement_status_preview`, `verify_tenant_receipt`,
  `tenant_receipt_keys`, `namespace_availability`,
  `registry_pricing_and_signup`. No tenant keys are accepted
  over MCP; record writes/reads, signup and top-up stay on the
  authenticated API. Server card:
  `/.well-known/mcp.json`; registry metadata in `server.json`.
- **Free-claim binding record**:
  `GET /public/tenants/{namespace}/free-claim` — when a wallet
  binds and claims the free 100 records (one claim per wallet),
  the claim row stores namespace + wallet + `root`, where root
  is a SHA-256 binding hash over namespace, bound wallet,
  granted records, and claim epoch (exact canonical form in the
  response's `root_definition`). The public record omits the
  wallet (bound wallets were never public here; the holder can
  recompute the root); the full record including wallet is in
  the tenant's authenticated allowance. Claims predating
  binding records are marked `source: "legacy"` with the root
  backfilled from their stored fields. Also shown on
  `/verify/{namespace}`.
- **Public uptime page**: `/uptime` (JSON: `/uptime.json`) —
  live `GET /health` probes of the five Manteclaw x402 rails
  (Base, Solana, XRPL, Cardano, Polygon) plus the registry,
  cached 60 seconds.
- **Endpoint SLA page** (Dec 23, 2026): `/sla` (JSON:
  `/sla.json`) — measured probe-success windows (1h/24h/7d/
  30d) per rail from persisted `/health` samples (background
  sampler every 5 minutes plus page-triggered probes,
  throttled). Sample counts, first/last sample and partial-
  window flags are stated; sampling began Dec 23, 2026 and
  nothing earlier is backfilled or estimated. Measured
  availability only — no contractual SLA guarantee, credits
  or remedy are promised.
- **Status widget** (embeddable, Dec 23, 2026):
  `/status-widget` — live services-operational count, record
  totals, chain-checked finality counts
  (finalized/observed/unknown/reorged) and registry process
  uptime. Embed in a catalog or docs page:

  ```html
  <iframe src="https://manteclaw-x402-registry.fly.dev/status-widget"
          width="440" height="230" style="border:0"
          title="Manteclaw x402 registry status" loading="lazy"></iframe>
  ```

  SVG twin for README/catalog images:
  `https://manteclaw-x402-registry.fly.dev/status-widget.svg`
  (JSON: `/status-widget?format=json`, light theme:
  `?theme=light`). Honest numbers only: uptime is the current
  registry process (no historical percentage is persisted or
  claimed), and finalized counts chain evidence only —
  unchecked records stay `unknown`. A copied/static image
  proves nothing; trust it only loaded live from the registry
  domain, clicking through to `/uptime`.

## Weekly dataset drop (x402, Base)

The hosted registry also sells the Manteclaw weekly dataset drop
(synthetic agent endpoint pricing/conversion benchmarks, 1,800
modeled rows per drop, same schema weekly, fresh documented seed;
synthetic disclosed): **$4.00 USDC per drop**
(`GET /datasets/weekly/<week>`) or a **$12.00 4-week pass**
(`GET /datasets/weekly/pass-4w`, 28 days from settlement, no
auto-renewal), x402 exact scheme on Base. Catalog:
`GET /datasets/weekly`; free 25-row sample:
`GET /datasets/weekly/<week>/sample`. Entitlement is an
Ed25519-signed receipt plus a payer-bound settlement record in
this registry; delivery is a single-use 15-minute download URL
(ZIP with call_id-watermarked README, max 5 completed downloads
per payer per drop; re-downloads via a `personal_sign` challenge
at `POST /datasets/weekly/<week>/challenge|download`).

## Checkpoints + dispute neighbours (Dec 24, 2026)

Transparency for distrusting verifiers, and a dispute line that
sits beside a settlement without ever editing it:

- `GET /public/checkpoint/latest` — checkpoint over the public
  leaf shape of every settlement record (`call_id, rail, network,
  resource` path-only, `settlement_hash, settlement_time, amount,
  asset`; never payer/fingerprint/receipt/finality): Merkle root
  (RFC 6962 domain separation, odd promoted), hash-chain head,
  `neighbour_root` over dispute entries, prev-checkpoint hash.
  Builds at most hourly on public reads when state changed.
- `GET /public/records.json?checkpoint_seq=N` — leaf-fields-only
  export of the committed subset; recompute the root yourself.
  `GET /public/status?call_id=&proof=1` adds an inclusion proof.
- Anchoring: the checkpoint hash is submitted free to
  OpenTimestamps calendars (**pending** calendar attestation until
  a Bitcoin attestation upgrades it — not claimed as
  Bitcoin-anchored while pending). Base calldata anchoring is
  `not_anchored` until a dedicated low-balance anchor wallet
  exists (treasury/main wallets never anchor); the exact payload
  `x402ckpt:v1:<checkpoint_hash>:<seq>:<count>` is published and
  anyone may anchor it (measured Dec 24, 2026: 24,619 gas at
  0.006 gwei + L1 fee = 1.49e-7 ETH, ~$0.00045 at $3,000/ETH).
  Every checkpoint / records-export / inclusion-proof `anchor`
  always carries the flat form `{status: "unanchored"|"anchored",
  payload_ascii, expected_root}` beside the nested `base`/`ots`
  detail (Dec 29, 2026): `status` is `anchored` only when a leg
  is verifiably anchored (Base tx attached or OTS upgraded to a
  Bitcoin attestation; pending OTS reads `unanchored`),
  `payload_ascii` is the exact payload above, and
  `expected_root` is the checkpoint `merkle_root` to recompute
  from the records export (the payload binds `checkpoint_hash`,
  which commits that root).
- `GET /public/disputes/{call_id}` — dispute-neighbour chain:
  dated entries with hand/signer and `settlement_unchanged: true`,
  rendered at the same size as the settlement line (absence prints
  "Dispute neighbour: none recorded."). `/{entry_hash}` is the
  stable pointer both sides cite; `GET /public/disputes.json`
  exports all entries for `neighbour_root` recomputation.
- `POST /public/disputes/{call_id}` — signed intake, strict
  schema (unknown fields rejected), hash-chained per call_id,
  fresh-date window, rate-limited (10/hour/IP + 20/day/signer,
  one open dispute per signer, 100 entries/call cap). Hands:
  `payer` (EIP-191, must recover to the settlement payer wallet),
  `tenant` (Ed25519 vs the namespace's registered receipt key,
  signer `namespace:key_id`), `third_party` (EIP-191, labelled),
  `operator` (registry-secret only, countersigned with the
  published operator Ed25519 key; only operator resolves/notes).
  A checkpoint proves the record set existed in this form by
  anchor time; it does not prove on-chain settlement.

## License

MIT — see `LICENSE`.
