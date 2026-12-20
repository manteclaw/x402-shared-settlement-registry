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

## License

MIT — see `LICENSE`.
