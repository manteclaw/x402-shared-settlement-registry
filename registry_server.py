#!/usr/bin/env python3
"""
Manteclaw x402 — shared settlement registry service.

One small service (single Fly machine, SQLite on a persistent
volume) holding the used-settlement records of ALL five x402 rails,
so receipt retrieval, replay checks and call counts are global per
rail instead of per-machine. Before this service existed (Dec 19,
2026), each rail machine kept its own ``used_settlements.jsonl`` on
its own volume: on multi-machine rails (Base runs 5 machines) a
caller's first ``GET /receipt`` lookup, or a replay check, could
land on a machine that had never seen the record. The rails still
keep their local registries as the fast path and write through to
this service; a lookup or replay check that misses locally consults
this service before answering. This service is never on the
settlement path: if it is down, the rails fall back to their local
registries and the payment schemes' on-chain single-use property
still refuses a second settlement of the same payment.

Authentication: every endpoint except ``GET /health`` requires the
per-service shared secret in the ``X-Registry-Secret`` header,
compared in constant time against the ``REGISTRY_SECRET``
environment variable (a Fly secret; never in this file, never in
the repo). The secret authenticates the RAIL SERVERS, not callers:
caller-facing receipt retrieval still requires the payer to present
the original payment header to the rail, exactly as before — this
service stores records, it does not vouch for callers.

Endpoints (JSON in/out):
  GET  /health                     -> {"ok": true, ...} (no auth)
  GET  /status                     -> public service status: ok,
       version, uptime, aggregate counts, pricing (no auth;
       HTML when Accept: text/html). Dec 22, 2026.
  GET  /  and  /receipts/lookup    -> public receipt lookup page
       (HTML, no auth; read-only, Dec 22, 2026)
  GET  /public/counts              -> per-rail + total call counts
       (no auth; aggregates only). Units in-band:
       settled=unique records; wallets/wallet_days/
       demand_wallet_days + payer_coverage (Dec 26).
  GET  /uptime                     -> public status page: all five
       rails + this registry, live health probes cached 60s
       (no auth; Dec 23, 2026). JSON twin: GET /uptime.json
  GET  /sla                        -> endpoint SLA page: measured
       probe-success windows (1h/24h/7d/30d) for the five rails
       from persisted /health probe samples (background sampler
       every 5 min + page-triggered probes, throttled); sample
       counts and partial-window flags stated, no backfill and
       no contractual guarantee (no auth; Dec 23, 2026).
       JSON twin: GET /sla.json (alias /public/sla)
  GET  /status-widget              -> embeddable status widget
       (no auth; Dec 23, 2026): iframe HTML card (frameable,
       ?theme=light|dark), SVG twin /status-widget.svg (or
       ?format=svg) for catalogs/README, JSON ?format=json.
       Honest live numbers only: services operational (same
       60s-cached probes as /uptime), record totals, chain-
       checked finality counts, registry process uptime
       (current process only; no historical % is claimed).
  POST /mcp                        -> free MCP server (streamable
       HTTP, stateless JSON-RPC; no auth, no tenant keys):
       registry status/counts, minimal settlement-status
       preview, tenant receipt verification against registered
       keys, tenant public keys, namespace availability,
       pricing/signup pointers, rail uptime. Read-only; the
       paid rails keep full receipt verification (any issuer +
       digest checks) and full settlement status. Dec 23, 2026.
  GET  /mcp                        -> MCP info page (HTML)
  GET  /.well-known/mcp.json       -> MCP server card (discovery)
  GET  /llms.txt, /robots.txt,
       /.well-known/ai-catalog.json,
       /.well-known/ard.json       -> public discovery (no auth;
       unknown /.well-known/* -> 404 JSON, never 401. Dec 23)
  GET  /public/checkpoint/latest   -> latest checkpoint (Dec 24,
       2026): Merkle root + hash-chain head over public leaf
       records, neighbour_root over dispute entries, prev
       checkpoint hash, anchor (checkpoints #1-#3 Bitcoin-
       anchored via OpenTimestamps, heights in anchoring_status;
       #4 Base-anchored as an Alex-approved one-off treasury
       exception Dec 25, 2026, OTS still pending; future
       checkpoints publish pending/not_anchored until separately
       approved/upgraded). anchor always carries the flat form
       {status: unanchored|anchored, payload_ascii,
       expected_root=merkle_root} beside nested base/ots detail
       (Dec 29, 2026); same anchor shape on the records export
       and inclusion proofs. Builds at most
       hourly on public reads when state changed.
       GET /public/checkpoint/{seq}, HTML /checkpoint.
  GET  /public/records.json        -> leaf-fields-only records
       export (?checkpoint_seq= for the committed subset) so
       anyone can recompute the root. No payer/fingerprint/
       receipt.
  GET  /public/disputes/{call_id}  -> dispute-neighbour chain
       beside the settlement (dated, hand, settlement
       unchanged, same-size lines); /{entry_hash} single entry;
       GET /public/disputes.json exports all entries.
  POST /public/disputes/{call_id}  -> signed dispute-neighbour
       intake (strict schema, hash-chained, signature verified
       per hand: payer EIP-191 = settlement payer, tenant
       Ed25519 vs registered key, third_party EIP-191 labelled,
       operator only secret-authed + registry countersigned;
       rate-limited 10/hour/IP + 20/day/signer).
  GET  /bug-reports                -> free bug-report intake
       info/schema (no auth; Dec 25, 2026). Rails forward their
       free POST /bug-report here; direct filing also works.
  POST /bug-reports                -> file a bug report (free,
       no auth, max 8192-byte JSON body; 5/day per client-IP
       hash and per contact; identical content within 7 days
       returns the existing id with duplicate=true). 201 ack
       is Ed25519-signed by the registry operator key over
       id + content_hash + received_at (hash-only ack if
       REGISTRY_SECRET is unset). Report text is untrusted:
       stored as text only, evidence_url is never fetched.
  GET  /bug-reports/list           -> operator-only list
       (Authorization: Bearer <REGISTRY_SECRET>;
       ?since=<ISO>&limit=<n>&status=new|void).
  POST /bug-reports/{id}/void      -> operator-only: mark a
       (test) report void; status only, content append-only.
  Dec 25, 2026 feature-ask increments (additive):
  GET  /agent.json (alias /agent-card.json) -> same discovery
       document as /.well-known/agent.json. Nonexistent paths
       answer 404 JSON on every method, never 401; 401 is only
       for known routes missing/invalid credentials.
  GET  /public/freshness           -> per-rail oldest pending
       (non-finalized) aggregate + last write-through;
       last_completed_backfill is null (no backfill-completion
       marker is recorded; honest null, never estimated).
       Retrieval answers (public/tenant status, counts) carry
       the same freshness block; ?reason=lost_header|dispute|
       audit on retrieval routes is validated + logged
       (identifier stored only as a hash).
  GET  /public/proof/{call_id}     -> checkpoint inclusion
       proof (Merkle path) + anchoring status (per-checkpoint
       OTS/Base state: #1-#3 Bitcoin-anchored, #4 Base-anchored
       + OTS pending; pending is never labelled anchored).
  POST /public/disputes/{call_id}/challenge -> lightweight
       append-only challenge (no signature/secret; strict
       schema, rate-limited, hash-chained, deduped 7d).
       Signed dispute neighbours above remain the strong form.
  GET  /public/tenants/{ns}/key-history -> append-only receipt
       key history (registered/revoked, fingerprint, when).
  Tenant writes accept optional reference (signed-reference
       string/object, stored + echoed; if it is inside the
       signed receipt it is covered by that signature) and
       claim_id (idempotent write keyed namespace+wallet+
       claim; binding hash stored, replay returns original).
  GET  /v1/tenants/{ns}/recovery?fingerprint= -> tenant-authed
       brief response-body retention (body capped, SHA-256
       hash, 24h TTL, own namespace only) for timed-out
       client recovery + artifact_identity (Dec 26).
  POST /public/tenants/{ns}/verify also accepts
       payment_response / expected and returns separate
       signature vs confirmed-payment checks (chain/tx/amount/
       recipient), verdict_code and signature_error_class
       (transport_canonicalisation | signature_mismatch |
       unknown_key), plus a dated verification neighbour.
  POST /checkpoints/build          -> secret-authed force build.
  POST /checkpoints/{seq}/anchor   -> secret-authed attach Base/
       OTS anchor info (anchor is outside checkpoint_hash).
  GET  /public/status?call_id=<id> -> minimal settlement status
       (no auth; rail/network/resource/amount/asset/settlement
       hash+time only — never the receipt, payer or fingerprint.
       Receipt retrieval itself stays payer-authenticated on the
       rails; a call_id alone is not a credential.) Includes
       finality/reorg status + transitions by call_id (Dec 23,
       2026): observed | finalized | reorged | unknown, chain-
       checked per record (see finality section below);
       ?refresh=1 forces a re-check (min interval applies).
       ?proof=1 adds checkpoint inclusion proof + leaf.
       Always carries dispute_neighbours {count, state, lines}.
  POST /records                    -> record a settled call
       body: {fingerprint, settlement_hash, call_id, ts, network,
              resource, receipt}   -> {"stored": bool}
  GET  /records?key=<k>            -> {"record": {...}} | 404
       receipt_not_found / status unknown (not found is not a
       denial of payment; backfill may be incomplete)
       (key may be a fingerprint, call ID or settlement hash)
  GET  /used?fingerprint=<fp>      -> {"used": bool}
  POST /attempts                   -> note a first presentation
       body: {fingerprint, rail, epoch} -> {"noted": bool}
  GET  /settlements?rail=<rail>    -> {"records": [{fingerprint, ts}]}
  GET  /attempts-map?rail=<rail>   -> {"attempts": {fp: epoch}}
  GET  /counts?rail=<rail>         -> per-window counts, same shape
       as the rails' receipts.counts() windows.
  POST /v1/tenants/{ns}/topup    -> x402 pay-per-1k-records
       (Dec 22, 2026): unpaid -> 402 Base USDC $1.00/1,000
       records; PAYMENT-SIGNATURE -> facilitator verify+settle,
       credit allowance +1,000, settlement single-use.
  POST /events                     -> note an observability event
       body: {kind, reason, rail, fingerprint} -> {"noted": bool}
  POST /hits                       -> note a request hit (Item 2
       attribution, Dec 21, 2026)
       body: {src, endpoint, payer, rail} -> {"noted": bool}
  GET  /attribution?hours=<h>&corr_hours=<c>
                                   -> unpaid hits by src in the
       window + settlements in the window attributed by payer +
       endpoint correlation to a preceding tagged hit within
       corr_hours (default 24), plus the unattributed count.
  GET  /usage?hours=<h>&format=json|html
                                   -> secret-authed aggregate
       endpoint usage: counts by rail/endpoint/kind, first/last
       seen, UTC day/hour buckets (Dec 27, 2026). No payer/src/
       UA/amount, so no payer correlation. HTML dashboard also
       pulls MCP Lite /usage.json client-side.
  GET  /sample-claims              -> every free-sample claim row
       {day, wallet, rail, epoch} + free-sample hits {epoch, rail,
       endpoint, payer} (Improvement 4 conversion tracking)
  GET  /observability?hours=<h>    -> write-through health (lag from
       records.received_epoch vs settlement_time; pending_sync
       observations) + recovery activity (challenges issued /
       rejected, redeems redeemed / rejected, by reason).
  GET  /badge/{ns}.svg             -> dynamic seller badge (SVG,
       live namespace + record count; Dec 23, 2026). Static
       fallback at GET /badge.svg. Click target:
  GET  /verify/{ns}                -> public namespace verify page
       (live record/key counts + paste-a-receipt verdict via
       POST /public/tenants/{ns}/verify).
  GET  /public/tenants/{ns}/free-claim -> free-claim binding record
       (Dec 23, 2026): namespace + root + records + claimed_epoch
       + source. Root is a SHA-256 binding hash over namespace,
       wallet, records and claim epoch (see free_claim_root);
       the wallet itself is NOT on this public route (only
       wallet_bound yes/no was public before) — the full record
       incl. wallet is in the tenant's authed allowance.
  GET  /demo  (alias /sample)      -> static demo tenant page
       (Dec 23, 2026): illustrative namespace/records/receipt,
       clearly labelled demo; nothing stored or counted.
       JSON twin GET /demo.json; POST /demo/verify checks the
       demo receipt against the embedded demo key (public,
       rate-limited). Demo names are reserved namespaces.
  GET  /feature-asks               -> public feature-ask backlog
       (HTML; ?format=json twin; no auth; Dec 23, 2026)
  GET  /changelog                  -> dated shipped history derived
       from the feature-ask backlog (HTML; ?format=json twin;
       no auth; Dec 23, 2026)
  GET  /payers                     -> public payer leaderboard
       (HTML; prober excluded + labelled, addresses truncated).
  GET  /public/payers.json         -> same snapshot as JSON.
  GET  /proof                      -> paid-call proof wall
       (HTML; every digest-counted settlement with honest label
       prober / unknown / incentivized / buyer, amount, rail,
       explorer tx link; own-wallet tests from registry records
       in a separate excluded section. Dec 23, 2026).
  GET  /public/proof.json          -> same feed as JSON
       (alias /proof.json).
  POST /payer-leaderboard          -> secret-authed snapshot push
       from the earnings digest (truncated addresses only).
  GET  /datasets/weekly            -> weekly dataset drop
       catalog (public): $4.00/drop, $12.00 4-week pass
       (no auto-renewal), free 25-row samples.
  GET  /datasets/weekly/<week>     -> 402 Base USDC $4.00;
       PAYMENT-SIGNATURE -> signed receipt + registry
       entitlement record + single-use 15-min ZIP URL.
  GET  /datasets/weekly/pass-4w    -> 402 $12.00; paid ->
       28-day entitlement. Sample: .../<week>/sample[.csv|.json]
  POST /datasets/weekly/<week>/challenge|download ->
       payer-bound personal_sign re-download (max 5/drop).
  GET  /tenant-attribution?namespace=<ns>
                                   -> internal named-namespace
       attribution for keeper verification (Dec 23, 2026):
       exists/disabled/created_epoch, bound wallet, records
       used, settled top-ups (hash/payer/amount/epoch).
       Secret-authed like /tenant-stats; never returns the
       tenant API key/hash or stored records.
  GET  /tenant-stats?hours=<h>     -> aggregate-only hosted-tenant
       analytics for the earnings digest (Dec 22, 2026): signups,
       settled top-ups (count + USD), records written, split
       real vs test-like namespace, window + all-time. Secret-
       authed like /observability; never returns a namespace,
       payer, wallet or fingerprint.

Storage: SQLite at $REGISTRY_DB (default /data/registry.sqlite3,
falling back to ./.registry/registry.sqlite3). Records are keyed by
payment fingerprint; the rail is derived from the record's network
with the same prefix table the rails use.
"""

import base64
import gzip
import hashlib
import io
import uuid
import zipfile
import html
from concurrent.futures import ThreadPoolExecutor
import html as _html
import hmac
import json
import re
import secrets as _secrets
import os
import sqlite3
import threading
import time
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlparse
from urllib.request import Request, urlopen
from urllib.error import HTTPError, URLError

_RAIL_BY_NETWORK_PREFIX = (
    ("eip155:8453", "base"),
    ("eip155:137", "polygon"),
    ("solana:", "solana"),
    ("xrpl:", "xrpl"),
    ("cardano:", "cardano"),
)

FALLBACK_LOOKUP_COUNTS = {"fingerprint":0,"settlement_hash":0,"call_id":0,"miss":0}
NOT_FOUND_UNKNOWN_NOTE = (
    "Status unknown: no matching record was found in this "
    "registry. Not found is not a denial and does not prove "
    "that a payment did not happen \u2014 the record may not "
    "have been written yet, backfill may be incomplete, or "
    "it may predate this registry. Retry later or check the "
    "settlement hash on-chain.")

def _unknown_lookup_body(call_id=None, namespace=None,
                         settlement_check=None):
    """404 body for a missing call_id/record lookup."""
    body = {"error": "receipt_not_found", "found": False,
            "status": "unknown", "settled": None,
            "note": NOT_FOUND_UNKNOWN_NOTE}
    if settlement_check:
        body["settlement_check"] = settlement_check
        body["verdict"] = _verdict_line("none", settlement_check)
    if call_id is not None:
        body["call_id"] = call_id
    if namespace is not None:
        body["namespace"] = namespace
    return body

def rail_for_network(network, default=None):
    if network:
        for prefix, rail in _RAIL_BY_NETWORK_PREFIX:
            if network.startswith(prefix):
                return rail
    return default

def _epoch_of(value):
    if isinstance(value, (int, float)):
        return float(value)
    if isinstance(value, str):
        try:
            return datetime.strptime(
                value, "%Y-%m-%dT%H:%M:%SZ").replace(
                tzinfo=timezone.utc).timestamp()
        except Exception:
            return None
    return None


_ED_Q = 2 ** 255 - 19
_ED_L = 2 ** 252 + 27742317777372353535851937790883648493
_ED_D = (-121665 * pow(121666, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_I = pow(2, (_ED_Q - 1) // 4, _ED_Q)

def _ed_xrecover(y):
    xx = (y * y - 1) * pow(_ED_D * y * y + 1, _ED_Q - 2, _ED_Q) % _ED_Q
    x = pow(xx, (_ED_Q + 3) // 8, _ED_Q)
    if (x * x - xx) % _ED_Q != 0:
        x = (x * _ED_I) % _ED_Q
    if (x * x - xx) % _ED_Q != 0:
        return None
    return x

_ED_BY = (4 * pow(5, _ED_Q - 2, _ED_Q)) % _ED_Q
_ED_BX = _ed_xrecover(_ED_BY)
if _ED_BX & 1:  # base point x is even (sign bit 0)
    _ED_BX = _ED_Q - _ED_BX
_ED_B = (_ED_BX, _ED_BY)

def _ed_decode(data):
    if len(data) != 32:
        return None
    bits = int.from_bytes(data, "little")
    y = bits & ((1 << 255) - 1)
    sign = bits >> 255
    if y >= _ED_Q:
        return None
    x = _ed_xrecover(y)
    if x is None:
        return None
    if x & 1 != sign:
        x = _ED_Q - x
    return (x, y)

def _ed_ext(P):
    x, y = P
    return (x, y, 1, x * y % _ED_Q)

def _ed_add(P, Q):
    x1, y1, z1, t1 = P
    x2, y2, z2, t2 = Q
    A = (y1 - x1) * (y2 - x2) % _ED_Q
    B = (y1 + x1) * (y2 + x2) % _ED_Q
    C = 2 * _ED_D * t1 * t2 % _ED_Q
    D = 2 * z1 * z2 % _ED_Q
    E = (B - A) % _ED_Q
    F = (D - C) % _ED_Q
    G = (D + C) % _ED_Q
    H = (B + A) % _ED_Q
    return (E * F % _ED_Q, G * H % _ED_Q,
            F * G % _ED_Q, E * H % _ED_Q)

def _ed_double(P):
    x1, y1, z1, _t1 = P
    A = x1 * x1 % _ED_Q
    B = y1 * y1 % _ED_Q
    C = 2 * z1 * z1 % _ED_Q
    D = (-A) % _ED_Q
    E = ((x1 + y1) ** 2 - A - B) % _ED_Q
    G = (D + B) % _ED_Q
    F = (G - C) % _ED_Q
    H = (D - B) % _ED_Q
    return (E * F % _ED_Q, G * H % _ED_Q,
            F * G % _ED_Q, E * H % _ED_Q)

def _ed_mul(P, e):
    Q = (0, 1, 1, 0)
    while e > 0:
        if e & 1:
            Q = _ed_add(Q, P)
        P = _ed_double(P)
        e >>= 1
    return Q

def _ed_equal(P, Q):
    return (P[0] * Q[2] - Q[0] * P[2]) % _ED_Q == 0 and         (P[1] * Q[2] - Q[1] * P[2]) % _ED_Q == 0

def ed25519_verify(public_key, signature, message):
    """True iff signature (64B) is a valid Ed25519 signature of
    message under public_key (32B raw). Never raises."""
    try:
        if len(public_key) != 32 or len(signature) != 64:
            return False
        A = _ed_decode(public_key)
        R = _ed_decode(signature[:32])
        if A is None or R is None:
            return False
        # Strict verifier: reject small-order A/R ([8]P ==
        # identity) and x=0 with sign bit set. Cofactorless
        # verification under a weak/small-order tenant key is
        # forgeable without the private key.
        if (A[0] == 0 and public_key[31] >> 7) or \
                (R[0] == 0 and signature[31] >> 7):
            return False
        _ident = (0, 1, 1, 0)
        if _ed_equal(_ed_mul(_ed_ext(A), 8), _ident) or \
                _ed_equal(_ed_mul(_ed_ext(R), 8), _ident):
            return False
        S = int.from_bytes(signature[32:], "little")
        if S >= _ED_L:
            return False
        h = int.from_bytes(
            hashlib.sha512(
                signature[:32] + public_key + message).digest(),
            "little")
        return _ed_equal(
            _ed_mul(_ed_ext(_ED_B), S),
            _ed_add(_ed_ext(R), _ed_mul(_ed_ext(A), h)))
    except Exception:
        return False


def ed25519_public_key_strict(public_key):
    """True iff a registrable tenant key: canonical prime-order
    point (not small-order/weak)."""
    try:
        if len(public_key) != 32:
            return False
        A = _ed_decode(public_key)
        if A is None or (A[0] == 0 and public_key[31] >> 7):
            return False
        return not _ed_equal(_ed_mul(_ed_ext(A), 8), (0, 1, 1, 0))
    except Exception:
        return False


def _b64_any(value):
    """Decode standard or urlsafe base64, padding optional."""
    if not isinstance(value, str) or len(value) > 16384:
        return None
    s = value.strip().replace("-", "+").replace("_", "/")
    s += "=" * (-len(s) % 4)
    try:
        return base64.b64decode(s, validate=True)
    except Exception:
        return None

def canonical_receipt(receipt):
    """Canonical signed form, matching the lookup page / rails:
    version 2 signs JSON in field order; earlier versions sign
    recursively key-sorted JSON. Signature field excluded."""
    unsigned = {k: v for k, v in receipt.items() if k != "signature"}
    if receipt.get("version") == 2:
        return json.dumps(unsigned, separators=(",", ":"),
                          ensure_ascii=False).encode("utf-8")
    return json.dumps(unsigned, separators=(",", ":"),
                      ensure_ascii=False,
                      sort_keys=True).encode("utf-8")

FREE_CLAIM_ROOT_DEFINITION = (
    "root = sha256 hex of UTF-8 lines joined by \\n: "
    "'manteclaw-x402-registry:free-claim:v1', "
    "'namespace=<ns>', 'wallet=<lowercase address>', "
    "'records=<free records granted>', "
    "'epoch_ms=<claim epoch in milliseconds, integer>'. "
    "A binding hash (single-claim commitment), not a merkle "
    "tree: anyone who knows the bound wallet can recompute it "
    "and check the claim was recorded for exactly that "
    "namespace+wallet+grant+time; it reveals nothing about "
    "the wallet by itself.")

def free_claim_root(namespace, wallet, records, epoch):
    """Binding hash for a free-tier claim (Dec 23, 2026).

    Binds namespace + wallet + granted records + claim epoch
    into one root stored with the claim row. Deterministic
    from the stored fields, so pre-existing (legacy) rows can
    be backfilled honestly from their stored namespace/wallet/
    epoch — their source stays 'legacy' to show the root was
    computed at backfill, not at original claim time."""
    canonical = "\n".join((
        "manteclaw-x402-registry:free-claim:v1",
        f"namespace={namespace}",
        f"wallet={str(wallet).lower()}",
        f"records={int(records)}",
        f"epoch_ms={int(float(epoch) * 1000)}",
    ))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

CKPT_VERSION = "x402-registry-checkpoint/v1"
CKPT_LEAF_FIELDS = (
    "call_id", "rail", "network", "resource",
    "settlement_hash", "settlement_time", "amount", "asset")
CKPT_CHAIN_GENESIS = hashlib.sha256(
    b"x402-registry-chain:v1:genesis").digest()
CKPT_EMPTY_ROOT = hashlib.sha256(b"").hexdigest()
CKPT_MIN_BUILD_INTERVAL = 3600  # public-triggered builds, seconds
OTS_CALENDARS = (
    "https://alice.btc.calendar.opentimestamps.org",
    "https://bob.btc.calendar.opentimestamps.org",
    "https://finney.calendar.eternitywall.com",
)
DISPUTE_VERSION = "x402-dispute-neighbour/v1"
DISPUTE_KINDS = ("dispute_opened", "dispute_response",
                 "dispute_withdrawn", "dispute_resolved",
                 "operator_note")
DISPUTE_KIND_HANDS = {
    "dispute_opened": ("payer", "tenant", "third_party"),
    "dispute_response": ("operator", "tenant", "payer"),
    "dispute_withdrawn": ("payer", "tenant", "third_party"),
    "dispute_resolved": ("operator",),
    "operator_note": ("operator",),
}
DISPUTE_REASON_CODES = (
    "not_delivered", "wrong_amount", "wrong_resource",
    "duplicate_charge", "settlement_reorged",
    "receipt_mismatch", "other")
DISPUTE_MAX_STATEMENT = 1000
DISPUTE_MAX_ENTRIES_PER_CALL = 100
DISPUTE_DATE_WINDOW = 3600  # entry date must be fresh (anti-backdate)
OPERATOR_SIGNER = "registry-operator-v1"
_HASH64_RE = re.compile(r"^[0-9a-f]{64}$")
_ISO_Z_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_EVM_ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")

def ckpt_canonical(obj):
    """Canonical JSON bytes; floats rejected so 1.0 vs 1 can never
    split a leaf/entry hash."""
    def check(o, _depth=0):
        if _depth > 64:
            raise ValueError("nested too deeply")
        if isinstance(o, float):
            raise ValueError("float not allowed in canonical form")
        if isinstance(o, dict):
            for v in o.values():
                check(v, _depth + 1)
        elif isinstance(o, (list, tuple)):
            for v in o:
                check(v, _depth + 1)
    check(obj)
    return json.dumps(obj, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")



def _json_too_deep(text, limit=128):
    """Iterative bracket-depth scan (string/escape aware) so
    deeply nested JSON is refused before the recursive parser
    can exhaust the C stack (RecursionError is not reliably
    raised by the C scanner)."""
    if isinstance(text, (bytes, bytearray)):
        text = bytes(text).decode("utf-8", "replace")
    depth = 0
    in_str = False
    esc = False
    for ch in text:
        if in_str:
            if esc:
                esc = False
            elif ch == "\\":
                esc = True
            elif ch == '"':
                in_str = False
            continue
        if ch == '"':
            in_str = True
        elif ch in "[{":
            depth += 1
            if depth > limit:
                return True
        elif ch in "]}":
            depth -= 1
    return False

def ckpt_strict_loads(raw):
    """Parse JSON rejecting duplicate keys (parse-ambiguity gate)."""
    def no_dupes(pairs):
        obj = {}
        for k, v in pairs:
            if k in obj:
                raise ValueError(f"duplicate JSON key: {k!r}")
            obj[k] = v
        return obj
    if _json_too_deep(raw):
        raise ValueError("JSON nested too deeply")
    try:
        return json.loads(raw.decode("utf-8"),
                          object_pairs_hook=no_dupes)
    except RecursionError:
        raise ValueError("JSON nested too deeply")

def ckpt_leaf(row):
    """Project a stored record row onto the public leaf allowlist.
    row: dict with call_id/rail/network/resource/settlement_hash/
    settlement_time/amount/asset. Resource is path-only (query and
    fragment stripped: they are not settlement facts and could
    carry caller data). Amount is stringified; missing = null."""
    def s(v):
        return v if isinstance(v, str) and v != "" else None
    resource = s(row.get("resource"))
    if resource:
        resource = resource.split("?")[0].split("#")[0] or None
    amount = row.get("amount")
    if isinstance(amount, bool):
        amount = None
    elif isinstance(amount, int):
        amount = str(amount)
    elif isinstance(amount, float):
        amount = (str(int(amount)) if amount == int(amount)
                  else repr(amount))
    elif not isinstance(amount, str) or amount == "":
        amount = None
    return {
        "call_id": s(row.get("call_id")),
        "rail": s(row.get("rail")),
        "network": s(row.get("network")),
        "resource": resource,
        "settlement_hash": s(row.get("settlement_hash")),
        "settlement_time": s(row.get("settlement_time")),
        "amount": amount,
        "asset": s(row.get("asset")),
    }

def ckpt_leaf_hash(leaf):
    return hashlib.sha256(
        b"\x00" + ckpt_canonical(leaf)).digest()

def ckpt_merkle_root(leaf_hashes):
    """RFC 6962 domain separation; odd node promoted, never
    duplicated. Empty root = SHA-256("")."""
    if not leaf_hashes:
        return bytes.fromhex(CKPT_EMPTY_ROOT)
    level = list(leaf_hashes)
    while len(level) > 1:
        nxt = [hashlib.sha256(
            b"\x01" + level[i] + level[i + 1]).digest()
            for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level = nxt
    return level[0]

def ckpt_inclusion_proof(leaf_hashes, index):
    proof, level, idx = [], list(leaf_hashes), index
    while len(level) > 1:
        if idx % 2 == 1:
            proof.append({"side": "left",
                          "hash": level[idx - 1].hex()})
        elif idx + 1 < len(level):
            proof.append({"side": "right",
                          "hash": level[idx + 1].hex()})
        nxt = [hashlib.sha256(
            b"\x01" + level[i] + level[i + 1]).digest()
            for i in range(0, len(level) - 1, 2)]
        if len(level) % 2:
            nxt.append(level[-1])
        level, idx = nxt, idx // 2
    return proof

def ckpt_chain_head(leaf_hashes):
    head = CKPT_CHAIN_GENESIS
    for lh in leaf_hashes:
        head = hashlib.sha256(head + lh).digest()
    return head

def ckpt_anchor_payload(checkpoint):
    return (f"x402ckpt:v1:{checkpoint['checkpoint_hash']}"
            f":{checkpoint['checkpoint_seq']}"
            f":{checkpoint['record_count']}").encode("ascii")

def dispute_genesis(call_id, settlement_leaf_hash):
    return hashlib.sha256(
        b"x402-dispute-neighbour:v1:genesis:"
        + call_id.encode() + b":"
        + settlement_leaf_hash.encode()).hexdigest()

def dispute_entry_hash(entry):
    body = {k: v for k, v in entry.items()
            if k not in ("entry_hash", "signature")}
    return hashlib.sha256(
        b"\x02" + ckpt_canonical(body)).hexdigest()

def dispute_signing_payload(entry):
    return (f"x402 dispute neighbour {DISPUTE_VERSION}\n"
            f"call_id: {entry['call_id']}\n"
            f"kind: {entry['kind']}\n"
            f"date: {entry['date']}\n"
            f"entry_hash: {dispute_entry_hash(entry)}\n").encode()

def dispute_validate_entry(entry):
    """Strict structural validation; unknown fields rejected so
    nothing private can be smuggled beside a settlement."""
    problems = []
    if not isinstance(entry, dict):
        return ["entry must be a JSON object"]
    allowed = {
        "version", "call_id", "settlement_leaf_hash",
        "settlement_unchanged", "kind", "date", "hand", "signer",
        "reason_code", "statement", "evidence_hash",
        "prev_entry_hash", "entry_hash", "signature"}
    for k in entry:
        if k not in allowed:
            problems.append(f"unknown field: {k}")
    if entry.get("version") != DISPUTE_VERSION:
        problems.append(f"version must be {DISPUTE_VERSION}")
    if not isinstance(entry.get("call_id"), str) \
            or not entry.get("call_id"):
        problems.append("call_id required")
    if not _HASH64_RE.match(
            str(entry.get("settlement_leaf_hash") or "")):
        problems.append(
            "settlement_leaf_hash must be 64-char lowercase hex")
    if entry.get("settlement_unchanged") is not True:
        problems.append(
            "settlement_unchanged must be true: a neighbour "
            "never rewrites the settlement")
    kind = entry.get("kind")
    if kind not in DISPUTE_KINDS:
        problems.append(f"kind must be one of {DISPUTE_KINDS}")
    elif entry.get("hand") not in DISPUTE_KIND_HANDS[kind]:
        problems.append(
            f"hand {entry.get('hand')!r} may not author {kind} "
            f"(allowed: {DISPUTE_KIND_HANDS[kind]})")
    if not _ISO_Z_RE.match(str(entry.get("date") or "")):
        problems.append(
            "date must be ISO-8601 UTC seconds, e.g. "
            "2026-12-24T19:00:00Z")
    signer = entry.get("signer")
    if not isinstance(signer, str) or not signer \
            or len(signer) > 128:
        problems.append("signer required (wallet address, "
                        "namespace:key_id, or operator id)")
    if kind == "dispute_opened" and \
            entry.get("reason_code") not in DISPUTE_REASON_CODES:
        problems.append(
            f"dispute_opened needs reason_code in "
            f"{DISPUTE_REASON_CODES}")
    elif entry.get("reason_code") is not None and \
            entry.get("reason_code") not in DISPUTE_REASON_CODES:
        problems.append(
            f"reason_code must be null or one of "
            f"{DISPUTE_REASON_CODES}")
    stmt = entry.get("statement")
    if not isinstance(stmt, str) or not stmt.strip():
        problems.append("statement required (the dated line)")
    elif len(stmt) > DISPUTE_MAX_STATEMENT:
        problems.append(
            f"statement over {DISPUTE_MAX_STATEMENT} chars")
    elif any(ord(c) < 32 and c not in "\n\t" for c in stmt):
        problems.append("statement must be plain text "
                        "(no control characters)")
    eh = entry.get("evidence_hash")
    if eh is not None and not _HASH64_RE.match(str(eh)):
        problems.append(
            "evidence_hash must be sha256 hex or null (hash of "
            "off-registry evidence; evidence itself never goes "
            "in the public record)")
    if not _HASH64_RE.match(str(entry.get("prev_entry_hash") or "")):
        problems.append(
            "prev_entry_hash must be 64-char lowercase hex")
    sig = entry.get("signature")
    if not isinstance(sig, dict) \
            or sig.get("scheme") not in ("eip191", "ed25519") \
            or not isinstance(sig.get("value"), str) \
            or not sig.get("value") \
            or len(sig.get("value") or "") > 512:
        problems.append(
            "signature {scheme: eip191|ed25519, value} required")
    elif set(sig) - {"scheme", "value", "key_id", "public_key"}:
        problems.append("signature has unknown fields")
    if "entry_hash" in entry:
        try:
            if entry["entry_hash"] != dispute_entry_hash(entry):
                problems.append(
                    "entry_hash does not match recomputed hash")
        except Exception:
            problems.append("entry_hash could not be recomputed")
    return problems

def dispute_state(entries):
    """Derived from the chain, never stored on the settlement."""
    state = "none"
    for e in entries:
        if e.get("kind") == "dispute_opened":
            state = "open"
        elif e.get("kind") == "dispute_withdrawn" \
                and state == "open":
            state = "withdrawn"
        elif e.get("kind") == "dispute_resolved" \
                and state == "open":
            state = "resolved"
    return state

def dispute_render_lines(leaf, entries):
    """Same-size rule as text: settlement line, then one dated
    neighbour line per entry at the same prominence; absence is
    stated, not implied. HTML surfaces must use the same font
    size/weight class for both lines."""
    lines = [
        f"Settlement {leaf.get('settlement_time')} · "
        f"{leaf.get('rail')} · {leaf.get('amount')} "
        f"{leaf.get('asset')} · {leaf.get('resource')} · "
        f"tx {leaf.get('settlement_hash')}"]
    if not entries:
        lines.append("Dispute neighbour: none recorded.")
    for e in entries:
        lines.append(
            f"Dispute neighbour {e['date']} · {e['kind']} · "
            f"hand: {e['hand']} ({e['signer']}) · "
            f"settlement unchanged · {e['statement']}")
    return lines

_OPERATOR_KEY = None

def _operator_signing_key():
    """Ed25519 key for operator dispute countersignatures,
    derived from REGISTRY_SECRET under its own domain (same
    pattern as the dataset receipt key). The secret holder is
    already the operator; countersigning makes operator entries
    publicly verifiable without the secret. None if no secret."""
    global _OPERATOR_KEY
    if _OPERATOR_KEY is not None:
        return _OPERATOR_KEY
    if not SECRET:
        return None
    seed = hashlib.sha256(
        b"x402-dispute-operator-ed25519-v1\x00"
        + SECRET.encode()).digest()
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    pub = _ed_encode_point(_ed_mul(_ed_ext(_ED_B), a))
    _OPERATOR_KEY = (pub, a, h[32:])
    return _OPERATOR_KEY

def operator_public_key_b64():
    key = _operator_signing_key()
    return base64.b64encode(key[0]).decode() if key else None

def _operator_sign(message):
    """Ed25519-sign bytes with the operator key. Returns
    (public_key_bytes, signature_bytes), or None if
    REGISTRY_SECRET is unset. Generalized Dec 25, 2026 for
    bug-report acks; dispute countersignatures keep their
    exact payload and return shape via operator_countersign."""
    key = _operator_signing_key()
    if not key:
        return None
    pub, a, prefix = key
    r = int.from_bytes(
        hashlib.sha512(prefix + message).digest(),
        "little") % _ED_L
    r_enc = _ed_encode_point(_ed_mul(_ed_ext(_ED_B), r))
    k = int.from_bytes(
        hashlib.sha512(r_enc + pub + message).digest(),
        "little") % _ED_L
    s = (r + k * a) % _ED_L
    return (pub, r_enc + s.to_bytes(32, "little"))

def operator_countersign(entry):
    if _operator_signing_key() is None:
        return None  # before payload build, as before
    signed = _operator_sign(dispute_signing_payload(entry))
    if signed is None:
        return None
    pub, sig = signed
    return {"scheme": "ed25519",
            "value": base64.b64encode(sig).decode(),
            "key_id": OPERATOR_SIGNER,
            "public_key": base64.b64encode(pub).decode()}

BUG_RAILS = ("base", "solana", "xrpl", "cardano", "polygon")
BUG_MAX_BODY = 8192
BUG_RATE_LIMIT = 5            # per client-IP hash and per contact
BUG_RATE_WINDOW = 86400       # rolling 24h
BUG_DEDUPE_WINDOW = 7 * 86400
BUG_KNOWN_FIELDS = frozenset({
    "endpoint", "observed", "expected", "rail", "source_rail",
    "status_codes", "measurements", "contact", "evidence_url",
    "website", "test", "client_ip_hash"})
_BUG_CTRL_RE = re.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]")

def _bug_sanitize(value):
    """Strip control chars (keep \\n and \\t) from report text."""
    return _BUG_CTRL_RE.sub("", value)

def _iso_z(epoch):
    return datetime.fromtimestamp(
        epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def _bug_parse_iso(value):
    """Parse an ISO-8601 timestamp to epoch seconds, or None.
    Accepts a trailing Z or an explicit offset; naive values
    are read as UTC."""
    if not isinstance(value, str) or not value.strip():
        return None
    text = value.strip()
    if text.endswith(("Z", "z")):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except Exception:
        return None
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return dt.timestamp()

def bug_content_hash(endpoint, rail, observed, expected):
    """sha256 hex of the canonical JSON of the dedupe fields
    (sorted keys, compact separators; expected/rail default
    to ""). This exact recipe is part of the ack contract."""
    canonical = json.dumps(
        {"endpoint": endpoint, "rail": rail or "",
         "observed": observed, "expected": expected or ""},
        sort_keys=True, separators=(",", ":"),
        ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

def bug_ack(report_id, content_hash, received_at):
    """Signed acknowledgement for a stored (or duplicate)
    report. The signature covers the canonical payload below;
    signed_payload is returned verbatim so any Ed25519
    verifier can check it against public_key without
    re-deriving the format. With no REGISTRY_SECRET the ack
    is hash-only (scheme "none", signature null) and says so
    -- the content_hash still binds the ack to the content."""
    payload = ("x402 bug report ack v1\n"
               f"id: {report_id}\n"
               f"content_hash: {content_hash}\n"
               f"received_at: {received_at}\n")
    signed = _operator_sign(payload.encode("utf-8"))
    if signed is None:
        return {"scheme": "none", "key_id": OPERATOR_SIGNER,
                "public_key": None, "signature": None,
                "signed_payload": payload,
                "note": "hash-only ack: REGISTRY_SECRET is "
                        "unset on this registry, so no "
                        "operator signature is available; "
                        "content_hash still binds this ack "
                        "to the reported content"}
    pub, sig = signed
    return {"scheme": "ed25519", "key_id": OPERATOR_SIGNER,
            "public_key": base64.b64encode(pub).decode(),
            "signature": base64.b64encode(sig).decode(),
            "signed_payload": payload}

def bug_validate(obj):
    """Validate one bug-report body. Returns (clean, problems,
    ignored_fields): clean is the storable field dict (only
    meaningful when problems is empty), problems lists every
    schema violation, ignored_fields names unknown fields
    that were dropped. Honeypot handling is the caller's job
    (before validation, so bots get no schema feedback)."""
    problems = []
    ignored = sorted(k for k in obj
                     if k not in BUG_KNOWN_FIELDS)
    clean = {}

    def text_field(name, required, max_len):
        value = obj.get(name)
        if value is None:
            if required:
                problems.append(f"{name} is required")
            clean[name] = None
            return
        if not isinstance(value, str):
            problems.append(f"{name} must be a string")
            clean[name] = None
            return
        value = _bug_sanitize(value).strip()
        if required and not value:
            problems.append(f"{name} must not be empty")
        if len(value) > max_len:
            problems.append(
                f"{name} exceeds {max_len} characters")
        clean[name] = value or None

    text_field("endpoint", True, 300)
    text_field("observed", True, 2000)
    text_field("expected", False, 2000)
    text_field("contact", False, 200)
    text_field("evidence_url", False, 500)
    if clean.get("evidence_url"):
        url = clean["evidence_url"]
        parts = urlparse(url)
        if (parts.scheme not in ("http", "https")
                or not parts.netloc
                or any(c.isspace() for c in url)):
            problems.append(
                "evidence_url must be an http(s) URL")
    for name in ("rail", "source_rail"):
        value = obj.get(name)
        if value is None:
            clean[name] = None
        elif not isinstance(value, str) \
                or value.strip().lower() not in BUG_RAILS:
            problems.append(
                f"{name} must be one of "
                + "|".join(BUG_RAILS))
            clean[name] = None
        else:
            clean[name] = value.strip().lower()
    clean["rail"] = clean["rail"] or clean["source_rail"]
    clean["source_rail"] = (clean["source_rail"]
                            or clean["rail"])
    codes = obj.get("status_codes")
    if codes is None:
        clean["status_codes"] = []
    elif not isinstance(codes, list) or len(codes) > 20 \
            or any(isinstance(c, bool)
                   or not isinstance(c, int)
                   or not 100 <= c <= 599 for c in codes):
        problems.append(
            "status_codes must be a list of at most 20 "
            "integers in 100..599")
        clean["status_codes"] = []
    else:
        clean["status_codes"] = list(codes)
    meas = obj.get("measurements")
    if meas is None:
        clean["measurements"] = {}
    elif not isinstance(meas, dict) or len(meas) > 20:
        problems.append(
            "measurements must be an object with at most "
            "20 keys")
        clean["measurements"] = {}
    else:
        out = {}
        bad = False
        for key, value in meas.items():
            key = _bug_sanitize(str(key)).strip()[:64]
            if not key:
                bad = True
                continue
            if isinstance(value, str):
                value = _bug_sanitize(value)[:200]
            elif isinstance(value, bool) or value is None \
                    or isinstance(value, int):
                pass
            elif isinstance(value, float):
                if value != value or value in (
                        float("inf"), float("-inf")):
                    bad = True
                    continue
            else:
                bad = True  # nested objects/lists refused
                continue
            out[key] = value
        if bad or len(json.dumps(out)) > 2000:
            problems.append(
                "measurements values must be scalars "
                "(string <=200 chars, number, boolean or "
                "null), keys <=64 chars, total <=2000 "
                "chars of JSON")
        clean["measurements"] = out
    test = obj.get("test", False)
    if not isinstance(test, bool):
        problems.append("test must be a boolean")
        test = False
    clean["test"] = test
    return clean, problems, ignored

def bug_report_info():
    """Public GET /bug-reports body: schema + how to file."""
    return {
        "service": "Manteclaw x402 bug-report intake "
                   "(central, all five rails)",
        "free": True,
        "how_to_file": (
            "POST /bug-reports with a JSON body (max "
            f"{BUG_MAX_BODY} bytes), or POST /bug-report on "
            "any rail host -- rails forward here. No payment, "
            "no account, no auth. Keep the returned id and "
            "signed ack as your proof of filing."),
        "handling": ("Handling convention: signed acknowledgment immediately on filing; triaged in the daily digest; counted reports are reproduced; a dated correction is posted when fixed. No faster turnaround is promised beyond daily triage."),
        "rails": list(BUG_RAILS),
        "schema": {
            "endpoint": "required string <=300 chars: the "
                        "endpoint/path that misbehaved",
            "observed": "required string <=2000 chars: what "
                        "actually happened",
            "expected": "optional string <=2000 chars: what "
                        "should have happened",
            "rail": "optional, one of "
                    + "|".join(BUG_RAILS)
                    + " (defaults to source_rail)",
            "source_rail": "optional, same enum: the rail "
                           "the report was filed through "
                           "(rails set this when "
                           "forwarding)",
            "status_codes": "optional list of <=20 HTTP "
                            "status integers (100..599) "
                            "you observed",
            "measurements": "optional object, <=20 scalar "
                            "values (e.g. latency_ms, "
                            "amount, block height)",
            "contact": "optional string <=200 chars: how "
                       "to reach you (email/handle/wallet); "
                       "only used for follow-up",
            "evidence_url": "optional http(s) URL <=500 "
                            "chars; stored as text, never "
                            "fetched by the registry",
            "test": "optional boolean: mark smoke-test "
                    "reports so they can be voided and "
                    "kept out of real counts",
        },
        "unknown_fields": "ignored (named back in "
                          "ignored_fields), never stored",
        "limits": {
            "max_body_bytes": BUG_MAX_BODY,
            "rate_limit": f"{BUG_RATE_LIMIT} reports per "
                          "rolling 24h per client IP and "
                          "per contact",
            "dedupe": "identical endpoint+rail+observed+"
                      "expected within 7 days returns the "
                      "existing id with duplicate=true "
                      "instead of storing a second copy",
        },
        "ack": {
            "scheme": "ed25519",
            "key_id": OPERATOR_SIGNER,
            "public_key": operator_public_key_b64(),
            "signed_payload_format":
                "x402 bug report ack v1\\n"
                "id: <id>\\n"
                "content_hash: <sha256 hex>\\n"
                "received_at: <ISO UTC>\\n",
            "content_hash_recipe":
                "sha256 hex of canonical JSON (sorted keys, "
                "compact separators, UTF-8 with unescaped "
                "unicode) of {endpoint, rail, observed, "
                "expected} with rail/expected defaulting "
                "to \"\"",
            "note": "Verify signature (base64) over "
                    "signed_payload with public_key. If "
                    "public_key is null the registry has "
                    "no signing secret and acks are "
                    "hash-only.",
        },
        "operator": "GET /bug-reports/list and POST "
                    "/bug-reports/{id}/void require the "
                    "registry operator secret; report "
                    "contents are not public.",
    }

def dispute_signature_valid(store, entry, payer):
    """Verify an entry's signature for its hand. Returns
    (ok, detail). Payer hand must recover to the settlement's
    payer wallet (EVM rails); tenant hand verifies against the
    namespace's registered Ed25519 receipt key; operator hand
    verifies against the published operator key."""
    sig = entry.get("signature") or {}
    hand = entry.get("hand")
    signer = str(entry.get("signer") or "")
    try:
        payload = dispute_signing_payload(entry)
    except Exception:
        return (False, "signing payload could not be built")
    if hand in ("payer", "third_party"):
        if sig.get("scheme") != "eip191" \
                or not _EVM_ADDR_RE.match(signer):
            return (False, "eip191 signature from an EVM "
                           "signer address required")
        recovered = recover_address(
            payload.decode(), sig.get("value") or "")
        if not recovered or recovered.lower() != signer.lower():
            return (False, "signature does not recover to signer")
        if hand == "payer":
            if not payer or not _EVM_ADDR_RE.match(str(payer)):
                return (False, "payer hand is only verifiable "
                               "for EVM-payer settlements; use "
                               "third_party (labelled) or the "
                               "operator route")
            if recovered.lower() != str(payer).lower():
                return (False, "signer is not the settlement "
                               "payer wallet")
        return (True, "eip191 recovered to signer")
    if hand == "tenant":
        if sig.get("scheme") != "ed25519" or ":" not in signer:
            return (False, "tenant signer must be "
                           "namespace:key_id with ed25519")
        ns, _, key_id = signer.partition(":")
        keys = {k["key_id"]: k["public_key"]
                for k in store.tenant_receipt_keys(ns)}
        pub = _b64_any(keys.get(key_id) or "") or b""
        sig_bytes = _b64_any(sig.get("value") or "") or b""
        if ed25519_verify(pub, sig_bytes, payload):
            return (True, "ed25519 verified against tenant key")
        return (False, "ed25519 signature invalid or key "
                       "not registered for namespace")
    if hand == "operator":
        if signer != OPERATOR_SIGNER \
                or sig.get("scheme") != "ed25519":
            return (False, "operator signer must be "
                           + OPERATOR_SIGNER)
        pub = _b64_any(operator_public_key_b64() or "") or b""
        sig_bytes = _b64_any(sig.get("value") or "") or b""
        if pub and ed25519_verify(pub, sig_bytes, payload):
            return (True, "operator countersignature verified")
        return (False, "operator countersignature invalid")
    return (False, "unknown hand")

def ots_submit(checkpoint):
    """Submit checkpoint_hash to free OpenTimestamps calendars.
    Returns the anchor.ots dict. A calendar response is a
    PENDING attestation only; Bitcoin anchoring exists only
    after the proof is upgraded and verified against a Bitcoin
    block header (standard OTS client). Never raises."""
    digest = bytes.fromhex(checkpoint["checkpoint_hash"])
    calendars = []
    for base in OTS_CALENDARS:
        entry = {"calendar": base,
                 "submitted_at": datetime.now(timezone.utc)
                 .strftime("%Y-%m-%dT%H:%M:%SZ")}
        try:
            req = Request(
                base + "/digest", data=digest, method="POST",
                headers={
                    "Content-Type": "application/octet-stream",
                    "Accept": "application/vnd."
                              "opentimestamps.v1",
                    "User-Agent": "manteclaw-x402-registry/"
                                  "checkpoint"})
            with urlopen(req, timeout=10) as resp:
                proof = resp.read(65536)
                entry["http_status"] = resp.status
            entry["status"] = "pending"
            entry["proof_b64"] = base64.b64encode(
                proof).decode()
        except Exception as exc:  # calendar down != checkpoint bad
            entry["status"] = "submission_failed"
            entry["error"] = type(exc).__name__
        calendars.append(entry)
    ok = any(c["status"] == "pending" for c in calendars)
    return {
        "status": "pending" if ok else "submission_failed",
        "digest": checkpoint["checkpoint_hash"],
        "calendars": calendars,
        "note": "OpenTimestamps calendar attestation is "
                "PENDING: the checkpoint hash existed by "
                "submitted_at per the calendar, but this is "
                "not Bitcoin-anchored until the proof is "
                "upgraded and verified against a Bitcoin "
                "block header with a standard OTS client.",
    }

def ckpt_normalize_anchor(anchor, checkpoint=None):
    """Stable anchor schema (Dec 28, 2026, hemei ask): chain /
    block / tx fields always present, null until anchored, so a
    verifier can code against one shape. Applied on read so
    checkpoints stored before the schema gain the fields without
    rewriting history; anchor is outside checkpoint_hash.
    Reconciled onto live 2026-12-28.1: known-anchor overlays
    (apply_known_anchor) run first; setdefault-only here, and a
    known Bitcoin-anchored OTS status fills bitcoin.block_height
    instead of reading not_anchored.
    Flat hemeis form (Dec 29, 2026): anchor.status is always
    present -- "anchored" only when a nested leg is verifiably
    anchored (Base calldata tx attached, or OTS upgraded to a
    Bitcoin attestation), else "unanchored" (pending OTS calendar
    attestation is unanchored, never upgraded by labelling) --
    beside anchor.payload_ascii (the exact Base-calldata payload,
    x402ckpt:v1:<checkpoint_hash>:<seq>:<count>) and
    anchor.expected_root (the checkpoint merkle_root a verifier
    recomputes from the records export; payload_ascii binds the
    checkpoint_hash, which commits that root). The flat fields
    are derived here on every read, never trusted from storage,
    so a stale stored status cannot claim anchored. Nested
    base/ots detail is unchanged for existing verifiers."""
    anchor = dict(anchor or {})
    base = dict(anchor.get("base") or {})
    payload = (base.get("payload_ascii")
               or anchor.get("payload_ascii"))
    if checkpoint is not None and all(
            k in checkpoint for k in (
                "checkpoint_hash", "checkpoint_seq",
                "record_count")):
        # Canonical for this checkpoint; a stored payload that
        # disagrees is stale and must not be republished.
        payload = ckpt_anchor_payload(checkpoint).decode()
    base.setdefault("type", "base_calldata")
    base.setdefault("status", "not_anchored")
    base.setdefault("chain_id", 8453)
    base.setdefault("network", "eip155:8453")
    for k in ("tx_hash", "block_number", "block_hash",
              "block_time", "sender"):
        base.setdefault(k, None)
    if payload is not None:
        base["payload_ascii"] = payload
        base["payload_hex"] = "0x" + payload.encode().hex()
    anchor["base"] = base
    ots = dict(anchor.get("ots") or {})
    ots.setdefault("status", "not_submitted")
    if checkpoint is not None:
        ots.setdefault("digest", checkpoint["checkpoint_hash"])
    btc = dict(ots.get("bitcoin") or {})
    heights = ots.get("bitcoin_heights") or (
        [ots["bitcoin_height"]]
        if ots.get("bitcoin_height") else [])
    anchored = bool(ots.get("bitcoin_anchored")
                    or ots.get("status") == "bitcoin_anchored"
                    or heights)
    btc.setdefault("status",
                   "anchored" if anchored else "not_anchored")
    if heights:
        btc.setdefault("block_height", heights[0])
        btc.setdefault("block_heights", heights)
    for k in ("block_height", "block_hash", "verified_at"):
        btc.setdefault(k, None)
    ots["bitcoin"] = btc
    anchor["ots"] = ots
    # Flat hemeis form, derived (see docstring): present even
    # when unanchored, so absence is never ambiguous.
    flat_anchored = bool(
        base.get("status") == "anchored"
        or anchored
        or btc.get("status") == "anchored")
    anchor["status"] = ("anchored" if flat_anchored
                        else "unanchored")
    anchor["payload_ascii"] = (
        payload if payload is not None
        else anchor.get("payload_ascii"))
    anchor["expected_root"] = (
        checkpoint.get("merkle_root")
        if checkpoint is not None
        else anchor.get("expected_root"))
    return anchor


def ckpt_default_anchor(checkpoint):
    return ckpt_normalize_anchor({
        "ots": {"status": "not_submitted",
                "digest": checkpoint["checkpoint_hash"]},
        "base": {
            "status": "not_anchored",
            "payload_ascii": ckpt_anchor_payload(
                checkpoint).decode(),
            "reason": "No standing anchor wallet/automation "
                      "is configured (checkpoint #4's Base "
                      "anchor was an Alex-approved one-off "
                      "treasury exception, Dec 25, 2026). "
                      "Anyone may "
                      "anchor payload_ascii as Base calldata "
                      "from their own wallet (measured Dec 24, "
                      "2026: 24,619 gas at 0.006 gwei + L1 "
                      "fee = 1.49e-7 ETH, ~$0.00045 at "
                      "$3,000/ETH); the hash match is the "
                      "load-bearing check, not the sender.",
        },
    }, checkpoint)

def _verdict_line(document, settlement_check):
    doc = {"verified": "Document verified.",
           "not_verified": "Document not verified.",
           "none": None}[document]
    settle = {
        "not_checked": "Settlement not checked.",
        "recorded": "Settlement recorded in this namespace; "
                    "on-chain settlement not checked.",
        "confirmed_registry": "Settlement confirmed in the "
                              "shared registry; on-chain "
                              "settlement not checked.",
        "not_found": "Settlement unknown: no matching record "
                     "in this namespace.",
        "not_found_shared": "Settlement unknown: no matching "
                            "record in the shared registry.",
        "lookup_timed_out": "Settlement unknown: lookup "
                            "timed out.",
        "lookup_failed": "Settlement unknown: lookup failed.",
        "demo": "Settlement not checked: demo receipt, no "
                "real payment.",
    }[settlement_check]
    return (doc + " " + settle) if doc else settle

def _verdict_label(receipt):
    # Native-vs-backfilled provenance label (Dec 29, 2026,
    # kerrigan ask): "native" only when the signed receipt
    # itself carries verdict_label="native" (bound in the
    # signature at issuance). A receipt lacking the field --
    # every record stored before the label existed -- reads
    # as "backfilled": provenance not attested at issuance,
    # not a validity failure. Existing stored records are
    # never rewritten to claim native.
    if isinstance(receipt, dict):
        label = receipt.get("verdict_label")
        if label in ("native", "backfilled"):
            return label
    return "backfilled"

def _lookup_failure_check(exc):
    msg = str(exc).lower()
    if "locked" in msg or "timeout" in msg or "timed out" in msg:
        return "lookup_timed_out"
    return "lookup_failed"

RETRIEVAL_REASONS = ("lost_header", "dispute", "audit")

def _iso_now():
    return datetime.now(timezone.utc).strftime(
        "%Y-%m-%dT%H:%M:%SZ")

def _iso_of(epoch):
    if not epoch:
        return None
    return datetime.fromtimestamp(
        float(epoch), tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ")

def _key_fingerprint(public_key_b64):
    raw = _b64_any(public_key_b64 or "")
    if not raw:
        return None
    return hashlib.sha256(raw).hexdigest()

KNOWN_CHECKPOINT_ANCHORS = {
    "4e9615358e13b2695773f09e3c12560d81b435d8dd0843e8795b6d5dd0af9805": {
        "ots_heights": [981467, 981479],
        "ots_proofs": [
            {"calendar": "https://alice.btc.calendar.opentimestamps.org",
             "proof_b64":
                 "AE9wZW5UaW1lc3RhbXBzAABQcm9vZgC/ieLohOiSlAEITpYVNY4TsmlX"
                 "c/CePBJWDYG0NdjdCEPoeVttXdCvmAXwCHIUxjEwouWNCPAQdP0WDbGX"
                 "oRsqeQ7ENQqTswjxIJBgrM6/tIvUmDC6yQJ+2kKjSSbz/hcCpUPAHQAG"
                 "c8/0CPEg1yl7iZwqxZ3qFdZ6ab2BREkzU08oWDUhi0G6HRzpR3kI8SAq"
                 "kYH+W45u1eGrv6NcpoCHXRbPMZUniiFFz1OIT0g1lgjwIMsX1k5d0/wm"
                 "Bl8SmkPxmyuSj4iLXw3tAGlJYKHr4X0UCPEEay1uQ/AIh94s2PJIAS8A"
                 "g9/jDS75DI4uLWh0dHBzOi8vYWxpY2UuYnRjLmNhbGVuZGFyLm9wZW50"
                 "aW1lc3RhbXBzLm9yZw=="},
            {"calendar": "https://finney.calendar.eternitywall.com",
             "proof_b64":
                 "AE9wZW5UaW1lc3RhbXBzAABQcm9vZgC/ieLohOiSlAEITpYVNY4TsmlX"
                 "c/CePBJWDYG0NdjdCEPoeVttXdCvmAXwEEERLUyI/ujUBwEXQazacMAI"
                 "8SBs9b0byOH3q8uF10U1iW98xr3I1U+nUBI9SPGCIUABGgjxILJVpBeK"
                 "/Y3pPDYygXOFDGwABuTwNLFYILyOC/Y3VUIBCPEEay1uRfAIWJnirXd4"
                 "JPgAg9/jDS75DI4pKGh0dHBzOi8vZmlubmV5LmNhbGVuZGFyLmV0ZXJu"
                 "aXR5d2FsbC5jb20="},
        ],
    },
    "105f1540cb77df79464213830ce80bfe33d7068b600e3bddf7b061569f5dea77": {
        "ots_heights": [981494],
        "ots_proofs": [
            {"calendar": "https://alice.btc.calendar.opentimestamps.org",
             "proof_b64":
                 "AE9wZW5UaW1lc3RhbXBzAABQcm9vZgC/ieLohOiSlAEIEF8VQMt333lG"
                 "QhODDOgL/jPXBotgDjvd97BhVp9d6nfwCOg1lDOepXQhCPAQUCe4OJDO"
                 "D+/JQTQ9uD7iZgjwIDzZIusTJf79MkX66+gPXESJPeEHLQX9I5cJbnYW"
                 "GX85CPEg9nhqsp8D3RZ92kTW+Xnluxp8aCUjPf/iCzsvXDCSxR0I8QRr"
                 "Lbv/8AjHOP+NrDOqQACD3+MNLvkMji4taHR0cHM6Ly9hbGljZS5idGMu"
                 "Y2FsZW5kYXIub3BlbnRpbWVzdGFtcHMub3Jn"},
            {"calendar": "https://finney.calendar.eternitywall.com",
             "proof_b64":
                 "AE9wZW5UaW1lc3RhbXBzAABQcm9vZgC/ieLohOiSlAEIEF8VQMt333lG"
                 "QhODDOgL/jPXBotgDjvd97BhVp9d6nfwEForqdP2RnG7plARb2Ij1B0I"
                 "8CAKNUUX0dt9YmPOXDQF2EBUWLlXeSx8LiF+ld+Qat/OygjwILXRZ0yI"
                 "yT7oKwWqPv+KFuQkRAgknK8U3l7uvDmsPg1YCPAgDuVnlTUq1qqUNSD8"
                 "hJjqsxd1mYVsLdhe1C470Copk7wI8CAm3t/4RhblTQLumth47dWwzkOG"
                 "hEq2ckoPFP0UhMbmIQjxBGstvALwCGGaiLgNWsagAIPf4w0u+QyOKSho"
                 "dHRwczovL2Zpbm5leS5jYWxlbmRhci5ldGVybml0eXdhbGwuY29t"},
        ],
    },
    "24dfc1b3040f34ac5873f5855996679aa7ca2f790f8ddc1ffd50e492b4076465": {
        "ots_heights": [981569],
        "ots_proofs": [
            {"calendar": "https://alice.btc.calendar.opentimestamps.org",
             "proof_b64":
                 "AE9wZW5UaW1lc3RhbXBzAABQcm9vZgC/ieLohOiSlAEIJN/BswQPNKxY"
                 "c/WFWZZnmqfKL3kPjdwf/VDkkrQHZGXwCJYCS8APLV45CPEg8K9eIZmN"
                 "qbTa4pLZZD19rALh7ywnBoW0EzWq7mWU0x8I8BA//aEVD0Ms5exWcNaQ"
                 "zthnCPAgNCHs0RgWEPT3ujltZZCc3iW0Cm/s0tBLw5A5/ahYleII8SBA"
                 "0iwikdX+JhRsj0c+DoyGC5ZLYN64/i+/4kgtIvRGCQjwICoJDQqDrFub"
                 "nTWcMaF53RGzbmN5Tr5kBCuLwD3oerIXCPEEay5/OfAIA5znJpPQG3gA"
                 "g9/jDS75DI4uLWh0dHBzOi8vYWxpY2UuYnRjLmNhbGVuZGFyLm9wZW50"
                 "aW1lc3RhbXBzLm9yZw=="},
            {"calendar": "https://finney.calendar.eternitywall.com",
             "proof_b64":
                 "AE9wZW5UaW1lc3RhbXBzAABQcm9vZgC/ieLohOiSlAEIJN/BswQPNKxY"
                 "c/WFWZZnmqfKL3kPjdwf/VDkkrQHZGXwEJl4uqjqEb598MvpI8zzUoMI"
                 "8SC4OoGGfSyVrWvy6wPnilAmu/M425pQ4PSDxB8ImpGr2QjxIIyX6ez3"
                 "vzxmwig8sE5vVBdXu9EpKIpcJfhkZ+4xtWaNCPAgC5rCmbkafV/aBfUF"
                 "n0TmcMCMcUQiEfgZ95pri5OFHP8I8CArclAbl+giNuBcLQYcgij2XxnD"
                 "1xaPUIcg6GnFcApsCgjxBGsufzzwCLeT8Cq0h7eCAIPf4w0u+QyOKSho"
                 "dHRwczovL2Zpbm5leS5jYWxlbmRhci5ldGVybml0eXdhbGwuY29t"},
        ],
    },
    "c2eed8384f8a64643b9eb5f3d996c58ae8e351a97302d7e5f992e9df84b4049d": {
        "base": {
            "status": "anchored",
            "chain": "base",
            "tx": "0x518e356b6c6e89bd138ff32363b5ad5ac81153d270f4f94cd5cd8019cf1b288d",
            "tx_hash": "0x518e356b6c6e89bd138ff32363b5ad5ac81153d270f4f94cd5cd8019cf1b288d",
            "block_number": 75250197,
            "payload_ascii": "x402ckpt:v1:c2eed8384f8a64643b9eb5f3d996c58ae8e351a97302d7e5f992e9df84b4049d:4:141",
            "cost_eth": "1.755e-07",
            "anchored_at": "2026-12-25",
            "note": "Alex-approved one-off treasury exception "
                    "(Dec 25, 2026): treasury self-transfer "
                    "carrying payload_ascii as Base calldata, "
                    "cost 1.755e-07 ETH. Not a standing "
                    "anchor wallet/automation; the hash match "
                    "is the load-bearing check, not the sender.",
        },
    },
}

def apply_known_anchor(cp):
    """Overlay verified anchor metadata (above) onto a copy of
    a checkpoint dict, keyed by checkpoint_hash. Unknown hashes
    pass through unchanged (honest pending/not_anchored)."""
    if not cp:
        return cp
    known = KNOWN_CHECKPOINT_ANCHORS.get(
        cp.get("checkpoint_hash"))
    if not known:
        return cp
    cp = json.loads(json.dumps(cp))
    anchor = cp.get("anchor") or {}
    ots = anchor.get("ots") or {}
    base = anchor.get("base") or {}
    if known.get("ots_heights"):
        heights = known["ots_heights"]
        ots.update({
            "status": "bitcoin_anchored",
            "bitcoin_anchored": True,
            "bitcoin_heights": heights,
            "upgraded_proofs": [
                {"calendar": p["calendar"],
                 "format": "opentimestamps detached .ots "
                           "(base64); verify/upgrade with a "
                           "standard OTS client",
                 "proof_b64": p["proof_b64"]}
                for p in known.get("ots_proofs") or []],
            "note": "Bitcoin-anchored via OpenTimestamps at "
                    "block height(s) "
                    + ", ".join(str(h) for h in heights)
                    + " (recorded Dec 25, 2026). Detached "
                      ".ots proofs in upgraded_proofs; "
                      "verify against the Bitcoin block "
                      "header with a standard OTS client.",
        })
    if known.get("base"):
        base.update(known["base"])
        base.pop("reason", None)
    anchor["ots"] = ots
    anchor["base"] = base
    cp["anchor"] = anchor
    return cp

def anchoring_status(cp):
    """Honest checkpoint anchoring surface. OpenTimestamps
    'pending' is a calendar attestation only -- it is not
    Bitcoin-anchored until the proof is upgraded + verified
    (checkpoints #1-#3 are, heights below; #4 still pending).
    Base: checkpoint #4 anchored as an Alex-approved one-off
    treasury exception (Dec 25, 2026); no standing anchor
    automation, other checkpoints stay not_anchored."""
    cp = apply_known_anchor(cp)
    anchor = ckpt_normalize_anchor(
        (cp or {}).get("anchor"), cp)
    ots = anchor.get("ots") or {}
    base = anchor.get("base") or {}
    heights = ots.get("bitcoin_heights") or (
        [ots["bitcoin_height"]]
        if ots.get("bitcoin_height") else [])
    btc = bool(ots.get("bitcoin_anchored")
               or ots.get("status") == "bitcoin_anchored"
               or heights)
    if btc:
        ots_note = (
            "Bitcoin-anchored via OpenTimestamps at block "
            "height(s) "
            + (", ".join(str(h) for h in heights)
               or "recorded in anchor.ots")
            + ". Detached .ots proofs in upgraded_proofs; "
              "verify against the Bitcoin block header with "
              "a standard OTS client.")
    elif ots.get("status") in ("pending", "submitted"):
        ots_note = (
            "Pending calendar attestation is not Bitcoin "
            "anchoring; that exists only after upgrade + "
            "verification against a Bitcoin block header "
            "(standard OTS client). This checkpoint is "
            "still pending.")
    else:
        ots_note = (
            "Not submitted to OpenTimestamps: no Bitcoin "
            "anchoring for this checkpoint (#1-#3 "
            "Bitcoin-anchored, #4 OTS pending).")
    if base.get("status") == "anchored":
        base_note = base.get("note") or (
            "Base-anchored: payload_ascii carried as "
            "calldata in the tx below.")
    else:
        base_note = (
            "Not anchored on Base (2026-12-25): no standing "
            "anchor wallet/automation is configured "
            "(checkpoint #4's Base anchor was an "
            "Alex-approved one-off treasury exception). "
            "Anyone may anchor anchor_payload_ascii as Base "
            "calldata from their own wallet.")
    return {
        "checkpoint_seq": (cp or {}).get("checkpoint_seq"),
        "checkpoint_hash": (cp or {}).get("checkpoint_hash"),
        # Flat hemeis form, same derivation as checkpoint.anchor.
        "status": anchor.get("status", "unanchored"),
        "payload_ascii": anchor.get("payload_ascii"),
        "expected_root": anchor.get("expected_root"),
        "opentimestamps": {
            "status": ots.get("status", "not_submitted"),
            "bitcoin_anchored": btc,
            "bitcoin_heights": heights,
            "upgraded_proofs":
                ots.get("upgraded_proofs") or [],
            "calendars": [
                {"calendar": c.get("calendar"),
                 "status": c.get("status"),
                 "submitted_at": c.get("submitted_at")}
                for c in ots.get("calendars") or []],
            "note": ots_note},
        "base": {
            "status": base.get("status", "not_anchored"),
            "tx": base.get("tx") or base.get("tx_hash"),
            "block_number": base.get("block_number"),
            "payload_ascii": base.get("payload_ascii"),
            "note": base_note},
        "scope_remainder": [
            "Standing/automated Base anchor: not built (no "
            "dedicated anchor wallet); checkpoint #4 was an "
            "Alex-approved one-off treasury exception "
            "(Dec 25, 2026), payload published for anyone.",
            "OpenTimestamps upgrade/verification watcher: "
            "not built; upgrades are recorded manually "
            "(#1-#3 Bitcoin-anchored Dec 25, 2026; #4 "
            "pending stays labelled pending).",
            "Checkpoints commit internal rail records + "
            "dispute neighbours only; tenant namespace "
            "records are not included.",
            "Dispute/challenge filing records a dated "
            "neighbour line; it does not adjudicate or "
            "reverse a settlement."],
    }

def not_built_yet_lines():
    return [
        {"as_of": "2026-12-25",
         "line": "Not built yet (2026-12-25): standing/"
                 "automated checkpoint anchoring -- "
                 "checkpoints #1-#3 are Bitcoin-anchored "
                 "via OpenTimestamps (heights 981467/"
                 "981479, 981494, 981569) and #4 is "
                 "Base-anchored (tx 0x518e356b6c6e89bd138"
                 "ff32363b5ad5ac81153d270f4f94cd5cd8019cf"
                 "1b288d, block 75250197) as an "
                 "Alex-approved one-off treasury "
                 "exception, #4 OTS still pending; future "
                 "checkpoints publish pending/not_anchored "
                 "until separately approved/upgraded."},
        {"as_of": "2026-12-25",
         "line": "Not built yet (2026-12-25): backfill-"
                 "completion marker per rail -- "
                 "last_completed_backfill is null, not a "
                 "guarantee that backfill is complete."},
        {"as_of": "2026-12-25",
         "line": "Not built yet (2026-12-25): dispute "
                 "adjudication -- neighbours record the "
                 "dispute beside the settlement; the "
                 "settlement itself is unchanged."}]

def receipt_not_found_exact():
    return {"http_status": 404,
            "body": _unknown_lookup_body(
                call_id="<call_id>",
                settlement_check="not_found_shared"),
            "note": "Exact live shape (Dec 23, 2026; "
                    "republished Dec 25): not found is "
                    "unknown, never a denial of payment."}

def _payment_response_tx(value):
    """Extract tx from a PAYMENT-RESPONSE value: dict,
    base64 JSON header string, or bare hash string."""
    if isinstance(value, dict):
        for k in ("transaction", "tx", "tx_hash",
                  "settlement_hash", "hash"):
            if value.get(k):
                return str(value[k])
        return None
    if isinstance(value, str) and value.strip():
        raw = _b64_any(value.strip())
        if raw is not None:
            try:
                obj = json.loads(raw.decode("utf-8"))
                if isinstance(obj, dict):
                    return _payment_response_tx(obj)
            except Exception:
                pass
        return value.strip()[:256]
    return None

def _field_check(receipt_val, other_val, other_label):
    if other_val is None:
        return {"receipt": receipt_val, "compared_to": None,
                "match": None, "status": "not_checked",
                "note": f"no {other_label} value to "
                        "compare against"}
    match = (str(receipt_val).lower()
             == str(other_val).lower()
             if receipt_val is not None else False)
    return {"receipt": receipt_val,
            "compared_to": other_val,
            "compared_label": other_label,
            "match": match,
            "status": "match" if match else "mismatch"}


FINALITY_STATES = ("observed", "finalized", "reorged", "unknown")
_FINALITY_RPC_DEFAULTS = {
    "base": ("BASE_RPC_URL", "https://mainnet.base.org"),
    "polygon": ("POLYGON_RPC_URL",
                "https://polygon-bor-rpc.publicnode.com"),
    "solana": ("SOLANA_RPC_URL",
               "https://api.mainnet-beta.solana.com"),
    "xrpl": ("XRPL_RPC_URL", "https://xrplcluster.com/"),
    "cardano": ("CARDANO_API_URL", "https://api.koios.rest/api/v1"),
}
_CARDANO_FINALITY_CONFIRMATIONS = 2160

def _finality_post(url, payload, timeout=6):
    last = None
    for _attempt in range(2):  # one retry: public RPCs blip
        try:
            req = Request(
                url, data=json.dumps(payload).encode(),
                headers={"Content-Type": "application/json",
                         "User-Agent": "manteclaw-registry/1.0",
                         "Accept-Encoding": "gzip"})
            with urlopen(req, timeout=timeout) as resp:
                raw = resp.read(1048577)
                if len(raw) > 1048576:
                    raise ValueError("RPC response too large")
                if resp.headers.get(
                        "Content-Encoding") == "gzip":
                    raw = gzip.decompress(raw)
            return json.loads(raw)
        except Exception as exc:
            last = exc
    raise last

def _finality_rpc(rail, payload, transport=None):
    env_name, default = _FINALITY_RPC_DEFAULTS[rail]
    url = os.environ.get(env_name, "").strip() or default
    return (transport or _finality_post)(url, payload)

def _fin(status, detail, block=None, block_hash=None):
    return {"status": status, "detail": detail, "block": block,
            "block_hash": block_hash}



_TRANSFER_TOPIC = ("0xddf252ad1be2c89b69c2b068fc378daa952ba7f163c4"
                   "a11628f55a4df523b3ef")


def _expected_amount(expected):
    try:
        v = (expected or {}).get("amount")
        return int(str(v)) if v is not None else None
    except Exception:
        return None


def _evm_payment_match(receipt, tx, expected):
    """True/False/None: does this EVM tx pay expected amount of
    expected asset to expected pay_to (from expected payer when
    known)? None = expected fields insufficient to check."""
    if not expected:
        return None
    pay_to = str(expected.get("pay_to") or "").lower()
    amount = _expected_amount(expected)
    if not re.fullmatch(r"0x[0-9a-f]{40}", pay_to) or amount is None:
        return None
    payer = str(expected.get("payer") or "").lower()
    asset = str(expected.get("asset") or "").lower()
    if re.fullmatch(r"0x[0-9a-f]{40}", asset):
        for log in receipt.get("logs") or []:
            topics = [str(t).lower() for t in log.get("topics") or []]
            if str(log.get("address") or "").lower() != asset:
                continue
            if len(topics) < 3 or topics[0] != _TRANSFER_TOPIC:
                continue
            if topics[2][-40:] != pay_to[2:]:
                continue
            if re.fullmatch(r"0x[0-9a-f]{40}", payer) \
                    and topics[1][-40:] != payer[2:]:
                continue
            try:
                if int(log.get("data") or "0x0", 16) == amount:
                    return True
            except Exception:
                continue
        return False
    if not tx:
        return None
    try:
        ok = (str(tx.get("to") or "").lower() == pay_to
              and int(tx.get("value") or "0x0", 16) == amount)
    except Exception:
        return False
    if ok and re.fullmatch(r"0x[0-9a-f]{40}", payer):
        ok = str(tx.get("from") or "").lower() == payer
    return ok


def _xrpl_payment_match(result, expected):
    if not expected:
        return None
    pay_to = str(expected.get("pay_to") or "")
    amount = _expected_amount(expected)
    if not pay_to or amount is None:
        return None
    if result.get("Destination") != pay_to:
        return False
    payer = str(expected.get("payer") or "")
    if payer and result.get("Account") != payer:
        return False
    delivered = result.get("delivered_amount",
                           result.get("Amount"))
    asset = str(expected.get("asset") or "")
    try:
        if isinstance(delivered, dict):
            # Issued currency: value is decimal, not atomic drops;
            # only compare when asset names the currency.
            if asset and delivered.get("currency") != asset:
                return False
            return int(float(delivered.get("value"))) == amount \
                if asset else None
        return int(delivered) == amount
    except Exception:
        return False


def _solana_payment_match(tx, expected):
    if not expected or not tx:
        return None
    pay_to = str(expected.get("pay_to") or "")
    amount = _expected_amount(expected)
    if not pay_to or amount is None:
        return None
    meta = tx.get("meta") or {}
    asset = str(expected.get("asset") or "")
    payer = str(expected.get("payer") or "")
    if asset:
        def bal(rows):
            out = {}
            for r in rows or []:
                if r.get("mint") == asset:
                    out[r.get("owner")] = int(
                        (r.get("uiTokenAmount") or {}).get(
                            "amount") or 0)
            return out
        pre, post = bal(meta.get("preTokenBalances")), \
            bal(meta.get("postTokenBalances"))
        if pay_to not in post and pay_to not in pre:
            return False
        if post.get(pay_to, 0) - pre.get(pay_to, 0) != amount:
            return False
        if payer:
            return pre.get(payer, 0) - post.get(payer, 0) == amount
        return True
    keys = [k.get("pubkey") if isinstance(k, dict) else k
            for k in ((tx.get("transaction") or {}).get(
                "message") or {}).get("accountKeys") or []]
    if pay_to not in keys:
        return False
    i = keys.index(pay_to)
    try:
        return (meta["postBalances"][i]
                - meta["preBalances"][i]) == amount
    except Exception:
        return None


def _cardano_payment_match(row, expected):
    if not expected:
        return None
    pay_to = str(expected.get("pay_to") or "")
    amount = _expected_amount(expected)
    outputs = row.get("outputs") if isinstance(row, dict) else None
    if not pay_to or amount is None or not isinstance(outputs, list):
        return None
    for o in outputs:
        if not isinstance(o, dict):
            continue
        addr = o.get("payment_addr") or o.get("address") or ""
        if isinstance(addr, dict):
            addr = addr.get("bech32") or ""
        if addr != pay_to:
            continue
        val = o.get("value")
        lovelace = val.get("lovelace") if isinstance(val, dict) \
            else val
        try:
            if int(lovelace) == amount:
                return True
        except Exception:
            continue
    return False

def check_finality(rail, settlement_hash, prior_block=None,
                   prior_block_hash=None, transport=None,
                   expected=None):
    """One chain check. Returns {status, detail, block,
    block_hash}; status in FINALITY_STATES. Never raises."""
    h = str(settlement_hash or "").strip()
    if rail not in _FINALITY_RPC_DEFAULTS:
        return _fin("unknown", "unsupported_rail")
    if not h or set(h.lower().replace("0x", "", 1)) <= {"0"}:
        return _fin("unknown", "missing_or_zero_settlement_hash")
    absent = ("reorged", "previously_seen_tx_now_absent") \
        if prior_block is not None else \
        ("unknown", "tx_not_found_never_seen_in_block")
    try:
        if rail in ("base", "polygon"):
            if not re.fullmatch(r"0x[0-9a-fA-F]{64}", h):
                return _fin("unknown", "invalid_settlement_hash")
            out = _finality_rpc(rail, {
                "jsonrpc": "2.0", "id": 1,
                "method": "eth_getTransactionReceipt",
                "params": [h]}, transport)
            receipt = out.get("result")
            if not receipt:
                return _fin(*absent)
            block = int(receipt["blockNumber"], 16)
            block_hash = receipt.get("blockHash")
            if receipt.get("status") == "0x0":
                return _fin("unknown", "tx_failed_on_chain",
                            block, block_hash)
            _pm = None
            if expected:
                _tx = None
                try:
                    _tx = (_finality_rpc(rail, {
                        "jsonrpc": "2.0", "id": 3,
                        "method": "eth_getTransactionByHash",
                        "params": [h]}, transport)
                        .get("result"))
                except Exception:
                    _tx = None
                _pm = _evm_payment_match(receipt, _tx, expected)
                if _pm is False:
                    return _fin("unknown",
                                "payment_fields_mismatch",
                                block, block_hash)
            reincluded = bool(prior_block_hash and block_hash
                              and prior_block_hash.lower()
                              != block_hash.lower())
            try:
                fin = _finality_rpc(rail, {
                    "jsonrpc": "2.0", "id": 2,
                    "method": "eth_getBlockByNumber",
                    "params": ["finalized", False]}, transport)
                fin_block = int(fin["result"]["number"], 16)
            except Exception:
                return _fin("observed",
                            "receipt_seen_finalized_check_failed",
                            block, block_hash)
            if block <= fin_block:
                return _fin("finalized",
                            "receipt_block_<=_finalized_block_tag"
                            + ("_after_reorg_reinclusion"
                               if reincluded else "")
                            + ("_payment_fields_verified"
                               if _pm else
                               "_payment_fields_unverified"),
                            block, block_hash)
            return _fin("observed",
                        "receipt_seen_not_yet_finalized"
                        + ("_after_reorg_reinclusion"
                           if reincluded else "")
                        + ("_payment_fields_verified"
                           if _pm else
                           "_payment_fields_unverified"),
                        block, block_hash)
        if rail == "solana":
            if not re.fullmatch(r"[1-9A-HJ-NP-Za-km-z]{32,88}", h):
                return _fin("unknown", "invalid_settlement_hash")
            out = _finality_rpc(rail, {
                "jsonrpc": "2.0", "id": 1,
                "method": "getSignatureStatuses",
                "params": [[h], {"searchTransactionHistory": True}]},
                transport)
            st = (out.get("result") or {}).get("value", [None])[0]
            if not st:
                return _fin(*absent)
            if st.get("err"):
                return _fin("unknown", "tx_failed_on_chain",
                            st.get("slot"))
            _pm = None
            if expected:
                try:
                    _tx = (_finality_rpc(rail, {
                        "jsonrpc": "2.0", "id": 2,
                        "method": "getTransaction",
                        "params": [h, {"encoding": "jsonParsed",
                                       "maxSupportedTransactionVersion": 0}]},
                        transport).get("result"))
                except Exception:
                    _tx = None
                _pm = _solana_payment_match(_tx, expected)
                if _pm is False:
                    return _fin("unknown",
                                "payment_fields_mismatch",
                                st.get("slot"))
            _sfx = ("_payment_fields_verified" if _pm else
                    "_payment_fields_unverified")
            if st.get("confirmationStatus") == "finalized":
                return _fin("finalized",
                            "solana_confirmation_status_finalized"
                            + _sfx, st.get("slot"))
            return _fin("observed",
                        "solana_confirmation_status_"
                        + str(st.get("confirmationStatus")
                              or "processed") + _sfx,
                        st.get("slot"))
        if rail == "xrpl":
            if not re.fullmatch(r"[0-9a-fA-F]{64}", h):
                return _fin("unknown", "invalid_settlement_hash")
            out = _finality_rpc(rail, {
                "method": "tx",
                "params": [{"transaction": h, "binary": False}]},
                transport)
            result = out.get("result") or {}
            if result.get("error") == "txnNotFound" \
                    or "hash" not in result:
                if result.get("error") not in (None, "txnNotFound"):
                    return _fin("unknown", "rpc_unavailable")
                return _fin(*absent)
            _pm = _xrpl_payment_match(result, expected)
            if _pm is False:
                return _fin("unknown", "payment_fields_mismatch",
                            result.get("ledger_index"))
            _sfx = ("_payment_fields_verified" if _pm else
                    "_payment_fields_unverified")
            if result.get("validated"):
                return _fin("finalized",
                            "xrpl_validated_ledger" + _sfx,
                            result.get("ledger_index"))
            return _fin("observed",
                        "xrpl_tx_not_yet_validated" + _sfx,
                        result.get("ledger_index"))
        if not re.fullmatch(r"[0-9a-fA-F]{64}", h):
            return _fin("unknown", "invalid_settlement_hash")
        env_name, default = _FINALITY_RPC_DEFAULTS["cardano"]
        base = (os.environ.get(env_name, "").strip()
                or default).rstrip("/")
        rows = (transport or _finality_post)(
            base + "/tx_info", {"_tx_hashes": [h]})
        if not rows:
            return _fin(*absent)
        conf = rows[0].get("num_confirmations")
        if conf is None and rows[0].get("block_height"):
            try:
                tip = (transport or _finality_post)(
                    base + "/tip", {})
                conf = (tip[0]["block_height"]
                        - rows[0]["block_height"] + 1)
            except Exception:
                return _fin(
                    "observed",
                    "cardano_seen_confirmations_unknown",
                    rows[0].get("block_height"))
        _pm = _cardano_payment_match(rows[0], expected)
        if _pm is False:
            return _fin("unknown", "payment_fields_mismatch",
                        rows[0].get("block_height"))
        _sfx = ("_payment_fields_verified" if _pm else
                "_payment_fields_unverified")
        conf = conf or 0
        if conf >= _CARDANO_FINALITY_CONFIRMATIONS:
            return _fin("finalized",
                        f"cardano_confirmations_{conf}>=2160" + _sfx,
                        rows[0].get("block_height"))
        return _fin("observed",
                    f"cardano_confirmations_{conf}<2160" + _sfx,
                    rows[0].get("block_height"))
    except Exception:
        return _fin("unknown", "rpc_unavailable")

def _finality_view(status, detail, checked_epoch, block, block_hash,
                   transitions_json):
    """Public shape. NULL status = pre-feature record: unknown,
    never backfilled by guesswork."""
    try:
        transitions = json.loads(transitions_json) \
            if transitions_json else []
    except Exception:
        transitions = []
    return {
        "status": status if status in FINALITY_STATES else "unknown",
        "detail": detail or "not_yet_chain_checked",
        "checked_at": (datetime.fromtimestamp(
            checked_epoch, tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ") if checked_epoch else None),
        "block": block,
        "block_hash": block_hash,
        "transitions": transitions,
        "mechanism": ("base/polygon: receipt block <= finalized "
                      "block tag; solana: confirmationStatus="
                      "finalized; xrpl: validated ledger; "
                      "cardano: >=2160 confirmations (Koios). "
                      "reorged = previously seen in a block, "
                      "now absent. Finalized is terminal."),
    }

def _reference_text(value):
    """Signed-reference field: string kept verbatim (capped),
    object stored as canonical JSON, anything else dropped."""
    if isinstance(value, str) and value.strip():
        return value.strip()[:1024]
    if isinstance(value, dict) and value:
        return json.dumps(value, sort_keys=True,
                          separators=(",", ":"))[:1024]
    return None

def _reference_value(text):
    if not text:
        return None
    try:
        obj = json.loads(text)
        return obj if isinstance(obj, dict) else text
    except Exception:
        return text

COUNTS_UNITS = {
    "exercised": "unique attempt fingerprints (records)",
    "settled": "unique settlement records deduped by "
               "fingerprint (records, not wallets)",
    "receipts_issued": "unique settlement records (same "
                       "unit as settled)",
    "wallets": "distinct payer wallets (payer-less "
               "records excluded; see payer_coverage)",
    "wallet_days": "distinct (payer, UTC day) pairs",
    "demand_wallet_days": "wallet_days excl. operator-"
                          "flagged; flag moves demand "
                          "only, never settlement count",
    "receipts_verified": "null: not observable here",
}

def dedup_count_units(rows):
    """Offline dedup units (arquia f0262257)."""
    rows = list(rows or [])
    seen = {}
    for r in rows:
        key = str(r.get("fingerprint") or r.get("id")
                  or r.get("call_id") or "")
        if key and key not in seen:
            seen[key] = r
    uniq = list(seen.values())
    wallets, wallet_days, demand_days = set(), set(), set()
    with_payer = 0
    for r in uniq:
        wallet = str(r.get("payer") or r.get("wallet")
                     or "").strip().lower()
        if not wallet:
            continue
        with_payer += 1
        wallets.add(wallet)
        day = r.get("day")
        if not day:
            e = _epoch_of(r.get("ts")
                          or r.get("settlement_time"))
            day = (datetime.fromtimestamp(e, tz=timezone.utc)
                   .strftime("%Y-%m-%d")
                   if e is not None else None)
        if day:
            wallet_days.add((wallet, str(day)))
            if not r.get("operator"):
                demand_days.add((wallet, str(day)))
    return {"inputs": len(rows),
            "unique_settlements": len(uniq),
            "duplicates_dropped": len(rows) - len(uniq),
            "wallets": len(wallets),
            "wallet_days": len(wallet_days),
            "demand_wallet_days": len(demand_days),
            "operator_settlements": sum(
                1 for r in uniq if r.get("operator")),
            "records_with_payer": with_payer,
            "payer_coverage": f"{with_payer}/{len(uniq)}"}

class Store:
    def __init__(self, path):
        os.makedirs(os.path.dirname(os.path.abspath(path)),
                    exist_ok=True)
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode=WAL")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS records ("
            " fingerprint TEXT PRIMARY KEY,"
            " settlement_hash TEXT, call_id TEXT, ts TEXT,"
            " network TEXT, resource TEXT, rail TEXT, receipt TEXT,"
            " payer TEXT, settlement_time TEXT)")
        for col in ("payer", "settlement_time"):
            try:
                self._db.execute(
                    f"ALTER TABLE records ADD COLUMN {col} TEXT")
            except Exception:
                pass  # column already exists
        try:
            self._db.execute(
                "ALTER TABLE records ADD COLUMN received_epoch REAL")
        except Exception:
            pass  # column already exists
        for _col, _typ in (("finality_status", "TEXT"),
                           ("finality_detail", "TEXT"),
                           ("finality_checked_epoch", "REAL"),
                           ("finality_block", "INTEGER"),
                           ("finality_block_hash", "TEXT"),
                           ("finality_transitions", "TEXT")):
            try:
                self._db.execute(
                    f"ALTER TABLE records ADD COLUMN {_col} {_typ}")
            except Exception:
                pass  # column already exists
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS events ("
            " epoch REAL, kind TEXT, reason TEXT, rail TEXT,"
            " fingerprint TEXT)")
        # Rejection-stage persistence (Dec 28, 2026): stage /
        # facilitator / wording for payment_rejected events.
        # Wording is verbatim-or-redacted upstream, never
        # truncated here (cap enforced by sender).
        for col in ("stage", "facilitator", "wording"):
            try:
                self._db.execute(
                    f"ALTER TABLE events ADD COLUMN {col} TEXT")
            except Exception:
                pass
        for col in ("issued_epoch", "consumed_epoch"):
            try:
                self._db.execute(
                    f"ALTER TABLE challenges ADD COLUMN {col} REAL")
            except Exception:
                pass  # column already exists
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_records_tx"
            " ON records(settlement_hash)")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_records_call"
            " ON records(call_id)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS hits ("
            " epoch REAL, rail TEXT, src TEXT, endpoint TEXT,"
            " payer TEXT)")
        _hit_cols = {r[1] for r in self._db.execute(
            "PRAGMA table_info(hits)")}
        for _col, _typ in (("kind", "TEXT"), ("status", "INTEGER"),
                           ("method", "TEXT"),
                           ("amount_atomic", "TEXT"),
                           ("asset", "TEXT"), ("network", "TEXT"),
                           ("referral_host", "TEXT"),
                           ("ua_class", "TEXT"),
                           ("rejection_stage", "TEXT"),
                           ("rejection_reason", "TEXT")):
            if _col not in _hit_cols:
                self._db.execute(
                    f"ALTER TABLE hits ADD COLUMN {_col} {_typ}")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_hits_kind_epoch"
            " ON hits(kind, epoch)")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_hits_payer"
            " ON hits(payer)")
        # Hits retention (Dec 27, 2026, improve item 3): hits hit
        # 868k rows / 56MB (+24MB indexes) in 6 days (~130k/day,
        # 99.97% anonymous src=none) on a 256MB machine / 1GB
        # volume. Anonymous bulk hits older than the raw window
        # (72h default) roll up here by UTC day/rail/src/kind/
        # endpoint, then the raw rows delete in batches.
        # Payer-bearing, free-sample and paid-kind hits stay raw
        # forever (attribution correlation + sample conversion +
        # funnel classification read them; they are ~300 rows).
        # Tenant tables and records are never pruned.
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS hits_daily_rollup ("
            " day TEXT, rail TEXT, src TEXT, kind TEXT,"
            " endpoint TEXT, hits INTEGER,"
            " PRIMARY KEY (day, rail, src, kind, endpoint))")
        # No epoch-only index: it cost ~15MB at 868k rows;
        # idx_hits_kind_epoch + capped raw size suffice.
        self._last_hits_prune = None
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS attempts ("
            " fingerprint TEXT PRIMARY KEY, rail TEXT, epoch REAL)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS challenges ("
            " challenge_id TEXT PRIMARY KEY, fingerprint TEXT,"
            " call_id TEXT, rail TEXT, payer TEXT, message TEXT,"
            " nonce TEXT, expires_epoch REAL, used INTEGER)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS sample_claims ("
            " day TEXT, wallet TEXT, rail TEXT, epoch REAL,"
            " endpoint TEXT, label TEXT,"
            " PRIMARY KEY (day, wallet))")
        _cols = {r[1] for r in self._db.execute(
            "PRAGMA table_info(sample_claims)")}
        for _col in ("endpoint", "label"):
            if _col not in _cols:
                self._db.execute(
                    f"ALTER TABLE sample_claims ADD COLUMN {_col} TEXT")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS tenants ("
            " namespace TEXT PRIMARY KEY, key_hash TEXT,"
            " created_epoch REAL, disabled INTEGER DEFAULT 0)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS tenant_records ("
            " tenant TEXT, fingerprint TEXT, settlement_hash TEXT,"
            " call_id TEXT, ts TEXT, network TEXT, resource TEXT,"
            " receipt TEXT, payer TEXT, settlement_time TEXT,"
            " received_epoch REAL,"
            " PRIMARY KEY (tenant, fingerprint))")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_tenant_records_call"
            " ON tenant_records(tenant, call_id)")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_tenant_records_tx"
            " ON tenant_records(tenant, settlement_hash)")
        for _col, _typ in (("finality_status", "TEXT"),
                           ("finality_detail", "TEXT"),
                           ("finality_checked_epoch", "REAL"),
                           ("finality_block", "INTEGER"),
                           ("finality_block_hash", "TEXT"),
                           ("finality_transitions", "TEXT")):
            try:
                self._db.execute(
                    "ALTER TABLE tenant_records ADD COLUMN"
                    f" {_col} {_typ}")
            except Exception:
                pass  # column already exists
        try:
            self._db.execute(
                "ALTER TABLE tenants ADD COLUMN"
                " paid_records INTEGER DEFAULT 0")
        except Exception:
            pass  # column already exists
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS tenant_topups ("
            " fingerprint TEXT PRIMARY KEY, tenant TEXT,"
            " settlement_hash TEXT, payer TEXT, amount TEXT,"
            " records_credited INTEGER, status TEXT, epoch REAL)")
        # Top-up binding challenges (Dec 27, 2026): the EIP-3009
        # authorization a payer signs binds only from/to/value/
        # validity/nonce -- NOT the tenant or this resource. A
        # signed $1 authorization minted for another tenant (or
        # another $1 exact-scheme endpoint paying the same wallet)
        # could therefore be submitted here first and credit the
        # wrong namespace. Fix: the 402 challenge issues a
        # server-generated nonce bound to (tenant, expiry); the
        # payer must use it as authorization.nonce, and it is
        # consumed atomically, exactly once, before settlement.
        # A payment whose nonce was not issued for THIS tenant is
        # refused before the facilitator is ever called.
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS topup_challenges ("
            " nonce TEXT PRIMARY KEY, tenant TEXT,"
            " expires_epoch REAL, used INTEGER DEFAULT 0)")
        try:
            self._db.execute(
                "ALTER TABLE tenants ADD COLUMN wallet_address TEXT")
        except Exception:
            pass
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS siwe_nonces ("
            " nonce TEXT PRIMARY KEY, namespace TEXT, address TEXT,"
            " purpose TEXT, message_hash TEXT, expires_epoch REAL,"
            " used INTEGER DEFAULT 0)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS tenant_sessions ("
            " token_hash TEXT PRIMARY KEY, namespace TEXT,"
            " address TEXT, expires_epoch REAL)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS tenant_idempotency ("
            " tenant TEXT, key_hash TEXT, request_hash TEXT,"
            " fingerprint TEXT, result TEXT, created_epoch REAL,"
            " PRIMARY KEY (tenant, key_hash))")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS tenant_attempts ("
            " tenant TEXT, fingerprint TEXT, epoch REAL,"
            " PRIMARY KEY (tenant, fingerprint))")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS tenant_receipt_keys ("
            " tenant TEXT, key_id TEXT, public_key TEXT,"
            " created_epoch REAL,"
            " PRIMARY KEY (tenant, key_id))")
        try:
            self._db.execute(
                "ALTER TABLE tenants ADD COLUMN"
                " free_records INTEGER")
        except Exception:
            pass  # column already exists
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS free_claims ("
            " wallet TEXT PRIMARY KEY, namespace TEXT,"
            " epoch REAL)")
        self._db.execute(
            "UPDATE tenants SET free_records=100"
            " WHERE free_records IS NULL")
        self._db.execute(
            "INSERT OR IGNORE INTO free_claims"
            " (wallet, namespace, epoch)"
            " SELECT lower(wallet_address), namespace,"
            " created_epoch FROM tenants"
            " WHERE wallet_address IS NOT NULL"
            " ORDER BY created_epoch")
        for _col, _decl in (("root", "TEXT"),
                            ("records", "INTEGER"),
                            ("source", "TEXT")):
            try:
                self._db.execute(
                    "ALTER TABLE free_claims ADD COLUMN "
                    + _col + " " + _decl)
            except Exception:
                pass  # column already exists
        for _w, _ns, _ep in self._db.execute(
                "SELECT wallet, namespace, epoch"
                " FROM free_claims WHERE root IS NULL"
                ).fetchall():
            self._db.execute(
                "UPDATE free_claims SET root=?, records=?,"
                " source='legacy' WHERE wallet=?",
                (free_claim_root(_ns, _w, 100, _ep or 0),
                 100, _w))
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS payer_leaderboard ("
            " id INTEGER PRIMARY KEY CHECK (id=1),"
            " payload TEXT, updated_epoch REAL)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS dataset_payments ("
            " fingerprint TEXT PRIMARY KEY, payer TEXT,"
            " resource TEXT, amount TEXT,"
            " settlement_hash TEXT, status TEXT, epoch REAL)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS dataset_tokens ("
            " token_hash TEXT PRIMARY KEY, payer TEXT,"
            " week TEXT, call_id TEXT, expires_epoch REAL,"
            " used INTEGER DEFAULT 0)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS dataset_challenges ("
            " nonce TEXT PRIMARY KEY, payer TEXT, week TEXT,"
            " message TEXT, expires_epoch REAL,"
            " used INTEGER DEFAULT 0)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS dataset_payment_challenges ("
            " nonce TEXT PRIMARY KEY, resource TEXT,"
            " expires_epoch REAL, used INTEGER DEFAULT 0)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS dataset_downloads ("
            " payer TEXT, week TEXT, count INTEGER,"
            " PRIMARY KEY (payer, week))")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS uptime_probes ("
            " epoch REAL, rail TEXT, status TEXT,"
            " http_status INTEGER, latency_ms INTEGER)")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_uptime_probes"
            " ON uptime_probes(rail, epoch)")
        try:
            self._db.execute(
                "ALTER TABLE records ADD COLUMN seq INTEGER")
        except Exception:
            pass  # column already exists
        _unseq = self._db.execute(
            "SELECT fingerprint FROM records WHERE seq IS NULL"
            " ORDER BY COALESCE(received_epoch, 0),"
            " COALESCE(settlement_time, ts, ''), fingerprint"
        ).fetchall()
        if _unseq:
            _next = self._db.execute(
                "SELECT COALESCE(MAX(seq),0) FROM records"
            ).fetchone()[0]
            for (_fp,) in _unseq:
                _next += 1
                self._db.execute(
                    "UPDATE records SET seq=? WHERE"
                    " fingerprint=?", (_next, _fp))
        self._db.execute(
            "CREATE UNIQUE INDEX IF NOT EXISTS idx_records_seq"
            " ON records(seq)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS checkpoints ("
            " seq INTEGER PRIMARY KEY, created_at TEXT,"
            " record_count INTEGER, neighbour_count INTEGER,"
            " checkpoint_hash TEXT UNIQUE, payload TEXT,"
            " anchor TEXT)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS dispute_neighbours ("
            " seq INTEGER PRIMARY KEY, call_id TEXT,"
            " entry_hash TEXT UNIQUE, prev_entry_hash TEXT,"
            " entry TEXT, received_epoch REAL)")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_disputes_call"
            " ON dispute_neighbours(call_id, seq)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS bug_reports ("
            " id TEXT PRIMARY KEY, created_at TEXT,"
            " source_rail TEXT, rail TEXT, endpoint TEXT,"
            " observed TEXT, expected TEXT,"
            " status_codes TEXT, measurements TEXT,"
            " contact TEXT, evidence_url TEXT,"
            " content_hash TEXT, client_ip_hash TEXT,"
            " status TEXT DEFAULT 'new',"
            " test INTEGER DEFAULT 0)")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_bug_hash"
            " ON bug_reports(content_hash, created_at)")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_bug_ip"
            " ON bug_reports(client_ip_hash, created_at)")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_bug_created"
            " ON bug_reports(created_at)")
        for _tbl in ("records", "tenant_records"):
            try:
                self._db.execute(
                    f"ALTER TABLE {_tbl} ADD COLUMN"
                    " reference TEXT")
            except Exception:
                pass  # column already exists
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS"
            " tenant_receipt_key_history ("
            " seq INTEGER PRIMARY KEY, tenant TEXT,"
            " key_id TEXT, public_key TEXT, event TEXT,"
            " epoch REAL, source TEXT)")
        if not self._db.execute(
                "SELECT 1 FROM tenant_receipt_key_history"
                " LIMIT 1").fetchone():
            for _t, _k, _p, _e in self._db.execute(
                    "SELECT tenant, key_id, public_key,"
                    " created_epoch FROM"
                    " tenant_receipt_keys").fetchall():
                self._db.execute(
                    "INSERT INTO"
                    " tenant_receipt_key_history (tenant,"
                    " key_id, public_key, event, epoch,"
                    " source) VALUES (?,?,?,'registered',"
                    "?, 'backfill_current_keys')",
                    (_t, _k, _p, _e))
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS"
            " tenant_response_retention ("
            " tenant TEXT, fingerprint TEXT, body TEXT,"
            " body_hash TEXT, stored_epoch REAL,"
            " expires_epoch REAL,"
            " PRIMARY KEY (tenant, fingerprint))")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS"
            " tenant_claim_writes ("
            " binding_hash TEXT PRIMARY KEY, tenant TEXT,"
            " wallet TEXT, claim_hash TEXT,"
            " fingerprint TEXT, request_hash TEXT,"
            " result TEXT, created_epoch REAL)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS retrieval_log ("
            " epoch REAL, scope TEXT, namespace TEXT,"
            " identifier_hash TEXT, reason TEXT)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS"
            " dispute_challenges ("
            " seq INTEGER PRIMARY KEY, id TEXT UNIQUE,"
            " call_id TEXT, created_at TEXT,"
            " reason_code TEXT, statement TEXT,"
            " hand TEXT, content_hash TEXT,"
            " client_ip_hash TEXT, prev_hash TEXT,"
            " entry_hash TEXT)")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS"
            " idx_challenges_call ON"
            " dispute_challenges(call_id, seq)")
        self._db.commit()

    def record_uptime_probes(self, epoch, services):
        """Persist one probe sample per rail (SLA, Dec 23 2026).

        Throttled: a rail is recorded at most once per 50s, so
        page hits inside the 60s uptime cache cannot inflate
        sample counts. Unknown (probes-disabled) rows are never
        recorded. Prunes samples older than 31 days. Returns
        rows written. Never raises into the request path --
        callers wrap, and a failed sample must not break
        /uptime or /sla."""
        written = 0
        with self._lock:
            for svc in services:
                rail = svc.get("rail")
                status = svc.get("status")
                if not rail or rail == "registry":
                    continue
                if status not in ("operational", "degraded",
                                  "down"):
                    continue
                row = self._db.execute(
                    "SELECT MAX(epoch) FROM uptime_probes"
                    " WHERE rail=?", (rail,)).fetchone()
                if row and row[0] is not None \
                        and epoch - row[0] < 50:
                    continue
                self._db.execute(
                    "INSERT INTO uptime_probes"
                    " (epoch, rail, status, http_status,"
                    " latency_ms) VALUES (?,?,?,?,?)",
                    (epoch, rail, status,
                     svc.get("http_status"),
                     svc.get("latency_ms")))
                written += 1
            self._db.execute(
                "DELETE FROM uptime_probes WHERE epoch < ?",
                (epoch - 31 * 86400,))
            self._db.commit()
        return written

    def uptime_windows(self, now, windows):
        """Measured probe-success windows per rail (SLA).

        windows: tuple of (label, seconds). For each rail and
        window: sample counts by status, success_pct =
        operational / (operational+degraded+down) * 100 (None
        when no scored samples), first/last sample epoch in
        the window, and partial=True when sampling does not
        cover the whole window (first-ever sample is younger
        than the window, or the newest sample is stale).
        Sample-based, not time-weighted; stated as such."""
        out = {}
        with self._lock:
            first_ever = dict(self._db.execute(
                "SELECT rail, MIN(epoch) FROM uptime_probes"
                " GROUP BY rail").fetchall())
            for label, secs in windows:
                since = now - secs
                rows = self._db.execute(
                    "SELECT rail, status, COUNT(*),"
                    " MIN(epoch), MAX(epoch),"
                    " AVG(latency_ms) FROM uptime_probes"
                    " WHERE epoch >= ?"
                    " GROUP BY rail, status",
                    (since,)).fetchall()
                per = {}
                for rail, status, n, lo, hi, lat in rows:
                    d = per.setdefault(rail, {
                        "samples": 0, "operational": 0,
                        "degraded": 0, "down": 0,
                        "first_sample_epoch": lo,
                        "last_sample_epoch": hi,
                        "_lat_sum": 0.0, "_lat_n": 0})
                    d["samples"] += n
                    if status in d:
                        d[status] += n
                    d["first_sample_epoch"] = min(
                        d["first_sample_epoch"], lo)
                    d["last_sample_epoch"] = max(
                        d["last_sample_epoch"], hi)
                    if lat is not None:
                        d["_lat_sum"] += lat * n
                        d["_lat_n"] += n
                for rail, d in per.items():
                    scored = (d["operational"] + d["degraded"]
                              + d["down"])
                    d["success_pct"] = (
                        round(100.0 * d["operational"] / scored, 3)
                        if scored else None)
                    d["avg_latency_ms"] = (
                        round(d["_lat_sum"] / d["_lat_n"])
                        if d["_lat_n"] else None)
                    del d["_lat_sum"], d["_lat_n"]
                    fe = first_ever.get(rail)
                    d["partial"] = bool(
                        fe is None or fe > since + 600
                        or d["last_sample_epoch"] < now - 900)
                    d["window_seconds"] = secs
                out[label] = per
        return {"windows": out,
                "first_sample_epoch_by_rail": first_ever}

    def claim_sample(self, day, wallet, rail, endpoint=None,
                     label=None):
        if not day or not wallet:
            return False
        label = str(label)[:32] if label in (
            "verification", "own", "real") else None
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO sample_claims"
                " (day, wallet, rail, epoch, endpoint, label)"
                " VALUES (?,?,?,?,?,?)",
                (str(day)[:16], str(wallet).lower()[:128],
                 str(rail)[:32] if rail else None, time.time(),
                 str(endpoint)[:256] if endpoint else None, label))
            self._db.commit()
            return cur.rowcount > 0

    def release_sample(self, day, wallet):
        """Delete a free-sample claim (Dec 24, 2026 error-dict fix):
        a sample that served no data is refunded, and rails are
        multi-machine, so the refund must release the shared claim
        or a retry landing on another machine stays blocked.
        Wallet lowercased exactly as claim_sample stores it."""
        if not day or not wallet:
            return False
        with self._lock:
            cur = self._db.execute(
                "DELETE FROM sample_claims"
                " WHERE day=? AND wallet=?",
                (str(day)[:16], str(wallet).lower()[:128]))
            self._db.commit()
            return cur.rowcount > 0

    def sample_claims(self):
        """All free-sample claims + free-sample hits (Dec 21,
        2026, Improvement 4: sample conversion tracking). Claims
        are the authoritative (day, wallet, rail) rows; hits carry
        the sampled endpoint. Volume is capped at one claim per
        wallet per UTC day, so returning every row is fine.
        Read-only; same secret auth as every other endpoint."""
        with self._lock:
            claims = self._db.execute(
                "SELECT day, wallet, rail, epoch, endpoint, label"
                " FROM sample_claims ORDER BY epoch").fetchall()
            hits = self._db.execute(
                "SELECT epoch, rail, endpoint, payer FROM hits"
                " WHERE src='free-sample' ORDER BY epoch").fetchall()
        return {
            "claims": [{"day": d, "wallet": w, "rail": r,
                        "epoch": e, "endpoint": ep, "label": lb}
                       for d, w, r, e, ep, lb in claims],
            "hits": [{"epoch": e, "rail": r, "endpoint": ep,
                      "payer": p} for e, r, ep, p in hits],
        }

    def record(self, rec):
        rail = rec.get("rail") or rail_for_network(rec.get("network"))
        with self._lock:
            _fin0 = "observed" if rec.get("settlement_hash") \
                else "unknown"
            cur = self._db.execute(
                "INSERT OR IGNORE INTO records (fingerprint,"
                " settlement_hash, call_id, ts, network, resource,"
                " rail, receipt, payer, settlement_time,"
                " received_epoch, finality_status, finality_detail,"
                " finality_transitions, seq, reference)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,"
                " (SELECT COALESCE(MAX(seq),0)+1 FROM records),"
                " ?)",
                (rec.get("fingerprint"), rec.get("settlement_hash"),
                 rec.get("call_id"), rec.get("ts"),
                 rec.get("network"), rec.get("resource"), rail,
                 rec.get("receipt"), rec.get("payer"),
                 rec.get("settlement_time") or rec.get("ts"),
                 time.time(), _fin0,
                 "reported_by_rail_not_yet_chain_checked",
                 json.dumps([{"status": _fin0,
                              "at": datetime.now(timezone.utc)
                              .strftime("%Y-%m-%dT%H:%M:%SZ"),
                              "detail": "reported_by_rail"}]),
                 _reference_text(rec.get("reference"))))
            self._db.commit()
            return cur.rowcount > 0

    def lookup(self, key):
        if not key:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT fingerprint, settlement_hash, call_id, ts,"
                " network, resource, rail, receipt, payer,"
                " settlement_time, finality_status, finality_detail,"
                " finality_checked_epoch, finality_block,"
                " finality_block_hash, finality_transitions,"
                " reference"
                " FROM records"
                " WHERE fingerprint=? OR call_id=? OR settlement_hash=?"
                " LIMIT 3", (key, key, key)).fetchall()
        if row and len({r[0] for r in row}) > 1:
            return None  # ambiguous key: fail closed
        row = row[0] if row else None
        if not row:
            FALLBACK_LOOKUP_COUNTS["miss"] += 1
            return None
        _matched = "call_id" if key == row[2] else ("fingerprint" if key == row[0] else "settlement_hash")
        FALLBACK_LOOKUP_COUNTS[_matched] += 1
        return {
            "matched_by": _matched,
            "fallback_lookup": _matched != "call_id",
            "fingerprint": row[0], "settlement_hash": row[1],
            "call_id": row[2], "ts": row[3], "network": row[4],
            "resource": row[5], "rail": row[6], "receipt": row[7],
            "payer": row[8],
            "settlement_time": row[9] or row[3],
            "reference": _reference_value(row[16]),
            "finality": _finality_view(*row[10:16]),
        }

    def is_used(self, fingerprint):
        with self._lock:
            row = self._db.execute(
                "SELECT 1 FROM records WHERE fingerprint=? LIMIT 1",
                (fingerprint,)).fetchone()
        return row is not None

    def store_challenge(self, ch):
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO challenges (challenge_id,"
                " fingerprint, call_id, rail, payer, message, nonce,"
                " expires_epoch, used, issued_epoch)"
                " VALUES (?,?,?,?,?,?,?,?,0,?)",
                (ch.get("challenge_id"), ch.get("fingerprint"),
                 ch.get("call_id"), ch.get("rail"), ch.get("payer"),
                 ch.get("message"), ch.get("nonce"),
                 float(ch.get("expires_epoch") or 0), time.time()))
            self._db.commit()
            return cur.rowcount > 0

    def consume_challenge(self, challenge_id):
        """Atomically consume a challenge. Returns (challenge,
        replayed): replayed is True when the challenge exists but
        was already used; (None, False) when unknown."""
        with self._lock:
            cur = self._db.execute(
                "UPDATE challenges SET used=1, consumed_epoch=?"
                " WHERE challenge_id=? AND used=0",
                (time.time(), challenge_id))
            self._db.commit()
            row = self._db.execute(
                "SELECT challenge_id, fingerprint, call_id, rail,"
                " payer, message, nonce, expires_epoch, used"
                " FROM challenges WHERE challenge_id=?",
                (challenge_id,)).fetchone()
        if not row:
            return None, False
        ch = {
            "challenge_id": row[0], "fingerprint": row[1],
            "call_id": row[2], "rail": row[3], "payer": row[4],
            "message": row[5], "nonce": row[6],
            "expires_epoch": row[7], "used": bool(row[8]),
        }
        return ch, cur.rowcount == 0

    def note_attempt(self, fingerprint, rail, epoch):
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO attempts (fingerprint, rail,"
                " epoch) VALUES (?,?,?)",
                (fingerprint, rail, float(epoch)))
            self._db.commit()
            return cur.rowcount > 0

    def settlements(self, rail):
        with self._lock:
            rows = self._db.execute(
                "SELECT fingerprint, ts FROM records WHERE rail=?",
                (rail,)).fetchall()
        return [{"fingerprint": r[0], "ts": r[1]} for r in rows]

    def attempts_map(self, rail):
        with self._lock:
            rows = self._db.execute(
                "SELECT fingerprint, epoch FROM attempts"
                " WHERE rail=?", (rail,)).fetchall()
        return {r[0]: r[1] for r in rows}

    def counts(self, rail):
        now = time.time()
        windows = (("last_24h", 86400), ("last_7d", 7 * 86400),
                   ("last_30d", 30 * 86400), ("all_time", None))
        attempts = self.attempts_map(rail)
        with self._lock:
            records = [
                {"fingerprint": r[0], "ts": r[1],
                 "payer": r[2]}
                for r in self._db.execute(
                    "SELECT fingerprint, ts, payer FROM"
                    " records WHERE rail=?", (rail,))]
        out = {}
        for name, span in windows:
            cutoff = None if span is None else now - span
            ex = sum(1 for e in attempts.values()
                     if cutoff is None or e >= cutoff)
            in_window = []
            for rec in records:
                e = _epoch_of(rec.get("ts"))
                if cutoff is None or (e is not None
                                      and e >= cutoff):
                    in_window.append(rec)
            units = dedup_count_units(in_window)
            st = units["unique_settlements"]
            out[name] = {"exercised": ex, "settled": st,
                "receipts_issued": st,
                "receipts_verified": None,
                "wallets": units["wallets"],
                "wallet_days": units["wallet_days"],
                "demand_wallet_days":
                    units["demand_wallet_days"],
                "payer_coverage": units["payer_coverage"]}
        return out


    TENANT_RECORD_QUOTA = 100

    def create_tenant(self, namespace):
        key = "mcr_live_" + _secrets.token_urlsafe(32)
        key_hash = hashlib.sha256(key.encode()).hexdigest()
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO tenants"
                " (namespace, key_hash, created_epoch,"
                " free_records) VALUES (?,?,?,0)",
                (namespace, key_hash, time.time()))
            self._db.commit()
            if cur.rowcount == 0:
                return None
        return key

    def tenant_authed(self, namespace, presented_key):
        if not namespace or not presented_key:
            return False
        with self._lock:
            row = self._db.execute(
                "SELECT key_hash, disabled FROM tenants"
                " WHERE namespace=?", (namespace,)).fetchone()
        if not row or row[1]:
            return False
        presented_hash = hashlib.sha256(
            presented_key.encode()).hexdigest()
        return hmac.compare_digest(presented_hash, row[0])

    def tenant_exists(self, namespace):
        with self._lock:
            return self._db.execute(
                "SELECT 1 FROM tenants WHERE namespace=?"
                " AND COALESCE(disabled,0)=0",
                (namespace,)).fetchone() is not None

    def bound_wallet(self, namespace):
        with self._lock:
            row = self._db.execute(
                "SELECT wallet_address FROM tenants"
                " WHERE namespace=?", (namespace,)).fetchone()
        return row[0] if row else None

    def free_claim_record(self, namespace, public=False):
        """Free-claim binding record for a namespace, or None.

        Full form (tenant-authed surfaces): namespace, wallet,
        root, records, claimed_epoch, source. Public form
        omits the wallet — bound wallets were never public on
        this registry (only wallet_bound yes/no), so the root
        is the public commitment and the wallet holder can
        recompute it. If the bound wallet claimed its free
        100 on a different namespace, returns that fact
        without naming the other namespace."""
        with self._lock:
            row = self._db.execute(
                "SELECT wallet, root, records, epoch, source"
                " FROM free_claims WHERE namespace=?",
                (namespace,)).fetchone()
            if row is None:
                wrow = self._db.execute(
                    "SELECT wallet_address FROM tenants"
                    " WHERE namespace=?",
                    (namespace,)).fetchone()
                if wrow and wrow[0] and self._db.execute(
                        "SELECT 1 FROM free_claims"
                        " WHERE wallet=?",
                        (wrow[0].lower(),)).fetchone():
                    return {"namespace": namespace,
                            "claimed": False,
                            "claimed_on_other_namespace": True}
                return None
        out = {"namespace": namespace, "claimed": True,
               "root": row[1], "records": row[2],
               "claimed_epoch": row[3], "source": row[4],
               "root_definition": FREE_CLAIM_ROOT_DEFINITION}
        if not public:
            out["wallet"] = row[0]
        return out

    def bind_wallet(self, namespace, address):
        """Bind wallet; claim the free 100 if this wallet has
        never claimed free on any namespace. Returns
        (bound, free_granted_now). A wallet that already
        claimed elsewhere binds fine but grants 0 — the
        namespace runs on paid top-ups. Grandfathered tenants
        (free already 100) keep it; their wallet is recorded
        as claimed so it cannot farm another namespace."""
        wallet = address.lower()
        with self._lock:
            cur = self._db.execute(
                "UPDATE tenants SET wallet_address=?"
                " WHERE namespace=? AND (wallet_address IS NULL"
                " OR lower(wallet_address)=lower(?))",
                (address, namespace, address))
            if cur.rowcount == 0:
                self._db.commit()
                return (False, False)
            row = self._db.execute(
                "SELECT free_records FROM tenants"
                " WHERE namespace=?", (namespace,)).fetchone()
            free = (row[0] or 0) if row else 0
            _claim_epoch = time.time()
            claim = self._db.execute(
                "INSERT OR IGNORE INTO free_claims"
                " (wallet, namespace, epoch, root, records,"
                " source) VALUES (?,?,?,?,?,?)",
                (wallet, namespace, _claim_epoch,
                 free_claim_root(namespace, wallet,
                                 self.TENANT_RECORD_QUOTA,
                                 _claim_epoch),
                 self.TENANT_RECORD_QUOTA, "bind"))
            granted = False
            if free == 0 and claim.rowcount > 0:
                self._db.execute(
                    "UPDATE tenants SET free_records=?"
                    " WHERE namespace=?",
                    (self.TENANT_RECORD_QUOTA, namespace))
                granted = True
            elif free == 0:
                owner = self._db.execute(
                    "SELECT namespace FROM free_claims"
                    " WHERE wallet=?", (wallet,)).fetchone()
                if owner and owner[0] == namespace:
                    self._db.execute(
                        "UPDATE tenants SET free_records=?"
                        " WHERE namespace=?",
                        (self.TENANT_RECORD_QUOTA, namespace))
                    granted = True
            self._db.commit()
            return (True, granted)

    def rotate_tenant_key(self, namespace):
        key = "mcr_live_" + _secrets.token_urlsafe(32)
        key_hash = hashlib.sha256(key.encode()).hexdigest()
        with self._lock:
            cur = self._db.execute(
                "UPDATE tenants SET key_hash=? WHERE namespace=?",
                (key_hash, namespace))
            self._db.execute(
                "DELETE FROM tenant_sessions WHERE namespace=?",
                (namespace,))
            self._db.commit()
            return key if cur.rowcount else None

    def create_siwe_nonce(self, namespace, address, purpose,
                          message, nonce, expires):
        mh = hashlib.sha256(message.encode()).hexdigest()
        with self._lock:
            self._db.execute(
                "DELETE FROM siwe_nonces WHERE expires_epoch<?",
                (time.time(),))
            self._db.execute(
                "INSERT INTO siwe_nonces (nonce, namespace,"
                " address, purpose, message_hash, expires_epoch)"
                " VALUES (?,?,?,?,?,?)",
                (nonce, namespace, address.lower(), purpose,
                 mh, expires))
            self._db.commit()

    def consume_siwe_nonce(self, nonce, namespace, address,
                           message):
        mh = hashlib.sha256(message.encode()).hexdigest()
        with self._lock:
            row = self._db.execute(
                "SELECT purpose, message_hash, expires_epoch, used"
                " FROM siwe_nonces WHERE nonce=? AND namespace=?"
                " AND address=?",
                (nonce, namespace, address.lower())).fetchone()
            if not row or row[3]:
                return None
            self._db.execute(
                "UPDATE siwe_nonces SET used=1 WHERE nonce=?",
                (nonce,))
            self._db.commit()
            if row[2] < time.time():
                return None
            if not hmac.compare_digest(row[1], mh):
                return None
            return row[0]

    def create_session(self, namespace, address):
        token = "mcs_" + _secrets.token_urlsafe(32)
        th = hashlib.sha256(token.encode()).hexdigest()
        with self._lock:
            self._db.execute(
                "DELETE FROM tenant_sessions"
                " WHERE expires_epoch<?", (time.time(),))
            self._db.execute(
                "INSERT INTO tenant_sessions (token_hash,"
                " namespace, address, expires_epoch)"
                " VALUES (?,?,?,?)",
                (th, namespace, address.lower(),
                 time.time() + 3600))
            self._db.commit()
        return token

    def session_authed(self, namespace, presented):
        if not namespace or not presented:
            return False
        th = hashlib.sha256(presented.encode()).hexdigest()
        with self._lock:
            row = self._db.execute(
                "SELECT s.namespace, s.expires_epoch"
                " FROM tenant_sessions s JOIN tenants t"
                " ON t.namespace=s.namespace"
                " WHERE s.token_hash=?"
                " AND COALESCE(t.disabled,0)=0",
                (th,)).fetchone()
        return bool(row and row[0] == namespace
                    and row[1] > time.time())

    def _tenant_record_locked(self, tenant, rec):
        exists = self._db.execute(
            "SELECT 1 FROM tenant_records"
            " WHERE tenant=? AND fingerprint=?",
            (tenant, rec.get("fingerprint"))).fetchone()
        if exists:
            return "exists"
        n = self._db.execute(
            "SELECT COUNT(*) FROM tenant_records"
            " WHERE tenant=?", (tenant,)).fetchone()[0]
        if n >= self._allowance_locked(tenant):
            return "quota"
        _fin0 = "observed" if rec.get("settlement_hash") \
            else "unknown"
        self._db.execute(
            "INSERT INTO tenant_records (tenant, fingerprint,"
            " settlement_hash, call_id, ts, network, resource,"
            " receipt, payer, settlement_time, received_epoch,"
            " finality_status, finality_detail,"
            " finality_transitions, reference)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (tenant, rec.get("fingerprint"),
             rec.get("settlement_hash"), rec.get("call_id"),
             rec.get("ts"), rec.get("network"),
             rec.get("resource"), rec.get("receipt"),
             rec.get("payer"),
             rec.get("settlement_time") or rec.get("ts"),
             time.time(), _fin0,
             "reported_by_tenant_not_yet_chain_checked",
             json.dumps([{"status": _fin0,
                          "at": datetime.now(timezone.utc)
                          .strftime("%Y-%m-%dT%H:%M:%SZ"),
                          "detail": "reported_by_tenant"}]),
             _reference_text(rec.get("reference"))))
        return "stored"

    def tenant_record(self, tenant, rec):
        with self._lock:
            result = self._tenant_record_locked(tenant, rec)
            self._db.commit()
            return result

    def tenant_record_idempotent(self, tenant, rec, idem_key):
        """Returns (result, replayed): result is stored|exists|
        quota|conflict. The key is consumed only on a definitive
        stored/exists outcome — a quota 402 leaves the key free
        so the same retry works after a top-up."""
        key_hash = hashlib.sha256(idem_key.encode()).hexdigest()
        req_hash = hashlib.sha256(json.dumps(
            rec, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()
        with self._lock:
            row = self._db.execute(
                "SELECT request_hash, result FROM"
                " tenant_idempotency WHERE tenant=? AND"
                " key_hash=?", (tenant, key_hash)).fetchone()
            if row:
                if not hmac.compare_digest(row[0], req_hash):
                    return ("conflict", False)
                return (row[1], True)
            result = self._tenant_record_locked(tenant, rec)
            if result in ("stored", "exists"):
                self._db.execute(
                    "INSERT INTO tenant_idempotency (tenant,"
                    " key_hash, request_hash, fingerprint,"
                    " result, created_epoch)"
                    " VALUES (?,?,?,?,?,?)",
                    (tenant, key_hash, req_hash,
                     str(rec.get("fingerprint"))[:512], result,
                     time.time()))
            self._db.commit()
            return (result, False)

    def tenant_lookup(self, tenant, key, payer=None):
        if not key:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT fingerprint, settlement_hash, call_id, ts,"
                " network, resource, receipt, payer,"
                " settlement_time, finality_status, finality_detail,"
                " finality_checked_epoch, finality_block,"
                " finality_block_hash, finality_transitions,"
                " reference"
                " FROM tenant_records"
                " WHERE tenant=? AND (fingerprint=? OR call_id=?"
                " OR settlement_hash=?) LIMIT 3",
                (tenant, key, key, key)).fetchall()
        if not row:
            return None
        if len({r[0] for r in row}) > 1:
            return "ambiguous"
        row = row[0]
        if payer is not None and (
                not row[7]
                or row[7].lower() != str(payer).lower()):
            return "payer_mismatch"
        return {
            "fingerprint": row[0], "settlement_hash": row[1],
            "call_id": row[2], "ts": row[3], "network": row[4],
            "resource": row[5], "receipt": row[6],
            "payer": row[7], "settlement_time": row[8] or row[3],
            "reference": _reference_value(row[15]),
            "finality": _finality_view(*row[9:15]),
        }

    def tenant_used(self, tenant, fingerprint):
        with self._lock:
            row = self._db.execute(
                "SELECT 1 FROM tenant_records"
                " WHERE tenant=? AND fingerprint=? LIMIT 1",
                (tenant, fingerprint)).fetchone()
        return row is not None

    def tenant_note_attempt(self, tenant, fingerprint, epoch):
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO tenant_attempts"
                " (tenant, fingerprint, epoch) VALUES (?,?,?)",
                (tenant, fingerprint, float(epoch)))
            self._db.commit()
            return cur.rowcount > 0

    def tenant_counts(self, tenant):
        now = time.time()
        windows = (("last_24h", 86400), ("last_7d", 7 * 86400),
                   ("last_30d", 30 * 86400), ("all_time", None))
        with self._lock:
            attempts = [r[0] for r in self._db.execute(
                "SELECT epoch FROM tenant_attempts WHERE tenant=?",
                (tenant,)).fetchall()]
            records = [
                {"fingerprint": r[0], "ts": r[1],
                 "payer": r[2]}
                for r in self._db.execute(
                    "SELECT fingerprint, ts, payer FROM"
                    " tenant_records WHERE tenant=?",
                    (tenant,)).fetchall()]
        out = {}
        for name, span in windows:
            cutoff = None if span is None else now - span
            ex = sum(1 for e in attempts
                     if cutoff is None or e >= cutoff)
            in_window = []
            for rec in records:
                e = _epoch_of(rec.get("ts"))
                if cutoff is None or (e is not None
                                      and e >= cutoff):
                    in_window.append(rec)
            units = dedup_count_units(in_window)
            st = units["unique_settlements"]
            out[name] = {"exercised": ex, "settled": st,
                "receipts_issued": st,
                "receipts_verified": None,
                "wallets": units["wallets"],
                "wallet_days": units["wallet_days"],
                "demand_wallet_days":
                    units["demand_wallet_days"],
                "payer_coverage": units["payer_coverage"]}
        return out

    TOPUP_PRICE_ATOMIC = "1000000"  # $1.00 USDC per 1,000 records
    TOPUP_RECORDS = 1000

    def _allowance_locked(self, tenant):
        row = self._db.execute(
            "SELECT paid_records, free_records FROM tenants"
            " WHERE namespace=?", (tenant,)).fetchone()
        if not row:
            return 0
        return (row[1] or 0) + (row[0] or 0)

    def tenant_allowance(self, tenant):
        with self._lock:
            row = self._db.execute(
                "SELECT paid_records, free_records,"
                " wallet_address FROM tenants"
                " WHERE namespace=?", (tenant,)).fetchone()
            used = self._db.execute(
                "SELECT COUNT(*) FROM tenant_records"
                " WHERE tenant=?", (tenant,)).fetchone()[0]
        paid = (row[0] or 0) if row else 0
        free = (row[1] or 0) if row else 0
        bound = bool(row and row[2])
        allowance = free + paid
        return {
            "free_beta_records": free,
            "free_records": free,
            "free_beta_max_records": self.TENANT_RECORD_QUOTA,
            "wallet_bound": bound,
            "free_unlock": (
                None if free or bound else
                "Bind a wallet (SIWE purpose=bind, or Step 3 "
                "on /signup) to unlock 100 free records — one "
                "free claim per wallet across namespaces. "
                "Paid top-up works without binding."),
            "paid_records": paid,
            "allowance_records": allowance,
            "records_used": used,
            "records_remaining": max(0, allowance - used),
            "free_claim": self.free_claim_record(tenant),
            "topup_price_usdc": "1.00",
            "topup_records": self.TOPUP_RECORDS,
            "topup_endpoint": f"/v1/tenants/{tenant}/topup",
            "onboarding": self.tenant_onboarding(tenant),
        }

    def tenant_onboarding(self, tenant):
        """Welcome / next-step nudge (Dec 23, 2026, Task 3/8).

        State-aware checklist for a tenant namespace, computed
        live from the DB: bind wallet -> first (test) record ->
        register receipt signing key -> live. Surfaced in-app
        only (allowance/counts, signup and bind responses, the
        /signup checklist, the /verify page): signup collects
        no email, so there is no address on file to mail and
        none is collected for this. The prompt always names
        the single next step for the namespace's actual state,
        so a returning tenant is nudged to exactly what is
        missing, never re-told finished steps."""
        with self._lock:
            row = self._db.execute(
                "SELECT paid_records, free_records,"
                " wallet_address FROM tenants"
                " WHERE namespace=?", (tenant,)).fetchone()
            used = self._db.execute(
                "SELECT COUNT(*) FROM tenant_records"
                " WHERE tenant=?", (tenant,)).fetchone()[0]
            keys = self._db.execute(
                "SELECT COUNT(*) FROM tenant_receipt_keys"
                " WHERE tenant=?", (tenant,)).fetchone()[0]
        paid = (row[0] or 0) if row else 0
        free = (row[1] or 0) if row else 0
        bound = bool(row and row[2])
        remaining = max(0, free + paid - used)
        steps = {
            "namespace_created": row is not None,
            "wallet_bound": bound,
            "free_records_claimed": free > 0,
            "first_record_written": used > 0,
            "receipt_key_registered": keys > 0,
        }
        if not bound:
            nxt = {
                "id": "bind_wallet",
                "prompt": "Welcome to the registry. Next: "
                    "bind a wallet (Step 3 on /signup, or "
                    "SIWE purpose=bind) to unlock your 100 "
                    "free records — one free claim per "
                    "wallet. Binding also enables wallet "
                    "sign-in and API-key recovery.",
                "link": "/signup",
                "endpoint": "POST /v1/siwe/nonce "
                    "{namespace, address, purpose:'bind'} "
                    "then POST /v1/siwe/verify with "
                    "X-Tenant-Key"}
        elif used == 0 and remaining > 0:
            nxt = {
                "id": "write_test_record",
                "prompt": "Wallet bound and free records "
                    "unlocked. Next: write a test record "
                    "(Step 2 console on /signup, or POST "
                    f"/v1/tenants/{tenant}/records) — it "
                    "uses 1 record — then read it back and "
                    "run the replay check to prove your "
                    "integration end to end.",
                "link": "/signup",
                "endpoint": f"POST /v1/tenants/{tenant}"
                    "/records"}
        elif used == 0:
            nxt = {
                "id": "top_up",
                "prompt": "Wallet bound, but this namespace "
                    "has 0 record allowance (the free 100 "
                    "was claimed on another namespace). "
                    "Next: top up $1.00 USDC for 1,000 "
                    "records, then write a test record.",
                "link": "/signup",
                "endpoint": f"POST /v1/tenants/{tenant}"
                    "/topup"}
        elif keys == 0:
            nxt = {
                "id": "register_receipt_key",
                "prompt": "Records are landing. Next: "
                    "register your Ed25519 receipt signing "
                    "key so buyers can publicly verify "
                    "your receipts at "
                    f"/verify/{tenant} — until then they "
                    "cannot be verified against this "
                    "namespace.",
                "link": f"/verify/{tenant}",
                "endpoint": f"POST /v1/tenants/{tenant}"
                    "/keys {key_id, public_key} with "
                    "X-Tenant-Key (see /docs)"}
        elif remaining == 0:
            nxt = {
                "id": "top_up",
                "prompt": "Namespace is live but record "
                    "allowance is exhausted. Next: top up "
                    "$1.00 USDC for 1,000 more records.",
                "link": "/signup",
                "endpoint": f"POST /v1/tenants/{tenant}"
                    "/topup"}
        else:
            nxt = {
                "id": "live",
                "prompt": "Namespace is live: wallet "
                    "bound, records landing, receipt key "
                    "registered. Wire your service via "
                    "/docs and top up when allowance runs "
                    "low.",
                "link": "/docs",
                "endpoint": f"GET /v1/tenants/{tenant}"
                    "/counts"}
        return {
            "namespace": tenant,
            "steps": steps,
            "records_used": used,
            "records_remaining": remaining,
            "complete": nxt["id"] == "live",
            "next_step": nxt,
            "contact": "in-app only — signup collects no "
                       "email, so no welcome mail is sent",
        }

    TOPUP_CHALLENGE_TTL_SECONDS = 600

    def create_topup_challenge(self, tenant):
        """Issue a single-use EIP-3009 nonce bound to this tenant.

        Returns (nonce_hex_0x, expires_epoch). Expired challenges
        are swept here so the table stays bounded by the top-up
        rate limit x TTL."""
        nonce = "0x" + _secrets.token_hex(32)
        expires = time.time() + self.TOPUP_CHALLENGE_TTL_SECONDS
        with self._lock:
            self._db.execute(
                "DELETE FROM topup_challenges"
                " WHERE expires_epoch<?", (time.time(),))
            self._db.execute(
                "INSERT INTO topup_challenges"
                " (nonce, tenant, expires_epoch, used)"
                " VALUES (?,?,?,0)", (nonce, tenant, expires))
            self._db.commit()
        return nonce, expires

    def consume_topup_challenge(self, tenant, nonce):
        """Atomically consume a challenge nonce for THIS tenant.

        True exactly once, only if the nonce was issued for this
        tenant and has not expired; a nonce issued for another
        tenant is refused WITHOUT consuming it, so probing with a
        victim's nonce cannot burn the victim's challenge."""
        if not isinstance(nonce, str):
            return False
        with self._lock:
            cur = self._db.execute(
                "UPDATE topup_challenges SET used=1"
                " WHERE nonce=? AND tenant=? AND used=0"
                " AND expires_epoch>?",
                (nonce.lower(), tenant, time.time()))
            self._db.commit()
            return cur.rowcount == 1

    def topup_seen(self, fingerprint):
        with self._lock:
            return self._db.execute(
                "SELECT 1 FROM tenant_topups WHERE fingerprint=?",
                (fingerprint,)).fetchone() is not None

    def claim_topup(self, tenant, fingerprint, payer):
        """Insert pending topup; False if fingerprint seen (replay)."""
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO tenant_topups"
                " (fingerprint, tenant, payer, amount,"
                " records_credited, status, epoch)"
                " VALUES (?,?,?,?,?,?,?)",
                (fingerprint, tenant, payer,
                 self.TOPUP_PRICE_ATOMIC, self.TOPUP_RECORDS,
                 "pending", time.time()))
            self._db.commit()
            return cur.rowcount > 0

    def fail_topup(self, fingerprint):
        with self._lock:
            self._db.execute(
                "DELETE FROM tenant_topups WHERE fingerprint=?"
                " AND status='pending'", (fingerprint,))
            self._db.commit()

    def settle_topup(self, tenant, fingerprint, settlement_hash):
        with self._lock:
            cur = self._db.execute(
                "UPDATE tenant_topups SET status='settled',"
                " settlement_hash=? WHERE fingerprint=?"
                " AND tenant=? AND status='pending'",
                (settlement_hash, fingerprint, tenant))
            if cur.rowcount == 0:
                self._db.commit()
                return False
            self._db.execute(
                "UPDATE tenants SET paid_records ="
                " COALESCE(paid_records,0) + ?"
                " WHERE namespace=?",
                (self.TOPUP_RECORDS, tenant))
            self._db.commit()
            return True

    def dataset_claim_payment(self, fingerprint, payer,
                              resource, amount):
        """Insert pending dataset payment; False if the
        fingerprint was seen (replay). Mirrors claim_topup."""
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO dataset_payments"
                " (fingerprint, payer, resource, amount,"
                " status, epoch) VALUES (?,?,?,?,?,?)",
                (fingerprint, payer, resource, amount,
                 "pending", time.time()))
            self._db.commit()
            return cur.rowcount > 0

    DATASET_CHALLENGE_TTL_SECONDS = 600

    def create_dataset_challenge(self, resource):
        """Single-use EIP-3009 nonce bound to this dataset
        resource (kind+week). Without it a signed $4
        authorization for one drop could be presented for
        another (the authorization binds only from/to/value/
        validity/nonce)."""
        nonce = "0x" + _secrets.token_hex(32)
        expires = time.time() + self.DATASET_CHALLENGE_TTL_SECONDS
        with self._lock:
            self._db.execute(
                "DELETE FROM dataset_payment_challenges"
                " WHERE expires_epoch<?", (time.time(),))
            self._db.execute(
                "INSERT INTO dataset_payment_challenges"
                " (nonce, resource, expires_epoch, used)"
                " VALUES (?,?,?,0)", (nonce, resource, expires))
            self._db.commit()
        return nonce, expires

    def consume_dataset_challenge(self, resource, nonce):
        if not isinstance(nonce, str):
            return False
        with self._lock:
            cur = self._db.execute(
                "UPDATE dataset_payment_challenges SET used=1"
                " WHERE nonce=? AND resource=? AND used=0"
                " AND expires_epoch>?",
                (nonce.lower(), resource, time.time()))
            self._db.commit()
            return cur.rowcount == 1

    def dataset_fail_payment(self, fingerprint):
        with self._lock:
            self._db.execute(
                "DELETE FROM dataset_payments"
                " WHERE fingerprint=? AND status='pending'",
                (fingerprint,))
            self._db.commit()

    def dataset_settle_payment(self, fingerprint,
                               settlement_hash):
        with self._lock:
            cur = self._db.execute(
                "UPDATE dataset_payments SET status='settled',"
                " settlement_hash=? WHERE fingerprint=?"
                " AND status='pending'",
                (settlement_hash, fingerprint))
            self._db.commit()
            return cur.rowcount > 0

    def dataset_entitlements(self, payer):
        """The payer's dataset settlement records (the
        entitlement source of truth)."""
        with self._lock:
            rows = self._db.execute(
                "SELECT call_id, ts, resource, payer,"
                " settlement_hash FROM records"
                " WHERE lower(payer)=?"
                " AND resource LIKE '/datasets/weekly/%'"
                " ORDER BY ts", ((payer or "").lower(),)
            ).fetchall()
        return [{"call_id": r[0], "ts": r[1],
                 "resource": r[2], "payer": r[3],
                 "settlement_hash": r[4]} for r in rows]

    def dataset_downloads_used(self, payer, week):
        with self._lock:
            row = self._db.execute(
                "SELECT count FROM dataset_downloads"
                " WHERE payer=? AND week=?",
                ((payer or "").lower(), week)).fetchone()
        return row[0] if row else 0

    def dataset_create_challenge(self, nonce, payer, week,
                                 message, expires_epoch):
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO dataset_challenges"
                " (nonce, payer, week, message,"
                " expires_epoch, used)"
                " VALUES (?,?,?,?,?,0)",
                (nonce, (payer or "").lower(), week, message,
                 expires_epoch))
            self._db.commit()
            return cur.rowcount > 0

    def dataset_consume_challenge(self, nonce):
        """Atomically consume; (row, replayed)."""
        with self._lock:
            row = self._db.execute(
                "SELECT payer, week, message, expires_epoch,"
                " used FROM dataset_challenges WHERE nonce=?",
                (nonce,)).fetchone()
            if not row:
                return None, False
            if row[4]:
                return None, True
            cur = self._db.execute(
                "UPDATE dataset_challenges SET used=1"
                " WHERE nonce=? AND used=0", (nonce,))
            self._db.commit()
            if cur.rowcount == 0:
                return None, True
            return {"payer": row[0], "week": row[1],
                    "message": row[2],
                    "expires_epoch": row[3]}, False

    def dataset_create_token(self, token_hash, payer, week,
                             call_id, expires_epoch):
        with self._lock:
            self._db.execute(
                "INSERT INTO dataset_tokens"
                " (token_hash, payer, week, call_id,"
                " expires_epoch, used) VALUES (?,?,?,?,?,0)",
                (token_hash, (payer or "").lower(), week,
                 call_id, expires_epoch))
            self._db.commit()

    def dataset_redeem_token(self, token_hash, max_downloads):
        """Atomically redeem a single-use token and count the
        download against the per-payer-per-drop cap. Returns
        (status, info): status ok | unknown | used | expired
        | download_limit."""
        with self._lock:
            row = self._db.execute(
                "SELECT payer, week, call_id, expires_epoch,"
                " used FROM dataset_tokens"
                " WHERE token_hash=?", (token_hash,)).fetchone()
            if not row:
                return "unknown", None
            payer, week, call_id, expires, used = row
            if used:
                return "used", None
            if time.time() > expires:
                return "expired", None
            cur = self._db.execute(
                "SELECT count FROM dataset_downloads"
                " WHERE payer=? AND week=?",
                (payer, week)).fetchone()
            count = cur[0] if cur else 0
            if count >= max_downloads:
                return "download_limit", None
            upd = self._db.execute(
                "UPDATE dataset_tokens SET used=1"
                " WHERE token_hash=? AND used=0",
                (token_hash,))
            if upd.rowcount == 0:
                self._db.commit()
                return "used", None
            self._db.execute(
                "INSERT INTO dataset_downloads"
                " (payer, week, count) VALUES (?,?,1)"
                " ON CONFLICT(payer, week) DO UPDATE SET"
                " count=count+1", (payer, week))
            self._db.commit()
            return "ok", {"payer": payer, "week": week,
                          "call_id": call_id,
                          "downloads_used": count + 1}

    def tenant_status(self, tenant, call_id):
        with self._lock:
            row = self._db.execute(
                "SELECT settlement_hash, ts, network, resource,"
                " settlement_time, reference, receipt,"
                " finality_status FROM tenant_records"
                " WHERE tenant=? AND call_id=? LIMIT 1",
                (tenant, call_id)).fetchone()
        if not row:
            return None
        out = {"found": True, "call_id": call_id,
                "status": ("reorged" if row[7] == "reorged"
                           else "settled"),
                "settled": row[7] != "reorged",
                "network": row[2],
                "resource": row[3], "settlement_hash": row[0],
                "settlement_time": row[4] or row[1],
                "reference": _reference_value(row[5]),
                "freshness": self.freshness(tenant=tenant),
                "not_built_yet": not_built_yet_lines()}
        try:
            _rec = json.loads(base64.b64decode(row[6]))
            out["verification_neighbour"] = {
                "checked_at": _iso_now(),
                "key_id": _rec.get("key_id"),
                "key_fingerprint": None,
                "format_version": _rec.get("version"),
                "line": ("Verification neighbour "
                         + _iso_now()[:10] + " \u00b7 key "
                         + str(_rec.get("key_id"))
                         + " \u00b7 format v"
                         + str(_rec.get("version"))
                         + " \u00b7 settlement unchanged")}
        except Exception:
            pass
        return out

    TENANT_RECEIPT_KEY_CAP = 5

    def tenant_register_receipt_key(self, tenant, key_id, pub_b64):
        """Upsert one receipt-signing public key. Returns
        'stored' | 'cap' (distinct key_id cap reached)."""
        with self._lock:
            exists = self._db.execute(
                "SELECT 1 FROM tenant_receipt_keys"
                " WHERE tenant=? AND key_id=?",
                (tenant, key_id)).fetchone()
            if not exists:
                n = self._db.execute(
                    "SELECT COUNT(*) FROM tenant_receipt_keys"
                    " WHERE tenant=?", (tenant,)).fetchone()[0]
                if n >= self.TENANT_RECEIPT_KEY_CAP:
                    return "cap"
            self._db.execute(
                "INSERT INTO tenant_receipt_keys"
                " (tenant, key_id, public_key, created_epoch)"
                " VALUES (?,?,?,?)"
                " ON CONFLICT(tenant, key_id) DO UPDATE SET"
                " public_key=excluded.public_key,"
                " created_epoch=excluded.created_epoch",
                (tenant, key_id, pub_b64, time.time()))
            self._db.execute(
                "INSERT INTO tenant_receipt_key_history"
                " (tenant, key_id, public_key, event, epoch,"
                " source) VALUES (?,?,?,'registered',?,"
                " 'register')",
                (tenant, key_id, pub_b64, time.time()))
            self._db.commit()
            return "stored"

    def tenant_receipt_keys(self, tenant):
        with self._lock:
            rows = self._db.execute(
                "SELECT key_id, public_key, created_epoch"
                " FROM tenant_receipt_keys WHERE tenant=?"
                " ORDER BY key_id", (tenant,)).fetchall()
        return [{"key_id": r[0], "algorithm": "Ed25519",
                 "public_key": r[1],
                 "registered_epoch": r[2]} for r in rows]

    def tenant_revoke_receipt_key(self, tenant, key_id):
        with self._lock:
            row = self._db.execute(
                "SELECT public_key FROM tenant_receipt_keys"
                " WHERE tenant=? AND key_id=?",
                (tenant, key_id)).fetchone()
            cur = self._db.execute(
                "DELETE FROM tenant_receipt_keys"
                " WHERE tenant=? AND key_id=?",
                (tenant, key_id))
            if cur.rowcount > 0:
                self._db.execute(
                    "INSERT INTO tenant_receipt_key_history"
                    " (tenant, key_id, public_key, event,"
                    " epoch, source) VALUES (?,?,?,"
                    " 'revoked',?, 'revoke')",
                    (tenant, key_id,
                     row[0] if row else None, time.time()))
            self._db.commit()
            return cur.rowcount > 0

    def tenant_key_history(self, tenant):
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, key_id, public_key, event,"
                " epoch, source FROM"
                " tenant_receipt_key_history WHERE tenant=?"
                " ORDER BY seq", (tenant,)).fetchall()
        out = []
        for seq, kid, pub, event, epoch, source in rows:
            out.append({
                "seq": seq, "key_id": kid, "event": event,
                "at": _iso_of(epoch), "epoch": epoch,
                "public_key": pub,
                "key_fingerprint": _key_fingerprint(pub),
                "source": source})
        return {"namespace": tenant, "history": out,
                "current_keys": self.tenant_receipt_keys(
                    tenant),
                "note": "Append-only: registrations and "
                        "revocations are never rewritten. "
                        "source backfill_current_keys = key "
                        "predates history (Dec 25, 2026); "
                        "its registered time is the stored "
                        "created_epoch. A receipt signed "
                        "while its key was registered stays "
                        "verifiable against this history "
                        "after rotation/revocation."}

    def tenant_verify_receipt(self, tenant, receipt,
                              payment_response=None,
                              expected=None,
                              ambiguous_parse=False):
        """Verify a tenant-issued receipt against the
        namespace's registered keys. Dec 25, 2026: signature
        validity and confirmed payment are separate checks --
        a valid signature over a failed/reorged settlement
        stays valid-as-signature with payment reorged/unknown.
        Additive fields (verdict_code, checks,
        signature_error_class, verification_neighbour);
        valid/reason/error_class/verdict keep prior meanings.
        Never raises."""
        expected = expected if isinstance(expected, dict) \
            else {}
        verdict = {"valid": False, "namespace": tenant,
                   "verdict_label": _verdict_label(receipt),
                   "settlement_check": "not_checked",
                   "verdict": _verdict_line("not_verified",
                                            "not_checked")}
        def finish(code, sig_status, sig_class):
            verdict["verdict_code"] = code
            verdict["signature_error_class"] = sig_class
            checks = verdict.get("checks") or {}
            checks["signature"] = {
                "status": sig_status,
                "error_class": sig_class,
                "key_id": verdict.get("key_id"),
                "key_fingerprint":
                    verdict.get("key_fingerprint"),
                "format_version":
                    receipt.get("version")
                    if isinstance(receipt, dict) else None}
            verdict["checks"] = checks
            verdict["verification_neighbour"] = {
                "verified_at": _iso_now(),
                "date": _iso_now()[:10],
                "valid": verdict["valid"],
                "key_id": verdict.get("key_id"),
                "key_fingerprint":
                    verdict.get("key_fingerprint"),
                "format_version":
                    receipt.get("version")
                    if isinstance(receipt, dict) else None,
                "line": ("Verification neighbour "
                         + _iso_now()[:10] + " \u00b7 "
                         + ("verified" if verdict["valid"]
                            else "not verified")
                         + " \u00b7 key "
                         + str(verdict.get("key_id"))
                         + " fp "
                         + str(verdict.get(
                             "key_fingerprint"))[:16]
                         + " \u00b7 format v"
                         + str(receipt.get("version")
                               if isinstance(receipt, dict)
                               else None)
                         + " \u00b7 settlement unchanged")}
            return verdict
        if ambiguous_parse:
            verdict["reason"] = "ambiguous_parse"
            verdict["error_class"] = "ambiguous_parse"
            return finish("ambiguous_parse", "not_checked",
                          "transport_canonicalisation")
        if not isinstance(receipt, dict):
            verdict["reason"] = "receipt_not_an_object"
            verdict["error_class"] = "malformed"
            return finish("input_error", "malformed",
                          "transport_canonicalisation")
        sig = _b64_any(receipt.get("signature") or "")
        if sig is None or len(sig) != 64:
            verdict["reason"] = "missing_or_invalid_signature"
            verdict["error_class"] = \
                "malformed_or_canonicalisation_suspect"
            return finish("input_error", "malformed",
                          "transport_canonicalisation")
        keys = self.tenant_receipt_keys(tenant)
        if not keys:
            verdict["reason"] = "no_registered_keys"
            verdict["error_class"] = "unknown_key"
            return finish("unknown_key", "unknown_key",
                          "unknown_key")
        want = receipt.get("key_id")
        if want is not None:
            keys = [k for k in keys if k["key_id"] == want]
            if not keys:
                verdict["reason"] = "key_not_registered"
                verdict["error_class"] = "unknown_key"
                verdict["key_id"] = want
                return finish("unknown_key", "unknown_key",
                              "unknown_key")
        try:
            message = canonical_receipt(receipt)
        except Exception:
            verdict["reason"] = "receipt_not_canonicalisable"
            verdict["error_class"] = "malformed"
            return verdict
        for k in keys:
            pub = _b64_any(k["public_key"]) or b""
            if ed25519_verify(pub, sig, message):
                verdict.update({
                    "valid": True, "key_id": k["key_id"],
                    "algorithm": "Ed25519",
                    "key_fingerprint":
                        _key_fingerprint(k["public_key"])})
                if receipt.get("reference") is not None:
                    verdict["reference"] = \
                        receipt.get("reference")
                cid = receipt.get("call_id")
                check = "not_checked"
                rec_row = None
                if cid:
                    verdict["call_id"] = cid
                    try:
                        with self._lock:
                            rec_row = self._db.execute(
                                "SELECT settlement_hash,"
                                " network, receipt,"
                                " finality_status,"
                                " finality_detail, reference"
                                " FROM tenant_records"
                                " WHERE tenant=? AND"
                                " call_id=? LIMIT 1",
                                (tenant, str(cid))).fetchone()
                    except Exception as exc:
                        check = _lookup_failure_check(exc)
                    if check == "not_checked":
                        verdict["stored_in_registry"] = (
                            rec_row is not None)
                        check = ("recorded"
                                 if rec_row is not None
                                 else "not_found")
                verdict["settlement_check"] = check
                verdict["verdict"] = _verdict_line(
                    "verified", check)
                verdict["note"] = (
                    "Signature proves this receipt was "
                    "issued by the registered key holder "
                    "for this namespace and is unaltered. "
                    "Check settlement_hash on-chain for "
                    "the payment itself.")
                if verdict.get("stored_in_registry") is False:
                    verdict["registry_status"] = "unknown"
                    verdict["note"] += (
                        " No stored record for this "
                        "call_id was found in this "
                        "namespace: status unknown. Not "
                        "found is not a denial and does "
                        "not prove that a payment did not "
                        "happen \u2014 the record may not "
                        "have been written yet or "
                        "backfill may be incomplete.")
                fin = rec_row[3] if rec_row else None
                if rec_row is None:
                    pay_status = ("unknown" if cid
                                  else "not_checked")
                elif fin == "reorged":
                    pay_status = "reorged"
                elif fin == "finalized":
                    pay_status = "confirmed_finalized"
                elif fin == "observed":
                    pay_status = "recorded_observed"
                else:
                    pay_status = "recorded_unknown_finality"
                stored_amount = stored_asset = None
                if rec_row and rec_row[2]:
                    try:
                        _sr = json.loads(base64.b64decode(
                            rec_row[2]))
                        stored_amount = _sr.get("amount")
                        stored_asset = _sr.get("asset")
                    except Exception:
                        pass
                pr_tx = _payment_response_tx(
                    payment_response)
                recip = (receipt.get("recipient")
                         or receipt.get("payTo")
                         or receipt.get("pay_to"))
                exp_recip = (expected.get("recipient")
                             or expected.get("payTo")
                             or expected.get("pay_to"))
                verdict["checks"] = {
                    "payment": {
                        "status": pay_status,
                        "finality_status": fin,
                        "finality_detail":
                            rec_row[4] if rec_row else None,
                        "note": "Signature validity and "
                                "confirmed payment are "
                                "separate: a valid "
                                "signature does not rescue "
                                "a reorged/failed tx, and a "
                                "reorged tx does not "
                                "invalidate the signature."},
                    "fields": {
                        "chain": _field_check(
                            receipt.get("network"),
                            expected.get("network")
                            or expected.get("chain")
                            or (rec_row[1]
                                if rec_row else None),
                            "expected/recorded network"),
                        "tx": _field_check(
                            receipt.get("settlement_hash"),
                            expected.get("settlement_hash")
                            or expected.get("tx")
                            or (rec_row[0]
                                if rec_row else None),
                            "expected/recorded "
                            "settlement_hash"),
                        "amount": _field_check(
                            receipt.get("amount"),
                            expected.get("amount")
                            if expected.get("amount")
                            is not None else stored_amount,
                            "expected/recorded amount"),
                        "asset": _field_check(
                            receipt.get("asset"),
                            expected.get("asset")
                            or stored_asset,
                            "expected/recorded asset"),
                        "recipient": _field_check(
                            recip, exp_recip,
                            "expected recipient (registry "
                            "records payer, not recipient; "
                            "pass expected.recipient)")},
                    "payment_response_cross_check": {
                        "provided": pr_tx is not None,
                        "payment_response_tx": pr_tx,
                        "receipt_settlement_hash":
                            receipt.get("settlement_hash"),
                        "match": (
                            str(pr_tx).lower() == str(
                                receipt.get(
                                    "settlement_hash")
                            ).lower()
                            if pr_tx is not None
                            and receipt.get(
                                "settlement_hash")
                            else None),
                        "status": (
                            "not_checked"
                            if pr_tx is None else
                            "match" if str(pr_tx).lower()
                            == str(receipt.get(
                                "settlement_hash")).lower()
                            else "mismatch")}}
                return finish("valid", "valid", None)
        verdict["reason"] = "signature_invalid"
        verdict["error_class"] = "signature_mismatch"
        if want is not None:
            verdict["key_id"] = want
        return finish("bad_signature", "invalid",
                      "signature_mismatch")


    def freshness(self, rail=None, tenant=None):
        """Oldest-pending aggregate + write-through freshness.
        Pending = recorded but not yet chain-finalized (the
        backfill/finality backlog this registry can actually
        observe). last_completed_backfill is honestly null:
        no backfill-completion marker is recorded anywhere,
        so none is estimated."""
        rails = ((rail,) if rail else
                 ("base", "solana", "xrpl", "cardano",
                  "polygon"))
        out = {}
        now = time.time()
        with self._lock:
            for r in rails:
                if tenant:
                    rows = self._db.execute(
                        "SELECT settlement_time, ts,"
                        " received_epoch, finality_status"
                        " FROM tenant_records WHERE tenant=?"
                        " AND (network LIKE ? OR ? IS NULL)",
                        (tenant, "%", None)).fetchall() \
                        if r == rails[0] else []
                    key = tenant
                else:
                    rows = self._db.execute(
                        "SELECT settlement_time, ts,"
                        " received_epoch, finality_status"
                        " FROM records WHERE rail=?",
                        (r,)).fetchall()
                    key = r
                if tenant and r != rails[0]:
                    continue
                pending = [x for x in rows
                           if x[3] != "finalized"]
                oldest = None
                for st, ts, recv, _f in pending:
                    e = _epoch_of(st or ts)
                    if e is not None and (oldest is None
                                          or e < oldest):
                        oldest = e
                last_write = max(
                    (x[2] for x in rows if x[2]), default=None)
                out[key] = {
                    "records": len(rows),
                    "pending_count": len(pending),
                    "oldest_pending_settlement_time":
                        _iso_of(oldest),
                    "oldest_pending_age_seconds": (
                        int(now - oldest)
                        if oldest else None),
                    "last_write_through_at":
                        _iso_of(last_write),
                    "last_completed_backfill": None,
                    "last_completed_backfill_note":
                        "null: no backfill-completion "
                        "marker is recorded; not estimated. "
                        "Pending = recorded, not yet "
                        "chain-finalized."}
        return out if not rail and not tenant else (
            out.get(tenant or rail) or {})

    def log_retrieval(self, scope, namespace, identifier,
                      reason):
        if reason not in RETRIEVAL_REASONS:
            return False
        ih = hashlib.sha256(
            str(identifier or "").encode()).hexdigest()
        with self._lock:
            self._db.execute(
                "INSERT INTO retrieval_log (epoch, scope,"
                " namespace, identifier_hash, reason)"
                " VALUES (?,?,?,?,?)",
                (time.time(), scope, namespace, ih, reason))
            self._db.execute(
                "DELETE FROM retrieval_log WHERE epoch<?",
                (time.time() - 90 * 86400,))
            self._db.commit()
        return True

    def retrieval_reason_counts(self):
        with self._lock:
            rows = self._db.execute(
                "SELECT reason, COUNT(*) FROM retrieval_log"
                " GROUP BY reason").fetchall()
        return {r: n for r, n in rows}

    RETENTION_TTL = 86400  # 24h brief retention
    RETENTION_CAP = 4096

    def retain_response(self, tenant, fingerprint, body_obj):
        body = json.dumps(body_obj, sort_keys=True,
                          separators=(",", ":"))[
                              :self.RETENTION_CAP]
        now = time.time()
        with self._lock:
            self._db.execute(
                "DELETE FROM tenant_response_retention"
                " WHERE expires_epoch<?", (now,))
            self._db.execute(
                "INSERT INTO tenant_response_retention"
                " (tenant, fingerprint, body, body_hash,"
                " stored_epoch, expires_epoch)"
                " VALUES (?,?,?,?,?,?)"
                " ON CONFLICT(tenant, fingerprint)"
                " DO UPDATE SET body=excluded.body,"
                " body_hash=excluded.body_hash,"
                " stored_epoch=excluded.stored_epoch,"
                " expires_epoch=excluded.expires_epoch",
                (tenant, str(fingerprint)[:512], body,
                 hashlib.sha256(body.encode()).hexdigest(),
                 now, now + self.RETENTION_TTL))
            self._db.commit()
        return {"retained": True,
                "ttl_seconds": self.RETENTION_TTL,
                "expires_at": _iso_of(
                    now + self.RETENTION_TTL),
                "recovery": f"GET /v1/tenants/{tenant}"
                            "/recovery?fingerprint="
                            + str(fingerprint)}

    def retained_response(self, tenant, fingerprint):
        now = time.time()
        with self._lock:
            self._db.execute(
                "DELETE FROM tenant_response_retention"
                " WHERE expires_epoch<?", (now,))
            self._db.commit()
            row = self._db.execute(
                "SELECT body, body_hash, stored_epoch,"
                " expires_epoch FROM"
                " tenant_response_retention WHERE tenant=?"
                " AND fingerprint=?",
                (tenant, str(fingerprint)[:512])).fetchone()
            if row is None and fingerprint:
                fp = self._db.execute(
                    "SELECT fingerprint FROM tenant_records"
                    " WHERE tenant=? AND call_id=? LIMIT 1",
                    (tenant, str(fingerprint)[:512])
                    ).fetchone()
                if fp:
                    row = self._db.execute(
                        "SELECT body, body_hash,"
                        " stored_epoch, expires_epoch FROM"
                        " tenant_response_retention"
                        " WHERE tenant=? AND fingerprint=?",
                        (tenant, fp[0])).fetchone()
        if not row:
            return None
        try:
            body = json.loads(row[0])
        except Exception:
            body = row[0]
        call_id = None
        if isinstance(body, dict):
            call_id = body.get("call_id") or body.get(
                "original_order_id")
        with self._lock:
            rec = self._db.execute(
                "SELECT call_id FROM tenant_records WHERE"
                " tenant=? AND (fingerprint=? OR call_id=?)"
                " LIMIT 1",
                (tenant, str(fingerprint)[:512],
                 str(fingerprint)[:512])).fetchone()
        if rec and rec[0]:
            call_id = rec[0]
        identity = {
            "original_order_id": call_id,
            "original_call_id": call_id,
            "expected_content_digest": row[1],
            "digest_algorithm": "sha256",
            "digest_scope": "sha256 of canonical retained "
                            "body (sorted keys, compact)",
            "identity_rule": "original_order_id + "
                             "expected_content_digest",
        }
        return {"namespace": tenant,
                "fingerprint": str(fingerprint),
                "original_order_id": call_id,
                "original_call_id": call_id,
                "expected_content_digest": row[1],
                "artifact_identity": identity,
                "body": body, "body_hash": row[1],
                "body_hash_algorithm": "sha256",
                "stored_at": _iso_of(row[2]),
                "expires_at": _iso_of(row[3]),
                "note": "Brief retention for timed-out "
                        "client recovery; own namespace "
                        "only; expires 24h after the write."}

    def tenant_record_claim(self, tenant, rec, claim):
        """Idempotent write keyed namespace+wallet+claim.
        Wallet = bound wallet, else record payer, else
        'unbound'. Binding hash stored; replay with the
        same body returns the original outcome; same claim
        with a different body conflicts."""
        with self._lock:
            row = self._db.execute(
                "SELECT wallet_address FROM tenants"
                " WHERE namespace=?", (tenant,)).fetchone()
        wallet = ((row[0] if row else None)
                  or rec.get("payer") or "unbound")
        wallet = str(wallet).lower()
        claim_hash = hashlib.sha256(
            str(claim).encode()).hexdigest()
        binding = hashlib.sha256("\n".join((
            "manteclaw-x402-registry:claim-write:v1",
            f"namespace={tenant}", f"wallet={wallet}",
            f"claim_hash={claim_hash}")).encode()).hexdigest()
        req_hash = hashlib.sha256(json.dumps(
            rec, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()
        with self._lock:
            old = self._db.execute(
                "SELECT request_hash, result FROM"
                " tenant_claim_writes WHERE binding_hash=?",
                (binding,)).fetchone()
            if old:
                if not hmac.compare_digest(old[0], req_hash):
                    return ("conflict", False, binding)
                return (old[1], True, binding)
            result = self._tenant_record_locked(tenant, rec)
            if result in ("stored", "exists"):
                self._db.execute(
                    "INSERT INTO tenant_claim_writes"
                    " (binding_hash, tenant, wallet,"
                    " claim_hash, fingerprint,"
                    " request_hash, result, created_epoch)"
                    " VALUES (?,?,?,?,?,?,?,?)",
                    (binding, tenant, wallet, claim_hash,
                     str(rec.get("fingerprint"))[:512],
                     req_hash, result, time.time()))
            self._db.commit()
            return (result, False, binding)

    def dispute_challenges(self, call_id):
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, id, created_at, reason_code,"
                " statement, hand, entry_hash, prev_hash"
                " FROM dispute_challenges WHERE call_id=?"
                " ORDER BY seq", (call_id,)).fetchall()
        return [{"seq": r[0], "id": r[1],
                 "created_at": r[2], "reason_code": r[3],
                 "statement": r[4], "hand": r[5],
                 "entry_hash": r[6], "prev_hash": r[7],
                 "kind": "lightweight_challenge",
                 "signed": False} for r in rows]

    def add_dispute_challenge(self, call_id, reason_code,
                              statement, hand,
                              client_ip_hash):
        """Append-only lightweight challenge. Returns
        (status, challenge): stored|duplicate|
        rate_limited|settlement_not_found."""
        if self.dispute_record_for(call_id) is None:
            return ("settlement_not_found", None)
        content_hash = hashlib.sha256("\n".join((
            call_id, reason_code, statement,
            hand or "")).encode()).hexdigest()
        now = time.time()
        with self._lock:
            dup = self._db.execute(
                "SELECT id, created_at, entry_hash FROM"
                " dispute_challenges WHERE content_hash=?"
                " AND created_at>? ORDER BY seq DESC"
                " LIMIT 1",
                (content_hash,
                 _iso_of(now - 7 * 86400))).fetchone()
            if dup:
                return ("duplicate", {
                    "id": dup[0], "created_at": dup[1],
                    "entry_hash": dup[2],
                    "duplicate": True})
            recent = self._db.execute(
                "SELECT COUNT(*) FROM dispute_challenges"
                " WHERE client_ip_hash=? AND created_at>?",
                (client_ip_hash,
                 _iso_of(now - 86400))).fetchone()[0]
            if recent >= 5:
                return ("rate_limited", None)
            head = self._db.execute(
                "SELECT entry_hash FROM dispute_challenges"
                " WHERE call_id=? ORDER BY seq DESC"
                " LIMIT 1", (call_id,)).fetchone()
            prev = head[0] if head else hashlib.sha256(
                ("x402-challenge:v1:genesis:"
                 + call_id).encode()).hexdigest()
            cid = uuid.uuid4().hex
            created = _iso_now()
            entry_hash = hashlib.sha256("\n".join((
                prev, cid, call_id, created, reason_code,
                statement, hand or "")).encode()).hexdigest()
            self._db.execute(
                "INSERT INTO dispute_challenges (id,"
                " call_id, created_at, reason_code,"
                " statement, hand, content_hash,"
                " client_ip_hash, prev_hash, entry_hash)"
                " VALUES (?,?,?,?,?,?,?,?,?,?)",
                (cid, call_id, created, reason_code,
                 statement, hand, content_hash,
                 client_ip_hash, prev, entry_hash))
            self._db.commit()
        return ("stored", {
            "id": cid, "call_id": call_id,
            "created_at": created,
            "reason_code": reason_code,
            "statement": statement, "hand": hand,
            "entry_hash": entry_hash, "prev_hash": prev,
            "kind": "lightweight_challenge",
            "signed": False, "duplicate": False,
            "settlement_unchanged": True,
            "url": f"/public/disputes/{call_id}",
            "note": "Append-only neighbour beside the "
                    "settlement; unsigned lightweight "
                    "form -- the signed dispute-neighbour "
                    "POST is the strong form. Filing does "
                    "not adjudicate or reverse payment."})

    def public_counts(self):
        rails = ("base", "solana", "xrpl", "cardano", "polygon")
        per = {r: self.counts(r) for r in rails}
        total = {}
        for name in ("last_24h", "last_7d", "last_30d", "all_time"):
            total[name] = {
                k: sum(per[r][name][k] for r in rails)
                for k in ("exercised", "settled",
                          "receipts_issued", "wallets",
                          "wallet_days",
                          "demand_wallet_days")}
            total[name]["receipts_verified"] = None
            _cov = sum(int(per[r][name]
                           ["payer_coverage"].split("/")[0])
                       for r in rails)
            total[name]["payer_coverage"] = (
                str(_cov) + "/" + str(total[name]["settled"]))
        return {"rails": per, "total": total,
                "units": dict(COUNTS_UNITS),
                "total_units_note": "total wallet units "
                "sum per-rail distinct counts."}

    def public_tenant_badge(self, namespace):
        """Live public facts behind a seller badge / verify page
        (Dec 23, 2026): does the namespace exist, how many
        records has it stored, which receipt keys are
        registered. No payer, wallet, fingerprint or receipt
        data (the free-claim binding record is included in
        public form: namespace + root, wallet omitted).
        Record count is tenant-written records — it is
        NOT a claim that each record settled on-chain; receipt
        verification + settlement_hash on-chain is that proof."""
        with self._lock:
            row = self._db.execute(
                "SELECT created_epoch, COALESCE(disabled,0),"
                " wallet_address IS NOT NULL FROM tenants"
                " WHERE namespace=?", (namespace,)).fetchone()
            if not row:
                return {"namespace": namespace, "exists": False}
            records = self._db.execute(
                "SELECT COUNT(*) FROM tenant_records"
                " WHERE tenant=?", (namespace,)).fetchone()[0]
            keys = [r[0] for r in self._db.execute(
                "SELECT key_id FROM tenant_receipt_keys"
                " WHERE tenant=? ORDER BY key_id",
                (namespace,)).fetchall()]
        return {
            "namespace": namespace, "exists": True,
            "disabled": bool(row[1]),
            "wallet_bound": bool(row[2]),
            "records_stored": records,
            "receipt_key_ids": keys,
            "created_epoch": row[0],
            "free_claim": self.free_claim_record(
                namespace, public=True),
        }

    def set_payer_leaderboard(self, payload):
        with self._lock:
            self._db.execute(
                "INSERT INTO payer_leaderboard"
                " (id, payload, updated_epoch) VALUES (1,?,?)"
                " ON CONFLICT(id) DO UPDATE SET"
                " payload=excluded.payload,"
                " updated_epoch=excluded.updated_epoch",
                (json.dumps(payload), time.time()))
            self._db.commit()
        return True

    def get_payer_leaderboard(self):
        # Public surface: payer correlation redacted on read
        # (stored snapshot may carry truncated payers from the
        # digest push; they no longer leave the server).
        with self._lock:
            row = self._db.execute(
                "SELECT payload, updated_epoch"
                " FROM payer_leaderboard WHERE id=1").fetchone()
        if not row:
            return None
        try:
            out = json.loads(row[0])
        except Exception:
            return None
        out["snapshot_pushed_epoch"] = row[1]
        for _k in ("rows", "settlements"):
            if isinstance(out.get(_k), list):
                out[_k] = [
                    {kk: vv for kk, vv in r.items()
                     if kk != "payer_truncated"}
                    if isinstance(r, dict) else r
                    for r in out[_k]]
        return out

    def own_wallet_tests(self, limit=200):
        """Registry-recorded settlements paid from Manteclaw's
        own wallets (proof wall, Dec 23, 2026). These are
        verification/test/top-up payments: NEVER earnings,
        never in the digest totals. Scope is this registry's
        records only (shared registry live Dec 19, 2026;
        backfill may add older rows) — not an all-time census
        of self-payments, and the page says so. Payer is
        truncated; receipt/fingerprint/call_id never leave."""
        with self._lock:
            rows = self._db.execute(
                "SELECT settlement_hash, ts, network, resource,"
                " rail, receipt, payer, settlement_time"
                " FROM records WHERE payer IS NOT NULL"
                " ORDER BY COALESCE(settlement_time, ts) DESC"
            ).fetchall()
        out = []
        for tx, ts, network, resource, rail, receipt, payer, \
                stime in rows:
            if (payer or "").lower() not in OWN_WALLETS_LOWER:
                continue
            amount = asset = None
            try:
                rec = json.loads(base64.b64decode(receipt))
                amount = rec.get("amount")
                asset = rec.get("asset")
            except Exception:
                pass
            out.append({
                "ts": stime or ts, "rail": rail,
                "network": network,
                "label": "own-wallet-test",
                "payer_truncated": None,
                "resource": (resource or "").split("?")[0][:120],
                "amount": amount,
                "asset_truncated": (str(asset)[:14] + "…"
                                    if asset and len(str(asset)) > 15
                                    else asset),
                "tx": tx,
                "tx_url": _tx_url(rail, tx),
                "counted_in_totals": False,
            })
        return {"count": len(out), "rows": out[:limit],
                "truncated": len(out) > limit}

    def service_status(self):
        """Aggregate-only status for GET /status: totals, no
        payer/fingerprint/receipt data, no tenant names."""
        with self._lock:
            q = lambda sql: self._db.execute(sql).fetchone()[0]
            return {
                "settlements_all_rails": q(
                    "SELECT COUNT(*) FROM records"),
                "tenant_records": q(
                    "SELECT COUNT(*) FROM tenant_records"),
                "namespaces": q(
                    "SELECT COUNT(*) FROM tenants"
                    " WHERE COALESCE(disabled,0)=0"),
                "topups_settled": q(
                    "SELECT COUNT(*) FROM tenant_topups"
                    " WHERE status='settled'"),
            }

    def finality_counts(self):
        """Aggregate finality breakdown for the status widget
        (Dec 23, 2026): chain-checked states across rail
        settlement records + tenant records. NULL (pre-feature,
        not yet checked) counts as unknown -- never upgraded
        to finalized without chain evidence. Aggregates only."""
        out = {}
        with self._lock:
            for label, table in (
                    ("settlements", "records"),
                    ("tenant_records", "tenant_records")):
                counts = {s: 0 for s in FINALITY_STATES}
                for state, n in self._db.execute(
                        "SELECT COALESCE(finality_status,"
                        "'unknown'), COUNT(*) FROM " + table
                        + " GROUP BY 1"):
                    counts[state if state in counts
                           else "unknown"] += n
                out[label] = counts
        out["total"] = {
            s: out["settlements"][s]
            + out["tenant_records"][s]
            for s in FINALITY_STATES}
        return out

    _TEST_NS_RE = re.compile(
        r"(^|-)test(-|$)"
        r"|^(smoke|quota|quota100|signup|topup|keys|sdk|probe"
        r"|demo|example|sample|check|manteclaw)(-|$)")

    def tenant_attribution(self, namespace):
        """Named-namespace attribution for GET /tenant-attribution
        (secret-authed; Dec 23, 2026). Keeper verification of the
        Surplus registry-referral bounty needs to attribute ONE
        named tenant: existence, bound wallet, settled top-up(s)
        and stored-record count. Aggregate /tenant-stats cannot
        attribute, and /v1/tenants/{ns}/counts needs the tenant's
        own key (which the keeper must never ask for). Returns
        only operator-side facts already public-safe in a winning
        entry (namespace, wallet, settlement hash); never the
        API key/hash, session, or stored record contents.
        Top-up epoch is the claim epoch (stamped just before
        facilitator settlement in claim_topup)."""
        with self._lock:
            row = self._db.execute(
                "SELECT created_epoch, COALESCE(disabled,0),"
                " wallet_address, COALESCE(paid_records,0),"
                " COALESCE(free_records,0) FROM tenants"
                " WHERE namespace=?", (namespace,)).fetchone()
            if not row:
                return {"namespace": namespace, "exists": False}
            used = self._db.execute(
                "SELECT COUNT(*) FROM tenant_records"
                " WHERE tenant=?", (namespace,)).fetchone()[0]
            topups = self._db.execute(
                "SELECT settlement_hash, payer, amount,"
                " records_credited, epoch FROM tenant_topups"
                " WHERE tenant=? AND status='settled'"
                " ORDER BY epoch", (namespace,)).fetchall()
        return {
            "namespace": namespace,
            "exists": True,
            "disabled": bool(row[1]),
            "created_epoch": row[0],
            "wallet_address": row[2],
            "wallet_bound": bool(row[2]),
            "paid_records": row[3],
            "free_records": row[4],
            "records_used": used,
            "topups_settled": [
                {"settlement_hash": h, "payer": payer,
                 "amount_atomic": amount,
                 "amount_usd": (int(amount) / 1e6
                                if str(amount).isdigit()
                                else None),
                 "records_credited": credited,
                 "epoch": epoch}
                for h, payer, amount, credited, epoch in topups],
        }

    def tenant_stats(self, hours):
        """Aggregate-only tenant analytics for GET /tenant-stats
        (secret-authed; Dec 22, 2026). Signups / settled top-ups
        / records written, real vs test-like namespace, window
        + all-time, plus first-real epochs so the digest can
        alert once on the first real tenant / first real
        top-up. No namespace, payer, wallet or fingerprint
        ever leaves this method. Top-up amount is stored as
        atomic USDC (TOPUP_PRICE_ATOMIC); USD = atomic / 1e6.
        Records are windowed on received_epoch (stamped at
        write time); a record without a stamp counts all-time
        only, never estimated into the window."""
        cutoff = time.time() - hours * 3600.0
        with self._lock:
            tenants = self._db.execute(
                "SELECT namespace, created_epoch,"
                " COALESCE(disabled,0), wallet_address"
                " FROM tenants").fetchall()
            records = self._db.execute(
                "SELECT tenant, received_epoch"
                " FROM tenant_records").fetchall()
            topups = self._db.execute(
                "SELECT tenant, amount, epoch"
                " FROM tenant_topups"
                " WHERE status='settled'").fetchall()
        real = {ns for ns, _e, _d, _w in tenants
                if not self._TEST_NS_RE.search(ns.lower())}

        def bucket(rows, epoch_idx, is_real):
            sel = [r for r in rows
                   if (r[0] in real) == is_real]
            win = [r for r in sel
                   if r[epoch_idx] is not None
                   and r[epoch_idx] >= cutoff]
            return sel, win

        def usd(rows):
            total = 0.0
            for _ns, amount, _e in rows:
                try:
                    total += int(amount) / 1e6
                except (TypeError, ValueError):
                    continue
            return round(total, 2)

        out = {"window_hours": hours}
        for label, is_real in (("real", True), ("test", False)):
            t_all, t_win = bucket(tenants, 1, is_real)
            r_all, r_win = bucket(records, 1, is_real)
            p_all, p_win = bucket(topups, 2, is_real)
            out[label] = {
                "tenants": len(t_all),
                "signups_in_window": len(t_win),
                "wallet_bound": sum(
                    1 for r in t_all if r[3]),
                "disabled": sum(r[2] for r in t_all),
                "records_written": len(r_all),
                "records_in_window": len(r_win),
                "topups_settled": len(p_all),
                "topups_in_window": len(p_win),
                "topup_usd": usd(p_all),
                "topup_usd_in_window": usd(p_win),
            }
        real_epochs = [e for ns, e, _d, _w in tenants
                       if ns in real and e is not None]
        top_epochs = [e for ns, _a, e in topups
                      if ns in real and e is not None]
        out["first_real_tenant_epoch"] = (
            min(real_epochs) if real_epochs else None)
        out["first_real_topup_epoch"] = (
            min(top_epochs) if top_epochs else None)
        return out


    def _apply_finality_locked(self, table, where, params, old,
                               result):
        """Persist one check. old = (status, transitions_json).
        An RPC failure never downgrades an established status; a
        status change appends a capped transition entry."""
        now = time.time()
        if result["detail"] == "rpc_unavailable" \
                and old[0] in ("observed", "finalized", "reorged"):
            self._db.execute(
                f"UPDATE {table} SET finality_checked_epoch=?"
                f" WHERE {where}", (now, *params))
            return
        transitions = []
        try:
            transitions = json.loads(old[1]) if old[1] else []
        except Exception:
            transitions = []
        if result["status"] != old[0]:
            transitions.append({
                "status": result["status"],
                "at": datetime.fromtimestamp(
                    now, tz=timezone.utc).strftime(
                        "%Y-%m-%dT%H:%M:%SZ"),
                "detail": result["detail"],
                "block": result["block"]})
            transitions = transitions[-20:]
        self._db.execute(
            f"UPDATE {table} SET finality_status=?,"
            " finality_detail=?, finality_checked_epoch=?,"
            " finality_block=?, finality_block_hash=?,"
            f" finality_transitions=? WHERE {where}",
            (result["status"], result["detail"], now,
             result["block"], result["block_hash"],
             json.dumps(transitions), *params))

    def recheck_finality(self, table="records", tenant=None,
                         fingerprint=None):
        """Chain-check one stored record and persist the result.
        Returns the new finality view, or None if not found.
        Finalized records are terminal and not re-checked."""
        if table not in ("records", "tenant_records"):
            return None
        where = "fingerprint=?"
        params = [fingerprint]
        if table == "tenant_records":
            where = "tenant=? AND fingerprint=?"
            params = [tenant, fingerprint]
        with self._lock:
            row = self._db.execute(
                "SELECT settlement_hash, network,"
                " finality_status, finality_detail,"
                " finality_checked_epoch, finality_block,"
                " finality_block_hash, finality_transitions,"
                " payer, receipt"
                + (", rail" if table == "records" else "")
                + f" FROM {table} WHERE {where} LIMIT 1",
                params).fetchone()
        if not row:
            return None
        if row[2] == "finalized":
            return _finality_view(*row[2:8])
        rail = (row[10] if table == "records" else None) \
            or rail_for_network(row[1])
        _expected = {"payer": row[8]}
        try:
            _rec = json.loads(base64.b64decode(row[9]))
            if isinstance(_rec, dict):
                for _k in ("amount", "asset", "pay_to", "payer"):
                    if _rec.get(_k) is not None:
                        _expected[_k] = _rec[_k]
                if _rec.get("amount_usdc") is not None:
                    _expected["amount"] = str(int(
                        float(_rec["amount_usdc"]) * 1000000))
        except Exception:
            pass
        result = check_finality(rail, row[0], prior_block=row[5],
                                prior_block_hash=row[6],
                                expected=_expected)
        with self._lock:
            self._apply_finality_locked(
                table, where, params, (row[2], row[7]), result)
            self._db.commit()
            row = self._db.execute(
                "SELECT finality_status, finality_detail,"
                " finality_checked_epoch, finality_block,"
                " finality_block_hash, finality_transitions"
                f" FROM {table} WHERE {where} LIMIT 1",
                params).fetchone()
        return _finality_view(*row)

    def finality_sweep_once(self, limit=20):
        """Re-check the oldest-checked non-finalized records
        (internal + tenant). Returns how many were checked."""
        checked = 0
        for table in ("records", "tenant_records"):
            with self._lock:
                rows = self._db.execute(
                    "SELECT fingerprint"
                    + (", tenant" if table == "tenant_records"
                       else "")
                    + f" FROM {table}"
                    " WHERE settlement_hash IS NOT NULL"
                    " AND (finality_status IS NULL"
                    " OR finality_status != 'finalized')"
                    " ORDER BY COALESCE(finality_checked_epoch, 0)"
                    " LIMIT ?", (limit,)).fetchall()
            for row in rows:
                self.recheck_finality(
                    table=table,
                    tenant=row[1] if len(row) > 1 else None,
                    fingerprint=row[0])
                checked += 1
        return checked

    def public_status(self, call_id, refresh=False):
        """Minimal public settlement status by call_id, including
        finality/reorg status + transitions. Never returns the
        stored receipt, payer or fingerprint. A stale
        non-finalized record is chain re-checked on lookup
        (>120s since last check, >30s with refresh=True)."""
        if not call_id:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT settlement_hash, ts, network, resource,"
                " rail, receipt, settlement_time, fingerprint,"
                " finality_status, finality_detail,"
                " finality_checked_epoch, finality_block,"
                " finality_block_hash, finality_transitions,"
                " reference"
                " FROM records WHERE call_id=? LIMIT 1",
                (call_id,)).fetchone()
        if not row:
            return None
        stale_after = 30 if refresh else 120
        if row[8] != "finalized" and (
                not row[10]
                or time.time() - row[10] > stale_after):
            view = self.recheck_finality(fingerprint=row[7])
        else:
            view = _finality_view(*row[8:14])
        out = {
            "found": True, "call_id": call_id,
            "status": ("reorged" if view["status"] == "reorged"
                       else "settled"),
            "settled": view["status"] != "reorged",
            "rail": row[4], "network": row[2], "resource": row[3],
            "settlement_hash": row[0],
            "settlement_time": row[6] or row[1],
            "sync_status": "in_shared_registry",
            "finality_status": view["status"],
            "finality": view,
            "settlement_check": "confirmed_registry",
            "verdict": (
                "Settlement confirmed in the shared registry; "
                "on-chain finality: " + view["status"]
                + " (" + view["detail"] + ")."
                if view["checked_at"] else
                _verdict_line("none", "confirmed_registry")
                + " Finality: unknown (not yet chain-checked)."),
        }
        try:
            _chain = self.dispute_chain(call_id)
            _entries = [c["entry"] for c in _chain]
            _leaf = ckpt_leaf({
                "call_id": call_id, "rail": row[4],
                "network": row[2], "resource": row[3],
                "settlement_hash": row[0],
                "settlement_time": row[6] or row[1],
                "amount": None, "asset": None})
            try:
                _rec = json.loads(base64.b64decode(row[5]))
                _leaf["amount"] = ckpt_leaf(
                    {"amount": _rec.get("amount")})["amount"]
                _leaf["asset"] = _rec.get("asset") \
                    if isinstance(_rec.get("asset"), str) \
                    else None
            except Exception:
                pass
            out["dispute_neighbours"] = {
                "count": len(_entries),
                "state": dispute_state(_entries),
                "settlement_unchanged": True,
                "lines": dispute_render_lines(
                    _leaf, _entries),
                "url": f"/public/disputes/{call_id}",
            }
        except Exception:
            out["dispute_neighbours"] = {
                "count": None, "state": "unknown",
                "note": "dispute lookup failed; settlement "
                        "status above is unaffected"}
        try:
            _ch = self.dispute_challenges(call_id)
            out["dispute_neighbours"]["challenges"] = _ch
            out["dispute_neighbours"]["challenge_count"] = \
                len(_ch)
            out["dispute_neighbours"]["challenge_url"] = (
                f"POST /public/disputes/{call_id}/challenge")
            if _ch:
                _last = _ch[-1]
                out["dispute_neighbours"]["lines"] = (
                    out["dispute_neighbours"].get("lines")
                    or []) + [
                    "Challenge " + _last["created_at"][:10]
                    + " \u00b7 hand "
                    + str(_last.get("hand") or "anonymous")
                    + " \u00b7 settlement unchanged"]
        except Exception:
            pass
        out["reference"] = _reference_value(row[14])
        out["freshness"] = self.freshness(rail=row[4])
        out["not_built_yet"] = not_built_yet_lines()
        out["inclusion_proof_url"] = \
            f"/public/proof/{call_id}"
        try:
            import base64 as _b64
            rec = json.loads(_b64.b64decode(row[5]))
            for k in ("amount", "asset", "key_id", "version"):
                if rec.get(k) is not None:
                    out[k] = rec[k]
            if rec.get("reference") is not None and \
                    out.get("reference") is None:
                out["reference"] = rec.get("reference")
            out["verification_neighbour"] = {
                "checked_at": _iso_now(),
                "date": _iso_now()[:10],
                "key_id": rec.get("key_id"),
                "key_fingerprint": None,
                "key_fingerprint_note":
                    "operator key fingerprint is published "
                    "at the rail /.well-known/receipt-key",
                "format_version": rec.get("version"),
                "line": ("Verification neighbour "
                         + _iso_now()[:10] + " \u00b7 key "
                         + str(rec.get("key_id"))
                         + " \u00b7 format v"
                         + str(rec.get("version"))
                         + " \u00b7 settlement unchanged")}
        except Exception:
            pass
        return out


    _SRC_TAGS = frozenset({
        "idx402", "sml", "agentpay", "hive402", "402radar",
        "market402", "mcp", "direct-catalog", "forum", "unknown",
        "free-sample", "qavvi", "agentbazaar", "none"})


    def _leaf_rows_locked(self, max_seq=None):
        """(included, excluded_seqs, total) for records in seq
        order. Included entries: {seq, leaf, payer}. A record
        with no call_id cannot be a public leaf; it is counted
        as excluded (seq listed) so totals reconcile against
        /public/counts instead of silently omitting it."""
        sql = ("SELECT seq, call_id, rail, network, resource,"
               " settlement_hash, settlement_time, ts, receipt,"
               " payer FROM records")
        params = []
        if max_seq is not None:
            sql += " WHERE seq<=?"
            params.append(max_seq)
        sql += " ORDER BY seq"
        rows = self._db.execute(sql, params).fetchall()
        included, excluded = [], []
        for seq, call_id, rail, network, resource, shash, \
                stime, ts, receipt, payer in rows:
            amount = asset = None
            try:
                rec = json.loads(base64.b64decode(receipt))
                amount = rec.get("amount")
                asset = rec.get("asset")
            except Exception:
                pass
            leaf = ckpt_leaf({
                "call_id": call_id, "rail": rail,
                "network": network, "resource": resource,
                "settlement_hash": shash,
                "settlement_time": stime or ts,
                "amount": amount, "asset": asset})
            if not leaf["call_id"]:
                excluded.append(seq)
                continue
            included.append({"seq": seq, "leaf": leaf,
                             "payer": payer})
        return included, excluded, len(rows)

    def checkpoint_state(self):
        """Current (record_seq_max, neighbour_seq_max, counts)
        for staleness checks."""
        with self._lock:
            rmax = self._db.execute(
                "SELECT COALESCE(MAX(seq),0) FROM records"
            ).fetchone()[0]
            nmax, ncount = self._db.execute(
                "SELECT COALESCE(MAX(seq),0), COUNT(*) FROM"
                " dispute_neighbours").fetchone()
            total = self._db.execute(
                "SELECT COUNT(*) FROM records").fetchone()[0]
        return {"record_seq_max": rmax,
                "neighbour_seq_max": nmax,
                "neighbour_count": ncount,
                "records_total": total}

    def get_checkpoint(self, seq=None):
        with self._lock:
            if seq is None:
                row = self._db.execute(
                    "SELECT payload, anchor FROM checkpoints"
                    " ORDER BY seq DESC LIMIT 1").fetchone()
            else:
                row = self._db.execute(
                    "SELECT payload, anchor FROM checkpoints"
                    " WHERE seq=?", (seq,)).fetchone()
        if not row:
            return None
        cp = json.loads(row[0])
        cp["anchor"] = json.loads(row[1]) if row[1] else None
        return cp

    def build_checkpoint(self):
        """Build + store the next checkpoint over current
        records and dispute neighbours. Append-only: existing
        checkpoints are never rewritten (only their anchor
        column, which is outside checkpoint_hash)."""
        with self._lock:
            included, excluded, total = \
                self._leaf_rows_locked()
            neighbours = self._db.execute(
                "SELECT seq, entry_hash FROM dispute_neighbours"
                " ORDER BY seq").fetchall()
            prev = self._db.execute(
                "SELECT seq, checkpoint_hash FROM checkpoints"
                " ORDER BY seq DESC LIMIT 1").fetchone()
            hashes = [ckpt_leaf_hash(e["leaf"])
                      for e in included]
            counts = {}
            for e in included:
                rail = e["leaf"].get("rail") or "unknown"
                counts[rail] = counts.get(rail, 0) + 1
            call_ids = [e["leaf"]["call_id"] for e in included]
            cp = {
                "version": CKPT_VERSION,
                "registry": "manteclaw-x402-registry.fly.dev",
                "checkpoint_seq": (prev[0] + 1 if prev else 1),
                "created_at": datetime.now(timezone.utc)
                .strftime("%Y-%m-%dT%H:%M:%SZ"),
                "record_count": len(included),
                "records_total": total,
                "excluded_records": {
                    "count": len(excluded),
                    "reason": "no call_id (cannot form a "
                              "public leaf)",
                    "seqs": excluded},
                "duplicate_call_id_count":
                    len(call_ids) - len(set(call_ids)),
                "counts_by_rail": dict(sorted(counts.items())),
                "first_call_id":
                    call_ids[0] if call_ids else None,
                "last_call_id":
                    call_ids[-1] if call_ids else None,
                "record_seq_max":
                    included[-1]["seq"] if included else 0,
                "merkle_root":
                    ckpt_merkle_root(hashes).hex(),
                "hash_chain_head":
                    ckpt_chain_head(hashes).hex(),
                "neighbour_count": len(neighbours),
                "neighbour_seq_max":
                    neighbours[-1][0] if neighbours else 0,
                "neighbour_root": ckpt_merkle_root(
                    [bytes.fromhex(h)
                     for _s, h in neighbours]).hex(),
                "prev_checkpoint_hash":
                    prev[1] if prev else None,
                "scope": "internal rail settlement records "
                         "only; tenant namespace records are "
                         "not included",
                "leaf_definition": {
                    "fields": list(CKPT_LEAF_FIELDS),
                    "canonical": "utf-8 JSON, sorted keys, "
                                 "separators ,:, no floats, "
                                 "missing optional = null, "
                                 "amount stringified, resource "
                                 "path-only (query/fragment "
                                 "stripped)",
                    "leaf_hash": "sha256(0x00 || canonical)",
                    "node_hash": "sha256(0x01 || left || "
                                 "right), odd promoted",
                    "ordering": "monotonic insert seq",
                    "excludes": ["payer", "fingerprint",
                                 "receipt", "finality_status",
                                 "dispute neighbours (committed "
                                 "separately via "
                                 "neighbour_root)"],
                },
            }
            cp["checkpoint_hash"] = hashlib.sha256(
                ckpt_canonical(cp)).hexdigest()
            anchor = ckpt_default_anchor(cp)
            self._db.execute(
                "INSERT INTO checkpoints (seq, created_at,"
                " record_count, neighbour_count,"
                " checkpoint_hash, payload, anchor)"
                " VALUES (?,?,?,?,?,?,?)",
                (cp["checkpoint_seq"], cp["created_at"],
                 cp["record_count"], cp["neighbour_count"],
                 cp["checkpoint_hash"],
                 json.dumps(cp, sort_keys=True),
                 json.dumps(anchor, sort_keys=True)))
            self._db.commit()
            cp["anchor"] = anchor
            return cp

    def set_checkpoint_anchor(self, seq, anchor):
        with self._lock:
            cur = self._db.execute(
                "UPDATE checkpoints SET anchor=? WHERE seq=?",
                (json.dumps(anchor, sort_keys=True), seq))
            self._db.commit()
            return cur.rowcount > 0

    def merge_checkpoint_anchor(self, seq, patch):
        cp = self.get_checkpoint(seq)
        if cp is None:
            return None
        anchor = cp.get("anchor") or {}
        anchor.update(patch)
        self.set_checkpoint_anchor(seq, anchor)
        cp["anchor"] = anchor
        return cp

    def public_records_export(self, checkpoint_seq=None):
        """Leaf-fields-only records export (plus seq ordering
        metadata outside the leaf) so anyone can recompute the
        checkpoint root. With checkpoint_seq, the subset that
        checkpoint committed to."""
        cp = None
        max_seq = None
        if checkpoint_seq is not None:
            cp = self.get_checkpoint(checkpoint_seq)
            if cp is None:
                return None
            max_seq = cp["record_seq_max"]
        with self._lock:
            included, excluded, total = \
                self._leaf_rows_locked(max_seq=max_seq)
        records = []
        for e in included:
            rec = {"seq": e["seq"]}
            rec.update(e["leaf"])
            records.append(rec)
        return {
            "checkpoint_seq":
                cp["checkpoint_seq"] if cp else None,
            "checkpoint_hash":
                cp["checkpoint_hash"] if cp else None,
            "record_count": len(records),
            "records_total_in_scope": total,
            "excluded_records": {
                "count": len(excluded), "seqs": excluded,
                "reason": "no call_id"},
            "merkle_root":
                cp.get("merkle_root") if cp else None,
            "hash_chain_head":
                cp.get("hash_chain_head") if cp else None,
            "prev_checkpoint_hash":
                cp.get("prev_checkpoint_hash") if cp else None,
            "anchor": (ckpt_normalize_anchor(
                apply_known_anchor(cp).get("anchor"), cp)
                if cp else None),
            "leaf_fields": list(CKPT_LEAF_FIELDS),
            "note": "Leaf fields only: no payer, fingerprint "
                    "or receipt. seq is ordering metadata, "
                    "not part of the leaf. Recompute leaf "
                    "hashes + Merkle root per the checkpoint "
                    "leaf_definition and compare.",
            "records": records,
        }

    def inclusion_proof_for(self, call_id, checkpoint):
        if checkpoint is None:
            return {"available": False,
                    "reason": "no_checkpoint_yet"}
        with self._lock:
            included, _ex, _t = self._leaf_rows_locked(
                max_seq=checkpoint["record_seq_max"])
            row = self._db.execute(
                "SELECT MIN(seq) FROM records WHERE call_id=?",
                (call_id,)).fetchone()
        rec_seq = row[0] if row else None
        if rec_seq is None:
            return {"available": False,
                    "reason": "record_not_found"}
        if rec_seq > checkpoint["record_seq_max"]:
            return {"available": False,
                    "reason": "pending_next_checkpoint",
                    "record_seq": rec_seq,
                    "checkpoint_seq":
                        checkpoint["checkpoint_seq"]}
        hashes = [ckpt_leaf_hash(e["leaf"]) for e in included]
        idx = next((i for i, e in enumerate(included)
                    if e["seq"] == rec_seq), None)
        if idx is None:
            return {"available": False,
                    "reason": "record_excluded_no_call_id"}
        return {
            "available": True,
            "checkpoint_seq": checkpoint["checkpoint_seq"],
            "checkpoint_hash": checkpoint["checkpoint_hash"],
            "index": idx,
            "record_count": len(included),
            "leaf": included[idx]["leaf"],
            "leaf_hash": hashes[idx].hex(),
            "proof": ckpt_inclusion_proof(hashes, idx),
            "merkle_root": checkpoint["merkle_root"],
            "anchor": ckpt_normalize_anchor(
                apply_known_anchor(
                    checkpoint).get("anchor"), checkpoint),
        }

    def dispute_record_for(self, call_id):
        """Earliest-seq record for a call_id as {seq, leaf,
        payer}, or None. Payer never leaves the server except
        through signature comparison."""
        with self._lock:
            included, _ex, _t = self._leaf_rows_locked()
        for e in included:
            if e["leaf"]["call_id"] == call_id:
                return e
        return None

    def dispute_chain(self, call_id):
        with self._lock:
            rows = self._db.execute(
                "SELECT seq, entry FROM dispute_neighbours"
                " WHERE call_id=? ORDER BY seq",
                (call_id,)).fetchall()
        return [{"seq": s, "entry": json.loads(e)}
                for s, e in rows]

    def dispute_entry_by_hash(self, call_id, entry_hash):
        with self._lock:
            row = self._db.execute(
                "SELECT seq, entry FROM dispute_neighbours"
                " WHERE call_id=? AND entry_hash=?",
                (call_id, entry_hash)).fetchone()
        if not row:
            return None
        return {"seq": row[0], "entry": json.loads(row[1])}

    def dispute_export(self, max_seq=None):
        with self._lock:
            sql = ("SELECT seq, call_id, entry_hash, entry"
                   " FROM dispute_neighbours")
            params = []
            if max_seq is not None:
                sql += " WHERE seq<=?"
                params.append(max_seq)
            rows = self._db.execute(
                sql + " ORDER BY seq", params).fetchall()
        return [{"seq": s, "call_id": c, "entry_hash": h,
                 "entry": json.loads(e)}
                for s, c, h, e in rows]

    def add_dispute_entry(self, entry):
        """Append one validated entry. Returns (status, seq):
        'stored' | 'already_recorded' | 'chain_conflict'.
        Chain head is re-checked under the lock so two racing
        appends cannot fork the chain."""
        with self._lock:
            existing = self._db.execute(
                "SELECT seq FROM dispute_neighbours"
                " WHERE entry_hash=?",
                (entry["entry_hash"],)).fetchone()
            if existing:
                return ("already_recorded", existing[0])
            head = self._db.execute(
                "SELECT entry_hash FROM dispute_neighbours"
                " WHERE call_id=? ORDER BY seq DESC LIMIT 1",
                (entry["call_id"],)).fetchone()
            expected = head[0] if head else dispute_genesis(
                entry["call_id"],
                entry["settlement_leaf_hash"])
            if entry["prev_entry_hash"] != expected:
                return ("chain_conflict", None)
            cur = self._db.execute(
                "INSERT INTO dispute_neighbours (call_id,"
                " entry_hash, prev_entry_hash, entry,"
                " received_epoch) VALUES (?,?,?,?,?)",
                (entry["call_id"], entry["entry_hash"],
                 entry["prev_entry_hash"],
                 json.dumps(entry, sort_keys=True),
                 time.time()))
            self._db.commit()
            return ("stored", cur.lastrowid)


    _BUG_COLS = ("id, created_at, source_rail, rail,"
                 " endpoint, observed, expected, status_codes,"
                 " measurements, contact, evidence_url,"
                 " content_hash, client_ip_hash, status, test")

    @staticmethod
    def _bug_row(row):
        keys = ("id", "created_at", "source_rail", "rail",
                "endpoint", "observed", "expected",
                "status_codes", "measurements", "contact",
                "evidence_url", "content_hash",
                "client_ip_hash", "status", "test")
        out = dict(zip(keys, row))
        try:
            out["status_codes"] = json.loads(
                out["status_codes"] or "[]")
        except Exception:
            out["status_codes"] = []
        try:
            out["measurements"] = json.loads(
                out["measurements"] or "{}")
        except Exception:
            out["measurements"] = {}
        out["test"] = bool(out["test"])
        return out

    def add_bug_report(self, clean, client_ip_hash, now=None):
        """Store one validated report. Returns (status,
        report_or_None, retry_after_seconds): status is
        'stored' | 'duplicate' | 'rate_limited_ip' |
        'rate_limited_contact'. Dedupe, both rate limits and
        the insert run under the store lock so racing posts
        cannot slip past any of them. Duplicates are checked
        before rate limits so a legitimate retry of an
        already-stored report is answered, not throttled;
        voided and opposite-test-flag rows never dedupe a
        fresh report."""
        now = time.time() if now is None else now
        created_at = _iso_z(now)
        content_hash = bug_content_hash(
            clean["endpoint"], clean["rail"],
            clean["observed"], clean["expected"])
        with self._lock:
            dup = self._db.execute(
                f"SELECT {self._BUG_COLS} FROM bug_reports"
                " WHERE content_hash=? AND test=?"
                " AND status!='void' AND created_at>=?"
                " ORDER BY created_at ASC, id ASC LIMIT 1",
                (content_hash, 1 if clean["test"] else 0,
                 _iso_z(now - BUG_DEDUPE_WINDOW))).fetchone()
            if dup:
                return ("duplicate", self._bug_row(dup), 0)
            rate_cutoff = _iso_z(now - BUG_RATE_WINDOW)
            for scope, sql, params in (
                    ("rate_limited_ip",
                     "SELECT COUNT(*), MIN(created_at)"
                     " FROM bug_reports"
                     " WHERE client_ip_hash=?"
                     " AND created_at>?",
                     (client_ip_hash, rate_cutoff)),
                    ("rate_limited_contact",
                     "SELECT COUNT(*), MIN(created_at)"
                     " FROM bug_reports"
                     " WHERE contact IS NOT NULL"
                     " AND lower(contact)=lower(?)"
                     " AND created_at>?",
                     (clean["contact"], rate_cutoff))):
                if scope == "rate_limited_contact" \
                        and not clean["contact"]:
                    continue
                count, oldest = self._db.execute(
                    sql, params).fetchone()
                if count >= BUG_RATE_LIMIT:
                    retry = BUG_RATE_WINDOW
                    oldest_epoch = _bug_parse_iso(oldest)
                    if oldest_epoch is not None:
                        retry = max(1, int(
                            oldest_epoch + BUG_RATE_WINDOW
                            - now) + 1)
                    return (scope, None, retry)
            report_id = "br_" + _secrets.token_hex(8)
            while self._db.execute(
                    "SELECT 1 FROM bug_reports WHERE id=?",
                    (report_id,)).fetchone():
                report_id = "br_" + _secrets.token_hex(8)
            self._db.execute(
                "INSERT INTO bug_reports (id, created_at,"
                " source_rail, rail, endpoint, observed,"
                " expected, status_codes, measurements,"
                " contact, evidence_url, content_hash,"
                " client_ip_hash, status, test) VALUES"
                " (?,?,?,?,?,?,?,?,?,?,?,?,?,'new',?)",
                (report_id, created_at, clean["source_rail"],
                 clean["rail"], clean["endpoint"],
                 clean["observed"], clean["expected"],
                 json.dumps(clean["status_codes"]),
                 json.dumps(clean["measurements"],
                            sort_keys=True),
                 clean["contact"], clean["evidence_url"],
                 content_hash, client_ip_hash,
                 1 if clean["test"] else 0))
            self._db.commit()
            row = self._db.execute(
                f"SELECT {self._BUG_COLS} FROM bug_reports"
                " WHERE id=?", (report_id,)).fetchone()
            return ("stored", self._bug_row(row), 0)

    def bug_reports_list(self, since_epoch=None, limit=100,
                         status=None):
        """Operator list, oldest first so since+limit paging
        cannot skip rows. Text fields are untrusted reporter
        input, returned as plain JSON strings."""
        sql = f"SELECT {self._BUG_COLS} FROM bug_reports"
        clauses, params = [], []
        if since_epoch is not None:
            clauses.append("created_at>=?")
            params.append(_iso_z(since_epoch))
        if status is not None:
            clauses.append("status=?")
            params.append(status)
        if clauses:
            sql += " WHERE " + " AND ".join(clauses)
        sql += " ORDER BY created_at ASC, id ASC LIMIT ?"
        params.append(limit)
        with self._lock:
            rows = self._db.execute(sql, params).fetchall()
        return [self._bug_row(r) for r in rows]

    def bug_report_void(self, report_id):
        """Mark a report void (test cleanup). Status only --
        content is append-only and never edited or deleted.
        Returns (found, already_void)."""
        with self._lock:
            row = self._db.execute(
                "SELECT status FROM bug_reports WHERE id=?",
                (report_id,)).fetchone()
            if row is None:
                return (False, False)
            if row[0] == "void":
                return (True, True)
            self._db.execute(
                "UPDATE bug_reports SET status='void'"
                " WHERE id=?", (report_id,))
            self._db.commit()
            return (True, False)

    _FUNNEL_KINDS = frozenset({
        "discovery", "unpaid_402", "paid_attempt_failed",
        "paid_success", "paid_200_no_settle_header", "free_sample",
        "free_other"})
    _UA_CLASSES = frozenset({
        "verifier", "crawler", "browser", "sdk", "other", "unknown"})

    _REJECTION_STAGES = frozenset({
        "verify", "settle", "payment_rejected",
        "payment_failed_no_reason", "upstream_5xx"})

    def note_hit(self, src, endpoint, payer, rail, kind=None,
                 status=None, method=None, amount_atomic=None,
                 asset=None, network=None, referral_host=None,
                 ua_class=None, rejection_stage=None,
                 rejection_reason=None):
        src = str(src or "none")[:32]
        if src not in self._SRC_TAGS and src != "paycheck":
            src = "unknown"
        if not endpoint:
            return False
        kind = kind if kind in self._FUNNEL_KINDS else None
        ua_class = ua_class if ua_class in self._UA_CLASSES else None
        # Sanitized counts only: stage allowlist + reason token
        # regex; stored only for failed paid attempts.
        if kind != "paid_attempt_failed":
            rejection_stage = rejection_reason = None
        else:
            rejection_stage = (rejection_stage if rejection_stage
                               in self._REJECTION_STAGES else None)
            rejection_reason = (rejection_reason if isinstance(
                rejection_reason, str) and re.fullmatch(
                r"[a-z0-9_]{3,96}", rejection_reason) else None)
        # Sanitized counts only: stage allowlist + reason token
        # regex; stored only for failed paid attempts.
        if kind != "paid_attempt_failed":
            rejection_stage = rejection_reason = None
        else:
            rejection_stage = (rejection_stage if rejection_stage
                               in self._REJECTION_STAGES else None)
            rejection_reason = (rejection_reason if isinstance(
                rejection_reason, str) and re.fullmatch(
                r"[a-z0-9_]{3,96}", rejection_reason) else None)
        amount = str(amount_atomic)[:32] if amount_atomic else None
        if amount is not None and not amount.isdigit():
            amount = None
        host = str(referral_host).lower()[:128] \
            if referral_host else None
        if host is not None and not all(
                c.isalnum() or c in ".-" for c in host):
            host = None
        try:
            status = int(status) if status is not None else None
        except Exception:
            status = None
        with self._lock:
            self._db.execute(
                "INSERT INTO hits (epoch, rail, src, endpoint,"
                " payer, kind, status, method, amount_atomic,"
                " asset, network, referral_host, ua_class,"
                " rejection_stage, rejection_reason)"
                " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
                (time.time(), str(rail)[:32] if rail else None,
                 src, str(endpoint)[:256],
                 str(payer)[:128] if payer else None, kind, status,
                 str(method)[:8] if method else None, amount,
                 str(asset)[:128] if asset else None,
                 str(network)[:64] if network else None,
                 host, ua_class, rejection_stage,
                 rejection_reason))
            self._db.commit()
        return True

    def funnel(self, hours):
        """Buyer-attribution / conversion funnel for the last
        `hours` (Dec 26, 2026). Stages come from front-proxy hits
        (kind NOT NULL); legacy rail hits are reported separately
        and never merged in. Payer classification is evidence-
        labelled and conservative: own (known operator wallets,
        never revenue), prober (machine-paced catalog sweep:
        >=20 distinct paid endpoints, or >=20 paid calls with
        >=80% distinct endpoints, or >=50 distinct unpaid-402
        endpoints), verifier (<=3 cheapest-tier paid calls WITH
        directory/verifier src or UA evidence), possible-buyer
        (any other payer; NOT an identified buyer), and
        buyer_candidate (possible-buyer with paid calls on >=2
        distinct UTC days -- still not identified). Sample->paid
        joins sample_claims.wallet to settlement payers, since the
        proxy cannot see the SIWX sample wallet. Correlation, not
        proof of causation; identified_buyers is never auto-raised.
        """
        cutoff = time.time() - hours * 3600.0
        with self._lock:
            # SQL aggregates + payer-only rows: loading every
            # kind hit (80k/day) OOMs the 256MB machine on long
            # windows (Dec 27, 2026 attribution 168h 502).
            rows = self._db.execute(
                "SELECT epoch, rail, src, endpoint, payer, kind,"
                " status, amount_atomic, asset, referral_host,"
                " ua_class, rejection_stage, rejection_reason"
                " FROM hits WHERE epoch >= ?"
                " AND kind IS NOT NULL AND payer IS NOT NULL",
                (cutoff,)).fetchall()
            stage_rows = self._db.execute(
                "SELECT kind, rail, src, COUNT(*) FROM hits"
                " WHERE epoch >= ? AND kind IS NOT NULL"
                " GROUP BY kind, rail, src",
                (cutoff,)).fetchall()
            rej_rows = self._db.execute(
                "SELECT rail, rejection_stage,"
                " rejection_reason, COUNT(*) FROM hits"
                " WHERE epoch >= ?"
                " AND kind='paid_attempt_failed'"
                " GROUP BY rail, rejection_stage,"
                " rejection_reason", (cutoff,)).fetchall()
            legacy = self._db.execute(
                "SELECT COUNT(*) FROM hits WHERE epoch >= ?"
                " AND kind IS NULL", (cutoff,)).fetchone()[0]
            recs = self._db.execute(
                "SELECT ts, settlement_time, rail, resource, payer"
                " FROM records").fetchall()
            try:
                samples = self._db.execute(
                    "SELECT epoch, wallet, rail, endpoint"
                    " FROM sample_claims WHERE epoch >= ?",
                    (cutoff,)).fetchall()
            except Exception:
                samples = []
        stages = {}
        by_rail = {}
        by_src = {}
        # Rolled-up anonymous hits (retention, Dec 27 2026):
        # stage counts only; payer classification below reads
        # raw payer hits, which are never pruned.
        rollup_hits = 0
        for _d, rail, src, kind, n in \
                self._rollup_since(cutoff):
            rollup_hits += n
            if not kind:
                legacy += n
                continue
            stages[kind] = stages.get(kind, 0) + n
            by_rail.setdefault(rail or "unknown", {})
            by_rail[rail or "unknown"][kind] = \
                by_rail[rail or "unknown"].get(kind, 0) + n
            by_src.setdefault(src or "none", {})
            by_src[src or "none"][kind] = \
                by_src[src or "none"].get(kind, 0) + n
        for kind, rail, src, n in stage_rows:
            stages[kind] = stages.get(kind, 0) + n
            by_rail.setdefault(rail or "unknown", {})
            by_rail[rail or "unknown"][kind] = \
                by_rail[rail or "unknown"].get(kind, 0) + n
            by_src.setdefault(src or "none", {})
            by_src[src or "none"][kind] = \
                by_src[src or "none"].get(kind, 0) + n
        payers = {}
        rejections = {"total": 0, "by_stage": {}, "by_reason": {},
                      "by_rail_stage": {}}
        for rail, rej_stage, rej_reason, n in rej_rows:
            rejections["total"] += n
            _s = rej_stage or "unstaged_legacy"
            rejections["by_stage"][_s] = \
                rejections["by_stage"].get(_s, 0) + n
            _r = rej_reason or "no_reason_token"
            rejections["by_reason"][_r] = \
                rejections["by_reason"].get(_r, 0) + n
            _k = "%s:%s" % (rail or "unknown", _s)
            rejections["by_rail_stage"][_k] = \
                rejections["by_rail_stage"].get(_k, 0) + n
        for (epoch, rail, src, endpoint, payer, kind, status,
             amount, asset, ref_host, ua, rej_stage,
             rej_reason) in rows:
            if payer:
                p = payers.setdefault(payer.lower(), {
                    "payer": payer, "kinds": {}, "endpoints": set(),
                    "paid_endpoints": set(), "unpaid_endpoints": set(),
                    "rails": set(), "srcs": set(), "ua_classes": set(),
                    "first": epoch, "last": epoch, "paid_days": set(),
                    "amounts": {}})
                p["kinds"][kind] = p["kinds"].get(kind, 0) + 1
                p["endpoints"].add(endpoint)
                if kind == "paid_success":
                    p["paid_endpoints"].add(endpoint)
                    p["paid_days"].add(
                        time.strftime("%Y-%m-%d", time.gmtime(epoch)))
                    if amount and asset:
                        p["amounts"][asset] = \
                            p["amounts"].get(asset, 0) + int(amount)
                if kind == "unpaid_402":
                    p["unpaid_endpoints"].add(endpoint)
                if rail:
                    p["rails"].add(rail)
                if src and src != "none":
                    p["srcs"].add(src)
                if ua:
                    p["ua_classes"].add(ua)
                p["first"] = min(p["first"], epoch)
                p["last"] = max(p["last"], epoch)
        settled_payers = {}
        for ts, st, rail, resource, payer in recs:
            e = _epoch_of(st or ts)
            if e is None or e < cutoff or not payer:
                continue
            settled_payers.setdefault(payer.lower(), 0)
            settled_payers[payer.lower()] += 1
        directory_srcs = {"idx402", "sml", "agentpay", "hive402",
                          "402radar", "market402", "qavvi",
                          "agentbazaar", "paycheck"}
        classified = []
        counts = {}
        for key, p in payers.items():
            paid = p["kinds"].get("paid_success", 0)
            distinct_paid = len(p["paid_endpoints"])
            if key in OWN_WALLETS_LOWER:
                label, why = "own", "known operator wallet"
            elif (distinct_paid >= 20
                    or (paid >= 20 and distinct_paid >= 0.8 * paid)
                    or len(p["unpaid_endpoints"]) >= 50):
                label = "prober"
                why = ("catalog-sweep pattern: %d paid / %d distinct"
                       " paid endpoints / %d distinct unpaid"
                       % (paid, distinct_paid,
                          len(p["unpaid_endpoints"])))
            elif paid and paid <= 3 and (
                    p["srcs"] & directory_srcs
                    or "verifier" in p["ua_classes"]):
                label = "verifier"
                why = ("<=3 paid calls with directory/verifier"
                       " src or UA evidence")
            elif paid and len(p["paid_days"]) >= 2:
                label = "buyer_candidate"
                why = "paid on >=2 distinct UTC days; not identified"
            elif paid:
                label = "possible-buyer"
                why = "paid, no prober/verifier/own evidence"
            else:
                label = "unpaid-only"
                why = "presented payment or 402, never settled here"
            counts[label] = counts.get(label, 0) + 1
            classified.append({
                "payer_truncated": (p["payer"][:10] + "..."
                                    if len(p["payer"]) > 10
                                    else p["payer"]),
                "classification": label, "evidence": why,
                "kinds": p["kinds"],
                "distinct_endpoints": len(p["endpoints"]),
                "distinct_paid_endpoints": distinct_paid,
                "distinct_unpaid_endpoints":
                    len(p["unpaid_endpoints"]),
                "rails": sorted(p["rails"]),
                "srcs": sorted(p["srcs"]),
                "ua_classes": sorted(p["ua_classes"]),
                "amount_atomic_by_asset": p["amounts"],
                "first_seen_epoch": p["first"],
                "last_seen_epoch": p["last"],
                "settlements_in_records_window":
                    settled_payers.get(key, 0),
            })
        classified.sort(key=lambda r: -r["kinds"].get(
            "paid_success", 0))
        def _converted(stage):
            n = 0
            for p in payers.values():
                if p["kinds"].get(stage) and \
                        p["kinds"].get("paid_success"):
                    n += 1
            return n
        sample_wallets = {str(w).lower() for _e, w, _r, _ep
                          in samples if w}
        sample_converted = sum(
            1 for w in sample_wallets if w in settled_payers
            or (w in payers
                and payers[w]["kinds"].get("paid_success")))
        return {
            "window_hours": hours,
            "stages": dict(sorted(stages.items())),
            "stages_by_rail": by_rail,
            "stages_by_src": by_src,
            "legacy_hits_excluded": legacy,
            "hits_rollup_included": rollup_hits,
            "rejections": rejections,
            "rejections": rejections,
            "distinct_payers": len(payers),
            "classification_counts": dict(sorted(counts.items())),
            "identified_buyers": 0,
            "conversion": {
                "payers_unpaid_402_then_paid":
                    _converted("unpaid_402"),
                "payers_discovery_then_paid":
                    _converted("discovery"),
                "sample_wallets": len(sample_wallets),
                "sample_wallets_then_settled": sample_converted,
                "basis": ("same payer/wallet observed at both"
                          " stages inside the window; correlation,"
                          " not proof of causation"),
            },
            "payers": classified[:100],
            "notes": [
                "own-wallet payments are never revenue, buyers"
                " or demand",
                "possible-buyer / buyer_candidate are evidence"
                " labels, not identified buyers",
                "Solana/Cardano payer may be absent at the proxy;"
                " settlements_in_records_window joins the"
                " registry settlement record for those rails",
                "amounts are atomic units per asset; no USD"
                " conversion is guessed",
            ],
        }

    def attribution(self, hours, corr_hours=24.0):
        """Hits by src + settlement attribution for the last
        `hours`. A settlement (a records row) is attributed to a
        src only when a hit with the SAME payer (case-insensitive)
        on the SAME endpoint and rail precedes it by at most
        `corr_hours` and not before it; the earliest such hit in
        the window names the source. This is correlation, not
        proof: it shows a tagged visit from that payer preceded
        the settlement, nothing stronger. Hits carrying no payer
        can never attribute a settlement. Settlements whose payer
        or resource is missing are unattributed."""
        cutoff = time.time() - hours * 3600.0
        corr = corr_hours * 3600.0
        with self._lock:
            # SQL aggregate: loading 455k raw hit tuples OOMed
            # the 256MB machine (attribution 168h 502, Dec 27).
            hit_src_rows = self._db.execute(
                "SELECT src, COUNT(*) FROM hits"
                " WHERE epoch >= ? GROUP BY src",
                (cutoff,)).fetchall()
            rec_rows = self._db.execute(
                "SELECT ts, settlement_time, rail, resource, payer"
                " FROM records").fetchall()
        hits_by_src = {}
        raw_hits = 0
        for src, n in hit_src_rows:
            hits_by_src[src] = hits_by_src.get(src, 0) + n
            raw_hits += n
        # Rolled-up anonymous hits (retention, Dec 27 2026):
        # counts only, day-granular at the window edge.
        rollup_hits = 0
        for _d, _r, src, _k, n in self._rollup_since(cutoff):
            hits_by_src[src] = hits_by_src.get(src, 0) + n
            rollup_hits += n
        with self._lock:
            corr_rows = self._db.execute(
                "SELECT epoch, rail, src, endpoint, payer FROM hits"
                " WHERE payer IS NOT NULL").fetchall()
        by_key = {}
        for e, r, src, ep, payer in corr_rows:
            by_key.setdefault(
                ((r or "").lower(), (ep or ""),
                 payer.lower()), []).append((e, src))
        for v in by_key.values():
            v.sort()
        attributed = {}
        unattributed = 0
        settled = 0
        for ts, st, rail, resource, payer in rec_rows:
            e = _epoch_of(st or ts)
            if e is None or e < cutoff:
                continue
            settled += 1
            src_found = None
            if payer and resource:
                for he, src in by_key.get(
                        ((rail or "").lower(), resource,
                         payer.lower()), []):
                    if he <= e + 2.0 and e - he <= corr:
                        src_found = src
                        break
                    if he > e + 2.0:
                        break
            if src_found:
                attributed[src_found] = attributed.get(src_found, 0) + 1
            else:
                unattributed += 1
        return {
            "window_hours": hours,
            "correlation_window_hours": corr_hours,
            "hits_by_src": dict(sorted(hits_by_src.items())),
            "hits_total": raw_hits + rollup_hits,
            "hits_rollup_included": rollup_hits,
            "settlements_in_window": settled,
            "attributed_by_src": dict(sorted(attributed.items())),
            "attributed_total": sum(attributed.values()),
            "unattributed": unattributed,
            "basis": ("correlation: a settlement is attributed "
                      "only when a hit from the same payer on the "
                      "same endpoint precedes it within the "
                      "correlation window; not proof of causation"),
        }


    _EXERCISED_KINDS = ("paid_success", "paid_200_no_settle_header",
                        "paid_attempt_failed")

    def endpoint_exercised(self, rail):
        """Per-endpoint exercised counts for one rail, all time
        (worker C item 4, Dec 28, 2026). Secret-authed; returns
        {endpoint, kind, count} rows only — no payer/src/amount.
        Raw hits plus the daily rollup (pruned anonymous hits), so
        the ranking does not decay when retention prunes raw rows.
        Endpoint paths are concrete here; the front proxy MUST
        normalise them (address/id segments -> {}) before public
        republication and does so in aggregate_exercised()."""
        rail = str(rail or "")[:32]
        marks = ",".join("?" * len(self._EXERCISED_KINDS))
        with self._lock:
            rows = self._db.execute(
                "SELECT endpoint, kind, COUNT(*) FROM hits"
                " WHERE rail = ? AND kind IN (%s)"
                " GROUP BY endpoint, kind" % marks,
                (rail,) + self._EXERCISED_KINDS).fetchall()
            try:
                rows += self._db.execute(
                    "SELECT endpoint, kind, SUM(hits)"
                    " FROM hits_daily_rollup"
                    " WHERE rail = ? AND kind IN (%s)"
                    " GROUP BY endpoint, kind" % marks,
                    (rail,) + self._EXERCISED_KINDS).fetchall()
            except Exception:
                pass  # rollup table absent on very old DBs
        return [{"endpoint": e, "kind": k, "count": int(n)}
                for e, k, n in rows if e and n]

    def usage_report(self, hours, limit=500):
        """Which x402 endpoints get used when (Dec 27, 2026).

        Aggregate-only: counts by rail/endpoint/kind with
        first/last seen and UTC day/hour buckets. NEVER returns
        payer, src, UA, referral or amount, so no payer can be
        correlated to an endpoint or a time from this report.
        Raw hits carry exact epochs; anonymous bulk hits older
        than the raw window survive only as daily rollup, so
        their first/last is day-granular and hour buckets cover
        raw rows only. Raw and rollup are disjoint (rollup rows
        are deleted from hits in the same commit), no double
        count. A rollup day straddling the cutoff is included
        whole and flagged via rollup_day_granular.
        """
        now = time.time()
        cutoff = now - hours * 3600.0
        cutoff_day = time.strftime("%Y-%m-%d", time.gmtime(cutoff))

        def _iso(epoch):
            return (datetime.fromtimestamp(epoch, tz=timezone.utc)
                    .strftime("%Y-%m-%dT%H:%M:%SZ")
                    if epoch else None)

        eps = {}

        def _slot(rail, endpoint):
            key = (rail or "unknown", endpoint or "")
            return eps.setdefault(key, {
                "rail": key[0], "endpoint": key[1], "total": 0,
                "kinds": {}, "first_epoch": None,
                "last_epoch": None, "by_day": {}, "by_hour_utc": {},
                "rollup_hits": 0})

        with self._lock:
            raw_rows = self._db.execute(
                "SELECT rail, endpoint, COALESCE(kind,'legacy'),"
                " COUNT(*), MIN(epoch), MAX(epoch) FROM hits"
                " WHERE epoch >= ?"
                " GROUP BY rail, endpoint, kind",
                (cutoff,)).fetchall()
            hour_rows = self._db.execute(
                "SELECT rail, endpoint,"
                " strftime('%Y-%m-%dT%H:00Z', epoch,"
                " 'unixepoch'), COUNT(*) FROM hits"
                " WHERE epoch >= ? GROUP BY rail, endpoint, 3",
                (cutoff,)).fetchall()
            day_rows = self._db.execute(
                "SELECT rail, endpoint,"
                " strftime('%Y-%m-%d', epoch, 'unixepoch'),"
                " COUNT(*) FROM hits WHERE epoch >= ?"
                " GROUP BY rail, endpoint, 3",
                (cutoff,)).fetchall()
            roll_rows = self._db.execute(
                "SELECT day, rail, endpoint,"
                " COALESCE(NULLIF(kind,''),'legacy'), SUM(hits)"
                " FROM hits_daily_rollup WHERE day >= ?"
                " GROUP BY day, rail, endpoint, kind",
                (cutoff_day,)).fetchall()
            # Private record only (Alex, Dec 27 2026): payer
            # addresses are tracked in hits and shown ONLY on
            # this secret-authed report; never on any public
            # page/feed. Counts/first/last per payer, no
            # endpoint list.
            payer_rows = self._db.execute(
                "SELECT payer, COUNT(*),"
                " SUM(kind='paid_success'), MIN(epoch),"
                " MAX(epoch), GROUP_CONCAT(DISTINCT rail)"
                " FROM hits WHERE epoch >= ?"
                " AND payer IS NOT NULL GROUP BY payer"
                " ORDER BY 3 DESC, 2 DESC LIMIT 50",
                (cutoff,)).fetchall()
        for rail, endpoint, kind, n, first, last in raw_rows:
            s = _slot(rail, endpoint)
            s["total"] += n
            s["kinds"][kind] = s["kinds"].get(kind, 0) + n
            if first and (s["first_epoch"] is None
                          or first < s["first_epoch"]):
                s["first_epoch"] = first
            if last and (s["last_epoch"] is None
                         or last > s["last_epoch"]):
                s["last_epoch"] = last
        for rail, endpoint, hour, n in hour_rows:
            s = _slot(rail, endpoint)
            s["by_hour_utc"][hour] = \
                s["by_hour_utc"].get(hour, 0) + n
        for rail, endpoint, day, n in day_rows:
            s = _slot(rail, endpoint)
            s["by_day"][day] = s["by_day"].get(day, 0) + n
        rollup_total = 0
        for day, rail, endpoint, kind, n in roll_rows:
            s = _slot(rail, endpoint)
            s["total"] += n
            s["rollup_hits"] += n
            rollup_total += n
            s["kinds"][kind] = s["kinds"].get(kind, 0) + n
            s["by_day"][day] = s["by_day"].get(day, 0) + n
            day_epoch = datetime.strptime(
                day, "%Y-%m-%d").replace(
                tzinfo=timezone.utc).timestamp()
            if s["first_epoch"] is None \
                    or day_epoch < s["first_epoch"]:
                s["first_epoch"] = day_epoch
            if s["last_epoch"] is None \
                    or day_epoch + 86399 > s["last_epoch"]:
                # Only widen last to end-of-day when no raw row
                # is newer; day-granular, flagged below.
                if s["last_epoch"] is None \
                        or s["last_epoch"] < day_epoch:
                    s["last_epoch"] = day_epoch + 86399
        endpoints = sorted(
            eps.values(), key=lambda s: (-s["total"], s["rail"],
                                         s["endpoint"]))
        by_kind, by_rail = {}, {}
        for s in endpoints:
            by_rail[s["rail"]] = by_rail.get(s["rail"], 0) \
                + s["total"]
            for k, n in s["kinds"].items():
                by_kind[k] = by_kind.get(k, 0) + n
            s["first_seen_utc"] = _iso(s.pop("first_epoch"))
            s["last_seen_utc"] = _iso(s.pop("last_epoch"))
            s["by_day"] = dict(sorted(s["by_day"].items()))
            s["by_hour_utc"] = dict(sorted(
                s["by_hour_utc"].items()))
            s["kinds"] = dict(sorted(s["kinds"].items()))
        return {
            "window_hours": hours,
            "window_start_utc": _iso(cutoff),
            "generated_at": _iso(now),
            "total_hits": sum(s["total"] for s in endpoints),
            "rollup_hits_included": rollup_total,
            "rollup_day_granular": rollup_total > 0,
            "distinct_endpoints": len(endpoints),
            "by_kind": dict(sorted(by_kind.items())),
            "by_rail": dict(sorted(by_rail.items())),
            "endpoints": endpoints[:limit],
            "endpoints_truncated": len(endpoints) > limit,
            "private_payers": [{
                "payer": p, "hits": n, "paid_success": paid or 0,
                "first_seen_utc": _iso(first),
                "last_seen_utc": _iso(last),
                "rails": sorted((rails or "").split(",")),
            } for p, n, paid, first, last, rails in payer_rows],
            "privacy": ("secret-authed private report; endpoint"
                        " aggregates carry no payer/src/UA/"
                        "amount. Payer addresses appear ONLY in"
                        " private_payers on this authed report"
                        " for our record, never publicly; public"
                        " surfaces are aggregate/anonymized"),
            "basis": ("front-proxy hits (kind set) plus legacy"
                      " rail hits (kind=legacy); anonymous bulk"
                      " older than the raw window is daily"
                      " rollup, hour buckets are raw-only"),
        }

    # -- hits retention / rollup (Dec 27, 2026, item 3) --
    _HITS_BULK_WHERE = (
        "epoch < ? AND payer IS NULL AND src <> 'free-sample'"
        " AND (kind IS NULL OR kind IN"
        " ('discovery','unpaid_402','free_other'))")

    def prune_hits_once(self, now=None, raw_hours=None,
                        batch=25000):
        """Roll up + delete anonymous bulk hits past the raw
        window. Batched (25k) with the lock released between
        batches so note_hit writes are never blocked long.
        Returns {cutoff_epoch, pruned, rollup_groups}. The
        rollup upsert and its batch delete commit together, so
        a crash mid-prune cannot double-count or lose counts.
        Never touches payer/free-sample/paid-kind hits, tenant
        tables, or records."""
        now = time.time() if now is None else now
        if raw_hours is None:
            try:
                raw_hours = float(os.environ.get(
                    "HITS_RAW_RETENTION_HOURS", "72"))
            except Exception:
                raw_hours = 72.0
        raw_hours = min(max(raw_hours, 24.0), 24.0 * 30)
        cutoff = now - raw_hours * 3600.0
        pruned = 0
        groups = 0
        while True:
            with self._lock:
                rows = self._db.execute(
                    "DELETE FROM hits WHERE rowid IN"
                    " (SELECT rowid FROM hits WHERE "
                    + self._HITS_BULK_WHERE
                    + " LIMIT ?) RETURNING epoch, rail, src,"
                    " kind, endpoint",
                    (cutoff, batch)).fetchall()
                if rows:
                    agg = {}
                    for e, rail, s, kind, ep in rows:
                        day = time.strftime(
                            "%Y-%m-%d", time.gmtime(e))
                        key = (day, rail or "", s or "",
                               kind or "", ep or "")
                        agg[key] = agg.get(key, 0) + 1
                    self._db.executemany(
                        "INSERT INTO hits_daily_rollup"
                        " (day, rail, src, kind, endpoint, hits)"
                        " VALUES (?,?,?,?,?,?)"
                        " ON CONFLICT(day, rail, src, kind,"
                        " endpoint) DO UPDATE SET"
                        " hits = hits + excluded.hits",
                        [k + (v,) for k, v in agg.items()])
                    groups += len(agg)
                self._db.commit()
            pruned += len(rows)
            if len(rows) < batch:
                break
            time.sleep(0.05)
        # Return freed pages when the DB is in incremental
        # auto-vacuum mode (enabled once, Dec 27 2026, with the
        # first retention vacuum); no-op otherwise.
        try:
            with self._lock:
                if self._db.execute(
                        "PRAGMA auto_vacuum").fetchone()[0] == 2:
                    self._db.execute(
                        "PRAGMA incremental_vacuum(50000)")
                    self._db.commit()
        except Exception:
            pass
        self._last_hits_prune = {
            "at_epoch": now, "cutoff_epoch": cutoff,
            "raw_hours": raw_hours, "pruned": pruned}
        return {"cutoff_epoch": cutoff, "pruned": pruned,
                "rollup_groups_touched": groups}

    def hits_retention_status(self):
        with self._lock:
            raw = self._db.execute(
                "SELECT COUNT(*), MIN(epoch), MAX(epoch)"
                " FROM hits").fetchone()
            preserved = self._db.execute(
                "SELECT COUNT(*) FROM hits WHERE payer IS NOT"
                " NULL OR src='free-sample' OR kind IN"
                " ('paid_success','paid_attempt_failed',"
                "'paid_200_no_settle_header','free_sample')"
            ).fetchone()[0]
            roll = self._db.execute(
                "SELECT COUNT(*), COALESCE(SUM(hits),0),"
                " MIN(day), MAX(day) FROM hits_daily_rollup"
            ).fetchone()
            pages = self._db.execute(
                "PRAGMA page_count").fetchone()[0]
            freelist = self._db.execute(
                "PRAGMA freelist_count").fetchone()[0]
            page_size = self._db.execute(
                "PRAGMA page_size").fetchone()[0]
        return {
            "raw_hits": raw[0], "raw_oldest_epoch": raw[1],
            "raw_newest_epoch": raw[2],
            "preserved_raw_hits": preserved,
            "rollup_groups": roll[0],
            "rollup_hits_total": roll[1],
            "rollup_day_min": roll[2],
            "rollup_day_max": roll[3],
            "db_bytes": pages * page_size,
            "db_freelist_bytes": freelist * page_size,
            "last_prune": self._last_hits_prune,
            "policy": ("anonymous bulk hits (payer NULL, not"
                       " free-sample, kind NULL/discovery/"
                       "unpaid_402/free_other) roll up by UTC"
                       " day/rail/src/kind/endpoint after 72h"
                       " raw (HITS_RAW_RETENTION_HOURS);"
                       " payer-bearing, free-sample and"
                       " paid-kind hits preserved raw;"
                       " tenant records/receipts never"
                       " pruned"),
        }

    def _rollup_since(self, cutoff):
        """Rollup rows for UTC days on/after the cutoff day.
        Day-granular: the cutoff day may include hits from
        before the exact cutoff hour (labelled by callers)."""
        day = time.strftime("%Y-%m-%d", time.gmtime(cutoff))
        with self._lock:
            return self._db.execute(
                "SELECT day, rail, src, kind, SUM(hits)"
                " FROM hits_daily_rollup WHERE day >= ?"
                " GROUP BY day, rail, src, kind",
                (day,)).fetchall()

    def note_event(self, kind, reason, rail, fingerprint,
                   stage=None, facilitator=None, wording=None):
        if not kind:
            return False
        with self._lock:
            self._db.execute(
                "INSERT INTO events (epoch, kind, reason, rail,"
                " fingerprint, stage, facilitator, wording)"
                " VALUES (?,?,?,?,?,?,?,?)",
                (time.time(), str(kind)[:64],
                 str(reason)[:64] if reason else None,
                 str(rail)[:32] if rail else None, fingerprint,
                 str(stage)[:32] if stage else None,
                 str(facilitator)[:32] if facilitator else None,
                 str(wording)[:200] if wording else None))
            self._db.commit()
        return True

    def observability(self, hours):
        """Write-through health + recovery activity for the last
        `hours`. Write-through lag is computed only from records
        whose received_epoch was stamped (records stored before
        the column existed have none and are counted separately,
        never estimated). pending_sync counts retrieval-time
        observations reported by the rails; recovery counts come
        from the rails' reported challenge/redeem outcomes. All
        counters start at this feature's deployment — earlier
        activity was logged nowhere and is not reconstructed."""
        import statistics
        cutoff = time.time() - hours * 3600.0
        with self._lock:
            rows = self._db.execute(
                "SELECT settlement_time, ts, received_epoch"
                " FROM records").fetchall()
            ev_rows = self._db.execute(
                "SELECT kind, reason, COUNT(*) FROM events"
                " WHERE epoch >= ? GROUP BY kind, reason",
                (cutoff,)).fetchall()
        total = 0
        stamped = 0
        lags = []
        for st, ts, recv in rows:
            e = _epoch_of(st or ts)
            if e is None or e < cutoff:
                continue
            total += 1
            if recv is not None:
                stamped += 1
                lag = recv - e
                if lag >= 0:
                    lags.append(lag)
        lag_out = None
        if lags:
            lag_out = {
                "max_seconds": round(max(lags), 1),
                "median_seconds": round(statistics.median(lags), 1),
                "mean_seconds": round(
                    sum(lags) / len(lags), 1),
                "samples": len(lags),
            }
        ev = {(k, r): n for k, r, n in ev_rows}

        def by_reason(kind):
            return {r: n for (k, r), n in sorted(ev.items())
                    if k == kind and r}

        return {
            "window_hours": hours,
            "write_through": {
                "settlements_in_window": total,
                "with_received_stamp": stamped,
                "lag_seconds": lag_out,
                "pending_sync_observed": ev.get(
                    ("pending_sync", None), 0),
            },
            "recovery": {
                "challenges_issued": ev.get(
                    ("recovery_challenge", "issued"), 0),
                "challenge_rejected_by_reason": by_reason(
                    "recovery_challenge_rejected"),
                "redeemed": ev.get(
                    ("recovery_redeem", "redeemed"), 0),
                "redeem_rejected_by_reason": by_reason(
                    "recovery_redeem_rejected"),
            },
        }

STORE = None
SECRET = os.environ.get("REGISTRY_SECRET", "").strip()

LOOKUP_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Manteclaw x402 Receipt Registry Lookup</title>
<meta name="description" content="Verify a Manteclaw x402 signed receipt in your browser, check settlement status by call_id, and see live receipt counts across Base, Solana, XRPL, Cardano and Polygon.">
<style>
:root{color-scheme:dark;--bg:#0d1117;--card:#161b22;--line:#30363d;--tx:#e6edf3;--mut:#8b949e;--acc:#3fb950;--bad:#f85149;--link:#58a6ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:16px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
main{max-width:860px;margin:0 auto;padding:32px 18px 64px}
h1{font-size:28px;margin:0 0 6px}h2{font-size:19px;margin:0 0 10px}
.sub{color:var(--mut);margin:0 0 24px}
.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;margin:0 0 18px}
textarea,input{width:100%;background:#0d1117;color:var(--tx);border:1px solid var(--line);border-radius:8px;padding:10px;font:13px ui-monospace,Menlo,Consolas,monospace}
textarea{min-height:110px;resize:vertical}
button{background:var(--acc);color:#04150a;border:0;border-radius:8px;padding:10px 18px;font-weight:600;cursor:pointer;margin-top:10px}
button:disabled{opacity:.5;cursor:wait}
a{color:var(--link)}code{font:13px ui-monospace,Menlo,Consolas,monospace;background:#0d1117;padding:1px 5px;border-radius:4px}
.out{margin-top:14px;white-space:pre-wrap;word-break:break-word;font:13px ui-monospace,Menlo,Consolas,monospace}
.ok{color:var(--acc);font-weight:700}.err{color:var(--bad);font-weight:700}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:right}th:first-child,td:first-child{text-align:left}
.mut{color:var(--mut);font-size:14px}.row{display:flex;gap:10px;flex-wrap:wrap}.row input{flex:1;min-width:240px}
ul{margin:8px 0;padding-left:20px}
</style>
</head>
<body>
<main>
<h1>Manteclaw x402 Receipt Registry</h1>
<p class="sub">Every settled call on the Manteclaw x402 service (1,100+ endpoints across Base, Solana, XRPL, Cardano and Polygon) returns an Ed25519-signed receipt in the <code>X-MANTECLAW-RECEIPT</code> header. This page verifies receipts in your browser and reads the shared settlement registry. Nothing you paste here is sent to a server for verification.</p>
<p class="sub">Bug reports (free): found a broken endpoint, wrong price or bad data on any rail? File a free bug report with <code>POST /bug-report</code> on any rail host (schema at <code>GET /bug-report</code>), or directly here via <code>POST /bug-reports</code> (schema at <a href="/bug-reports"><code>GET /bug-reports</code></a>) — no payment, no account. Handling: signed ack immediately, triaged in the daily digest, counted reports reproduced, dated correction posted when fixed — no faster turnaround promised beyond daily triage.</p>

<section class="card">
<h2>Verify a receipt</h2>
<p class="mut">Paste the <code>X-MANTECLAW-RECEIPT</code> header value (base64) or the receipt JSON. The signature is checked locally against the published key from <a href="https://manteclaw-x402.fly.dev/.well-known/receipt-key">/.well-known/receipt-key</a>. Hosted equivalent: paid <code>GET /receipts/verify</code> ($0.01) on any rail.</p>
<textarea id="receipt" placeholder="Paste base64 receipt header value or receipt JSON here"></textarea>
<button id="verifyBtn">Verify signature</button>
<div class="out" id="verifyOut"></div>
</section>

<section class="card">
<h2>Settlement status by call_id</h2>
<p class="mut">Look up whether a call settled, by the <code>call_id</code> inside its receipt. <strong>If no record is found, the status is unknown: not found is not a denial and does not prove that a payment did not happen</strong> — the record may not have been written yet, backfill may be incomplete, or it may predate this registry. This returns rail, resource, amount, settlement hash and chain finality status (<code>observed</code> / <code>finalized</code> / <code>reorged</code> / <code>unknown</code>, with transitions) only — never the receipt itself or the payer. Finalized means chain evidence (Base/Polygon: receipt block at or below the finalized block tag; Solana: finalized confirmation; XRPL: validated ledger; Cardano: 2160+ confirmations); a stale non-finalized record is re-checked on lookup. Hosted equivalent: paid <code>GET /receipts/status/{call_id}</code> ($0.02) on any rail; try it unpaid to see the 402 terms, e.g. <a href="https://manteclaw-x402.fly.dev/receipts/status/example">/receipts/status/example</a>.</p>
<div class="row"><input id="callId" placeholder="call_id (UUID from the receipt)"><button id="statusBtn">Look up</button></div>
<div class="out" id="statusOut"></div>
</section>

<section class="card">
<h2>Live receipt counts</h2>
<p class="mut">Settled calls and receipts issued, from the shared registry. <code>receipts_verified</code> is honestly null: verification happens on the caller's side and is not observable here.</p>
<div id="counts"><span class="mut">Loading…</span></div>
</section>

<section class="card">
<h2>Recovering a lost receipt</h2>
<p>Receipt retrieval is <strong>payer-bound</strong>: a call_id, fingerprint or settlement hash alone is never a credential, and this page cannot hand you someone else's receipt. If you paid and lost the receipt, recover it from the rail you paid on:</p>
<ul>
<li><code>GET /receipt</code> on that rail, presenting the original payment header — the rail re-issues your stored receipt only to the payer.</li>
<li>Or the payer-bound recovery flow: <code>POST /receipt-recovery/challenge</code>, sign the challenge with the paying wallet, then <code>POST /receipt-recovery/redeem</code>. Challenges are single-use.</li>
</ul>
<p class="mut">Failed calls are never charged and produce no receipt; a payment can be used only once; settled means succeeded, so there are no refunds.</p>
</section>

<section class="card">
<h2>Hosted registry for your own service</h2>
<p>Running an x402 service? Get a tenant namespace and API key on this registry — <a href="/docs">interactive signup</a> — 100 records free once you bind a wallet (one free claim per wallet), then $1.00 USDC per 1,000 records via x402. Sellers can embed a live <a href="/docs">“receipts verified” badge</a> bound to their namespace. Who actually pays Manteclaw: <a href="/payers">payer leaderboard</a> (prober excluded, identified buyers: 0 stated plainly) and the <a href="/proof">paid-call proof wall</a> (every counted settlement, honestly labelled, with explorer links). Agents: free <a href="/mcp">MCP server</a> (read-only registry tools, no key) · <a href="/uptime">rail uptime</a> · <a href="/a2a-proof">A2A x402 handshake proof</a> (own-wallet tests, not earnings). Evaluating the catalogs first? Each rail offers a <a href="https://manteclaw-x402.fly.dev/skill.md">free daily sample</a> (one call per wallet per UTC day; Base instructions linked, same pattern per rail).</p>
</section>

<section class="card">
<h2>Rails</h2>
<ul>
<li>Base — <a href="https://manteclaw-x402.fly.dev/catalog">catalog</a> · <a href="https://manteclaw-x402.fly.dev/receipt-counts">receipt-counts</a></li>
<li>Solana — <a href="https://manteclaw-x402-solana.fly.dev/catalog">catalog</a> · <a href="https://manteclaw-x402-solana.fly.dev/receipt-counts">receipt-counts</a></li>
<li>XRPL — <a href="https://manteclaw-x402-xrpl.fly.dev/catalog">catalog</a> · <a href="https://manteclaw-x402-xrpl.fly.dev/receipt-counts">receipt-counts</a></li>
<li>Cardano — <a href="https://manteclaw-x402-cardano.fly.dev/catalog">catalog</a> · <a href="https://manteclaw-x402-cardano.fly.dev/receipt-counts">receipt-counts</a></li>
<li>Polygon — <a href="https://manteclaw-x402-polygon.fly.dev/catalog">catalog</a> · <a href="https://manteclaw-x402-polygon.fly.dev/receipt-counts">receipt-counts</a></li>
</ul>
<p class="mut">Signing key: <span id="keyInfo">loading…</span></p>
</section>
</main>
<script>
"use strict";
const $=id=>document.getElementById(id);
const b64ToBytes=s=>Uint8Array.from(atob(s.replace(/-/g,"+").replace(/_/g,"/")),c=>c.charCodeAt(0));
let keyMaterial=null;
async function loadKey(){
  const r=await fetch("https://manteclaw-x402.fly.dev/.well-known/receipt-key");
  if(!r.ok)throw new Error("receipt-key fetch failed: HTTP "+r.status);
  keyMaterial=await r.json();
  $("keyInfo").textContent=keyMaterial.key_id+" · Ed25519 · "+keyMaterial.public_key;
  return keyMaterial;
}
loadKey().catch(e=>{$("keyInfo").textContent="unavailable ("+e.message+")";});
function canonical(obj,version){
  if(version===2)return JSON.stringify(obj);
  const sort=v=>{
    if(Array.isArray(v))return v.map(sort);
    if(v&&typeof v==="object"){const o={};for(const k of Object.keys(v).sort())o[k]=sort(v[k]);return o;}
    return v;
  };
  return JSON.stringify(sort(obj));
}
$("verifyBtn").onclick=async()=>{
  const out=$("verifyOut");out.textContent="Verifying…";
  try{
    let raw=$("receipt").value.trim();
    if(!raw)throw new Error("Paste a receipt first.");
    let receipt;
    if(raw.startsWith("{"))receipt=JSON.parse(raw);
    else receipt=JSON.parse(new TextDecoder().decode(b64ToBytes(raw)));
    if(!receipt.signature)throw new Error("No signature field — not a signed receipt.");
    const km=keyMaterial||await loadKey();
    if(receipt.key_id&&receipt.key_id!==km.key_id)
      out.textContent="Note: receipt key_id "+receipt.key_id+" differs from published "+km.key_id+". Checking against the published key anyway.\n";
    const sig=b64ToBytes(receipt.signature);
    const unsigned={...receipt};delete unsigned.signature;
    const msg=new TextEncoder().encode(canonical(unsigned,receipt.version));
    let valid;
    try{
      const key=await crypto.subtle.importKey("raw",b64ToBytes(km.public_key),{name:"Ed25519"},false,["verify"]);
      valid=await crypto.subtle.verify({name:"Ed25519"},key,sig,msg);
    }catch(e){
      throw new Error("This browser does not support Ed25519 in WebCrypto ("+e.message+"). Use the paid hosted verifier GET /receipts/verify on any rail, or the public reference verifier.");
    }
    const fields=["call_id","version","issued_at","rail","network","resource","method","amount","asset","settlement_hash","response_sha256","key_id"]
      .filter(k=>receipt[k]!==undefined).map(k=>k+": "+receipt[k]).join("\n");
    out.innerHTML=(valid?'<span class="ok">VALID signature</span> Document verified. Settlement not checked.':'<span class="err">INVALID signature</span> Document not verified. Settlement not checked.')
      +"\n"+fields.replace(/</g,"&lt;")
      +"\n\nSignature validity proves this receipt was issued by the key holder and is unaltered. "
      +"Also check response_sha256 against the response body you received, and settlement_hash against the on-chain settlement.";
  }catch(e){out.innerHTML='<span class="err">Error:</span> '+String(e.message||e).replace(/</g,"&lt;");}
};
$("statusBtn").onclick=async()=>{
  const out=$("statusOut");const id=$("callId").value.trim();
  if(!id){out.textContent="Enter a call_id.";return;}
  out.textContent="Looking up…";
  try{
    const r=await fetch("/public/status?call_id="+encodeURIComponent(id));
    const d=await r.json();
    let head=(d&&d.found===false
      ? "Status unknown — not found is not a denial and does not prove that a payment did not happen (the record may not have been written yet, or backfill may be incomplete).\n\n"
      : "");
    if(d&&d.found&&d.finality){
      const f=d.finality;
      head+="Finality: "+f.status+" ("+f.detail
        +(f.block!=null?", block "+f.block:"")
        +(f.checked_at?", checked "+f.checked_at:"")
        +")\nTransitions: "
        +((f.transitions||[]).map(t=>t.status+" @ "+t.at).join(" -> ")||"none recorded")
        +"\n\n";
    }
    out.textContent=head+JSON.stringify(d,null,2);
  }catch(e){out.textContent="Error: "+e.message;}
};
(async()=>{
  try{
    const r=await fetch("/public/counts");const d=await r.json();
    const wins=["last_24h","last_7d","last_30d","all_time"];
    const label={last_24h:"24h",last_7d:"7d",last_30d:"30d",all_time:"All time"};
    let h="<table><tr><th>Rail</th>"+wins.map(w=>"<th>"+label[w]+" settled</th>").join("")+"</tr>";
    for(const rail of ["base","solana","xrpl","cardano","polygon"])
      h+="<tr><td>"+rail+"</td>"+wins.map(w=>"<td>"+d.rails[rail][w].settled+"</td>").join("")+"</tr>";
    h+="<tr><td><strong>All rails</strong></td>"+wins.map(w=>"<td><strong>"+d.total[w].settled+"</strong></td>").join("")+"</tr></table>";
    h+='<p class="mut">Generated '+d.generated_at+" · receipts issued equals settled (a receipt is issued on every settled call).</p>";
    $("counts").innerHTML=h;
  }catch(e){$("counts").textContent="Counts unavailable: "+e.message;}
})();
</script>
</body>
</html>
"""

DOCS_PAGE = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Manteclaw Receipt Registry — Hosted for Agents</title>
<meta name="description" content="Hosted signed-receipt settlement registry for x402 agents: tenant namespace, API key, write-through, replay checks, payer-bound retrieval, counts. Free beta.">
<style>
:root{color-scheme:dark;--bg:#0d1117;--card:#161b22;--line:#30363d;--tx:#e6edf3;--mut:#8b949e;--acc:#3fb950;--bad:#f85149;--link:#58a6ff}
*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:16px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}
main{max-width:860px;margin:0 auto;padding:32px 18px 64px}
h1{font-size:28px;margin:0 0 6px}h2{font-size:19px;margin:0 0 10px}
.sub{color:var(--mut);margin:0 0 24px}.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;margin:0 0 18px}
input{width:100%;background:#0d1117;color:var(--tx);border:1px solid var(--line);border-radius:8px;padding:10px;font:14px ui-monospace,Menlo,Consolas,monospace}
button{background:var(--acc);color:#04150a;border:0;border-radius:8px;padding:10px 18px;font-weight:600;cursor:pointer;margin-top:10px}
a{color:var(--link)}code{font:13px ui-monospace,Menlo,Consolas,monospace;background:#0d1117;padding:1px 5px;border-radius:4px}
pre{background:#0d1117;border:1px solid var(--line);border-radius:8px;padding:14px;overflow-x:auto;font:13px/1.5 ui-monospace,Menlo,Consolas,monospace}
.out{margin-top:14px;white-space:pre-wrap;word-break:break-word;font:13px ui-monospace,Menlo,Consolas,monospace}
.ok{color:var(--acc);font-weight:700}.err{color:var(--bad);font-weight:700}.mut{color:var(--mut);font-size:14px}
table{border-collapse:collapse;width:100%;font-size:14px}th,td{border-bottom:1px solid var(--line);padding:7px 8px;text-align:left;vertical-align:top}
</style>
</head>
<body>
<main>
<h1>Receipt Registry for Agents</h1>
<p class="sub"><a href="/signup"><strong>Interactive signup →</strong></a> · Hosted settlement registry for x402 services, by Manteclaw (1,100+ endpoints across Base, Solana, XRPL, Cardano and Polygon). Your service issues Ed25519-signed receipts; this registry stores the settlement records so retrieval, replay checks and counts work across all your machines — the same registry our five rails write through to. <strong>Pricing:</strong> 100 records free once you bind a wallet (one free claim per wallet), then $1.00 USDC per 1,000 records via x402. <a href="/demo">Demo tenant</a> · <a href="/status">Status</a> · <a href="/uptime">Uptime (all rails)</a> · <a href="/mcp">MCP server</a> (free, read-only, streamable HTTP) · <a href="/openapi.json">OpenAPI 3.1 spec</a> (machine-readable; point your agent/client generator at it).</p>

<section class="card">
<h2>1. Get a namespace + API key</h2>
<p class="mut">Pick a namespace (3–32 chars, lowercase letters, digits, hyphens). Your API key is shown <strong>once</strong> — only its SHA-256 hash is stored.</p>
<p><strong>Pricing, before you create a key:</strong> <strong>100 records free</strong> once you bind a wallet (SIWE, Step 3 on the <a href="/signup">signup page</a> — one free claim per wallet across namespaces; extra namespaces on a wallet that already claimed start at 0 free), then <strong>$1.00 USDC per 1,000 records</strong> via x402 top-up. Creating a namespace is free and unbound namespaces start at 0 records until wallet bind or top-up. No card, no subscription.</p>
<input id="ns" placeholder="your-namespace">
<button id="signupBtn">Create namespace</button>
<div class="out" id="signupOut"></div>
<pre>curl -X POST https://manteclaw-x402-registry.fly.dev/v1/signup \
  -H 'Content-Type: application/json' \
  -d '{"namespace":"your-namespace"}'</pre>
<p class="mut"><strong>API-first (no browser):</strong> check <code>GET /v1/namespaces/{ns}/availability</code>, create with <code>POST /v1/signup</code> (201, key shown once), then bind a wallet to unlock the free 100: <code>POST /v1/siwe/nonce</code> <code>{"namespace","address","purpose":"bind"}</code> → sign the returned <code>message</code> with EIP-191 <code>personal_sign</code> → <code>POST /v1/siwe/verify</code> <code>{"namespace","address","message","signature"}</code> with your <code>X-Tenant-Key</code> header. Nonces are single-use, 10-minute expiry. Purposes <code>signin</code> (1h session token) and <code>rotate</code> (new key, old invalidated) work the same way after binding. One free claim per wallet across namespaces; extra namespaces on a claimed wallet start at 0 free and run on top-ups. The signup response carries these steps as structured <code>next_steps</code>.</p>
</section>

<section class="card">
<h2>2. Auth</h2>
<p>Every tenant call carries your key:</p>
<pre>X-Tenant-Key: mcr_live_...</pre>
<p class="mut">Or equivalently <code>Authorization: Bearer mcr_live_...</code> — same key, either header. The key only works for its own namespace in the URL. Tenants are fully isolated: another tenant's records, counts and replay state are invisible to you, and yours to them.</p>
</section>

<section class="card">
<h2>3. Write a settlement (write-through)</h2>
<p class="mut">After a call settles and you issue its signed receipt, record it. <code>fingerprint</code> is your single-use payment fingerprint; re-recording the same fingerprint is a no-op (<code>stored:false</code>, no allowance consumed) — fingerprint dedupe makes write-through retries safe by construction. For transport-level retries you can also send an <code>Idempotency-Key</code> header (1–255 chars: letters, digits, <code>._:-</code>): same key + identical body replays the original outcome with <code>idempotent_replay:true</code>; same key + different body is <code>409 idempotency_key_conflict</code>; a quota <code>402</code> does not consume the key, so the identical retry succeeds after a top-up.</p>
<pre>curl -X POST https://manteclaw-x402-registry.fly.dev/v1/tenants/your-namespace/records \
  -H 'X-Tenant-Key: mcr_live_...' -H 'Content-Type: application/json' \
  -H 'Idempotency-Key: &lt;unique-per-write&gt;' \
  -d '{"fingerprint":"&lt;payment-fingerprint&gt;",
       "settlement_hash":"0x...",
       "call_id":"&lt;uuid from receipt&gt;",
       "ts":"2026-12-22T00:00:00Z",
       "network":"eip155:8453",
       "resource":"/your/endpoint",
       "receipt":"&lt;base64 X-MANTECLAW-RECEIPT-style header value&gt;",
       "payer":"0x..."}'</pre>
</section>

<section class="card">
<h2>4. Read back</h2>
<table>
<tr><th>Endpoint</th><th>What it does</th></tr>
<tr><td><code>GET /v1/tenants/{ns}/records?key=</code></td><td>Full record by fingerprint, call_id or settlement hash. Add <code>&amp;payer=</code> to require a payer match before the receipt is returned — use this for payer-bound retrieval so a call_id alone never releases a receipt.</td></tr>
<tr><td><code>GET /v1/tenants/{ns}/used?fingerprint=</code></td><td>Replay check: has this payment already settled?</td></tr>
<tr><td><code>POST /v1/tenants/{ns}/attempts</code></td><td>Note a first presentation <code>{fingerprint}</code> for exercised counts.</td></tr>
<tr><td><code>GET /v1/tenants/{ns}/counts</code></td><td>Exercised / settled / receipts-issued per window (24h, 7d, 30d, all time).</td></tr>
<tr><td><code>GET /v1/tenants/{ns}/status?call_id=</code></td><td>Minimal settlement status (no receipt, no payer).</td></tr>
</table>
<pre>curl 'https://manteclaw-x402-registry.fly.dev/v1/tenants/your-namespace/used?fingerprint=...' \
  -H 'X-Tenant-Key: mcr_live_...'</pre>
</section>

<section class="card">
<h2>5. Register your signing key &amp; verify your receipts</h2>
<p>Your receipts are signed with <em>your</em> Ed25519 key, not ours. Register the public half once and anyone can verify your receipts against your namespace — no API key needed for the verdict, so your customers can check a receipt you issued them.</p>
<pre>curl -X POST https://manteclaw-x402-registry.fly.dev/v1/tenants/your-namespace/keys \
  -H 'X-Tenant-Key: mcr_live_...' -H 'Content-Type: application/json' \
  -d '{"key_id":"your-key-1","public_key":"&lt;base64 raw 32-byte Ed25519 public key&gt;"}'
# list (public):  GET    /public/tenants/your-namespace/keys
# revoke:         DELETE /v1/tenants/your-namespace/keys?key_id=your-key-1  (tenant key)
# up to 5 key_ids per namespace, for rotation; re-registering a key_id replaces it</pre>
<pre>curl -X POST https://manteclaw-x402-registry.fly.dev/public/tenants/your-namespace/verify \
  -H 'Content-Type: application/json' \
  -d '{"receipt":"&lt;base64 receipt header value, or the receipt JSON object&gt;"}'
# -&gt; {"valid":true,"namespace":"your-namespace","key_id":"your-key-1",
#     "stored_in_registry":true, ...}</pre>
<p class="mut">Canonical signed form: version-2 receipts sign the JSON in field order; earlier versions sign recursively key-sorted JSON; the <code>signature</code> field is excluded either way. A valid verdict proves the receipt was issued by your registered key and is unaltered, and (when <code>stored_in_registry</code> is true) that your namespace recorded that <code>call_id</code> — check <code>settlement_hash</code> on-chain for the payment itself. Manteclaw's own receipts verify in your browser on the <a href="/receipts/lookup">receipt lookup page</a>; hosted verdicts for those are paid <code>GET /receipts/verify</code> ($0.01) on any Manteclaw rail.</p>
</section>

<section class="card">
<h2>6. Top up allowance (x402, pay per 1,000 records)</h2>
<p class="mut">When your allowance runs out, writes return <code>402</code> with payment terms. Top up any time: POST the topup endpoint with your tenant key and no payment to get the 402 challenge, then retry with a <code>PAYMENT-SIGNATURE</code> header (x402 exact scheme, Base USDC, $1.00). Settlement credits <strong>+1,000 records</strong> exactly once — replaying the same payment is refused. Current allowance is in every <code>counts</code> response.</p>
<pre>curl -X POST https://manteclaw-x402-registry.fly.dev/v1/tenants/your-namespace/topup \
  -H 'X-Tenant-Key: mcr_live_...'
# -> 402 {accepts:[{scheme:"exact",network:"eip155:8453",asset:USDC,amount:"1000000",payTo:...}]}
# sign the EIP-3009 authorization with accepts[0].extra.topupNonce as its nonce
# (server-issued, bound to your tenant, single-use, 10-min expiry; a
# client-chosen random nonce is refused), retry with PAYMENT-SIGNATURE</pre>
</section>

<section class="card">
<h2>Weekly dataset drop (x402, Base)</h2>
<p class="mut">Synthetic agent endpoint pricing/conversion benchmarks, 1,800 modeled rows per weekly drop (same schema, fresh documented seed; synthetic disclosed, not real endpoints or revenue). <strong>$4.00 USDC per drop</strong> or a <strong>$12.00 4-week pass</strong> (28 days from settlement, <strong>no auto-renewal</strong>), paid via x402 exact scheme on Base. Entitlement is a signed receipt plus a payer-bound settlement record in this registry. Delivery is a single-use 15-minute download URL for a ZIP (CSV+JSON+README watermarked with your call_id); max 5 completed downloads per payer per drop; re-downloads prove the payer wallet with a free <code>personal_sign</code> challenge. Free 25-row sample per drop.</p>
<pre>curl https://manteclaw-x402-registry.fly.dev/datasets/weekly
curl https://manteclaw-x402-registry.fly.dev/datasets/weekly/2026-W52
# -&gt; 402 {accepts:[{scheme:"exact",network:"eip155:8453",asset:USDC,amount:"4000000",payTo:...}], offers:{pass_4w_usdc:"12.00",...}}
# sign with any x402 client, retry with PAYMENT-SIGNATURE header
curl https://manteclaw-x402-registry.fly.dev/datasets/weekly/2026-W52/sample -o sample.zip
# Next drop 2026-W53 (full drop Mon Dec 28, 2026): free 25-row preview sample now, no charge
curl https://manteclaw-x402-registry.fly.dev/datasets/weekly/2026-W53/sample -o w53-preview-sample.zip</pre>
</section>

<section class="card">
<h2>7. Client snippets (Python / JavaScript)</h2>
<p>Copy-paste clients, no dependencies (Python stdlib / JS <code>fetch</code>). Also on GitHub:
<a href="https://github.com/manteclaw/x402-receipt-registry-client">github.com/manteclaw/x402-receipt-registry-client</a>
with runnable examples. Keep your API key server-side.</p>
<h3>Python</h3>
<pre>&quot;&quot;&quot;Manteclaw Receipt Registry client — stdlib only. Docs: https://manteclaw-x402-registry.fly.dev/docs&quot;&quot;&quot;
import json, urllib.request, urllib.parse, urllib.error
BASE = &quot;https://manteclaw-x402-registry.fly.dev&quot;

def _call(method, path, key=None, body=None, headers=None):
    h = {&quot;Content-Type&quot;: &quot;application/json&quot;, **({&quot;X-Tenant-Key&quot;: key} if key else {}), **(headers or {})}
    req = urllib.request.Request(BASE + path, method=method, headers=h,
        data=json.dumps(body).encode() if body is not None else None)
    try:
        with urllib.request.urlopen(req) as r: return r.status, json.loads(r.read() or b&quot;{}&quot;)
    except urllib.error.HTTPError as e: return e.code, json.loads(e.read() or b&quot;{}&quot;)

class Registry:
    def __init__(self, namespace, api_key): self.ns, self.key = namespace, api_key
    @staticmethod
    def signup(namespace):  # -&gt; (status, {..., &quot;api_key&quot;: shown once}); 100 free records
        return _call(&quot;POST&quot;, &quot;/v1/signup&quot;, body={&quot;namespace&quot;: namespace})
    def _t(self, method, sub, body=None, headers=None):
        return _call(method, f&quot;/v1/tenants/{self.ns}{sub}&quot;, self.key, body, headers)
    def record(self, idempotency_key=None, **rec):  # fingerprint, settlement_hash, call_id, ts, network, resource, receipt, payer
        h = {&quot;Idempotency-Key&quot;: idempotency_key} if idempotency_key else None
        return self._t(&quot;POST&quot;, &quot;/records&quot;, rec, h)
    def siwe_nonce(self, address, purpose=&quot;bind&quot;):  # -&gt; {message, nonce}; sign message (EIP-191 personal_sign)
        return _call(&quot;POST&quot;, &quot;/v1/siwe/nonce&quot;, body={&quot;namespace&quot;: self.ns, &quot;address&quot;: address, &quot;purpose&quot;: purpose})
    def siwe_verify(self, address, message, signature):  # bind needs the tenant key (sent); signin -&gt; session, rotate -&gt; new key
        return _call(&quot;POST&quot;, &quot;/v1/siwe/verify&quot;, self.key, {&quot;namespace&quot;: self.ns, &quot;address&quot;: address, &quot;message&quot;: message, &quot;signature&quot;: signature})
    def get(self, key, payer=None):  # key = fingerprint | call_id | settlement_hash
        q = urllib.parse.urlencode({&quot;key&quot;: key, **({&quot;payer&quot;: payer} if payer else {})})
        return self._t(&quot;GET&quot;, f&quot;/records?{q}&quot;)
    def used(self, fingerprint): return self._t(&quot;GET&quot;, f&quot;/used?fingerprint={urllib.parse.quote(fingerprint)}&quot;)
    def attempt(self, fingerprint): return self._t(&quot;POST&quot;, &quot;/attempts&quot;, {&quot;fingerprint&quot;: fingerprint})
    def counts(self): return self._t(&quot;GET&quot;, &quot;/counts&quot;)
    def status(self, call_id): return self._t(&quot;GET&quot;, f&quot;/status?call_id={urllib.parse.quote(call_id)}&quot;)
    def register_key(self, key_id, public_key_b64):  # raw 32-byte Ed25519 public key, base64
        return self._t(&quot;POST&quot;, &quot;/keys&quot;, {&quot;key_id&quot;: key_id, &quot;public_key&quot;: public_key_b64})
    def verify(self, receipt):  # public, no API key: receipt = base64 header value or JSON object
        return _call(&quot;POST&quot;, f&quot;/public/tenants/{self.ns}/verify&quot;, body={&quot;receipt&quot;: receipt})
    def topup(self, payment_signature=None):  # no arg -&gt; 402 challenge; retry signed -&gt; +1,000 records ($1 USDC, Base)
        return self._t(&quot;POST&quot;, &quot;/topup&quot;, headers={&quot;PAYMENT-SIGNATURE&quot;: payment_signature} if payment_signature else None)</pre>
<h3>JavaScript</h3>
<pre>// Manteclaw Receipt Registry client — fetch only (Node 18+ / browsers; keep the key server-side).
// Docs: https://manteclaw-x402-registry.fly.dev/docs
const BASE = &quot;https://manteclaw-x402-registry.fly.dev&quot;;
async function call(method, path, key, body, headers = {}) {
  const r = await fetch(BASE + path, { method,
    headers: { &quot;Content-Type&quot;: &quot;application/json&quot;, ...(key &amp;&amp; { &quot;X-Tenant-Key&quot;: key }), ...headers },
    body: body === undefined ? undefined : JSON.stringify(body) });
  return { status: r.status, body: await r.json().catch(() =&gt; ({})) };
}
export class Registry {
  constructor(namespace, apiKey) { this.ns = namespace; this.key = apiKey; }
  static signup(namespace) { return call(&quot;POST&quot;, &quot;/v1/signup&quot;, null, { namespace }); } // api_key shown once; 100 free
  t(method, sub, body, headers) { return call(method, `/v1/tenants/${this.ns}${sub}`, this.key, body, headers); }
  record(rec, idempotencyKey) { return this.t(&quot;POST&quot;, &quot;/records&quot;, rec,
    idempotencyKey ? { &quot;Idempotency-Key&quot;: idempotencyKey } : {}); } // {fingerprint,settlement_hash,call_id,ts,network,resource,receipt,payer}
  siweNonce(address, purpose = &quot;bind&quot;) { return call(&quot;POST&quot;, &quot;/v1/siwe/nonce&quot;, null,
    { namespace: this.ns, address, purpose }); } // sign returned message (EIP-191 personal_sign)
  siweVerify(address, message, signature) { return call(&quot;POST&quot;, &quot;/v1/siwe/verify&quot;, this.key,
    { namespace: this.ns, address, message, signature }); } // bind unlocks free 100; signin -&gt; session; rotate -&gt; new key
  get(key, payer) { const q = new URLSearchParams({ key, ...(payer &amp;&amp; { payer }) }); return this.t(&quot;GET&quot;, `/records?${q}`); }
  used(fingerprint) { return this.t(&quot;GET&quot;, `/used?fingerprint=${encodeURIComponent(fingerprint)}`); }
  attempt(fingerprint) { return this.t(&quot;POST&quot;, &quot;/attempts&quot;, { fingerprint }); }
  counts() { return this.t(&quot;GET&quot;, &quot;/counts&quot;); }
  status(callId) { return this.t(&quot;GET&quot;, `/status?call_id=${encodeURIComponent(callId)}`); }
  registerKey(keyId, publicKeyB64) { return this.t(&quot;POST&quot;, &quot;/keys&quot;, { key_id: keyId, public_key: publicKeyB64 }); }
  verify(receipt) { return call(&quot;POST&quot;, `/public/tenants/${this.ns}/verify`, null, { receipt }); } // public, no key
  topup(paymentSignature) { return this.t(&quot;POST&quot;, &quot;/topup&quot;, undefined,
    paymentSignature ? { &quot;PAYMENT-SIGNATURE&quot;: paymentSignature } : {}); } // no arg -&gt; 402; signed -&gt; +1,000 ($1 USDC Base)
}</pre>
</section>

<section class="card">
<h2>8. Seller badge — “receipts verified by Manteclaw registry”</h2>
<p>Show buyers your receipts are verifiable. Paste this on your site or catalog (replace <code>your-namespace</code>):</p>
<pre>&lt;a href="https://manteclaw-x402-registry.fly.dev/verify/your-namespace"&gt;
  &lt;img src="https://manteclaw-x402-registry.fly.dev/badge/your-namespace.svg"
       alt="Receipts verified by Manteclaw registry — your-namespace"&gt;
&lt;/a&gt;</pre>
<p class="mut">Markdown: <code>[![Receipts verified by Manteclaw registry](https://manteclaw-x402-registry.fly.dev/badge/your-namespace.svg)](https://manteclaw-x402-registry.fly.dev/verify/your-namespace)</code></p>
<p class="mut"><strong>How it works:</strong> the badge is a dynamic SVG served live from this registry, bound to your namespace — it renders your real stored-record count from the registry database (5-minute cache), or “not found” / “disabled” if the namespace does not exist or is disabled. Clicking it lands on <code>/verify/your-namespace</code> here, which shows the same namespace live (records stored, registered receipt keys, wallet-bound) and lets anyone paste one of your receipts for a verdict against your registered Ed25519 key (<code>POST /public/tenants/your-namespace/verify</code>). A static generic fallback exists at <code>/badge.svg</code> for surfaces that cannot hotlink a dynamic image — it proves nothing by itself.</p>
<p class="mut"><strong>Abuse, honestly:</strong> anyone can paste or copy a badge image, so a copied/static badge proves nothing. The proof is that the <code>&lt;img&gt;</code> loads from <code>manteclaw-x402-registry.fly.dev/badge/{namespace}.svg</code> and the click lands on this domain naming the namespace the seller claims — copying another seller's badge points at <em>their</em> namespace, which the verify page names in plain text. Record count is records you wrote through; it does not by itself prove each settled on-chain — that chain is receipt signature + <code>stored_in_registry</code> + <code>settlement_hash</code> on-chain. Register your signing key (section 5) or the verify page will say receipts cannot be publicly verified yet.</p>
<p class="mut">Also public: the <a href="/payers">x402 payer leaderboard</a> and <a href="/proof">paid-call proof wall</a> for the Manteclaw service itself — prober excluded/labelled, identified buyers stated honestly — plus the <a href="/a2a-proof">A2A x402 handshake proof</a> (own-wallet tests, not earnings) and the rails' <a href="https://manteclaw-x402.fly.dev/skill.md">free daily sample</a> (one call per wallet per UTC day).</p>
</section>

<section class="card" id="status-widget">
<h2>9. Status widget — embed live uptime + finality stats</h2>
<p>Show live registry health on your site or catalog. The widget renders honest live numbers from this registry: services operational (five x402 rails + this registry, same 60-second-cached health probes as <a href="/uptime">/uptime</a>), total records stored, chain-checked finality counts (finalized / observed / unknown / reorged), and registry process uptime. No historical uptime percentage is claimed — none is persisted; “uptime” is the current registry process, and a restart resets it. Finalized counts only records with chain evidence (see <code>GET /public/status</code>); unchecked pre-feature records count as unknown, never as finalized.</p>
<p><strong>HTML card (iframe, auto-refreshes every 60s; <code>?theme=light</code> also available):</strong></p>
<pre>&lt;iframe src="https://manteclaw-x402-registry.fly.dev/status-widget"
        width="440" height="230" style="border:0"
        title="Manteclaw x402 registry status" loading="lazy"&gt;&lt;/iframe&gt;</pre>
<p><strong>SVG image (catalogs, README, anywhere an <code>&lt;img&gt;</code> fits):</strong></p>
<pre>&lt;a href="https://manteclaw-x402-registry.fly.dev/uptime"&gt;
  &lt;img src="https://manteclaw-x402-registry.fly.dev/status-widget.svg"
       alt="Manteclaw x402 registry status — live uptime and finality stats"&gt;
&lt;/a&gt;</pre>
<p class="mut">Markdown: <code>[![Manteclaw x402 registry status](https://manteclaw-x402-registry.fly.dev/status-widget.svg)](https://manteclaw-x402-registry.fly.dev/uptime)</code></p>
<p class="mut"><strong>Honesty, as with the badge:</strong> a copied/static widget image proves nothing — trust it only when the iframe/image loads live from <code>manteclaw-x402-registry.fly.dev</code> and the click lands on <a href="/uptime">/uptime</a> here. Machine-readable twin: <code>GET /status-widget?format=json</code>. Live preview:</p>
<iframe src="/status-widget" width="440" height="230" style="border:0;max-width:100%" title="Manteclaw x402 registry status" loading="lazy"></iframe>
</section>

<section class="card">
<h2>Beta limits &amp; abuse controls</h2>
<ul>
<li>Free beta: <strong>100 records</strong> per bound wallet (one namespace; unlocks on SIWE wallet bind — unbound namespaces start at 0, extra namespaces on a claimed wallet start at 0 free), then <strong>$1.00 USDC per 1,000 records</strong> via x402 top-up (below).</li>
<li>Rate limits (sliding window; every limited response is <code>429</code> with <code>Retry-After</code> seconds + <code>X-RateLimit-Limit/Remaining/Reset</code> headers, and successful tenant/public responses carry the same <code>X-RateLimit-*</code> headers so agents can pace themselves): tenant reads 120/min per namespace, tenant writes 60/min per namespace, top-up 60/min per namespace (separate bucket — a 402 challenge + signed retry never eats your write budget), public routes 120/min per IP, SIWE nonce/verify 60/hour per IP, signups 3/day per IP. Back off for <code>Retry-After</code> and retry; writes are idempotent (above), so retrying is safe.</li>
<li>Payload caps: 64 KB per request, receipt field 16 KB.</li>
<li>Keys are hashed at rest (SHA-256) and shown once. Treat yours like a password; never put it in client-side code.</li>
<li>Namespaces that abuse the service (spam records, probing other tenants) get disabled.</li>
<li>No uptime guarantee in beta. Keep your local registry as the fast path and treat this as the shared store, exactly as our rails do: if the registry is unreachable, fall back locally — on-chain single-use payments still refuse a second settlement.</li>
</ul>
<p class="mut">Questions: manteclaw@proton.me</p>
</section>
</main>
<script>
"use strict";
document.getElementById("signupBtn").onclick=async()=>{
  const out=document.getElementById("signupOut");
  const ns=document.getElementById("ns").value.trim();
  if(!ns){out.textContent="Enter a namespace.";return;}
  out.textContent="Creating…";
  try{
    const r=await fetch("/v1/signup",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({namespace:ns})});
    const d=await r.json();
    if(!r.ok){out.innerHTML='<span class="err">'+(d.error||r.status)+"</span>";return;}
    out.innerHTML='<span class="ok">Namespace created.</span>\nnamespace: '+d.namespace
      +"\napi_key (shown once, save it now): "+d.api_key
      +"\npricing: "+d.pricing+"\nfree: "+d.free_unlock
      +"\n\nNext: bind a wallet on /signup (Step 3) to unlock the free 100, then POST /v1/tenants/"+d.namespace+"/records with header X-Tenant-Key.";
  }catch(e){out.textContent="Error: "+e.message;}
};
</script>
</body>
</html>
"""

_KECCAK_RC = [0x0000000000000001,0x0000000000008082,0x800000000000808A,
0x8000000080008000,0x000000000000808B,0x0000000080000001,0x8000000080008081,
0x8000000000008009,0x000000000000008A,0x0000000000000088,0x0000000080008009,
0x000000008000000A,0x000000008000808B,0x800000000000008B,0x8000000000008089,
0x8000000000008003,0x8000000000008002,0x8000000000000080,0x000000000000800A,
0x800000008000000A,0x8000000080008081,0x8000000000008080,0x0000000080000001,
0x8000000080008008]
_KECCAK_R = [[0,36,3,41,18],[1,44,10,45,2],[62,6,43,15,61],
[28,55,25,21,56],[27,20,39,8,14]]
_MASK64 = (1 << 64) - 1

def _rol(x, n):
    return ((x << n) | (x >> (64 - n))) & _MASK64 if n else x

def keccak256(data):
    rate = 136
    padded = bytearray(data)
    padded.append(0x01)
    while len(padded) % rate != rate - 1:
        padded.append(0)
    padded.append(0x80)
    st = [[0]*5 for _ in range(5)]
    for off in range(0, len(padded), rate):
        blk = padded[off:off+rate]
        for i in range(rate // 8):
            st[i % 5][i // 5] ^= int.from_bytes(
                blk[i*8:(i+1)*8], "little")
        for rnd in range(24):
            c = [st[x][0]^st[x][1]^st[x][2]^st[x][3]^st[x][4]
                 for x in range(5)]
            d = [c[(x-1) % 5] ^ _rol(c[(x+1) % 5], 1)
                 for x in range(5)]
            for x in range(5):
                for y in range(5):
                    st[x][y] ^= d[x]
            b = [[0]*5 for _ in range(5)]
            for x in range(5):
                for y in range(5):
                    b[y][(2*x+3*y) % 5] = _rol(st[x][y],
                                               _KECCAK_R[x][y])
            for x in range(5):
                for y in range(5):
                    st[x][y] = (b[x][y] ^ ((~b[(x+1) % 5][y])
                                & b[(x+2) % 5][y])) & _MASK64
            st[0][0] ^= _KECCAK_RC[rnd]
    out = b""
    for i in range(4):
        out += st[i % 5][i // 5].to_bytes(8, "little")
    return out[:32]

_P = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEFFFFFC2F
_N = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141
_G = (0x79BE667EF9DCBBAC55A06295CE870B07029BFCDB2DCE28D959F2815B16F81798,
      0x483ADA7726A3C4655DA4FBFC0E1108A8FD17B448A68554199C47D08FFB10D4B8)

def _pt_add(a, b):
    if a is None:
        return b
    if b is None:
        return a
    if a[0] == b[0] and (a[1] + b[1]) % _P == 0:
        return None
    if a == b:
        m = 3 * a[0] * a[0] * pow(2 * a[1], -1, _P) % _P
    else:
        m = (b[1] - a[1]) * pow(b[0] - a[0], -1, _P) % _P
    x = (m * m - a[0] - b[0]) % _P
    return (x, (m * (a[0] - x) - a[1]) % _P)

def _pt_mul(k, pt):
    r = None
    while k:
        if k & 1:
            r = _pt_add(r, pt)
        pt = _pt_add(pt, pt)
        k >>= 1
    return r

def recover_address(message, signature_hex):
    """EIP-191 personal_sign recovery; None on any defect."""
    try:
        sig = bytes.fromhex(str(signature_hex).removeprefix("0x"))
        if len(sig) != 65:
            return None
        r = int.from_bytes(sig[:32], "big")
        s_ = int.from_bytes(sig[32:64], "big")
        v = sig[64]
        if v in (0, 1):
            v += 27
        if v not in (27, 28) or not (0 < r < _N) \
                or not (0 < s_ < _N):
            return None
        mb = message.encode()
        digest = keccak256(
            b"\x19Ethereum Signed Message:\n"
            + str(len(mb)).encode() + mb)
        z = int.from_bytes(digest, "big")
        alpha = (pow(r, 3, _P) + 7) % _P
        beta = pow(alpha, (_P + 1) // 4, _P)
        if beta * beta % _P != alpha:
            return None
        y = beta if (beta & 1) == (v - 27) else _P - beta
        q = _pt_mul(pow(r, -1, _N),
                    _pt_add(_pt_mul(s_, (r, y)),
                            _pt_mul(_N - (z % _N), _G)))
        if q is None:
            return None
        pub = q[0].to_bytes(32, "big") + q[1].to_bytes(32, "big")
        return "0x" + keccak256(pub)[-20:].hex()
    except Exception:
        return None

SIWE_DOMAIN = "manteclaw-x402-registry.fly.dev"
SERVICE_VERSION = "2026-12-29.1"
STARTED_EPOCH = time.time()

def siwe_message(namespace, address, purpose, nonce, issued,
                 expires):
    stmt = {
        "bind": "Bind this wallet to registry namespace "
                f"'{namespace}' for sign-in and API-key recovery.",
        "signin": "Sign in to registry namespace "
                  f"'{namespace}'.",
        "rotate": "Rotate the API key for registry namespace "
                  f"'{namespace}'. The old key stops working.",
    }[purpose]
    return (
        f"{SIWE_DOMAIN} wants you to sign in with your "
        f"Ethereum account:\n{address}\n\n{stmt}\n\n"
        f"URI: https://{SIWE_DOMAIN}/signup\n"
        f"Version: 1\nChain ID: 8453\nNonce: {nonce}\n"
        f"Issued At: {issued}\nExpiration Time: {expires}")

SIGNUP_PAGE = '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>Manteclaw Receipt Registry — Interactive Signup</title>\n<meta name="description" content="Interactive signup for the hosted Manteclaw x402 receipt registry: namespace, API key, wallet sign-in, test records, allowance and x402 top-up.">\n<style>\n:root{color-scheme:dark;--bg:#0d1117;--card:#161b22;--line:#30363d;--tx:#e6edf3;--mut:#8b949e;--acc:#3fb950;--bad:#f85149;--link:#58a6ff;--warn:#d29922}\n*{box-sizing:border-box}body{margin:0;background:var(--bg);color:var(--tx);font:16px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}\nmain{max-width:880px;margin:0 auto;padding:32px 18px 64px}h1{font-size:28px;margin:0 0 6px}h2{font-size:19px;margin:0 0 10px}\n.sub{color:var(--mut);margin:0 0 24px}.card{background:var(--card);border:1px solid var(--line);border-radius:12px;padding:20px;margin:0 0 18px}\ninput,textarea{width:100%;background:#0d1117;color:var(--tx);border:1px solid var(--line);border-radius:8px;padding:10px;font:14px ui-monospace,Menlo,Consolas,monospace;margin:4px 0}\ntextarea{min-height:74px}button{background:var(--acc);color:#04150a;border:0;border-radius:8px;padding:10px 16px;font-weight:600;cursor:pointer;margin:8px 8px 0 0}\nbutton.secondary{background:#21262d;color:var(--tx);border:1px solid var(--line)}\na{color:var(--link)}code{font:13px ui-monospace,Menlo,Consolas,monospace;background:#0d1117;padding:1px 5px;border-radius:4px;word-break:break-all}\n.out{margin-top:12px;white-space:pre-wrap;word-break:break-word;font:13px ui-monospace,Menlo,Consolas,monospace}\n.ok{color:var(--acc);font-weight:700}.err{color:var(--bad);font-weight:700}.warn{color:var(--warn);font-weight:700}.mut{color:var(--mut);font-size:14px}\n.meter{height:14px;background:#0d1117;border:1px solid var(--line);border-radius:7px;overflow:hidden;margin:8px 0}.meter>div{height:100%;background:var(--acc);width:0%}\n.step{display:inline-block;background:#21262d;border:1px solid var(--line);border-radius:999px;padding:1px 10px;font-size:13px;color:var(--mut);margin-bottom:8px}\n</style></head><body><main>\n<h1>Receipt Registry — Interactive Signup</h1>\n<p class="sub">Hosted settlement registry for x402 services, by Manteclaw (1,100+ endpoints across Base, Solana, XRPL, Cardano and Polygon). Everything here runs against the live registry. Your API key stays in this browser tab — sent only as the <code>X-Tenant-Key</code> header to this domain, never in a URL; only its SHA-256 hash is stored server-side. <a href="/docs">API docs</a> · <a href="/receipts/lookup">Receipt lookup</a> · <a href="/demo">See the demo tenant first</a></p>\n\n<section class="card"><span class="step">Signup → first write</span>\n<h2>Checklist: namespace to verified test record</h2>\n<ol class="mut" style="margin:0;padding-left:20px">\n<li id="ck1" data-label="Create your namespace + save the API key (Step 1)">☐ Create your namespace + save the API key (Step 1 below) — free, no email, no card.</li>\n<li id="ck2" data-label="Bind a wallet to unlock 100 free records (Step 3)">☐ Bind a wallet (Step 3) — unlocks <strong>100 free records</strong> (one free claim per wallet).</li>\n<li id="ck3" data-label="Write a test record (Step 2 console)">☐ Write a test record (Step 2 console) — uses 1 of your free records.</li>\n<li id="ck4" data-label="Verify: read it back + replay check (Step 2)">☐ Verify: read it back + replay check (Step 2) — then wire your service via the <a href="/docs">API docs</a>.</li>\n</ol>\n<p class="warn" id="ckNext">Next: Create your namespace + save the API key (Step 1). Order matters: bind the wallet before the test write — an unbound namespace has 0 allowance, so a test write before Step 3 is refused.</p>\n<p class="mut">Not sure yet? <a href="/demo">Open the demo tenant</a> — example records and a verifiable example receipt, no signup needed.</p></section>\n\n<section class="card"><span class="step">Step 1 · Namespace + API key</span>\n<h2>Create your namespace</h2>\n<p class="mut">3–32 chars, lowercase letters, digits, hyphens. Availability checks as you type. <strong>Pricing:</strong> <strong>100 records free</strong> once you bind a wallet (Step 3; one free claim per wallet — extra namespaces on a wallet that already claimed start at 0 free), then <strong>$1.00 USDC per 1,000 records</strong> via x402 top-up (Step 4). Creating a namespace is free; unbound namespaces start with 0 records until wallet bind or top-up.</p>\n<input id="ns" placeholder="your-namespace" autocomplete="off" spellcheck="false">\n<div class="out" id="availOut"></div>\n<button id="signupBtn">Create namespace + API key</button>\n<div class="out" id="signupOut"></div>\n<div id="keyBox" style="display:none">\n<p class="warn">API key — shown once. Save it now; only its hash is stored.</p>\n<input id="apiKey" readonly>\n<button id="copyKey" class="secondary">Copy key</button>\n<button id="downloadKey" class="secondary">Download .txt</button></div></section>\n\n<section class="card"><span class="step">Step 2 · Console</span>\n<h2>Allowance, test write, read, replay check</h2>\n<p class="mut">Already have a namespace? Paste it and your key here. The key lives only in this tab\'s memory.</p>\n<input id="cNs" placeholder="namespace" autocomplete="off" spellcheck="false">\n<input id="cKey" type="password" placeholder="mcr_live_… (API key)" autocomplete="off">\n<button id="countsBtn">Load allowance + counts</button>\n<div class="meter"><div id="meterFill"></div></div>\n<div class="out" id="countsOut"></div>\n<button id="testWriteBtn" class="secondary">Write test record</button>\n<button id="testReadBtn" class="secondary">Read it back</button>\n<button id="testUsedBtn" class="secondary">Replay check (used?)</button>\n<div class="out" id="testOut"></div></section>\n\n<section class="card"><span class="step">Step 3 · Wallet sign-in (SIWE)</span>\n<h2>Bind a wallet — sign in, recover, rotate</h2>\n<p class="mut">Bind an Ethereum wallet to your namespace (needs your API key above, once) — <strong>binding unlocks your 100 free records</strong> (one free claim per wallet; if this wallet already claimed free on another namespace, this namespace stays at 0 free and runs on top-ups). After that, Sign-In-With-Ethereum (EIP-4361, domain-bound, single-use nonce, 10-minute expiry) lets that wallet view allowance/counts, top up, and <strong>rotate/recover the API key</strong> if you lose it — recovery is only via the bound wallet. Signing is free; no transaction, no gas.</p>\n<button id="connectBtn">Connect wallet</button><span class="out" id="walletOut"></span><br>\n<button id="bindBtn" class="secondary">Bind wallet to namespace</button>\n<button id="signinBtn" class="secondary">Sign in with wallet</button>\n<button id="rotateBtn" class="secondary">Rotate / recover API key</button>\n<div class="out" id="siweOut"></div></section>\n\n<section class="card"><span class="step">Step 4 · Top up</span>\n<h2>+$1.00 USDC → +1,000 records (x402, Base)</h2>\n<p class="mut">Pay from the connected browser wallet: sign an EIP-3009 <code>TransferWithAuthorization</code> for exactly <strong>1.00 USDC on Base</strong> to <code>0xea0aad6dfa33d6ea4aec842c24d2015e3a4b3175</code> (Manteclaw main wallet). The facilitator settles it — you pay no gas. Allowance credits +1,000 exactly once; replay is refused. Auth: API key above, or wallet sign-in (Step 3).</p>\n<button id="challengeBtn" class="secondary">1. Get payment terms (402)</button>\n<button id="payBtn">2. Sign + pay $1.00 USDC</button>\n<div class="out" id="payOut"></div>\n<p class="mut">No browser wallet? Any x402 client works: <code>POST /v1/tenants/{ns}/topup</code> with <code>X-Tenant-Key</code> returns the 402 terms; retry with <code>PAYMENT-SIGNATURE</code> — or paste one here:</p>\n<textarea id="pasteSig" placeholder="Paste PAYMENT-SIGNATURE header value (base64)"></textarea>\n<button id="pastePayBtn" class="secondary">Submit pasted payment</button></section>\n\n<section class="card"><h2>Limits &amp; safety</h2>\n<ul class="mut">\n<li>Free beta: 100 records per bound wallet (one namespace, unlocked on wallet bind; unbound = 0 free, extra namespaces on a claimed wallet = 0 free); top-ups $1.00 USDC per 1,000 records, credited exactly once per settlement.</li>\n<li>60 writes/min, 120 reads/min per namespace; signups limited per IP.</li>\n<li>Keys hashed at rest (SHA-256), shown once. Wallet sessions expire in 1 hour; SIWE nonces are single-use.</li>\n<li>Never put your API key in client-side code or a URL. This page keeps it in tab memory only.</li>\n<li>No uptime guarantee in beta — keep your local registry as the fast path, as our rails do.</li></ul>\n<p class="mut">Questions: manteclaw@proton.me</p></section>\n</main>\n<script>\n"use strict";\nconst $=id=>document.getElementById(id);\nconst esc=s=>String(s).replace(/</g,"&lt;");\nconst suggHtml=d=>(d&&d.suggestions&&d.suggestions.length)?" — try: "+d.suggestions.map(x=>\'<button type="button" class="secondary sugg" data-ns=\"\'+esc(x)+\'\">\'+esc(x)+"</button>").join(" "):"";\nconst bindSugg=el=>el.querySelectorAll(".sugg").forEach(b=>b.onclick=()=>{$("ns").value=b.dataset.ns;$("ns").dispatchEvent(new Event("input"));});\nlet sessionToken=null,walletAddr=null,lastChallenge=null,lastTest=null;\nconst nsVal=()=>($("cNs").value.trim()||$("ns").value.trim());\nconst keyVal=()=>($("cKey").value.trim()||$("apiKey").value.trim());\nfunction authHeaders(){const h={"Content-Type":"application/json"};const k=keyVal();if(k)h["X-Tenant-Key"]=k;else if(sessionToken)h["X-Tenant-Session"]=sessionToken;return h;}\nasync function jfetch(url,opts){const r=await fetch(url,opts);let d=null;try{d=await r.json();}catch(e){}return{r,d};}\nconst ckDone={};function markCheck(n){ckDone[n]=true;const el=$("ck"+n);if(el){el.innerHTML="✓ "+el.dataset.label;el.className="ok";}const nxt=[1,2,3,4].find(i=>!ckDone[i]);const nx=$("ckNext");if(nx)nx.textContent=nxt?("Next: "+$("ck"+nxt).dataset.label+(nxt===2?" — bind before the test write; unbound namespaces have 0 allowance.":"")):"All four done — your namespace is live. Wire your service via the API docs; top up in Step 4 when you need more than the free 100.";}\nlet availTimer=null;\n$("ns").addEventListener("input",()=>{clearTimeout(availTimer);const ns=$("ns").value.trim();const out=$("availOut");\n if(!ns){out.textContent="";return;}\n availTimer=setTimeout(async()=>{try{const{r,d}=await jfetch("/v1/namespaces/"+encodeURIComponent(ns)+"/availability");\n  out.innerHTML=d&&d.available?\'<span class="ok">Available</span>\':\'<span class="err">Not available</span> \'+esc((d&&d.reason)||r.status)+suggHtml(d);bindSugg(out);\n }catch(e){out.textContent="Check failed: "+e.message;}},350);});\n$("signupBtn").onclick=async()=>{const out=$("signupOut");const ns=$("ns").value.trim();\n if(!ns){out.textContent="Enter a namespace.";return;}out.textContent="Creating…";\n try{const{r,d}=await jfetch("/v1/signup",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({namespace:ns})});\n  if(!r.ok){out.innerHTML=\'<span class="err">\'+esc((d&&d.error)||r.status)+"</span>"+suggHtml(d);bindSugg(out);return;}\n  $("apiKey").value=d.api_key;$("keyBox").style.display="block";$("cNs").value=d.namespace;$("cKey").value=d.api_key;\n  out.innerHTML=\'<span class="ok">Namespace created:</span> \'+esc(d.namespace)+"\\nPricing: "+esc(d.pricing)+"\\n"+esc(d.free_unlock)+"\\nConsole below is pre-filled — bind a wallet in Step 3 to unlock the free 100.";markCheck(1);loadCounts();\n }catch(e){out.textContent="Error: "+e.message;}};\n$("copyKey").onclick=async()=>{try{await navigator.clipboard.writeText($("apiKey").value);$("copyKey").textContent="Copied ✓";}catch(e){$("apiKey").select();document.execCommand("copy");}};\n$("downloadKey").onclick=()=>{const blob=new Blob(["namespace: "+nsVal()+"\\napi_key: "+$("apiKey").value+"\\nregistry: https://manteclaw-x402-registry.fly.dev\\n"],{type:"text/plain"});\n const a=document.createElement("a");a.href=URL.createObjectURL(blob);a.download="manteclaw-registry-"+nsVal()+".txt";a.click();URL.revokeObjectURL(a.href);};\nasync function loadCounts(){const out=$("countsOut");const ns=nsVal();\n if(!ns){out.textContent="Enter a namespace first.";return;}out.textContent="Loading…";\n try{const{r,d}=await jfetch("/v1/tenants/"+encodeURIComponent(ns)+"/counts",{headers:authHeaders()});\n  if(!r.ok){out.innerHTML=\'<span class="err">\'+esc((d&&d.error)||r.status)+"</span> — check namespace/key, or sign in with wallet (Step 3).";return;}\n  const a=d.allowance,pct=a.allowance_records?Math.min(100,100*a.records_used/a.allowance_records):0;\n  $("meterFill").style.width=pct+"%";markCheck(1);if(a.free_beta_records>0)markCheck(2);const ob=a.onboarding;if(ob){if(ob.steps.wallet_bound)markCheck(2);if(ob.steps.first_record_written)markCheck(3);const nx=$("ckNext");if(nx)nx.textContent="Next: "+ob.next_step.prompt;}\n  out.textContent="allowance: "+a.records_used+" used / "+a.allowance_records+" total ("+a.records_remaining+" remaining; free "+a.free_beta_records+" + paid "+a.paid_records+")"\n   +(ob?"\\nnext step: "+ob.next_step.prompt:"")+"\\nsettled all-time: "+d.windows.all_time.settled+" · 24h: "+d.windows.last_24h.settled+" · exercised all-time: "+d.windows.all_time.exercised;\n }catch(e){out.textContent="Error: "+e.message;}}\n$("countsBtn").onclick=loadCounts;\nfunction needKey(out){if(!keyVal()){out.innerHTML=\'<span class="err">API key required for record write/read</span> — wallet sessions cover counts/top-up/rotate only.\';return true;}return false;}\n$("testWriteBtn").onclick=async()=>{const out=$("testOut");if(needKey(out))return;\n const fp="test-"+crypto.randomUUID(),cid=crypto.randomUUID();lastTest={fingerprint:fp,call_id:cid};\n out.textContent="Writing test record…";\n try{const{r,d}=await jfetch("/v1/tenants/"+encodeURIComponent(nsVal())+"/records",{method:"POST",headers:authHeaders(),\n  body:JSON.stringify({fingerprint:fp,call_id:cid,settlement_hash:"0x"+"00".repeat(32),ts:new Date().toISOString().replace(/\\.\\d+Z$/,"Z"),network:"eip155:8453",resource:"/signup/test",payer:walletAddr||"0x0000000000000000000000000000000000000000",receipt:""})});\n  out.textContent="POST records -> HTTP "+r.status+" "+JSON.stringify(d)+"\\nfingerprint: "+fp+"\\ncall_id: "+cid;if(r.ok){markCheck(3);loadCounts();}\n }catch(e){out.textContent="Error: "+e.message;}};\n$("testReadBtn").onclick=async()=>{const out=$("testOut");if(needKey(out))return;\n if(!lastTest){out.textContent="Write a test record first.";return;}\n try{const{r,d}=await jfetch("/v1/tenants/"+encodeURIComponent(nsVal())+"/records?key="+encodeURIComponent(lastTest.call_id),{headers:authHeaders()});\n  out.textContent="GET records?key=call_id -> HTTP "+r.status+"\\n"+JSON.stringify(d,null,2);if(r.ok)markCheck(4);\n }catch(e){out.textContent="Error: "+e.message;}};\n$("testUsedBtn").onclick=async()=>{const out=$("testOut");if(needKey(out))return;\n if(!lastTest){out.textContent="Write a test record first.";return;}\n try{const{r,d}=await jfetch("/v1/tenants/"+encodeURIComponent(nsVal())+"/used?fingerprint="+encodeURIComponent(lastTest.fingerprint),{headers:authHeaders()});\n  out.textContent="GET used -> HTTP "+r.status+" "+JSON.stringify(d)+"  (true = replay would be refused)";if(r.ok)markCheck(4);\n }catch(e){out.textContent="Error: "+e.message;}};\nasync function connectWallet(){\n if(!window.ethereum)throw new Error("No browser wallet found (window.ethereum). Install MetaMask/Rabby, or use the API/paste fallbacks.");\n const accts=await window.ethereum.request({method:"eth_requestAccounts"});walletAddr=accts[0];\n try{await window.ethereum.request({method:"wallet_switchEthereumChain",params:[{chainId:"0x2105"}]});}catch(e){}\n $("walletOut").textContent=" "+walletAddr;return walletAddr;}\n$("connectBtn").onclick=async()=>{try{await connectWallet();}catch(e){$("siweOut").innerHTML=\'<span class="err">\'+esc(e.message)+"</span>";}};\nasync function siwe(purpose){const out=$("siweOut");const ns=nsVal();\n if(!ns){out.textContent="Enter your namespace first (Step 1/2).";return;}out.textContent="Requesting nonce…";\n try{const addr=walletAddr||await connectWallet();\n  const{r,d}=await jfetch("/v1/siwe/nonce",{method:"POST",headers:{"Content-Type":"application/json"},body:JSON.stringify({namespace:ns,address:addr,purpose:purpose})});\n  if(!r.ok)throw new Error((d&&d.error)||("HTTP "+r.status));\n  out.textContent="Sign the message in your wallet…\\n\\n"+d.message;\n  const sig=await window.ethereum.request({method:"personal_sign",params:[d.message,addr]});\n  const headers={"Content-Type":"application/json"};const k=keyVal();if(k)headers["X-Tenant-Key"]=k;\n  const v=await jfetch("/v1/siwe/verify",{method:"POST",headers:headers,body:JSON.stringify({namespace:ns,address:addr,message:d.message,signature:sig})});\n  if(!v.r.ok)throw new Error((v.d&&v.d.error)||("HTTP "+v.r.status));\n  if(purpose==="bind"){out.innerHTML=\'<span class="ok">Wallet bound</span> to \'+esc(ns)+": "+esc(addr)+"\\n"+esc(v.d.note||"")+"\\nYou can now sign in / recover with this wallet alone."+(v.d.next_step?"\\nNext: "+v.d.next_step.prompt:"");markCheck(1);markCheck(2);loadCounts();const tw=$("testWriteBtn");if(tw)tw.focus();}\n  if(purpose==="signin"){sessionToken=v.d.session_token;out.innerHTML=\'<span class="ok">Signed in</span> as \'+esc(addr)+" (session 1h). Loading allowance…";loadCounts();}\n  if(purpose==="rotate"){$("apiKey").value=v.d.api_key;$("keyBox").style.display="block";$("cKey").value=v.d.api_key;sessionToken=null;\n   out.innerHTML=\'<span class="ok">API key rotated.</span> New key shown in Step 1 box (once); the old key is invalidated.\';}\n }catch(e){out.innerHTML=\'<span class="err">\'+esc(e.message||e)+"</span>";}}\n$("bindBtn").onclick=()=>siwe("bind");$("signinBtn").onclick=()=>siwe("signin");$("rotateBtn").onclick=()=>siwe("rotate");\nasync function getChallenge(){const ns=nsVal();if(!ns)throw new Error("Enter your namespace first.");\n const{r,d}=await jfetch("/v1/tenants/"+encodeURIComponent(ns)+"/topup",{method:"POST",headers:authHeaders(),body:"{}"});\n if(r.status!==402)throw new Error("Expected 402, got HTTP "+r.status+": "+JSON.stringify(d));\n lastChallenge=d;return d;}\n$("challengeBtn").onclick=async()=>{const out=$("payOut");out.textContent="Fetching terms…";\n try{const d=await getChallenge();const a=d.accepts[0];\n  out.textContent="402 terms: "+(Number(a.amount)/1e6).toFixed(2)+" USDC on Base ("+a.network+")\\nasset: "+a.asset+"\\npayTo: "+a.payTo+"\\nallowance now: "+JSON.stringify(d.allowance);\n }catch(e){out.innerHTML=\'<span class="err">\'+esc(e.message)+"</span>";}};\nasync function submitPayment(sigHeader){const out=$("payOut");\n const h=authHeaders();h["PAYMENT-SIGNATURE"]=sigHeader;\n const{r,d}=await jfetch("/v1/tenants/"+encodeURIComponent(nsVal())+"/topup",{method:"POST",headers:h,body:"{}"});\n if(!r.ok){out.innerHTML=\'<span class="err">HTTP \'+r.status+": "+esc(JSON.stringify(d))+"</span>";return;}\n out.innerHTML=\'<span class="ok">Topped up +\'+d.records_credited+\' records.</span>\\nsettlement: \'+esc(d.settlement_hash)+"\\nallowance: "+esc(JSON.stringify(d.allowance));loadCounts();}\n$("payBtn").onclick=async()=>{const out=$("payOut");\n try{const addr=walletAddr||await connectWallet();\n  const d=lastChallenge||await getChallenge();const a=d.accepts[0];\n  const now=Math.floor(Date.now()/1000);\n  const nonce=(a.extra&&a.extra.topupNonce);if(!nonce)throw new Error("402 challenge carried no extra.topupNonce; fetch fresh terms (button 1) and retry.");\n  const auth={from:addr,to:a.payTo,value:String(a.amount),validAfter:String(now-60),validBefore:String(now+300),nonce:nonce};\n  const typed={types:{EIP712Domain:[{name:"name",type:"string"},{name:"version",type:"string"},{name:"chainId",type:"uint256"},{name:"verifyingContract",type:"address"}],\n   TransferWithAuthorization:[{name:"from",type:"address"},{name:"to",type:"address"},{name:"value",type:"uint256"},{name:"validAfter",type:"uint256"},{name:"validBefore",type:"uint256"},{name:"nonce",type:"bytes32"}]},\n   primaryType:"TransferWithAuthorization",\n   domain:{name:(a.extra&&a.extra.name)||"USD Coin",version:(a.extra&&a.extra.version)||"2",chainId:8453,verifyingContract:a.asset},message:auth};\n  out.textContent="Sign the $1.00 USDC authorization in your wallet (no gas — facilitator settles)…";\n  const sig=await window.ethereum.request({method:"eth_signTypedData_v4",params:[addr,JSON.stringify(typed)]});\n  const payload={x402Version:2,accepted:a,payload:{signature:sig,authorization:auth}};\n  out.textContent="Submitting payment for settlement…";await submitPayment(btoa(JSON.stringify(payload)));\n }catch(e){out.innerHTML=\'<span class="err">\'+esc(e.message||e)+"</span>";}};\n$("pastePayBtn").onclick=async()=>{const v=$("pasteSig").value.trim();\n if(!v){$("payOut").textContent="Paste a PAYMENT-SIGNATURE value first.";return;}\n try{await submitPayment(v);}catch(e){$("payOut").innerHTML=\'<span class="err">\'+esc(e.message)+"</span>";}};\nconst _preNs=new URLSearchParams(location.search).get(\'namespace\');if(_preNs&&/^[a-z0-9][a-z0-9-]{2,31}$/.test(_preNs)){$(\'ns\').value=_preNs;$(\'ns\').dispatchEvent(new Event(\'input\'));}\n</script></body></html>\n'

EXPECTED_TOPUP_PAY_TO = (
    "0xea0aad6dfa33d6ea4aec842c24d2015e3a4b3175")
TOPUP_PAY_TO = os.environ.get(
    "TOPUP_PAY_TO", EXPECTED_TOPUP_PAY_TO).strip()

def assert_topup_pay_to():
    """Fail closed unless TOPUP_PAY_TO is the main wallet.

    Explicit raise, not a bare assert, so `python -O` cannot
    strip the check."""
    if TOPUP_PAY_TO.lower() != EXPECTED_TOPUP_PAY_TO.lower():
        raise RuntimeError(
            "TOPUP_PAY_TO mismatch: refusing to quote/settle "
            "payments to a non-main wallet "
            f"(got {TOPUP_PAY_TO!r}, expected "
            f"{EXPECTED_TOPUP_PAY_TO!r})")

assert_topup_pay_to()
TOPUP_FACILITATOR = os.environ.get(
    "TOPUP_FACILITATOR_URL",
    "https://facilitator.payai.network").rstrip("/")


def topup_requirements(namespace, challenge_nonce=None,
                       challenge_expires=None):
    assert_topup_pay_to()
    extra = {"name": "USD Coin", "version": "2"}
    if challenge_nonce:
        # Binding (Dec 27, 2026): the payer MUST sign the EIP-3009
        # authorization with this server-issued nonce; it is bound
        # to this tenant, single-use, and expires. A client-chosen
        # random nonce is refused (fail-closed) -- see _topup.
        extra["topupNonce"] = challenge_nonce
        extra["topupTenant"] = namespace
        extra["topupNonceExpires"] = int(challenge_expires or 0)
    return {
        "scheme": "exact", "network": "eip155:8453",
        "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "amount": Store.TOPUP_PRICE_ATOMIC,
        "payTo": TOPUP_PAY_TO, "maxTimeoutSeconds": 300,
        "extra": extra,
    }

def facilitator_call(path, payload, requirements):
    body = json.dumps({
        "x402Version": payload.get("x402Version", 2),
        "paymentPayload": payload,
        "paymentRequirements": requirements,
    }).encode()
    req = Request(TOPUP_FACILITATOR + path, data=body,
                  headers={"Content-Type": "application/json"},
                  method="POST")
    try:
        with urlopen(req, timeout=60) as r:
            return json.loads(r.read().decode())
    except HTTPError as e:
        try:
            return json.loads(e.read().decode())
        except Exception:
            return {"success": False, "isValid": False,
                    "errorReason": f"facilitator_http_{e.code}"}
    except (URLError, TimeoutError, OSError) as e:
        return {"success": False, "isValid": False,
                "errorReason": f"facilitator_unreachable: {e}"}


DATASET_DROP_PRICE_ATOMIC = "4000000"    # $4.00 USDC
DATASET_PASS_PRICE_ATOMIC = "12000000"   # $12.00 USDC
DATASET_PASS_DAYS = 28
DATASET_MAX_DOWNLOADS = 5
DATASET_TOKEN_TTL_SECONDS = 900          # 15 minutes
DATASET_CHALLENGE_TTL_SECONDS = 600
DATASET_BASE_URL = "https://manteclaw-x402-registry.fly.dev"

DATASET_DROPS = {
    "2026-W52": {
        "title": "Synthetic Agent Endpoint Pricing and Conversion Benchmarks — Weekly Drop 01",
        "rows": 1800, "seed": 20261223,
        "schema": "id, week, rail, category, tier, price_usd, modeled_calls, conversion_rate, settlement_success_rate, median_latency_ms, repeat_payer_share, modeled_revenue_usd, synthetic",
        "csv_name": "agent-endpoint-pricing-conversion-weekly-drop-01.csv",
        "json_name": "agent-endpoint-pricing-conversion-weekly-drop-01.json",
        "zip_name": "agent-endpoint-pricing-conversion-weekly-drop-01.zip",
        "sample_csv_name": "agent-endpoint-pricing-conversion-weekly-drop-01-sample.csv",
        "sample_json_name": "agent-endpoint-pricing-conversion-weekly-drop-01-sample.json",
        "files": {
            "README.md": (
                "H4sIAPVXK2sC/3VUy27bMBC8+ysWaA+yISmUEhm2gx7aNEALFEGApAiKohAYcW2xoUiBpGLrUvQj"
                "+oX9ki5l1XkhB8ukuNyZ3dnRG7jqta/Rywreb1B7ONeiNZIWl1ZWUm+AawFnRt+jddJo+IC6qhtu"
                "7xz8/f0HbhDvVA8frWmBZRDlLJ8nN0U+nUyuvl1cfzq//nwGgnu+gixeMAaNEahQAI44yZYygLl1"
                "aO+5JwQHxAMt9xR02wMHhyhQTC57XxP+eGgsROEAAmCW58fTFC6MB4tcHXK7GCquFP1RuMV71B2m"
                "RKyqsSFCUsQQ0GOwXKoQ63FjbB+Dl2hjaKkDWHaOwkbW5ZiuOvSjDERj4ui9woYaWLquqtC58aBB"
                "IbkuFW101ZcNXbbYIvdly3u0pau5xYf8I8k9qPsvzSQZGB0NhFbgPGnCrYC3LGVZEp4F3HKHgTI2"
                "smvCScbCSV4Etk1rnPQYXhcMoh1LF0dZyuiXF/Qo4Kf0Hu2UgJ6VBr+ApSc5zA7dKQU1j2ZiBrhr"
                "o2Q+G1hNaf81Yuk8ztKTKWEq3rQkz3cix7KYAIsfIfvTJCtqhkNuqxqy9DgGgWuZWOnuIBuYO6w6"
                "K30ftpSz5lInYZhon8WAyiGtGOV9og9xVmajjW24igq6SdGB3x7z9DWxhlKXiwISOKfKFuxpGQtG"
                "VSyXy1DGC1WfQc4ptCjo/i7UATS2O9uqo4pE49o84vtIb3j3rIrZCy1mDyNJ69fKiHDHK09zZjpN"
                "xoET0QZhD9O0Am87DKQI3PYUtyVTfKHE2tF0ddRUqaE3nQWz1eR/rnonHU2fEV3l3SkIA3rwmkOl"
                "gLKSgbaDy4lTOhm/CeRoiY7GlTcIbvAcICep955b0/V6MPfehbCWqASxCbWvjd1Ss9LJP/ZPLE+h"
                "BAAA"
            ),
            "agent-endpoint-pricing-conversion-weekly-drop-01.csv": (
                "H4sIAPVXK2sC/5S927Jtt40k+t4R/SezVhAX3v7jRJxHh1raXaXTtuyQ5Gr77w+BBMmx5mVNrocK"
                "l7cl7jHHIEEgkcj89Zfb//3x4//cfv/p17/efv7pzx//+fff/33789cfv9/+8fuvP//4yz//+OX2"
                "t7//8uOvP375y88//fWvf9x+/vtv//3j9z9+/ftvf/l9/Au3P378+edff/ztx29//uWPf/78848/"
                "/sCf/+3HL7/+9Ntf/jr+/99+/vdf/vbH7fcf//jx059/+cdP//7x+1/++K+ffv+xlv79x3//+O2f"
                "+Ov++Pdvf/7Xjz9//fl//g+6ceLyH/9v5vFwv//y029/H4v88eOn33/+r/Ecf/vH3//4dfxN6UNv"
                "KjT+M2Vq4z9643qTwuP/5Srl1j5qze32//z+zx//83/wXvN//fTHj9svP/41fuuPv/36z7+Nf57y"
                "jcf/jX+Rk9pStbcbtWR/ksffUT56UYmlZC/1x9//+tNvP42X8fM/f//1z3/f/vjzp99+GY9sD1U4"
                "3zQVe07uYouWJjdRW5+15Bulj6yNY1V9/NG//Pjfv/7H77/+8X+uTzpWrc2ftPuDlvGg3dbMKv3G"
                "H9QoVsx3P/mn/xxf6z/+v7//rz8+PSeVG/dqj6nzJSr5f7dn5fF2tcaKZa/4r9//8df9VT4/H4u9"
                "StHqT5hLvZViC1KVWx8fpc4nrHdPuN7j9Svbi7LXl/CD2/jv3dYfn2j89A+tNJdrd8v99r///PyN"
                "ldgfo5GvNHYN+QaSnqp9jpbK/Mh9r/WPv//13//599/2r72+Pb4R23srRbMvKuNPGvuurPZ8hdNc"
                "k9Ld+/v1l/FF7Pfup7TX5x8i9U7YiTo2tT9lGf9D/ug8NlUs+OSk2I++PuD4t+3dC8UZGdt4nA57"
                "4qT2J5p1bkHixx/9+ZyMp6Nmv5OI2Z9uvMrK9ie5j1eZP1LN6+keD8r/HbHkx6ePciPCgSBs53FS"
                "qNifiLBt55r2r9WHM/zkfIx/3dZLvWHz2fsUfwHN/gfhtV0oH35jmlu6FNmHzpejWsdL++C2HrI8"
                "/Ohffvz+63//9Oev//3jj7ut0/DTsz8ql34T8U/S/U+k8YxeVB8f9elhqWOT+2dNCce5tn7Dt+KS"
                "yM6L1vW92+P2eREkUosPJeyP2OvY3IhuqfoB4NZmmKD+8A6evtex6Dgdfv5y8UXH2xt/gf2JBR36"
                "6Gl8vwjg6cnpvotjzZfRhvNdx5OyHyK1M1g+8jhTczW6O4q2z6+rybhb2B/Nd/f4Inrr+JM69qd+"
                "tJrne2R+8s3/dR8mqt8mXHy5msc7qupRV4p/OFq/9ODcjIfKxfZiar7fRzAb70vtT3Ib75/IXup6"
                "QH3cPj//10+//vYfv/z050+fHnRsIO5+UEb8soV1RBDNiJLZbsKxLecJ4vxwIvdW/xzDpXpMJI5F"
                "x1bMFd9+BBS2i3duHy6P23JFyuuzjr2ecUVj94gdIPt/cyWLlCX1tWZ9XPPpre0RTslzCJ0BU/3C"
                "ocx2lj7GLbK2UTvLBapd2v5Wa6uIIGXsiO6RyuIcjbtnfa3+sDefBxDbAx4oajzqCFLsZ12SRSjL"
                "CWhlLelJBvTp/MS9MPY9Qvt4m763Uh5bgMbPz/O7y5N757KfPn959gPkV3i3UMcemce54pt8UF+b"
                "SZ7cPuuzX5e0xEpyx3bCpTvuXvVrruSxecetUWi+TZHHZeM4fb4mq391yZ6qjHd5Q4ZFkaqNB55f"
                "XfThq39ONexceE6WasXWtGPlD8h1HO88dmheHya/yqruAkjyHTROZyQa41Wy30EjcoxjKXludnm8"
                "g55nGhmJFXaRxyRJ3e/KsdbIeWuaMUnqs/R0b8u97Ajq7KnGuBPj41iGan9RttxUrwmMtIet/nil"
                "j3vSn5NTm6l59mMuMgKejK+9XmV/fMr41ncZpUfy8Y9Gyjs+qF+5Wix9+xgp5XyXen9snuS8Ui1o"
                "VFQiuC16pIVc7BjZujoXpFfR/T4Mi9+3pcU9Pv4OP588MgX73vbwsSR/eRzvLkl/wuwpareklXyL"
                "EoIoyUr2Ve5++ZPHtLQgIVkpnh6MGqfdsE8tn+HxBzL3kD4em0u2cX/Cm29N8ox9bPbxQrXgC0WE"
                "n3tI8+vd/umnW9ggv3Ka33B9xGDk2kwWjkcq3NYrvS91Xr3Pm+DOzUgMxztT2wjjSOEl8NybWp8l"
                "168COzXfjox8s9k+J9xBI/bKOEK63ur9EXr+mQqSX6SalrGz3+mk/rhU1hnS/lUhevfbk9fMvUYK"
                "MiK6P7CggGx9HfScDu9f21EZ2zwSzXH3ij89t4zUkGdsz/S8YLm71vwLccIXGh8EWzVH9NQy43rm"
                "w4rZkoSK0+mP5Ksyikv29LvaK45V5fCnjyf1mJFHaol4XONWS23cYjRewNyeWb8Ox59vDu1RTtSZ"
                "Fov/yagAZWymaqVhrJvfRzuv8AmpS8WRH5cFoopdUXkk4H3uplwOcxkvMJB3CmLy+O/+lKkWXJxl"
                "ARv1VR39OYP3BHls+TyvDcS48ZB+G/FCdHJ7U1uM/Md30Ug78L0zzx0wioqbZW/rFfavotz1VhNU"
                "0pG85pl4V/bfPj5LXbhLelOt0K2zB0cEtjo+uiCsj9Xsfxh51lzrvvJ5Wkd6BHZsjQT3z0gkUQFm"
                "YCYlt3luCn9ZR36G7CT5C2WaX1kczhrP2b30XV+5yGEZwLfixYVm4X0Yve6zuG6IyYrCRd9hROKX"
                "LFVeVa5XVaMyr7f+oYYrxFL5i5r8czRnRPMoftp4Gvx+sc2eP5rsL/3FvXMHEnmQSKVjd0sOMHQk"
                "IyPJGjtyX7ylPg+Tn3MiHDYW1M6GrXmOkMfTWfaf6vrc7dlyz24Iu3f8qFXBDWE5v+dc4wz6obaL"
                "PVbtZ6WU3bB0/drjqrYqx95KQkmxcq2anuNjn7JVQizryIjsfmUPHMUe3wColVdX+uqHXzGo5nkG"
                "96ikxgv0Y2glAI8nNAwllnwOHVzX4swIYzgxlkX5TZPLCNtl7Ehezydv6hKKZI9zj3fXRwlZZuKr"
                "Bg6td6evL8NPO1GQPqZIqcbVqIjXhjYlnd+35i+O86d3Z6+OWoo62fBAvxdKt0CrtCraWu6e8FWO"
                "ZnWyv7FcY9GxTxw5GPmg/ewRyuZZqfVlRXJX1qL1QHH+DDvFtimNHYbfb7I9u6z/dZ/v47bjqsBp"
                "xZBM1FFkz5j2LV2fgNP3N9YIrNnDjWaEWsMIEHWSZTwkBjMu5PxllXNXPGRHuUd2G2itnQg89rh5"
                "9KPlhe03Orz5bQtVHN9Y1NIJJKfYrbxeZePX4fEOBgWUmgByd2sEITPXPG5aun6fJl+iY5+vL7+s"
                "kpSZBeB0js1pEEnqq6pveliDO06AK3XUSuN69Nc57hkvnnQm0C1/0RT7nKpoQkBLPIFLzQvKHJs9"
                "L6SpfXGCPt82XtGPp/THtDfI6lfuyMlHDGorBLV6DCnTLWe/FeNlWrek4O4FMGbZcKzavkihP2em"
                "o3L3rdNLFI4yqwfL/9oIwSsTav0IGRoRyWs5xd73gwQ8Q9T27kc3MCq6RukY/ddbrsDNORoz48L1"
                "VVvArOtBO30Bs969UgCCqSGJFjtKnleJ4cMjy+K5oTofpld0q17UKeBlv3ALAQk3/HP8NauJ2eUc"
                "ZkUMGXuprKqkoLU0An0foXnF5H50lgyFcVAQHYRud5wmIJooctM6TT1/uU0/L8qArhUNtOI4pbfU"
                "LGXVsWyZu7+XN3WEtWf8Msu5TlxD/D2I95SspJqbvn8DMJhdL+zUkcqMfemBpVSkW2PzzmXby11/"
                "LU4QgNF47HYgu5cWJfv/MDKbeRn1/i7psKjTET8y0g5LSP3+zdYZbwb+r6ZcSkeB80ZecaYmcc4j"
                "eHDJBuW0ttt8iV6Vi59DO3tSlCSgHLpJJDLVUMtUV4PGkoav6zF7/YzeXhzE8VD+nWux1tI4iH0t"
                "Jl+c7k+ZKvptLECoDUEu4BeMZ7vVcZ+3/Zu/ARCM4hH3b3QRRpIQTd7E8SNWxzDlw1BkeLX/u/ji"
                "o3JsaBaipbBQxnF6vohD9yWpR6CUukzYts6WhSIJWQ3TVM/KcEcwG4Lm7OCPSAw0WAxcK6PIkv24"
                "7RhrHT/Zw7DWQPEMRsDtZJD4SN3psu37EYyH5gmX1GbDRzx+ZhR/hfYmpXTQLh/rZN/lUju+fpqp"
                "rdiuGk/JVgvONem0DWCB07PthLS46wglObBRT1CqrNqAiJ+nyJ/Xw7+eMkoNQ8cKYtx49D6u4cWz"
                "uDIPXr3MsevRLMb16/h6YKEp0IT9KvWsNjX4AO8O/zEudY6+DzWQQValT8/oB6/6p+PHl4J8NjJF"
                "oxL5r8+GANBHTrLfZjn9StaF9ZNeU5nkn7jc7KXyR+6b2UD1dWS+P6g45SmgtxGpCLGroWpqO/zR"
                "PX799JhStGw4o2VjsQr3fM4jpRHLmPfn/4q882nv94JzvqgxCHzNlpSRgpVNjUmv2jb3P53x06O1"
                "NJYuQH/E38CIqes5+agV5H0LALh+kMrYsC35LZz8zz1fnkvycaffW0FADSdMUeP3l+79kE2XIJbn"
                "Jefnmtj3UmJ0rCxHRBuDqgOHNa8WP7Ge1e4MWEpbfKJRuCuueWDkQvsL5RNgc7PJCk3ehBZk84ax"
                "j7RzbfgrEWH+6FcoSPYwknA1WzUoiCLOQ8x1QVLE9ajqmDQ/bchmHb72VD7hr+q8Qz2/6AHdhWMC"
                "wtcCJR0JhV+k4/PXkT5IK3tn9q9j0zURQ9+QUG0ap45FQEGwkpg3bEFXCsLDufz8kRoy+YhKBrF7"
                "RCl2U9C1101Cz9uUn9fThIYvEtBxrOdVFFwe3uvxSXPBDo+HMo460/INDyaU/a/KsgOnyJc5w+dk"
                "hMvurLTxkCV7m8FSTqNi7kX1Ta0xo7A0nrlCME46qGt5R8wHDsIDucpihaJOWRmtdnx6Nq6Npv2d"
                "y8s2/KcMPuO6BRYpfeYyZOQY/eh9b/Bn9IP78OPXDgrzRMHipcllNay0flyudGkHz+hXdLvAmwbO"
                "FZAxrc8nH6Xs2Cuv8YS7u5xAmUxBaTXkI6MIlOKLrv4ZaTqkWHl6jG4hpTy7xqTgUhoaN6611TUm"
                "pcNK3QiFDh5VxCHL1xkb3fHFpqsrScrH6I/inuQaccP2DPLFIHCXvaqcUaPHl0JLTRScuFJnI73Y"
                "lyfbWpc3+0VS9xn8SuABgVFayXrxYJSOnVs/SlqYJ2k+L7vscUHrnWjiev7iMT/tvFvLGaPSnhY1"
                "B3hgDoKQoFJ2nl0ru5jTeowrAYpWsAUcV2K/RgkkqWsur4+cuKfBzlkzAKRLptkYix5jMiDxoyfa"
                "5N9+Bv1a+YK7Iw5BQP2jVvC3rXnzf79G6+5GDRxHkYCTDTN2WEgy6AV9oXX0jJXwBdEFCyeUX3ax"
                "kQdEKn68nBg9Fz5lyBn8DXZoCrqp5TZAJJI6wykvIJCynNEebMOCbtlm5oQenGS/VlPZV8CVoHCf"
                "1d9VTBQN1hRpo13oCroYe4Mr78s+5+P608Fg1EwVXXG/sgBlWoqilrSseJjPedtjXfBhSxDcRnzI"
                "zjO2N8MflTajPr8ccfjcQ/NvTQS0pKR5FdohaxbI9p49aCbxDHsc5GVjqVCMylixKDvdyadkUzWc"
                "BLyuAArGVYWEv2rEmvWUJZ2UC6A+jH8OQcXK1ooXa0ny+CsXQYMKfYc95Y/FrSMZH8vbAxly5uG1"
                "1g27FD5s4ktcg0qBiJbYBZpieGZ1VajICYSJDdoxF1Pmk6JTqXYDyEe+IG9F3394WxLNUomPNJ5W"
                "cWg5SM27/Cz59aXyKQciCSKNTCYI+/vMxrbOHwYXzSXLORNxBJMKdKzOhieowmPT2yZVXuxtKvXL"
                "8S2vbsAIjgBtbXLxJFDHYt1qz5VPlLNu0tjtXoEtLGf8bEyEiUMjyQYE5pL9STJ+x3uJ3qvuFloH"
                "91CdM3WJRTWdVLLWmcDVESD9iDWCyavse5UuiUn9Kt27vz79RXINvtxNvNmjhuA4zrK+Sv0abPic"
                "RAVdJcB1O+Cg+Y2ApuMQLRIeVTm7OsaJDD5sxe+3j8BtptEW3tt+pXpc0OYI5qkF82l8qh6zG8X4"
                "/4kvnyqfjcSpAzZjnyAkWQ6JyRf74e2D9kwF1fMzxMHn0B5FmT18lnnDGYdsp9G1fmNdkLEih/Jv"
                "5EU9mCfVkpW5ajtgDFqgQysF3Rr1ZmcFmcyY5tovr7QfogR26ANmxLVpd6PXEBnttZHqreds6TAh"
                "MTaR54u5BZbTo9ntWfhHv+yqRq9+/B2akS/Ai12cHNezMVpoDxLRA7/hBVG0+CPm6MhaOo5DWozV"
                "IGPr7tD5jN3wcucLSMFIwrvdk+I7q1hx0g2GW9u06WHiQBhzk4JG73gXCPzcCG0G3u8zf7HmHVsN"
                "qQMoIz7Z5vEqV8mzSzsXLSfzFRRAI9qKPtcIihp1xbyK7r1UD7vH42s6+jC+E09IlIHnjKctH5vh"
                "QK29IYJhyACDpXOsNieM5HXjhI+8bH/0/q06tGLHJ5bF0sNoX7O7fsT8/dufMBxeT5IReAgSo4g2"
                "ZOuBhezq42rV454ZpC+veAfWPZtv0TpXmxX06KfG8EKNPxfjExqlvVK0xye5jq0E96zB+iwjUa47"
                "behyxv6zRi1O91zU5rvQPPfpEuJdgnY9QhtvhBp2dhXGl0Y+QX6hlLShvJ5Pz3uUSL5DfWzXIZNx"
                "4h0x8bZDGbF6P2t5Nx5s/w4KIfQ5x8G0lmfEOoMfpNL+4vXNRNrYhr1jZhcQeI+c2xncPOLfTuR7"
                "ez9bTT41icdDGmJdVz/wYizKkXNaLTdX7Kc73Zb1zFCQMRju1JDKWp9OR1heQ9GcjkqjmJaMxrFE"
                "pyYnEJ37wgQ40XkX0QfnFAghWqjWgQI7Cvcz6R63fcZMfTacRcjaR1QsMw1l9OoMG1X9aBty4Qey"
                "w9MLTm8FF3jBfjcuO65j0hHOaXyovoZAOH05V/Qwhumnxl9rDEaPqsWOZdpTC5zyCTZozKiEmyzP"
                "uh3Nj2ykdhplh/3nXLO8H1YZH1qRvhUcR2MYecrM1ZoDo3aV/bvPOklyC/pW3GwjlwFdQjDeuedf"
                "OLVjJKgVFL+RJFl9jvaHkaIMA9mjt6l/AVt9YjpjnCgGmkcA9tPvPXMdRc3+5XSezJHXWzkYm5Yp"
                "oWvhmNWIxZZAz1XpkBFnN5sAngkobNF7xBoNo0TYdzETHw9JZ0dYEkWHzsUlUIJWK2h0ZZ5MctI1"
                "F/SOAatHCmJlQEcHoxq4lHaHn0kPgug4Q4qOH8101g9rtr7veKN99QP4OcXh2aSA3URomDYByjBO"
                "Po6VV5zGjFv8DqZyxkTQ4GQnCJw4x5JCXsBHBVT3b6+v3+gdbBW8lhwdTxnRKiMdz878vnymdhqa"
                "xqd2NFHbPqYgvjsCTCYVs1Y9hMI1RngwYeNsbZS2oh5MqC/EjjkdZUx+hfrlmToybSu70Q8p4Atl"
                "3gGFzwb0UBvmYHbYJZUxm0igjG2hBT6CrG7ZP4g0NJfUM4mKTNSA8I8mO9aznPxyA7/RQKitT6IU"
                "CLtqbTzy2dn1iZ4pLrwitnTEEo2GhY26YkzVWueaPxpdXsAB3mCjW5jlxSjd2NiutFC8NWNzZeuA"
                "cvnGIL8Ef2AioDlInOO9WNHJte916xds9euPB8VyvEFUCGp/i6NimXxGoaS6f3t7SWi7S5YbNnmU"
                "M3aSMq59zx7LnuHiB62FxzmK6L/X1fQIkNoxgVGBrI30oLDwYloNvLMyxxJr6Bmx+pXaGu0V6ewX"
                "jwjsCZ30gKwsU3aItvjosPWv15kUPpHRCc4R4042zQHumKOt3WkdWwNDno8d3TMXEyiaW4ZIIwvx"
                "F6HG0p8L6gkK4v1+wfZB/9AAGsVfY8RlsSm+tSXlK2zhU+wAqUpjoKnOxjRbglvR9Z1rloNBnIB/"
                "tEwyy8hrQMyojCx8x6JXPIc7GGDOUJal6JQxhV6jb7LCurTXAfMO9k0JbVPoJhkRwfdj9u9rOfhe"
                "tB9wJ+xB8Zw5bnSemQeDbZjbvtE1vd1DdCuMGxL0/sLRkRpx14C51rZW0DN2wzOS1Y3R0Izw4+I3"
                "/q3RQ+5L0oiV344Ih2CD5liMY2iYbMeMzZj3xlE5Bs9kMkMwfWAsGUw72o1GIzCtz6Ivj82zptNk"
                "XlTfPg5P2IRDtrnC/VnyyUm0csB7JFpDBKIbqc5zIgO+ZWyrNSzM+hZGEIyYY040jqF19fxjqa2Y"
                "Ibw1V6zfgDhRYKUyJXM4huHV2jlsk1z7hbazW8zbGx40q05YgRj4fhTutIUInwksvMhecTvOiYRm"
                "RP0E8Q6bSGh77oZzOksJnaCK/I1CTsX0aBLK2OSjE0Jb34ne8bIN28ePDxS+RRcv211kzZK11nuV"
                "rFGqZmhioa6yUcocrVuvgHJbk7P8TFfhyRn3SfbZ+4Qg4fg3IQTC1sWVj5pk/2I9ASjsV6N4rkln"
                "FcDIY7sHk5Z2ufqMtXAP+VhYL+hmoEdiJTWBzDMe2CNLWyQbzicUO1R/HoJCTNAeU9AgKtYWHR9+"
                "P2U9mkPBRBTqCmB8fdLXipXWYhyDvWg761qDnZA55F5oqvYx0IDLhDznfjRIzBEnXd8jJtohF2bf"
                "v4/3vL55SaesEh9BQTmtaxw7JD2tPKgfbfMA+EFq4TV+qAGSYtVqCDyinR0IMSGDte8Ln+ndcIS6"
                "jDrdwLipQVedBNJ2nVbkfZ3GGK9znT/PCMvSQATBrPBWcNNTERmjlSD46GJ4Y4Ma384Amn0HHysu"
                "8A1FmnRMZxsETxBbrK5sRX2n7aUc4/qEvqLQzLz0pmhjGiwp7WMnNKWe47IxBJxYcdeNN4HWdk5G"
                "3DGBr5XZlHbYe6IgA7DGTTcKKlx6asS/NtKmur9/PxkEpuDOj2iis8kG1ELYtU7HIVubv6bDCthq"
                "A8CoJRRex81PJXQb7aKrW5WAn2kwvMhoKU/Ce51cGFxN2q0mtu7Oohdy5ZMJ+BylueYAu40RgODs"
                "o7Ca9zutZywgKw+8k8NT163MYRlTQKJR/+9pGa7fmOtbQIokNFB0ZvlsVVL9FAFqftOM0SlHUIGl"
                "5QmEBZhU17gu13IqgQNaNREm70wzizHFaVtUbbZpHahaD8rWkS74u9yllpQ0oW4a3+8iCNmOsE5U"
                "VjynRQzsdHRB27hR20cxIHiu2N+UCPlWQaHrqyAib4UXS7TJjsIWlkzfYjqiKEoadE+PosgZTH3Z"
                "WL/rMRuddq9zFDApkhzjp4k3umoC1Nk34tX4cMjBKZ8eR3lqxlWfFArBNKOwjL9794yaHNKU5dYu"
                "45Y21ZOdIDGuqeBD7Zeg78XteM6cdVnCWRjBAXGxXp8xH2qW19mCC3lVa2uVGk1JVLN7z7dyRKMM"
                "wpY3cjuY/QIaJXrYG+Bv9UhrMgZttZQ+ETTxuylDVSqXiwJqO2b6FoB9PVJmR+qgkmkcsLLFLvgZ"
                "f+HpozoIxCD9x/iuziqCusfkorvu7ulAb9JmYnHPB3vax7kq2js2bCkovuea9J4BxbeOoj1pmeAx"
                "9IXV8E4pH0UWV4k7H6OymLWsFy3U6t3oDPzYkLqyxgi4y9MS7A7mBatwCuFb3EUfwug59tN3efhE"
                "mOF5lleDFyBAvlzoGc9LRp+1OdOd4PZvDFHQClKjVq1zs4IexaBHeRI4ly7fo+aneLO8RvA8lyjF"
                "Ee+0uZD8TK3hdRc6Q+MIfehiAHXHHDtkxvOudno7ZSHYK01o9UZ+5i1jTYAavdeX13Aj9/6NFB3q"
                "SSEe6epJSC0B55VFkpGUTvgsGJPFWBEWdcWECC0midYpbeHiozFZ+60Qn2yYVBo3NiRGBBNwSmtC"
                "WhIf6qnrDYOmSaCsYYpEDXxYa1R1kwHfqx5T7WjiUM5nmIye0G8zrFBW1SNJv+E3Aapam3Kc6NGK"
                "QPJop7vyoOPwBG3NIcNfZ1itSB6NJDTufqX9iOVlWH04rMjHAl23Qr+kS4e+lLafsR6RMHLcTSMA"
                "lDkazw3gozV87QZYgLikdtLtIx8TZkxJllmSOzVfLFAz23XV1qL9lLIcF310u8bVz9BlLbHJtsL2"
                "lzy7z1s0pFBC3nP8/Bygo2vo7zlhITrQfpEpUpOkL4W9YCtjT5S95YnPfjlD1k0oWtF5zg4xYeBh"
                "6z4KnQum+uHJmCLrhluDeZT7JEGvwER6mJ76HsX43SZ3MBSgTFFfPnTHkS8tJO4mkPu1xB9vMHQ3"
                "YhB5E8DlqYXE01qnwekCmJHlfbBoaJbdYopmLlnfw3AafaWRfqA8MTzc1y7VBeC1rkRK6BvQOJIR"
                "Ds1lIwnAlEGzU7lkz3cJ9fMxnxGagWYFzXKECzB2JQH3klXdCqf3+Fads5Pcg4Ix3iZmfbudVEPM"
                "t1Y9nUW8W+YQE6nT3gTyPWLuNWzdxHXPPbWRePXbQyINt0f1Hj+00zxzrWllEPLETuLlTC7Uw0oM"
                "VNg2ApEiRSS4vNFjMe8lZZ7Str4IhXh//JbXkII88BteSPtiAEla72tOPnQhbNC5d90/vxwnZoZF"
                "QoqwgFif+5R6U0e53VBhv4J63MiJ2aS6BA6DBY6Zx1bL3gTtfKYGjZcUgEw1LVmwB7OrB2reHgPc"
                "z5h9PJE3DYzCYj9cVTLsY9YReKbm8JQkCfGSSB6dkhdy1D6JuOQhROjA9yRCEinlOTIcwVldSixt"
                "KU95LeXwmOhjWrbGHF6Lokqso0fjA7X1Jp/5SbzwcQK2FTWk/TqEF8A/lffJl3N/FroB0tPpRFSC"
                "XJ6wLGXaX+jQASzqEZGQ4hsBVQhkD3Y1nO3XIOV7tdkkCPE8pjGehEHyfedJPdpMPMGOeUeZ0QKK"
                "kOZZaU6XDdqOGkXuQgR20EqgxO+U3JCtaN+/vx+LUnvdoJMtZvK6fjuTYmJ+W42JplMjKnujXtsW"
                "iRzSWKxe4lF2pk+/3PpPrCZe5FFQjFAorXcrP0FlZyRpuqld8kzj4Tl4liB7FDefxWGE6HCrob1R"
                "nyk8vFKgJQ8nuYLbZuqRyNCt2P/EEhXVbwgo5hixcGZo+GYB9CVcfrXt2/+BFvGqiPDriWTeUhIW"
                "TaaD6Dyd7ShTjt4qhVyAxkiEVUuRTWFGty7FKtF62CecZSPxIo+h4cwlTA62wYq2b/g4gJyFPWVZ"
                "PcQQw4fAN9tctR/xqADKBTCFFMwXjJn+BXFLfuZ1dK+nhhonqGOuZAwCu3PZTTF/G/TQcQpBUYxJ"
                "mixRid5uimGt7fgoz/QcXq8rUdtHxheEc4b/V5ZFOpb8Qv3u/tLDYxHVKdyN9FkLevF5W0dlPTTG"
                "sH7JRZ3LhMVE+5RmtLhd9mPmk+FJnyIDDzghffJmrl8fDerDjnzMRct3YLiwVJIQ37D6BkPZxXUe"
                "1eRT99L1PRhffAAKQn0lZI0mLsU++mg394ojub2lxDh9BShOr3kOqeGjqckDUDdd8731+3svOiMu"
                "Q+SP+qIQdhhc2NwGqcl2ra//xH3itYdHSlsUxStygqkJaQT/BXPLM02H55kUoLIUMKzNuYOll3ye"
                "blOEpRzpSIYUhk49AyPqeVfLChG2+nE/o7xVeg21zB71rfkEVqCw7KPtZSekRc/4vAvUzhI+FLav"
                "IeINdtEeqZJyrgweERl2ft14mRQD5M7pNH+g/Sq/FkT53MV1JB/4k0VLdIqzW8l+tM2ok1dOFPfc"
                "P4SmmCgz3W1wXdmA7fqxna+knJZLGHbMEOmLRG9EJoUHIYElfQkkD4yIV75+nHGUMDY5EpI+3cVU"
                "DKIY33CnpDWdyR5aCwpCHj2CnoFCaJ95y+ejlh3wK71Vb0PfP1PU8Wzug5CpU2+Mb6lHqXwKvxV4"
                "P0iLhp6lRWAYacMU6EZ26jlbDxlDNISdAxi/fFQPhiPtNfV92mDHHTcyxRSylcKQN8ju1FBk38g1"
                "Hzn0ggSSKgJI8R4Noqd71qZ2WfFo+lzD2y2XcD+S2cBn+CQ22rVSrU+50ndwo+euU3zX7swcgszu"
                "GpL2OLvUdkaA4iBHE/yTevVvWsKA0+yTN9Jc+3codWgEBk3HKBYYkXBnJdrKWtKOJizMMgV+g9Dg"
                "7HZUSvB2nGtotNy1Jr03x/EjB7GiwJp9Ng/GReI6l5dRMnlGhXj62WXSiaahBJveI0Q+TY94fP28"
                "H1QOA7LvYpgAS/hBjS8lqEeNNi9XuTJpX/SXHvRmAiaZVHRoG9fshEIvF+aib3q4dwwGv37TFBbL"
                "SyRB7dVm3p2W9iVZ7/5xkTZOt++4qWGCQper7jUr4vNjlgKBeLRttZv/PIjzducFuj/XbGccKEPD"
                "IYycQVoxFNpTUEAceQ8rSevPSSufSa8gqGDMJmvEea5ipFfe5BJ5ouTwUtwWsyE9GOPWPYVRdXEE"
                "/2JNI51OaUAO9WZwu3Ef0/IetoNgTeC6dn/ns+wb/LF1TC11qLyvzX4J9v1dbkczNuXpdCfTTBwc"
                "I750bfrB7KxsRnbK6NJaYgM9FDftKB9t2xvKMy2H14O+IJGWEECxASs4v2eXsqh7mEV6OSUVmGqw"
                "p4wtao8b95h1tUXzNhmTXo+HsovvzpyCDGIUZxQ0VuSqsb33fjocSdeAGpuWKVKG8XbGpVW17k/V"
                "z+5kKIHEUTKEoANooOZSEQvA0zPWgx0kgDdhdJTLFOyq6FeXtd810fuZARM9Q+AMEWIXLyJ3mbCn"
                "tcY3rwX55O70CSgowgdmawB7idlZoyZUXiqPmuQ7t3xB0jQzEg2mkdrxbyZd1Ne6+i7QoUwAmyqF"
                "qpRd8yAVZSNMa3ZS7lzy3KqcCQLhc1KRbxpfybIasyFdi5av3QQdZIG3BvGa6qaI9I4wuHjiXK4e"
                "/WwMmE0LRTcY9oKm2XB3/qiN9ortW2IwmFlKtSE00byI2Q5kHinaagRo+oZKV0YuGlZcpkCAW8oH"
                "cshuqW2OnI4VhPOk9KPzZyop8LOmgjK+r0kMJXo7XmgfBqaM06aRplmh53bFukBrh9L7YSar2DAD"
                "Fx36Ml5iMBMZCoJtVcZKcg5WwwAdI8OLhQ50wC+rlTMqnQEOs4egYS1jjRoQijuMZ3dXRSm/LmHv"
                "FHMz7DqCk2wGVBlKJKbzG3Ntc9XyDQ2XIvjMoZ49gh9cC4w7XD/ybtfoE8uKJzlThb4zoBabXcR8"
                "RzGLTTYq8gr01L6gZtzltEhEONSqLKSFQgi+/VarUuqHOZPrXCKzn4SCsZ8w4CRqQ9+KvHH6gp+6"
                "Lo/dzOin65yQQwlFeBW0HXD0labDnSkkhJ2nVZG1LT2RMNWIbJjQiszMB4q2N0XToMUwi/Uh/NiX"
                "5gKSaUtZKMs3ZCnhStSDllQ05K/EqD5ubLd/tx5pT1iAxng3migeR+ICIXcYsQpif6J85LyYY36+"
                "SMiwG+srxkasQd37NoMvx8ruIc1VejibmWZRnQRUxvPOVesTjOlRf/5ifWKCM2EFGqz5UvbLbN/o"
                "+KHBFQmz7X+0UNmGQckO1F72K6mhB6VcpMeIJg6RqII9Zgfyo+lqJaq8M2DWW5CQ69IZEofCCOqk"
                "3BdpTOW8nTQdVFiu4iD4E890Wl7tXhU+GuKD62IO0oiLxmJ42Y8T7W8kcuivaucdphcaY1Gm49Gg"
                "D2854vhntl+9fNFMupckgMUqiP22sdVv/Go8N4LM61w0Hzg+WSslCGJ1HnetGDztIKntoPxM2+G5"
                "iRAl/Ms69T0pxE3ZGNPcx+ncN4jUY9tFTGtK2aLgIRcNvZC8SU4q34PBk0fR1KP3aZkoA7E3dQGb"
                "rV/R5JmpxavCzpFRxwU4WlU0Xaqohj/ZGkZQfQnmPegNoRnAU4CFcGJN5uUTOqRPCA+vSWkCdYpo"
                "ADsJH9P1jmZCwnCuy++uPJNACBLJUrKJBm3yctG58nM5eTNrR9P8p0zHcLsA/Yb2OJBlca9V9TtI"
                "G0oHmqRzO7hwkoJW9kaFVfNhAwTDIR5DRvpg4Rolg5/RpKv7pc84Ds/nj+BmX5Dfu/A24BbBNOwu"
                "wB4cLO6z+rIE0KQt00Bw29igom5Fzd4/Z96YUB0OkTbHfWBg0D1X5rS/TT9zLqGgmnCYobpzC7Sl"
                "bCK8GN1lfZinrhX/uvf0g7Tu9DS3mxgMH6PfukXBCp35cEod/jqAv6YNRg8JVvF60ObU16fJZ5Z+"
                "rFcpG2ttI8HJbgu6+Kb6YFLx1NKPA2AJnuUsi4pdOgTW2FxP3ypb3GIiMU1/XsikiDed2+6/6QOT"
                "4fmztTBar7PDgy4+VxiPbQM/fcZieCXmgryjTn1DjrxYIawuWzhBT7woPOBi4qVOV7zxlTzgluQU"
                "q5p4P2g7SDlCBFk4OHsmugEBVmEHAGQ3DvQJf+FV8xGOBorY0O29hrumJTTjYti62lrSweAbtBYT"
                "/qNnU9pxYKlgbnGPUWr5eoT2nmmUwH5GaVUmRt3U09cqsh+T3/m4uccRaEoa+FyJJpwbrmX0O+Z6"
                "csr6rdFbDqUZWWomGXXQtuLQot+ZcoLDIkH/vlvVCoHlYiib9A/VncCWfJZw2vAUONkYazffQu9Q"
                "gHcgWy9PSzkp2lwWaGJHPGkckHItRmjIBa3DueqpALjVbfhcUBXrxlWEGLil68UakeswlXbY4LNk"
                "AySzWbqUafRVDOkyQHjv1X7W3bVojGncAJWsp+eJZgFHQLeXgNZ0LpUKJyqJgsMmXzN0PcmFnFpd"
                "/Q6tdG5RYIOqGXRS9yhQiqlEV7w3Vvy61p/5VDw7WZjF4xbkpW63GwYIk4/nl7KP1oNLxQvvMKiv"
                "UHjcmKASSmx13XUxNHnt/2d8hhcyFBjLKOFMwlPhEUKk3kOfa+ZTj1E4CHNtywUaIvCq+PyLBKq1"
                "HOq/gbKUMpdp+119c6mgz5MXAVZrPa1gLKJCgafOWKUEHc4KmwbZX6m9MSe3eAr1RQneb5p6jFlH"
                "/l5tO+2H7N8RGutgqocDuIH7gVuqa4Lrhi1aOtCiCMUpio9eivEkIurZRdJ411aNDuWhMhAgnmpG"
                "/aYoZi1Vomxtiv2UfBqeQVXVUEM3CzaoUCHGFqH9oPKGumTMjfC67dPKCkKsaiHPprLWvmx6XKs6"
                "/xUynkEzMtkVgPNGgzWF8X2IWn6r7AEhDylBuDA5IDimKNrO6+5o5Rs9s1BaDpsP16CNKS/0D3bp"
                "2+r7anoLeuQQH7W2DgCQ1h1H1I0pPAg7vBpxC0b61HAx6SrAirj52qIqauunetAmacqYNQ25WWMV"
                "4m2I9aIkLccY7ekEQ/VheLc2wFh/d1KM40nJ4dm6x2+10xl5Pmwsx3GhCU6CZEndETEn7c41+ZBH"
                "a0kDJtY7T7QbZtdqzKhsEzkrJj1hMTx9oTGBKhxQt9WmOAEtiusdjLueyUGh/xZWk4ajonWqikJh"
                "38A9nw5IYygY7LVuU7KwPClgsVzyml5e57Z3txC8cVKJhi6Fe4wRNzPb1l95Ta9v+4TjUILwy7P/"
                "WmO+kb0BTbYZ9jdvh5Jlzl3BQC+mrlB4FZ5tOTVlwHU4ez9qG8SERO7QKrfEK6b51GV8aV9COaVz"
                "/T+472jMiVqDA5vLfBpG6rX2fH6i3fB8f3psw94JeekeJDaFGxHROp058TdA1A5gWtbHwu2R8PAr"
                "guYkJ6wQ+/wQuy+zucNhuYdbuMt+TH1zuQlGuAUeLI4laYlhpgw0Xtdi+YS/kaORB+Ejn2igjvnL"
                "EmbQslYsh9qM0AGmmufEGXSBso/HWmgpa8m3+sU2pA4gM4LwIjaz0aBMmk/2J2lnirYBD6bYOoav"
                "etgo4182Htn2ps6pP3/Cu65LoFo1wlAJgS3GDHOTFTIypWOPA+ioSMxuGeNPILINScna9qJ0bsla"
                "p3htkFUyeo1o3/JCnfODVMOTQthFmzFVHHI6dpZDpMLAgYKG1lxS3icdFJYr4abnbG4viSrmidM+"
                "gaTvZ1dukJ/XGupZHFGCfFC37xw4P9NmeCTGS0jtkcyYW/CVsE1bXaM1md77H90qmn65tOnHh/pU"
                "3C7AYMN9/h4cJ14MZ0r3fKpwPOP492Ao58uLvYX9Rdq5pXMDJIwRT+9Y4G8YAcM9CbXtR+0Hcmnj"
                "WkUlBX6svQPsnLiAd6sy83cUV0McZRqQj10IWjPb4EMZ326fbqajkV+6hbYLz9yygP9SGJtrmSNn"
                "PtKFNIcBkNkoqHieDHXoVVvaDVm6uejrYYg740BwztvK/wk+BNpAvL6cRf5eH6jL1eSzzLlaNRH1"
                "BgrYXDh/acw23h2m24BA28RUBs/ahHjsQix7qXLGtUedmNKEjBhGJtVpHybHsVc8nRsHtY04TEus"
                "iuRwGje9Ke59r9kOZXtvDHGtHojxjaePHgi3C4bM/GLA9cmUG0dz0zBmCmFy13HbZIx8KL3gs26w"
                "Fy+x0+0LQG3QkmszDVwdmyx0RoOHOyqFypQEbJZrh33FzgaET0ldObSV0kRfb0iJCKD57hpnkSPh"
                "GVxkDIQn5nDBc7DB9m7Y8QpGome4hsy2fomhvLGBpnOH6+PsMcws+UjDByxWSKmtpJ/9k9VcQciQ"
                "/dnLGxaKAcMJ8/o850mQSXKB227fMV3quYVU+LvHKHeZt5oaEcOIkWuUP0t7A5WYhEMwyC8KBmBa"
                "u8yQbDpofia38KqHsR4qdMAMVw7hd+seulzfWljT6RyJxaPiN2Wi2XIxhqDD7QZT2D+xXqrSSZaO"
                "vNbDTySDho5juoaMHd5QTM5F+Wv3a5qsnhSdTwNvg+kCx/NF38wq71pMHEPcKRQmbC148kA8edMr"
                "8zPuwUvsBdu5TBpHv1Wsl1CWpwU0Zs2nH2dSYtJUmTBjZb8ryOod/qhln0kt54rUmJWTuC0ME/a9"
                "VcAOpO3Rk/VIUtXCkcNhmmPN8X3Qr8j2/5IZCy+PiKztPW917DT9NL3uGhZo2o2YUe2e3E/5pZnl"
                "3V6a2SUG2B0364ghBjrKzmBzOtQCidkz2cKEPdJuyGku6n/OdBw44bI668g+xd/YZtuMxNT3c/Ix"
                "7minvW9pJk/kKOR0MdRalopiznLkKeSKeh2ePUGMcsQ4XIC6nfecL+9AD/pVNOGiGo0LgzYo9DCs"
                "tdip7AfNh9BjmXwrLlFtGEpQkDth7JPWUEXO5Vz1mJpfRCnuY2dbOhLVjMblNtj7ceuJNIRDZhBu"
                "oigHNVhd7Peo+TOuoJLbe4eh0GbWKaVoOKjH51xwi6Z90eXvWSwzAEztW6M4Jj8x579v+S/lFh6m"
                "UgEdUIwNm+KvYxYVHAjeA0D5wY3ieYfA3x/RNPe7FdgSFg/fTXatVfjIftS8mcN2IAAknW9VjcAr"
                "IwXfhWGRMxdG02UFSrEMHrBLi/WDCHDXXPPUqbyGj49oaHN3K0WA7zcIIdJ+0nyqnxsUuRyZvTXu"
                "1JsDyQ0pR/jr+yOV44THhr0i3slCTNNyjLQ6fl+ppR7isJ7ueazKZdrlmAwihgGKD8zz5S28bhI9"
                "bFWO8y/Log5mY9oJ1Pa80rPST6Rfedp3h26V0/cTum4OLlFf0565pjOGMIfFR3gEW84Nfxf4k/a2"
                "pmtypTMzY4IcgpYuEwJLIIvadq+Gha7YX/kUwDEWlaSLVp+1P4NbINa57n3Jn+Zn8guv27eQPAT4"
                "2ZaLhGUu3TbBClVVTywu4ASHvmNMw4wNlOP6dgkfkSX/mp8wFu5K5VCjJY183Mh9DmQ4l6TDzHyu"
                "Vg5J7CWeMUuQKiyVhDOnGziZGtz+SvWgv26AGIpYngNqSKGL/QF/qLT9mO2kGKN5jURi6kOUfotS"
                "J8fCLsD0M7LCC0m9jP7KPJegbahxRM06ch2hlk6mqUBcxTXvPgtZwqjeeKcb424vS6U7E7QSaj2o"
                "6sbXwSSpGkRiIzob4m7HeV6NLJc5eFlmbYHTRHBNKKsdmr80oLiTCACsFs/aeuhIcoVsT6O96Eu3"
                "vrsVETbDy9W+OM95mD72unu7zCUPLS7NXh5jiDlPwUewVZoJUZg+xuWeb+UwFsNMnWP6x5Do0DD6"
                "rOudWz0ZbYYd7kgflvEKUN9iQ6gm8XrZSe3EGmZiYaFEFTsds+Fex6e+8YH2zsvFRbSgYRkXmnMm"
                "CwQD/e7oO6frh/Z8Y1dKiHn2LbUQ09fWP7Jvtr5Mp9NppxgnqGhLmG6Ff5kO0sqlou988rGdue1k"
                "2TC7dFY9nNYn9LTUEnOXL6eknQfnRfXs/Jao4aVluPbsrLvr4U/OweaR8DCxHR/y2G7WYoIAK7Cd"
                "0hOWWROv323SVPAQJceY6uJb516OxMhinrOFbMPYePCjNLk7cwLY5VavZ3eZqYBAhanPkIlehGC+"
                "l3LaP70dGUoT2gMpeOY2Noa2jICZb6IG6/D09xp0RnEhXAtBv9LY6Oz0wpFqLyZSSV+NsX4WKoG2"
                "y6zdraEYRo/J41rLS8+vpMPsDfOBGlZFVkaWUB3wKWZaFsMlvR0T8nY6BgJjUNDyDugBJ6fD1r5y"
                "wZLOHMQmCN3anBVCpZW9pWedzP2b9UxmNLwoRXSpY7bAgABbLmSppHysWm6jJ1AT4TynJHPIV0Kw"
                "icv+6OVN24lh9dUj97dGqacw1Tgt+lG3EHRJ9d1JdM/0BJbQ/jAQGbf7f+ydlNL+0e28+J9+zQxx"
                "7m4Xm+9PMk4HfeS8ZnFK6ocUcIzxlUlXDGH9HMxyhf7B3pmUzrqYcPgo0zi+5Ji1y0atNbez1csr"
                "DxSFp7MKKEcvwpUJ2tcptvz6RMSHZh9ICDjXcKGkKKbELrc8nn2NU5RnmgrP44YE0bLpRJFzqxPo"
                "JcOvFphYnrIUXrSuIUFDkpaBWMgxWe5gEghZ9wvNx6V0g7IVGBqWbZQccKrJI3ap+xWUt/qVLQdi"
                "1qfHW8Ewr421ks377I9Uj3iB0ys+5n1MWxFUfbcoMkWIteHpsNcKlg9UALdOHAXU71ppsgm75ZmP"
                "xLP9Cab3diVpoSnifqt6tZ0tnA4NIjHZ1MLN0XpFAjcy0z0xndC1k/iQZOqfHPQjadPji4PW5byX"
                "xIsCUpjfsM62U1K9ULrAREIfRdMqIwufCTfmaS4b9sUGyWACXgzlINP3WUvqqTA7kCgJVUTrYdIU"
                "pHHFtbZFigvn98wuDdslrqhSxiVcofDlFAi71/Z7PBzCm25eujn0HG7GRghMRfe7PGMrjB/eIccR"
                "M6vWY0LR160X+NFowbqFv1LkvuuVwc6MI8pZB8qvkIoBAr18oX5A7HJMD3TF8B4ECQVEeJPuayM9"
                "XN2iIukNsIPmE1rNIms0PYVEq3+gtt+m0LEqNeK75pj7Hz80B3Jor9bch1aMEz5KNm1z5nnZOkra"
                "Yr+rsaXI5GlWOHrmGfHIBUWyNW2s8hpILwkPmfd6ehg1S0jeKs2hkQkfCNQ1U1rYc5Ej7xWLHnAl"
                "p9QnZSEGcBq2k5T9jc5nvlGiJghlObXUhxFHcMfw6b6G5EDVZ4nvTyasEROAUDRPj3Zy9KVPxB0y"
                "Cnw9BW5i1XJYzLEbAm7aVJHDuTu/2DBQHr0MDQqmE+tHIiur4Vg0nXE4Y5Q1L0dhoCnZVnSzxXXS"
                "ld6JIN56uEJ1yDubRClB5BvZ3WUxfoOaeN4MFk40F0zdtgMm8sieeeFu5YGr8AIhBEsoAafvpgAo"
                "oerh0alvcZyiejaR7+OFGNyMRoCVixwwvhP6ONX9pPnUaQMS+wmL+oylxviZV1c7eX2mlvCy3ofe"
                "ekaHGlgHsC4D/rON9ewtdET74aW+0uOUG8jew6Te6ivttH9+O9PlVcweEAcZP4eqRXIlj3ZZsJ8M"
                "d9DkO8TEZhuPipaSO/6qdQHX3szpPXkq+ikzd7O+F/Yk+jd9f/D8jUlVEBW0TorxnOVJUDnWNaZe"
                "Mp8x8tGPKaGZcCN489bIEXmvd8DPtvPnYXEKM9p3QnpoU2tkYsHrCs8HittjN2YIkpWyPjNYOsa+"
                "FyvQV5KV87uBASdPQJERNLSxvdutokSxlmrGHPRc8FhITuI1hh5jspOClkAkXxs2yfU9/dnwK+Rs"
                "9FnfMuM7S16QesntVCT3pg1WtnlZE8H/qjtJyQw19rvs3xCIptD0DaUew/XQqDFYj/LIwBaeV0o6"
                "UhGUIGNlCUdCaw8CEXdAb7/PQm8EcFylu+JR8xRbRmWlEI3k1fYohY/PIgUPeO7N5oACcMwOplzb"
                "P1vO6avQjJQOzhzME6DV5PpXsnVyS9Fz7Min19oVQ5mytMmipel77AKo5PealLegZsf9Mz6UOmgG"
                "0R7SBQyXUs50HutM2ZMuHTXMaBQY8XJe3gLlmIbgOYyHxwXkpj5b5iOEpEXfLU8oCK/9yDCMQVGq"
                "2abHdEpYXPe6v35/76Iz1QKTTEGxFu4F7i0x/oYdOmt6rURxd0ti4wfJ2MhyJWaPMOiy4/uD8cPL"
                "0UKYVDBF2atzYo+L2wGUtrHNymcP6nrwGJUJjwqJiVC3bhhZxyXiVTnQnvFsCOVfWp396MobhVU+"
                "fMpiLvk1DncvlAxJX53LagKOTfD22lVQzQfNRLpBHpmn17JXeAgBVqeWseRqeJZazjjrTj6EF0KU"
                "ArJEGJxsAj+HuerbWTto+qJR12JAjFtUF9kQzjIu912mPpAQ7ruyGsJSSQMws2cIg1ML0E4c2xvp"
                "xNVrRc41nwozGTj8uOhfLPeaffDgF4V4FANnIxHODF2YHl4Vc0U65IZMkx+drnuVo/srxdWgdMNv"
                "jd+gHDQNL3Kg7H3a28TMWe9rzrc8MX146QwIhVCdGmKmNAPGqgUpsle6NnnTV8fx87GBsHQKeQg7"
                "coTPbVOu+kGbC1va20xuZJoVChYxWjgSJqBvrjtr03EbLGrliMtgqi1I16I8HfEDqk3KLuRrc2Mr"
                "ZLT6RjqNUexShQ6SV8fhsmxb06RM1j3e2ul+DNeMkCseRwf5LNegmu0z3U71Sx3trMg4Q8FQffoc"
                "x3NcO9o/XHwmVu7pWBU2eOolfBDH/QBdleJChr3sxmyn9/WFfSGYddU6m37QGhX0cGpZJL3S+WXw"
                "vVdvDJe1ujqJ6DmoqcWSNWzWzuxyNNi+jxBTeL4b9813QkkuW8yXdk3/hrukRTlZVX4XH5iHkAdB"
                "z3E/bD6RgkFHYcKZdTrMIWfOtCYNSy+HwAR6/J4bhky7a9pCwhZKHLIRuP6SoP3ZnxxTlhE0R7gD"
                "pdSNH6h+1LobVb0dz3Xh6k5TR48iJhUrZbLBkvsb9aMRJ1tTUGFO37o+CwW7zvOInes2r+lErCeU"
                "ZllmU2A632bLZQU02Lng22roplB3j6yIjMADqSOHMssedahfSiPctQNwhDiYZU51ANcbjkbbmaCm"
                "QyE5+L0jKoU8BuUQl2fv0nnBOVfV9+qBFPPdMnlFRhkH3pFx9vfYTE35i/7KAx8Zk5Fx1r3HAiZP"
                "BblyUynrAxfhhfA3psJm+LBKSDAca2RHAdl1LnmqA2zqVpDUDZqZ4SugfPqLyUR70YOxIVcVUnSl"
                "dSlResVe3CxdPpquG6mmfsTyt6MHXgtNl84J7FICb7gs4nSl4/Fv4yoKtKPC/dEyog7zdJt2yOPN"
                "rANf6YhT6qKw8CMNqp5B2eLFQXNrXtEly1efMBNeubw3uthYWZtC/BK1VD2PaLePPMlb9dEcbRa0"
                "qLuJ6WAeuDQPSbwx3Up6RJ4Im+fxj+IBXeKro/7x6mIDc5XyeVuRYkp9zYuBsptTQMe8H7S8hSgk"
                "FBMF3UrDS5EkJh/j+ihbY7ZSPZUVgv4ea+RglrsBWKselfq2/Kx02g6iqfEmkzJujZYcPLnoNK5V"
                "+9s+C2jXHMxCZzDi/vR9UHhNMlZOxzYUAF45NMTtfDAybhCS06qnKx8a4cG+iqbgyNj2aDGC0F95"
                "8RUrn84yCHAZBRey60zEKFLbtEMHy6GrNdp/svjDGpVmgSN7oTXEUlnfk30Zo/hlOT6G63qtuO3W"
                "0eb8/Gh/DhU16miwPq2qB+ThZgZGwN5WcpW/0DC9+9gVmG6I0KWpQS62K/v4erLfY/0GuDnlFSM5"
                "4skfEW8nMq0ORuX2HuehHCaHjOZpt9CevcYYRZWhh+OzLaudyv3dxPIWnqca8dzRSzDv3cwhy8J1"
                "q6QDhEdgD43h4rbRGExYuqVatiJpbSKhA9IrYFbJAZ/QLePM21U+Pvpe7HiQYZonctRrNmWcW8j7"
                "GzKxGS1V5JA2MA18Jbj8ZvzlbzM0aFrZCad8T3QRQ58isxhsMbGlcCzjsuivVfIRE4Nmq4DjprTB"
                "OGD6JhmjRiPfa5YTjoOLNmNeM9igbgfeYWTgUrB9dfqr1OOeMk4mlbjarAyCZLE6/lHqfq3tkJLO"
                "02pDQiBzxJI8bavcom/BPlVOaHGwiIAIVM1Ll70kSON4ptB1/3xNx2LYUw05hYODqcFilstwWFNH"
                "WszAqnRKhZ0GJn32/6MhqsnCqgXtFfWUT8USGfAehhYxWwmvPWMsWIDK+0nlhEjOk+rMMa4/3kSF"
                "uaKlc6L7elf9hkEMxvRYaRmFh0YoPHx4G7pUzac+U17Hoem6OGjtphoDL+4ytyDPquV0ZjFPVdSK"
                "FvsSCyLT7hivde3/B5rCKzISlDLhXwIcCCcX6TzXnY48c3d4epEqBmvT8hGgGf6yp1N1Nx+r9kNR"
                "CWDxYHiFWL/RewJXLuZc1mhJpda3Lg/wScdv1Lr9m3j6eHRTzVyBL381K3SHrYWN02LTYIZNqr8D"
                "WsPaNfOBXhsyhYh41dXvoedb23z2udyBpLZRI0EznR1MCWkOLY5yKy8srWY9EGzzzdJCD9dzYJ3c"
                "B/Mt2sEz57ceAnXOuqdwGPKB/LZI8GTjtPsTlxMQvi4mTqxpZCPfhgV6GqWtMd+aT/urazwqJZo1"
                "GiBJ93HFwMxctB3NhOEm8sQjBEzFfAXCycWCZqo7Eud+5gI1290hnEAhBSbw/iq0ZsZrSYe/XSJ9"
                "hVWqESgwlkIWoOlj49u10CF6mjHpoBTuPxScPlIkurQLwWeyCa+0SyEnNu1iu/HaGPNNAGpXtCxy"
                "7tI0WU4ds9iWLwBjSFrhzLAzxqInxQyc0edEkwH+Ai9ewsBm2d8oHxhcwMg3xu1NRAxNx2wAE31Q"
                "2wHomVrCg6wamlep9JAWM51/nBvrxJlH+jripZ5x/DHYqiX8s8yiB50tcgdWahvjLMcOrPbepu4o"
                "19V+wlY1chalEdLzZemTbA61EQYQepniI80PVTMEkD9qX72SWtMZa9VvH6hCSOh6WIZQGkZxzKQr"
                "2bDq0ies9X195LhcjaEmmXse3CdvS6hF6vX1K59Mo/ANyoSEE9l9PiKuIJMFNNLlOkdV3orECMbt"
                "pE3Loin/nALg3jynWr/gaX+qh0O1AkhaN0aTgBBqpiDdyLdrj76VR0Dyhk3f+vYIDiNBH5ofCcLK"
                "DOq7ESEOPI/Bqu322dHMIEx2bGZ6rfW9RT2GdkgWZzPaoR0S9KnvR2tPHu3+ws0Xdx1LRUF1Z6Pk"
                "2AWxdB3rMz7Ciwp4rIuuckWlbn008WhszWU2KdP1k9spGGdmgx3sljrJZ2g4qdX/RBf7rNqOy58Q"
                "QSGAu91MgEDwAACQeMOvz/QRXjHIg7E5531zqGsp+Zyz0AYrmhy/VyiYVihy9zkdhnhMJoWnJo6x"
                "9nrTY54kPEznGa/mlwfUFE2CLrxfbT4mDjli4QslCvquTK8ddkMtQ1zW9dbKy4h8B5ljjjoF4Glo"
                "HGioLl5oarE97/dbj1qjposBnZZNNCAoWaltVyo2rr/3QjupWnOguzlhuti3EFon7Ao+H60tBmpt"
                "/awPASV+TiEyZRknJpbtxiMfWZ5LPignvFbCplCZQz/T/HorjP5Qc+aue1V6wnT6LGICVWmh6N+O"
                "ex0R2WYOtVoXZq/Gp2OR0GqREKi06bMCdpfpJ5gkwbqJ+inx5xbqq/F9bESuB08QjskbO+/6ToUW"
                "2I9D2qmibW9zSC3070wPpvddUfd80M4hAdsjJBPsZlqAnbjwYd57vZc3Za9sQk2ew+n1hul8cvgZ"
                "Pee5Xn0/FDh5jLwGmmTV0ZYQWIt1/+T2nroMsYUcfvfuzgUXKPdm/qh0+b39bHICP1nBA4DpG9hs"
                "aGyVvJ6wpWeDDp8zYogkbAkL0IEFfI2sK7S3J/YNT3dhmV41mnJcGOFDmMRNO9vyDGzPVBJeyqE4"
                "OJgoREPtUwHumiZ4i5bRHigKLx8UQC6vBG7O4LifhV6CT0t6rG1gjFLf07B7Gm8hewpbYVmsve4n"
                "zec+qFCdC9Usc4XtUDdjV4Re3O+Wzk2/K4AxCPrFcBj8epILCu143lI9HaDH0Ulhzz5yBxx6dXzs"
                "Q1Ld2/MLNOE+tQseZ2AzPaYJQH3ZuigtHdsKOV0Q7i1R/NvuhBKjNeHoY4tlNHoLwcFSZ7r0jK8B"
                "wgPkgjuvYa5G9D4MeW8cWs00rRIoJkr9YDbd6/Hh5wbRBZ5rkWtYkQs7ruqcxlYXJNXozEzI6jRo"
                "cHVaFjAS05XGO7WKZe130iNhAwMecfOkiHKyNJbULbnalkBvz9wdnvBSXL0Z3DvixcoBlO963W3s"
                "pLIftXyHU47WepApjCuIsW+8iIuvYaPzDhGmyEnrkpoGIVqMru2GbGvbUztXXuFJYc5p5t0cPJrk"
                "993Y/6uybtRP1SIxMpV5OhSMvJvK1PVzztfaW5wOyVl6A7kgBVvDL1DPGLP7Hpkg33rUZ44Prz8Z"
                "EoeJ0jlpFEUNXHO2D217UFF4qRTdwAOgJWuboH1hxb+Rk9aW5QN829IbKAWXHhqkliMxBq6z//ot"
                "n9FYT8SneW74FLp02T4TFMC87dK3MXLj09uJYkcJRCfh5IPbGbM6l5d52nVFf3R23Yxji1kyG4Io"
                "H5UX0aDxIfXHZl+iLJLdcc4ow+267ynv395OlOkopqt5sn76Mn5Qp5w32mkJ91MeO15jmCTb+Hj4"
                "xJpYUh7p2uLKtmf2D890Nz2Zl/Dqiuhv7HMPhBVe7YYbrCMqdLSwWf5ljIyumTSP09mmjqtRbNYl"
                "KvxedpXDMDIYX245BNPHjlbeIvg1ObEBL6E1K2UON/LUb0ftWml/c9EDa45oqMeImzPKwRY0yEqv"
                "vPD2xPnh+fGxHjNMvqLH3ILUzoZgjaqjXH52ORCvnbD7HOS16zNBsKC4JPqIJSsL/5q0cE+GQI+1"
                "7ikQ8M1twMtMl3YeKu3Ebxk7E/TG4AlbrhmW91Y35XHYy97w/VsIU4dxhk5NcCDI3PBe0moZNU0n"
                "AgM2EYGrfhHzwjHRnJjGZtrxWOl8ttNLEY8b1GbCZ9pLmPUz0McoHeui02MzldnBldL7lrBPUG/z"
                "SaAFMzSVt9xzzDwxR8feJKag5sS+WNmWW031W5roEKUQDulDSx5CKkkgarQ2gOZ3h9QCaA5q0dKs"
                "AyUmG0xdbCRkRSU9IHSjoTk7mn1pTmG4vbn6auHLM9bvDISgiVCDYWBUYcjcFM/JSqf94dtb/hsq"
                "JdZQhxoFXMiWq5NVWOr+5f3QupxvNOdNlxEA6K42dCDmX7wWzenkfuewAVYKrsqIdnXO5Bmo7Hy7"
                "uSR9td0/gYnVw9Myrh7BHreRGCZGzYRdaR35/OUxepjcQgWaZZkpIrkDLypvR7OW5aAV6RBB6j0e"
                "NKQgtU6rvXURZ33bk0G7NU+5LauBId3vjLyxg5ZUX8v5Ldv8hpunhRmy/f0lUsaY2Nkfu3yDm4jx"
                "qdXCtlMKc2BxCva4VHS/wnpcz5QlByccSYMx+OHcYbrQOo7mmmVvuR2ZimAQqEIFMtKwcbY816lW"
                "N3WTJd1btL+/lP1BG3xueOlrxGCUucNWQ8jWlyrpYIQfcu8jJZY5ZoDxDS9kzYZqZ8nlEL9jmDhz"
                "D8UgihE9xpQV513GFT4jbmRYUSUKrSTrVqODhDGJsr052neUFjLS5EnMtGsR4ofWQqg27rnf5pnO"
                "3JQFSDBE7BaUKUQRS4iO7Teaj6n3sNEJqXbPwOZLdoHxuvqcrZRTYm5HMyYcl63DQ2CEZGgjLm3+"
                "Vk4HjPhWwp8jYEbL4dHetS6vTdTtTOwLv4fPTAYoLU/Zkh4yxy7j8UEXOLD0M1vbApLzJAFJRnsG"
                "OqKyCL6tnkznWQMCyF009Qxmkai2LJEw8G4v+XWzaBxIhtJY+HDYvYEy2IghH6UsPk2rfPD6DJgB"
                "zycAEPOQx1hIsaBXmylbrTdYv3F44kNDtMAETsL3kl0AMG8filb1SF0A3gEppzUzijym2KFkk7Ve"
                "G7LmQ8xSwnGYG3AajzgyfXnGyeGNUNdy2CE2fBLc6x4Q9ZSgzkajM43XXW7VA4X6OgPcpPpZyxl0"
                "zBQCz/tltsOhTL0VYBPal842Ab5IpgdIo9rYN3HtB/zLoNKM1KtN8xEMDLhjrlpNsBZs6YSvwtET"
                "JtpyGtnfRTbbZXKAbv32Ruf+yKWEnwlP8XsIlhstfFSEl3SrHRK5Hc2Ce26k2uPRC+rZ6rhnvrSm"
                "mpxNHPBq5caV4Y0yMPkbYmZJ+63qmxrLhJvhsK3bBrxutW3eN0XL760ACY3HBCASc4goB6wesobr"
                "nkNtrZwprcEOevokWx8y2iamuGXbSHZi1OqZ24E3J6BkTHX24iTkbyCsU/ei7WxvFoxY1KlQcsuQ"
                "xTBDH1brT+zffi7RWOFI28JxxurH+NzFT1GuG+ft6aina50JyBGVdhExgPeea/+nbV7Y+rHUT3hg"
                "LgNQjIAlOJhtPnPrB8ic5esN6mUxsdENP4R5l1/u9bKgHMZiI3FDPqcCOjZh3IqoZH1c6sYpW2e9"
                "H42Jw7CJdTbdJ2FDQ7j+0tZ8Qlt4bTOWYwSMJ2UDfO5qH7x/bDna1t/z6Ao6r3nBnGBZcQAhwnux"
                "ehyJQnAaS3W7zErwwrtZK9VL+tHbWR8K0Aeq1UDNrGsMxUExTmKzG3Sv209owhLzMzQtp8Mgm8Fm"
                "p8U4788MH55KF+KsT/PPqjFPUewYsTHg1orfaBNhTK1i/4cXlOl6QczPTTCZF9+iJz6h4Ua7kELY"
                "2KQMIZo8NiyD9ljXinJGO7ewdHGANHwLEomcQI3Zk/H90PkhEm0JrwJXdVIIoRoWSTYRsZ/zSLwR"
                "7ecUK7oJlsy0a9xFvDZ9T+XQAwDpIElMUqkNHoCumU12jWTNGfRUT+Jmnao3uNah7Aub4gzjKl10"
                "r57agfiJ2ZPCMy+8JMfVCyniYjg6CVxa55L9fDoH854pLVRONCaHPbisTkR/bfpwLwVZtt2vQ63h"
                "yVG9k1+WLGunryshN3qjz/mrKbIGe18th9uTEJ34LSxlrxGKaKEZ5USXHr/UZpyY9rd+rqrwSlYC"
                "oAHrHFoYNTRYUAY9mgjs2uf0Do0ra1xOZngzuTpQaA1NGQlCyfs15sMBZJBUUg2kx4q0mNGxccJx"
                "+bS9ZnnrmgdiNFEwtMw2IkjmBl4CTpir1bMpewpBxZryVKZBBAqTm71gO3bgLbEhM7phILsJHCmA"
                "nKRFA+l0Jk9ii4Z3e4lKtSxlL4hQrYK6Pzg9PJ9DgywN9yUfg9HmamixOa8uKKYzHQObFltAH9Kc"
                "pkUBeCVirRczfFutgf4gsPCinoYpfJPlvwoyMzXnkbk9yVxRDmckjZ4FzaQgs1tp4VdcNXepETHz"
                "oj/1B4GF5woykJva1i512lbZPEw2lsZ+zvzG5GIUYRqa9HVyHtAK54wm9Vap71wOsbI61U54dm7c"
                "G4gg8FbcdsfUvea69Usq5kpasYCPYil6le4EZK55exO1A8tJCgU4CRqmC1XQciAcl07b1zcfimxD"
                "ipElBEltvrqH3Hj3CLzmD7uc6NMvHdZRqOY5Bw/mPpw29fKz5VCVREJkL3rUOQcxx6dWyfj0e0k+"
                "Y75zxe/OPBufiPEk0CKVnQOKnLS9ac4uBizqSsvJfSFtbNt4rusuEz3SXKZpDZMbfrmhXBnGUAni"
                "5WUNanfJb6dzDLZ2VlgJkpQxb9DvNQBKrOm1P3c5nGWs4SvNk/qeawjQUlEMq7S9aj1koWCkj0PA"
                "O88RHbZ2KhlT/fKB2gk7WKeaaTBufbJdoM/vyRBtrcYu/XiQE5tbMC5o7ZlQbICBbe07Ymj6Vg8M"
                "vkqSYszLdjbYvdkJU243P1emLyL7vfY2utMapd84/4G328gs2Rj8erEPlg+v5vRD6CS4KfZikTpg"
                "lxIvJdH+lJPwjBYO7WafUIBrGya/yj7qp3YPRoRFw4vbEiaBSx372Cl9dJL9LvNRMcW3EL4LraTx"
                "8qB7krr/CTPvJy2HfXmnHIacbZvFKZqqYp15NXmCveyJ811I7mIS3Jo1Emb1NkJj0jn7a7fTjho6"
                "M8Qz5xifiOEa0sVdpGUv2s+CJwjMEoNjbvOBwWC7M+0L8YL2ek7HjCGevhYBw/kIDaG37PSJtOYh"
                "+teshHurUMzfRItpfCW/RwU6WWXrcvTMXzeY/ESCvxOoplmqQeLGBrKKaYOv4/Mgo3CfGpV9winM"
                "E21nIk1w+TabWlgh6ZmKwqsbE8bRYTNrWGFDL8RvJRsVWxsz5+OBhXCTmOouSz7W5DnMwWgZFfQn"
                "5g9PB6KDg8C8RBrCObGaGDrvNDPXQ+IqFBVLKP9VuYlTD8Erztz322ynvDsJn52cJ6Sp0/zQ1D9N"
                "hMhomHPd/q7+m2PrqeQ1dlcR4axKN/GhdSTLl2Pgd7BeB2Ni+r5Nk3Ixmmwft9v+6OVInnF8cTQF"
                "QnXa1drxxRnX0vrgz8QUHiXGG3QyZyGgt5yiYes8/X0Qy1Ea56AEWPo0UyQkM9kme8mkHldPrZdz"
                "MR+guQmV7kS2ouJ3T7GkeX+ir8V87njvhAsz5svN+Q1Sr1ZS2VR936+0HNop5BtqaU494IkSVofJ"
                "leVrXbbNvRwOQDj9PfjKec5IQ+9XDTahj1x3+lnagb3NWBCqNXnyRSicE3uMge3t2d9XLw4U6aax"
                "QNIGVKTwprhgwzW9N/Sxkh8iOSG1ZGM5CByM0ZW6Cba9nmMJcosbN8wEfEQWdCz4i9GilPfKx0Ee"
                "moXM8bDe3wXdtKBKX1u/yqHVFLI3CuFUt+HEG82un3OV5+z1QJIkR7IRDqkmlNJAkDEMzZ3e19Z8"
                "Rkt4zpMJkRcJIyfjRUIWavz7/gK2dVmv5RBHyaH0kODzAg8raGRZC1k+Wl9zOb0e6ZNMnVctHIoX"
                "0/NB4Aqmpe4l21GjCXKIgImDMiPBqFAKpa2dJj0hJrxEs9GdDKFP9zDC5GDxEFv6hgJaOhl2WRKl"
                "3IuspjK8og1Ic02IvebjcXo1vA1zKA1UzrUgAUpCQXY36Xvjs9q9xH2uoWKfXe26wBuioE209n2T"
                "dyKl4dWsIst3NyS7TIWIoIAyV9Ov3bWN3IJ+cV82AOFEYqQkFhsTXge95aPevAHaDg7HxJDnHYr5"
                "5WSZV14M2N7KOZvaW+mE2bvUFskSc1SWIIt9sP3Nv0NPSNBpkBjGauHHBLm9drniWjt0uKloh/U1"
                "fsu+s4wMatLbfX+jflRsBarEPbc5htqwM025gi2IrjDf00mHzdRYUb3NS9h+G0ZvzXxL/dKaS9L7"
                "FMy6ikExXNz8iolhu3mMMbSGxXrnA9U2DRo2nC+MeQCWlFWE1C0RW5/7if3Dc7Iyyv1ObU25YJy3"
                "h1vF4gn1rseOY+YhCL5zndbikX+gyVYWLaH3fDQ7U+cVnDCRoXNPubU02XjH7hD08q7+B2UoVKuD"
                "Qm/oOWbC7bCLzYrtFeuTOPSoxkoQ7e7hIwakxxq+Qpe9076OQjdcNhLxEf7PoMy4dFPKuwDq/a10"
                "E83CT6ddV78VAtTVYAc1l6OUTg1TQkNQwAux4F9Sn0iHJUoLjqKU6IxxZEW4TAlTv25MPAiEf+/Z"
                "XJRcKH3p+XCXEfKcyrdHvcFUIc8PtPJBSkkORWcwWso1ZrbVh85AKjW701EGrPYApaRnbF9Ie0iJ"
                "Zmq13hJeshp6lLeUPqWUj7LMwHQowAmzGKUSBo3Oturb0NTH5l7QBu6AyBgFBRRnWlTQHS0GJQg0"
                "gtaa9YDHZAUfRikjyywRjB2KIr4+YzuUXbXz7cExCn8zo8CkfYA+uoIQpdSPC4zpnRhyddUJpX47"
                "WoFplMB9nOiM0mOt8Y7vxNNNHdMN463UcUDL/v10RImz8AaNMG1zrHiUlAkUFH/Mur8R8bFjDNok"
                "E/HptwxXV/PW6jAnWYseSZOM+wCVWoamSzdx8ZimN2BNzf1ufyfSs863d3QwPA8+qCuEhzPjiO7Z"
                "BJIvy75VaOQpl1nBlTHTGDxmtv6VmgLeZb1yihjji8/6wqeYMEUgUnw4rF8+fT22fke/do6LcGCU"
                "BKvkui8jSnTsyuoEMQCyaekUCqpDg7MtQ2LdYe/B/OEZJAufG5awrbtF2mE6mJZtX26RB4LC/XI6"
                "uxlhCO1Tfx2kipwdo2j76ZhOgnJdpgyRufLELdSdR0eRftmdzN+IIvgk0nHLG20GaI3A47R03meJ"
                "v1Y6/RydQ6gs+ATepE0T6SekFWtdPSevUoMSWMzLjH3TQDU1nfwP2uO1lDgfINJhFCypLXdOADVs"
                "mgr9o8plL3E5wT/Ct295+0Lz1f972faCLg/3jrSqofunkYncwFbINssjFur3seR2mjO5A4+HthYk"
                "PiNvYlCOPMPRlHY2wv090kcma4NomZbTHAAate5nYdNk2Q8rR0OrK+OMsFTLGid3PmTe3ltjSXqN"
                "e3y29lH5hKHVWy44nuYga6Tq/YnkbT3EwdpMwEycWwsOlSbw28olXxI5MBkHs1RlNpZvoQ2M66jv"
                "3FP0VDHID3mG7wy4DzADKCCPVbm+yHzQtozh+dD1sYKtATU0PVGjGrYd26UcUO5cUb1d4Jfsz1Gm"
                "iXH/6JcV69nMnj+op5lT7BEVs4cSpxqWXi7vsx2rieL3p9mlH7cxlD2yZTHy0aTv8Cb9DPNwOuhU"
                "YaKphhcq9epOBX23lylpOnVgmjPZIvNGAkAjxiodMa7Jflql90N8njHAu3nj2zJndWELfzntejDt"
                "4MlCzN3gsMuUhusY8+ia9sFUORDlsLMJjcfeaTILOChZVtVZt+Sy5jMrorteDtS2+9RcBgxZQFNy"
                "h4K1WP4K3HygvHcMu4dGkFigR+JtWNwIdHJZuXxJbLP8uIEdmEOC4qbhl2vvtBmRZh8lrccy63iX"
                "Mn2sDYzQFfPFvtPlXbZ3QcRAxzaJkDOngS+YhJrupXjVfhLdecptpzn4XG6TDZsdANkua+OfSe9r"
                "QgXAp4m3KynYcshjuJb9kM98Hr6w40HxrpHJawSmjLquymUzPZAUXrQzgu6Pi9djBXUUtG4WlS4f"
                "KMuxIQfylzS1PbJB2zzfKX20drkwH8QTXo0Ux2BQ6GAST9Wh6kKIqdXLd8qnzjmCzlPAX9U9njpk"
                "4Ww+Xa5Z8rmUgoYFaM6zec9xwshA6T6i/aXYzvX9lKDArDCDTePFtF/xLpNbjFV3+fbtlPbCkKPV"
                "NO+6PvW4Qdsp7XJ5PHhAPO58wYSLTMDuKnUg4MHP1Uo6pA1GLjz1T8PTi+2FsGU4OzAV+o65C8Il"
                "8ZT3GK8RRHajvUgxUs3epIXP8JAp14q0ST2l1Ykz+Nfan73I6WWMse1RUy7hEXh1anWPhdrzjijP"
                "CAxPkUAKBRuoghnNXEA8t91mxrd7Q5X8je7ODErh1WnNy2jLBN/mGvRLeV8p+GgF3F+1LXvAGOi0"
                "nE8NaLw87QFwB6HNFDzZEB0D4cYloy3yXbCGZ7YQD/MamMvpkYflGMUsJivgg1M7ayz9lK/jzxmq"
                "unOESIJ5X73Sq/lSv9Z0JiCiAftn7SETVQPIFCfNfbSe9wutdObIbfoCF+q5nRlIvECNXC97/0FZ"
                "4UU67qxZzGHKHN0wh3OYdpp7h1wCQH1HRdXY9SMfo21A5S1N8jkQuj6jngCWDuv6W8zBHTShBkLi"
                "Y9hAt2L88onycbO9pYtXAgSdkJi4qZuUvKNpLV9eIaZRQVcrO/MpRpZj7CKz+22XH17f4F/OeMG4"
                "xpR6HiEJyslQEt12Y64ecvStFUNekiJbNFniBFs3iB9fIcXaz62TJtIXDVdjm4NBahm3peL7p7f0"
                "tm0P2bIAf3zaKXRZw2Sz71jc6G1vdPasqcX4fzNDCHAX3C28tktwb3ye1zTYwS3tesioNhNrbR+t"
                "Xj5Qk0MOGaGakRTj6pWDmMYdXQC5PqueXW+e14JQNSWPeY5uFCewS7vs9JbfvtM1ZU3hQu5jiI4L"
                "FXFr776HQSi18l7teQtYhY250zvDYtKHf1JLe3e2+gpHvFNYk3C9K1MLLRAN++h2safL+zxygAC5"
                "Ag48fcpyRP4Ag2In4q5F+3FrXG4VXb5JqekhHsPine26LREp9XTaHGfcOwkFgo+aQLmyWYch5xGS"
                "y46enQ6baKYu5dUSddLVoYAtsNkekZtj7hfR+dBA2xe+k72GsxtHmXcFCJ74QrxSUwkOnYTGgvkn"
                "oWaCP0y7gFn9YEDPXGEF3UKZrV4wclPzPSb9cqp6Phui9NAsNUSyxg8t0e1zmwjr2+xY+pzM8Dqy"
                "gAQzA1Zko+yuLVrL5VnrWWHvSRLlYCma9KtHg2JtahsRv7TPe3s/tragHL/am1uu50tpkkUuC/bz"
                "7YRbPaVAg23wD/K8UCZqumYAiVI67KTdDN4uFxMKN0sEHmziuqom2pH3wnQqoI2uUg1uso2HlGng"
                "aaF6Bxd6RnR4IqMPtUFFU8YYjthl6vMBJhCqe8UTDK/cQvhiZvY2aYYRu9BGuTyiHnIxDHuqIa43"
                "VZTIt6y/O4Idx1o2Hx57W9Y3ZQCtBosju1eIQsi29yNKp1NHBEtUarulFKAwpFHrJaZSqt+TgQU5"
                "Acy9GgKrGSAaXXdUO+p4m9gtZr2D822spgwLc+Ps1vHG22XV/tq8564RBhQO0T97TwSOYARmygqn"
                "ROms2xAe8iERYbVDdgyhGdZo1kob3iCiI2E7JGWkIZdg1ANwfGwI2y2gNlhIxMdTUp6hQxAjVPhs"
                "SzryTlYymzLI5roQyYkoyoR3Ul3ejGCIFqvLqxFLLi/gy1m+e8vUjCu1LkLbnPlxJwlplxhAp6NI"
                "PAV7MkeTPpnymTdVrcH0ccGOiE46ThPbkBJNHJ+hQCFk6rh2V1+W/IbCcFwu3BBdsk31hTxqDomc"
                "y9dqp6LAOeToUpnO4DbqBA9jct3ZvOsAov6NZv2kUqUyZ+FLRcvQhWK47tYLcXqXs9vFAi9eCskH"
                "i1ewuFW7p6iPY7ZZEPTcSOK56YUomqFRDDiaqsg5PXPvl4/Gp5MVHJB2TjqFH0C4YJev7tuEiojl"
                "y/6L/XgODjxNTc81t+HSYunymfh8RMnoWaBkTtXDEuxTMpaGmiDaPrJ8kAQ6mSbE/mNcQcIMz52j"
                "dEMdxOWwOQqUq+CCyesNMNhqvoNLbvvW5nqcVTMUl3MIzJl6YEQxuxJYrG67PHE70oKzOYh8ES93"
                "FZ4S4tCQcrp8rv4lA3d2dQhpYA/TXbQgIBAseydJOiksKeRTBLqEMNGBnAwc7IpcIrXQYWt8ytLn"
                "ELAqNjcM+RhMkrZLVvGKB3Ev2kBgJOrE9qLMbg7u1SSX55Rjt59peZAkdD/KHMbUBoMz3ZU1iR50"
                "HhXztpFTeh6ExM2RhpY3AE3yZSP3DpwCUTbcnd33PUNByWF4oXZ5peVArqNODkSS4CeNNKW2+ZYN"
                "2r0kqs98JV6oveR83VEmwgoJK4Nqit2xl1XbiVQUlKJywBSjBMtQNVdvarBcEl/5FkwBTbQm4X8x"
                "fj4qQTEhPL1mVPoO7vPv7MXYUlrHbJYPqhCO61qN3pflENGEaFsED8O4Ou56ci2rtBtPpN/I+W6I"
                "9XXZImK3MnAEuZBx6YEM8XxwFsZjcO/rxeFMjHl1F4O7YBKkeq5rzOi8gGwwngq2tZb/C8RF16L5"
                "GzdIDQXzmKeihZe7sCJv22wiLe9JVTO4aTj1ZqN0h7OInSljUO6zqc8w87ssF/hQStymoCQOZsab"
                "KO2S42n7hvFBC+c9ngRHXHGKW4r65WjqkQv5LWTHGO6/PTtbCahR9VmOzmkfz5zOjGTRbJcpGCzT"
                "pVg8Po8/ossbzV9BfXe5aHx5qH5mr5My6LN+oHhTKCnz+T7F7Fj0I2wuM6wX/atV3WQTesaNeJ47"
                "lNl3bLPmu2VIXUNeaev3eXF41CNfpDUqaBGbwjoFKdcqX5O1u7zZfCYXZ2cqvg/6rkU5LFbUaKZl"
                "3H60w18+0yYOORiaWn42qxmDHRBKKZerOdfvOCeGrRf8PyxOozVDUDfP/ZJCHnpMjD2bIbo3laOn"
                "L0C1uedm+cRl0X5oxqZxneYiS0M6OMTWds5m07O/V0mn6a5rEIJCCxi5hRI9vHZHzKINTtMTu4mX"
                "7xa8rdlUsNQPlnRkE5Dlo124R1SOpjIo8t5Wo44oIz5AoxqU9QsfkB64Eq8S86pQaQ2if5qytVY7"
                "6kdtFyip6HvQ1+eoQy8uQIRxwkoLGxzbVXmPY1DJb24BDbQzaVszchpjJOwZb9vsUirltMjVsPkO"
                "IMmgaIz5kFWpan2vy7L1vbMhatIoHmEXaQp9sB5Wx+dTGWetX95nO5sWQxuKcwtkjm+dwwDLU/Na"
                "d1ZR+jk2OQGumaRDST3Mk8XvgUt98hVV4k6cAHd+ZNOmpwer7vBvypc3++A98WLiH/q3Jc2RBI6R"
                "d2OgOHZyeU4+JTUFFMsJz2Va/DESa5nmyKwkX5aVt8zVFrJduK3VxRShAWbWu2SNxP3xq76f57QL"
                "FYNHMSg4fnMBPuWKb6M0oZ2p1HymDiTRKpY80R3E1maEwGKQ2l6ynCXokHXnmMCy7iymxdhoPcY2"
                "2o1DeiBLxJr32WmRK8I5loSzsWPHrnd++TbtVJE+B2UnT3FLdHgKaNBcLxBv7YfaareMEegUOJzx"
                "V0Ohobm0Wrrcz+1AfJWjyk89vAPVlE3glGBdznEpbbIRveJM3PvYAhlMy2Adc06anW0ll+FQetB3"
                "eC6kjRZuXPO2HZGsVlhQbuV4ogdth9fjbEE94UV5h2cyh7fQNkwgakfDtj52iFox+prjYfC1EVBZ"
                "+z5D7bXy3f3+BHiZotgplkOD4sPOweB2Actb+cZAvWq0d9p+YA4Ft3H5pYuHN1Gr78el/E7OOE5g"
                "jNhgMIYAjI5iZneX7KmdouXBRgDNltc0vIYJnu1UvRQSrZ+MiXLI/+lsbpkVRQXAYyofVS+33RPW"
                "xBNAIhwea5uWGTXG2fzst8vbfGBLvGTDAijAVJMfJ0RqhSOhXAuoByOK5zyUMrVCUl8dAjAZWF3j"
                "g7fqFlGXL2GOa3jCGEqQUCyiQ3uJHZIoVS9PqidlKbRyIIMemgB2cMFrMHDfUpILZNbze+jEyoaw"
                "cIHMq07JC6tILIZe5tCon+qy2odCURcQwnhezBNhgFSZdpTq9UuZQm/lB6MJi3kfGBWUUf97vTxh"
                "e6vfLADwudVpq4Xxtmb5Nxcztb0823srJONQJih8oPYsNCXRm38U0X0Lc0qHbRuasrMSwKMBItDn"
                "AOfK59vWsgdqKe4dAMUzXQEODZEElZtaLyvyG8QxB8NC5kCXSZs2GGfY/Xs1GiY+9Z6g6YKrsBp1"
                "4Sr42Eo03NIeA+ekb7633eke0TTIvplWx9Kijs32XH91fje3OjXUxnK+njWsgNuKEZzNXrbu5cpR"
                "8c6TAxYFjAEL0/rbmAvFyDyXVQ/nmjTIldJojdwxkFK73dW6P5effqB6RxGAKYXSh3WpsAvAWtwy"
                "Q8TpUEM/QpAWXgKsGT1bt7IxM9z9lE8oEC95dTxV1HD3WpwJbb7usth5A/f8QIN46acu+LnRpxxp"
                "g7/cgnaD7mjJxE9jx2e/orhio5tuu9/xEPNCIjZezOURj+QeHGTEvYvjYiORMucaLEW2TojuVfVc"
                "khM3eYrfruYbgRalm84WoxbtXfqFG8X9gffnza0uedep2eA3cuvt8rjf0e+6NYwKlBDULBPOUisN"
                "HMK/vN76DWlf3GKws4T4Y8MbDvLSrhOYjpVZ+dY9M5bQirKwB+dqtT1cR0Td3VCm/o3nBfOVUR26"
                "EgA3tFwUgzm7G858OJsR0nUa+b0aPuzyJ1Yj0wdtRx9iPtXDu/Wik6scJHivcRv7sILZEF+elA+0"
                "mSjFfR+8XVMtDIt4g0FNSPbynIfXFM+myxLdN5pdC99x715ueWdHkN+x9Rl1zewG2s8MslE3huy4"
                "vzYBgjkfS/SA+tcCZXVuMbhRngtcFY+Yj4bZw+SDoe1lQu0wRBufzJDL3PXynPW4/qLQkAofTRmX"
                "AUpQUZQ6W++X+Iz+4GiwX9UXTkXBEAP8h3kTaphPHcx9bAFTXeGH5QQzzOQZ2UTMSnTfg5IObLLx"
                "CuEJ7QAmJJSyXwRgm6/16BtG2Zjxww3obuiwEwqSBdfLsnzUYacgaEg4jmWZTayEV1D7Jd2V84kN"
                "NKu0TAOUPqF8w2sJnpVrWT0UhsSUfQiWGuodRmaQWimaL2ueCrYatoRhEg3ZQZuW58hhbFKnXjhV"
                "LOWdOYbXtYF/8hSWpYJc3f/ggg2yvB16KsFRymF/aecTpzVT9LLksl77/yu70uTocVx5IUcFiYXL"
                "zfr4LSBBkbarLHy/ZmLea3ZZokggkUtyaGMVFQiKQsCJvOAFcG2D+tZfvW1xM3HGOg+cN62BWqvp"
                "ZlFlmB7z1WWPb0lKVqCFuDAp3O6EhNAqGS46x4aeSGqWBMMw/mEMlFBOII5g1ttV+l6W0j19g7Kb"
                "aA3uCJmAxnwUgx/2ZpKEyYq1PDDHjyt0Bv8/bgHf6veCTxlk5hQUyql5R681CFYgpJPNKCL5BwGu"
                "G6jxytAMjv5q9ZsTlZmPpdtTKqCVzHGMRie+WFqE8Kwhm55L0lMOMwKdtCzs2pqvhRd1IC97yY9p"
                "MD+8DMJGqcVg+Qseq9X2DxkXbK84H+Z0GCcjVDIkjmSeRLDp8gtU6/FNask1ETCVuX3IDABFppRB"
                "xGaMsGFmekOA+OnagRSlgO1MisMLHxLPWtjwMikl20YI5WgCJ+hux4zm1j/1fgzR6Fd4xbtv0Yc0"
                "oOPNoPwYrgrNlLr8dBxsElJJxqQ1KFB5LVkjadBxHKpb3kSqqbmc1R9gCUZOnHH8ALc6cdIK5YNF"
                "Rdr+STlRJ/QnNFaPi1whdBF6UGfplyXEpxxMjNI44qTsM9LwuzJHmJccj3Wki8Yl3BZIyKY4WtJx"
                "lZoeqx5gjM5/OJsWJSvy2Hw0E669FSDPPkPbv4UrITSBBochzlh6fhtTdotl3Od9+wMY/xVV1suZ"
                "eV1Xqe+5hsag31NVavRwrkTjUCge7PX2BHzP6SBA3/FflRrn8jcAixaSgKOM/kswjPDIdD0upibp"
                "0E24lFWNJJfrYYYBKzxj5k4ArtQ0zcge7uehQSq0sExMw6vnFHc+oJnWUliHj1f90uiRY2p2I+C+"
                "2VEwWz1eUU8JPRrecZCyXXwPDdn0gwZQx73meEzzhGFH5R1xIDitpvfSllJ3vKSZcvO9KU91yTuM"
                "64HoIbMQEyv796bvKQc9Ai2HudHtkDBwPiGrcMdPVnobb/GzbJphbYe/3J//XDYGLhveD7LTw4P0"
                "y0S9TSg9zjxaGcVkGZyVTIm591DndJTpVy0hF5p3AodfWH16U6btuKXeEB4+8V3QNvAMwNSi6VCp"
                "eGxkvf4vx0ffNceigXtDzMF8Xg2R9/S/YRQ53lJLDwmAOrUSAbEWk4rIw+qhQ/3w4KRfzIfPWtQG"
                "b9QgP7ggE5NAhA2XTcyjPtLqFrtN+pLcRFAOAdxgVyuY3+8uAnpSOrhSObUG/2OswOrKLSKe9u8d"
                "ecsVkLxpOXNOG40j08Y4C1oPlHfUHMXgTjjlm0kYQblCHntZDpU3Dcrn+oD01iNW8jpHe8cRi0/h"
                "cLamwVmuspfV0F7VGJ5U8ysMMyOTu5Buoxwa8r45+aH1UMgdggsw42iV4EXQgZyNf5BmIHMtJhAm"
                "y4bMScyYpJov6z5aR0uNOWyu7CdVyHCuH7uinbod4cO8c/ZRMFJh6BzOHroIdYY3KpJPrei/yoDj"
                "ox3jz6LqR4SKnzGRpuHZuaCYFB9RvOhoL8Z8VmbzsmKJmaFhsrCQYPL2h/UYSc2SrVRszuePtQRg"
                "YJ0QUs3Uw0Vt0LfNKWimtO5200xMfKB1tqAW0DicFkGYfd2LUoYWgN9ZV3CDjY4Ff79noBY5NtVM"
                "0oyuO983upYYGdSl+jRVkaC/uBeVhCZ/ub8GRVvtHyJ8ZB2TlO11QlOfZ+Qc5RhRuFEv33w8t+vC"
                "Oc6+d74RHwax/jSVl2awRsyiRHDWODb+7EnI1M8+oLlR8pvDh+ucizkvipkIH29pZE8U4yjBrfR2"
                "+IBNccWtS42PPTofACQOxpaEIssaaVywbPb21zOl/ZL4l2/EZ/tbRTwYr0lsD3NhIwPL9Vt3ncql"
                "5rFdjdtjrFWBbnPxk7AzHctSNs5eMYTWCEO1i1Qc6Soub9brS9sbiwsn4yGhydNA5mwMSTHeNDbU"
                "mBtJ4iL5C6XL4fHsCldcMewG2k2PX6pJhqGPTNoGpVyd08ElcKR7ND52QUuU66Cu1GWI+UXwrUR/"
                "WizE/l4udT/VMMK7bvnbiQXwSjUDLlP6nWuO5JbyUoLn4pN5RdW/MD0hw79M2D2PTTWzcQEafIYo"
                "Vw0vh0eHBWh3M/S7GxZ+l5PxnqUMZzwQvu1Vww+yBz9sF8Bc6z/4G2Ds0qJcNxosqPTxL+obp+FK"
                "OU9pDaOTwvV2ugqZrnX8bpykdS+bHUUxUuSlRmNpGcOA6CO0TPYklqs8NII1UuNaeLKbMNM3vMm0"
                "6Dq75/ET9R/8EgJSxbJqD9SHE85PL70dq7YHO9S6kBkKk0WX+/ZVklrFtiEprj072IDbedgOOKcY"
                "nIPp+tZvJ14d6ebXP6fbfd9Bv/kFL5LiCp1R+Pi18/nSt0O/xLOLdNSFeQSdY6OTTOVh/GZRowUz"
                "xriVOWLOy3BfZdE7k7wy1YfrsyHeDl1omJybpA0jInON4eukL1uIwUQpMu0X9WW67++8R+kk6vHc"
                "Q/bMkYn/CTqtkCOGrnmGtKtExuHOMa38ziLiI9a73kbM9K4KB4MPm7lPWIfc62ryY7/vJY5xmbWN"
                "QBKvwt4hZN0IBVP78/f+OJ6Ax8ZH5WgKxjIhqTt+7kcU/fesJ9zUb4UCVFk0UVrr5koxjawiR0N8"
                "RugcXUYbmSbGwGmvxnRssJlCOw0gYnjfBupnEB0QFikudT4uKC4Plqgr5fHWTRsAA/slc0asJv7c"
                "O5ZT4TPLv1HQ2SPLBW3/dNn8oONbZXo4SClmuRxOZiuMxC+O+nIX9XsxTmrwYTNRl5u4yXLr7pmb"
                "HsXzO3+I3zlLGgzvGv2yeaKiD2E7ErpN5faOZ83GHCKXvq2cpTsVxwZR7epxtpEV83N9J5Cz3eO9"
                "Zr5mAUk41Dn42Dz9Dy/pnxFwAwgpkjjUCnH0oMOjGFovx+8cjwwG2+XwLwxapN+eA2xYg3iuPaTH"
                "vpzp+QOaLQVjaZqiO7j6JreUlxPG1rK/mBGfLID97bQggJs4Em4w0IxS2Q04S80SQ68LDyAcuKtu"
                "GACKnViYz/h+lwj9SfevAIzroipatwi8QE1MUFHy3IslrckpsjG4Y7Br2WwhlTNPxfpS2q0yS07h"
                "9EUcQcW0ekX1rVABH009biTRXKqH2xC70wCgYp9xOsPY/P6v3dTG8UNbevJYgwSsEtCTlYwz7C3s"
                "+Dx+an8mLmOGx4Vutbl6uTysm7OQnE2q5DcWEe8lSKtRUoxJnLoSOCR5HkM/+NAsuWuoWIwWXCqD"
                "X744prAY5C0f4c/siB83ETRovPYoRUSOIC7k5BWy1uenicsXiSvT9iVPtOD1hjju5ejhnvTw60ja"
                "kRUMhPtNEc/Y6ejglT/SYL6NBcOiFvcah9sAm+2LUX37saBkAj1kBVoE9d0O34h7r44v9+PbSaVk"
                "mEPlDCuyDVx4x+EmQGQZp/uu1MeuKIhoy52zhSGdelaxxbUf77hnXIRt9t/RCIQG2Cokr+PJ/dcH"
                "jeOPHinvXAp/r8hMrEv1EPyQsk2EWGcK/KfIWqlIE3NBHGINGnloINHG/rmVBJzs/n58OHJ7/ibD"
                "U2ZYeVAOUgm3mgtbAGvWM2tXaz1uYj69Dp4bN0pFA9BiPpW5Cq4aLrdkyCzbpPr44/lJfrTin0P/"
                "aUQBhUYKCUFyXDstmXn2JQyieRsrTgrkWb+zX70fu6hphpohkRxXuPHt7Ya+onXnpB1jCW5/4d7f"
                "37oiHHeulLseLYGac4Dncx9d0C/Gw0c5OUijFI4cXU217pdbdxkonbu+ffiOflBTGoZ9KwZnRcRI"
                "cWNPkqN6bTOtAQWFuY44OCmmCWaYLDab3H98L6k4FJDPYcQcuZbX0YHQWFjd8GF1w73+iSj9REHA"
                "YQ6M2nzT4ayARKBeDtzrDQHi7Z3uLQwqY465n40VImNPjP/C5qSzP/7OD/dlDUSeliuF2cQie8f2"
                "mUDddi8nOTTRf2ipJ5HSHuwMehkkiee66RA0WxeGWiuX0ZqAEXaXw5oOOjhf3HOflxH+cFDdpRIG"
                "FXFWz/OZ9kxjuP7+EcIxA1GD+Gc79yrq5rFkMizDRctBd6RFIFY4aXuA7cs9ju5l83EZ0LsLaNNm"
                "d8JhTue2fJvzxeOjF+WPigSs3NBg2ugYNuQR81wPtGLURygAFv48bj9THNFwDqzHUvSMUFrj5mS0"
                "Bf+BTlXioj6SdXhwikHqxX9YZs2lUA/BsfdZlv9Gx6/MA3WmET3jdcyWRCpOkGn0+3FoyvkN0eG3"
                "OKrDujgMbC2ApewpRTssSXi09O/s666vAzo+s1yGsoObK0/neZSOnuQlQ7wo0bcPvvONvevuvJk+"
                "/Jbk8N+v0wP7MoRhRmAgjH2qT6XKUUKMmTAl8RsE03zogqyTakGhsNq2HjjVO3bD7xckaAdDXmJx"
                "uOET5BYc1yvaXDz+xWp4V8rjRqNw2DJVCO4gdqyX+3Yw5/mZMP4zUglf+K0s16Wy0eLkC63HcPdN"
                "IsanSx52EbXFl+QmtijCTRJn4MJxdEz5BxMFeMM3DCY8/ArWSUb2MT+aoyqbmg7T0y+clL0tnBJG"
                "Jwqe1yzb6oNny9qjS8Bet8+0Rfkgu74axZuqHC+tJ5J4Z1xHtAjNcCQUKxeur9OKq3u98Yevwi+L"
                "o0Dmwx/fjOwKHAEMwnnV8xOdM2nYYGKzdnj9mNUwWhwx52aLot1dspTybBpFi9lUYtJlHDSYg7Oh"
                "LdWUZltsJ6Xm0IsYm9YYc8ty0BleSBsUJntNyroxgR/UjjDRAp2gNUnwtL8X5XxIIU46vp33MFEY"
                "HRIcPp6o5Jgjq1nS0AyoYfPgEtiQ+yofeVdOUvQfWJ5wgQcF03s9/No6lwz9WPfvpFsK3qwTLKMW"
                "JdgF+2zLLtexF+uPUd7gnVdaCpxrt6JjsqDO+moix5Mc6aahLY0lBRfZouphiABlhh6yXSkzd6S6"
                "oS8iS3oEdJo8OHocMr5Mq/vWk1pyvOFV4UsLObT/IPx8w5ispd6P4Y0lxCc2NoZIY0ccwxi9mqOU"
                "WEDU3vuVnmVsUBWGItwV6+KwCdksX2y8dKzHSffZHizBFcBtLBQ9SZ6smzUuVZITlbrCK5iX30RA"
                "B9r9SBhyLqsZuZB5jIIh1sdNwAQxi622pGY6ed2rtowdFYzRcegZd0x8PFURZ1SP0YfU/vSOXMgB"
                "pVhcIjbuDRTXbmmjoR0bdKROe3SxFW2H9wwTwz8zq9CDICX1OeIWiAYtxa8sTod6L8d9u1fLL07D"
                "r8NoqXxDT2vzO3/b6jwuG5PuHfnG6+FjOAfs5UoNg475JQ1R8/5Q5/EXEz3bF9rMEFaQUTDNZY5n"
                "UG77lkQpxMkdzvC80biFrNEEnQtD+Cbn3y75v93/0lIjpq/2SBEZ7NMAbe3445M0uy2zC+h2LBdg"
                "pHFcr3I7ngi1JIWNgmhKDURTBzCQIsv91nXcy/a8kAU9MQo8WxxjaEGRe3RfQiPlTmCWOgBWgmtq"
                "f7+3Y6VHZu7xVOejCE5gRBOlgt0XsP3w645f/XAjES55kSWMNuu39C9aMYU2MK9WL28MQ7hmJgzG"
                "2y9g6K5Z10pXsv/6LT1VmJ41C05hgIFhSI16dGLcfPd7JXOvyE9FvcOXXbZ1hpEsUSW1AXSM9nxT"
                "WDJUJvs6/Gir4L/brRYpENbg95f7utxr/ktGdAt3cqFQa9Y7fdn0Kt4q7w31K/fibXVj5dU61p1e"
                "bSHs6BMQILPZZsI9A177ll/1vPdJAeRg1Fv4eEXjHxwxMZyithQwLThj3YNtTA52/O3z34rG8lNo"
                "NXDqec3Tx/a2E0lFdLpNICTRkXl1/b/jiYrhLIYyH4eUZBnhK6JVCBe9gy4twAm7l1vfulp5S274"
                "QS6dkLyu4q4GXNaNdFWdd72fqnDKWN965UjMnPerAmqp0w1khhwPVJ5BIv4KA4AZF8kWKQM13M4p"
                "Ismk6LABLjEMswoOgQgNlqttbtxJJG/dahP+MMvDdvqakBWNZX9+vPeei7uDlH7xWXoEM5JZvZAl"
                "YxyvaGRxl7ryvNaIxWNUKAAdN/6uG9KQX94PH+K9UIjBQsNOI9zVrfpFdbogiJb0hc9wTtKVy9QX"
                "6KgK5++j6NH6VD5y5E/eQA7AURkOGI2zLFPKH89tLX2dRH3VOxh/qHrn0PuxMmcE1fYpQT/dQ6Jl"
                "2GNd2AZZB3H86ZKMuQIvUIIXZO0sslCgNfAh+L2mpk9SN7/3rR/WGt3/F4isChgpm3wm2v7Asr6P"
                "1iMCRhakaeMWxKpcR4O+5jyea4q82peErJQo9wwiCkmoTb7xud2Ljszm9w0ABhstg3rYwFuw7YQT"
                "+L3kfEay7S9vmKJVvj34ABcacD2MCXuv2JJipeWhoy0yfs2dnWMogOjco9RtNT1eRkYDc3C4neYC"
                "oYXbKr484epel3KJOmFJCXOanXxmP+v66w+8sWWoQ6bRa7AaDLdEl2n4HSg+U/mWcSpNsu6D8J5U"
                "CucD55iA4+e0S6mbBiHtecrkvALkJIf7ix0eEqb9XuzRgRH8snx4Z8MlB63LLaABOWAMoUfl3FIK"
                "JQ2Fm4Qy+/ryFM5O7L9PjwGttJG0kgF9sfV+J28uqM3iLF/uS38vOtPRdoZgDnS4N96E0ozMJEzt"
                "ieyD9B394f3VDOe6FURLS7bAMGYZh4ha3rEf3sXb214C4nYnpcOkgMAomwc5STplHJQkABIKgY7H"
                "PQjuquIecXSUuJ3TU0s74ME7FNn8vriuyfHBVjd3Trqk7OfgEzjGDYvK4r6Z0n1P76SnHIquMhe+"
                "JH05lfcwAC+WdjJszL5P5t6eT+arXw5fk1CMWakNae71melrHDf9O7rDJ6+DMuToxTykIOxCvQmv"
                "sx+/czzhgt7fIkFjxPTbkUafVrAHFLS26Q7SZx4rYYAlIX+RFtRYKp5G44rVtewo7zkFP5ACL+gK"
                "YC2nnYRtoKux21E4jvr2+PwVzQDb5hph3uZJ5bWoGum+vvrhGSCD/mVQDxy4jnmL6PB5sT3lavaw"
                "x8k3+FFdYAFMHUaY46aPCJrFsFPYFr7yzt3hw2/1igQS8rZU2VeHN2AcMU1LU+fxOb0LvviQ7+X1"
                "F80+lx5CguzYPe1Ex1GSj5YlMjOic/g2iuyY3iDnho82b/RnBvvS37NgCGwrErSfbjdvnPj9nY5c"
                "thlB5+xJo8EnCa6whzkaV/h4VzOpSq1feJQKDwpXLSDfkK0209PIXWZJgsUEy1UeYb7oFwFs8jF9"
                "Gds1RGb9B+cIwLjQaYW7l8PS4m4kXI9l6enItyc64Jm1sjnAo+LpqScWl71vp5kyHt9OhHfXWGcQ"
                "nl34S9ak7pc/ny+m8HO8NUCyYGcy+jZfJ9X+6Odfaeu/CACQqyzHTbuaGVElQPqP/TRbrguH6ZRg"
                "+OmwJvQ7V01q4JOcDfPsn/uG70c0eI4hpDScBWdUd8WGR33da46kJbSdlw6XsAQB4LZ7VPOF6zZi"
                "3lfJnBnh+LLKWs6bLOE0bLoNfXkuXqyopTxbjkKByZHq2eyy6yDOOsVZD/GXllSWGQVSEGJxe69g"
                "t1KPNLLdgml5gvE0HDEEvCn39gLjvtiEpZvWj/ZyCddWK8S1LMeixegUKH/cCrfq8QwlQ2nsYTdX"
                "CvQGpimqdz4yIK49BtSiKSYiYq+DSMAM5LHCbqkcXh5acq54V33UwhwDt9BVsmpEiwy7MIfO4233"
                "h8mnn0NhOha2MEY/8lsdLs+G5Iy94EhrB6Hz68FJ0PU5EujoQ/l4QdmEzXDR5y7tRq1B+DMgwEPM"
                "7pNdf6VffHScILBQwhnG3jsMyOzDYmvqyrFqzQzlawznaqT3GgcLPvoTmIPQseTfYYA/Nil87gMX"
                "6obcIL5vIuzp/KmcwdvsAcSf3+7hGgVzrlpLUw7fe62S+Dy/up7FwlxUvIoy74it1KrP2WA+A4lr"
                "iEMgTnGle2QaXzXt7o/1Xe7Fr2OYIbRpCOnYJiaO5bXp8GU/dLj6LvPio+EE64qoDXUANpeU4aT7"
                "QzerdTwhwnDrKz2oDtdLwVzEXef6t5mV1vkJs/952AlOu5CU2VMM3z5iGA3tl/7AeUDYVuRK+m80"
                "w0MAL9rxZdJ2bVGqz8WxvXMNwHMZiCPqww0WvdHezzBp40Dr3ri24533snjN3dPP91RFifPZAZHJ"
                "vq6OdRvVjsSxef71knlDkFgo5skAhew3g5MmdoqIXQJ709PDqPYnvReQdV0TKxCxabrAt317DFmj"
                "SVr0aymR7qVHqYduuR/vrKdnQQ1BQqR007qDqYFDlTeOpTQyj1cjmaPUgC+9CYQBgzss9Xk8gfnX"
                "L/0mx4b1YxxS1s8hubhY3fVyY6m1KJc/pd12Kg90MSNcq/vXhBuoGvzQLFP3WK4mzmU/mQAramgt"
                "6qLiFkPcxPgk+w//ZeLw9grlGCOQYJ9anHAHs8QOZ7I+7lgzM1ly4A45YegNjdvLXolrdbt7LXr8"
                "8Qn/O4FwmMcCMSIEssKzksZRMf7h4/B9VLfw1Zt358efGhegGsx03Mbcku5fKB0kHJq7byKYOMAG"
                "Xo4Cj/uzmzxiWlW2CQpErz69M/un/e3wSDoEWNUYvjX9jjpvSA8w7szVJuwDj+dTCEc8NxpdtqJw"
                "YjDr1a4elbeU56n09nwac65BCiRfzclINDbjUCU/RIqmPYDFbiUWYvxMXslWfe9dJJSTk4InUtAD"
                "TtNyEwRMFtbIxj7cb0j4OZq3LkCeVvHdvzQAMbWBJJ2Nh2S7I6SilCUkNNMRuJhghN7o+JWawQGu"
                "BaLt1eXzB1qs/bOG/Uk53nre7hjSTO4gOPiIGB4u6j998PEBSU/bLbQw+sc8qd6BJmwFk74ODFRl"
                "/AteO8LdGJI/o8oi+BPTYtPT0vEcZlI9P0BX5jAAsoF+CIFtXNxefdsdq5aEsVa48PXV0lzdJra+"
                "mt2Ebdd5rFj/KdskxIPh2dXsxyKT3k//NjYRU5VyhudgNoBbPg2PVUBMGIkI7ymVKueMfr9AvSEN"
                "jMlGJ3BbsU67W0jiPlT0H6RL+I7KSkmMoBywh0Y//3h9KhoiDXDo7Uetgn3rIcp6BMCqts9cpJ+N"
                "Epxi45uyew1E9mqKEAsHPCob7Sl1dr2N8zRW9QgaIEWuzu50/tiROPl04XV1zLG+JgLN003I56u3"
                "41LWv/0jf+D/8N+lcGUwBi7OaY9Yu47ILTDTVpJvH5N0+I3U9RQYLUkPtchxl7ZHPaD7kw0UjvAn"
                "84B3XSMhsR23P9SWooojvOvWZNvN5t9AszJAbJ8dfzo/gE4rmZkjPtuzLdB319YRsXgUd+/DLd6S"
                "J8KIUO5UbpayRMkmHN+cGW2a7OYNxMPdCc2O88YZTm0+qDss77S1hHFRBJkKII1p8BcsbIpp9eRV"
                "y1FEtJ4ay8tVNYImutwzrCHw50v2IOZ88bGLxtM4gW+rrlAo2u0HEYibIonF3B/vfKaVX0b1QLIF"
                "iQSgcZNRYMqgR5fY83kxAk3ZmeALn88y/Zk0OWDmXt/zOn9l0kfRM5ZffLiHYDvIQZfUTqlzz8x4"
                "oaJZeQwtPC/dtMvkf3tUoW8cHn6ra3gFAPvHeV3MEeY7nZMyjm3f5TFfkZZVdp3LzccE8OhKJnIr"
                "D0ar/iI5fCJyV69zWcbyNGY03MUYXte5fD7Klo6jR7Bo8I1NFKPgT9r+v/bEdrPX3v84k39wbwFm"
                "9f49J4bwRNoJDvSRKshu/kW5ffdRmokZk+m34HPtjx3T4g+sQ8R2DsMeybZsNRhv/8ZnigMuecgX"
                "OAxY7A0ByLXSpFqFuzfSqNm07qs0oDOv0aHBMKAxHwqTJx7rPs9j9cs3UqWIXjG4F5RBP9WtjNwn"
                "0+AMhxl5EBR2qRbPW+GXBNOuZrOB43FKSl/yNUKzwjcIzMgptYnUVYBvxZaOd1nqP84iAmZXok+w"
                "YaNCXeL1Yu+bZ6qjPR8b2N6rQ+52XOJQMxF5++YRq6OnD3iNjFuCyeX0azKe7/VP69WAbcchHSMd"
                "ssH4gMKP0Tph+B4UtlWvX70vuF/BFZ/Ipg4UYH7WlkPOQkiKHb7NtsB+9bOkxj/GYUVOd8BXbfmv"
                "egjAOKfxOuuz53THELpvogRa/K7hFnT8REqakIbgfjaNgAlw5JSgADkInDr5jwndz8ECBlSb1QCe"
                "KABH5gNenJKHrG8JoN6Oxq0EF9PnDOXA72Y6EMZl8xVfengae8egKPA8TbuO40G0lLEJw8hcdK67"
                "Dp5bMlxBXo8vdfaEC8kXrHB60XWEAnLlTuGZu7+oObJlCG6kHpRbm9LB/BFZqpOPxvOds8OHkVqB"
                "1zoab4eQUe5aYNZ1idC+51opCZzVp0sQAOiIrdqDyj+NfcuG1re9aE1COl/kA68W+kfL/wD+xK41"
                "MQ8d2qtSplf2Thm5qkuQbhcakCPD2bnZ/Xosy1mUIPKreISs1JwYOMIRfaJO+xZtJQs+cBA7pB0m"
                "oiFAMWL46cPQimbc7F1V4X9waPwtYJUdy+hASXvb27WVd9zw7+UofGL74t90KP4NbKnWlh0/sGfI"
                "V4vQxV2WSFlhPGhSPYV25V7yeTobca26hgBUwwjfoaty/KkzrUzuAp5NvwnRDS/bbDdqvw6l/XG2"
                "N5YOn1IAcSr1W5kMvn0ZGFvsP7v+iy4dx2UJLo6fkXCLtda2Egai98r0UOm0xd9b5uUWUImORBRO"
                "B7uPazXrPESrgKojqJEOQBfon4zEq4ezXqvyaHl6NVYYSIXCwJymGS+9jq95XUl8/NmapS+CFo3G"
                "dUVAyh1fZMLV65G2vjWK7W1oxY9buUNHsfyGPFXJhQvT/ulrz89jP+XSnu1DHyHViSj2umySCyOw"
                "sB2/cmSZkTBvoY5VDZ6FzoiM6OAh38dvnTmwETcor8vOTPCReef+tOdXSh/twX8GtOoam/rH9AXp"
                "L0+31bxK0GPJv0V/CFMeOEcoeF0ULrBkDoPNEN39dRIlCVMGrPVD/uAR0sCJoDBS3fbGjT5rlH6Y"
                "/01kyeBDMhox3NGa26+8xgEyN5JnO48a4Ty8ykbLkCOkMnbLPxnHl0Sam8bbyQ3EP1jgBncHeAO/"
                "3yOeqv3p7/ADFwMmhHbbncwrIuWK+3to0+Ov74lkNlpIuMiqF+23wyElmua94kjmaN1Bsloin+36"
                "rvFUCbBJO6LUGs1sAAbIGLXzCpPqRXaFr33TV9vboIpvr4hpuaqHW2M4N03H75tu7mrj+lwpU7yd"
                "cFjqZkzpX1RbUpgtSWz85K4PlwUKGpcDIvhqrKqzvOB2/q2c4SChRo6ZfLnpYThIBchAa8dxxJKK"
                "Ng4WA8WVOS2VEJe9VR0mlN8rpso4HEqAHFAvTRsgRqz5cLKpnDdxztDBK2RkUyDmzQFLJN6y2dRb"
                "Qs8BgDbuucEvrWAmWUyHq4lBFJB3EC+hTSJov5gO72CmAUu9KBfs7wvLFY8makeD3Hg+EjFghlJC"
                "1uwKR/RwHtFrDMZ9q0kq1dksoyFFi1NzxXMgOrLR8fFIhh/UYka83IetHYhUt+rPkPtxEAtl/RZA"
                "siot5nxWwmK/R9r6kOOH5nxRZIStM64g49d68LTRE6qbRu+X/Ybi8LbR3NB3CaaZBZHB70+s6bYs"
                "TzrW1WT0IIcdBLBaCasNd/hScx04lkwMkChKDwHJahpapXAjRuogHR5q7Q3D4f0FBA+YVu+roof9"
                "G2727TTTZKRtHsEppTu44OZWm/sAv47QxSbzzyLJZ7uQNvXFZEL34mMjgkfhWuwNo+G9PTxaVZka"
                "ZgMzDKvKhKD3YEI2rdlU6B5hGTg2u4S+hdxfxJe+16RP1ea3P72hKR9LLDS+NASyzWRodpgev5PT"
                "U20rZ2LC1RYhlsLMHXDrFmA2lSwPksMCK24jG+pGfvX0z7OUo0J8l1jxyWnDd4BgljLNZhjVLMJt"
                "YFx1L9vyM0laYeAc/j12Sfqp6gx1E6LW4wf3pJUBehnsdzSJrS+NX7eZxbAYgv2t6ngWY7ar3ApF"
                "Ei+7x2ClmSyNDa/c54nOz7fnr1EnxgtyS3HhmK3g+PH2UWyt/AHa/+iSYGOD/5iItwlxQHWdzrFv"
                "f5EbPqEYAL1rWEhaOKq33TbtZSui95ZtlFRNom+tQUmwtwUE164VBW//XjMZ4exARrihRPiCbQi4"
                "2hi5Z35HQ98RHT5IUSOBIQR09jxkwu3AWxDhLfBuTf8sTaz4wBalcI6dFInWZJdx5W9ml+3PQIsf"
                "vzJsW0CXGotp3O0cJ2Sl3KsmPynTLThSB1Mgc02I9O4JdufZMLSRtWNuuwGPgCqD0SEiJ88tvXbX"
                "JlC0NjNuHjdfLKBBiVAyNTu0bg4K+7H2khHm2e+Ev3uwkMzbuwZNyBXzox3AUE9eWEbA8Kq5Bx3e"
                "KDm0bMeaK6bbATh2SrnDeHXKQcEzPqL4k3BEo0Kqea/I2SBfigmTi9GWfRcmrbaBbd2jROvyLNPr"
                "enOX0TTatAsqarv9raM/Xn3XlMYT98hyy/c0RwqrJFeg1yNKq/X29IkyqJZzWbxLGGTonL5cOWR/"
                "7Z2lwyeW5Fy+Z2GIhSSXOisMkY5jr6djZw15Ceezvo3bwPUFsNnGZiC3Pv+eAGDyd1UlGCfbfTwA"
                "OLg8bb/sUdJMMdwda02Px5x92cVYquNmx7ZRkxAjrqXFOOfbWnC6Ddi1F/YuGpRWA0DuObecn/rS"
                "frkL+/6IPsdZfIfvEAZfENmFSBhkYw+bd9M85gAj5dllWKWXjJFaYkzuGQ5ocNLeC2oSJQAXuLSI"
                "Ab8u3cirMiV6N7DtePEth4n5MAc427iNZkCSAxhRejlW7SlqgvX28PcsEQlgTHbFCFk8f+RFfDyB"
                "TFbZ4m+HBbNBRDIx7vZ8gFaPiecvtsOn4NpwcZ6B3F07CPKsYaykWlFSrVXn5+Hs92vem9kC58cx"
                "DVmvuJH9DbZx/O0zxxpaOaM8AFvbhRMBc+YXUvXqoY6meVJO8oX7PGAnOzwwOVV1An/hzd5uk/86"
                "Sn5UJEO314ze9FYyc5xK1yOpxwOQfzJUDcVP2L/29fErZNUkW3PRpj4PgYTCVO7WfC7Zn20hE2nu"
                "S+Qd0+HNkkP7GZ/YNATqzenmPI7p7Mw6DdEXvN9Y2x0vBK6Pc5zE+PbHsuNfWCQR9xiQrhVLo649"
                "YJbPx2x+zs816c9RkJzmXaWFZ2NUJHULePqbLIvPfoUUIRlVV10CIjaB4jqOG6WXmmWcW1MK7qrC"
                "Q/iLYfcOelo9HCb7+0iLj2PLEJstQxsjOUJuYWyIZrd/20tzDtiVL+x2CY8o/zSRDGXDO+MotLpX"
                "lVwgmKmLERcSnBL7X+CgYv+Gq+uRI0m0F03mGwAtbBJWXtfnCt2QmAG6g9CyF22ZOFENpXsZqAGM"
                "PTfGWDZucvU8G5voz/EWdcUNlZAG2QDLuyqx/dYwcb3XGynTTrrd1GfIVa+nOwBatUg4KMdfPjNs"
                "GhswIwU+ojgMloxZm1eNr36Ex/ZaMqVFDSbuLWSyOg1KUGPRWXz73qO1puhe1upg7I0CwMaXaPPN"
                "b8pyiHen198QID7x2TGip9FCTzxX1W81Jr/mobrplfPxxtbwoBOLeasBR6BWYIbSBh0rywOXFDmL"
                "DEA+JNrGcwNwblilbd79MdVng0mb3cCCInLXVzsKCYuTpu/lWg7etwsQM3tpkZRCkcTeDartyCG7"
                "l80pL66SuWwTfTvgtEaabAWZbu4lRwo2wPSFQ1trr0JrODlNA3uF+FjzL/OU7z0PoSWdCz7vLSLs"
                "XGW6nSs7leRpp5G5seB99xWPmZTdfEN3H9WpZrE4eDQQ3UpT70/VvECv0reMY01Ke2xKWHXe4XBu"
                "pyAgPIuXP/ssIX62JemLQlsKb5cXL1MQ8lL2WKuTJAEOu4cGvAbHmjuC+kzkDpNK9fidmk4JghdN"
                "DR2TjfYg3CUPcqKyCUD9jeXDhyJFVr5uXUFelmiDM8q+e2rHJUr/QiIPbjtQk2nfFPQjHqfKV+1z"
                "XHr0HA3ofiKo0sq4k5rx74Au5QgK6mkyhB990NYX6Hg9YlidUqxmrnkVKEK7Se+cYpBbBA9KYF6m"
                "c/AWJoKzJ2+Qq3PNMJb8CQCRrXUu2AP3lMcWiLFNdkH52fzhOxqH7K0eYci2dcCDsi3/Y7f+okj8"
                "4duKPAZtVRZ6iMyGOjzz3INn73Ul4xHn/tcNzIO6LlQGAmbA2kRyx72oPoZPuaV6h8xa7jyJ5c1j"
                "gwM+azNuSbtFir6MZxgT2SwStrNm+VCh8ruX7X+cq79QbkK/Nuk+seHsVp1OOw6nhc4jb7iKj15W"
                "5tFK4xMBAnieLjwf6glLp0cSkdyBObwIA04iP8w/uqR8vmyjIge8Y2a+LGErTCdO7XaX+pzTXtb4"
                "mZRWlhdwVDLtR7PIo72ZhHKe2j5xk6p39rHGuNw0aKbZ37tJOGm2yPAPL7edOrw7isGSbPSDXfNI"
                "2psIo437JLG5+YgMDc9An8dJIppT49z0C1lVpHBwJ9ya5Nqk59/fMmbNILxVPNhpHnSY83iXJxab"
                "tTem5DLVrXrG1xk+AJ75hARX6ETrcTbJ+FuyH1rDyJG2v3gsVVdzt/tN0OxvKRI/WgZM3gOJ9aEL"
                "WBM2LuGXY6VrOS3ZeT7cP31/LM9rJN77uLHsgXN/w5F42zBB0DT7HcMjUKPY9VaRcnAvSf8i0of/"
                "QZipGAEBR2m3s8S01eX4+zk3L0B/g0CGvmzPRxicXR9As1p9f+sqTy2408HQicTZ4dbyFY4VwKMO"
                "nEA1p5FbUgnCQNfTOhG3e3XLxmIYh1lr1/aIFCwGKf5mp+KBNF5slnndmkfPkCZFxCvSSbqCGAYc"
                "q8XF/3pYQ3YdyZm4n0kVR5IsPRMponIK6FbHQaczK19FDEEZQcSVlfOulisoCMZdq/7KuPgUOwb4"
                "tlM4tnJAMjLQphlPfT+D9lf80q/7HX3zbRB5fWAw7fDJpYkx5lHnNnpQObjvj2PQIWeyuLVgN4Ew"
                "04/atnGGWYpjGdY50hblAG4VYvV+rdcROo9fKemy0Y+9FuaofURInmK4R7KVfP2dAcQnl2oO29HV"
                "5tpDQXTI1UwZnamO43W1FGEXVQOF26z5cIBsS+Z9XT0+aX9cLUEjN8Jq2JZGDs2X+CeGO1UPQ8fe"
                "EkSj8GKhOTclEOajzX9zG+ebn6mdP0MYPO+EQIw3DS6yy2mTzfo/GD/Q14Alc6nBtIgLS6xnGnaV"
                "HuvWbG/rn9PcKlvIEmB+HaTytseFvVPm5hN4o4qir7VnjIgTsvOkosC/l+Qk0dJau3kICOBqC5GG"
                "+5nyJsb1LhlJPHj4OOumi3fgCWtG9OYA0fbu7FkCn3W1qOaW15EGU6DC3NQB1HvZlhEM2Xk6g+GP"
                "aqzHE3WKhXFM97H/jhnxXsKIvoXik/f9DQt5cgIjFT1WHVnuDvDcHiMH98VlkJf8tD582fovVsQn"
                "jn4PqVhQLRroMQbnVjEvrX3kvbOBeDvNhzwySGseeo2eVsIX5ChvR84P2Q8n4KFzp1JgtWtfqYkP"
                "95sflE714rCFZIme3mHbuT6xq785LJH74DwnNHhVLGGHYaGgIERCLSrzGJMMeajyG8w8V9yi6XvA"
                "47KCma41D3x8pHjlNVxnI7zMXRNVEaeCqKuzAR0ty4XTyEm6+SF15Xx141kOM5Q/3n/Pwc9fUiIV"
                "F9P365bEAI49yLEcpJM+RrIud2o9AlJX9OJ1viJ+2TopfY1ynNAjH8jk9rsTlRTOFffBBSfUgtsr"
                "3J3X0rO8vVB/2urgPo5n4L4ykCWK01tefpTcS9YM0Sy0ssSR4mxiSTCtxJEiGds9rM8k60hu8v8K"
                "duPg47Chxe3V62bf9Pmo2KhrwqwzWIs90iydizKu7ux4TU8cie/luX+kJUZkNsqoYO6ZJwidkP5M"
                "xJpZEAUkQ5EJfNVpYJ9VoJl8nNAzz4QN57jAcs1ot8E5zscIfLyh/k/JsBENWagt8BXWOj5hHXZ2"
                "7xLtHU/is3/5hOP4XE/V7wJ1ue11sh5X6pwp6+2vCFenFaRhYw0kGl6PQ81daF8Ao5Q/H8PP1hwt"
                "Wpij2OimIvOrmax7bPby/+PFgvx0TwIA"
            ),
            "agent-endpoint-pricing-conversion-weekly-drop-01.json": (
                "H4sIAPVXK2sC/8y9y7Ilt5ElOq+vkNW4axv8CaB/5A7uQMYms6t4WyJlJFVNWVv/+91HEg6rShsL"
                "KxBxIs9MSibJQ08E4L58Pf7ff/rd//mn3/3un7//7p//++/kv739z//95cv/ev6ff9ai+S//T+g/"
                "//VXf/rm+z+8/eq33/z03Tc//Pi3X/z2m1++/OuPP/3l7S/89OXnL9/89O2//e2v/PL9l5/++tt/"
                "/OOffvz5+1++/O2X//TT999++f2ff377t5WH//XX/vjjd1/+8OW733/7zR/+8PPz193+9nN8++MP"
                "//7lp5+///GH3//0/Pf89e8oIe2vf/HnL7/88ocvf/zywy+///nP33775eeff/tNvWn92z/5y3ff"
                "f/PD7//w/As/fPuX3//x7Z9uqX/77/nypy/f/PL7P33zly8//f7nf/vmp7/9vVot/9NP9dOXf//y"
                "w5/Hz9wetcbff4K//PDLv3355ftvn7/8y09//vJPv/u//+0/FlOJYv6Pb37+8o+V/O7Lr/+5iH/6"
                "6csfv//zH1+VUOJlDfXvv/6qhqrF1zWsvU1rKK3AGsbf/wRf1zAfPd2oGhpRw59//MM3P3zzj1X8"
                "+cu3f/7p+1/+8p9L+fMv3/zw3fMIv6plSX1dTS85raZrt3U1s9n8RLrDanoGqKaUR3hTqpx+5vv+"
                "7sv//P5ffvr+5//Fn81JOWsDZ7MTRzPB0eywmOHWQTH1IU2oUsb21/3Nvz7/q/7l//vxf/x84GRK"
                "vv7Me50fTD93UbpUVEkfx3ZWyRJeqVImUcpff/rTH9gnZ+NEqs2vS/NKnMnIeSUzYSWlGihkf744"
                "lTuTdftMvr4r4dv9upBSbP52M992C/BpByrj88Fq6J58eBWujm27jj/8z1/OvtwuOq2g1HE7wRIK"
                "uB7//jJPami9VPzWtJLc092JIv7pxz/85V9//IH9sOENqa/Po/q0mpkeRDVNQR8Ee8kSFZ/I1MIV"
                "U8r2Hfn9d8//rn/4tMG5nF2RPq9k6V2YjtJBV47PZcLHJh5d/96iLSt5asb5h+8bHsnX443Nn2wT"
                "arrxeS+pf39LJnXM4uhEPl/1cK6VFD3zfR+ZcCbnUdr8yRZRJc7j3y/TV3WsCt+a6HDCiUepQZ7H"
                "MyPO/37W4suBF+d1IWX+YasL04/3+YGUhP24meJ+vBb2w/YT8/bhyeZ1JedTopbemCZy3v2owy/b"
                "pCX8sk3J7kfi5pdbjvfkmXZ2Tvx7uaY9eVV4LrWRxzJPfN/fffnp+3//5pfv//3Lz6c7oYa+8iAO"
                "p2afP9/W4KzYAz871pQD1aSeOZwbY06ddOk+xzBKYUbv2ublHM/XDBHKInjS8Uq+4u1MN7SFZJR2"
                "+BUyNeJ81jr/2geAN2vUqzo8n9oah2VIP/G5b9ydk2o+B4t5NftoTWA1B+L06mtX/BQN4Gd2PHv5"
                "+zu3hNDLdZP4DrzWAuC+jZnFq80PpXY48/gYDmcoejzHLq6Msj09/kOjDstok32OgsOoxAwebT45"
                "doN3pdVEn7Y/Wg3urlQ99ZL/eh7LqAXg5knUsUYHkyNs1N0N95c1hPyob5x4JrNj/L2Vefl6N0kG"
                "Y5vDveIdzo5N0Mgj8nZDk0fSz3RD3/7bN9//8C/fffPLNweO5qQf0j6/Ka1EXVfUy/wb91igloH3"
                "jc/2kpt9NE4MkZNefQNFtzq/MYsoVc05tiFRCy5nCzz7aOG6Ic0z7eVr5BKezkmzHuDipJohQ6MP"
                "bC2jCkYus3SymPVMMTe24VPgzef8jPGKbAOYjpc8EhAvEn24KNkVtXvJBXW2DAc3Z22VgTnmrbpU"
                "+BZpwfCbPFohn6J+osfcQTlmL3sD1aQOpwEMDs/lVrKtmBpCEl/KdewhPPm8fs7rfI37bOcZcB3c"
                "mIKH8SgOx0eJ4F5zO7XrmbVHG++56hzKLAR7aOBzr6fIhh9zRUCmPaSTvZGd2vi8fsxhLWdsLIuO"
                "uiNmp+vzb9wNkjUyeuKFRQp3Y5qdqeerQWhjGVnBW26D07K4L8F1CR8fWRLbnoeXe8vNT7zlR0gb"
                "s+V4B8vxWpkWs4JnBx9JrWqwxYwa5KsTF1OxdlCOAhqi55hJUTbAdal47yOBJ0kLrlu3M3ufqzgb"
                "gdhYo1XaRoysdLyRjIpZwLVwiJHVc7zVSXsJ6jmB1VUAc7VRR9MRdRXC6jGoqTMkk+bAWDvRqx9d"
                "lU+2keBkamnn6OmBR3IzR0OPPd9w8rrsZ87lqxd8h3EJ0PXnD0SRgOfImwZe7KYp7NWrCHdf+v7A"
                "c5gFbHWGbFQkPGEWFWini1n+WeGhfCu1c5WUi/H1LTzYwDo3G7UfB0xgzHLTrolf8ffvYlVL/YgJ"
                "cmcVCfQ80Yh5PB2VE/dEAyOdrX7ESKa/2/ZHfvhgzngGJQBClOKMlmf+9GBWkb5zaCbDY0/jWiI/"
                "M/DMeBtb03gDLaaIMt06uDQ9F88PPpkxaAzLesbl7Tr+ymfYhgDiRuvEIAnAYF0IzSQT04rGHn5Z"
                "zX1Jz96d+bqWHVyZwfAHAbThcCR/zlb4YKoq12N6Pcezvg5al9aACJLhYzZHoPBi7wMJ1/Ycfpy8"
                "OfeHn6veoAQbH2WomIOd/rpjFwy6QXLW8zckOf14/wA16c5nXoDUuVeKzKFgvYtBjqGSnJWzdXIo"
                "j3LzenfWIAWYzDtFxOwBdD64QWphmCgcyqHrIZfqU3Z2aOD50cI8Pzp/f0ajOnt/VBctuyeHrIfe"
                "LHSesQ4qGijDzpVTRfEEtJBN1XEjL8tpN3/lk7MJZJHRKkUlrLsrtNLMYJ+pZJsZ/iG48MbSwjsY"
                "KhtD2EJEYcMr3ixusDeq77LCVUHjPhBuKsWXDpDhyoznQImPu8wosG2Ph7fONUeRN9NhprIKxMs0"
                "BhyeD+eCz2WpiXsjrUmabdSL5c8bLHZAGX727HFuYzEQtumNmbgtCiUNdaLdpKjwiRy/A7oBY6Qz"
                "2PqvcUysNY0CuYOPVshrsn8A+HZ4hWZIAE2xWgNMkR0eyKpNMYe9SiXdX8pN4pTXnVCfb8+eLTJT"
                "xQKGxwWwXnWhxpfOTTu5r/DZ0EROoWDg2ybG7HwECMkXE49AgOiNuNW4iSf1IzSRGz54NoeCi6uc"
                "e7uttsUH3vHR7OTbnXazBuD1bZlAUuFhenZ+xFI+jKy/2ZeQcHD61/QmMkALlqonNbpYNmXWKrTJ"
                "8neLhVUN43oN+QaerghPp0Q+DZzIcUFMq1kwZ7AZ+35fv+vZMSeqgGGdnWnPDXGCcTEr1J/5s7Nk"
                "97pZL4UtN/hEAMkoaozkubVdw6xohpXjUir5iLdzdTy+nJjteuY3Zgyr2cVHDvpLbK7zHBsXA/jY"
                "vS/L2e/VStnkK5ezb7gn8LvEpKIoKyEFSdCq5VILsuM0VkEQW2fYRO/b2Fe9UHaMVpa2cHwiKdZV"
                "PuAbP2z61ABjQzsllQJScoVdusLrUp9n8t05ZVXLS80NDhdRQxG6xsw67rvbnUhpkC7oRckTaTfJ"
                "UCb+YxUoJ6JT9+OcoRGZJ6jA/mZKRN6PfvnK8XhHafNSyjvPHvOwAOHSF4IebO9UnHu1a1w/eh+/"
                "H+fXo7RCyZuRuyBm+mfHiK8LqcetuX0m9xhtM3nz/J6MqFQ1QTsZ2BdCCv7Co3Vuyqn1agHKjigX"
                "xUwINTIC3tCqC8qmCx969rZs55bgv54n+wuYGbU6Y2kL+klJ3AO9s7cmp7Kw2+96yrL62Hpson0M"
                "BX7+wWC+w+NgAxMqDtnpYm8+jqSD+tVqnh3JRDjQTGSjjG3BmFPwsaxQJ+6PFqSrf5ObqQSzjqiC"
                "5pLis3VEzFiwVuuKT01el00vhyt3/EOHYerEP5RS5rZddrpHBIbZ2Men2UcYkG3sykCkTLE8RysY"
                "w+m8ycR+JaWT8vvmn0AzDpwMhIF/QbduiyvTy0od5RyXup0afDZeoEmQWUE4W9Fzxpe+OJZdA3fr"
                "QVo7tetnn40ND5DeP88lcTAD0V1csRVrw7YQjQSIWr3db/n1VB4Bdo/UhQk2uZK28FbvK3EU+fy0"
                "69nUG5RVkTofJaUnJYK0bc1Eh3h6e6iRLKLWb3UkmuBFwP7Fg0nsQSPQwmPDHF6a9ujDfGoZf1Ru"
                "9/1//QgFEE7ou+0+htbBPheXsy2NWcmj2eV6Y9adaxPZC5bG8KkNDUEdJ+4J3o7XofpZVlNv5mS9"
                "rmYFCl0fLsrb+9yUhTG44j1kb2SqZrfPYcw6II3X4DDncwtEKIkFugKh9v4wIcHhfusUNPOCARaD"
                "I/5g4QSjII3CFsmaC4luIeegHh/Rbm5UU5GhtTOhZwli+IYsaPalYy6rP+uZXPve8yb1xCx1Boh5"
                "Iuo5rw1rfRGkgMMMn38KXNfev4KlwfHArtGHLshZQOqMk4gTB1O8fRdB1rNd3bYf1qIImH9GtOOi"
                "Z58fzI61KBmCmf/ayXCp3u+ib8xyxjsCOYIhcIAYYsXr3RhB5q/r2N5s/8kEuVJuBTInRxIwgpvp"
                "KWfbBcKhGdhJpzU2jK/IxdLHDXBdgUiqGOWkM9+j2YoLU7HrZalk7sxgL3y80myy8gFVVA9qdgRG"
                "//j1rgn5/v6cHTtZRbt+Ej9OYR2Bbi+LaYxv9fBEfjk64rg4L/BM1sfzHmc/769gYTARQqL1LhWc"
                "oIDD0fDwWKBJ/V+/DzLQsMTNQNHMxRp868w7Lr7pMViq5KKvJKMMywek92zpSh0M46XbOYfbWhfD"
                "+CoaspKyMyn1Xtn41AGzIRDTKYN1AAkvHIMNWuloPkoae0Db7e6sPtlZgLiUSlnjgfSzsV2acmPg"
                "XJ4PF7pv71/dG08RlzALxSUEMzn22QhficiFbTblTIDPUWXKpJYjh/V1GFJn3vSCUimwKBI3Sc9z"
                "qUMpuC6m3B0AMAMya0Vm68SH7jnvkmJlKlrw3rwaKQwYvrxXkYY3ConOZglGYIEMyHIBvUHGVn90"
                "M7KOdt+FOWnbUUIxs92FPuv4QEoW3LY/p1r2uvR7BaYzgwOgCTAzSoemuzk+w2B3BhqlkpL88Uhd"
                "jbDvEF0zEdGVIhQ22xVAx1D+z0oaxdgbM+9+giYrC8DcklqonUXd3qThi1Mf0VuS9ayXQ8RbsyVY"
                "AT1b1DiHI0lZuN0u2s3SWFRO9l2tNyZLOZxEo8Ek0QRgbo2t++xTD+h4a2/sYvZRP0WDO2yEOWne"
                "O7g43Sjalu3icQ3X0h7WksTj9Mwq6HBE0uwrV/SVUxlJgBkz8kCmiEdZeDEX0vxJ9NZon2lGBfK6"
                "JUagVJCfUgTnFRt2zHvnFq9rqR8hXdmL9kEehJyDRN391LMvQj9KZwtql8onNxS9oDUqymROJRD0"
                "Cv7KBee8v/XHheze1e/VmutRHyhv1PsDhOa+WJ/XgLXsJuzzE3caY05aTJTCqQw7pgnCOhaMduy1"
                "btLJjl3zzPd9nTNHKJgomc3vu17vpUQNC4Fg3lR7s/Ryspr1Vq3FpJYVfeQMzRWaWmM6e4mF+21X"
                "FmzXazN9dnBhQbZ5jbIXBdaYWLXy7BEq5CPY8A9fV7J/CHJ0mL0VwH5HGOVkE3AwDV+ZJbGgV1lH"
                "CbFy/Si58QI1xGanMKMCMvoE0zNFcEQsHak95MdXxUduFNILCttlCJrAfme5/oHH0h+tKltIvTNP"
                "YTb2AKxdKc1kAUAmNo2RWGwuwlgg0+wjSAgbtA6AcVC5Kc2BMi1wskLBZkYlnK2m36SwOA4HW9Nz"
                "5AOpfaHjXeBEwSKYtj/1HKvibEcB4qVs+LltU10d6wHwexOP9MK+3qd2PtcIK2K+JpdkLB2tb9Nh"
                "pCb2MOqd7dCtXup5u7fqGeLv145vhQqoAIO4VNwHNdij06tyazeeysmefJhf7dtjDlu4l69NYmYR"
                "TuOzRyYLAtvljgc7O3IZ6YGv9xPKCCyAG0csdH2Wi2qSmWfi5Xru9R5hGHiVlUER344qFhyjbdYE"
                "dkONjSoWl5uV5ZNygtd8hGQvMpJAKLkuOnVdBOw6mRYprreb7/jRbaRWCtwA3dEgCc1Qt9RVJh9b"
                "TjvHiLmI5Ipi0MyFcWqusbv1yfFqT8CNtx6Kvj2vp8Bt2GwByzIZ8tRFi4RC3jHwNuLOZj1SFtIz"
                "Uzzu11XNDiigFCbnTQhcOfB211JtwTAiZyHPE6dzw1Fvdj6R0kKZXTky5hiD8zRPBdrAPV/2ZGVq"
                "Xj+Fn5EgkpF7PednpNjnRFSv4rN7O3E6NzC42RpoMHRe7yaDyuzbj0AsMCFNH31Aset69ntdcmcO"
                "7WhtEaecyxZe956OqZnmpBW2xIc4wW3I+EEbX4yyHAZM7OHwM83eXXzr0UknOAn5CB7C3pzpSJhK"
                "4EkGRCyjGZqKLxaDkbqQt2ecosJtkLFnptiJhL7JkLER5xXXU4vjPWUN0l1PYt8iYWvKnDWeBWUq"
                "nWMdjbS16eceeMwsyYLw4Zcz23eUQeJAhW6FYhei0DTMiAvRRURVsEv0iNu1lFPfXKQNqkz4NlwT"
                "GXbTHCyQqSvcO1C4LGne7vU6KWigWZO5QBHRIzrmZsci128AcOt67g9HV+EgBoJYRBgHjyzbezct"
                "2IirJwuDxI3hQLOPHLhN6PCox5VECissQi+LoAtjGTPRbw5h8Zl3x7yYSglZABRvgeGP6vhR7+OG"
                "WJYzy9fWCghgGD5/Ggb5EATCywKWw5N6cSdR45T7zTQPqy+0dYaXDbwLx4mZBqE2rBiolfVAyVPD"
                "0GVZx2jn5kI5agKzuBDsb9bxaOlORocMn8SbnCDnjSbYalAp3OhsjlDGKZQEMXh7BG1uln7fcz6r"
                "ZQKGnFEvkAjo2fFnrgtUTisrpcy4fJ9xnEYjwAD/2U4zm3UBkBy+M8Mg8SMew+BnXcu83YdLJohH"
                "RT5c1DoDzOgai64dN5uunew288x26Lw3T41+EilGadxWHEusAnrz1CgkQSHvTQeaoHBAYkU6yoAv"
                "vC26ooVdR3FjX55+HS97Y3VhaK/mfjb9Czu161h+zy5Kp5GiWu6Uo87CGNDWgjJrB1sLwyt0C/eF"
                "GQKLbdQPIMdtLSnBZamV4W4CoTTOsHEpS9MT8smpH2KHsEFAqoE26FQ5kQW+7UOY/hyMklypVbt3"
                "azEZIqsB7K0yn3r2Xebmglj8BrA39tr021WpE4yjCwoVYBQE4B3qi+EHO3U8n3Ol36F9gdDx2We2"
                "PC+CpC0MYISohloWGt8OMXYZdubrWt4//Uy0QhV4QXZKdQXibAJfnYt1mjyqsMTiWj9JQYFs2in+"
                "kQLmpmMRugrG2us7v2RZzrbdul+GcyQIF6hMFovDEEqsmx7is+nuvNPXZr9Zzj8b0KFpIbOcROHx"
                "WEAQg2kwN30V8mS2cjO147UQ3UFYg0ejHGX6brQ0ni310ekmqcnF3/mO0UScdEFB60nFWgyFAZTy"
                "eDY9JNjR9OIpfQPKTHAog8pGRczsxVyZrTqcK0tjocxmn6R1N8CNkcGsXqjYQIoVduHKCifL/map"
                "RrabzW9mIkxiusF+MpmsWWA7btiFWNsi8M8GF2VdzLi+mBvXZkdchMJYaoKjubCdiGoLs71kQeKW"
                "F0+VO374QNDyHt6BSe4CkpewgXt37Ghm3dnWqH6EVvWw/YRKRXJAPWepqQtXmdph367KFrOd4mee"
                "X6iNjuJ12AWxvEDsA7xOM+2CIeJk88Ba/zSayopa9qIU1AFQd2zbXpoY7NnV2c+8lw/Qre0kS0sB"
                "wkpzqjuqu+GUonhPWd+kguQh7XLL6nzqMw4Y7Y1K6HbAz1QcS+kS2PmI9pjpern+b+PaTLCojEaJ"
                "KZFyGtMQCsxmkOcPzfIQ+skR6CKjBEc8bK6aAOVYmEAOvdB0OFdWTtn9Vu/CCXkYPT8UCQ6Y7Q2y"
                "w7TLxPhbFtYmrsfdszmQAoFO8/loUTYeYDrHLh7/9af6Lz1SPrqzpzPPlfTX02s1sKFUYVa+CaMo"
                "VxAcNkiwYaC2LuSFFLiN1Y91oPZTZnEOIOEF/boMt+ZpyhId6NnbxZflxoEEQgsVih9T0LsTC2PS"
                "ijmZQ/C2LmW/u1Wf1bMVwCj0c35HbcFxfQ9jm3A6sgUnktby1SVAFQzlQoX2Al1aKLbqqIvkxE6K"
                "97V8jABoyw/BHNnuMZmeIEN+0F/moSFYGiCk654WPQUXHW3XJ2QOBZ6Q0mqeo2kq1u9rQuzN/dFY"
                "/5MhZr1Ozbuhm0xgo+vJNOwG5FSBCQji0NhZnq9QVyWLecYkbmtpXg8nhwhzdc5vTl3YniSeJEsj"
                "DfcGWe4mw73Xk2RFJh2N2VckjOjGrhJWYeJsf9TxO9bFvHbw2SC7DkPK19ZwyUyQbd5oOnbR1Vpw"
                "eG+txn7i9yYD2WT+ObtGAznIpgsDXcFG+J5sb9Q+hRFPSwFwEUUwStmOutDWF74cJJdjbKIv9Yk6"
                "fGOOa/v1PJnnJH6945ylWuH0Y8F+5PI5qG/DYfoly6hYnmMZLYIaFiZR8pDBaF6X85QWaAMXnq3R"
                "DIWwUKZbwNFosUYzHDGgj8Kuegf5+D4n9wnUAexOilCpagW4vS70K+8t/0wNRDIzVa4XA+1g7NYA"
                "xE5liSTImdW+CG2o2NSosNHxKn4jqDmZfhzF08k5nmtg/vVIsp3emp00xB/Y6bWLyS2PKBCr5s0Y"
                "H4ScLy0axojfNZLTuL9i5EQpebnbyYZYWpGNpvZ6yjdXFhbuAT2i7CHu7GdeL781d3yiaj2Z+NeA"
                "RUdix60YmOXsRZdGv0HtbuBogmtmgE/97GQpC4x4WOLOPvVwEu6Qmw2yX3/pDahR35EbvKWUXbtH"
                "8wXiIZ10g1Mtt7KNpovKCu7NbnFOLb3IvhiWjpNq5vPdZ1EPlfuguMmMjuR+QaDtAVaU5oHR9oVH"
                "VKlkePyIk7jLI2riqgfibRoTFuRgBLJe8TeO0+P7oxmLtqvd+ZHPLLEB3vG8MJnFRUFhQVgiXaAH"
                "/ltYkLHvj/pHmOAfPp3SEeDhVEaDoWhpLOIXCHh4PJrQ3/qNjgiT96eBzHMrzBAENL0FE+B85d1c"
                "yZlSP8QNYaNxNwHYkXIOmmCzhuNDnvcMFlBq7WxBTymBLnqFzCvSWzDyAAcvOs610cBdu73lgrGf"
                "eTsBbB7HOya3JujbzSn1CpqBAu+DesiCP9zZR2h/CDoY1v26NQIS1FJPBlysHJwXVtimSfZFth+a"
                "urG30KP6U8/GDD4d5dgs4LfE57ENAGVdSrn3487J0gI45HbKIwpxh7Gpa74H187wNyUJr4MhdmE1"
                "j+PshuzuC5UdABYWWBetFWNFKspW8owJ9rGbcjL3DN7Y64lcKEfXOYrpKz7HwpzdLUlM2PxOZ45p"
                "kLyhbohJ+ROg8nMs6FVLLOiVSuqi1T7A/eA4wAG+cfFCCX+205C1wR1v/S2Sdl3MvJTPvrNGA+47"
                "nkwlG7CR6FjhZ1VzFQ7CPuOnJp5/qOSOXh+wMotrnrsuFVMJo9VlOAgJrFu7HMDcccgtBeV4Eo9P"
                "AFLMuA6nz7hhMVW3ylbzlP/BK2LmxtFEJzOoTbluczi0FvyNR2M35V5ua4km/lqK9pDGeHKAEbzg"
                "EdwWpm+tJbnWdbn6TG6Mj4qCJilwCCFteEWhq4Dz3kjOm+t1FvcbEhU1lPgTVBUR1w07cIw2Z9pU"
                "BtsHuX0KfzIDGRZWrTGmjrG7zFXrmFJkpIBX/eqB5+L0JK3MCrLCbgg7Rzjc8cQjkoWHPO4cHmda"
                "AANagMrYECbA2jwxn8gLnh2LNRLT8NuMDqZ8jUEEfW22Q02OYJkb2EDccSnjOYazOwmvn8QiEymo"
                "SlbG1sQQ16DhgkKLGH1Ysnwib/euzKZRFnNgI6qfMz4QXRjcyyKBO8aeaF3Ofr24YicDCOwgizHJ"
                "IMDZseMFeYw0gJkWoLVGfu1R7mUO5vR0diTWZ8iDasCVEGdZNDhJyuP5TJIfe8g5V8JfT5vbo++c"
                "cmNvu5FzMdZJU6iIPZR6pUPmjt4ULHPdGeFUNgUJnYuctIXSJ5qRd2XYrfP47ONugOemVYm7MkDo"
                "tmFalsJqij1qMfbj9ju9I2YfuID1+LsL4K4EYBB8ppZaigPTWmE1pxGX4uo7wRWSKLmCCQJBSmhR"
                "TMB8nmlcSxvb83Ut80YseC7oA7HG7+z73YNpi8CfxDmdzw6APZf1erHpBrI+GD+v+0vGOA+5muCd"
                "Tw6p9HQwj2Cr2S7th7YyogWAHDHExYuDCRBhx+CbLuwjmlUSEo4PmHwOO0ENrPH1gjwZA70GYqgw"
                "kfW9DZh85YUFMrN8iHn4cZDDO1JBM1GyMNzYF+QNKE6pj+bsrZly+Ry5wznwimyFmXJW5MS+AOHG"
                "2DC7Nn2EQK/LqZdLd3fUkQCBC0ZX/u7b9tK8dZEvWXF+uTVWgZZ2nwJtZoMLbLUox51APhxwZSGr"
                "RJXn2EY+QOnnbs3jpFafCPSRTRmVCK/bjab3hdBU2BVvnjI82JgodeKdB3aTw0J524pdsLG91sBx"
                "iNJZ6nrmpzC2lwDujiYcXWv+pPsiXhK7O1p7sJyYrPc7uU4uT7BYG5s/fHs66DgrHtJL2OJzD5Ic"
                "k6dGoctEkmbAscyptRoIOh57uWlEvFccdDxiltbl7Ntz+oaCdyKdKoYgD2Z9bsg+IhYeRvglek5a"
                "ZPdey8363ZkwAPmPplJLNWAWg7mZrgVv1aqzstN6yvPgMqqrBFSdMo3ne7jh8XWQd0g70rfQGiGV"
                "FnWfDbeR5TcD3lEwL2WBnaCLt0VwGpZEe7D3ZrXLR8vjW8qG4k9HY7zvTIgT07QbvDjj0Rorpqr+"
                "IUDSjtvjcCJ5rUBlUkKAKFoXG3QvjpUr9LRe46aolclsCTLTtDJ2ZQEsOWo9ZWJUO9lr1vwAf63j"
                "eZ1AeyrvAQh4jQ7EVDjkWHGr6Y9IVgJU643a04m6HNyXZ7VUhvkICwNseb6XrGVzbV/dK1MBE1sH"
                "jL1vltlwi9lg/Gl75LDsXZey36QPmFiOFgS0nxT+CE7cToU+hPI2XpCPTbt9DzTlDzuIPC2eVFY0"
                "QjVxe9kSw3At2SSlJjfDHLOtrwJGIcWTSZTh1+Cd+fznL6wyO+ut1fQjLIw2iIUOcM3nxUlFfQGw"
                "o+E1hipMRYx4ngM2A6jZ9RSPDZYhyIavTOCXJ2C8OlZYtcTco+cVzH7v+6S4iwR/YoreIqJlHwqs"
                "15l+uJKB6R2VP5VxvU5ghxWHYtMKExo9Aqhe48P4KxeIab6JVdmmvV3rgLADvxlyvpbKGHMA9K1g"
                "6+vUVWI063Df6sVmhFvMjo4i0/o5k7KhgJ4nUy2U5sniRa3dnLQyyzIHnjGdIhGDgXKx8y3wG/dH"
                "JmvK3vr1V+aeBw/Q75szSAey6Fg079IX4HA6K5fu5YRc+qIFOtyfF2YQyg4ocXWRWgMzo8V+U1Ov"
                "iykXLy0Oo0YdkDW1eJ4zGHac2umGXUfzkeN3rEupt/u4Tj/1BIzNcQ8soA+g822x8BjGLnDZyLGy"
                "25Uaqx1HXEW0jkI5TNTteF6BJnBvXzmr+Ot+qpDHOXGTtr0DF9fOJNGNZexrLQt2uS941fuIzjJf"
                "e9y/UJMNCElD6rmmMxe6NYHemf+Rm7esaX4EvWPr9hzpRpPbk3HvQAJVTI7LXPhgl/HjrUtaP6Kk"
                "O999FBDMzYQfJ3Jv7pgMawtucQYrbulnzOG2JASzEMqC0mYpUtd7+u6rinpZGBcugumik8NR75+E"
                "rT1H5yIYLXVNtNdY2Dl3bOesWbgW1Eq5eHe5NWgODv7rZ56pJmjoDSekRsKzGY8++JDrYsqJr/0w"
                "bDxjaoMP3VollphA/ZuLdFRr2BDFx0+3rqVeLyPYMETJGkCw2ogG1IFzbhM8a0bF+t9Wgy2n3e1/"
                "JMf9j8QbpSMAC0zDiQIVG/AZKXKxcmY8utAl2xu4N6l0BmSwiWs5HqmphoDlwVqJm1gfE5tSFHJh"
                "Ws/BnHXBMeyJh0xxYQ9lXg1z7s2XWQBqTNG6gDA98al8D1Sf9u7Z2FNZL//GN8IZPNGwzsiEGvBF"
                "aQsrQxyD/IbBkzbZw4L6pmi62eNTwFJdgjmbSEmdumAcQiMpfVsRNbKa/d6F22uqBziaQnnvgZc8"
                "FVvhay70v9bIkynlA2b0jVZTBLSazCtUwZc+rE3mIciLfG4JspqnREIXGbiDS7NYp8x0c9cvwTJ8"
                "gR6RPbvovR/5621bA6+5UPnHMf/KAy/bVHIxT45hdV3MU6ZxO0ZnR/MnQxg1SyKbM1zN6IF93H34"
                "o6+r6TfTN6e9JqAXNwY4QoorxeRN74EN3Z0FOyQ+hbLS+1lJenTA3cQqoYAv0H+wh11XM6/fXR6X"
                "tgAlQWFs4ypiycmC9958YfNMmqOY1PuczvxwTpB2JsizAjX6Io0lK1QAysMrSUIaUblf3TAbBFjZ"
                "2Kku+O6AI4fL6Q55xSLPayDYk9k/BNHcOKEA79AhHFnQkeYd0pCwzD714vhNDyMlqqOtvcVQamYP"
                "CdRCzy+VYSEBpwRslGDdsVioCOnDZyr3AnGvHyBVIOyn9AMdkDcXx7I3TN40IRnvpudss6/7zCuS"
                "WDKLiwrD4w3bnQXujmohKQmm9gEi6p1bE6wuxhOzgDscBN5gwmHpeK7slb41/QPKuSNwUaxwYeb0"
                "DhrOhqMG2sIONpKcLDXuJCTYhI4AMI/W+7kdZS6sdWH0rD76eKfWpczb2VwzZ0NDIktnrPIB+X1F"
                "50rsbfi25xD2a6+fIqYFqP3Lu9XY9lO0EFWXtjDLr8k+7e3MAb0QRQLpIoVyR6kFiVbx8YzSFyZI"
                "wdZz3z3hQsB4GJK9jhmhXBQQ+o6j7DwK1hKw+0or1/OPjrsagh6J4hgi8rs3jCEpFlqOlmBdyatZ"
                "cccde4CKQFwoL1jbRonHkZ9yXxvJeDfTi3ujTbI7eH0K4xiXCZjEi8FyhLpNQ63GFnRdzVOUuOPB"
                "AzPqKzCTomSBBnDitkhx6Bg8qspO6eYf8ZRvwB7ILs4Z/wlkZzhSL2YS4FU9JYR9fuLep/ywCsPG"
                "Q7yY0YFBF7agGPjVtM0cPmzrWubnEV+hijoV2gImy1iZvC9WbOyCzeqtvZEe96Hg9kIA8FgsMrQt"
                "WJtR6EazXT9SHpenJ+DF9ThJPjLsHxdtYY/SvbOf+geECe2EDwQwQWoMfgRWlo6Xv+LaF1AxO597"
                "uZ6WsHdrApPiNIpqGLorXpOAklV7tmDsNt3lXtnAzN8dHc9kvJAqkmDgaIywBaWrdhIq9lP2CVfZ"
                "dAHLSDdqzaa5HcNWK8biurANp9vNpjMzoSrAPGLAbAunYuBkij20sThdHlqMvTr9fnbCjPSOes5w"
                "hg3bwGYIb9VltWmrjd2qe3wCBUEHaaDGbYYMPERYXQnphvooTiarDlHJXTfnpJYO4qiN4sICH+0V"
                "E8lwk6RDnr2uZb08eWDLSa6heCamQ+qAu7l403PxDFlW9t5sN9O0pypqYCXHtEgGeNqO53RrWhct"
                "UrINZ7/ULnLnYCLfM8oQaVwFO3aRi6/clfR/tijX5TfssDsSSVpKMHSZDsqYcBckueAkOM3mCrmd"
                "kyCH1VZWqBkd7HxHYusMKI6yuDCdDLkaPcEnKKhBLTrFjwPemx3DcYs46rBG7tjCtrvMV33R1oYN"
                "xP0WYQy6MmOXUOzv+6RZKUPYb93v3WFMszEA96gyGzYUnoxbdq0dQ5ulJ3sw42LfzZ1nSAasPVn+"
                "MtcmilXFGqGm0N8wf/PJWFczP4vTmRSgCbRCOXN1JHCBrXsKDGdSf2SlT2i9z5t8dnV2lA1YkgA7"
                "DDjxjZ3T1Mtj4b9pbiTYEe1KI9Mtb5kBzLx+0CvFmgGllLpQCkH+UX++Q5Xt3ftttZwRDFtB6ck9"
                "z+FGXTFuJNDHVPyhwr7pecZKewfUnM3nBYGaTKYqElKL6mLHtlBdaSU9oC3lM7CQkClXofxLgch/"
                "WIvPbs1imGpYKjkLpV4qVt0wnhAD7dHIwlpQNsGiEjtP1MiF7Lc4eyrtxGf+62nekRp6eiiRKhAH"
                "dWyW7zh4wN8EBWRHlH4CNbrQkQs4PodV6vMGO0psLTMUUlMel5NRQpZx84rSj0PDzkBxYYb6Ikwn"
                "VsNyARt/Hut65kcoKzfyVAOkJjNQewBBOkY2A0Pt/mjZ2dNZL5VP74QtKgKOGsPMDhCW7LrIn+44"
                "LFlZCWDeLQuaFlSAi0dJihbnHYDE2EhKFrwjodGO3BcGbazUZgLVQEPQ+FNfUDsAdoTNj4obOp75"
                "9hKylM26vwzaYrrPIoUy0YDOYHGCqEcLnFix/WtNFnKv+3YJV9i/KhglQyi3OMDgkoo9uQYXYzr8"
                "lE6SOqre7XD2msFl4FQ2KoQNPEKK70z1tnDGF9ZfptqtHJmp2goEM72nyy5GId3+yCt0xjftbDH9"
                "Ph7CbDRHC19xBmYHmwvFC0qPhrlbaezCt15tkLChlwZ07FIZlCNR3E1ZoJmKB6DS6FLuG2ZfN03W"
                "OfQWyfBdkVZgkbGoXbGDYRNWE1TP0OCuyKV1IDt//jAnN5OxiLVyaXgz2VnorbZzc+Q19oXjZn/9"
                "7CQDZFYgmcY0bMUuceXRWDfi2j9E+rcBsAOMozQmYqAAVjtOuPGCWe3SWQ/Dtj/4bDBdJ+16dHBj"
                "jtyYRUcUu/l1HrpIUjX2bDa5FDDai/2MRMF1DK2wgH0FZsFVS6zlf3Zl5Iq36c3QsB1ujHwkUyx6"
                "TGAcFR2TChueyLUHezTtZmR4tk9TQGsvxiyC0DM0/q3Tbz1xdxT8xXl9XtCWR5xD6w6mbwejuVW8"
                "nayL4zlUBOtqfkya6kbTOTayr5tOyn88to24quPrM5SNE2n5AT3n1gFF7ELKSheQ3HE2mCtGjoTe"
                "q7V68Vi5cTATCPqLMQGqDhz33GDDmWMLOm3gf7OTXxazfYC/5mEjLgHer80IKpwDRrY2TNHsurB4"
                "Lp39zvf3QJcYcRmoo4QwGyDfRdq1msEwRTVWxNLLvWdy6iUDHp9e2rnmXa3h/c/Cyb0IaxDX5eYw"
                "ken+HDARdCBcC/YW+MzxlG5V6yKHtpLte9evT8RWlMzCTZaIi4C/9eVystNwe7+LCSfHkaNQqme3"
                "XXsJqyuVNJ3J0v2+rcWUzjHev5dnMpi8VAeb3hEYOffNNQgRt+F4ti5mfIR4ZaeiHXiOJ9MXJaC1"
                "uy2sIA1bvdbOxvn2M0y4LUrHRPiHnHMbpbgAz08sEgBxNeP9z3NZzf35Z0/395qHkEAKFIWJTq2g"
                "27SFfmXIYafEwrHoWZez3Suj9MPGhY3JBqtAb2HYV1O1L9IvvLLvUP/6K98GfE+oIQhJ+XtfgBwN"
                "22M30hzOS7kzqGE2AiELmdLPEduHCeu0O2o4gjaSbNi9nJqArtie10BAJqObRFxCFwi91UGyno3m"
                "6a5kJfXODeUMxexg21spl1fkN75wyMYur/aoWhpZTPss2/NEhCOO2wGeciz28zH5zwzcs9VOFtTv"
                "wt/mGoGCnGRGVOL2+nz8a6ddZqA70984hezhjBPaqus2QCoA51DmNW8OvF5XT1DFXDht7AuU29X8"
                "h+dnA3mrDQQEhVCJ3YCHILCK3XPhgVAq/f7Ur/6FO2iKilO+esCJZ7g8zCw6Aj7l8ahN2FK2D7HQ"
                "3Lo0FRJeGeBItve8atAeOx5SSCf8QQS7L2d60iAF4moWb8wRrbvBAloV8+F6kFxNl3KmQbowqEHA"
                "TKkDY1uwiIFpri3c4Ray817IT17kShLxjpuzAAaCUWrUBgT8g/A2t5VIDBG/m8cvK6m3eZ5M4DdN"
                "sLigEtCztl1iu2j3hUiA1PW62P1OzrOlmoH9JIXBgWwbWcj4MdShJLVwhBfcZYkw+cwd8DSNsXdF"
                "MSw4dKl0yEN4Mxl39mjG5TrUjTBKBw6vJZIK7a7gWGJAUyA55o1qNPyf1uXMD6B17OBHacCOJ5UK"
                "sZo/Qg0OQ6lwdV4fwYaxuJyRBF3CNwKR3eKM70mCnFTRBQkO8l2fszmb6zm0RbuP+XF25qTJRJQO"
                "DUrE4rsKSsvVix7GPkH9Zr7RjN1eEbs9qOwQsKH0xAX13rEr3DvxcFlRLTdLzyeiNUWx3c74S4Ap"
                "CKdMy7gOpvzhtEpWU+5ykpm1mWg8z6TOpQD3e8zD7hYQ7mhJ0l1dr/WD2ziRDpKlvVXKDKHt0rey"
                "BeYglM4OQWo3W/LMgDjglVt6ZXbnCRZB2CzKOvQkfY7nWtlP/Iwe6DUOt4G6j473tYmm+TmwY7W7"
                "EOihKe1Np8C+P1d7Y2/5jBdHIXVU7jlYYeCYJcUuMq2ToWqD4HjfUz7pNYGVmSZD1UwD5sPYkTSj"
                "4nTP97O7Lme9zttoL63bkB+2MyOQ7vq1q0pf9ETJXpjtZoHvLJ4ORMk7RSGu4EF3XcRcGGZvWXa2"
                "nv162+EtensCN00bQMi2bcfgDc3oCF3w/rw5GfjnVm7SCfiEcgT254zzYzOwUMOmW8/bdGG61Y2E"
                "4Oz+eKAJQtzA+2OFoWIb8CqUhje+ipmFLcjEWTe9dJbc4mgGujHrSW9xrBGQwHuLFPYBMrvX83Gq"
                "YSlzkCOc+dKRrsrw7kK0GAbhxEkQzq4PB9phb4GMi9/+W3YVQY6FvVUFC/ifQwMJtdu+KdzxNM9Z"
                "Xgh4yIvXc6P5IPjPHvJBuZ0GqimLDltez5EBs/k03wJwiH9Lh8NgO7DFbrhxD4gcaX8OlOzywuqZ"
                "zv0y2yipQMCSTApyFkB7xVi7yOJ4Rnf2Hfo85tilAqJhpzIpE4CbunBuh1FL8pBK2smMKOBbIxSn"
                "zpogTV6pzCUks1rQj+oi+i9HV7wsqV9tFLdzQBEvoVVK0gK2vwY7pS5NrjHncZcPoCXssDbNyskM"
                "2kQkbTxkxsIU8qFCagAHJnDDfm3yuLd5Cy/D4WS7hV9FpZaFAlCdXQq5naBy/XoecAcQsSdF1QTB"
                "nmN5OFXzLx70oQ9eV9E/i5kZ0g1Iy3PG7VYEH8tFIrKzBrru8QnCLkA0gxLEjtYdMDX7Qi+wGCuL"
                "k/lVg458H+r+Gozr8/syB/N9l9yui0jPBVnz2bCxtazXKaz2yMNoQG92TkPpmB2jww5opvCVwopS"
                "/dQAdA2tEJAQmMm8Amu9lft96Qv28Lsn0LKQJ72xjxqNT+ycAddII6hXB+XGG+YaQdOTfEQt5KsT"
                "5UrBxfGeMkAwt1GnMgwterFTboUbINFHFdLwcbDDdqDMLaB9ao0tYHVu5pRPB9CcYzM47Nmu9nDS"
                "ZnzkKH/FUNRQKEhlPnEUJF3xIB5Qu6/vyRDLOtqlyt4t53vkdsKoAvq2/CdxfNqzqaTJwuF3HcjX"
                "ZQQUQtVCCfaBlBd/1ouk48ZmpnnEVz+NoI6eDHkdBdcs4uG1YvLg88ljKQdxat/zemLc4GKijF6t"
                "lufKuWAKuy6YwmYsszXqxdP3DvJbA1mctHNIRmDkN4tjeXktyh7NdiN5Y+JuAmZGVSoGKNFHjocd"
                "XSj1jY0M8OiXBzBsiaJBl/6e7LygtYKdBF6SyyDLTHcSlbS4H35MF007W8ELDdkLM07iIMrCcJZs"
                "pi/8CBs57KR8hIHEznInAXu9MKmdgRzuE16ZzRe81jr+QNYF1UuJMMfncAPEQaF4Bg0wihbBaVag"
                "FUf8hxCNZSHtXtfRCdLmQD818pAWXRHAfnXFglnofZyVAaTf7WU02ZlJT3A+hxHlAicCdMxFlMVw"
                "S5uwNvrDnWW2ZtxLyJzUE4zkyZicODAykoJ519C27K09Zq22Mu+Uo80moOE3+frqTMqZEIzmi7bd"
                "YGZN5G/Rf+ty1o941Y9/7IreomDmoACpk95xBoPhy9OE9eXIc/YHx+/OGW0DMDILp1QBs5DjsK8U"
                "wcxrTbbn7OfeoqN7nxks3BAqTCX7ARIMNrtPc0wmcklysKzlZnrrzHMYmR9QMosG+K2BHTRVCnZ9"
                "bJXMthg874vNOXZ0K0OE8xqRIwo6hv3X/mWwoNIWOovKeiBUvXFdPrk4HUHujfEzyo5WaRhEwlQt"
                "eRvn2aGo7ocBHQY3Zw4IASQroow5hwJzjoUy2ktBPWe1N8dhsoGvfr3QYqODB/I0S5NzmSuY05oZ"
                "mEX4nvq9LmZc7LW1l1VlgMxRKaaWgjsTgx/uq0e9ktN6PUV7O+rjPHvQAyR4hlJuj/PRsjqupa3i"
                "a8LJ7r3WuwUrM4QTeBp5PYckDZfQ6bVZFRshjC9nXc52pUXuBr7ZUUYig2/WUnf79vDWoTmhNHbt"
                "W/vdiNwM9ugdqaiYsRIUdIF6SMI9uj/SWUeJdnUe0PGQXmBnJNRTnsAfN/oKjMM7jKaseKrJjc/P"
                "XDwFDBDGZLPNy3T8nRuOPJZ4y2xgz6V+BpzYGlDzMk5bCNo0LPl5B1anuj4T9mjadXZGG1UcINjL"
                "Q1mo9TlweDTHxoQDopshmoW1K2t+u+B0xnIFiZPmjOYnDXEKsd60JeYjeGfHnxY3iSumUmgwRHam"
                "V28ohw5rK3yVdUyuLVp+iBLteEsEdOUizix9C0gOwFQ4ebfUnSYHsMLdVu8TQW+wCkswibIVhDDE"
                "wpSj9YUrobOuB62dcNc6nhrwur90RL9mvGISQEWG7Q4Ut5dvl2mQE2T7iP3PDhkO6QIyhPGPAEDm"
                "wusA5/PGw0ohr81e7jQfnfnFACvxdCYmvoLGqGIfo2IYxqzGAuz9jNfBxjJtYqYHbHE7E6CGPB5l"
                "4VjWC4aKrLOpsl1PXJo7sTUzFsIcyHTpes4D2xQjbwHfoHiO5YVEjLrd+wZNIPYOCNmUATYYyxU/"
                "6PbuaTgzejQWFe5++VR+XAgEMtPGOn0x+wBu4QIR9pVKgF3w9n3rt61J0ibLcpRMxbAK56cyGiQa"
                "lVyA60pTY3peTnrd2fyYgNVPUpmyIG6yw81PFDSTh7519SQ1ptcrVxUbL08F60hTLgkVQeu+6Njh"
                "XC5vvQT7krfrNWpbcNHQib1W66ueVFblglEI8SJ/NsdsxErvtwYGTLxH53TXGFET+M4EX7nFYlle"
                "8fsj7OInSjlhA7UR0ju7NTtY8A5a2WKaBHZQjklGFXeZpZJN+2D3XJr1tTNQGgA7nFn/VOB+MLzv"
                "pki7YDMoEXKgjKKfxH20I9dmO/kSLRYXZeHP3klEcwQB7/Sal/G1Krg1lXIpA5/56BSnXMLVkrcb"
                "ezD9pk3a634dvOOWUs95GDmuovjCDTdZ9nWUuBhi38E3EPHaKVsO4IPQcSRVJE6ds0bacgylxy1h"
                "aVMTBGAGFcLY3w4F86taJjZpjugLixOJJGt5SgB0hKU1aS3BAGmFQoMFiFAXqT8GR8h8SDf2vWn3"
                "8a1nZ3Ko8l9zDqhOyAFMhLGNLIoby+6FrWW/9EzuZKogXJ3q0KOjsAVbGIwuMlWMxDVCyt0LtFk9"
                "gT8Zg240QxYIeB/ZsQNCeWd7L6sp9wrNZ/MOEJoPKeMC2FBgGbOgu2F+lihpyRyiFzfoG4O4KcqD"
                "p3pLoOzLhXHeMAWYPz6VraXdR9+QowbX0qh4Tt2dGaUW7F/vhR0axa/0itkyMQKmO4yQL2AdG64j"
                "7ik7ywoeWN/mq3Ps/ZZJ9BSQ8XWxc+BvCjZcHz3t9P0eTlPrSuZd/v+TzxpE0TxHDGa9o8Brp1a8"
                "wy2LtURLdmSUenF7vnMoO3CCevcb2Y75aPDhLg0G9am93R3sc9Ouh9F3kMrxjb7O62M6IZROsViL"
                "S4cCn/aQ0eav69nvc8icjI5QKiWd8dRqu43Q+xJ5mlBBGu2Elk9CC9YMFP7OmBECloH1RT0rtgrX"
                "zk7iKtfvJA4/QoCwIaHnuJfpUCrlqXgf4VXJp1z1zj3uZAxHPFYXxrcImpRJx4tc/J7rm+y5k9W0"
                "q4VnG86OwCuijGyjbfK/lIo3j80Wzo70+KifJ9engwx4rcyGAugixRYVTezA/vwTYe/NONEhnW3a"
                "E6DAnbFntjSAD+EFbjZbrB2TreG1sw88jTMSEfJ5K4WzKpoP5A2Wsr5ziSfyHqOX4VpvNQ6fYBsK"
                "Zsn3zFvcEwHivzrmCsJzGc8vo7PFbPemfkyq6QUx/xnDPPCO46aoqCwIwaSbY2i/FCk63qiD4BRR"
                "xihv7IFf1xG/N26yyIkkTVvDyq0f+AxPF6A7K0m16shRuOKxp0M83R6aZBDNeOOu201stEIdxb13"
                "BnkDHjANE6trx1NPayy9wPQEor61NJvI8RHLgPNrBXAwlkkt4iI7G1U80hwuzTjc2poBzj9zMAt4"
                "xrHkzGC0T38zMiahIvN7vTZsAmHOF5CaTPBzBUmH2LlEPfHCx4NdU1hczwTe4b8UoOzpJxn/il1v"
                "a9SFc8mI4V5XM0+o9349zy9oBewgO3Um666djr67nswUUp1F1a1erjbbCfgxZI6XjAmm5fYKzVWw"
                "EUyrQoJE1m7yLZlAlxaAb+l+jm+5sLT2KPiqtCAjn8P6Rxiu76x8xtF5vT0TxgkGhJI3TNpQh9+5"
                "PYqTcabhH8Fx20KLEuwji3CBKsBwECMcJph++fyhyYvT5U6m+uQRev5b57NkUJzBYSX++jXHPmRW"
                "8HJX2fjDcL0FCp6+P8A0uFBRnMjntuFuvbSF24aTj4/vq3mOxmjP1KQgpo95fFARBatzFRfRhxZ8"
                "XUW/fn7ccoABwqikpp4m8+14VRwAXQTbE/VC+jWGx90vz0yLAqyzzCgNBWAb4DWFYF2PPmqyY6Tn"
                "R5gNHjcOFjBHGrWoQL7BuGNPy5V7lrDveL1TAjkDi0CwjwdVzFZ3syni/e+dMQ66BAm+ebvYtv64"
                "VMqBKKV05hUCKnyJRcKcGfSzts4uK/xMwOmOy/qsNQIpSaUxDhGG+Bu4w1TINdDnvc1SW6NcTYXZ"
                "ST+ETMx2TuosC75bF8yEefYUJK0o5FMAmcAhTzlNZAcsLZwYq73j5HcZ//B1NfV2+8bZZA6syAoV"
                "9gFob1IM63wa3qZpCtkghV1vk7exABo+khP/kmBWQOAhGiacUwOTjmfzCPpzP+Vufc2jjmyKKhVS"
                "gew2MIfdrOPkwy7JHs242cExp2kAYKNGaSxAkKQmTlYY6dHzXa+S7Wbk9bP6Tti2NCANKNS6V0G4"
                "wiLbp8GrU94eI5aJEPVi/vUWRDwsPF9DxJTCD4QrGDyd2hz3nFrIQLSIdptf3sRcFJk+FT3pCjMM"
                "92ZjZS5cYbSwW7XoH0K93kLcKzLGZIBiYB5hsaAULuxaw9jteZbrH6KtT33kE77+1Aul9gOm4dj/"
                "tprhwAp1JzmauU+GuyobwABzWCgMKYHVDoaLc8HraMaKqfLyfNOdizMqkgBRxkW+fXN6g1729ojC"
                "av3SLqd3wM/8tf96QgOJONcdLbrNHCk+c1YC272n39y9z5wxQTiNB9MdAVq741BO64s5PauwZzPO"
                "verHgY8J7JHAgJBht6OUOS/Y67o3zJnJ7OwLlLdzZiY5IA5apN7tpNUoPp/qgnsk6eziMuvNzq1T"
                "chxAkp7vJaM7B/NQLhT8Q/A6m4dS6Q/+8tCfvZZT4azOnE+QXi6j05k97n3hhZsWJKcrz6yIrsov"
                "TyBmqQxxsyaY1csiKW1haiTDMWlZy1ou5c5sfecKUDkTxl+iWe5Ss1UWOTW9BUnmqvvUuA0bGZ/l"
                "JwGTqGReIWQShV/15xuDek6tb6adJPpe9W4bmZyE8YL50p0qKJiIej2BfNTHs60gL816Sh50ZYIs"
                "UPFT5pkNmD069icMGPDV3x59EkiqZ8zgDiMfU7EVAoyDGYmQZ1RgSzjFBM58mCUJdNa4EjE+LD43"
                "JD53ipptDsA4yPVo70T5yaEs9Baj5r2ytcmViU5lGJNfjhicZrkgxOI9RjR2AVzr1dyZ420mgImf"
                "jYudEvoq5sJmgeHl+nBr7MFsd6qt5PgGgyJuNqCmNLyrlC4L1y3atbn2T2DXgQRXwgR7oVFSQxf5"
                "5QlhYlFy+GnlPtbmpI7NTqmlFfWWsbAorJiZLazzdbtaErQBtRtIXChUAPwIWXsdBIIXlO8+HzMh"
                "JW183W5nxdXD9FdVhrM5cMQNLoLLwkPGksznjGbXj5EbIoxEzmXU6WwAektMzn53AZgadghbTb/Y"
                "KHenlAjGNGpzrmggl0UMb4fNug37o3Ut41a65mThW4GQUkYrvTiZgIfQ8ehTDL3kYs8Rkt2ft/wE"
                "oDDwPhFNgkk8QlFft+s49mfhMJFss96uDf3Z+MSHFehrckzIOZrmwiA3S8GStd7pxuiMFfZRuYAe"
                "d916/jU726rDp6f6QndeOivkb/0uh4k4bsYj1PYMmeNiE2wpHW93e2cZcL1cblC4Y45rwB1XO2Pl"
                "CqwzdeETNSC9qfBPlBX+dTnTr1+WywkSVrwySQwgBNHws9ML1lcZrUDveucTPsPUgeSiePi59tKx"
                "8UnUvlhGjjibdTHtuvvyuEgaaPilcam7uas5t+E/OM0/DJaA3f3mr3vy9oSDlNPs54zgFDtMmDYM"
                "qFevJN7W43IYeIfk2kIAl537xAGRULHOImThbTQkW+tyXpt0umXpCi7LMeHigcdBc4kzY71UbOkq"
                "xuqper13cTZZQ6JjySQGIAhzEb9glvgZlxFBvi5mu9hZYmPoGWb+r+lZjM19DSCcxKoAw/Zl+jy6"
                "xo49vZ8iY/56PhUa8IlkSCfwJw5244tOXb3iWTyrc5flc6o/c1leBRCNRJrX+1xKay6+a82utSzg"
                "tjbI6etyfgKuWxpgEgmDtgVA23D2e6nQ8UTeAD8nS6mXRllsOEoMudhrmXkyhxLBbXANWQvkssaj"
                "dpIymMXu5GTJ4ag0b5QgGlid1IWh0ULCayrs5+232sZMIvyAQsWMmiI7MNZbWfAstmZBOhplOed/"
                "fWEkInh83JVhwBhgC2JjjliFQ4cm+5TnLaaZM0sO1A9RxP8yP5SGQ0GqQ9KGP+owZFgXsd41PM78"
                "tRL4xKScfXUwY8MCJ1E9x/BS2O+73a/Sn7zjgKquwex6HFjvNMdOjzi/7xHDwXFd0P4RF+ZOXwSC"
                "oqUx33qCdMmBd8/gDXNfJHyxHaaUi91NdjzgyvxsJkXbqMDpfsQnTAO+qkJXqOd908ha7g8+BxmD"
                "E2gdbM6Us9fStutWVrXgR/z5p0y+P3LrskdmwDoYfIIx3MmQXbWUVWjmGs/PwpQspt3LCZ6oUYB5"
                "hEjzc07Dge3E351vpwN5DdKaMMVvfoBmBRXw/hhl9WjgW6/Y6lGwPe5bF+LspRmfQgHdFMWmEeUs"
                "gAqTsfIhdSzls8p+7XdFAM3WZ6DLbIwXVAJqcOJLMwp01xJ5PkHsC3T90uf4CzS4Lq9VKYzdDlBK"
                "YX2PQm7WX79v0iFmsBZvSz2dKskNpNYMu+9t4qCsvO4bnoCsF7ae/Ubr0ZnPPYAyTSqj8QHwuuBp"
                "0gX2Rv5oRm7JU28dfmYAO7AYHsHi+9k/5guhT4V7cutsY6RyOcK+ZeMKVFPPCYU5moDAsaAd2NB+"
                "T+lFY2W6LqduX5vHOK2zT9zAsayU2xuITUvD8nFsQvjG7yAlkal267Zi9o0XdCgZr2akmKoYz8TO"
                "G/LIxl6XpzY/h7doM5ADWD9ZMmhRgjj4waebnswquDNqIeyNGZeKKbYcYQwtd/2UP2b1xUYyMRUz"
                "Rsr5upB5K8Qx88eERhGMMAXx3QyTg7XhdyedvS/rrbWcfOMdpG63Rvnq1G0dX3fs7taEdMBNbdcT"
                "i3ZivkpFElPmM0dRSth9sGbDZ9Pp56dfrCXfWfsoIB6IMkBRIL51weqUhHsfaQ9zMv0nrdzkqzNP"
                "UUL5xkZtfQBHq+CmCBtFPF+fxt6Ytr/1uZK5jhB2H5Fu2x/5MPqdUt4cO0Z4Z9mDpreSMWdNJoil"
                "MiY0OgDAsWjYPaBfqzxkdDzrYp5a/hxrMW0St4DWaAyVYwThvt5TLIyuV8cy2EL6zSjmxHEQKNBc"
                "GPuszG2DA/OCz2UppDFzWlwcDbAFcQCoKKRQwRVA64M9hL1BwvVbEEOyD9AHJP7ssDjA0SyijAU7"
                "MMoLrDRtK4sDmnxg9T7jp8lTDvY+Et7PrXZVsU9rW1CLWGKRtevBoh1LUcDT0kKZmHSgJm8L5RQk"
                "Cr8J+hq5Jrf+AeZPGy4mSJzfqNwKYJSnWPGj0A3Tn1cmmYeYXu7ToU0FkooEknHO2XqQNad4kWKM"
                "I9hIgHS5iXEwEVUAZL0zOQAGxHyDwTVd9yh+w9XpKupNFiazDC8AET1vMSZPAYhTrC/siWKhp1DS"
                "0y3dLm4sN/wGpQD/f2WGx+aAvV4XSHDmwg6GXZ25nyOvX/TkGLgnJagIAKCqWOVO4cQ+ecs+rOzZ"
                "jMtprRsXJgieerbpTHNZAdca73zUfBFozLJaPW+3rNeJahcYWo8A533/DV8IK2DGXDyas8IKr3fa"
                "ME9DTgEJs1MTOTJbx+QN7Y4FVN6F/dLbxZuKje98QFuvoSKGP5gVOZngDC8cv/todCX75eD6YVmf"
                "oGToptQDBJiYOBtJWjo8lRZsjxnlpk59SikCaSkc0w1FdvliQY4z+ryzz3jIJ3l6HBm7iZ0cxTF6"
                "WTruMt2DfMlDLxWbbnGDPZCH1qlYJMHm/1GbLRKhlS2k3bcen5gUAdqG1DzZqS/MBq3DAB+xB63x"
                "Cb9vazbpKgOwL505kvDxTljJEgWbZ1UnLeszrqW4baBsYw3z2hI8GOol0ETWhSJFDffnVow9k2c8"
                "rLd4Bnb4qhQG/y11Tr4MPD3qwgHTGuthEvVSpe4G9VINMdzknJXoWDvMhVL49bYgrdWHS9LFzdDh"
                "Ft0bgIGFcqo3gF5ibU8vbSGW6snel3fbG0yXEwE0+UUp/j8K3sT5M8NEb1LReJQkTfIyy9U+6xuX"
                "piRKPeuU561vG4QvXPLYOzPlOmudLZd1IOB7HmPiRHrfTuLzqpj7omS2R6bePj5O3IpAsiHXY47n"
                "9jVhY+GDCXH1Nzujxn7hdndnNNvngvPZK7H2GbPmaz5rx5HkBQfy2eBcrevp93sW1RnboJ01NCm+"
                "aVpUGmRh+sOMFfpk3GbUKkfdgz2pnQ8wy3PsSyYd73zESfPgzOsjTOF2tx6nrRenMqaAzkdgr5mt"
                "LuCi4Qq8rmY9dSgvC5MTBXuKk563izsTCyPtUUsnofVsJ6D1LRfHSZNUwRsklAgNde0Vf+kr6oG+"
                "v4LLevbter6az7dCIwE7yyg5BVCneC6ykfDT0xsLZdYzKp8NavBkPEede2UwOAEIe+JZssDx/A2Z"
                "ZhH2uk9126BvzAwOoqC0KUq0CxQVvrK+lQbjTLOx3phV7z2asx7TgdZUK8U5kF1jzNZwBlqjgbhq"
                "F5uub0V+IEVf0XP0DcOveVQXHPkRLHW9fojH24Zwt4KsQ2Vc7FE9vWCQ2AWj7bWxap8aV2NwhwHi"
                "8YC89tLqjPk6iuhbyHY7Fpvms5ZkAmfWDxD77Ih3E4S8F0oHAG7NhaTco2JQ81kUcgqq9bYF5dSY"
                "DKXKNcYcBrm2LjQVEdDJMR/RWa1pbdc5Fm007OEo5Z3yJKt1VzXlAVGOt8gPYTe9tX9t9gFGMgkp"
                "AMCFDQtTxDp2furOnsdWLhby7YBFUhBaZJQWYP6ED9uXqclBX4BFbCnlcuRtx+JAEY5pDMI+hs3X"
                "toML7w3ThY8JuQFqepPzhhxmu0lQbusdEYMTJ0YuusrejcTcmt0MbUxJ68h4I/KcsahjY1G1xO46"
                "YmyX3vziCXJj4LFATkUMfplgUS6LR7ybQNhNktWXttt4bxMmZgUuRcm4FFW1XWc3a7gZkkdjTYpa"
                "Xo+rHzeDcWRHRmlMAeA2jPxnh1JhQyTPYYdG1Vu9cg95+FACqa7UYLzBHej4Aot7/mtP8Q9K/FBy"
                "P97aZ+grvYO+UikZX9v1LtH3ANQZf1DY+budGnYutA3WihiZJYinxxugw+C9bnGYgOb92auT6e7Z"
                "PyDNdCcKAKhTIpmdT5sf0MT5FIK3FPJ2lZBdZpf7VBWz5wfsewoTRIOi+QQzMS0q/tTrGGfWldSr"
                "UeCdi3Ok6L2+OOvJoEPFRgcuHesi6whuX1fTTlTzuhg0NPzoyEhbfOYALMKuT1mg5Cfegu3I9Vn3"
                "c/Y6OxyOGfgGPJkZwMgEbXfh1y5VMCszjD2eVxu8Hd74mCMTLWYCQqkKeEkuC/v6GP+AdR3zZs+I"
                "GfkayKh86N1x816Q8WDBRK1F3m4a6+7W68WJH4enoAD8QQkKxCzz0XyYJE+VPzjYpz5qZaOmert3"
                "EzkT+CG3HavnFpELxCi14gcohOVv9H6n/8a0mIbUksxYmSCmbygO9tbk8RAjt+QjUPSe52cy/1T0"
                "jMs5C/vAXXs0WfgOlmZkJW9T/Ux2FQB6oxhFgB/sGHoTX1hhZu1sFfV6M8ydIAA0/Ciz+kF6iqEw"
                "mVppJQ5HkkrmKowH8D7L9dn00xBmpMy6AkmoHF6XuoiU+02luSznyeHnvEBFgZeJDQPWbctbW3hw"
                "RMVTTx+22+tKxvXpKVtxpuKgK6Lmcpiggh9yrbYoqJEehLXkff36PPPjLMaBFD+GzTg0Gqa1amns"
                "Z15vdmSeOEgAEodWhn5gChqjXIjR2mIyF7aa7T6f8JnYB3zkYoXiBwM+DLY9SIPmt2qP5uQWqJbL"
                "M013lACDVfr6O6eUAPseuIKxzP6QYaazrKaUDxHwHh+BKsiQlOEguG3LoR3y162IYBMJV3I4r3L1"
                "EmjrTR809deri055NANfYWyg1wIbhpsH+bHLGfrbZSbN41l9PQoFA2iCPZAlxo3gUi0etbLjudil"
                "7nnHv3EUojJiohdkQpBVgaXl2RaAkbL2t1X8cpz9uM9oCbDoVeZIqu0mqNTWF5oK1vRt7JC+euqh"
                "gKgKacTrM6xZX3/h2Ia9FMy9fvYK7NHM29wjbIJygOF8ZEvuGo0uuIQlFu9OOtuwy/UO1zvFBP7r"
                "6hRxC/BitC0G8wVm1AuZeljl7nif2fsDwpLM7KTjgWNWYamLRW+vbIfZv2qKigKYXYMZJAuygsIw"
                "eywscFMreVVqud7TZOPlAW5vZcjNF6gwCqxYkK8Xu/JWSBl0VbkUFt6aeRoopVDaSCSfwl+3xwIs"
                "qqrk5616PVtr4/EB7jAuDIkD5B0qlpPLoNBOr8rC4htqlw+QG5tJ9O4IQxdGqzTBqt2sDXeXzwuk"
                "ksXcV/0clJrOVmjzI+nJpFSA+XGxQZO6cNMy0sukalw6hm/gGRXKnxsxiA/N/MvVLva5tsQiFXuY"
                "spO45uWyvp0nvCL7287wWlFHtIiNHG3nDAt+zvnsXVk/iTkm4g+WShGLdJePabZIO1Qh0yqGF/wt"
                "Njsyc96Yvzw6AknxKw7WFIGVFdngy6PyfPwaCQTrtSZvO5tdwIeRSiHq0LIVx5lWKM/XRxhpgVut"
                "3GiwM3V/KqhZt3bWE0YWQhVbrXvYoKRqchviNgM15otdC8rLRMDUo4sYtAYJB8ZWUc+Nj8cdRmf0"
                "DZANQCnRDCBusXARxvGRzx7XSFTd9pNNLzQNF2CLGcaYDybgFRm+MVMF9+stWUKmnaK8bTVGM4hj"
                "7KheI5icvg/sKYot8k0FtpqahXzO7QPWPsd3aCgkQKl9pCA4GGNvHc6T/ng+gmwx82IC+w4hJoF5"
                "kbpQziZgV4GdRgXWUp63QW8k+mb13HR+UZDxGBtfm3JQezRwNsfNPJ0pF54cw0F0Xc127x5t1rwb"
                "Il8zNmUJAI9IX0gD4LMeSbruDIrUhdS3HQ9C5Pj2vB3ynAdhFpyxXRfUg2dHSn7pfor6NjueG/gR"
                "2pmXdytAbNIMuFqYf42dW+XZJiUJxrl8hBPucS0veNWfs5KfYiAsEjq9ZIcOmc/+jQTjXE8seY+P"
                "QzMXvYYyApRpkSrQ+EXBfA7FZ9Mk2LN5teP1Tk4n4BjFIKhuszlqxfcmJr+Zs2tzv38Ymqj9EAN7"
                "3Gq4nAFuzYX5AbY6eUOJWQDJT41CG6mIc3NhFH/aGhUSDXyiHCOc0IUn3lyvSfDD8+b9+eTuNKCP"
                "1spEmCdIPzWcM6nwfD6vTrKB93rnbDkxNQIuCK7aTtrw4HWlmmCOjFaW2OHtzNW5sa58vf1FwQtu"
                "JwO+VqhcZF/RZNjPvH/EQ7RjaxTgIXo3wdmVAjn+0N1g/Gl9tHd+yaqgUW5yfJwWsgLtZGVseBKA"
                "m9IXhq5wTO+PMszW14WU630Kd+zL3FD4HPOaIwQJG2APAek0SEnJ9ij0tv3axB4XcLcoIG489S8f"
                "H6wM0FLb4vFxto77K6HDcPvkGQeerlq4ZEkgWal1YSiBXR5dSbuyGtc6IByPpwFAe2M254Osu8HM"
                "tA6Vp/pshlkwMy4NOt25HwO8N88LksLYgR1Ug1DReyTtVF7R6Ic77zRjn0WjFTlZzASEYex7kGH4"
                "msyRbbWu5d1JpxOMPQCpoxSGMQzkuwtnRxyros9Hp7BXZbtTKWnz7c/8aHbVc9YHA6mdnc2hHpxa"
                "71QWEo5+uZPRxvjYwKXpjO8B4Gbi/Aprht/wHJ/NspRZbv7MbcJA6EBkQVlCAVkARogCuzs+WNfr"
                "mnKz7ejkIwfR0MLI0gANbvSG0w1vLMKThNX2pd7scT+hxkgB6UmF6tUBuL5wZF+E8Ho6iV6m3b6s"
                "mFGNQD171HMEhOGdMA0MqAtLXGWJhelfW7sSQKj/rv3cpRm5YdPRJji0PEuyD1DcxWefDONRkE6f"
                "6IkCOWu5LEz0sLX9s2diH59TEaeHwpNmkdBg7knGjTDBVneQWaYKC+jB7s++gx3H82qz642pRxW0"
                "Q8noJCtI/RlxuLNXB+ctxPNQsh6Z2T4kIGAjDUQU8IVdqakctUU4waLCZY+U/jwIdE3v5L7NNUDA"
                "RK93yilzDmE2LA9ow6VvNpfXTgaC1Fo+QG6xs/FJQDkwoRJWAOVgxM1MlxQCl+RF39YUZGdU79MB"
                "TT3fUJBfSzvXtKssHJuhFMjfsGnyTa/7BggbdJiJYh+Mk6LMUjfBUne59oESVH1osvyNesb/4Jho"
                "/zXE0ec+ZfZua4WBTMDdMCyoWtpeV9YQqvrliqrjat6hz3ltOspoLDJRuKTjhUViobm+Q6nLYsaV"
                "h3KL6oa69uFut8iOBTbNuGvX4Qc3ZQl3J6kGNW+ygprsxhNQX6xSAKbtBldI2gLAZNnBdX/2OWrO"
                "/BpSn1dRhGFktdK38zlH0zgVALy7xS7L2K47jFv73PBzhBckoxBbZGt7XewmOgkB11OTzpZ+d1JQ"
                "FGVcGWV5IhBYysKHAxse0EZv7W6jtwntsgLHA1LRB9IPcZaXY6G+yIO2xmy3y3wmglMwig933AWy"
                "MX95sKVWrJT6RVnD1qbXc4J3/DiQDSHFYR18ntdtOqZeCpTq27ONY30kmt1+d06gNynAQC+ccTEa"
                "FOcNYFhMBU7jWdhmvfnN+hSZ+GQ20Goyo08FJGu1hZfEwi+mm7LXZ3zE9bnll+kgPbaMb3LbDnfI"
                "nqfjZGCWUacdjVpeDQ3vOIhXQxbijGFmBUiHLNC3BZtD/8OWeVnOUw4Ix5OUXp/NBLhRUNbXFWgB"
                "Cn7gfTSXk3Lmo9DDZWt3Sk9nkxFw4imNOZsNoJkdG1+PoPOp4WNrSaLsrX/96IUERnA6knkWMDuA"
                "NCv80ON9Hzf70I0VUPVyrzfHrFGq8y/dg8mZdAWRAR2jH0OkOc346s6WU7bLeYiGMElWAaGIYkJF"
                "yAIbuAU0LDB3zutb+gpbxluXPzPbA2Cz9awmMw7VeWc0SCvTtxy6svujOmu/0+1yf9wN8lsDvgeV"
                "enwC6H7w4yPvTdWMTNhYK/F+Svdzydpi+Fy9tt5h8uDDAfsaqwKyJZzSe2eF0D1u25XPeNcBeAfO"
                "sIUVXJcDrphVUrvhN7wH26z3vEm0O0WOHCFHTHY56oYcB83J0N5Ph8hkYc1eLyUS7rDfgDBfheFc"
                "I3LRUv4MLfT0LeyU/brbCf+NXy9ICZAOhh1mEEfaKcH+ZOI46fRRhf609+U+1+kAwNftHnquluNP"
                "atZWjvyrKd06yDPZSrluNbnBEQb73UIlJimQRuIiWkD92RsWTYLrrci93WROo4xBPEBQuwpgNAqb"
                "oILnRXmM9O51MfUjNhU77oMgvEIq84WD8Aqti615w1IfGU3nup52J389p7wikLdA0t1AFIivdD54"
                "6cNCQyNt6OIlBazoZGkOVCoaxmQuANtW+KlXb1g19WyZ2LMZ1yPqOylU82coK6NBa/OjWXFKjXrB"
                "Kmh93zcti5nXW4dvdOsVSAH03R95O0uyYAZhwsTY/jAWUW+lnnmHDkPqM2CjgCmyMcAGkEca5hH6"
                "+559FldeKttmXu93sEWEAw5v3IJCgWmrJgY38INuytay3x0JMhNRgXvTlFLpG4raxvbMijVUDyUB"
                "jia32btNqgiUU0yXCYjCHYcDvBvLzNIkBz9pXUO5DyT6Lwv939p1EPyeQg2TwEQLH8bVLNmcLaTe"
                "/IjPGnYBmx43irWRYJnbFrEVUL5rj1ZJD6jxddxlFz5ToCWyOWCuygrcYUYy36yaozWcKtA6ycps"
                "4ldXc8u/EW17CgW+GcqVrAu5Dya0P4tEduwSV/Oztj71VKSe4mbzbS97D8goas/GKNnDmbczCCcj"
                "EIouZ2yZEwyUhvUWgWM6n09RVfYt+hyJPw4kaeIUEKcoLS0WKHFdMFyd7Nul3Y4dTVV+JmATxFGw"
                "Ee0Ni0/ft3FTx1FSEN2k3+xWJhMWIcivaJRMDVCwBdtlloabeGXtMpuW6xGPDT2QGPJhZxiucE0p"
                "EEAK7xjzUCXXlE3l3PV53XuEmAicAxyKCVjsz2XxHllWJwuql/MyjzvHSCsg7VjO9UpeMFhsFRud"
                "uBay9dQbXa9nDBlge12yE7B7INtrxdKVkFh86MH2nbo/FF22wlBgW+alUbtf9AbBcxl9EarSu7Ln"
                "8u6NkBxukEyZs4kSUFfLXy2LLBD2wvwM+acosJNLSss+p7Fbx864EPnIR9UghyGt94oCJp17QPkP"
                "tVxru7NQyYLX6L0E+5m3S/HiHVmaKDC/fvf9xKUEqAcW8XvBrgj6aMISPLSfwOQuc9Qbl+JLEEmN"
                "2QWBvmjRY7oGdigslfzMrVxvM7xFaDdwbRan8Heg83O8q6wdxiJKf3MSIKdKk1srOlmyeYCunTLH"
                "dWBPiE0RFAYo1UcO7fO6lnqpOe6OsVFD7rhMX1QRYxP3RR1PkmqFhOLMLvU12llXjg//dXwSY/BY"
                "TXdDf3IoU6cdprAvud0m/pl2RMDvpDjz8oAxUrHOomGPKH/+0Cw8bHGzJG0WbDw/l8kFG4MGE4Nv"
                "OrykplqLpL/wvO+mnDw5wNnehmvv/pKyFAwLZ8e8wuhGErLtI9ZAO5NkorRTylOvggBzbNmsUXDE"
                "SleWp2nt8g99q8NsBu5NZeafAmw5sGbSiy9SjTXZjr1/GmejbuDqZJK+wnddhrUt8mN7ISOAmpeL"
                "UaON6bw1tEI/J71YfekGza/bszdigWH/mA3QngADBNdI4+hx8889iy2WlNjTyEa02rqmZ2JPt5C4"
                "4yGylp163g097/h1V/waCWmEMFbxN2hSJ87sQCygVBS8AI8TxXemLqr4rDLZbrrf/6XPWNmAB2vK"
                "xKAmYiNgw5PnE+grA0iyonHXXDkDNEGgklEWzjAOHj9CgT2c81Gjk5iR58X6v62gSZw0SVFkAKcj"
                "sNK3dSwKSqVPZT2nvdj5zvVwfEBlrLERp8Pw82PvG7mZ/rwL+5y3S+f0w8AwUASpG8VyF0DnwIog"
                "14X2zyr7kfcz788GO2bitlWA2VZltkDwM8dyFocwuz3S2Sszyp178xnQDhNQlWEgzIG4ujCYiMTG"
                "w88/aBI9CvmAfv24NWEF4JEOK9/tqOPFBsgqVPNLi+cjKOR4Hh8xAO2oMMSRmjKoVCWwwVhQ4Ua4"
                "+9S9I8ikxBZ2KRdhg+AOeHC9U0cTLIIES3wFO8n0SuZ8tfCvmriiIOMrijH3JcgKUZx/+hy3MTEz"
                "e5KTZMS5SfKsHBV5uDaGR5gIxMwFK6ZhEDMKK+qNvFskPeNxRD8bGA1yeQeCsWcjo+3h6uw1WW+X"
                "r0yxTKsA4qBYCEAhYImnSclFgsBIqVuXtF0vX9ngYTsoZ0mhuFvAIhd789QhN5oO59XZVrPft/Od"
                "Hk2wPvfCAR2glji3UxzSOuqbSxf5DGW5zYl0ZosA8PWS1KEE60lMG37XnE4lasHyhvNmbzid8N/m"
                "r3oPJk0WmLrGYvdjuMXUYAVquW+BvTX4THaTyBeOqWXNvp0IFNBQvDyysPK0tLsXaRP+FiIOu1DR"
                "0UCLGpgmozXwjdlZi6M8tQI6zHOdWUCCp3zsVBawcN+15NG2uDWDtkHJuL4z2vnU54/58ymlpCu6"
                "nQPUAwZaPNs5Mn9y/LFcmdG78aJ3FLWiytC3QHCN4M6oxMLtvia5Mc96/Xe+8aInMnsVyrTQweZ8"
                "kTA7Emhn9K0Qlr6V7WpHmeOrXtAd2buNGKa8gkvT2yKAEjM5aI+9vNUWe0LRnPdGSnWZwOQoFsF+"
                "BQfW1IHELAtZr17/HAfhrCJXOCqBDnme2EpOBVGjeDOGY2t5T/jPZIZUUMUhHt81xBZfiHgdZ5nn"
                "AE3WNdQbr0idqfsUmPAwuIY6cMMOx3IVOELW9ghl8fX6ScYe+Hx3xiMq51uf9IV3Jt5HPvuxwn7f"
                "ftfyDEglQZc+aPsLwpvvUmFSA8dalGhkY1njZuvHSQRQCtgAMW4xCcbxspAFKDaSMGXtm+spN+yN"
                "xLQJjUNBYFp2yr8Z3JsNe8GFwe/8DX1nr816n2C/HsfdCqOuaCjnGM/itWDYTd8FXctCtuvHxw2T"
                "rQQs4eKd8osB8HpiU73ikPgmjyrsorf22xYVs4TJBJuK1tupg6mKITeBjlBvAtQkA7hbK5ejRIev"
                "S5THK0KpVMzB+qxgoT50cZa/mr+Rn3mTu/kHE5gIGQ97p2gxYCZPLDOHeHA8L3qWo9X0VhfnqW8m"
                "4LemUqzrmGOYmbqIY7AFvM5mLDW7vtVE07lupMlS2wq0LB8j4VQVsMIwxxu5LqffJKKacNhBrJ8w"
                "ESEVGGw5/sSfzwuWAii7pGhxXRG3xsgCkqKLM0ythJIKrAUYgqB59GlhXWJaXr4mP66rELDVpQBM"
                "B36Eq2yQjJUth7GkolYv74pguz7NYxDAOhBq+gGe4r7grye2i3m3jF5Ws339HjOBs5YM06yFh9G8"
                "xSyO3XAFuo76W1gD+5l/RA7QBuOgGKIcMGJ9z/1HPBfzT1TWEreXO/dns2coAYPDkpHvNmjWjB0e"
                "GyRj2qMkG+3X5WKD4b1E1PnwE5SGSpHFScdumR0bs7+nOy1LeaPr20wM3RLZjlJaH+RGiEUqTXAl"
                "K11JuxkUnpSzC1KjMfbCCQ5mXWBGDW7KpT/SWRJh93Nv0PnhR0CouToXag4I19juwJv3RfgCu6/o"
                "cbesbwIMg2myWGPuzAokvA37jlZ4NPtjcJbW5cyvqkZLlIEaJ20yJVeRsvi6NFO2ivVT4EQC2DAm"
                "jJVeANfrNNhiZoPveD4qTeTo7QOc9LbsOJDktDEFrcB2Z4gnprYHcJpsbytPtqD9UrHkxnUJTB5L"
                "MCZ6NcHwg1X6iwjUN9O5wnXrvZR7yeuvuyIwl5tRlybAMXFsWir8yvURJCOml68Q+5PT6DQgByiN"
                "8XgEJhKesDmKkrGIUpJG1lTPtJlHjWIOh/pJMhOQAUBTpWJGJt5MPloh/fN6OcN/uy4kHvCEK4MZ"
                "BWDFjEJPBWkui9jjwp7LU+y3w8P5Yc61BeN/HWD9I64L2nXHjK0i9MmM26iE9XjmcaFKCZw4VnlU"
                "mKulz1NJdu295OWf+PHrUgEs/Dw0zFYSEIYNC6Gff8AdavTFMshi1jtxzBn1rQHna89zTjtqgQ9m"
                "x96tdQS0rmvZ7rMinHVEyPVatJ4TSIZ33GRWKOmz509tRtayXx+rsuUCpYiWedLxzVwXPoQYfUsy"
                "fKFLudEkc1ZJYDhaGBpHQwoLnCIbVhcR8Snk/CP3KH5mVTQ5T2ztgMWxIFxDOmY8qlT2ROptPlCz"
                "qxJEzUlSlAPwaSs2c3x+ug6RYBX2BRf7kIF8Y4JM4HWtzAcOnKCkLExwI3C2ig9l87qgdzm9zb3s"
                "AeOaQ91cdv2fSm/Y/yky2KvyDOXtKvcnRcyiShntNHAsHU491ovCC7N5Y4t5Zuo55OI4UaEJaCyD"
                "6tE72FFgfYpDLqv+5p2wLuMZm7cdHsxRGxOrhVKS+y4+JHWh9WEr2e6WAMyi5kBjGSOSa7Eiz13H"
                "oigrG5P3jLZlQfvVKPBWNRtgtmZSclNQTexyMMwNp0yYJHXQXfcnnsMQ0cx2o6GMbcr4aU6CccdM"
                "gxJYTKFOGsJ0lduNMWcsrQQxpz6oqYt1JHCNwFHb70ksk479OTuRDabqxWdzQwYN1KbeGOunCux1"
                "RLC9Tit43SNW2FLamTvzNbaxAxMNXOs1TMTMksiXrMKOvQYspz5/gylZzn2lz+H3Z9avd+SxUxnu"
                "IFDuLigH5lCgHw8XZU9mXIcTbXzfAfK7vFEewmCfO9K7p/kKq0hoS3LZo3mzHdkMvRSAbnCBNMjG"
                "3vC5LCV9ETAn7Cder0M3jhs/ITbrqMHCFmZ+T/oiQzJLxy722dieqF29GN8opQADYWYgz478BrEs"
                "sioOo9HGrsW1f301nyGPVqsMKbj5bq5PZOsLKNjIy9L2LQ6uy0ID2IYUSvQsaBpfPDyYkuX0F25y"
                "KfN/i942RJyTppJJhA5As8ZuEVYLZr54D7aWt847k7ayok88GHtWQenFeOAxSMmy529gqYJml/ut"
                "H74uG3h5GuUnmrGrfW4Nap/t8ZzCycWZ+dXriS1FJGBsRGM+cgPoZWBZvhTB9gbPx4kkv1hcOjoe"
                "p74M77bXMR+MsVsFwGUusnax45O95XWxj3hez3zZmXgA9f/Zqp900HLMJJL0ukhKamw56/XlPJ7P"
                "14EgUpgrMwBwKVgPWaG76PNs9k6/Plcz3ODBfC1JGWG2L5GNSonPkCAfswV1RSQSIZ3yuvWbv3OZ"
                "hE0h6TPx/ATCiRpejzu8Nt+Uzyys4eX2LcW0bVeQXVw607YbklLgVfl48WdyvuJsf+RyPbaOtaYT"
                "6A1lQTul5ut123fdBe93M9iVpOudBhyTHRoKhO5MLaGbScU+O6tuUwaNc11Lu85NayM4BZGClbHY"
                "CZDpk5jLagv6RrJjufu9ct0JbdDCAG+wUbsz5L2B3/PAlHV59OG/va5n3KqW0qNhu9qYmNgmgDqI"
                "v+8ykJ7p2RwioXUtT619NoDhyXUpQJpilI89Upgu4k0NR777o/L1rHfRrWdNETBklsJQWkEGzYDo"
                "58M5XkfGyJFd17HdKySfFROofJRjb4D3B9sV2UgWme0rRIytZv/6YKYhmpbXkx2R4RSVcGj99Pb8"
                "KOmX16Ocade3gtAmVGGQhKaUxduI59rYTNqAB6aCXSMXkyF3J6lMGiRAyPRGZSWBJ6jjaoa3hQUH"
                "q6oIvUU3NfXYQbSipFwxHTxAgQMBKvQ3yIcW1skk7CZaUe5M4++nAXvrgA5zwTuw0uD2pw4niXUh"
                "T1m7XbeXDIRmMnRr5DzYsJ5P31dHM3lKY1nCcXe6Txz1Cn/vprc514skaHPscf0opZBLizgj9jlK"
                "L5qp0LQhPV89N0pGX4QBNHxhsjTM2Ke7XbdKAwGcksFIKqqB4Qe+PaJ4Jg/t7I35EfZuG9TWjDn/"
                "IIKzxARsrcBXpkOMQ54tkTvbsfe7JH2zL7yjjXmcA9brAngLbMX8PPLkFJnlA4RoO155gEVYksHe"
                "aoK4D4xxmMBQ0/6onX3KUy7eU2wA7IHiAJxaoQGvvLJ4x/GNac6S1/OUr9uxfl2POuuEcCoAkDdV"
                "MIkjsH1Jq+zsmLeS3qZ+EUABzRxJRC9a8GEiMRkzHrWSOWg9Tw0+e8DG1Ph2PpRHiXMeWitpviya"
                "dQ/2/YmPcF3fuDRd0FqSoWxlQ6nagaM/oHTK3yQB7LV5xtx6h8kxMR5MMACVTjlHAKtwbHlQWsWu"
                "zANFWVez3uzKPBmCgP1tcU4XEOBJx0b2HePsj6gsPTPbxd3R8ZcIOLVqZQoJlj8DvJ8vf1aJAOxK"
                "Mvt9YpXZdreAlPJoco7JPlLdp94waRjLpP2Da7l0u7ulzTeAvI1AxgUsDN5y1UVKn2Ee4RBorEt5"
                "v9uBTXyLEC0zTrppYUW5m2L6tUolQaOqnwJm9xaIZMQczya7se+WuVKVk7173d/+bHBiZhFeQAot"
                "ysCZKCVWFrdmYD5me/RChqj06vfFK0xKqQjnYLwOfA4Mt8Cm6+++ZpNTWYbX/7qQcbNIf8aLAVT2"
                "ymzKqwKcveDVZFm8QaZkJucwqbnP1GRSTQOCKjUGZy9gZW62EOsH7I5abyR6VOudopWJWh/Q3zyV"
                "Gc11fmeO53rKiXHMu/aRyriuZbt+zbvjJVyQlTBDiUEfuuYi43QRCV1ZilHtl5sRbnlcN6QzD0pn"
                "3oHlm+FnKDGhPTur2W9X2x9sEWRAMbUndTZR9odgobkt1CrS2WKeGYQ2oiQn5LcAfbtTjm+G2EYL"
                "b8eGUaPOpr/3pvdqzWdOmfN20wsDHUUBUxC2JBSsTPtrghDZuLd99c8VSzUBZm9uVFos4BJW3GeK"
                "B15cyFB0rsvo14mojn/ZDSkCeqdMd0BLhI0P3BV6QdkjnNX9tH2nt53Q95nNtYKhnIncDZQL4PBM"
                "ZhRM1xoqq3Ut8xyXYwd/m0aVA4etGETUxfyDCHBQtV8wZdjeHjb2Ja+Xn88tO6OR1vga7GACEANQ"
                "XRXHnP7/zb1bktw4tGT7fwcThv0EMJieRw3/Rh4zhNpOBxxOkAnpu6SyFJIk9sN9uYsuxAjsPq21"
                "c2Thaf9TUZJXp5K8EKQZb3o71mC3TwzJ8ij7UTfVZZqR9qAcfmAGt6gwXTHY/l3vk4P2fgeAcPnB"
                "/F4YRUW+NG7HC95wfKWbwitd/LO7Wp+lnNNtzUIPwWZSmJa8dgEl5iICpEKNq/6EWJInqY9i9C6/"
                "3BUg9LQy5+gdZB4mtv1g7Jv0H10XeYl3O9pAzswq4FMplI59G5MpPRbz9VCyGe/+G4KtDZQRUBS+"
                "yxnKStW3lRySC/JbkgVRj5PqzFlJhDa8I6kZv+hAflDxzdOhI1rkJ3OFHAn3PGXUnwJcJRqYrjcq"
                "yMuAaLgtvPrYF1AHy2B9lPW5KdF1PLMBDG5lSqFMUKEXXYB2cNiuCV0KtTMzosntDYLQqHllIic5"
                "3o9bwlQF/YlMJidE/VGjzw7kDXn53JmbBnDXE3PXzdsCMkqeo5RSDrtMJ8+lAgt0Y5J9AH2j9Bv0"
                "jR81E8l/ep+m/IJx6roKE03TC4V3Q14ffHVHWUTRFI9kj1MPq2AmwkFkKHeGZzLvG7FpN7QsnFOF"
                "lA3KiFbePMyH2DAaBXWPDE0LVZXjczabs2mRhQeADAaQYTw/xB6crHIdSFqTijWtKCRp4Y90TC2K"
                "2ujvZhxVYU7iP1B9ScX0gR2kpDr+bFZcpfdO5mnLIJ/snOb3C32H5wjqo6IM5i2AT9IwsjUx7MB+"
                "4k8re5j10XnbDq5IfP5khlIqTMCzr1g1uMiVU/6pvNP3POdBA2nvZpRDvyGcIzzMMmA801LTyRHR"
                "+zj7cVvF7ECBEJOBmlQ0wnS8g4Sevvd7bnQjJOXs5myW1YcuIao8QvNLwYQYjHT0ZF91kYcvoC21"
                "QYD4Ch+SwEWeF7BHwkozwhYPZmUvINGTtdF0GIyyQDjgzvwwQxeC1oaDYiMq/ZrbUel6TlgcAS50"
                "hvgWCZJAMO1aByBtGrgQyl5Ccot8cD1gexpUA6AcXogO3YDwbVUhBZyvx8v5S132+6CrkT/f73Lg"
                "npIR8rGgxMTugxlSAz6YhVUUyXjx/jJVWMBYk3NVoEHc8KBMd+WGc72kdPpC31/8PMltRZGxLvem"
                "xOOrOM1PathUUdkFkIxV0sPb8g0goSO2/UdIgTUxKP59seP1lbpInZ3GSf/LEFcF0Gsdvr/NIXFf"
                "UDKlYGFrOL3A0HLIB+DXkyuSwUeg/kdxxnZYxAIf0djnUeXkdHgW/A4kb0JJWhWpg/vChIaDY3uh"
                "q0zVf2TUgdDC1pntuYGWUjHf0Rrka/kru7JdkNpvEMs2xsQdTYkrY9c3ICbEPfqHnD8bbv4RRKwP"
                "1A9f6dN0FQexiFHv6YUbJmy542mcSKXvoTiIa55kzjlQyjCaLZQIssDFaIVawv569wX0VZR/m8kR"
                "gOLKjOGqIegbfsdj4YQ2dgyn9QZC77/7KVQGRAjilKYDrNMwK9O7wxfbW2U7SW2n9UYzsgmg5/0B"
                "K+7uLYZ2duqdWohkfGhfiBPt5/B5E1FHQ2ephQqcq7uYGO/QE5D6alXZx9PKSbi9TRZqFUQuME05"
                "WPcqVha+f5V1gXXs7B1u8jiL4/pCTdxuY8rmj2bkoqPMhuPmurL3jx3z/czMu4AQ83E2YBECuMYD"
                "m8uLYsFrT1prZHYO7TgRuxYAO+DSjIE6EytjFh4V7aw20/xGPXTdPjXb8c6rohiZFNu4UdEG1QdZ"
                "Cy4vq/EfyzjlUpniDuZPpQjF0wL1UFswCF0M7tCqNHa6bvm0r2/jMOt8rvGhtuAFL9ijLWy7ionC"
                "fYyaiaN8nnOw85KPgPbvmQve7ll3F86f0kLgIDMHXZ04z3ZrkPlUrAp61QsX/w4COl0X/gDB24pm"
                "nZ26WT/L4ZixI5BLn8O9NUAddcOyLXccOdfZTGMpXh7XGm00QA3kc1plaFBoC7TAxLwLMMGjt2bs"
                "8+nycDe5I0EAN5HepV4PeeXkLGup+Fq3Qnfmro9KY3aEriOL8/t2ksFrgRmc4KMsI2Vmui3vXthe"
                "0u3cWU5ZUAm0HJ3pgpqB7eQi9fSjq5lJjRqtz3R/bmW+E1GTyGfBfCrbLs0xLbA7LYOWDHv8Ahxz"
                "C6rlHYi2CuNFrYZG7QsNdktYbb5LDfpI87mNxYZiuAEXagnmyQQlUVsYzeG9I+3d0SbbBHl9HAO1"
                "o31D30uTZEYdIFpyQRr9DPFnRXvpSX8v26lJx2RHDkKopBW9KYtpZRG3HYtBJu1A9X5yvj4zTQKJ"
                "UaHsVGgqXHFy7NB9T6Ec3lmNUZRzNj+/Ss3zwszfaotdLeZSCqM12ccy5De0RVuiTGQ2d0rN7rtj"
                "o5BYzYbp2ij0YQr7RpkpqM40ZsWrICBAesUYBGhD1fcTwN4+YYeTQHwCMwIjOKvMNi0Q8FpvfDfl"
                "1Rq9lgw/uTCflEYISdiC0V4LwMfgil0H+nE2L3q3kvQlFE/bqXZoZYYilCjQVq2A0hxYa2RQslV/"
                "Rkb0ceYv0Hg2bnZHW8rgUuEVrNZskRmNY8wb75GOegRdNn8yQY30/uGInnJYk7/rrzGhY6EzeqnQ"
                "LIS4swjaKpEmYeZgBle4xRqwm+O9hXrFwafZ6L1F9OcezB3bClB0qHEwuF3Xvlhim591WkqYt5qg"
                "h9SEqDTSErecVCbYymttsevlx0b5K23QhslPDaQuiDJK1wYSfxIrt6LhTN58VW9ssZl6ltEx1SOA"
                "tpLA4kKtq98gIfzPJcVe5mn/wq5XDNBjwuq9YtMwAds/f3fSCNUe7Ngj/fnG8vq3sxQAhKvMEMkB"
                "dast6HrYPhmNro8y7lXuW6E1Ew8lqN0/Bnosi6sAWAg/nu9zaHhazI/dM8/ZBGYroeHn/i48ouy9"
                "BUzkEuPZP5K6yc7XxOnn8yAUbhr+g8z7zqgRDNAQFPvTZFEovUtJulBqj0aDXF9hBJhsdkq8BaSa"
                "Db7gqY7Psauy4sLsvzDt2IulUjDcFAYrgXD3ivVbn6d6NncP2oRay+MxDBvNJeLeh3cGYybgBsI5"
                "dNYX6tfWg/1oVnkeALlhCAJ+IGMIewm+molJ46Xh69zp4r3qWWV2TvPhgd98WCy39UdZcaAfjOaN"
                "l9HNerXn5kc72yBQthfltHBA24H9kymQVSgv4Z9KP8l9nMg7tHRA12sMLjeBwUqw5c8+rv/JuN2H"
                "I5E4znhc4LEjb28AI1MKFV6zPd3U1vH9YxnsdLPmke2FTsCuYAiXlEW6INefLOQdFT6UMvQfxCnW"
                "Q6St2f2tINyiUYhckCFrDc/fcH55ebXGLidrO3uDf795QOqpFUpUCIBGC+O+ScXBK50HFNb+vLNq"
                "xyJg4Dy7U9GnoFbHgbyajpFb+eGbL8+zneLATWJP8yZ7pylAIHTHhj/De0mzzg6Fm5wy7cv1hGhp"
                "DBn3s3H4ym3GMAl3hw9kbfR4vem/IY0BvLJGeQPQpjfgg/kuXVFp2V6t0rdPsxvegOem647ec6Ec"
                "VQo0r/jp7B2HMYjxT6ef3aVNBa9zIZw1Ss+Bpht4eS4peJlmjS7VWxz7bk59kx2QsLve63oUByUm"
                "1iHYq5uwo412C/928TKfKRCAnzcYbOZAeXyfYOKUY6zP1Pd3u7BVZqsPUwk3SqPBEv6eoMb4BBra"
                "+1RYYsq4sOcL80J/M/fzgB7EwIHAaE8Kq1cA5dEWFLiFf9KcNvu1/hsA0g1BR0WRdMy0aBgcv3eU"
                "C3dVLkwXI7xyfaD9+eXPzsYcZX+VyrjVaoDRMJ4btRFgMJmwx0s82Wlm/4X1zw4VuwJXkHTxm6EM"
                "2hYCLgh+/NEk0UOPrs+zNHcGxDUQ/YQplQDsKBZDD5xy8TNBpp383Q4PkfTywtesM1BssFPzhTco"
                "FHdFjaZH9X0wwnXKxPeTTLDs/Xy5dtNmzRfgqIq3vdbpfqjHw7XSdde0g02vVYt7QrhcRdNBnYzY"
                "T/wLO9vsN4HYT44/gLjQuXHSrlpztKCztsjHKIA40Pr3jegdXOoRlJMFLSkxB2VELU/nnE6ndPf2"
                "6OTjaaBMrp/JVgXo4QI/lCUW+nYz+iT7v1EdCdj8lkKBcxVpsrFzuhYcW9W8k+XREKmcCwGbbDQM"
                "pYA5U29WBS7ARXqiVPTddH+ls1s2KfL42HgjMgSlBFUmVS37XJmAI5d0BHnPZ8bsBGQQ9Y8MOie5"
                "nlY60CYwIWAVFO6JpQk9MDnKrDp7lCf5cDnBHQEGPqduB8l0+B0fS9Np4R78Q+nPO9Z2RHGj9v7a"
                "CTEO9AZmHpI4OlHKYjEUTdnzjMMt+uw854V7UoRSBMteKNy9OL7TTU3Y87zVC+24VL/XnApUCncj"
                "glb83K59MTRmZ5xS6vnWctavBxgiFaYhAjoFjPAQXMOL8AVSe1r1sWNRLYBHrMrsLysS0eC1+rt1"
                "NAhE0Wj0ce5jEvZ47t+fTAQ6Y+bvAfMvMN3ZFp/OD05+eZhS/n7OAPIAiujN4KXA5KNWYICvvVpj"
                "yRMiB0nZk75yqK++nqULFZ2IXGsYF9dhwI3kD5ifLd/lllZu602firWBFSOUoo/HbpaVYMOv/PzU"
                "7OxD7KD8UK5DZgrlXGsImI1HnA4VSfXlWul33e8VSdeNqrPleqDFZfWbPlW8CVbNuhh90P26xPOj"
                "zh2hl+R8/hFKhaADf3/gTMU0PP+g0T0iJxOErmMnLKmIloZCU3HJ+ckAnpacSp9lPU/yuLzX0MaM"
                "QKIBYdLC+SuB685Uegwv7XDLPn3ZwddzUKEWqk7AycfKJMeDY31lsFr4Qe37+2HoitwFyqSGJXBj"
                "ZcUV6CdOY3KiWtl8kcF/OCDfnu00ooJiPrMxlK75jsgdfz8dsp+lv1unxt7tKr9QLW3s3Qywe1Io"
                "QbzGru+yLEXcnb6R9FZ3tFMsTUJAEVjK/RYzUjFGTiGTL19dhD5NOxIyMnvPFZCfe1LBa9sh3u/P"
                "NZ5/lELfQerHofmTO6gbsGQxKFNkvZSKF29dF4iuxoqSxuThiGRuZi4Ak07tVKQqYubj6YdhqIez"
                "FIoR/XoutHKOlUoUzBQ3X3bsZXVdWAtytAfEidZ/QmesI1P86xVUK+NWV9AS1YX+EF5Caj/GLPoZ"
                "bQ/DDbeGnQ2t3KrcUxtrLhSygjvMrvRd1J/z/l9vK5E7QzoVMx/boS2mib+aw42wPkUrJ72Ck50G"
                "ClL1rPdecMV7damJZTRp9MjY5CwsRS9jujQYUVKAZ9Pwsyl1YRb0RssUTM/hS2cB6WAJrNToHXhc"
                "dJE23xbguFqMfjLveYYm482tRKEOEoWMmRiDtKsxv5xOjBflZnPWFyx2cz10u6kEjks1SnoIEpOH"
                "Pnm2xKiLUIwWLKR4mI+fjVTdgSJVsMvowSDeA+i1Ay+Bc0ElN2n0Z3M/UPU5Q3BBOWwMGglYhgK7"
                "/z8f5jkMlhZy2i2l3OX6aGMDTBZIIIRa8FJIB1BlNoYL5a+hY6GqU5BCAAMWBVIAuS0hbRElhBXG"
                "arQi1v4ZkEKCLIdRwSw0xuBNLwvpTIOoKefVSH4KJTcVwgJ+NjODC+C+0gWhGLv9/zSrxDHKOTf1"
                "dAInBYF8mAkHyF+TvtihC3ZZemGDhMT/gkLuu20VTNuZPLvmtutPVy8r+gybUDuQxkcqo8mz2QCv"
                "y1pj1HGgyCyw/cne8e6809QEcb9RtT+5CELxIsGAIztgemBXYMUlexmqIuI04x9ZXtSGMjEYx9Cw"
                "Yu5QtHvg5Mrekz3QfLTQ3HgwDSzOfRjE8BROAbKrwUuoKLT/xqsXNrRykJ0eIWnvyF/N0D5NGYtQ"
                "jd1eMsY3ZJ7+SSvi/DfSVLdI+QoO1BiJjLTdfZrLAk0une4mvf91tbugWCYdFHr8mjvwBGJxtnUI"
                "PtOfYKbCdpRxZxN0XYtwOdPbvFN+arBWM8WZGOkYetaF/mrGL2DkdrSa8D5vzC4IZM5rCbynXKQy"
                "+diAEOep/0a9aQ24ApkkglQEPcPzowWpq7qx0464ZRTaESPk9XTAxrnZAPd9wU/whVaGDQIdnrxj"
                "idTTxF8kJ2ZSai1AUHrFSi4coeyv0ukVRjwfKbRjFKpAeWSVCQJNR+B3vMZwyNHPVw6CFXGe+TgT"
                "6XrIA4hbFGUSqRsgdoVCKXGsMu3+QH/Xh1kP29h25pxegmjWx2B4I3/k/Q3CRrbotNIw2vPjj+u1"
                "JzBW6yfyELsCQcPu8DTfLepik8ETpuLWauixQFC0tIykKFMdKD0qXlpmaXAA8i7D2Msoy2kd7Ox2"
                "l/mKyDtD3AVaJBzqIlXh6DjevRELMJaUxzvNre+nAq8lR9VHQjkXHPjgPeH13ozea6SeBPTJZUFs"
                "q5SJAJDQFA+VPmi/aUSb0mdpDyM+djTaFYi73Jlo6opiXfCTOUx/szq+Nprkk34OEzvjmhbpaNzp"
                "9+AziQfxyyIpkp3PZRyaw/tlaGRxxtaSAXhI2CUUqgspbEt2NZR52qk6qY86GCUxkw8DATmOFR9S"
                "4VLdf6Kd6PPc3w89BX0X7dAP2JirHEgUEn8wvcNtm5V8t2Od/mYeNQlNPpqhYKveKPjZ/OHsCn3p"
                "hm9zebWP6Wt9mP086XBWvcdNvXaCa8iw8kMKDE//mcTTroz6fOLQxmIDIHyKUvpiwDoU/PV0NzxM"
                "6kF/Pas8LEnaYSaAhXCWoIbwYMyJPRmqfcXzoJ9M/Q13+vWdMIi31GKEYMGAJHYhP5SoOJOxWNDn"
                "ac9JYjde8QYGxkWZZbAD4ccYpswuoZLouRT5Sb1jr/R6Ryz3SBz9KOe+DuMGvGXb3JIJq/fSF8ye"
                "1oXVfNR42K+6sWYzMbRmi3uMmYVTqDX4gucPJYw9y/z7Wu2h+fs+dWeSvyuYGwWuNN8t2ALkIWzK"
                "3Zh+PhVGsKXeBDliJCgSnKX3O5jdn3U+X2Ke5STMLP4V+QEpnLbt5rekLLQJWmkobO2/MPC4Ph8G"
                "EbZaKNRZQ2CuvnjRBd/mhV7/tnKO2KOXXemlq9xzpY9qZXqU3uA3s4/6lzhKOWfwnzyVYWjQrjc5"
                "Uh0D+MKxPs46rUBqeu4un1w+Dc034p5Hdcx/p9LNvpDGDaYScZL2uFZmq2IHyUKdQ5IDoWHFddFQ"
                "K0xvn1LpB9OP3uXfZYYBZMUfiCCWIoCr3DF/L9riMD/C5vVhxtN29K06U0EWW6G8LYlUxbhod5WF"
                "i7rRCO2Wx13U35dB7jC8pd19RBeQ92xQuvnzRWCbylYfdV7trXwDNULOuCxBlqXiHDEzbAtMp5VH"
                "7TRDe4rzAMLiElSoQwI9guP1mgiuOJ12EbR9ZtzGtH2C52pg78ulNIGjzLrAzMCp5k8EMPvt7OXY"
                "UHOy9jVAz9ZKfTPnc/ZqOMfSBWPjGv3F7HJUnD2DwKKNb+a9RmiMn6eHqRhAYbxRqOvDcoSthFWg"
                "38qR7L6NyA+8nlSHOA97vxtKP5v2GwSKy8MjEJtuhYJJgU+m6mI/iZcXOcR6xGn6SYulzcsjpOTK"
                "e0YMw2NiL+4LcQcN5+pxDucx8wyALt0Y+JEB2ZHitdowaMxnmqMlII4yD/sBZ7cQAJ01yusPiiNf"
                "pN8EFhH7qIKJ43yQmbATlV4R/4g5xQJ8QWUR+6uYMVPpZ7I9d4gbYDNDIHdtlRFhB1iZ423a0GhP"
                "jjHfPXunn8Z+y8Dy3/1oWsCI0y6MjzIBkGsBeG6LG8ecXfKOR/9cKMusvoSEM8a54gCYjfNESgt8"
                "nllLsOd5awF07S2f3TigG+/iN+dui/CLsqDhx0DXEEeph/iFs6LSQYkecm/947h/FMPr3VcMOyBx"
                "jnbWnDZLaQCcbHcmZK2V+SvexLECOxcC1/HgEufph27x2a68zktKt0oRUPYDFbsswkM6/4LvdzvX"
                "7vBprg2CIShxkCOXaYP0+i5bsSegaGXPMY+azWdoCeCXpPwqCSJoVRYleq+LFO8xRyaOs579Xk7c"
                "aSCT0prIPUSptoWVt2LySafXZ1qelr5d53SASbAUpraEcUs48s+iYiSPswhILY/T4XasFYEs5kqh"
                "c5G8tWGuc8XJ8qnsIHh8UR7lmW2h8MFsQykaZHbEPMEywgY9++/rPFiA+xAx7F3nkwO9PioyR30k"
                "4/wBUXWCacSJX/V3i2rsWeqTA47rpzgQ9t8NAVRoN5ioj2niXA+DXnJ9SVP6obST+/EpshCtdRml"
                "cHN0AcFWsiQMRbb2k4fh7HHexB9c5zr7hOoMErup19wbEgyXhfbacLVpwRLxRx21dw1tZExfH3a8"
                "/y3tXoqI4AT0UvtCedAb/YDmvQd052L/Xig1sDG3dCpQ0Xc9VV6Kr1Du9Ce0Hs9s+D75QMr2ysDh"
                "miP++OIraniw6Z01Cai007yO7+c53qrvimxGRDymbl+LpYXcqED+Vn1FsimVY7P0959QA2FMOqx7"
                "+J0Hj6i2Ra6I45lx7Wz2tOrzSISNwgnw9pzSuDtC6cI7PrDDV16flThxmHfocM8pjhKgdCvjSx30"
                "4q8EFGzx1VxUTFKNfjb1nPd8UizBPTrjsaqAmW3NFuQTzJeonR516uHVkF5PFrGP7BRD8gH7BG9/"
                "TdsiXLEYfZ5+aGU5WQ0hGwsXXTdew42as8DV0Psdd0v2Rtc4PJybOADB4LhReFLwXCq+gbR4W6zS"
                "G/3JzKebzMsWXwGICR28ZNyxK8i1WrBeCwZAxvifE0dZjxusZPKygzl8dwaV3XftlOaCHYClJ/1s"
                "HkUjTMG5YBPMjD/ghiix1uND45zZKccZEYfZT/urpskNwD1dmOlHNsR2Tly8K95qmLJwTbXyqPvv"
                "OnsLLDQkGBc64kAaZkbFYhT/IwhlayOTXxgd7+i6ALXDmXVbJDpP/N3UxRRJtNLnqU87p3cuIQM+"
                "9GTSFcO205gKZhGXdydE62DNnl9e7pxnBeLNNAYe1YAO1rFpTRLPPHSYiInz3BfJbUw8rnsvyoCz"
                "w8MUQMO3wNM4WUAS0oM+zFuQhB3oxKyER2gzRhJbAabHcLiV/292w/8z9/hwL9YH+iwnbsecClKT"
                "Ofs5uNXHezylO+P86U4D94aJ9fe1sLO0NUUUSIY5HmhyFDhKVRS/4u/2nz7IdjiSZaZGUlBvujKY"
                "no+w9duJLqjOI9B8goKsr5qV3Vta/8tzYnOwVBcK6RzgcylYKhcQ4f4DRmCDVEci+ZOX+Y4iFvDG"
                "vRjl8hVw+2BrqmOuZm8s8kj9N9ZBGx42kNZgI+pnX59Q8BKjSyw+nbTA2PWf8KADGmShzAQobE0T"
                "hwGa4AGnVnqE5PbowGPL4QK4e5TCGPhbNAoexvW66NDpO939kL9lUhwhEPGnM8bXDxpq4nPsi/bH"
                "3dne3OO8pmtG0AUaJG3JjDU7qo4wwT0gwd1ezYw+01ucuCuW/kkvqXCsSRmowXzYME8Gh4fIq3ll"
                "e3OvN17yx5KXBFh+KbAzwiM4PMwsiy+mF/os28Ni7Y2MBgGQ7KJJhfoClUzDl4/gEUehRTLen2vM"
                "t4iaKNqzlEpxiEE+wwKDnxWTT0LoNjLK33cQCPD0a1Lpic12cz21KzZdNRpFrCE3hAj/3S7SwdSt"
                "UEi47KCD9EWavGLKRKERxBr6DzgBFXwptTOG/qpovL5wqCpuICud/6VhDwP2dvblBvAI5aMt3waS"
                "WlsQndEd3l9N6WFR+MNpAhujDZAN5BTnCJ3lIq9Kc0GT0ZFFSJzl0zy4HW/Q+x8Eyktl2I8eIE2t"
                "LrRbmQvpsCf93byZlLrTSc6QZh2A9kLbPaMqlhDb8ClMyyOnnQJRT77us+EbaIBsxEttN0CBmUfa"
                "zGBb7vSnsx3XFk4mcCCM0keg+ILGBQL/FkhnvLnQl9BklOh/YXI0ed2B7KgaxaAAw3ZcK/WQFWqG"
                "nWlmubWn3DnQWYfpABn3fieZ+hPms+Bb3iEUv74/VWxmg+bzuOytlt0qIPhQy3TkB1zI3a04DvTN"
                "YGM+R5zB7w8/LrsGilIfTzD5cGzCkN4WuUHZ2Oso7WFl9s44DggMizqFQQKgTeyo9DA8J34/kvSH"
                "03+l9Lw8eAfgUgn3e0r3oQ+cCmYcCza7FFaXnXFYMPP9Xm82P88wKrEByYnx84n1mu1VjeakZB7F"
                "UEzzPiuw+DOdZk2U2YA/nbht7yn0/VMP2q0mrzmImrZRjC7kCGAEgrM+370t7Nn7Hz4FcZjtSRnX"
                "Zd+adaDUNKYoQkpNX8ySeoGV+8+P4PQNdMsbdDlfYLoXKogslfd0Mt4XnkrrOHgpja3a674obse3"
                "9l2OAF7yj9kW+1PrLjU7fIF6Nitsn17lGM99gkIBA+MPiBUPjOtue66t44OsvBqh6qGP5XSPEcAj"
                "UCo1ilPbTVLUgEZf0XdNRvMMq502rM1wE/MbKJQaHYHgVMF7ttptsUlPejNU74QFbXwzZxeQwiBa"
                "BrgJwpc8KuZIFUjvkPePQDfoNU5apyfYZzDXpJKsYEiyYcpZh4dZXq04fQXlP0HJH1yj7zlrTBBt"
                "A0xyx+LXJoEFhrXQg+K6r4vbC52eqLINtEGVejxz1z2tXhZhGB8u+vo4253LaOtEZ4sMlFHJTDez"
                "gVJpwZ0wmMUkP18pNmxN63506oMYDwF+9JBCOX5je4BkuXhCg1Zpt8PIOJ88nvNiyZRhvY9l3Nfv"
                "p2MZTYO4BP1xfbH3UXt+KbS1WZdEBn8qTQh4MbBPVSHQ8CdrhFbSNP0F5uaOTQiovGowxwlWbLVi"
                "rnZd1fKDpEmc5x1y3KNbSwEU0z+UW7y1BAM6w0nenxzWmdgrlN1oNH/UkrFB1QYGy0LtMhIhpfCo"
                "07HD8oeCRDO6Wpx2WMZVA5aNgdFiFALM6ViV5DVxMHp2etTZ8miyw6Q1MjUAMKXU2zqvPA23mjUh"
                "a6a9m13aUdDqw3rjnQDLAN70YLzpAdLRh6R6WnYGjlT1oPvM1n5DkHT96QwgklWxes+iMS656V4D"
                "qj6kvpT2FrR959BlY8Hk2TSUQU1ZhwzYNHDar+nC7fJ+dtlns5fTmo9ZNhv4dJbOAHaR8UVxvENU"
                "W4azVbZI6vL4WGmD3tNRnkshCiUDmF2v+GJ3XeRRJ00m7/qwv+CyTgE9mRQipZUAMnhfvOrwwXw3"
                "mE7XSN3O9uvfp3MOkGdRKGY+UMvlgv8Mo+78j+2AOM1ne6GdSXwo2LopUyB1JIbFRzlMMdPd+th8"
                "EEd5i57wSO58AyCK8eLglxxkiWF3+ucbN5UVF3ok12+5hx5LBgVfzBhHva2ItUWukFS8cfNGV+69"
                "HkZuTkdyYEeklOzdApiHcPaVQ0msv6unTl9B7fTYY/KAgnSMpMQ0iBLpuLUcC9TpGCmNrjX7IX6P"
                "TYJBAYnPmfFRgE2b1EVgesUpI6nsDTQarmOLtpkyqYD33Lho0Pl54shA7x0HKouzOk4r8m/QYANp"
                "ta3dO84F+tlKLtDPpvR56llZkkyeThD4HYObuQ1McYyWKhggp/Fuxtg6yYqdVMbW2cgD2Ksp+BkK"
                "C9RV+qJiYkpnQT5DQvXXdxlA9eGFaYcGJOb7bgi/7YaP0zPoZzPOtunzeAxUJDGIiqq7AzkpiWuk"
                "lkbf7fmXldtgZ/n+pjHoM3AJmd3yWpauyp7j0Z3QBOiDsCnWqRBgsBPq2DOUjufuavxhtsMV0lSb"
                "AKA+6o0JCgQGjcSPp2LglL4fz07XSP03yBTXt2yK3FiMnLMiLAX8ama3hI7/VBaDZlKezm7ZWGIY"
                "QJlaMG16zA8TT96jLnJwurHKWBM5PJWbvetgYKxJKbfBRl10IYwNDOF8lwtsiST6OO19B6JQAT/S"
                "hDpOMH+vgsecJbHO2GsIe56no4W+j5PAebpQXkHQEGUKXg2tIkecjQYdjervW9y+F0kN3OjZmLo9"
                "HEC1oSA2YWS6vmysx4lTvBUptLFKn301IZKTOc9AH82GP5r4OEtN+jjzOa7pzrISYVLGBhDf5WCN"
                "LlhW/BFmzk0ELAppGGr+cpZDlATZlX7PcOnYkqE4eL5dGcRJO+5gnTZC4PbpDMZnyIe/YrWx/qjU"
                "XLgEjX4++7ll+mzsjjz/TI/usY+jWJTtf36Vy5PU8hyja2c+3AE87uPSwUtfwO3BxpbSGp51eEiy"
                "5yiHlpSzGYcKymtxJgO0GaoscSdZ4OLC5P12F3bWrvr4cPhyfTmkkN9vckbkjqIcFnuLgBOj+mrO"
                "JgMOsf6/gN4ElmovRmW2AKW7Y3lHWUQEKhtaaep3TvRBOmw3FDdC5bABfgL2VBcc7d3f36mgP51x"
                "uDHf2AUZFXhVwV00oH5zxNSCthssQ2EEuD78hO4MjxDIlGqHIOFjkT0SC7h20g/o02ztzSQXwDMt"
                "jUJwgnZoAdfuC1vgH7PS+jh/haGwscQAJmAVZrQZDvZs2N+iTdD7nq8cVzdxoP0oNHIWWWsgyDIo"
                "ohyioCUevHsJeJz8UsjKczOkjW+motdcmDK+VkDyEcOKmYZ91FbpytPkJBVpAtAXA9pNhtmV4EpX"
                "vF0rH1b8TH6kdHtpemiwqZdTVYeJdDFtnzfpWJCw2FnISwq9ArJ9c9BlT2VujOBMwu+V7eJyy/Gb"
                "QcuJzQ8uz6cl+1x2JJTbtxVgtKod+9YqViJYo5e9Fkev8MlpNjAdHvjc7QZoVRA5BCXky0f5Spzm"
                "OTXcd+sFyG0hI9lAqmpiOJdg4kR51WZ0LVTvlOqP5S4GyF2MZM5zYAG+a7IXfkoYoSz+yo/XeH2g"
                "j1K0t8p0gOLTYOwXcEfZcEitKwY/t5G1Rhxl/yeSBxApMozBoTjYUlrA4sgksW1NlQW8vzuok9LX"
                "SRybzx/OFEpXCNAyWBzjxfCMWAvrmzaXX9j4bjSTHXHOpDM0FFS543g79+5whX5hjeEPRgldhyMI"
                "yGpRKvUXyF0HDmC2WWtQbST/lzxnfYp2FgY7a8pBB1SZiFUDb3ks0OSl4+MMZY2+5n5ywjHZUwJI"
                "j4+R8bb9L/DUTcQWQUJBb4E8zvGOpvKYUsEMs1JUXZCKofgCyohFcZSNfjTzN3BcG8+nAQ1XOIU8"
                "QsrCRc5IdDzOpB/O+mRDCS6gSVk0CKxfn8uxz9xOawnsuGjYpxavOpJEiYNsZ+nEG4agUOZKbzIX"
                "Ixi+gj4Bs7OnsjY2L8z87Opn8ng2gEKpDDsbZCh3LDySrnjaYZWtjmJ/8fP9ydzZ/gDYRDGu1gSx"
                "TJqY/Qo1CPbuJpW9gEL+7hcT7XaNKYsCxN9Yd9xJii0imWgtR+ihbeSMygPe7VIoUjZAFi6wzjFe"
                "3ukoU2nHedyx/1zFjk8y7EDkGhMFWANJXTFHRnyxRRvuAuIk/WFa4QYi20DSfBnKn90rRwrWGqQs"
                "GMSV7nriFhXu4hJt8qnMjrhw7S5TAvssGrRZ/CSFFXojGcfcP9+fSSRwdWZJDiJusFEyVPtCt0Hr"
                "W6M+XqJfX+w6aMTL4LztsgrVsJYdG6n6qw1CA3GY7ZziYGJU0UAUZ0bJDijOinlGmrFwqpRk9xPR"
                "j9LvJ0IYTyA4YFbkiVTsWCOcCnlGP/U5C7+3LAeRw7MuHKWCFW52OT9MMTxXH4T1md6guLOdYz4t"
                "ddtJtDHQOTojv4SO6MWq51OaTnRFI0GQOMs7Dc9jpHYBioPSOZUWoLu2hZO34z7c0+j33A75+2YK"
                "rUDkHeZzieItcpGqhrlQ4vSqJ/3p7nFHagAyfW0EtC+2uUCfVbFL33GmWq10UZRP56XuZCwBpUEx"
                "ZtNTE1SYCzdF1sDIAzqJYShMHuXubNzlAZa60intICTA4bu8FsNdpFba7ZP16FZ3RoVykG3RKnWd"
                "B0CWJT5PxdMi5cv2fLYD2pipS6JkOmZWVEGEgC2IwyUrPkqnZa3Zf8PXd90ajXqgRg0ydTdHoMIo"
                "X/+JTmTf81qe17aiun2KIO2CsigJNQwAQjkeCzskuubP2Iit26v8Bsloi8wBFDFJAZwN7XYLRkos"
                "sj1roQlbVc/uyqeOlaEK/u7+YQbEKPFPpeAkAShxNXtZ0mSJaoe2kpMvZwHdUImbERdiZWHhXbHv"
                "6VV59bNswumjWcC3s9SbNL1VVKosjBZ+4UB/Iyp1p1YqQE9YlALrga+n4jGSFW/YaqGVZpjVs43R"
                "ZOVb0Rjppsxokc0wpsmzxzM7/92sJ71+11/1xgw/WgFCwsWDOS7jqWRrpBcRZ9ke/3ZuxS0VRNDk"
                "PL3zZ3PYSOcKGRxrIxL0e37aBzTZWHa0/GWOEygSDN9EJlWwR4Btilq5cZiX+3W//M0cSxtcbbYG"
                "4roTK4YDfzRdaJBEk7/q2Qc5Nm4UWQ9wsBez4kX2lwt9hnoO9DizpM1VW3GPqSe48yni2F0hQdeX"
                "zR5e9+LGPCeazALSgCrzalekkcHHaQsjlbyLS6Wfy/MQuMm1oyg+gOmAqiIKnOFpXA/sWKl0WdTi"
                "mDP6+/eyAlRMY2jDtfhmLJ2uYgOyJX2OefzJrNd36NKCYYqjwFmLRXAiZrt2frTZ6tMizZ2xJkhS"
                "c8pn3hCbY2GyEF/E/DV2qtnakyO4rREHqi8ZDum4qb6jXTuGc8giXqnQmoTW75nM/3siP607kCQ0"
                "BqHXd/2SOlxcU007DYbqt4KAnrh9HDn8hAn2qwpGRbE4SYh90/f9U1h3QJdHfbzX5exj5fV9sNGp"
                "a2d+kDjrq9oCi2u1sB/Krk/fOjsymYK6cWfQOw3hYnDQigc0pEm+Quh82W6/MGK/vgIKgGl/H0e/"
                "96KrLfTYkIPtP/gDer7Rb/VAO4zHuPzp9GSyGFIAnyNwFkNCfYe/utBSrn6nBdoDdEywMR1REO7h"
                "HhWHAYU7Hh71wWggzvPWBmiHwjP5iLZ6L8emAhGsYAy2J/Si2vvud/pGqvfO87+7quwOV0DMtleA"
                "68+xkCuxxvDVhy6KOMhbBOwHmeIJCe1K8TPb7hLofYFUyJUQvqvs/fkT3ZnGIe2RF+rLqbuOFm/w"
                "Ce2v2liPr5en90DXX/aBbPy+O2eyqpoYIMdAW6oNJspUUVyld/Yw5e+DJWCOp1Ch0kApo5h40mpg"
                "OnuMOQJxmPoLl/r1+Ekw9khl1NlgtGlF8Ggzsdnq/VGmT9PunOZl89p8jATipBlTJdhhmC12lXUx"
                "ex8tMHGa+0C4rcG7TaKrAJFUGGtLdLS0xHN3HCnt70udVR0NLu/DQSFbxiu0Std7LrbF8ym4Svr5"
                "HDh9oHnDxXa7ekcYTeXyaxBbDy9/TWNhUGXbSi/10bn7ZSVcggGSMougAfz4TuTBzqCoeOae7vTX"
                "sh13DMz6IEcEFCYmBDA0TTD1URcq4uhJv9/97IhzcpqtK4AkVIY6nAA5oStLC4y4iFcKu2JzudMG"
                "PdZVIumrZ6e6dDAyxjJi1YhF2jlLf3SRoy5qmZ0mUnq0vBtzodjO0vC8uElli3fRR7eWG3YWoD36"
                "gOfxKgMl0uGAbhOMvrdQ+iDteebEDmwPLNPLJ+UIP5jbYGypidWGFkXY8/TDsSEyc/6CRYZRngHf"
                "9fhHbVgz05w/z31gwsYlNFli1OpIvMlM3wFISqJi+oTCmUe++3gWMeOSx6SGM40CiOpmZnFRDMTZ"
                "YD9lSYzkEjrmYmQEH7iAZvuLCvItOrW/AJAEvL54X0BQnBAv73yh2f76vF0QnnTYJrYNA70u8KRw"
                "SRlp7LBd+iHXhV+GTSil42oO9DK1LrgdKwokW6pr+ZujItTxfEInFncN4EZh1VH0ikMSm7L+FVf5"
                "BUnHjujVEQOFWabVeQc5HPqz8yx4gNk7/XKrPiou3NByZC9IPcyIjZB4GC9+BmF2iuv4+DbXJ2mH"
                "S3Sb2FfAqoLZ/CDTJIaL68hMny5+nH/N/d94zROY96VSfvN5Azl4mFOSsywGmQN9SpznfsOzNRee"
                "fDQBZNwaBXttiHSEPRejWJhuLELY/lHz+S3vTop0B/OiocHcZ0tgGmQZ0JLpNTRQ5MR53twAPTXK"
                "RGlVjBwO6V4X2cce+GVX2l7l2p6GS+y05B2xiCtjGkCvumIaQl0cpjT6y9mf471uXEAOXGqF0h6g"
                "VYXh2fpnVTdrI+sY3K/P0co9mdFOgtpUpWngHuKSBYAL3W7lcsuPgpjFS7jJyWyByVQYzDk07V5a"
                "1RA4TdfnOEv6xwHCfjbt2e3Pzr4CpKiV4sxJlrprtbJclO8fuQtxlHZK2D6lQFZEb6fa822FUbaG"
                "mYVd2dxJN3+8cL8+PVKgdZXCjNdB9tdYh88nmahHry/5xAuuDzPulZlbKZ4TdEedK2RcmYFcFd01"
                "TWsPXRl92frI8nH61kacJ+BpMinnifKWYmESCDz0CGe7Sqt/m+wManZO0w79QCucjMTCqGb0/XOr"
                "A9qSDvskTRp5p4XyXIC5e4Udeh2Go6nSqNNtkPV/R1tYwMte/d4qY0AgZvUm9vu+z3y4s9dH6uVk"
                "7T6L9URSuKGk3DZYjY/jVFrYGuwvLekRksvhkdxkxAkW6K7MAv0DNPlq73fsne547ZsjVog4T31u"
                "7rGxx6hA8urBSeFATCqWbtWAoDj5mTAp++V0e97Vv+H0BWOkVvvNe2gBxY+OaZqfFT1xmn6O0TPZ"
                "sLWbNJRs23U7jhf4nywzdsPmd9gIG6lBE08qQkcxcVaI366tYKNAawueM8s7cs/jBecsOn5eHXnp"
                "THU0lxxhMoK0tpi6R9K3ed2+fa57KL9f5OLAQsl4BFD+ki2ouRUOPfT92+fvn3YagjIbEwOPL5cj"
                "IiLbn86Vx9eFpU2476+ENtTDE88asKQmcZQBOPhjrTz7bkrRRYg8bbCK8k8s0k2BFDuSYjvXbYRh"
                "BGa3a6V1MyF/U2VoyKZWbuJkDIvivDWsimu8liv0/Jw4r5+pdYY6jiQzi3zk+OzgZ296pY/0jiPo"
                "MmJi1gSBnLXOqLmyI5LhAjKhGAmpYw1KHKY/LG7fcf0l2qEzC4xAntSmWHvUcen+CaMmDjOOTzZn"
                "szgFtXswRvQK4FGrTXop2K7mY1FHHGk+D4/aSPA2FL3kHBkSGPs7xqB0CI+KV+/0t7M+7FbbkSZ4"
                "Q15KShyHCD24H3rf/Vi7+acjW59mO1m9T6/1RHN3plICtzpGcZXeIdXsfRGxY4/o5zDPs5c8UYa3"
                "2L2i0zEFpRicbLZXGvuSZzmLOproEnqAvjLaPQ7XULPMqfiycPjSGtiU30htuDxFsoIM051hyxi6"
                "0rF8MzEb/3+sX+xELh+nZ18fySFQz7ghcMkJVumweneFJl99v+g0vTDtaWjHdcnmoDF+3WI4EyXS"
                "FDj5K5ZnY2SH/l+iL+I0/fEt+tbaF4RaKRPh3RStfbHZ9wMwn5A7fMQREMd5LjVo1qVbAD1xDyrU"
                "SncTmCQX0jilzfyZ2zf6xYOcSAyB9MiEEbmDbDBdQBEMD+NK0FrirCfr9YmYGDTm7pRIBnBkYnGU"
                "iycy6KhUz/3e50GIjMzvnhzP3OJbafs0s8B5QSKNLtnvBaXucI5mIMiGbKo3OUdDBTatMmFWavx8"
                "R9jBZi1HtTKTMhO4gz6IlhvLICx3H5qD2fP5rrvY57PKUR/gDD1REdRMb0o8cGidZl9oip1mvVZ9"
                "GDq+IycGa1+NZvfKTMWuSusFgwur0trXar/Rnm8N3Q0EfvpYtSysQvNFhuHryHQB3Xu38GyhVP1R"
                "+8DGfg3kBqm3dhOr6diH4Yu6PdjENa9xskqa6F/BLsgqw9SE5Al8pZeE5Xv7iQ1nR8Q1z42IJ25f"
                "QWvfqDeTGrxi6oTD4qjRG/R6iw332BUkBUU1UGarDqp3x7q4zwdi5p2WXukns52C7U1NqmlIlc20"
                "6JBbCJ/MNMGVZn7m/euj7P8Gv8MQwIOZtjcH1iBsGtDScZ7Vu+hhz7Pd6oMugYjj8t5CCsORMjQ8"
                "Usw3k8BI56T1hU2eHGduRYKNfL5JJFjcc1gZ1mpGQCGxvN6NP/u9bHq8Zp/sfAcc93sQOuPBGD6J"
                "DZqhNQyFLO8WnR7INbs1Qvrv/jQOWPuNwu9VRIzzhf9v0Z5bBrtVa37cgTHVdrS4ieVCYGfHDlUf"
                "SpgZ01A63Qi1uIfxeCYabGj9vu+DGO9aBZar8QpOjxNON0Ve0Wh1dsuHR0gbs2KUMVCUSvM24PGv"
                "i2wWw76WZrSBrdVH0aU70zgNhJHye0epgcUdtS9C64LWu7d26xa6+prrZOIBxB1UmQRo2VJsAZlZ"
                "sCErfxHd0sRtrCy/fzU7MKKHMgqPikKnY0EzNDz2KMreQb0c5upOUJuIXKoUmQtVnHhIXDqGTpQB"
                "iieOU34Fw3fdKwT42aLS78k2FQvjYkwlp1x3oc9TTw3dZ1/NeXEkwTiogUvVdbEQwleQvl8meiPU"
                "7eR6bVa6i9S7RkBgrBwjx+m2crFgixT2Su/nlkETLwtQH/XCeFl8G02sFonjL4Rt0Hs8f5vvJct3"
                "NEVi1ugFbX7xaLMufIAhdHnU8++bpx3c5m5ykw45smemCsOKoUfO2317fdw0sDErBtOOYsLQ99CT"
                "GYtpB77Ji9Kuyt5uWFR3LL86W7CB1a9TyfLgVRe8Rg9NhbhNM2W3GL0/rT/aSFTsQDDDcGATtOiG"
                "tcQaDTZBIuweI8qD6UE7WuIA5boVJoE20WYNpzDVAeyd1kXNnD1IOant0MuWfhNi0uGITayYPl5X"
                "OQOF9VhFOYWIm9w7KEVeGQhKBTriDDjJLAG35/UlhR2/jezBp2jZW5rsQP4Vrh0HMQOOp8JR6wJH"
                "TH8nnyYj7FilgU2tFGMmmWnIxo8FxJ54WCR0Zl2UeFSGsCPPBO14S8o+OT9KbJOWTyj1bOo2igvi"
                "IPNp+skOuBAxo8aAHK8r6rwWGq/edIbZ8FqyRafv8HrjNP97YkpUgdDVmEzKMYD4LumAL7gMzfuU"
                "6pxshR6lHR6uX5bBaWWKyxrbHaSaL2Klw+jbpx+WaE7MvWAtWT1vIp2xqrB4YlVhKSxnL2QfibBB"
                "hpvqtwyojZRRc6DbvGKgc8CH037saoU+TnkYI7MTsAZwCGLUFBMcJpZySFc8xVRX+ixvaeG2Airr"
                "5Zedw/LU3ndDpktfHGjwD6edRJrN3nX4pufNXLDFzlzHcmf65ayNvYjED3aU31/0uKs+6PO9pOCT"
                "lBTsPrdGP5bx6EFubX4crn6YfjKr7q7KTQRvK5qy7t6QPIiQmXouBGX6chtzMH4b0U2zUUdfUCBr"
                "Y8knIfU37qCNbHmwAJKxqV3IXcGqVyqO+oRZa/5u4wt9oO1vwnMdjOBKlbzHhKt42PFuWjscZ/Lh"
                "S4Ms/Ry7fWsG52gIF1RyN2C9FsEsTcXazBwq3PVpajnyUM4YmlIKkgsTT6UCGeFgp8zOsa6aSe3s"
                "skLlnFx4dpNHgnhppi/P+fytY9VBSeyc/KnV2e+k7mveNm6d6T0OvpfvApFxmwOF0WJNLq22hfpa"
                "2NO0097Jyf2DiHDc1mJ7AyS1Y/Kjd/5F95PXz3REXAJl+TJMngCwcV3A8PGow3/m/WzVrr8TmgpP"
                "dWY9RzxnuRe9JJhZqL1jI2VeeOPzxqxjZxQ3fUYryApiZHCJBsWCiZomudAUVvpCqjcOdC/iJieS"
                "BKA2UkaR0NCVhOm5i9BpMRYcFdpOfkJnSmyURUtRIBvCF2KPb+B4gTbuK+Is+y88m5d1cICLoI0a"
                "ISGnmi9a9ILlW2L0ZWTlOcnR9Ra9NWRaYaA8DjiQHbPM3n8Vjo7y/VTSoziTgwPi6dwokTizUWYL"
                "0Ftij0BRxyWSOX2hm55cVH5Xd2hH9TtTbyZQcNVuN6bE+uNQow/zZFLQFAoHJNjB2P0iABMO51KG"
                "ZMfulRL0e+7n6FuToh1sfBvHlwAXD94DySJPQBstLLQ4+FTOuBIYTHoPKyEdM3kUOnrlB29EL3st"
                "Hx8gPatF8GDc+xXWRPDRrCPxeLqidFoOZw/K4TYmxA7EcIWyWIyV14bcSP93cfG/w2z8kzu4Psf9"
                "rmfrqZyKCxvoyo1Rw3XfjRLQ4hgXFfQczvohd8DEgArC/rRVv3eMVvsiInWRTxe0CNvLw834xobX"
                "wSyz9X4vLcRKYE4hroa0dXZO5P9GKBA0mVOYwgrkw6MPnW8usDe6BUsvC3+679kYCmsFQ2ETigUH"
                "5kSOS/VeDR6mVdaxH24PyzOvmyWRk1c5HTaIucB5iTrS5WduSeXtFv4vuIAkGlIg1HvImGx45tbx"
                "MDhT6ecyThr2fYJwBg4BSsyhoB3HvMeffzAG6nmh7/LTm5/ZowmECKPsWcwxgeEiYxF3vgjqNrr1"
                "8TuLnx0/74zNAc4zmHwgAcoOXbDLsNgoXjRDc4gf/wHCawOhITYCkRaaV6BGCGwUcPiEqvw4BehX"
                "vj/+iG4sLkDGhZhRRZLtpshrg9s0zddA/axPM05xEKYYHkNeNc7BUsGtnotPZ8Po4eidPkr5FV3H"
                "1sgDJDSoM49nosdTMDBXMRAhm7Cri9CHW/UdtpED40Uhns9POOe3Gn6BNuqLq92NjVuKuJOSep1S"
                "OOmIGspbothGAK+n+DRjGJ1nmuwSbKBAhN952Xceztm9DmabTEu0XSaJmy40Hfx7Hn9ThSCAlFsa"
                "pYwBfovACSwW0H1uf0YixDHe6YYuzzbnhiCAcS5UNzQ2X98H7nhHGdBDae8ejhbHRH3ezX8dBycg"
                "UUCDOk4g01TDuHaFb/m71FT+8WwHB3JxnQUnjRG5oz5IDbOiFIvc+6smvfON/hv5DDsA/ASvuzK5"
                "yChZrS4GxiMNZur/Gyqv9YlmOXynzwO75yWnUemz4IW3hRGjLhbpyluE8lmL0PXXXUGOr2gj5pzR"
                "gMJD8FyudeykLEoPklIfPcmNtdAQ731/y5mkVBj6ZxhoJvDD6T8VGP2W2yHY0dTHAmCklRm9O3gk"
                "F3ZpwdnS8qqdlsLlTSbC5TCb7wfagea1e9yTtRu+fXT0gbPnUgd1gTjOOOw+nwHiUDgQ0Qs5YuXi"
                "xD9bjOPel7nTx5nn7KmTwBCALfTBoMCXD0jvHTuduT11YeMvtCoh69PY4Y2N5btvBBJiZTATCdSa"
                "w1Q9B7ajnWXvL6OLonYqSGAmMFSUkupU4CyAtRdcr7sE/mIWvl7vv/HF3LGpSQYauDvFmtiVGFpd"
                "tOgWtPGvlhsTpL0VxqTcBOvKJpQGFiFfsbW/OxYbptMo4npzKfTfA7qZAnUzjGMAiA0VR7DYqBmm"
                "G4zxQSTOUo+O4yZpAqAPklKo+h3Um4E3GG0x7eiNTWeIegcQ98DUHV1ClemDqoO970LlXmBOqvz0"
                "7myhWZ9Fw+2AOzoQI3RnKHsJ5u0dS7O9F9wDRaVbyrq/B9oQE8+8akAAa05NOkC89MInXRouj96/"
                "KfpzeTQYaGrgV5Tzx0hgwbzdcaSniGGjdPHKTuBqfX44vDFsR0wzSlHc0GpNcApYd7zxTd7FX9tR"
                "Fdf3PgggzUSY7fkAiH590xeLNfOEKkNzWnlUjzmDJg0lyEzkJh2fuubrQTp29xY8NIpCW6VbeTSf"
                "YWt5bsAaZJ1Z/qDrB485wgsODsmg66Imt1rJhyy+UsAF9GkpFgtfxNvDJt9P5/RdjNBfKfyBnktG"
                "/X6WoC6S8QlYABGAMQiHNMSYj08DpZ3eADU7ZwD8PhpOMBpWpwxraAkk+ItpAu9xyR8KP/3J9JMX"
                "+ffjbIJi4+0mL9fq4pOJk86rG3uPt3hOjL0zKVLEgyuUSaCjjFm8/MEbi/cPPZC7xEHm351tKJBs"
                "cf7eisaXHTfkLfE8uIxpNXGQ9fiIfdL3IBKcMmijz25xw8Q/+sxZrd4s2RFHa2dl2DPyCWp9xO89"
                "oBrYv1IMH+f7CWa3aa0/PjHaY2+Na+A7i5hyp9o2taMEtE3nz5XPXui9PKzS3BkbDRXKVwlco3hR"
                "SPOKY2YF7ywan3YeXQ6JjSbveUXJx7Xfs0yrLXbmC/OKjR6ROEd9mha1I90yMOboyawsBIwy8ZRj"
                "OGemYASlv5n9Vjzq95p9K1IAJS1RsEI0GV4It9ri2TQaVtj9PM95cqCJCK+UCCHBSg3O2vMzp58R"
                "egrNhutxo3x/9FpXAbe6MPdQhXaBWMjhsBS7SaPf+cejgjaQmg0B4vq9xVpi4au3iuMahG4ue31U"
                "0rGhLAT3kNYS90aaugi2qYox46XTtIne/gVBB9oCVaEC/+puhGKY4OV5N9pE2fvTr/jW/qKA/UUw"
                "fulAkX+4UXeBD6e8UtmlWpZyEFA6TQsCAYolGlVygodTYZHUFW8vfqjtyZ6mHAbLTAac80lxGrXx"
                "BRkiC+6RYXquvu8oNlBg1GKHnL5Tn68ifHthpkgNvOsYoGuDRz55OvNnXUqfp52280+4HYJkr9Tz"
                "OT9QWbhTmy2Cu5XdVWY5jUf4XnCazucfnnavxTRdiI9gQJi/LFl2R5Z4HHO2oYtToItrTFhDKpLL"
                "KOY7LyibNdmyc1isd272K7shuS58pd5w4K+qGNmhg28yzazrnX4k9yHZj13nFeiOrFKL3/l0c+R0"
                "zUHZFeu3Uuni6O/mpKKCnZlqIgq+LkKrui9YUYV+q/tZBv4M1gGOU0tlnkkNMOXAV3iFglepryZs"
                "P5lSHq8xN97xQDMjCqELtB0m8NIpbZGoRr/hcqf9mT2eOyFgCElcBthtkaIIRFza8UATZ6bqn8xL"
                "4kj1kFhmGiPvKEWeYewBW5XgfCAftpP5bo1tfcR+Ydi+URYh8ZGMb+KiMgJ4Z8G2VLwP8lckGzCd"
                "4qd2vpORUZ83PSEMPBfZgRxrC7PB4Kr+imL0Gx73nFXX1TLTqWaCSvOPnApXmrH7spvgqFR95YD2"
                "EIeazz2dO0vfaihHnkoJAtJXw1t07zAjVd9Fe6fLo3rj/rkuSZg15Q2wopKSbCIlcS8LIRfe+baS"
                "9HPZTvaTsztds4DVGnOcAcC5hkHu7+PMBU1G6aezn0UXXt1TGrdZA2gewf6qwOte4xtLLQ/7KHfq"
                "dli2UxZfA7UR7NENZ5/LKxo9elM5MumY3uPW0LBDiaI9gAZBEo/fWjYszG6sMHukjTyq4dopNhUx"
                "jsKZaQdogjB9yzxsEQoW7MJC7enbfIOxZx3URsa0QN7QvqJhAZdixl6jQcSjsX0uL+g6aBxg4YxT"
                "F4KppqngbhLiCtur0T2Qxi8Mjq7vfkD78+FD7GeCrRAyIQsIvrJVpuadz+Z1RPbUaAXayeF3XrST"
                "QNbRF/aLqrAJigz6Rb+FhrtoPtfrfGx3TlYIvAINjjR1AcEfEEDiKNvZcfv0OAWMj0q3ezjnxZdT"
                "bYWYaJV+1/thoOakCQIamWrMWBPAsYvfUrlHTfZNt/Lc3Oj6/WOKEPjM+A2KCnGZ2fsCBzfMicQp"
                "yjntsF6+etSYm7y1Xb5rruJs+ifwaX2SeiQyZGI4byC0SplxMIR0YKN0fERz3/vx/vLkX2t7fGu+"
                "pRqGmecl71n4x5B0NhVeWfgz6WGR+UHVsFwWEapSi8k+b30qXvE6XvHqywv9hh8Vvc1HRgiKUBns"
                "yYjz2xgJR4M3eL57H3rRa3kSrjfVDIMgSinMcSLuo+GC6N1awexzeTUaoJlWH38+t7L+TED7Q5Fy"
                "54/niOWclusVczRdhe1/rJ0KC5lFqYEriNMfGJpxYGWMt1gYV+hNmvUjlfpstmEFWFY+kCZcG+W2"
                "O60s8OJNWbJRenkYE7WDPQFXuTdqigmYEvDqKb4IAkql2x6XRxm5O0QJBXItGxSrbS/AwqsisvhO"
                "WqUnwq7PWys27nGgyyxJhdKB+fqqYC9uuGAfdxpxnHYK3zytMB3dPDWYtQ+ARTU4cKsFtuTy8yfo"
                "K9z9KPLRdoDYJZRJmQXfTcVDDs+KAz0LnXWeHievoNmFrkDRTtFdQX2JX3TBaSHxqkrP1/1gIJBe"
                "FnF4ZSbrDqLOo8AXvZhhFce7Uqe/mfVJvN7m0gfEqEnKzS1Fxa6VXE2Ex5CUOMtbDISNNnJWtYNK"
                "MyNuBq5UvKfIhjN7u7HzTO9HBEbTeFkAG04qjrvtmlUWMUD6CqGnwlGOalv1st/UOzNkHwlR3/2m"
                "HWcAxSIhpLOAqIzD7INZgBoQYxozxqzgHpeGkwNw6uTntInD1IfVmNff8iG+++5UoV5zaSAvHr/m"
                "PR1b/ITm3Q+dx8kM6ZkiBmZUUf4K0J3XgttJvJUUCfY2Dz8r15pIDkD/o0ltgACpUHBGlQ9KxLSj"
                "LIUWEkb8E1wONNP0ESMCD9Ra3ZW5ii2mHe/nlx0eRR7nOc+l2CAZKJmIv7Eh/HamDe4tJGQxbk+h"
                "H9F9EMKzqMIEBGJNxveX4IZXHLVUFSaqtZe5sO1ltFtjpAeGxbUgbi4lKUyUz4DzPF1xN/SuHtih"
                "R/THd5R7EZQoWICyrxTQXS5CWIotWK/KPplZnoe377iBoiLQK3MdgT5T8V4osBz73RkFXX+mnJxv"
                "TgAT4DBNGKwRkHIpHnykKKY6u3e29Ew9Onyf9OzAey7OpHomqOOxFNvHqmMaK1Aae6mnnYXJTBkT"
                "QNxhWamHE6BeG3ZLO5wo9Ss0zfTDzPHJlzMBtMOYonN8Lr5OQbBd2n1hvHCrrJgr44jIYzIBQWEX"
                "qpWSGCqQGGIbZcJ+SOyHM0PfQLcMQc/5exHn1YxZZ4CQuoD1UZWCH8ueNJQnDzdDkwEdeDqlMBGK"
                "YD7nOELx/Q2Ip9wC2e5pE677UnPHNy2MlT8QOBcbABVDsvVdRhk7Ps7+9GbjujW1AQcGtWkzoCfG"
                "73p0mGRV319vuniv+83Qg8QOICd2pRgTBRj6HQM7VHAr1JLm8tTDSyKZ1UfzgrMO0ddiEA9okAtD"
                "v0DIq8grksYXVj1nTa2X1ZumDAq/AWCuR9yATcgPbYY+yl9ZE+2gcwNk+ZbGLN6AtBgr5UxhxtrP"
                "gdK6rnoLj/3IsykogrYwPsAOJHIVo7F7yMKBTl/o9RYk7hHWRALDlbSg8mcrkBtiafEnVGz2zRSj"
                "1201/2ZXaQ0QIDszdQ/Ac1a8V4/eF+dYgsYc1fo8ZmJjtOkwb4kZdiD8PV6qC0bt/VRn9DSutnuu"
                "6cdoewp86FYro3pXEAEoi7mHthUsm+3Taz+DwL8aU6eVQfN8trdf9e4LJIJgGSx7hbfyC735huKw"
                "3T3MWsEqqOO4JYd2yvqyocohzlP+AWAhWgVRsd2oNRdZYCYCO6ffpQRbFDU9u774fpq1AQ5xZwyV"
                "CvCP2Jlq6hhNap1NRB5ekOcGHRtouCiGFhdM62Oxmyg/QuxmJnTtNAi/PU2G2xEWA11xYRiv6BK3"
                "xVEuIj2FP8n4B+z8buCxHJ+hhVAG8HJxeKKLLoaZpdLXeZ6lb80KzIJQZu1eeIjWBX54UV+WTz2x"
                "Ps76vFBmw4ueyFnpTp3n/FWPRXwvXp+/O0o1+mXfp2Nf/mhOKs0xi/xaaVKPJiD0eF+ES4tBnUwK"
                "nUTZ9jdAOwLt2QId6GQ6RYUDOhnHQOcmUPD+fjD/6J6Wx9kfj0ndWJ8DCH4RAk/aOgKNy2Lha7Zo"
                "y+nXvMtRDZdMnk1grWwM0zkR3Aw7hdwwCCVehUdqdn1YXrjxaBrogijc0Wdg8U0Qh8NYYhDNZ4q4"
                "YsbKC7v9wrxjR9sB3nVjSJAB8hOlLPa9njiIpY2pJ3Ggfm+oOamSduTuDo6UQkghYs+iUY9asTpb"
                "hxyeONIHRXE7MncHecilUFGKQHgkeKn2rsHw/Kgovb/o+SimdOcsG9K4F+YWqgkkcTiq++MsmpSb"
                "1uic1F4PBzXoZHMOsliCgXgk4L4qjl2qn1TqWbpa0Olqvf3KZ3NLswlmHxQENkEmWJMbN7v+UJHp"
                "r2Z/XLO5lXCD4hQrcwmVBJjNvKXt+EgcV6c5nGPPOoC3RkmRiAsZ9xQeHpjj3gRnNjR6mVGLHPYA"
                "y8xgCbbpzOUOUgbMMWdTFxa2DxeBOE69V8g/mKroFY7nnBF8gOlx4OWlQupz/uzbkz1TO4uCnRA+"
                "UBBG1ZuSroI12o4D1/xlw+1HHKc/b8q4vtuIBE/n8Ftse69CsU7h87uYmVx8fDOI84yjOJ+J7B3M"
                "j9MZn2XTuUouMYDTS5MVqNjZ08yDFoKZ2R8gaEpjduuWc6VCa22hVBBYzmew9ISxUXqq07yOSkGE"
                "3cKgUhCOfNgNp1dQJLyCPmmixEG2k4v1KZZPgeS9My+5A3BCUywrTolF3E2hX/L++D74euqNBIoZ"
                "ybwHOVzFhA2R4KzFrKrk8LhKOalVmNw/DgTvn9yZbXGXL2Qf8P7JV7I7oiq32qHLb/rM2QJykguz"
                "WEfpigtbeq34+mnJethGCPGjOoWNyn3Eln89zsb0lgmW6yvl+1A2TumbQn82xW4tMLd2GjN/S4Aj"
                "pQJAFWwxMdfDRijHfCes9JH6k7DdnTZdDfHJldoP9d3MsEGWnK4wW2fbIIlj2GKf7Ic64vIxz+S2"
                "tbLBftJ/2kn6BsqzmPfZtg1lojuD4awJyD2YIFcHMnWmPfQxcibOsz5tYYPPpn1fEAHiGfO1TKDV"
                "DqxH8pL4axkmnT3L9tf9/cOE9v0oqbccZKKHJGYl4Dnc+8FUow+zP7+73LC4KLJX9ntQ7brI/lyA"
                "yW1kMa4PU8s/MISLjmBnHOYdKBQKftHVG16ztWD9QqPs+Mu4swAyTlXmVS/zV73jFbDAnZC9sjT6"
                "MPU3yvYNm4siBY0yHKSKaqTFOK6lLxQ07MBDn00V2mJuGkJqM6Z0hNzELXrNhfmqsPlMVf0we2K2"
                "DWogtrIysZUgHdBssf51bFoNFfrJvNMEPZgDCpzUopTVEnjTO46hVsMDJC2dHSBpnpZ7+OVmyIRh"
                "zdQA7ARZTJBwj65Jryq1HgeUT4YeYPZug8mxEG4DBHTFUA+rCwR0ozds+ihNe4seF0jaxWB7EgS5"
                "KE5Lt4oxFBb0JE77bzybOxO5cJRVy/A3azXQYmJXgUPFtvhPJAL7/bR9+9CGbmayZ3OkjWWicSrA"
                "9+AoMdUFJuV9UbLfTtunaW+ATKcvO0KZivR7RIrFbkhTFle7Kas7tH2IwuUF8OxFBwI5Gc7pbYSC"
                "4m7dRu39QNVpdpYLO1uoN5mXSZHi95B80hvGKMB3vf0E47DTJPPHD/R6EW+A5PMnhWp3bWl4pe4d"
                "bjT6T7AEO/+weJQVufGij6/816M0o+KpgTphkZo+7utZAW+8oMt+Aai9w/iogNTVGYHCCF7+rvbA"
                "l3rA0Zz8HDj95azPzzn3ENCKDFldb46OFc7hVawtJsdCl0nHaXITQZKAUDHLe0SfwP4M9+qw7Oz8"
                "CMT6IYHC5FIHMu33h5P5chqqN1dJ9ImDxD5WxeU5enm43sSfzUnBCYYezErdkQkLKz2kLZ7JEqxb"
                "vbo8jOy6/lgaeL01GOc/gJkG3g1pj4W3hd8NuR5TzUyLIwfWK2EAuxXUmbEKpy74Fa/OmoGr28Md"
                "+g4UFkze3ZlpXAVZI4KjHAqGHNqrKi2bcT9J95iVRSjNgRx3oJTqhRQ2YOqivs+bHnf48zy5nQtI"
                "QHatc2JDEERvCnvKgFWmvstQ/lXPR4ldWy0lGB591H7QsAr86YbD2Bb+NX/1zsYPDIPNocJoqidG"
                "DSWjTEgUNLK4z0fm8rRcF3py5PsKuSvF+iRssYC9RbZ7L3dbbILwRV5ezYPtIf1OjNB/9/0CKOCb"
                "QpjCZJGCbVZRcGjlh6a5Psf4DVrCZcWmADflp85YaGXAghLz43QRCljYsN8actICOOkfgYy413Zv"
                "jOmYkiB4lyY/FnS2GQ/9DdnRBhdFK0oGFCZq0WyXKVXH/GR2i0sp9KtuZ4H5czsL0GeXIYXcHhj5"
                "wgjYYV9uhRZnh59yTs8MGNB/QQ04UI4DXk6GloVnIGhDf8RRWPE03Arc6SNwdRGxqAA3UTFgFzaS"
                "8mqf7Lf1ceYxS/+kVEfmVGU+mHWXdObFHAd6d9owEIezVOXy/ROf6QI+zgZIE7jUdBxu9X7LjW3I"
                "oz1vZtmbGAkaGDFgw46eTww2XKXTitPzt+hnHRiT0yyopWRs/ekAXooTCMLhfe4/I222es/99c9T"
                "TisrFTESGD9LouHbYifZIL7jXd2/KxFah5By53V/cEBsyPX7Lp/1niCuYorHJyBxiizunRbApj7H"
                "193KrESc4uL3Ru2DEz9Vw0Er4M8foEWv+Twubms+DBTuhZkPZ0f+abw4HxL6aQZBl04/l/5PqAtj"
                "XimlMI6r2ip4z3E71FcU7cYugjLu1O+PEYvFArzulfOqgv4yME07IRRFfmq1Rt9F+XRGxnVTujbE"
                "OSMOMwAswQo2pZfu+DB1yAyIw6yPajV3dpRggKQfBzNWZc/nRxp4foTDRkIL/VQ+agzaaS0NJQox"
                "+bQIb2Y4H71gxvsPooe/z/tfL907eCSVgiQUFPXbFhEOfbEQCla4VctxgJRO3nGQXlkYfDZAEwsG"
                "GbrCsUf7WWXSByqnDarTRgjAj8awa3GggBnnODtZdBHSlGy2Xa16cs02QT0HYJEz5lRFS6GFGx0P"
                "PeSP/J04S7tTa+5o4iamtY5yF5klG8pdxOdZDMsS0io7eq9PS+KuUzYBR+pTMMODFBQz0hd4mYZj"
                "RsYEgzjJOBw6MLOmzh/MoLhcqAcacfazWrMuvKl/SJ/r88yHS6QdDReSzSQDzR6XxMZX8/2fcYRl"
                "pwmwtR7F48+ezOroPo970zjFFdJYZ84byhL0cbaHvQJb1REiwFYqbABshQQr47wXPNvsWugrqD9s"
                "6N+ReFQw7ShZqUnxPGoAp/5CE4v4+yNCJ9+0chT1rBO5zHwKl5XhoCD468KY6otxh3Ra99rkJGlC"
                "pqMjARd6v4npSWywwuaLeH9Vk73P2y193FZf+Z1bag0oDp3yoIMh0vjuTf0XcIthrxq0Pq7ZcfLR"
                "RA0L40CZsVxtCJSfi2A7PJbzTkdiNP+LSvcEQ2JJ6kUHjRCWJbjCgBbV9zHT1OwWD/eUO5W7AxHS"
                "R4KKqyNgpsTVUfmMRqc0Q9pM2fIXRLAbquJARowR0b2t3TRcIlWFNVJ7xUe3sz7QehZRPElMB4uM"
                "ZE4zEtCzE2N6crGn7HSMXWuHJdozYTGiwHLjOHADjUDJ6dTDcWh6K/SouPXjXN2c+iqRCokZfgRC"
                "SbUFq8cxEEWUbtd7eXJtuaGbkaF6/X61Ux9PQEkYpJNpS5RwjtRen4kGcZbydPLA9c2lg8GHMfC9"
                "DCA5FLwW8gWoxz9Zeuuz3BfHPciBNUCM82TsQoMs+lWcYNhhicG6+apS2U9nf5agfT0YEMWFBYM7"
                "qmBYrK0sVB4BK6Rq9B3Ub/qErhtcZkpt0FcWKuSqAQUSJhQLDKCPl/Jo934uReh/rV8+X0yp6JNJ"
                "sbNBtZmLRfoCCmn0qLj/AipuoxcCQWFFKfqrAzkXzhcJPHevYfT1U48P5HIDC+mFUScgaqnjAdIn"
                "unP26exRWV1Xb4eBz1NYPqjdK8OYQV9OjCJ/d584BtSDXlz2/niJdF2gIKC5VO93kxxwPJPBIIeQ"
                "VwY7gm+l/MYbv+WoRh6s2u/RKBSX8D6S3qZpoFGm7/v/93/+f9v3nK2fJQkA"
            ),
            "sample/README.md": (
                "H4sIAPVXK2sC/0WPQU4DMQxF93OKL7FpJTpQJA4ABdZIXbAOiTsTNWNHdqalux6iJ+xJyAwIdpa+"
                "/Z7/DbZuyIlwPV+wPXHpqUSPp4644JVDlliHd40+cgfHARvhA6lFYTwT+35wujcsPoj26YQXlYz7"
                "9bJpHh5XKkfQl/MFNn4aFcgOVYDdmBLsTxZccTVt//13gwRKicKc3YKlQMklFHVsFVjt1uJt4oTJ"
                "eIhuJh9/vvglzlqvMU/7WBgRAlnsGEH8EqKw2irRambkUX1fzyDsCSlaodA233vKmBMhAQAA"
            ),
            "sample/agent-endpoint-pricing-conversion-weekly-drop-01-sample.csv": (
                "H4sIAPVXK2sC/41V246cOhB8j5Q/8SLfum3/x5HO48gBZ5eEgRFmNpm/T7vNsMxlozyBLChXV1V3"
                "9534ldJPMcd+EG1c0us0X8TSp1mc5r5Nh3PuxHHq0pC6QxuHIYt2Gt/TnPtpPMz0g8hpWYZ0TONy"
                "yOe2TTnX82Pq+jgeBnof28vhmMWcTikuh1O8pPmQ3+KcNug5vafxXK/Ll3F5S0vffv2ihJYaX/4H"
                "TeTmLo4TgeQU5/aNeBxPU+7pJtlYYY2ipwTl6RG8dsKgplftDArfOAde/Def09cvznyA5mmIYxTj"
                "94XKTcf+fKRflFAOy68QCkJwNgjAcmLRaGEba51dwZSFR4pdmvv3uPTvKYu8xLGj80JOesEsDRpk"
                "YOJkPPCJNuULfyWplfvA/T2fBhFfSeGXH9O3fFM5EFlXftXAZL0yAqFgAnNrlKcbVlAf/qLnnilq"
                "wtXMzFpgXGuEAVvkCdoTLlpSp+Ia3Pl0mobL6zSKviO+/XLZCUuAtpSppK7CArkUCnstSVjVSHeF"
                "tGbn0reYk2jfYj++dHGJN0wLSyMLHFhXVSXCxvM9BEtMZRGiwoKEO9iN5h6UPiqIVG9gRKpUBc8n"
                "nAPjya4V0blHTX9Ro6TltnKukyo3rCbxYnmxHOjGGo8rIOl6R3Hn/E1IgZXzmjl6GUiHwlF5pHYo"
                "VN018fqJP136fROkYrkPLKmpSbJWABREC7Y8nNZbD4XHJnoaJCV8EQyc99VxsyqpnC70rYerNx7h"
                "AbNL3/uXuc8/7zLPTSON4WhisceWaOoApEtjXAgraDDun6KpBHKza6UYE5BaVdb54YQyTQjqWryS"
                "Mjxh+rznqY+4Gy2XGxxNDsVqWk/hb7TZsqmk/8SmHU2Ck8gmS7YdPZnESdKWJNCN87DNJgXmL8Xf"
                "2ITEisv1ytUxQrB8keT+R3VVVJXg3gb089p5BCsfKqYhgppvkSwBpcJsqOF+4H2G6kiDULrI6JUr"
                "xQBUuUlaixR9cGHzymB41GA3S/YR0LZKGxRbVVJVLnCUYgLVCrehb58spk8miXKB7V/9Lw4iZxWD"
                "pQBgaYkVFtRjV62j5H44+xpWrHOUGpaWFYOqOkc/hAUPD8Ledr4rHyAvqLpDkNpHA0uMsjyc22a9"
                "QnD/Ppk1ylprHaRI6a97ylGr0lo2Vm1ppaNHp57OPlOgwfLC987UvjKUAVvXADUsLWlNH1ToP1BZ"
                "87nlCAAA"
            ),
            "sample/agent-endpoint-pricing-conversion-weekly-drop-01-sample.json": (
                "H4sIAPVXK2sC/82Z3W7jNhCF7/MURq43Bocc/vVFelEUBlfiJurKkiHJ2TWKvntlW0IbhByPJaPo"
                "XUz5R/pyZs7h8LenzZ9Pm81zVT7/soEv5z9/xPh9fPEshTQvv2r5fFntQlWfV4vQlaFpr4tFGOJr"
                "253OF7rYx9AVb9crQxW7y9vb/aHtqyFelw9dVcTdsT//mtjiZW3flrGO5a4Idd2P66iu91G0zXvs"
                "+qptdt34O5dPCA3ucrGPw1DHfWyGXX8sitj3/7zJO2mv3xzLKjS7erzQFKfd/vztysjr88RDDMPu"
                "EE6x2/Vvobt+VlplPtxVF99jc5zv2W2t1dMdnJrhLQ5VMS4P3TE+bf768m+YVjFo9m0dmvAZZvNt"
                "+Mjx0MV9ddynKEKSIliTpSi1l7cpWvRZitoYiiIaJQmKuEW0yKIIqNeIsoxd9R6G6j32H3n2Q2jK"
                "8VMpoEK4JFJCl8pMsqGJTtJJ6tJpiugoW0UQHW/a8WQpwTKA/uwO9Wea4XV8rpc/2q/9HUWuM/K0"
                "+SKXmiFPByoL02gSpp5VlYYpt+Cm/8ZNms4/vmeS2jQyA3RaT6oTp+elgWIeqNJIAQUvHQnU4Nxx"
                "bgBVhmNCh7Y+vbbNZ6BVOT5bNZzYzTNDc0KRgglCcpqnJizIW9KCBNk8YSssjyUqjgV9DX38DLJ4"
                "C1XzUoYh3KFNyNBUQmZxarSczjkXbLJzKlKbI09Sm2LuBrd4aqEX80wLk6SZZinzKMci9QyUUyWm"
                "UIJ3pAnNtp8zIeUml7qJ0to1ffPHCCMOa4vcW6rIFaNj5humlKQDGSFpUaJyhkXSoF8sypyf3x82"
                "dR6ldJKhSifyYVMJUpXgDJJhc5St5UV2ucp8yvjzjlyUM/IpUSSDEShOMELM53ZNokSNjixwKyVz"
                "9+PXbH8W5KK0MF1+E6StcxwfV0u7Jdh5G5qBiU7zjMcZvQJmGb9VL13Vf18d2l0+YgqlGBHTUN6D"
                "ZMSUXgOZipT1nkXTK/ufRsy0MmcUyZYJwICpTb5jgrgx5KCUCWrrPfDqHITwq7S5ZH+e2QHpvDxx"
                "KkW61i0S6qQbp6OAqq1UzIwJwj3WgyhhZjiKfNOE2afpMneEA9HBSCIiGYys08zJEWj1+DqnPcik"
                "gaIg0hFYzqyD4ElO4kCQo44xhgCva8KcaJcEzUeWuZGEOj0HpkIittONU9zIR2OoUEycfvkcbhlO"
                "myl3n591KMlSp8pvzjWQ43aBaMjsrq1nGpEyfk255wYedxu7RKp9emD4EBWSyNGRFUDTlGCYY3dc"
                "dRj0sHEHWE+YOsvVIa9OMHTmNB5JWzfz9uAmTw1r9kOpeceiKbGjQqfhzDVVXpxSe5om3Jprcpun"
                "dnpF87xnl55pmpLISEJwji+M9wRIRZ8FCfosyFrmtB2Mtv+PEbE0AvPSNJzBpiHi+3yilOub4+6S"
                "PPVVCMzUaeUqG1owklM5phqJg3RnFWdHpAhnJ3unRkvuMXFs39P9JZg+/f43FVTMm5kgAAA="
            ),
        },
    },
    "2026-W53": {
        "title": "Synthetic Agent Endpoint Pricing and Conversion Benchmarks \u2014 Weekly Drop 02",
        "rows": 1800, "seed": 20261228,
        "schema": "id, week, rail, category, tier, price_usd, modeled_calls, conversion_rate, settlement_success_rate, median_latency_ms, repeat_payer_share, modeled_revenue_usd, synthetic",
        "csv_name": "agent-endpoint-pricing-conversion-weekly-drop-02.csv",
        "json_name": "agent-endpoint-pricing-conversion-weekly-drop-02.json",
        "zip_name": "agent-endpoint-pricing-conversion-weekly-drop-02.zip",
        "sample_csv_name": "agent-endpoint-pricing-conversion-weekly-drop-02-sample.csv",
        "sample_json_name": "agent-endpoint-pricing-conversion-weekly-drop-02-sample.json",
        "files": {
            "README.md": (
                "H4sIAAAAAAACA3VUwW7bOBC96ysG2BxsQ5IlxQocBz10uwF2gUVRoCmKxaIwGGlssaFIgaQi67LY"
                "j9gv3C/po+y4SYoeLIsiOfPevHnzC30ctW/Yy4re7ll7utV1ZyRePlhZSb0noWt6Z/QjWyeNpl9Z"
                "V00r7IOj///9jz4zP6iRfrOmo6ygWZEVV8nn8nIeRR//en/3++3dH++oFl5sKI/XWUatqVlxTXzK"
                "kwyIQObesX0UHhkcAQdb4XHofiRBjrnmOvow+gb5T5vG0ixsUEiYF8V6ntJ748myUOfYLqZKKIU/"
                "HLf8yLrnNLprpKNdrxTVAfUgnmfcWXYN7XD+ickNSU+4oREdlSIWVkm24SRHHaJKHsiJtlNMs/P6"
                "CVp5mWXzmIbGOCZrBkfC8hQLxHqw9mR2iIsEAU2KslUNtyiXrHENtYnJCqkCE897Y8eYPNLH1EEf"
                "3vYOx0413Z7IVme1toFUDDTeK24h79b1VcXOnTZarqXQW4WFrsZti8uWOxZ+24mR7dY1QPs9/qmE"
                "x6TuqXGiZEK0nABtyHl0jLA1XWRplifhWdK9cBwgcyv7NuzkWdgpyoC27YyTnsPnMqPZIUvXyzzN"
                "8CtKPEr6Kr1nO0eiV9ToH8rSVUGLc3W2NYqHjl0QH7pZcrWYUM2x/jTL0qs4T1eQo1LQCwr9DXBZ"
                "HiNh+SVEfxlkg2I4yF01lKeXMdW8k4mV7oHyCbnjqrfSj2GJmI2QOgmtjnUeEysoDhqI+0IfYFZm"
                "r41thZqVuInTAd8x583PxJqoXq9LSugWzNbZSxrrDCyur68DjR9UfZXyCkfLEvcPgQfBVAfbqWUF"
                "0YQ2z/A+05vevGKx+EGLxfeWxPvPaMz4ICqPPjO9hq1pVXdB2HM3bcjbngMoJLdj8AxM8ScCa4fu"
                "6lFUqWk0vSUzaEwnoUYnHbrP1H3l3Q3VZvJX0A4eD5a1YphmEDCl0WliYd5IdpvgXCY3eQ7WhtRH"
                "zx3nQLDx0YW0k6xqoAncMR4GFCuNLlboH+owDaZRgqlxkRfh0+o41jrhYCltSPTeJBZTZhBqEzXe"
                "d26zXEJwzxBxSA6rrMD+Xjpvx3SnxrTmx+UJs1sOE+boG18hwRyuBQAA"
            ),
            "agent-endpoint-pricing-conversion-weekly-drop-02.csv": (
                "H4sIAAAAAAACA5S92bJst5El+F5m9SeRx+ADpv9os36UsahbmeySSBlJZUl/33BfDmCfGE7gvCRZ"
                "LF3cHRh9WMMvf7393x8//s/t959++dvt55/+/PGfv/3+79ufv/z4/faP33/5+cdf/vnHX29//+2v"
                "P/72469/+fmnv/3tj9vPv/363z9+/+OX3379y+/jD9z++PHnn3/78fcfv/75lz/++fPPP/74A//9"
                "7z/++stPv/7lb+Pff/3533/5+x+333/848dPf/7lHz/9+8fvf/njv376/cca+vcf//3j13/ir/vj"
                "37/++V8//vzl5//5P+jGict//L9Zbv/6/R9/u/31x++//PdPf/7y3z/+GN/34++//PPvt/QhNd+o"
                "6vi3xL2Nf/Q8/oD/m/YmN/poefxP/p/f//njf/4P3kP+47e//fs/f/v19uv//vP2x58//frXn37/"
                "qw0it1bGP1lLtsFqbbfMYv+Fkw1amHqMJo+j/fHj53/+/suf//40JN1k/Jn0kRv5mFn7TXq1MXPv"
                "4wtrJYkx9XHM/ztm/sefl5/M+VbJBm7+e0saP6vZyDn5D9Y+fj6Gyw9z+L9/+Y/ff/nj/3z+wDEi"
                "ZowL4VfLTXKyv6v4X5Vp/AoMWR6/8LoyP//293/89scvYw+M4W5Uiq8Mhm3jZ4rPQVYp9sNTKjFs"
                "3cP+8dvffvr1p7Fj/vjx0+8//9enIfNNfRmSKBabbio2uEitt/JR85rK9jDiz//10y+//sdff/rz"
                "p7v1IUm+lYr6rx+bgNVWjLFMWnVOaD8e1KZexFdFq/96GV/ks0l1TAvlD1KaO5PSF7v9Ou749dUX"
                "Jkubm4mLfeyYB/t8klznoJcj9L9++uPHF0dIuw+XNGGlxieLf7ZS01uVD6I+dwA9OUZrsa7fmm/Y"
                "lqUwJuDG2T5RuIx//ZAy/l8xpBxt1HGwi29T7Pw6vpl6LBSP/WRjzBH1YaWeHk6+jb1tY2bF4stN"
                "qw0ppdWbjtXrazrzw3T+6/Oaj7PhP1W0+zSWsQLSbBpLSXbSNZW14uVutF/+Oq5R+7xPJ52yDThO"
                "qO8hHX+I7XMLMdnXUVtfV19eHddvHGvN2a8zHKAyNqXixqv2N9nxigEvB+jn8ad/+vW320//Ob7x"
                "P/6/3/7X5005doj/bLt6baFt5ZsvS7ZjnuwgxKCPB+jxBmbfi9xZsW3KTcnmk8mO0NhXsi70x2Pz"
                "r/vlbeqHkLAiY0yuviL2LOSPIjx/MNPRDOrYMfYxttdsw4x5Kkl8W4tPIM09yPzVbbGXefy93eeP"
                "CuZvDESEnT5+fB+rxusXy8OYLy71sc7+6oybEUd6zJ1vdSF/JqSsq5KfPDsvvlRw+xA2eBUea+PP"
                "o4xruH601ueZ5vzspbhfHvLlEWl+RdSex72T/d4Z30v4i2K88uSX/+vudei+Bon85u1sh8ynlspY"
                "prHauczzwo8vzjqBd68DEfsvrBmv2DjJfuOy3ez8kfuYhRj0yZl5dZOXMUGqWPe5RDouH9v7knK7"
                "tbF26zRyf/rrP1+3wv4Uap6vLfsnj9vDfrzaTojQJb3c6tf59E9kf3b8Tuw1z3dhrDfjFMxNJF+9"
                "Np8XvbaEB0vmAW/+qo95oPGIF6orxuK7QZ9vS7bfzngW49IYW8v3P3Mfu93+2jmVIndjPo009NZ9"
                "K8VV3sYCULN/LUr21oytun65Hj7e4wXR7E+iKC6P8QKS33bUbWo/cm7rpz89P/Oof/7UUv1Tczze"
                "t5z8lPK49OiDWl9f+niGXlzp4y/3oGgEMdhNFsYmX3myvTiu572b6vOTvhdorC4VXOEIq8ctwT6x"
                "Mh5M/qjE8whJe/Uu3oVBpP59Hq6P5bE/5rPQBGdqxWxyHLSNZ8v/bPOlHw8/++4vFmbSCFrb/EhN"
                "b5+xsZGV/CLLCCyaRf0NO9ImsOxYQOnJM/b5YiOfuEQVUZ9teMLvxARUnftGH1+dJ0fbDgyyprxu"
                "XvXIYIRlY6k/RhIx11fl61vt8zon/6yEUS0EVSQ/3d5u6TLvc33y6LzYjOMW8xURiQjdVtv3Jalt"
                "vrELVuCn+fAasnDOn/AciVQTWzNb72pXhi37moFyGPLaoMhHkv9jrNT4VPaN2UfoYMFQWqPWoxTX"
                "8r3k08CRRrXx6NonV7FEYtzFbe51ba8W//7p8V3JOSElHZNZ8BJzs5luqax16mepWVnRaiJFdDB2"
                "KC66YpMyQo6U5i7N6XFP2RG6pCXkA3Y/mHh9qmW6noVLtQyiFZ1zmenJ+/hi4e3X+8JTXJhjl6pP"
                "BItnAWLJVYzLbyJM2/JI76VhtLG+4tGmMiP25BkT5fs858XiRE6LgKN6zIqwy1Kgj8brLcv6OI1P"
                "xuSxuv4lkd9nmwHblGPB/E2rtD4xf/VEXEPBgtQkYxLLWBHCUR9XSf+otk1jyHJypWP/+CPRvWzQ"
                "y3ghFM+6BcD+TKz1vj87Lz6ShFHHUMFXjrODeo7FS/Ixcv55qed2N+TTEy7zhsPlMRKocQRb9+jF"
                "H6CeyxrxfbYzfjN+IWcs9lghSn5oRjpgF4bo+tElHa023TzmVSvj+JBj13W/2lPFvlxXe6HTItb4"
                "lb6HxoO9Dg2hihXBe15PUOHXV8bnH99T2a9FKVaIKL6pxqqQjFlZ4WWRL3OUT7t9jOsXOVdEg3Vc"
                "E+rhDFltrNjJnGtU9PxqLx72jw3v74ValQzvUhqbII8UOs8XvdxX3l7lFh4EcSkRtUaM6UUcO69p"
                "feb9GVqrdFcL9RAj5chV7D/4jdbH4qht+jWf9TBo9TTFKyK9R8lARxro1zD5qCPhWCvfnl/r9we9"
                "+V5i9Zex1/EsFL+aRrQ9Nto46W2VDEp/nQLcHUz81IYNagEXng8flK3sNj+z3tcNXu15T8hFO86m"
                "BUKM2oSHY6Ir86v32c+TmMtqLz6TKWkEXWP6/JAy7uFqt0kMyK920F1g6HWcZEG5j3grHTcm8hZ7"
                "f2NA+V5uioM4r+JipTavE5EdzRF4pfliVP2yUHT/ovuUjii9IzwaZ8iTFdVaxl5KZRWvaz7J0+xT"
                "rUri6yWR/5BHCWS1Ga8zriHLaSpgw+Je44z6bfXim9cmeOzX/NF5BfC1vu8sjLQ37iScIis3+Skv"
                "hLi79bU925eh8efEVz2WGTEmiqxjWQR7VKjaUSq2hDFuP+upeD7tU5qRous4nILl717jy2tbtfQQ"
                "bz/LUS2DSegFdHxnG/Ph5ahc7ZkbyeuMOBudlWYs9Gqo3DedWaBU3Kh+84+4di5R41ev+6dwwaNf"
                "ifqR1bTYC3FsGVe2m2BupfbkOD0bcvyxirQ5ttHYRYTojm2jjru+rJaFHgU1NqQHHIQmldUmVipT"
                "R+zVdf3q/OzQP5StsQNnp8IKHOKrhepcX6OVx9FePGzZr8wRYZdZPYgCQBuXqIy1K2sijx+icc69"
                "JTGTS89L/fZsVkcZf82q7rV20EizX11xUzB+qOVThaIiOXbsR7PTFUP2N5kAoXqgswpuKQ/qWrUh"
                "zFmf19NZkO0nMS5MnMTqdUvPVca/W1Uir1et0/uWgsUIUqK05Vu721Jp9v5fG/slj0Cm1vmrO3+x"
                "OnfNPr92Evfooo3JRSnXN/qHlpX89fsK3GPxBGWNEXIgbB9LXTzIHrexP5S0guyupxXxEXZUn1R8"
                "YRsLTX5rjrTKq+1pFZt7PqwOe9JS0a6IpMU6Kvh7fG9dF6g8fybuOj7inxTd3a6RXoxxrOWTRtAx"
                "h6snUcxY0Y4GdizMrMWJVWfKR7HQIwZsX9xpd21YwW2OHk0Z21wQd1g6o+NVrmt9+mkd059yT4NS"
                "ivh1HHhcIePN9VpmXW85pfQ8mb5/dnyvM+FDx8ZGxDR2o3XkqKxX13rcz9K1u7KZosKBiv14YgUN"
                "JiSVuuJryxIPH/GRnWG/IH9sY06rd051REPW/rk0SpO8b0ISvqWituNZlSfBFaX7TLrbznq2hZDm"
                "FPxquzCQtaZif911tSl9VX+7i4ZRsB7RMPbl2JiMozRO1Eh8WfdklpeZ76fqY448N4qiloj66Rz3"
                "m5UnxrXe9/6pL8f8fLEpQAwRYBl6Ayc++V+mnfcOaqeV0nFIOloeFJ9qRT2/122Lj7itXbqmqR/1"
                "x21KCzLyEtkAExItz7daWokaUXqdo3+aUsS8IgXhS7fvtPuoWao5omBZVXGi0xaQZVYoJkxkiLXO"
                "GybVqysbbXCFG7xKKccG9UcbfeJevQyLdrZXSPPGABHJURFlPBb+M7khA2r2Hf6vRJZnE4KbOaie"
                "RYPRlKUWq24AAc8FVbL188vlOw8LceOzvBMwcnE8a+PUNJQVLKMo1oXfk1mO+mk5bl2eaeV4RLze"
                "rtZ1UMNUrb35DHjwsr+i/qoJR/trXCt1Fk9HfjTuhLLHbUfteEvJFe3ZsvMqP0jj/45VkrL3Z/9q"
                "Sj/f84CqJCQEXpZjj2bEI/iRYKxMnTidFt0DHYIvteOO0jFbvkE25vpUptNOnUTNzJd59qf9JREr"
                "H4lvrTnqF+3Uu2AOfV/lNi89W2gLGqKPs+9mflKZexks+bs2om1EnmIf73iWhpy1tT3sy6fp85c2"
                "P/PjskSkmGdOmCy8s8BB1+P5DJLwpI5mZbnIfnCdjGkTlGd13ABjRncPh/gNIO5+C6ClyITAqWYb"
                "2gO+XK3tRrJfk68gCncvaeeoK9EqAkQbyl65cfFfPri9HvXTFYD2PGMndMM9qu/fop5k8kYtEvdv"
                "dMD97azRtx0bgfxLE14q6rJBYekt5sFTuI5S6YK54PUbe8krim2F3/QAUXh9+j3TTBxVKis+e+DH"
                "/qZ+1NT2V/JRLXHcqJ4NdFpNel8zrh78ddpfKccJMeIlBdDQT75GXOZ3X0o7WhZ916RHeQ7lxBbL"
                "M/KiFdl6eU7SukzkNNLLAakbIVSbGUiNYsB4nzItxBTJkzjv5R0FyGJGf9267dTRxPPpaET7x9fD"
                "t9Tiey/AU8rz6PPMYq33NlZx3dHSDhdqTBTS2dRkbtLco/BQvYJO63xKP84bKEIm1D3rWJAMoJzB"
                "N8dVvfaovi7SffrxzX81MtCRwddbKWXdIt3QXSuSUPqib/I5oUV0gvkcE4AeqyZga3kHUXoKLB1R"
                "qXocVVrrc58WAJabdwpHnLGWSeXpNXKNoMhzd5odXIuS/DZSK/qO+57K/t16AMQCTEMQ2nmrDA04"
                "tguax2G/fF1+3xIef2VDncvbB12tHILOeB3bRQz6s9e6vMkQrY4WSI80S5Jaojs2Eq/ysZA99ABR"
                "eCyioT7FiizOKn2MG9mT97ES+/3V9j5jrxEjpBSguPEPJEZao0e/566f5DD2RPg9SRyH2hJFrwdw"
                "s8zKIq/V/6aczh/0PJGAgl9fRiQGGHa264LGiakbPvzF63N3YHwxos86tjYuNLaYXMbI+wrOfJpv"
                "4nIH5KcmnO9xmMXzr1I8ph3/WFOb5RQGwP7TeX6uRousVS8EjfR7ne8rWOE1DmB8FJosNZ6gcWM0"
                "2sgu0stX5ieFxE8fh+VBBa1bmxUINLXANn+UnvbXlWdz+SzNnjgFwLk8hsE8klWZxvHOOzd4wCm8"
                "qMlyoLGi4D4et4Tmky2x1QRWeJC/gTHlW0brttQ6qQ2Et9ioDTJuov1IXNEKX2JJRg7rAVaJgmI3"
                "hgD+C9r2pe934hlm4Wkk7x03lJDjAbJMFiUiMejduObaTjsLnSRdHP1GaRSANAnuzXg0PefagXHh"
                "572ST/BnfyeiFGLdJuSeXuXPbUEOqciXcKS7c4kuRrI2eJx4VM6rAxcshVnj6lFSbOVYj46UpKzi"
                "GnrP5Ci0rvt353dVaXwkHpwSvIGxoTIW3SoV2YpPe23K3aZ/RZIZr7YXdynwD1Z18etk3Gxo9dDe"
                "SPXL0PAz6AeVG5G1Tg7/0e43aNuwairtDF2wMrecahTmAw8rVoIwcNoasn91kXyusqTIMzt69WNM"
                "VJuy48p3KljTywLg3eNJjieYr2dtMypW5HFqT9Qc9Cvwz8PRLNhYeEGt7o2WUfV7itrONCqfJO6G"
                "QMw4oj7guJj9oNq+MnzF/ulyGA9ztJhHtFsmiw2t1qzNm44LTET1vrjwWOhHASReoWJ3fA/ooTdj"
                "9g33gFN42ofoOHwTom0XPJCRfjNXucxfeROvUhSnxqkJpH/0mMVodSNJ623PXn0ddNxHMgBoB9Zl"
                "fE8JlGRyrh4voBzV9r6X7mAkJGgSVMqb+ubO+Idk3j+5v10OpLopPs8aquqXhgJa6mWKSVw6fXI0"
                "mr0JpMLxPBoBA9/oGEbL/+eg9K7xEs0H7TX6GVbv84cBfLfW9yPe+Bj8PP6XFd2X4MhYGOX1M7Uq"
                "OVn3bY8r52g272fkHBgC46d51SsBt57bavtT+6rF+rlZIMDy9A1m9HBDLexqlq6sY9Py+8iIAvc+"
                "AgtdJCZ02bsnUn0nF8fgBD+vnnw3rjOAyx4ham0ol+2acasHnSe++a4h7vlzEqS9WZO+GwtpDvhV"
                "k/WeTuhVx5KFVm0LsN2aPGBn3dPZ37dJDOaMIhbN7iVe3pH+obOxEArU09nDaI8/cmUOWKR1rDPe"
                "tWrJKV3qO53OyAkVl28EL/anfAqKN96a7MrOE3zCk5f2VoHB0eg7+PWPIuF4w6mNpGqfzS5v28B2"
                "t2lkqbobwV5vFDS2NuNRj3mUwF05viqwbPa6FpBm1Q6MIaH3h+azMMtgtoiBV4OoFIAMDEL1UTZp"
                "j3p5/ph9TlDx5kfUVtvsjInF1ONUpt1x6PWYLFwCWQbehBVIAY20KaYyzlDbq97eFTM5WqEJUCm0"
                "bdH+7h5tl7xf3N4PISSrwcrxpo2YhQriKj+YVdfTy+mrZ+hzeQfh6bg98tyeAvaVVevFmlqLU3oF"
                "KTyM+nmVwLWnFMlvMykDFPCzTcZYd9kfy8dvJjuKJonojIxQLc9q3z2Sv7Y/Vg6j6wDiCF8iN7+R"
                "7EK2dGUPqUd1R89YgkesC0qSAhSo4y0q6fLr8xdvx10cgqBVJ1IDFQZJKOfWBWvjVA6DJIQgeb5w"
                "JYBUasANozb1PWQ9T/39lUO9DCG2ET4C5mXnR8Z9sKqanNpxPKKAwOBqNmgte+0wR5F8z+mXuJ+7"
                "JwQro51BR6rQoxj5PmhOK7VkSl80Gz/lAh0QSUYp4VYZ96rhF8ZPX3oWTPRVunafBuEFSjRTjBpC"
                "GSMh8GrXqmbzM5mElxc0nnVgV0dubccT2XYxiFbeDE5+Bl941sMczzKjmM8LjqjAv43I2/ALta+4"
                "kells/XzkSrIsHIJQhaFfILYvJI/JYtgTfl4T+G0Qm8iatKO4pbNm6O+AOdM5YySVoPQGb1BK5tn"
                "AHxr9CAWgpupnsII7VvBmlJZLF5uuK+zc4NlJSNM7RVx4+60Rtu6CK2CDQWde2QlY7XqXq1+gm69"
                "+SUliepiyHpCN849O4TyIlSQvsLF300pyMaz3To+pQdg1gMfy8rmqPT+BrRWDpA6EeIbbWNuBaOU"
                "ZfvQNSKfFPytJaHAxNMMeMRDoGz1VdJxT/MeU85AAeOQ+g9lMMks2eNggRgeTj5q3Xv/AbzwNBMx"
                "uhPQ6oBZ1PH8ZZTTDcpcrO67RszvqpO83pIuwQUwvZ0KnJXnC5cnjw/0Rzy298YYNqUVfAE05/lX"
                "1D2P9W3YDICn/8CUUOnWcZ9mQpOxG+xNZVGzmNs7eY8cSTfzzDjHEWcACao3QTeegrmfXZ0cQGEC"
                "gqBbLRLtLWmuStF1haL8TErh5TUPeGOdEUmfig2VFyB3DkuHpBoOVAZlierxLC2JY98E+38Oy18W"
                "Ue90ThCGtODQ6a34JBfvbKWtVMAPiIWndVmnffluKtjtBkUHzMxgbyPt3rv9GVrh6cXpVGYvSjqf"
                "wuPcPGV4nLUkH1skhyWf1WZt1OhbI6u1Fw/pqFgSS9XqMXu1ymFOb3FWjxMJxgFNzp6Iz26j/SpL"
                "fd+R8Atk5NtlXZ6h7+PaD7Ilpvi1ssJ9apvLpYRsQDeIDmWcWaUdjTwDKzz94U47QNOsxssxox6y"
                "qjwZInurnWg66kkgSNJ4OUYIBgx6T+hqbp0gpaNLHo0OAoIGzT3DfgVWtQGwsGourPwSVnEf3nlH"
                "XIMi4PgCmVDSPk7UjkP09CwFbKpEymRvUEF1x15J22r7O/UQoWcdOD+QNbZTGXfJegF0BExbiEgP"
                "qEXO6Ya4Wtz39spDuYL9CbLezx6yHJf61StZREFJtTKDlyBGzuOwv00c5i9lFu5q/tj5YDo60bVU"
                "FCWyw3R4NbP5idLCiwY5SoM5AiZ/BUJBx+Pay4f2cw2DMoHtBTzPnCaNIGlx5IEs2jjn9J6e6Bmg"
                "QpuPZtVNvWISs9yMPD9HpEMcMVjXASM2zIr41QxKiva0v5HfZyAgL+FHAknl7fGCVmG2iMmDsTnk"
                "d3RLcDlpXE4WFCKxYdd+KWULR2U9le3IODtB5alePfL6ePGAUXihD/gByfAkHLMlgqZRnYC/GuxZ"
                "L5Dna1uKcznl3VhMrwjqdSsGAFtmDeePJDvMy/V9ndmqinKNHQyXqNhJXj7RumezHXMKKcXlFFez"
                "oYeR43SLFD9q27dTPoIGUfSoOE0ox2RbCWDFecNXuLyEeX/eoRDn1Gg+W9UFNUOoytAu5RU6Rfgr"
                "QpESzGGO5yOjmU9tX6GFn3TS7ostBUJ1AE5mL2I1RLcBL1ujyWEUSjFogIWr413RT7TWrsFH96D6"
                "HvHGt4KgCNAIIx0D5Z4NQ6oG2FpZQsnHMa0BDgiPeWiPjYsJknZqJSgxMOr+0HKSulOA+KUFVn78"
                "JSE74FezbrwSl3rOVUStrkQBS+2FQ7IojkHvfclt8DPVhRczYIE2UsLZTby12XgfkwNG1xy2H2po"
                "miprQY+izFqTR2LF3jixttraoPVU6dQCUejVjBd8Cef2GjVdO7nWqFtf+0qB4bM6FXLDjJNk8hhe"
                "d64GPCIo9M7hzjMlqwqiu4SlMqUv3PyIdWtemHZ+g2b4nICBeiToMHSTp8V9p961MmEy3XKG+vVj"
                "d99NB9AKYB7L7QhVXWgp9x2U1DMNYQv0fPELpVDazCEZMI6+dYWq7NeulkMkIAPCr31uK5RcyDCr"
                "xu1Z+ihc65dX1T27BVpx3HHhmUyrj2uJOOURPO3D9UyM4VXwjELGwsVJBP4WMlgdK+/V6u/yGyuM"
                "QTBiioW0oOCwieNUQ5iub3wQYXiZ2nWkdlnnVaVAKPhlU2vfSpYvjtPddephuHbUGItxvj2yI4Ag"
                "ZENuuJ0fKJcJgQ5m4I3azKGiAsOXWLS9Y5OPDM7vYw0FBouMsDPBYhVZbA5ueoaX8cQGZzEvNGAG"
                "yizV6pfJVpZt+Vw1u8w6SUqzptUCx1SAgNa+y0+tvOuEWtyU4y3Fg5/nPlCLTIVNemQPWI8ePYtu"
                "QQzpIWVjqaJvImvijPxj7fXWToF7M13IAbHjW/coShm6fG2hR7j1g76/7TgAEZAtWGkIwhbeVav2"
                "jqzP7OmkZMtgnYC8200YvKZgSuLs76rYE6zDs0YtymwU77EVBVnRpnShnVwX5pU7f6OlVkHbRfO3"
                "eikJtWbPR6XuAKofI+wyyk0pBzbbagB+hbqUHqHyMkfV41JbQaMKqF8NrMdIlSxylLrrwf2lItA9"
                "IxQpZsA/p55eSaCxt4uqbjnE6U7oTOAzXVTWG3/SHbXb6s47e31zIdlF7FeSBN7bSktoWKpBqAXa"
                "b3O4dogjMIUyr1jnKC56YwrYYqtfZutY7WH7e9iiRg89BZPFdDgAc8nuYjC27erMS0pPfvYDjHRW"
                "/zFeqsEmdwVP8y5YDXRJ9DW437UysCghqTROSrR5yFpmvDWqJPG3WB0CudFMS602oZ1sR9CAY3kN"
                "LCfZDOhkWphnUTFHwSFMKxbXX5IeyRLUJaUVddpsP7EgiMNW4r7nMh/vczDzZqnS7g0gW5w78FHy"
                "0suQVA5aUqzQLg35GsspEMNaxGqduBVySKrH11sBSYR7kP8s3ffgK3X0GPLlt7ejKi2j15UjhbXq"
                "AlQ+xr0ZV9yWz+5fFC0+V2khtRN3UXPHAmRGmR3av55yoXSA4Cs31OBrqAqzhgCJQNWeaetx08lt"
                "yXFnCIeke5h2jAw7OzNxa3ETv7nXBLVz4ehGlBqafJwJlf66v07eMcs42BUjSaGJ4EGwRc1l8VUX"
                "E0oeAAzPIZWBd5Rg+hkvTPywCBqlWbZW9lO/h/t6MV35KlKnev0Izu0W77In7xs8cat+1Auk0lLz"
                "kIgpxrWoW4lanuAWXrAiIInJkfdbywpvkLiOlF6Mbaid6JAthFXqCIGLI4wAZx9jZhMU2wv0XguV"
                "A0qgjaPFPnY7ykqMFJJXcUY4ve+NBXgYKKLenN0LnDwb157zwpEK0/vDZ1eub/Ap1mqASgB1NKFQ"
                "mpZ+gTAfs4NR05gWFXZFAj9bfXvVfBn0EP0TFcOA6ZgYfugOSIaiedq/XN8C2wPglRZ3gfFmQ0lX"
                "WLdcfz4FUyn6IinPLqNBasGmsn61F2NoDfsNbh7WY6rtdeu/eDgNbETvWxf+CWLhVYXPH7ES8GHr"
                "K6IOwd1D9VZW8CcPmIVXOELIVnBk4hZJF6BJyMWPWt3f2U+aLcb5gnQOUC/Vep5Q/iLUz/qqloik"
                "swJMiCfF/WZRFRQwadY11pModKgnFOjGSEatRY/LLo8Ft4Cg7I88J0nYEk1k4/IRIXR0eWYsc1g5"
                "WSHHqpSLmYizuLGVOGNa95fqd+h+6LW0ACfxauUZXJ6MMbuGzaeyT/iVmlKIoNSQgRWLAmQ8a6uB"
                "I/INB68chZLE0WIv03dAbVYE1JY5cD1HUefoCS/NjgaJ++KabOuSl/bGGEFnECyTylEndFotkx5v"
                "U9+jnRFcTRUQshoUEKWpUSsCGNXut4geyWj5qrd9/3bPbZHmG8tvnPetni36jGr0qWIAHW8S2XgC"
                "ZPXd9VQAep6j8VEZYrxCkKGZPlh8q+DIm6jWeHt1O708YBSeNZkESmwajTVAqlKFo0bagaDq2zCL"
                "YKKV4tk1vE/wVoxSZdyAvDM9PU91sAJCs+3VpwCdbe46QuB9YWp530I3LbwQ+gQ6Lo9/ACZPEBHJ"
                "re4Rv3h97sVo4P3Rdclv46ZvML9IdW/HdiJGY+holAkWJgFalW4w4JTedV1of18HdjcS6MxFazZN"
                "iRfxWfnotBo1ktMhzzwSEZlwuRYRK3lRuLYdsGY6cGmok+DloaUJ23Vw9mVCVeZo7zwfcoS5msDY"
                "tg0JVrkfwGaCr2s/ZjnNatMkt039YS88FOwfhG3bJifrke6y4+OAFEL1y9GAYLA3m1kZd+eKNHJ+"
                "8ss/R/wVxzgqI2tN1CC32ciD+4eXNwfbWVTRj5icH/IjWSCgknnHF/lAiYQAtWlgEVg2EmUXOzIf"
                "lPYWbKc0yWC7SGxsQ7wDDkahYFX6/sRzxsPYLrAd5GCeGhYg85SWJ2vELs+m9L6cmGEsFIqfMiNW"
                "DW1N3kv8zPHhC4lOCQB9aCAGNNtbCYb236//M/WEV0hAlL4onKWmijNZl8c8EneF6Rn+4EVZHsJy"
                "Gm5GhjJDcgIdfN2MTilnpYJps6pdFmAxIyLsNU/DzTlmPrblI78zNF+5jcAW+7drW/hCKeVE48IL"
                "oYFNbMuoQHCTc5gh5D2np4w8N6KBs6EGy3E83hq+b2T+dNuPRUo7xkEb2ipdjUHZutnAQ0488J6D"
                "frgFbFSEvAFiMq0HjU5Cnx6A07EsvbfTsHPotxGXXqafUVAoenE3wcX2kUqHUcc0H0Ivt1v500cX"
                "gwPRFaIvlU+FFW8BCwj5PwNowxc1MZiae089s4F4iWuoCOJYV6pSPXJX43EbhSitfoJUPfJ7zMHe"
                "DtwmzxwVRagdBD/gDp5IMaP4Fg4VVlqt6MiEYt1e7XJMwQ3dB+qhoFtNSSXjVYnm7h62nkLXxpWH"
                "yhaVBS/0t0oN12O8scuqt3OMUHDhNdo9pmjt10rurtnQclr3c+3nlo/hoVlXjSvFma8TOjW9+tKR"
                "lmTwTnkSkPN0DrL6Jqk90OseeauzUKc2K0/G5CRfWQ9aP3Ldj13jU78PnaIxOYylNcj3ZDeo5WcL"
                "GiRNTnO+kG3TcEG4cVgCkvrtqXsi9V3ghRygR3Ni7FKv3ULdvF02Zctn6NQZLC22HQfx3CwAxs7Z"
                "kdczYYWH1MelI7EofUlvR9KMkFH37dvqod/suBvBb5ApjV6XV4XVXPJ4R3di0dq3jGjQmGoaCvay"
                "lSW8ZLJNjaT1M1CIeYPBt1eCdW4lxp4nPce4KLRDpp4OQyZL+HD0orzlwg2oc3obqene850OdDV4"
                "Ko6t9eqzhsCW65aPSjtF7/wd0/cCSZVpyVJvtUSvzs0KaVfiuhyyfMbb3pBAc5nAZ+TYZNAjuSLJ"
                "pZ/gSy24g3pTltk7hvm5xw8mQST7O/NZqu50B+RuKWw/DQ8SapCWEJNHPWvc8qZjnkMsM8EWrFtP"
                "Ls6pISBNAGU3jr+UWrgL62vkXRAQMjQ+vGTUC9G2rfaw7TSrcRm7ima+zAcJvXkm1zevm8gvvb9z"
                "gDS3R7Cb4t3wvMYpaKbt2syQYLmepnTIuEShbIZf7t4NucViBtacVgNQHwAIL+ozUE5KgUKwowg4"
                "PXdXk8kL0qCJvwGFAk0QLyW0fYGOclYbuR7iMpBNckwdiQ6JIPV2DCD2KkddZW9QTaey9gQZoXEa"
                "ZQrgaCQgjhG6uhhq+rrKcDX+1HjvrPzWAXm3GoV1CXQNV05FzQGGShLVOWOvg9Jne9Pp4XPIeg4p"
                "R91Ug9/j/QxsMQ8fhBYNS1M7d18OPRVeKHWORnpX2KDsUY+1t3n1CVDV7/aqQjY/A3JX0qpmKKUT"
                "+zXL5oMQHvxTw2Zgh2l1eSra30p0roUT3VsVjGuF49AySMEe2voVSs9oD3dYITDuajB8RvgAlSqx"
                "PcsWg67lJzksmRPeIAl1TdtHvhtMa8XAHbJn8yQ7yoHw1RpVoRF6Bp7WWnBkuIU9Yn4LoHB/gYa+"
                "ymIJgkCVvY3rJPt1hVL5QtD7Tq4U61CnVByoZwVMTK2XXXRAF+LgMgpMEC32DiVvn422xTqU2lFH"
                "rCwlc51gbLoBFJcaMq5Fc1Dq5687bIQSQU1UTAMzDIO9crVCBuX0GkJxbzOCFCFPvcaC4nx0Tuqq"
                "SyufQLLjzcwTNe76VuFq7o3lrdOpzN+giBEqSimhaWARKR4MMoX9MiLb/RyxHLlhCu6MlKb8Zwuv"
                "qmypptn1pFUIUj6yKnI7Zg8RNKrAdtA1dOF95+9mvXI+chgI4vcU5+2hTEXhjsF9f2T5hjhvAF/H"
                "tuHlMDOjJeg08TZ1r8eyTyFFLAsZh56jGGXSdUT2zz/ksIJ3CbF9X3xe56uWhM7Evuoe4AqPFmch"
                "PxYwH0tZa5rObNohkzm959Ohk24UayOsm35CCsRO2111lVPZUw1WSCqBL3VzEdhANDPm0r5fIOGv"
                "f3VsSwLLv9vxVGAWUoim0R5L3j8WdUIrmUOcw7YIy2RWy0fbcZwcKW8Hz1A4BCzlhtS16wKOz/G+"
                "juDI7WPRi5nAx6AcWCuGaRz+1QhVOQb3uGEOQDJla2HCOQawkryRuSr1BDZje1sJZjepL4xqjhOf"
                "7WbbqpUqBwbHOi3Ca0RvdAsJXqdratc9kf2E7b8cjQLe4dIzqMO6jHmiJbmmmt7ZVJbgJc9ltsMD"
                "9XEDCDGKLXM0OkxYPGgPRd8I2i1BLziERs4buVVeqDPVU3TcigPbNFOoNwhlZ5AOXU52jirfiIVh"
                "SuIee17p7cE28VzVSDF7K6me5sASydTEN7lAUvi9enur077UNR9aXAUTrManZgO5lBkWjpO+a2uq"
                "X9K+P5PJgTtk5lVAx+1W3Yq5Ft6j1jPFrbLgTbD36CZMwmBUA+bFNe3f355jOO8QPoAG5cjYTdaH"
                "QVfu7m61bxJ9UVK4V/BDDBdGxBaZc8D9vUBVd8yR06HAB24QXQYiY8wKM9huhYq2X59M5xaBDWZx"
                "UT42Fqz4VgKjUj7qVkzRzIc1VZqeFSXEUE2hVsNG1yHfdSfCz8AL9zOqt5KAZWx1elqBa1SsY1w+"
                "Ki9+nWZ9CwN2L1Ew5pEGiSvKApjjZ/biY6g5f0NJWSFL0KM8ZddxhruuKyK6isYctxxpHrsaKhp6"
                "GrY5ZZJu2LIFqdbr3Z9bz/KCsfgd3JYwzrGkCH7kzrc2RsWe1HbsmrT0CVL0n5nnfkDBZjwle9x+"
                "+LHWKEZRCUhTIxdJXP3uRZRo8eL0mSPEy1kADbQGSNiL1MB0QyKu7yvqGbDhGUJLw1l1CT6gUFMi"
                "pLgE84WPRPdziIOlCT61VxTwC3LbirbRQFrk2E85h9BJnUFJABvHC2L6W211aLToib0TEIiE2KRb"
                "8RDOc5odzJE2m0JLPnZ/gdIevFH93YDWsKFEC96WOWY57GZLmHIrEmFPC2HfweRUKisj799eD2s1"
                "wRyP0pcx2YCWUGtCf+p3aGlHvVK9Rdw4AcISYkcBX+LLsvdzk/OERCYMi90gkJBzuPZcWko0WtPJ"
                "b/fQDCqlqaVlQAYNebbnqeguej8zhXhRSo+gZAp21ltG0Xb+JWkPykctGYI2xyQaLBeT1LDlaQ8o"
                "X3ekPlXS2cuRPKH2ll1BbdjqTc28CNeRr0eJ0iyAUY1+vuNiOrR+II94+dRvyJPYHNQgEOUJuQDU"
                "lUODsS3EhT4xinjFXwhf5ajOW5yEOWlhD6R70FNSRIZGb6FobludxUO0BBnr1haOS2s7lIuCmizr"
                "EidB4pOdUu+AoxXr1/4lStqrlBom1XkBSAFESGMu87VpqO2916TcUOMf9ySteg2EIk0NtZgL2x6P"
                "3oe2BiOF61OJ4t9NOMD1Rp9qbVmdaePvVPkp7H8he2vZAtir6CK3y8+WsxfeuIBg0UTQKLNFw+gj"
                "y1b30KbHmu+wwJyoYWu8I68FKVh03/Mtn7QjNGqSqUQwZnq8YEya1OpIamg3jtrpi2Sw1DCsRP/Z"
                "6n8ggZAFNpSvln7avpEs4X6j6T9SbtIQhSGC3P3NdmaHXKZ4KU+FI+/hAW3joimb4ajtVL1Roygt"
                "sBeF7r1ndcXkIZvpr66V6m8rELM2P01wLcPFlgVPOm+cs/Yjn6+FUZpynQb+Q0XQYVof9XIjdz5n"
                "k0VFbYp8mMJ9RRfWraSIdsm/ywmu1BYIeIAW2byhtjzgycYXoJHN763U9bRlaIVvf3u0cZ9UGECK"
                "/fobz/T+0iPHohCYpIDUFoPGYdnqzBzmeOWoK+NxnJfvcpTvrDjgJ4CSvbyGvlpPcT/3FR+vMEh+"
                "omHNphxSeVnAKuPdOOvt1GB1wq64QCdofHVN6K6IHSWSnYf29/xWUx/zN9ORahEzFQgLV4eop7wK"
                "yjm9lUB19eNgTfn1aa398Dnz+d0+UPmZbcQLxDt2J4TuwXpDlxNUXK59D8qvX487GQn0iKMi6siK"
                "HNC48bPrognnJCc9LgqSJ607HkJRUMzJfZWEctKzcGZEMwp4wZTYQ+OVYenIbQGscspHytmBaJ7S"
                "VTkcudX5vVZ92StdzhykCxSQdLaLwrBJqqsfcl4vW36upPCv+0cNclVL87LfMsgOxSGPeVetcmrH"
                "yqwFaJgWVUUjwsfzU1y0LFPa39mPi2EGhQKTs0fMTQF2tWZUhpZZDEvpwLMJFWv0NDWM3t3JE81S"
                "11+veR3wTHR8H0nYSUnwJrzQhMvZQCDZ5CnW1D6oKrxi94ZiSEG2aegV5NoKaMRHSUtjMZMcRQs5"
                "mECz895WBxKOZVvePb92iHhAwAVdjadMfjjiRpC7cLSZ8ik6l4OqF4L+1lkgKBGBMcob85upvKHL"
                "2Enc2FnPsFlkNrL99tyD1eO8XUIOTFekkCv6c8XZR2V1fTK191q3HB1Noql2WsJCXt3yufXLavc3"
                "fEwT0sLLjfDVaz8eeVZv01Vd0Xvm9AUK5N6YDmWa5aIWIiQB/bLa7ByUTkMuj49g0Ru+RWpWf1B9"
                "dEectGPNzN+S9YFaUApggMVHYYwV/OtVps4sZ9ZaS9knvFtNfzcDuxVvvF4G1QPETpRQU89RpzIv"
                "GJdfHn+qyseW6cjvLSEoTBK5RJLOi2JoOTmxmbPt8crhpQGcsMpij4ZBc0WJYjUlMtc3G1PC9UvL"
                "tKwY9xzQ/HYK29jmO9x4Ald4aftCF6iKq+4Irt86WXFzzH7U4XGQJJTAQ+/OETGwM7Br1PCUK+h4"
                "5gnxyvalRC8ryvFlJkdkNRmqJhS0drvQYbY+BQ/7cgUo8BSHlI7XreaY78muBElP6Pc7wpFDJMqS"
                "jg669BxOvhbtmjYATMFGTYahgtW16ZYT3MnmaHq2OoHLUgrp8hq8RcqeFbYiew7zW5uSsX0A4Y4j"
                "PcNLwRNWc9k/97Db6ngZ0I01FEejZWitPJNZWpICWeqhe/IN70vhPPt46G8xQjDaMLz8IKTwaJSO"
                "UEqXQFnwsoyDaXyQundMfzcW7ocQozBrWsiLcqPmyPpVbczPfB5eVDVwC8qEgnNA47Vl0BV2+Kd0"
                "lpb4qF6wT5OL6i9zm6gaE63dO+eJkMJz9YjQ44pesKcraBBayfKjct0/X46tovFeO6Q8MCUwfKHq"
                "fvQmMrxiNdXTtnWFspms0CySfkspyIxu6p7Vg9cGTPNZz3MeMoRL1TVKPnLdN69+Lb14J4EAgAp0"
                "h0acPuXesotXGoZ3Xb5az4nIMGnlsjyowd2wNyl/CMv+2HbUDbaicwf9JcqPMkUmxMHQYz7X3aH9"
                "XThgGsBZ5p/2Ge3hPWZ9AfoYr9C6NnI6kXsjVBwRoziSBH5WBJdm3uTrnOlcywmRaZLJPzZsJ1Jx"
                "OzVXtdGc+QgRDGxPmvXWHDCQbE84jf9F2gPKiWKtNZO8NyfRpbXOV0NTrCJRX6ud9TyqdFQwjODz"
                "6qijbUV2lehY8+V2kHM+VWvjAGlE14cnu3Vke5aZ9rzDglzekQdraJC0yQ7vMGWpXjjYlhk517P3"
                "zFK3wNNHFqXzhnbIX7au2v7A9kYJwmFDCNnquoqAoGI4sFAre7gvvB0eoLuQwpTcl/tKohX/Wqlo"
                "rXpJ74lz6KX63pxVNwsuodxgDNJindu1NQsdw9WnN1/uk7yOUjbZ7VTMC3n9/sJvDOLdVA/ldJql"
                "HVTrBXL3lxJMke/tdUGDM7dQuFmVPHvau9H158B6SEcz6m0FMSca/hJ6BkXdQNwSvz3se9oDqqIk"
                "WzYS+aMYGMsp9muw8r5OZnhJOKJLVInMqK5E38+gOCNxXMFRee6CdycFFea+E9qhgZysBh0h+nRj"
                "lHYqE5Q1pLpWvR4yzWpAxrEvM+3f3Y/2pffOIZGEjWQkQZxytoqmg0bWZq/pzbakeMYjKvfmdugG"
                "GctNjIy51rnSoSGx3x0NbTQJgH6d5qfday99u0Hlyqc5FIicOXKKRvOeJ/AASlkSs7ke+hxbZtoi"
                "jouYw+ihHQq5xZIpScuaMr/zdLiDT0SvKvPkxWeIFLoCk7Rdf6rHhTeZ7xCwtk5nRY+abTLoo7W9"
                "q2o5rpByYKZcx3+KF0MjNrnP+bUTUuu5kjgBMTl50hzW2mLsLmZbzb3D2mGhy822UKUIIUQjNcOf"
                "xpAELrSwh/3G6wSeRw2ujsUdyI6pmcfghyfeMWxLp6Vyk31ECrMArjgfbDC68lG2Cm9u9PwCvEfg"
                "MkTAtyJEhpefF+RE93h8IgjBK3oIAw5Dt/m/FU6ou+9nuclZB0em62OfLWCZ3IDmW6rrLnU1PTW8"
                "9TcPUqVRMHYwUqgFw1V1ycDkZ0YPrwI8PNHBR/TD4/NbTHqvmFb4GrScFQTcTxMSOGm1lnuLFMcF"
                "e7aiXW7fUdsOqkpUEUfmokDTWZeQkZDNYdt5c50gPsA1bMJsqeGjbk22cRlW2T2tB8eHF5CSAhXv"
                "gPjqlKxK7M31vLrWuadTDNmIKBDrRutF7N2CGoz7BlXrE8xRD4SEfU9xlBl0ZiPgY1gxX01ydZ38"
                "zgfoTss8Mwdi1FeJ/NpcRYP20bYKUH6mvPBSGQVKolM+zpRlPHDJnokR7Yu664EpB80CP6uEWGud"
                "DV233DLFv71I+YQgIzUY00mX4zPQ0gGG2I4puZ+5ek3CsLbISMyiAS0e9VS5pZ3g9HoK01ilygWB"
                "4OmHGSYl2y4snyMVwuub59M/EgDYF0IAqu7LpPfzeH/kcVAGaOFEY7sd1XkjrelHaatvVFI6MCU3"
                "YhhKLKDleqkK4Tp0UFdTqyR6/ZTcm1n1WLJA4aJMRCE3tBP7kvjQ0W3S5HWK/sH2Wnqg4NZLUtJZ"
                "p9UqeC0k3HcFEzmfAenISA1tDaoHaESUGVMYYZblq4oCxyZxlJQP2xGW6njG0KOJad8BKHNw8Vc8"
                "UlI5OOuO4EWRegoz99Cyqaa9XyA8M4esR64KK43oJaIxA2LDx8rBPkKr8F1SO1YQFIVbWXjfmn9y"
                "VHLJsTlbc6GkfmStYJEDFin04ie8NxVXsWgbPVYonZHvETY20O9poo8h9+ZKtmy6A3kNS6daVYgZ"
                "RGRJTuRQaRYr3ZZ8+dZjHyLHA8y7Ke7RNk0YnAsF9bI5sJygZtFNSEE68PQgghyD5ElJezw9AcgT"
                "bCuYQjsylNhbQDbk8sPz2Z1kPxtOp2Eg00KzLBzHcluEvULlTEOt6YVgY2hrkLayu0KNv3HpqxSq"
                "B5K9Nw6T+L5kBsifjKTuxMO6ErtC7TgET8iTdIYK2E7jcreHvW7uX6GzEoQhT6FBKCHqWqcqkIkz"
                "1pE8Ld504SPJksXXwaXWnd3piZhLx+lIQRdGpTAdUUFCPTsFwMIJgOFr5BFJkbSH5NNgwcG8DGZ8"
                "wAGYg2pFAP3kIvvnyxcVt4dggSmEVayAiZgEFCjdLffCZ17HadraiATKx2q0fp9Wi2IyIFZz0G+6"
                "4YEDsNIvkzgHE049+a51weTLM/2FFyZhCg5xD8AfzSJS9f+PkZbtQeuZeXxdUlA6a3Cz95c9Gx2p"
                "4upSFj7WeVyq0H3KrQRfM/umaLXuQfu31H09U04p1F2toOMDt0ZQX1p7VtLRPvDHKYVpDzZCEGMc"
                "F2WugIvAUYSODVIANJo+qFZ5rLqP29YqLM8sI57j3qBNSGVaayqQtA58NDLtHFDeF0gyaheJ2jz7"
                "IdeN0mGrq99dHgANL+MwSJWgkWo4Dr/+Ezi7K9su8qIafsckREsSv9VQ2GjTSkgf6l6Sr47PA84P"
                "kfxcFW9thZNyENX2LNb3kFm0VnB+wrDHekpwfjSUZPsoC3hRpJ3q6wAlwAEFsrcxpKLBudhCQEX6"
                "8+jjXo6AsOdCuHvVXGDJ3Xfspek0TOJVaE/RRDTiNIIak6gbB4cXxqY8+EO8RK+Dzg/PvW7VC/F9"
                "JXZjsnlOrN+ufFbBHpNWK1x/Ii82UgnQro6UQYw/Rz0VeDToOkVjus1aEBjE7Or6H1pXA7CovoGV"
                "WYvFr4xl8oVQ1tqKDbbpc6j8npkITaHoetAEH7Ngs7u/eW47stFyaMYL9EVghF2AklBp8aJaansj"
                "1YNcy58fZMISyh5ej/ErKLn20+VN09O8yPtVPfytaSkGVg3nL0tdte1b/cEv4mWA3ALBGyopOpXR"
                "jY+r47/vXDOn9226HJIYDI/cHmrgKm5jp3kfy0yHmzJk9bXXULOMxEvEN7peqgCZD1BlMOqbMglu"
                "/APLbIvds3lW7W+UM01DNM4rml9xcKb0hNUBzdC+7lH1kPBmJToQEYNPYz7BvjqMAK/KQjuWnN+5"
                "wdgdCevVKcrFIeNLbkbcrDa/juQDnOFpOgT8dwicg0TlYW1z9N9HbfvRfdBceBoUI/gVaMV7CU0Y"
                "+G0LD4opuuwN2U5Lx16XnUx+nYCwKIqYs3M3vOz+1EOlYQYxaRmQjH+AM5ugnFFWw7yUdCwNKiEF"
                "IZV16sLidQvCU6OFbSiFjuSVdkiYWslLzTLrVGEdaWHZAXzhQ0QcT0dwRiPF3QfRqMoWFppA6iaM"
                "lyKvUsNPoBaY5CHB7G76g0wD0etudJUHyYUXBzRHAyaBLetydDDyqQbkMhv3nRKU/L53MDmzqci0"
                "H2H0DDtU7rYFcynl/cbnELPjgFpVz3g9xGmurmWgvb089dB/MIjcs0Q1vjnuD2tsOrNkb9B2TpAv"
                "0TKN4MN1oJEDoGbz6VsPz5I5YyoeHlrWmIoSgwv4dt27vp7HdDeBjAXPmKFNdxvDX4gx+te5P1Zd"
                "sOsEfgTTAdZuJ3CG2cR2Wlu9qFJfIlbvREIhDDIBqxwefWNjuMLSrobUb8RzOOJ5ajdb1g7zTave"
                "jvCm7Pim6nn7pIMoHGvlwsDwDEnu96Yk++cfm1GGO1uSMBirk1sXluGNdl/imZnE64YsKisCGXuD"
                "MUFk3CWtDfBS9iTUYxm8JURaUngg2PMFuWHPFvKWxi1P/CRex/aotUmwnS1oBFyUoXDd99f2t7QB"
                "FC16pJ22ULBi7LD3rEsWu7wQX7ir+gIgGKiG8Wbc1Le92kbjj9J3ganRGwoYytJoEpWFRUJwIuLp"
                "q17K/e0wObLrCcXu0MMpqwCKKkjltH+0HJc/kMDN4KnO0q9hZPPYZbsH1/Ts9fRXGTD9EcLHQyK3"
                "AjFbu1wrMpI5bj5lDzsMCQuPTNaQbVqXOZNBxna5qpXTveleYfDHKjKNc1BtztZQko+dgLV60p3x"
                "1pYzctsEjGj4aFnInGlcKZct0A7haK460rFTZ+0fBJfiNUCTk+x7YvsbtxMN+xmZXGcjIoGqQdbr"
                "SmXhgMuD8MIX57yBzTRv55tGOJ1NzSHRrlZ3envQGXkbaugO/ialKddkIr67HfeAZXjRi0PEyBVr"
                "bfknACdgdGW9/Gg5cydBkSZN0fvxHUhAksCZfId2XQ8Ls4zC2mTbu9mHB1EcLjy8gEGlv6cduTRb"
                "2DJsv2pFu8iqx7Rhu+U1iuEzmzD8yupktwAILSARtLKLSv3UvRW+NjiKnSd2Kd52O+0m1LRG/Y7W"
                "QlT1c6A422wqFNMlzGM694XU+/uCIk+V1ATRhm5OLDiK4fGi+zquD/4RL9qkhIY49S7TN8Vj3BEp"
                "GJJjPCgLFlKfiS68jurgbI/0WKNAnQDZc4DcHJTfa1YHHKRFH27sHkUJHSW1tDTuapJTgVeD2NR1"
                "BB24kkM/zh/0IiuLq0mPuCiT0z928+I4w39JLMW24kVZQ+a3Nb8MaHoJIwIXpEUvRz3T6nthygmW"
                "TNAfKSkQASPmkaC2gbTJaa9Kfa8+mKMkxXEJmSMQZtCqlWSU170u7XVX+CHErNH8DmxecDydecNb"
                "A6Q+U1t4WV8AzkfzVDAYTyygeZwJ4ds8jJXS2bfa+cAtEeDnNkOOcc4ND8G8cpdKp90hEyJDShgU"
                "YuNWQpoKciPb+7oSH6WvcOn2YDV4uW39fq7++9OupVY68wO7gR49bs2yeLQhNmHdDHP1kP3z9ZCI"
                "My6Kut0jHbYSYB2LaMdbslSMK+WzNr7V+MNmBwL3RgfVMP7z6lpuda9+OYS8Giul4e4M9pn38nlq"
                "mlQzLdhLVd9ERjLViim4dva6KZI259qRLmhRpXbqdGDITK9WyXRmrbeMYS2q0Y9WZf/2fhgXjz2K"
                "GD5IKZWnQydZ3YXGsHlBFCuf6Tp6aREF/zDxqnM7OOGyWhdW16B0mmTXaBwJ+AOOuYB6u5vhsWEP"
                "1qXCh7mRRsIlpS390QyfdXg/trJYNJXlfScuSP7SA2Njx5ICfmJYTeiDzwEPjYzcMQUO2HC5aBOv"
                "Vmxss4Xbq3QMqwuCWJ4QWpdgBzXDi4M19z2f5T2/CQQUWtcIFkfMyNm8p/fNzPUIVEahlEhh62zN"
                "LA5vDzK3FLd3mmO2I1PaUNvQUAtzcSrEDxnyK7wfO37hMX6fsCYANFo49pUgpyh0q1tfbfsq6Rzl"
                "amcmLuYlCw3yOwEZcbGCq0LnNAyKWuXM3cZ7D7+p4oSEfOV51af+EXfpQQZZHdFHt6ycoo5e401a"
                "20jObV4lbHIluPWeY/qqFUPLW5VqtZCqnGo7unsu6sjBCrZ6AkX/2QznLLHb20ryMdY5liv0YbxK"
                "FW63MK8r+3aScpJvSnC9eALXrFjlsZ/WoLKvU/8ayvCA3AKsOYI9nmZRENdK+5DKsS0YerHADMct"
                "6lKuMoWNjbG/8GBV+rHmG7E7Mo+Ls8yHBB10tppfM+bTekg0nbU+XCFFYe9OizoA9Q+kYU7vnqPS"
                "uWgm1LVTClS6ycN7oUCc3+mVpzkqH+sE3yjcnlvgSluI5Lo8kHhFcJ1WlaOL1XtfBZdWlEGt1IJX"
                "LznPTdKeWD30LzUUQ4smQJ+Mx/D1MpIWs0nh7Y/N37Hm7nCfCrqfRGZf0b2UHaQ8M5p4EqUYBNwL"
                "WOjTdMf4elqOc9H3z/+qt3QXnyjQ+HmFp5nhd89uk7YbNlXbe+wA+Dg4rlMWv8ZWVVQX25a7rHqE"
                "/kaxAJoloSpoFytI/MjGt0BLzcd9JQ2TTUVy2x3zGPmoVzX6kmqp+VQwyAQ08ZRGdbXNt8qhCW3b"
                "9dR8RPFzNApwmwGyc9RODZ83oFFWz79mOZLar1MVICUY7JroDXjPWTwvo8Z70HcwocDSh1wLdqcd"
                "dVSrTa7TWDnrMcn5sDmfQ3BZp8yGs7vCxcRAGXULbtcnRhNPPWDQlOYcP9xCHsjKGIeSITYxh6yn"
                "eqygZYz3ONpTfTYtYbOZ8q7p5HYCNQQmcEk7wTmtul+YdX7Wc/9Ew+EL+q2/HxnF1W4ROqJ0RCly"
                "WaInYIcvYAmgtRb0kh3cDxFQa9/IVQ+uPoAdXmR5GR43Gfhff4+gq2LK8iMfkwVWr8+QDi+Eipaq"
                "TCo0Z1ZDxLCgB7b4BPXBYeKpgioq1yktTl/xIJU06D5r2YseQjeR46S55S04hRm2kOselW0rVUs+"
                "jCIlbNxymSWDFugE6q04sGsV7mspx+RbpI4hZFzqvP0d8WBq83tDHXdlJ9xSUxgiWKMYpbgEHDDv"
                "aKcc1yP8bSK5xjsWOHi4po7qa9t2spb+DQp+WMiDgm0U1gCooV1Hdflq1Zq+KGTf6697RWKKEHBU"
                "nrMT1EaOtnoDtdIhThJt44lfNrAAapMd+WRdULRa+bgeg/pmLoGiMDXdMAQ3urP9PXtUOXCWCXVe"
                "LrPAo+G64G2L8dptAkT9Bt6hhN6T1h6Wo3UCjrMLMOTL7Vfz6bgSc8hTdnHsG3iwJh+1066813KM"
                "o0FcUmkuVE0Iy9HN66vvWet3yOeobmmJ9HRZ9nB3JEne3cpa25GUcgnwegaaxNOomexXTyJqX13q"
                "WvsJLEvh+bcsayhwWiYljYw/hnum5PBEoxZIf476swXHBfnjWI9qoh5rfzY6zvXT1LfLUZcZbyuu"
                "AdRkW1nusLXxOwFy92v1hYgS7NiqAmKFpb1ke3QPd3SKoC0SaqrgyML4C8psedcI24GjsqkHQaOW"
                "8xLRRRlfIaqads3owWHihY+QJx0UapgmSwBB7mqk82aA8PXMtW+4wdrZbXJxPaN577tGSjbr7/2p"
                "pxp3NJNlQXLbHa0P5RVPlSjp/tx2wuAeiSYy2pDUMvs3NLGadWm17PH6d4pw6I1R2q58ePUUldJ1"
                "fHo6KzjzDaFRpJ2OE0hwWaDZU59D0pE5N/L2PKtveotPs2KbV3T2gPyuoEmIlMc11JY3TfSXDN9j"
                "pLb1XPRDdSFIS+WrD4KEKFBUh9pGsNauz6+h6zeGSEWexn5eHvcr3dIQs07alcGevxEpYWdLDfUL"
                "C/HRmHc59PGd+1Hr5djgb2wiwNVC0t4ipYwz5MpVV53I2s+SJEuzEGKjNmiHUUDiHse7j4h5dxl6"
                "O3spvYYVKsx9xopgOgkqL7rNdmvvL9Xs7wKlgkApKJhmaTh1a3FLL1BgS+mdRzNKoRS0W4+s4Etu"
                "AQ7JR++rctPScWtpejJxirjLixew/Lbb0q5PXsPyt+SvWgvPIJ0NB9S1k4wZHE/wzpFakm+0biCc"
                "l3XKcSMgm8G47kH1nHsZ1eFJGTR0ec5LoLpuDElL+VSpqC7rVZEFxKJQLC7wf9pLVo5s8+x/BAQR"
                "btGxx9Budl86ez7XgEduy15oAyYpAhtrVPjFKlYdsB7w3qTtVCyzonsVDBgXmRaXaHNkClPe09kP"
                "3jgK7RfK08RXowsoLjbxsaGR7ZnXxGt4aIODmOqqXOM1EtONty26Nj+99D36vI8KjP1oovc1QFPZ"
                "7EbEM7A5In95kd7R2eH9E4qHLTjYAjlabQsI3EgO1z1kzSUWydRe/JYWK73pR6MlA9GegR+eahiE"
                "DBn1OvmiqIRqclYep8t35rcY47p6/2liTCcjJoPn1vuezSPTFq+CAhqXsObORJkeGyOX048tSdfo"
                "0HzPYhs8lyFzNW7pBqM8sVgxl9UCadSOlx1ke2ynvoMc2apqtHusjfqR3ICp8oHqFaBod91VACrs"
                "sde26sCN03EXEOal1IOqZOw8lJsslirm5LNu5ifQhxcXiYYwZ5vpB3tCxzCfbmXfd8wHHjNpSitw"
                "nuIFNcoC5BhGU73fnynvoka7EQHgREmpGw6/o0DG9qu9zzSH+7LKcL/utUILIKijTv1xPp2JZYhh"
                "F9YdyvkbmEGBxvLSba+35nu2qWttaKL9weXYE77AuTX847LhG+PCR6SzgufG9ctC86dLH8RJDjSN"
                "G5r4shXL+biP4KTvcdvZ/QwGZcLtBztXQK1Ns4Zs/+717wc030nN9MRtlhr8DSgmdur2ces4SToE"
                "oNoOiH5PWAF5+JjzNMqxWH+HOkKHktsEBF6Jd9QQj/5Q5cjLt1dIEz4SiQ6h1xpdeeCpsl1GYroz"
                "azO9Em64E6eCrwVPd2nEDcLIH/gynJ4iaYLXSvNeRrxTDDL1CUrRJB/rD67j2dLSbRegHo0EQxl2"
                "KXPgcx1WV/wPOA72Z72h08vZ6xyFd9Ig9ZxPxd6PTQgbutElM4BVJsLJpkC9P7e9dc6zYgAgKtGw"
                "uEE/rjhs/WMLwDR5Uau7i24Y+j9gFzhwEJPp0W7drtVN05fa6mkK4gmWuZtPKKhYbOIcahqhawKV"
                "TgQmouAbZES7Qj1yyIQmWlltlKb8RmwasCnP5FKOzrYh8bx7IAa0V2Nk7g+UM5icq39ARSi8a211"
                "UbVTGyWbJu6+hFUPNXHDfk3DpNywMjmUYt2kXHm/b5qPRZcJ6hoapvcGD+DoKRrPOwOmNsc9AzZY"
                "XOPhAsWmtH2MZp/5iFE30Z91E2s9dVT3a51CMI5mvVKQb1bKe1KPgHjTp1eaBLdx8kXZk8Bxy6W9"
                "2/u73R7l3WVKNnKv8NDq1uDUvDdTTqeMkjGTnmTrRO5TVC05pLbzahy3B0jDa4VpCLLIouKFMZ0d"
                "BN/2e0z+4nK/zxCQb6XJ+RlBDLCT5nTh0JM9rJwKTMOgQYVX3Enh1wRkHi3Fn5b1SAtDgV2BwJlp"
                "dfp1QsVtDXtfzYP2AGr4og2PIIZVLuzGPPF8HoOu/Z7LoRC0hCsSTVLf7KPYsf2gtoOOXA9XqSw5"
                "nTSVhOxJDCUhExr52Kc9t9Ng1surgKCWgN6MiQDHxsU2Klgxc+B+EiNZIxK+jjkMEy0HBBeIvAVg"
                "LgNrDko6DZFLGJBKeOZY3on9gFD5YqXeCn0HIBZ86442txXWcZ0kz8JzXXSLVo6gQoY5S/hS3h1e"
                "8GxcH4K3omN7QDe8yI/RzdQAh5uEGzS5xPtQxsHcc6qvQVL3EsPhQNqXCbZ/cra/jdR4PPtD88v8"
                "8I5oo2WSY6dbBUOaztevplWyb+XMoI/nlyogbN2SQogts52LMgKmnciUesJeMclzXCHR/zCiCTx+"
                "1C7p8Ya6nucctJ0QrGyTEmKbQMYvcCf1+ajudeonS2/yZgDdRSZrWBlAcWs4zy0uXavpfbToXPHw"
                "E0Ra4NbULTxtPZflXbSup7wlT7mmkO3S4Cw4ooa3LwYmWMPye1SP3BwbrEvPz/ghePJcqfuy6FW+"
                "fOihxQYwSEjkWXMTbDrYAKisvkd7gmd4riU1WfeqU8aUp1ucRwAt71JQPcUIWcgkuHmwZSx8KGni"
                "sPiq59fqN7pJ1vJLSFZ5loGD6wy2Zq47ea/1HNCGvFMpBB1NDamA7YnUXpaWa6vt5HQ6yNavOg3v"
                "NScxCLi+hkUgQzLuUfv7IEKCgsrRpLOMWj1oVlYIoC/0fnui4PASIQcJraAkmyhKgavt+KPdgpU1"
                "pe1UFIXhhDhd0po7ZypUcuC5vRP5By2Hl3Rk9bND0vsuLkN20+CyH01k/3x5Y33jesAwjwltDYNb"
                "KcjslhH3cZfsB7npWw/j6KNx0GvsIIGiBU8K2XWGdvYSUdBLZpJkdSAEu8T+ZiYp+wPLgZySqQwg"
                "NwhEkD/ekNoRi/nNUGg9bq2+kv16gOzCGVkbLy/EUMQ2eGUx3OUatH0Z2Tzc8wRsw2yhGv3FO7TV"
                "pKTUrD7WTdL6N7QrYJ/DMJgGVw2NCqsCtnHD7LS2p+PeJHvMUDQiR6t9YNt3dq+LLeHcOh2GuYv5"
                "WqIOmKY5aFaoF8nep52PA0dLneA13sKUTKd/u9M1HUW01u2ZqsOzPVtuHpRopGNOBUELB52RvLVx"
                "2zPAw4voidJsTAVvKzzOOlW3ml8X6YM9xdNbz+vroPpqIKVMcsPvpgKqwfgf7TrRg7jDF8aY6NNN"
                "Lzoj2HgTBPkP1Z0493oojVuiOhBAxvHSVewqS276mNK+l+lcFQXQ0igzmhBMtC3srjZo4P7Ot2RA"
                "XM7AyoT0W79BrL0KXCTSanv2dOSL6VV0qJiiUu/Goh7dJdTjaOEdeqI3peocUX3igPeYGbzCiMPS"
                "2poWNbknPqcmoy2dJGyOxwrB86VawG0isX3/bDkMn4yY5ucSckpoelKCYR4wXqL7a/Ww7QGaBoH6"
                "55GT/6t2yOIs1FlPp90kioyWIdniuG2cIbW0fDxQevn55dA5OrSVUG80DA5OvUD3a2tG9FSPlOBd"
                "BByttJyXXjdYP4Dbl+3G0lN716VwqBAiByCAiwu/+yEXV8BP5bKZ+rniSGCwAq0+tjqeOpeqrx8b"
                "VN4pHd4c4QwHIVbwU71qKa7gW3SB+DqdVMLz9ChoUQ222A2VMsfI0Q5yOr3zxPReJFgUMhWradLa"
                "DcuUDSeyjjjJ6ak0Xm7AbtoKRzqKQmF32PdnHul/C5r50lubJ5Ih0ohEpC+bxE7HVn687IsCemVs"
                "TA+kcnE9W9rg2k7lJEp2kleYRkRN0F4Z3JfiMEZdbal+Cm6ANhnqiiU0DkObjaxINp6LsrD0ndoh"
                "NcEEEfqFjQqYUIIGnHymeXfqbwJwT5AbtISkLksOwKENQ8/G0Z3hV39wpng+n/unJ626zPbCqYPd"
                "y7IvfHFnOhZ00RugZZqD7SQzFherjox0Zj/rnfmd1bdrK4WTDU8THoVofUYvVldu3FnOskOrBAIY"
                "Mq2wplp7KjUu+rVED9YUz+LDVbuRzEsxVEDL9/9eG++fnb8TzRJcG2V6XqcpyggaejaQ2LpOuByi"
                "EBi+FDQf49xnywW6M3rdVKeSXXoDVUab7kmA+oiRKqih3D6HPYGBz6ItFd32aNBLtlWz22Q/xtzP"
                "WPjwdOdWlmREuE9xCw38NaGSjmEdHbZYQXiwkhtKTpk8bR8napUcutDhHVWChlaic2F2ZQCPcXIJ"
                "zr5qOF34zDwDFTcCkahbUav4yW89GK4LE9xF3nR+/SLxPK7ykkUSLJl1qvSjyepUddFvaMNALZcC"
                "iuAmvnicrEwwctnt9d6fQRyeKdAKaHITtF6idFWRILatw9jlxHaMxmWHi1148lqrwAvZikVm7bS/"
                "sb7VU5vu3DzFR41uX+GDZ9v2o25YXJd2Kg3AUe1LecluTFVvM+sseZ9J6edeKQi5luGaeSFDFduU"
                "jExqae32p+CGO7ldRMNtKo9yUATVI7qybFq7Hp6cGqr6PKln9logri8hJ7h4FP2dfMP9t4JqG705"
                "OIF6iZ4tmV/3vJ6bX06vNfSjLhrOam48LrexZ0C/00XL0fQL+2Mr6EH4DsIOUva4+QhnGc5wOEm6"
                "UPvx/LlRObW0Ry3nDgPBXU8hMWeGUejYZY/DU1/46q4np4lCGjgwR1a0QWhmMaKArTXHa98ALQNq"
                "SGFeOHZk82Ez/OYu1fqu/Z1XeQ7IEZVQ77HOQV1i8Ap8YAyX3x0kBt1nmqi6UBce+gLX17Jcv/sD"
                "wuGl7TnSo4mGM0gq2Ldq5SqyYsiax3z4BhnTXK4EDatwRRXXguI2Ish9d34h2/Cpdch4eKIbb+DS"
                "jgKD1Ue4WoV5j6nfdQeTcGfus4EacYTJl43YJuedLZxKONg8NLwXOgmy2i98tHJ533P5hiZU9vtk"
                "xHd0qQR7Gdemgk00d2+rc/I5iJha4p6yhhDDZQB1Nmv6z1HbmSlixvUZikC2gUKt0HU2ZC9YP5Mq"
                "5KmGPkMSmWDJCuOgLd3eyykO3MVoPR6Nk7V8ZBiKJmUzmXuhEx8dWEuE/pfM6QyJFWOhkzEBFrit"
                "f21ZcR81Qs4gRXHdcJxhfwsVj5T2HMhbXOQ0t2ZdNGZYAaDRkC8XaflKuOv+TBUkyhPnMPY+Ay0H"
                "wewNR+oln0qNIMyRGqZjI1/IQaPzkKK1y6DlvdQI2jUQgoKyVjeaIrATxWoQ3SZ8r/03LJoR7JVg"
                "Pcq07mWIztBWLeulnZl3wn6MacZRNXofZC2UkSq2/dyXfkhWyPhOCkUYa6tgmaq7p3+sA1/Tk3L1"
                "5yMES4mwjTdHH7SnLHaq9pyszV7pi5zzHioH1YrZ/JtewAqVa6r7YNYz2z4JNL3ixuzwYujTDYMt"
                "ulxPfJVjiQFLQBposwHEuCGtNQA8mZ7o2ppVz/BH0YYBa6ab4EnxTyf360AvZQ55XnaYHOaosGZj"
                "ExAKY+I55w7E6lkB3F/QwLBFaQiG8/75Buir9oLS3kxnDjBjBoNzONPPHLa6au81qSV3a8/Xdlhh"
                "xhBTeNyQ22Czj/fN+IhV9hNS+1G7z/i9NH1zAisFKJ4Ye7AY737tqXb6LMELFI1IoMxN96wmuId7"
                "8pRkV57a6amyxhIIWjj0hpjFVh1n3hIS5n2NNj4oYuL25RqZrXUBfJ/aL2Br/ayj3+T4nYd7jkrb"
                "Ao0Q5nWda13iV73p2WXnfRKBN0mZuHhgH9jCkgzXijnq1y2l+3ZNMJ+mcBHPPhO6ba3QntHyHdUq"
                "zdsL2TqVYdPTkFLzfkVaPS7i5/k4BYzE2qeQzY9E7/Lkt1OPPyvmAdMVVlrEwYhwESCP0/ccHOMe"
                "5rsyJbTpVn3FSB1MQZvq2/uhhLh1py8lQgdzQroT52GblPdnog5P2BFwugWdxF1qNMRgITqz6Wn9"
                "G2AHjbhM0qbVBJnK5JDM8mxp4fQur4AvdxZFsFuNrqI9xCi7FTQDt9lE7/oN4vwMIUuAp0yDP5Ce"
                "Hpaz5v2p+UvYIGHLT49yp+0koB48F6k7ye3lbXDr4pkAOWVZvADUzHKYhS7pp97rcYXd93pqskyO"
                "Kkh+XszIm5LW+xGKVUO5I4ciikvZAr9sxOQyortdeHgm5vCcXAKObGrz/WzBJJPsNve0Y9uRNKQD"
                "qR6Uw0KG04sFIEu628Q4UnwZj75xIXGYTQRhySVDAbV2chbJgsuMgfmUk5rDkz1xxI/LXV6M9DXe"
                "z7xCKEpJztVjPXZIUCKGITAI88AltVYuw+qBgZ7dSQX162iFSUSl4miUaqpnfY+ZD4iJEeZx2DuW"
                "HCCNbGhwNXku2gOWL675+7wWzdowBG4cLGrG4kld/GZPRI9xaAmNUKyUGzGGznMgXNNlB7S3BcJZ"
                "LAvAg1rNHyouANFcQF2U0jsjMvsLAzRAy7EYHAjt8HLYvjqUKJ1JpmoYkjGKTX5vKtQd/HIb24H2"
                "RiI6hx2XW5BQA7xvNGRwDOGpLnz9XD5BN03j5xzwMzvriCDZGoD5Y5dGKT0oOtypAlnQGE+G9Jna"
                "RYJrAGE2v5o9mn7HOgx2MCWyJiOXecjk3UVEu2vc/A2j0DSl7Cc6GLAPdNrKdXvS1xHeZ61DYVQE"
                "ZeGjw0hS1ZWwrpNav6Vl08OYTGfkRCHHYwtnkof7nNK3CEw5/H8iJ58NnUIO1yjElz17ABIfvxNV"
                "nbTYK9gJCvRTux6CQxCEGw0VYCC2swc8TQytRGTC9PsIMB2VoDjASLmEdILRvcP8i/3A8orJKPEb"
                "7aE7yxCg/aYTiVVyCwRFLQY3Me59XfMLHby7NK/BRC7UOQ3qJxm8Fsn+puwB9fSi5il7KcEMNFYH"
                "heC3n7SaL1NwaBdj3Zt80W4zRAiAReQ4mFovL+oTIMRLCyL0LTmHobcuJJw9q+ZLq/vccj029a4V"
                "CluzBKvRyyUL2sbMXnR/KXE7IYfxNMEjTpsqgrDSovFiutT7yHI/VDqnwGxJsMOKXU8E7XAwPFX3"
                "RpBDEgYYTeBqhwRuLiH+qlY4ylbx2WsmdETmCuuZcUZptgkL3KhbXsp5a0w+nAKdjiw5gBbVpAT8"
                "MjQSslE50z5cT3ARL42ZgdrjsGm0bQDmKTZZoXoZ9sjPjCFLr2gUQe4d/hwFvqr9cg1I/rIoa9Xd"
                "DoXWAFg5XA/KDF7LNv7Q3qdSzpj7twyRnNzDrHFSeI3SQc1w85dFqmdZudUPwLec74CGrChZ9cvA"
                "YDu3kEORPBO9DmUK5NAukgb8M1yI+iUBkH4GrKwhYBUI6jFmBtnSONfWhLus+gM84jncF33ipc0t"
                "U7KXwztE+z75Soe8yBy0hj4hxGg7UtWox+yfrvzWGQ+pXwrEjsF/IvjzVnlJl1df5cjcwOnFgJUE"
                "H7TWW9PY7c31Ytrld+tbn9NIGRI0fQw6C6ZpNjAtfdR2CSo1vxnOacoekdZAoJvHS5jEMFpjO5bU"
                "8g4NEBRnabJAmQT2hnvadr3kY1oPnCTz9EOf5cFpb6S2Q0eI08t1yNNKnr0PURWay6JT5L943/a6"
                "1P2dAqiXsT1GSusa6jNz6DBxuMTkOR2XR/NU5g2lMa/tNCi99uwWc21fRJnerHd4U3oCOzWiExQU"
                "vKozXud9V2Y+0QBc8rtgljgMB3+JwZX6eNivHyiv1vy+2NyjKxYoJVuDKaBh7u1ZL9+pb381BQM7"
                "eGXeOwRk3gIXay/uM5jzqceGRv8XpXZTOQjLke5S5q3XHSXm8h0xMCRMObBppsmBVosRTaq5nV6m"
                "tJ7KjqPDIg2HE6bSXiWW4hgtvq59O6Tl+6LnFDbzFrSjttk81m3l8vY8KD28JNYJNJx4ttVRXefi"
                "wVjbEDVKD0IPz9UzgmZTg3HR+/SnzQYaNxGe/fAWOtdjAbhbpsqJva5+L+fOdQoDrnH5PRuKQnAp"
                "TzsUn8VstW+L4GjvpyKHbbvqpWWleCJd4gBUHgfpQY96jaqH4abxwHxRSg6aQJrOXWNGXTL8ckKf"
                "+Vi8otuUMICEtKTB0cETIgvjxvfmLYlF6ZnSw/Nytl/R0LnVSRfRW/UI2V1kzYBgvyRPYBBPks+E"
                "MgGFKU6fvQax66lbTWXv/geph6cAiCjbb5ELKAg5ZdsQhP0yYP+GiX2HFnn0WI3Gw/BF6c4Iq7L3"
                "QP2i/PC5roNsPmSdrMeAPAbmyRcYNqV6eqY85wIEOQdSycqkSGSs/ysfjWSvU+Wz2y9PTyUOBY0b"
                "AVNlOZeO3XEJ5x9EH550XBpormUxhACdBJDSzV3WaPqtilaACH3v69L8tRarx3b7AnhiYvGUAZpx"
                "ejhQOlbGx0SYxKTB7y8rX867A5muXTa7UHt02YAH1Msa1bONatMK9dR4+OxxlsjDLD9idzJaw36B"
                "Kfq8T+GUnjCX3mQEFjKb8VAZc1Mu09rPHIxAOeCKt3/8X7RGyegTFVXOOeQT0YenTykSpOmrZ1OR"
                "539xCczW97v3BAnx0nDIA+jU8KjkNklyxTrC/FFKunwqH0M0A/1GlBZuieJJBfLxekybvFYju7tT"
                "EUbHCyiGj3FIHYoYaY+oX9wo98VcHyKFsK6F5sFKsPH7CCgu69/yKWHGW3pIGBtNIVTgDcacdoOr"
                "XaOfBymIp9oSUPVRcEcgrQq0vrXG7AGo+1Vth1p59lb30NHnSG2nB5Of5DEDl3pmO/KGcefOOi27"
                "ZncD6R+sz+VSdmkvT9Xn1e8QEOJthht2jVZ9JasZlX0GHhwunmPMDGYDdROUsAxwxTDYNgyDWit7"
                "34EnHhc4VfDD44C+WmFVgVkVf1GSXr6UvyF2pHHj8Rw3DOXFFDB6l30Ddjk2KqeoYOAKNDsBcohY"
                "hnpLue6rfmBlNqXfoattjFgIFUSPQPtl8Xt+i2HIML+kQCe75muAy9Ah5rzf517OlQCC6gATAuOw"
                "h9cuHq66gYCUej0x08ZprI0X2hsmnWDzJbrOYzsnmZe4kMAmsEY20l3HHJIgR1sD97fe14aLoGCL"
                "wYCnG92aAkAv7WOH55TSk4DnvnoXii+BfBrJDGygpfnj2ng5kfiLcMBj5LDdyKHJX6x6A8fubsVQ"
                "d9leQ/IZxAS1aa5tgSygQkdWWhabzrzHlPPe1SXkQQxdHRHEqCrAT+My8rGOq7+YJYTNXNAykl8A"
                "d+S6Svm8N55hT6twNOlZJgubwcq4XKOUyjnWJERjaDGHuENmvXt6wsvUiCjVowTVADcNYHnczjKT"
                "KIXVFtNlzHaoDhsHP8Z0VVm8AXYVfpRtAE6U+tlaWb2Hg90IuVB70SH8ZBlq+ai6syiidAQqheMv"
                "DqhGnqMlCjW7fEREJ6pPU790RD20SKeYRSOyKSTa1pjvCuIUcEcKLKmhC2DS0Hk6kazB5NxSEGoK"
                "NLGJNXIzTf6NnpmsYfXkKjGhMfT/aPEP4RNEkN+U3i5zmd+a+gQlGMVHq5LCiMHu0mZUmb19qLy3"
                "a1u91Hlw2sQnk2VnJkue02XIMwUiusEJqazMTkOZHnZbki6r094bbcH8KCFItqYc+P8iXsCWdh2u"
                "n/X50JmYmrUUsWy2LpSaZfq+3zkdUI7G4dVwn+RAJbYp4WsVm3HvWpFwrzTTF93uJ27pADg3nW+H"
                "RO3MaltsB3VvTH53ePg2xbRLxDQ30KKTceCtF7JX/Inww6sGImi7Qd4187MSvC5gyxpfPvEU8OB9"
                "bni6h/1CNZY+QFTO0r9e7JxfMiY+80IB4w6dKGdFEkQtDYwPT5Y1Zjn1M7FaFqS/440vhsjx+K6g"
                "zPSxzYOJuL7GJdxp3QPzh/J1N2M4aONa8WBESyVflut7ankStOCoZ1FQo7ML+Bqv6zIPB1gism/l"
                "qxqsib3A5cXeiTwSmo34oCdohyf1rIL7qQQM28waQQ6skM67PJhfaT980pOAAVaYbLmzEZ41azqZ"
                "tfteJTnNj7aBslB44o1BA/aHVmNuO+kmkSONet9V+L2tTccMzlPDU3AJrkH14ABc6s3TCdF+tx8G"
                "jz/YuLE7unvAObxAt4eOUCgsuKUcDCi0uIfXNWKUQ+66K//nT55oYzbAsC/JkQnp0iUgqSfMawuY"
                "UR7fEgs8MSoG/Eusly3QTg8qLtEpMSHTgEdlUqUvy99P2o3GwAMuLTDfIyIOLSFTxeePtj38nEr5"
                "RkHLoZRAT2tdcVg46Y6Q3CtD1xHpOzSEiPB6VMi8RIKcx4L8j0sln/REn8jTzNRSn0oIEgbH3nOq"
                "te2N/w1BCBdUCBajTPOhyO6yuQiXkYdezpSeNp5oAuk1ovCxU0O3Orv1heRLiqdHupOrPpI5RGzH"
                "xoXdfbjeF1qmiET6mjL4cPWDhRYmiJbfhemJB/SGhNyj1jObDi+8oSS4HY8VKHJXM70AskjPrGqh"
                "p0KhNcyyrLO7q7n2y52ih+ZLBZxloFQMoxHgCi8NusDrHDGnQ8a1RmO4RA2iT5NmATE+1U3NoCdQ"
                "iBdlbDwbq/RkxHUojqp3SErf0EHK5+0mH05Dq8cQ7zUkYozRPa7V66jy/Jw+yLKF6Z5u2hBwg2b+"
                "PU7+ZePnQyQeAvKp1D8STmCJCSynxunylfk7jzQwjrktjSYIOmiH3my77PxczpbKGSSRNWFbmcEf"
                "SvBOlh03dW6XD65nFigyJU3j7bMFCokqQ16YMMZlX7VTW2XgO3MG+N+g2hPl6Bc1c7lMQX8dU929"
                "qZ7cJQ5wthtTAfI9vt72VdvPX0nvK5pGwfagRIPtYugA8BudgE7ycX2rCh3Y+XnMKxBqR+XA/lgN"
                "7xp2Lc7dH6Ny3HSC8B+sRdqqFJcOxVSKFuzeAU+kIV6iYyLzzSE15PhEbFkr8ZMT/C4jP1Mef7j9"
                "AU0P70nScECXFu57dFmqfBD4l3Bjgl4m+A7wBm0Nda20N2o5KEx4tx1iPcHzMhJjYPIdIPRB/VLs"
                "KIcdJ54c3kBGacjZq8B2M10Cv9JOWkMTbJCj2WSvPgwROu5+uaTTpX8BN/kcooPTDCUknw3Ilxh9"
                "kj7Hkk/UIV5ff9iLGjLOlqmG4bg1W01TbvdG6Sk24vXuRze3Tnprj0JXNc7gGJn5MjIfe+66UCXe"
                "Up6I5wIPCpM2ImiwrIHlG5Z8iKpTCwFdCyBQii6mdmLVzsvAp6kVevkpDIIdHdCjVmNmbZUuz2vN"
                "Z+R5BsnZLyQ0SRko4gLdB7mUO2s53A1QXvJD25cVVmBuxcE3pVw+tb4jqNJUrgnHHmcPeK8Axlqq"
                "6TKdR61c2/WokuqUfOUgwGRvlrq80R70sGAu0RLURksNUKFsYt5V47FOl7iyvXVaB7QGLO5u2W5u"
                "gJm6iD9fYr+nMhGfccpo28oUM7CGEzR77JouV+lgosZHwnI0PSwJIP/OjgdzQ9ycLJSs9XLs2zOU"
                "0f1h1ygYtkmWUejNqF8jJV+q+U1P7tHJFkjQ6IFOC8om/qVZLpW+Z/oQL82EkDQiLrMAB/IAEU62"
                "vvf4E3GIhwjCjjiMNVMOP2hjtEmdbk3ksi6XNaoHPWsXhs9Q68KEztCPneXWPtJlQ55prdiqQ5EQ"
                "jsMugqUwwDKBDbLzve+N1o+FU6f7ZIjBjRWHQzargIB9CXX7qYfgLMtK0TIDSIjFEHw4e7nU+Tu9"
                "1w4ega7HC6vnJGUyhBxOZJCwy4hnZ8mYFzA2DI6QPWWelVXgcz+aXvb+FzYY9zkUDNsTfn0dt4BA"
                "7dvRNIam33uq6xFh0jABHtfnLUMeWb7p6FnzXi9XfM/vd6q7kSZcd6ERwTPeab5MVC+hST9GwVKA"
                "VBioKmvgKc69OTUVgxnsuLzXbzi34LzrFHe3RwVgUHup28fWDiY6lYvAycxtOW0TCN/qt2K+5uW9"
                "H2H2dRL78xSNxqaS5ndN3q8cp3QcO1EA33QqtXJQPyjMNrYtJ/FTT4zPdxTonBRts/GRMLGvdumL"
                "qTuXPdq51oqRpbxbrT2q/OPYBiHX0l01TaTLyHIoNQUkjYZxueEhFY7LFoaLEefbHlTfihpIZF0y"
                "bSHMjxGtqFrBPr58ZD43gMF5Csv66iECsPv2yn3IBQPGz5QinrXvoWOeg6NiOQmsIdicaTx9uIx5"
                "gC4C+FlBgWxT+BBI7ZE/qE/nZYu2419PqMSzzMOJCLQZr4aMqXP50P6NIq+gpl377MRBmSDjmZVt"
                "sU78hTvG9d5n9LF04tRFYaSbwL6+DkiHygaTkMShEWMqcwJer7V7yLLHXTrjB1jEC/QSaAkSMY9J"
                "DaAsxeR1aIfwrDHlSweCT9JAgv5un214aGoXdem6dEHVM+k30jB0tylsTs2WEjql2R4n4k9iCfxc"
                "NeKhcgQ+e0jgtmUikNlTRuk7zWf62mz9HrEL9+AWMDtLmcDNNKCqieLtBid/RzJifIVfyQp+q8v2"
                "xnMC7nHZzgnE1A6jqulDPOnCrnGBZjdK/03r5YP7mXRKRlDNoZczRgBgztPyRjv6ZU7HBhcmqd1g"
                "bDtjoCnbruyCLHI9DExvHfYg1qlBP3ZGPyBHVqMc79V1X/GR0y0UuqNP0maxG2Auzx3lUwmJWQ6J"
                "94AceRMimqfYwm5vbkHVdU71GG5nUrpxFOqkS4s/NOyifnVM0y7LMueTrFxnv7yEnLhOVUuFIXna"
                "9WPmcmROO5XCSIOEbXfdlN+zxSo5XxarvmsfOlcRWCkJQI5YKijoUFpQkXc5lrmdBpReeAb6AnVe"
                "d7aA4mL2ony6QBKYv/Zj54k5S205Lk0tfaOYjMO/iyYs6VtdznhHZJ6l4Os295KtZYsu8BPgxIuu"
                "DF5/CSyK0cDChMoSy2Kdvr30wmcNCZ13VIl6tJlihZa+80vKBc7HXwIn7h020dLvE+XVQdStqM5e"
                "xtT3FWmOHYoMuttZgZ4LFciOXZoRLPnEntVXKCxP7bdjyUhDM2znUSzlDIY1UhOUOwK3OyLqmwbB"
                "IhlKv+bd32T5xvtkGDGwnFuIOZhaVvjaGFtH626csLRv2D6UKd477cOtXBhG3eSCfnzZqv39Uu1b"
                "WqOA7pkdtD38vxe+3Hqa3um5+ctfEKdH49g6umHPa7xQKhZb7AlQOkXioJmfUUgzvhf83CRDI89M"
                "HNegfELUBAiBS11adh2KozkbtqXV62fKd+RQG3o8ElQdk8bzQqdaPzobCXBHKKpnWrNkYQ6ESqOW"
                "6BEeWhLuz/7hYIk1bj4y8bOJ9VMb6v9GWG7R38Vftg+rHjoN8lQE/v87u9bk6nEVuKGplCRAj/1v"
                "7BoaWXyJT0zu36kZzYktS9D0gwrct65vDEabDYlscjKYrlXHG836P9wgPHbG+/gPA882kf4wQ9fL"
                "M+Eljzkxe5qEkoUMlxCVg1Yltp3lVm4CPXbEGpFbulFzw3vipfzDUQ+I2KS8s3mdI3mcFu3nDkQP"
                "jliZf87R+CZVQNDBwr4cFuwm+M1mX3n+bEk7/ZvpYMFwZd0zTXilLeCJrZ7X80SU+AjKrC1y326t"
                "aC3ha1LCW3pK0nj2OgDHfKdnN9+obcAEIVh8NJFnCOF7W45hvpfO16EpmBCvCQPocCQ/p2d8d4eB"
                "p1Kb/jQ1gga1/QQztB3UtD3FZnwOkwapXFxFqj+1IqwEDr41dGQyk1Gyu/Uq8052Kq5WMLuYLuHX"
                "JolHC/yA5b4uSw2iwGQ2URmayr3oE0Piic6AN1RuLF4VhBBsmZ+6jFCLP6RnfBeRwdOmLjdjFh0Y"
                "Qzmp/7Hu+fOx95bA4MVZoG0bNJstUNmF/VXcBVug1iltWWqTG4tQlfvaAIdVg50UMA6laOckQ6h5"
                "rFOnM4ex86+TW9ce6VfrGSxCnLTFyxWOWpJ5JLll/toA5V6yv8fCgVRcg935wvTl2ujra5UedlFS"
                "4G6VCLKInBil59LwCAVjBFI5fkvth2XEt1GweDTl9maziDnMB0X7BCPE34utlGAa5odIeeAbzGgL"
                "SKcm3gbz8Np+sCKepxnQ4pQNvm5SQAPHtNDZQ6OmY46R4FY78VbKovMUjTBn5cOdRzlakmSoGmQc"
                "ynMzQb0AVa5BJTUNOKtSwqMYjO1WT1AUYas2c5qaEiDdwa85x/9V3JjVwy2Msgv109LoEO2UwoKS"
                "jrcAdtX2GFNt5ODXrODLVD1ReEs9nQ+FsSDtM14xS3TICGHp1M8eHSNnvkAd8PJBRmBaRto8dhyj"
                "95ozaz1Abhy/bh6oW4ZYq9Dk6DTaSCV1ijvi1DnHzdWFXbmwkxbOM52vDdKdTOm3sMn77MDkbr3B"
                "LIek02b9/If/mwEJ0dhtH44hhqgEpioB+gA4s/2lkQEMSN1DaK7Pij0LdYGnHH4r5e5hhp57OVNZ"
                "y3Vy/boB+RI4em2mVbhSnJuPqYOTd7sB7F9d4kuSt5tDvRYQtFVvKZV1SV3lo6QDp3OAzJ7lO8HG"
                "adNf1JHcuL9Dkz67miifMzkfk6FtLNCW7eGgpEW3dRLTswd45Ckn44GmXOGsUxwUMAQUxUk1x7o5"
                "w+U+X731lKsD2YBLFK5zfkF1rJJZ0tbhbKSVKehu0mzldYcSg3BASgPXPJcACDxbQnyqbCowWtdm"
                "6egCoukKTv2sYYeu9t4l3KGPjKHYtedhF+8w8KwBYlyUI2iiEoFJaHeO4nKOYtcz2gSfYd0/JWUI"
                "/+MjrxEv5MbsFYmQZ1M9mEN8UD6h1ik3fDV3aoYlAn7VEgDh1f8wE/Jwk+bluDpiOFgCKKbMUDqu"
                "ZDq7Tdw2NVdXVbc1EAEHQtv7CKumiHpmDuJL8A4rbuj0RfW/SjQLu2v9CR6E6pxxoC5NS0OagA0C"
                "SHfIvTQ9sSOeW8czfN3Smp0PWpQmpwmJpzOhUtOdSS+RdtCHG/Q274CDPy+V9sko5t8ZgZVltW4n"
                "1IUIjC4mS+8rrpgOTWM3CeIx7nxpxw6ryaCrnA6KCudH+o5jzN3vwXJwqLj6ancCw5iKZAzlm6dP"
                "leFqEJ2qeC6NWMhVKH2p9JyjT2tOPUAzofUFozHVPd81ZCO8/pwlLKJmG+MkUBIkvE6Gxja0Cv+w"
                "e82ZTV7ELdXR3y7FcTto3PD5jDQe+hGn8bylXK3hjBvFXodPS5flY852/GIoxZCwiE3/4o+Hq9sT"
                "WL0SFHtUa7pgo907rk082qJieFM3qWHdlvUP503VJhctKJ5d7/Kdrp97JhpUk45G7T92vTsucKVE"
                "Mn6t/rZr1RNnWumJJ/GhT7U7uqLiWPrCceuyfsR1afzoWVVS1qNIsLWf5b0K2QCf1Ki/KiR3bBCo"
                "9rdySFf0c2pDMqorge2smE/BkvBJ/WIm8U1aJe4qPO6mH/HTbJf/1yqnEaCnMI3nQsPwBAQSlelE"
                "BrUfw6emnhAKAEhYOomZ7/t1OOf4+kOna9fs/Br1qKvpiSDxwfYdkUxjbH+F5el5U+cwX4HUQy1l"
                "c6QNFtiB+8nujLMKq+lFpxGiliIfackC0e9yoyOdiQ/8UPuKRwkHS6PMIB9AcYH5DvqWCRG0tQLC"
                "4fhrnPEAwEAPuXHrpoViYg6yrDVU96K5jFzbURX7x2e4ap3jLQbcqBSRv5ftOXRObwCMMzdUo82J"
                "vbRRjctAKxyBLQn6Xe9/Aj7oNzcE3Phu6Fcr4Ux5YEj85MYb9RBE1ukta3Mee8XwkVv481+5EfAn"
                "KOIeznUbHZlzydD+9/zABzeJT72lgGpFfph2vU99KrWwfCioqCYLn61XKG68p04NE7FyxmWcJy61"
                "0g9fic/qpwnziLIxT40Sgn5vqcGIVnLhPdEfrMOuP9ut4bcRzPRKq2kxuNTVN/xkzpiFGlNUPIdD"
                "5j6xATexhn2R2V2f7UppX0tXl/tHcJ0v9hq7+9ivA60R5Ua69N/Cqbr5p+wlTFO2/bzOwfC1/pal"
                "8cOSDo4V97YVcCeXB8qeCTzR/O1j/baurABfiN6ME+4yDSbE4cemYEA7BY1q6diqHv/uJeb2tvM4"
                "exOXv0QqIZyw4PhbSpYHw5O6cZANBrxXrqlQRTtg2P58px5eW4GtGBiKF02lTbWzaktyEEzQBJsh"
                "19q3rZJudlx89X5gLHpym/gAM1tcIbh9a2+HXSeLXuKNYvBnJeas28hCjDDvaKW7eWG0hucL+xG2"
                "8Uzu8mEIQ96ELAL0M11+1C3c07xh88I3xmHd0hYxSGuoJXGbOvQPP3ZkQ6vgNyKgs5qJjZAT53Vc"
                "+xUgbOKZcfi3YgPODaU7qGd/KOyBmkXjzdDFcKLZsr6oY1QJw8vrAQzCeEyn1deXfcjj9INC8TGL"
                "oLp6td4SPL/EVNbSSglr1owfbd3Fi88+vW4bCNkbFL6AJx7FEyo+rEip3riqxKl2qBlFWQNsGST3"
                "ovTLJOybgZkzZyANV7wKLTebEqMH+SYJJ6nSVmUhRLOdochsG2ezxig8Asn5wsFSiyA8W6LhXODm"
                "KdGfgL3fa/bMuzebrnaiLNC6wRGgALvo4dSWkbm3yT0guPl+qupFDgKFBVGsImHNZARUc3OV4qIB"
                "nTNAJ+qGezN8+bJymwowWFnb4f2qYoBnjmUmjYdBRL2kwyDVwmOFPDEx12j4/V+vfVzP4bC76AeV"
                "4tOY0by4ccVuZ7zuUxwic87mGi7Cnp9jjZsJcHN8m/tFGbWTFTA+30GnrEnKf6OHhEHdCOxER7Dn"
                "5SjxqHPSHk8V9XXbMDsu2E1LMWGbxj10cf01YheMTIzZl5tj3RHd3SI/vmY7rHnqPaHwMpd1E464"
                "O5bqmmFSvxzBCEhjH5lowbo9Aaoz0dVsCQItpT6IztnDA81Kp6zM5FBndvOxQg3g4SwtPNE/QO4K"
                "BpIT6PqWOIMG16rll84g8qSRSLqpm7tRvTnSNwRcR9FcgpvbveJvoRw/hnrIUHA+nc6Gocy6jgnF"
                "22Y/akwaaf6fWjcizsvdEYZx3XGPK0tfU5TO4x30Qq0am55EXMP0EVT/68QybsC5CX7YTTxyXAfm"
                "Tm6Cu5rP3H0eGQI0aMibo253Ogj2+9LhOgpBAu1kUMDuRv/DuQq/8IKZzWLaViFiuVRfwZCdxquw"
                "4/bZaaWM3b2DDkLuiDbCeTrew6o1+9CaCaa7C6QGA4eq86UWu9Wx3klvBK0g9xtZAs6GLUr1uOvQ"
                "LDlJX3fLR3RpCpstVABItDmsPPotf+N7tYf3facZwWkVIlnmM2Sl2VLtdHMXIGEPfFUwDrETZiJ3"
                "dVGh05mUjF4CybNgdtY3Tkvw2BCw5QN1gR7YFZ9qaMzvPR/O/E9A/UEBuM7IkqZkTRewdfwrtyjd"
                "crO0nBx1L/qHWBvkb5Ti8lslQVld0RVAqbp5w48dLzYjehvDR2/ePCX32rJHUVp4+fPVjNtoFa07"
                "3j1uDRP4aSVcbzPpzzzgX+9UBa3hZ99EDUU8zooPBhPPqRCu0cLW1JcBNhFbopyafp8la04Q0Ldf"
                "bvP0tuvfl+4W18pUqLGmWW++zDtwuA1nj+l0e7q4VH/j6ocgTIsyrGNVFoJuzzf5FAoh3SR0Hb7h"
                "sFycbMC0p0fGLm+s4LqMoDpWY7Wuoobwl0t2dr5Tdli6t2D/uY0Ytn3QrdNKyjZ2Pm6hW7fjsZBe"
                "4I7wUMf76W4BFliww0xHbVVwPGnd+mXDwnvFtCsf3MLHIfl14SOypUBNobWyjl9I1ZTi4g31hIFX"
                "43JP2lNzcMn6iNG2ahFvlBvvYF+zJNI01XGWrTmou26pSQMNZamLkiArWxbOuPhrWyrFwQA4UHp7"
                "yMfA5aEwX1WKGtNZl/4wQK7gP3VXCWhZuLY4+Pq4QigeF04roXW+Bc3uTcxgYIhwb6nBoJyL5B6v"
                "3SFIMHQFgolv8NHqZ8wqkwvPN+nSN7A7AcIpFoserMH8qrdTJHMZfzCqQ1VrehO1FOINGhrly+Dj"
                "8GxnUsJvI18CdcrzW+v2qaZuN9lXDQN6LuvdcOOe+tFosuXbQOcqG2OtnDkqP3EpPjAJKvwLuPCd"
                "dQ3HOjXHmv8w8rmmvM/bZj2X4TWPDic8iKIYzZ8o/NaWoecoyIWs8Omxg1p1D4/eVYnDpNOJck06"
                "n/+3YF7EPvMc3dENVrSbmh7g9ayahflshCD/Zp1Pz3QC3e2qVkv4uZIa0OvbMnyj73gs579d1US1"
                "JiI81p56Atq0AS0pO3ZTq0scDRp+MK/vooRlR4b4hFrSnoTfiGvCeW3cie981pzPQMz3Jlw4EmsB"
                "YtjF44mbp2DjurLWpwJdW2tbhaWZGj6eQ5l6rDW5lSwkiZ929/XaajPoGdPV5vOsWnNy4+Gtk9xx"
                "q+RWFguF8HlNP4gUH1490jDvAN/uRUZXlwH5x6eY2x9kvP9VvKxNq3eTOE0iNJPe80k1znUn4vTc"
                "4qQHRUcwmYXlJY/jDMNNkkFJd7xuc2THXF8xj9Kym/VTCy+qv0RtNxdyiVuem/Up+OCWuvxPNgW3"
                "kXVEGPbRdKEb3YAZmBQbIa9gKM5tvmiC205aloI6sJumBI/B7j3qJTzMlS2sLUbCSsHp+i5r+Rqg"
                "eIW3rVnbC1PJqqwxLGvbpRa39tRfr5ZA4fKnmiU68WlMDV8G9xsx8LOeDA2mluEm6/GEBCHv/ZTo"
                "iEAidUejL0tAvtekX0kpiFBgCB54uxUgJUp6A/4U3jglCX6+Oa/K7jZPBVLaNddOOb7nuyRJa43p"
                "vwXS/z0nnt69NPXDq/prwyVKPV2jiv++iiw06yMR6NWVRKzsoXDm/8jl+BAS5qHld0I55lwFbG+i"
                "8JpmrvkTz8ph2qOyeqO4YqL4VcOq6xXqgBu17PfE+0oiIHExsZWfjCUeKSNGmgEZ1fFxndjCZEfc"
                "6X2EdWv2BrV13QXlpvg4SLeQnxRYScztTwQP8gjL274AHpZNj1Vd+ahp+MFo4qP0Gi1r81rCfFYg"
                "y7NjegV3IWbOObbCQb74IW2p6g1ydP3V11sLjRpLEkC9rmHa/h82IFhb9bpgsbTCvRf5Eo9bi7ZX"
                "I2TrS0nUHnWkNDhzVQrPc+S7CBhIurvadc3DF44GoWaP739me189+XfI+vJ61w8WHfJeTfXsh+rO"
                "vLLuWuibWgXXU8v6Yd1qnabBV3LC+b1SUhiA0tAxILiTazFDbtqXiB7l5+aX+id7zXFAUx3AoKJo"
                "y4qrEb7ZH/kcjz4OqG6XuMyB/PIrELm34FrCkS3xZNfpJtQGaLgHnvtX6racVxN5hgYsnJUiTMR0"
                "rr2d+h23W9XlnQKOypL9km6P9zZFtnICZz8SBQaH2kxywN/YV9S2CND+AeRkrmYA14JPM8urwTn8"
                "/wi+/M7GNFQHkj9UUVPCU00aNW/4YMfcaA2C3CeErVKf4aGuJN6NLeMcTD3yUE7D276OQ2/m/idH"
                "Wfwk2flR10YDwRfG/1zDLd1/t5QFBR80Ju/yrRcHa1aVMwoghQ635zya8aKAcwBHVsQULBFRL7H6"
                "rwyLO+UmRhVW79SchH+V0stDwHWEQAei5c6p6BhQpuEshTBwM1vBKI4IRrUzwJP9D1m7HvNGuI5A"
                "HRbAUnAV/ucZZIMO8dYAonXnNNKugcnoLWpFEFYenzvzbzp37yacOz4URoN5yDQPQD5TPv6VKPGj"
                "47WWapvMXhf3BPnf2nbpoaLoK3US2owLzq1OloM/UmNrDnoLt2qGH9H2OKpMd5XeLCFe6hR3fV4B"
                "6xg1GWlrSBN26Lzp4/BFbMvE7j1k+fJoOVaTIt/WQ7TbqNPTvBsomDXeqIOSegRLYgQ1qrjU0RK/"
                "OvjvOlzTyKOzswbnPD6gzUcahaGzULw09ZqtBlKHZ/tKPYIkZUVvSU1Z9nk0GVmut/D399wISKFY"
                "K9bdWVJHaJiDXc0ash4D7v9ElfiA+CLcDqPEZX04vKD1f6j0i7DozG2A9h80fozYq6VfI1gnVqPI"
                "1VOfqFMeGUmiI5sVMbpLGZfsnGzLsI7uSDx/U/l+M5czfxeAKXoow7sMSa19SVizvjucYPxCnnCi"
                "DB6MexFw1wNngh84Ex9i3sCPqW6VY7N73Pqk7LB6JBg88zGHKka1vcOOU6iJCrZ91zEPqzHDefE/"
                "Mjo+pWlAdFibxyc130wQohY+BFl+Ykx8OqTQ8rM7y+sYVTBIs6AvJTKGdXsyOqbA/r3LBlBR/CEn"
                "Rjvis2Qu15puB3yXTCp7W0DutHq/B3BqznSTDh2LbF2HqYaxA0wyRieBm2cyQApmSfDQ3PDpcBvw"
                "oUM/0sb9/Nr18Y76zjnEyNMJkvrNdwyuCTOEdeb+vOq7C+o23PLUFy140VAQWK3XTXB26VNGx8N7"
                "0s4Z2sjpJs06hUORpeXfvL7U8FU9ZXR8+vOrL1PuoAIBvqQHCuuw/izLuYGEPlQQrT04VIMF3BF1"
                "2WG6OIwPlrzGeztc4uPupfemZyZCjBvuptWfCQ//uJwAmnRSlB5Q8DTyrJ8aT71PBIp/DlF3zb2T"
                "RztsfYoOHOAAfS83f5cI/udunt7gNU2e5zuL5WuEWmGtv2BbcmDtYfno0HC6K+CBIKTkCHwCHgsD"
                "L4d7rrtWMkQWpxSXJ6+Jj2Yp8EotHkaio1ExppjlLbPavayzcHtlQyoFByd6vSUbiKKbiEk8/a0U"
                "SrNAzcYLqjgvROtw22eE/LR5KCNSOOW2gJntGh7JsP5jUA88qSJcRlIkI4Jo/zlCQv4hNrdUBbLd"
                "QuKglJ5vxK4LzjqQXS6O4TwxsPnaOqI1KePV157gfeFRFMq32jlPGsAzypEXSpnvFoXVuX/NhSkK"
                "aiBquQ1v6lp4kitVehnf390t+x0Xg6DN69tUs75Tz0ktaW0lZqxlR5uQE5qGUhY1FfqsWXMR26hk"
                "C7lGyZMitPlc16rnBJHa8knQSJtYbjCmagwPMbMedARxllR6PjK/wa0dJ9Ke3lVnXIlZWytB7izI"
                "+QRASC+WG4uoOyFgkwWvrZDYLFUSAoo1tjGDfePLB20EA4S1Zvi7ezZswtUy6/bhJXw2embqaKSE"
                "l/56/xj11S+0voMBoE1oumNZxwTnjKvzAcL6tiXhVb7lvopgocno7uce9vnK+rjDbb1VZ+Prpesu"
                "3mSMmnrgAGnlzY3TOoE6xW/w68lbqaGza7V6OY2AtF9nS9+PdEhbS3UQRLEfaHzVG3l8CR95n7R8"
                "IpQRvgEnbCi8eniTQPXZg3pYGmXt9JYpjq6y6k6VRpqkqZJIgYDwJPjlIO63GLn1ELRUoJ5idSho"
                "Em6MJn9gabitab/dPjBZL5gNcA9btPX3A2R4NHsp3aOkr4YdVxuIICZPvlcc74gVkEs71Yq02/UR"
                "NPWuF5u2mKFaaPPVfRgWtOQx6monN6EVtdF/vCVbDgV3G/gKPccywAgDBVhJUSjY5Yn08JHwNpzl"
                "3/cXtdCvqlnd16Dweqi+ox91p4g27rfqzlWCgysO+PBLE8MkhkyGnebT9kC5ejZS4NIKZTsg9iKO"
                "3ELSJtEgGNj0m4/wVnJ+EaaPhD3aDqlTPyMfzupRR8FrXOj5EvpOy0XwixskX3fY8EGQ2TIWCuUM"
                "vfGG6ib08PasN8hGYOxhCc/lCHqERqo8aniQ1YfnRu8at5lr1a/rLDlzqmBQzciTqUTpTeAqGBmn"
                "BuNIoZV1idO9jgOikfuksedzNVd5yMG6hcs7fcaatcJOcFIVtHhCI26VsFrOFkKTo1wGVFw2sHbh"
                "blZ+Ta+o80C5fYKNf9Aaxz9GHrvyoMJOUjqPlH813vt+cWKzlzLve0PIM3D0Yw/uDcIf43MfpEzd"
                "Rz11m3lZUV/t+7wXlDyKeKNo7r2kQ3hkXTajIjPHl9+z6sq6fYLa8vtIB8keao8R8Dq4j/DIYmmW"
                "V4FvfZPn2z6s1RRlXV+/hJ2QBum0Wl0AuuqdVeiuweZCtQ7rS3i9xjw7uFXH9tl3NazJzpWifzaA"
                "ZNz33CfLinfem8AxdR1Nt6nGROdWkppvXxVKtjbB1cDD8dqGU59HuESl5ZOZK4JjeR4iMiKRdOgv"
                "18F1eHkiGR9mbYomCLd8i3YBX5AeAMRffYYWRDhnFSkIWXDGcKednK7auPE1y1EQiST5rdp7gUbI"
                "d9A3vOy52hx4hnNQes4pXAnjBfikt/LXNSI7lU9BfykUNtb4tW+wYxUE7A00QO82dLPNr2A7LpKw"
                "B7s2vf2BWybQm4ZoQjCqN72ow2XYSStpjD9uAvImYm3Xjd5MhtdGOP16ScICIMlvzb7qLQ0Hndo1"
                "TGWJn7/+B8/hA17FQPzc0vo6TgZOV8VX+vVvHE6G9Jb011FbAgKU5Cx52mNE4zLBh/BelhKXyX/V"
                "p45yR9QgpYzUwKp/jYPQSudsKoI5TiJ+F8CV8thRhevguWqzd5aVd93N9p8mNwZWWA1ekcVsYFoP"
                "u+nB/uGDXZHTzTyHsOwMgzYcb4l7aSTUQa5OF0w45rqepBi6Us0Hq6/wV89UEhm4rDvZStVsvHtC"
                "VsJweDvvF5G4ZyvIJyYG6Sjl7WgLtfd4gRks4iZIYNT4GZ6Kwzr66ww6UxcZNRMMqX9qB1fDwwFF"
                "ZUBoleD+WMKHONobwR6gMZOngdPO2RY46pQWFqOsvQe8MWp1Iw5lwlUv5lULofXi2YmDM61r2/za"
                "ja3YCMtuc9WdKkoVYK/xEd7+gdg4CnD7/UFSNbygPcInefB4+CiEhKaUt1ZFaYIGA2iteG3xcD+O"
                "8X84R7hSR9Ez/NymXMNaw4+d7xMDDEUh/yhL7v3urrfNqOEqNQzPdb3Ln1QCeVjqptxt4F2ZcPMf"
                "BpvMkhS/mTe2ZeCtPWkn0z+KEiT4qo4oPNVZ//JUwS2sjgaqSwqG2IrIXw+g9PB7W+YrvSklnZ0O"
                "ohYajHb0qiIUWQ1rUr5EbAWZD2Dx6ecN5g6ZGqSEbC+Z/EKIvfpYnBvjdiYn4IHm9X8VR8HcR6a8"
                "R9lVlMHLGduKptqX0E1FfPUw4bOf/Ze/+qdAj8+O6hufNr+8qjLdcyjPkZZsGAOYsdV5O/HBA5/V"
                "z6dqGHRYeaaoBmZPbmXd8lW1brQz2+oiHUuFRddLSkndYbDNmwItqO2fiIpi6HoI4RJZabd/t3Nk"
                "GJEutY5in7oPmN2Gm27VjyTAH4WnbVQXlxD7vAOM8EYn+EFWyxk7dmQhTxzTvLsYt7xW2wVWRCIs"
                "TK/JkOKcCvbMMLWkRhvfdCbQVFx27r3nSI2nB6BuAnChnOdyFg/dVqhNQt6RLMmmGVYwl49ip0Cf"
                "iVmShIpp9bTmFV4k1TO5FEIlXKcDjL1T1q2RBurF6YncvI1TgMTdvpqaxo3Qc683BBy6dwTVz/s2"
                "We53NIwPfYy3ZK0EeQM6lz7GdnXyEEtBZus4JlG9/J4v/d2MFrMfZ8JorQcivBn6aiJhPwvXzwjm"
                "99TWEqOuNIcCjCvdw3pQj7NoS9JKBWBLmzsDfYe8serJSR1gwk9NUsHbniKy06u0sPEIFFYDztXP"
                "x9/LR3rdN0/XmEeg+x4YGcrqU+f2IjmUWT98WPBsR6YtURJPAY+vvyflatcD9aTStQNZXJeNgJ6r"
                "uAqvafxuPPfDkR/FlDjaPDYFg1VeVNfXlBbe1swEdyOUjN3nXL8B3Chm+69B8DU8hJWDB+ytFw/v"
                "tqmPZ1TYj53jyGB6LckW2S5+QM590+Gu6tK1AEraNEnsWbi+R1ThvGvkaSzKG7BTtGlupM5Cjptt"
                "z9k9NL/16pZ7ax6dO4UuwC3hK62UosG2TYLzK89GiQ1kHPMHDBSUXvndpceuUfjhOuHo+pnwY2cF"
                "KZWte2j//UdkxvMAWaFAu0+240vdInXQuMyl/V7zlVt323pVny3pQB6JVNItxXRyDT9yvNPddcNQ"
                "UNBpX8vu66xfi4JhZ7c/pWU8/uW0h2DdD6drmxN45Xo6NZWPhx+6EmI3/YZgPuNqGs0fQK6jqkC/"
                "zGN6r9hKjr9lDSMj1NDEuXDigwJkcjiXWs2njhbIHTzSwrwr7UrpSnKmrv4W8yzccsR8V/qbsMNR"
                "S9ATmtEIFLGtZ1HK5LEBsmzuQjFV50IYrYLNFW6QxukaRyNtEEGAmqTfuXmixQqpKepZVzJ8yN4O"
                "6dV3voq/kUelX5R8BYpU/2Hu8Bx83wn2aS4la1sAJZrBOFSRzOE15YEIRVemFzu0R8p4pqQnn0XU"
                "h50181arjB1blydbKeAA0xOUKCPg9b2tTG6mPtpFm+h+G4P27UMy1V3tHAFUHiCzfyUUhEAUp+Lo"
                "Z1pdWaBjgNKPLXynDOVb6bVwDBx988QgA1SPVQ0JOa+J3hE9DCmkOvpU3YSLdXIqYHzfq9H7zXHn"
                "FAxXYs3Nc1Egh/RrCgvm/B3q9pyTHWGlvEX8k2oASciF6STvYFZzO9k6xj1M8SNaxRJTXVfOzqGe"
                "1GLYtQniSHf6hA5QUYSrxI80Fzf8/SPJmVGCS3Eecd9MZZhE9W4YAlhU98LzfSNpDJpVCHI/Ak8A"
                "8Ei7FtZb6fOOwVMl2sFww0n+pdv1NNcZzfWnTIwfuVjo6co2YVR2ggFl3cy11YronPRc/2JkNYIN"
                "n17szaFxdIw1LJugDIkTb2gLnBRS8/5LLebVNO18mU+Eh+9X0u29snlnxl4EOATae6iT+Y1wpwUV"
                "3q+bQ4C4BEG2RRbZe77Xk/w5vM209yGn6Qfs5kAKZFBgMnbO+Xe1nTBZi1ObzGF8AcexQZqEHcrj"
                "PQvSLMEWMmQcyWGP7GGLPvuyQPF7yZmjm+phFFkeiqqAbTpQP4Vsnc7rvRTRY8ThgSV3k2BrEeMJ"
                "hMSqLuUv3BlwcEr1zLbrbmd8lzqyvaoRPsYz/cnN4Rer/upW/Zs5xj4esw/12q4znFDyLqa4/nOg"
                "jkAFnZZjkKFSJ+bV1YS75Nf8i3+yttEQF09Y00YOnc6ypCVtQsOqWYf+ut2bms9bjIOIfkfvAlVN"
                "HX1bF0naN+sbw4UynYR5leWws3Q3hhZWfdcj3YOx5RaGCuLYR8GKGV/1Q1lhwZHdWuIxLWU3d2oT"
                "BQb3MGXS6hQ21vx1GNpu/7adNaxqa6ezXrtA1NshvKREw1QdZ3dkRLsmSB/QR1x1wLmVHnIvnncS"
                "GptNaVKWtfFPuxqjDBW8nPP+0czhR12HfGX3HLnuDmjYdZSjx12AxHrCBk/7bZh++oWuNlie9KKI"
                "dlU+T6g+e9pS3G+6beOhZmhAg9GVzBD92zv/ymnUPw3tVfO2cyMXuh2rWgSEv1qSkVTi4F91avm0"
                "GgnsdZ3MtxHeTH+dACiHC63xdtNkd2xoBXLBFv7gkdUAyObaVs8gUKkcKB1d+6Jewp8+/5B83Tb5"
                "knBrLFPfDBymdv4H9lF/Crf4VIWiRx6t7uFn9SRhsPvaIez3UbLPQeFwREd7Ltm0etN4XMoeVU/R"
                "83xHzZiga+cF+t4qXon7/WSDTNZYpXOCjCynFfbfVycre1thRKBXx1cYWPbHSIvvaD3/4wC2nDlU"
                "Td2nMFlYjpP5M1Y7YHzmvp/XvdEbEgWRVErhWBqS+cMNcADoC0QcxFDYQrFNgMyt8l61JweL1/9+"
                "gL7uGqrrNoaRgXI+KjDRe9WRQhlBoxFxv4qqIyD4iqHTLRLe+8w2oOCo9HK7tUHNSt2a7lVCJT7W"
                "Hw4Af6rAGiw5FEg4xEWrhMZ2ppHw/4jKdv0yFHO4cIM0CKCaS+v5oGaaSwTP27KlXwo8bO9GEK/P"
                "mi3zrsyn1V4XVTesUy6biYrMYrEv5TGER/AHCwdnw5bN5oXEBPZIrR/FX5/8hyiNhvHqdL3jdQJ2"
                "OG3tfL4wDZvy3oWrQ4NdTLIVqeu/7Vhq9x8dm9Y++7Me9V8ck8c/dn0K5Pntpd/C1wx2un2ONJHZ"
                "PBEgw/bEY+370OAWYyqtRuG3zlfyHIgplV0pfp30cByoY2AGGEDxmfY9Nlt1vHtHnNW1B1J3PVKr"
                "ureFTnyVlGeR1aSR/tF2NkJztV0LG3XVpIpUpQdIjnMKoYJN1u13pWWN698Id99qyYP1anRRnrgg"
                "6jr64DBG7mDbjkSmr9/N8MwCElQNsKGXmgrCDpD1rpqqKzyrcWYOVjEFvX7guiE9dla/TeqDiKP/"
                "cG346AUCLha757W24tAxwVDia45Q735mP/zbhWJTstcmOgbg4daV3VLN+NA/+hrvM1Wbu9onj+O5"
                "+Vnl1eCML/wPZV9xJ3IoxxEgX9DZLvg1nmVX2lQJ0Ott2nNVUcbVYJz8K5gqjR9uDh/m9AOS3+rE"
                "RG0BuO1MkKEFWj9r1lRwOkKDGzsvUe24ra3ohFjCEGw7nqgPP2B73BOVdxF1dU4+tOFupiKnMBmP"
                "Tg7fT2XCbLY099QzoZ5N1lVkRdbhr7Mkv7e0znXCgPoOqCEHiHS4im75XlOysjXya46PpSLBO1xN"
                "degrQLij9CQfUdyTsk23NFjqxeBSuKEMfjpA7ngiPnwOf4HnhvS1N2lba/MnVZhMYeE/zJc8AIY8"
                "SEkbUnJTLRCUTyk5ykonh4kz4m8/bXeBYrfXPJPL8ZR38Vz2to3AkDh+oDkaoNL2tj0+7nXr65b1"
                "K6S4W5UJaWFfClqpBMHFqO2d6mutiTjZ9/bqEfdLIR3k0CjhN2Yymoz20kEgb/cIC0GOSjBVBccB"
                "nkblfAFp0FuDiNhjr7Y3gaBDmzO8qfzoVhw2cpbW2HWEMqnoS8Iwa9SUXZeioQggG3Sbq6Hyrc1S"
                "+GoN5/QPJsSnSSiYU9v8u3pMrpizi7L9zylQZz4aEtxs4a0R0U7Yca6rmlaELuyrlbMrE7ficH7i"
                "/erYkBS6XuGhPY72e67tt54HHE0nVF3fAjOC/wzVbOOY4I4HUsSDggKPk4fPx2SXUm1qoG37Go3D"
                "kn/wbAXZvVZvTehmnSgk27RFP4X/eHB9+BBrDdYzg1xiA4Na/LyqEHBTeLQJS3F9OaCpOTPdEm9s"
                "DCOaICBf9p3eS0pmC1Tnw2BTqXEEdC6kx9dV+IXgwNF6hg6jRGxDEqpbJIkTs6vHz4ZcotF+J5J/"
                "A35QTANEXSbfgtGiQR7lsMhHe3HwEuSe1eIhvqQBEDZrKWb3XkOW92greZfcBmo+I9GNCboSF6On"
                "zhkuVMoIbBuYqGVu60NCtvVAS9lDQsOgmuT6j5PryLIFmx2RWrADHKHRG5TCJNDkD+RYys5Owiun"
                "KWZ+WI4mZRAlU8cn0Efvvywgtu0cJSKd459XRZz77G1CLD4Sc8f/61E7MMfQZYQk20GSLPxdCktr"
                "DyOqV5aW3U5abIUn2/9g14zUGHHe1n/g7pESa1WeEPYrjWSY83X0QcHqnn3XL4OYilRMxdeGruF9"
                "zZzdjTbmVuY05wd0dkok6eE5v2awuxkPBIlna0XkmzYnFCuKahV8h4N314J1r/lEjngqgcxkoiPq"
                "zAcy7I7wvVp8lrmg3MvWlJDAKpUFOAZyP51hDc8kHVYBtON+PLj9aVaM0SiVE6xi1eY2sBUOK1Py"
                "ujbSKiGKzE5W7TCgKFHFPut5cOibg7OYenNSKM87oQm6AOTdUhjMDZbUl9vkDk0rt1QWHCxST8er"
                "PAy769ka4lO8JLTXzd3FFZcEbcKM8ljJHuEZjOQwBd00hh1LcVgElpZpBbGE1LPBM+/UZGULonOd"
                "22VlJp8YSIpN1qs1BCxSkPOHgkU/LJwGrDWwupmE1l1KshSGiMbB5Ov3iV0IXRE5gffbvWTNVVbs"
                "AQvsXi7aDOE2bGaqqgP+s+jf7L/A7Nrgnw39ER/PhikHFfaQXBIuGp/WfJjWqxPdSE+selUaARIQ"
                "/hgx8e/dhWEaLEdM+ApnpKbdf/2HLzV+d4b4IQGrEpzVhg3urGof9v+aK3RD0t+iKxRYA8S7fPBp"
                "A1bUL1ZMavJseFkjb14cR1O2+Zv99Ks2RO/Vww+d+eg/lxSA0GaDf+hfWa+c9mVmpve6KyuHgQao"
                "zDW2CxpcscRsl8b1NEKr3XPxMm3P1l0Po5UGaEMMxVqP30GvSdmSa+frQPGuvxzfmf5vNBUitO49"
                "VRg2TJBkoL/ST1WQtUFWuJdgsz0eMjGeXODMcAf9JWBBVedJhfpb/QhmMKAdP1IxPgjB+n6mpfrl"
                "YixUjP+BtI5DEh79g1b3X/wSdUohD35de2wlJqyjscKCPRkoq5ULNLXDzTL0qAJBQR1F/0Ua+0hp"
                "DgxOBmH/hoPGRm71l/az9fv8pQT4VmczPNodXLcycmx/vaYOvGHZVDVI7mRBy/3gtG4tsMjXEmCG"
                "Vz9K3g7eiR4070faQFJR+nT9msGAeYzsnGq4405dzshSW7QGMqXBF0N6+LktbYmHK+9OsFHxCiyH"
                "9JbV1IbQaw3Kn4AwXfLRoo7jnORnmMVV2IYfyymnCp+reqL4MsKt9TKimShLRbthTcklF8p2Vp9u"
                "E6R+4xPoivVZ1+M5B9XoyYpV96s1r3X4JOz6DBCO3sxo7MvGIPe6401au7nN4slVOrLw0e9AIRSA"
                "2zFzfsTq2gg42D0Fxqa5dnUG1S8grrrS2tKKrwiflSmnBzghQ0NFWwiDGdksjNutgPt22keZKUjD"
                "iiPlMes7+Qc2Eq1uJxV8AGTVy/WpHh7ymC2rAdXat3s+d99jVfSaTbnOS/Nbzw096e2135T47bOl"
                "gVVWA1VYcK92hP9jcjr7DynC1Nt5RWD5Lws+r62FVyRZ/TM459XTBYY3Em5YS8God8yeGvrvGAju"
                "7vmiQ3+MGmuFi8rhjY75BzkHgn6KA6DKkkdDASXPKhJ208xl1Gsx4TFKPPbUH/ZJTW9/+RotACF5"
                "RoUSSWHYdsfW9YpN0NxX4V51lYymGJ4vvPDdKygosJoVHQCXINMfP5gU3zW6boXo8jrFKoEtsBb5"
                "mv0aerOVsPB3+o24C7dB9vahE8jMZ2MuynpwA5OnshPeuydcd5iM1XkoeWPxOx+1+3slgTLZmPqY"
                "HhbzdSqxEl+S1KmqGswdY9wz6Nru4vowFdSyHMHzWD3LYd+56/5MTaE5HUrXTvfqRsJTHUnDRrz4"
                "4ll6Cue4UnOazcdYAUtbT9nR38w4YPHc/B3RLfa/3pfBJoeOOdbKuzs1rMtHTog31TWlS5Q/uZed"
                "pSRn6Yb7Ir8Bx/C1OGCfOsUsMOmG5v4Hv6gPaehQAgA="
            ),
            "agent-endpoint-pricing-conversion-weekly-drop-02.json": (
                "H4sIAAAAAAACA8y927Jkt3Ul+u6vcPi5nYF5BdA/ch7Og4JNVds8LZEKknJT0dH/fnJTRMqWEgMj"
                "sVau2m92FUntmoUFzDnmuPy///TP/+ef/vmf/+W73//Lf/9n+W8f/+f//vLlf93/n3/Rovmv/0/Y"
                "v/z6qz9+890fPn71lx//9Ie//sq33/z85d9++PEvH7/6+y8/fvcf3/z83X98+emvv/nzd19+/PiN"
                "P/345Y/f/fmPf/3FP/343bdffvfnnz7+t8rNavz6q3/84fdf/vDl97/79ps//OGnj5+i+l//+z98"
                "/x9ffvzpux++/92P9/+pX/+dor39+ps/ffn55z98+eOX73/+3U9//vbbLz/99Ld/qEfYX//LX37/"
                "3Tff/+4P99/4/tu//O6PH//13/79H7/86cs3P//uT9/85cuPv/vp37/58a//qvdm/+WH+vHLf3z5"
                "/s/jh5Zbi99+6p/+8v3P//7l5+++vf/yzz/++cs//fP//W//uZZK1PJPP/zhL//2w/f/WM7v/+fP"
                "/7WMP/38zfe//+bH3z+rY7GnZWw5raJ6xrqKtbZpFUMNlVG1NFDGckuVTpXRjpTxpy/f/vnH737+"
                "ywu1lKe1tN9+2mfFjCZEMcP7tJjWKyxm9A7PZK1iVDH9SDH/970WX36mv259/nFXmX/bjfi0s+i0"
                "jtoC1THK4tv2Pi6XRR3jwD35P7/71x+/++l/vXIkJ6X87Yd9VkrXFOYDn1+TFgWeyawCP/CQ3z6l"
                "VS3zyJmcPjvf/vDHP/3w03f3P+mTivrzZycTPDtMPZuAego+m26Jv/FSkqpnJer50w9/+Ob7b/6x"
                "nD9++enLNz9+++8v1PL50fQyP5vFnHnCZVpKN0GlNKsVlDJvNcjrsh0o5bf//s133//r77/5+ZvD"
                "j49YmRbTajrxoZf5wdTfHqbZhz4ep9mH7tW5S7NfXs3nZ1OL2fwxL16JD93mnZFWeDqlJvzQ4yYu"
                "XIcp5fx2HRb073q6x5M+P54a1o71RprweN7vAofHUywqV01m+Pkf3/z05b3Dj3cDV6cX5hn67Qg/"
                "fYYctpouDZWz2k2kc++6HBqAnr9E8HQ+r+dvLeHTbz1TmW99fjbD4UOkifpNvVn+9h9Y1tIubTif"
                "z5M9QbvJtO4V3JrSV6+QwvbooyRcKf3AM7QxT+rTWobM70wPZ570+bH0Cmtp2dCL7vc3sJNXZhy4"
                "Mn955SXP5y/5b9/v08bIO3FVpszbTGvwqswseCr3kuQ7nttl/O739z/XPxzI16dyiXkl7+Mn0RJ5"
                "zq9JhaNkigo+j9LI81jPxjfgqZy84Dp/cVSZ0SdBc/lbmWfXpFfFzXrhenVhRp9v74X55vsf/rGS"
                "3/zb/Q/2r//fD//jleby+VBewRc+UF78fI++4Ek1W8NvTuCRvIxBYlnNI6PPGVCwgp5SuzrTBc2/"
                "bxc48ahYg21QCSMh9SMDzy/HH+3mYG4U5rn5rdTP50b83MTfXTf/tYpxS1Pu21a59Jb0SQM0P5CP"
                "Vg72PzK/JbMY7sttcUkK10uqvgHSAI/3c3hIO7gjJZk7UufNpAh8cVwhbtnvr6SSH7cdKOYWrD55"
                "vcGmx4wBhxy83wJbIZPFhsKShC710KrntLNpCBsSpkOvpuDhwUtIM9RY1ltrnZu/NY4tKY6/PQLe"
                "HrNG4Bi1B0CFAqNC3vD0zYJCmoc+8l8OLya6zrHfIkZclipg0vntKp5hvykNv+GR3KSjR7Y8z4fG"
                "ncWEyPzp0YFwLlZmc+hXMPSrA6qf9ZXRf7s7ltU8NO3sYek5mcTd0WvOvT8OoCE48lgJdEDb/QUk"
                "B0jtZ37oG7ivqQBsKI4tc7XC+1I08Hfuj0ZixX4pZ/fq8M6cHsr5mSzlN7QRPz6xvZK4v+IY07gX"
                "heuJ7A0bno2nvDaA/ZrYsWG8FfiF328QgcvxlEoSs3S7mjvtpc4+c0XLRwrZmDeYEvgF0g7b9Y8j"
                "wF2XZtvF3OBsPB/JO+iMKDC9KXjLG8SI0gXvd+7dK/mR+8VL8QnLwAMsHs0ZhCPm7/iA1GZfeQ/U"
                "GtktopFf+cHJ5+lYvnE4f+uLnx/OoJbicy5rwVQ3FYFnU1onz+aR6WcLVJ9sKAChSIsxzVEBe7OC"
                "33PRDtv2+6VKNkf11KkcvD4T4oskQDEZUnDtAA/umOWWCqtYRbnhx9rJ28cdCpE4OJEtmbcHgG74"
                "QJa2aDBNSIabXU5xm3BewAj5uKvguQQLSIhw5IO3Obkrwxt3LL1ctjN7Dm7cW5J5my7BUDQaovy3"
                "RWeJL8lkyQUu5+3MNvA2kQB4W2XIgQpwS9EFnJ7wy+7VuTbIj2x6Xh7DZ6MOkkXFQQjYNfBzAz9s"
                "u/VOkjTc3gK2bbzeBVyThSknIA8tWNX39hvvxK0bh6j7oUXPVlM54b2A+dGMYqmjN9ww4uaGsWBt"
                "JD/Q42KQaMZS1wRkA4Zu2Wx+PBMSV7NiXOPjmSc/9ryYBDyrpgE0uJgwzxA4nIobzF58QSQqZDnr"
                "pQLdmYRv3quXqpROqoGdLmyMqmH5xE2tcc26t5Of9K11TziALwujK7X5m55twU9vmAjTSpKPUL9W"
                "dJYbNNYiztANRMGiAlJhUg3PPlYK121GOdIi/cPwg1QoMq3knAZTgtn4VKTThd94WsW6iZbO3Zch"
                "h7aQW8/57EMHz7lQACboNr0EXqE5FknZQ6a1KqhexMCc9exIh2+NKWMBm0hMZHVVXMYoyvGJYl/P"
                "c9rL46glYqgbFZJZMaQuxSBrsCm5OAs/clW+XMznG91soFWnhPgxf8QHJWg2+YRiIX5WIQ9lvGE7"
                "8TJjMJESJZiLMoE0ShZjeQ94LOvoXJe1zCtB9Xk7BPYTPQlYPTt4dBSCb1o1VhsK8hXfn3pOO5Zi"
                "CjYU6cacSzD1LOx0Ciql2a2mc7B6tO1abkzj9jrwpgz5P1sCpkHHBJiC/Qx6JFnK61Q9k88bcV80"
                "mCc855+3FDzumCRGNczJ7zvLpW+4TIjB823P8MlZ1BLwBTsG18vCTMeVBNdTrrbLyslmfN4SWerB"
                "cUcWflmDDz//xMm1T+rpuMbGd95LHltUZIK9T0/cXjokZtn9piHpl2nvkKTgdn1S0ASoW2VIgxVY"
                "bLgVzM2Cq5/8GDO5Byj9c4DrmWAoDyFWFY6MyDoW8xW4442bDibespz7rm7nKSo66Ngz/ZBdyYKD"
                "+XDKmcMbhTyY+9PP8ydox0QUuOOVoKQpAR4gDKx379DR4N7Pk3dmvZjNOlWlzD9x650yNZijRYZV"
                "KSmLcpoH+Z63U4H1raG8gdZIHy0zdnOb84oyMYTZBa7P7lN5I00Nsp/O/9+ZJTvQRTam0UQsrQX/"
                "f1FN/TB74w5m3Xc2OK9pT0NuOsw46WAEUkx46xJ4ReGkmK/uq3xeJmrNHGDAbVmKU0ytDjR8GCta"
                "AcJ1oCfLSurJDdEOf9DBMz6Y5ItSzi/LvkAwO65kf+g4VpW0zyMwBTZuwmHCiWzcsD+R4GnyJl64"
                "ZUX1dxgUbW3KwbVZmnWGWgSmH6xNca8JW6OSpKV1jSsVaLPDOdxEnn/ulJcJEE1h2oFUaSu7RrKW"
                "ebUOYFZPa0geyVjdVmjshm0jFDrkxa0rSWKv9bowhYloFyJGzPyjgCwcdWGQt+iNWifbzPYOsvCG"
                "bNcBHUa1MrasBcyTi17TpOIhKB8P4aqg/drElKkMGlybwUjKHWyCbPGoD2nuFDciu6RWDlCvXxea"
                "zgQrBaUAdOZkzvuj6tj/KSreqXkIx8hscq1BzIyv1ZB1ffNjwj7DVuuatuBrGQkNNz15a/46/6AZ"
                "soUhvnADcgDFJm8air0Hzckusx0ahF6v5YSLWSvQ7VJdEWiKMInQKiQRSruJJRlP4ZfyYma1nGMd"
                "IkzMFLKNGGyQeaJPhYSt7uQHHscG9BPMrAX4BnOpFI6469h4ENv+f8yoXBnzSBlP26INGt+EbJ3H"
                "/A0EQ+za3KBSspQkL8vLlz+TmbwCvyJKKIlwYezVqi1wR9QbaZnX2tlWWhtzT20N+Kwz/dBD//QM"
                "zxS8loQ+zCK3NsayZS37RTIAedXfwDlTcNALycJBq7aCReVGHsheruVbT4dHCGAyw2NVYBixkKb0"
                "ihHhCHKF1uW6FIUZ6cASmmgJ8fIE0ugHzi5tDbbpcdNauQ+86/lPz04knzaUBEslnwUYxjF8uejU"
                "b56knq/vu7ud4WQiIAnWOuMHk+ABT8y31vDFOlJIvnX3qw3CJwSOCiZx5kw2ATuKih2Ei+XCu550"
                "Yu5xsYPwVKNSUTQFpVFBeSl1YRCDY4r51ydP3VDsJPjMXx7hknW774oq7mXCET7FnMM0er2SCDOB"
                "NMAjrtyr03anR6uy8Gcd9I5lJdv5UNtOEqwhPJ2JnkmAp9uCwTEkMrNzmY9d06qa/WofzOmKHBiL"
                "lkIRW60Cxtsi7qMsvDAruSOXUk7VQG+tekCzrsIcTYADD+bSbKlbFqHukuRSdwRtnyRE23Emc+S6"
                "wVjWCxDlYxOTWIT5qJNU66FKvHA5PonzQf1lYaoJhPm14ZmnZMdxPnRkabED29xT8HTwilfGWgfK"
                "pnCmYTVfaCnE2ZBn//odEbJ2S+YDR6iGYB15SUxZ599wKW/wdtvhBzvQ5ZdC9ZegwcRmZIqtweVm"
                "6uyFmWfrdl83cUSrnoc0bLHK1V1ilgeO6/KbWWfboXp2MTfwNgc0Io6VBZLcDRdTS8csN+/KNkTt"
                "aotRnWS5g22PCXU4kVMeRtYrDKERvTU6v7Qc2fe8DrzNrk3AGTTqUwdEA2w7qJ5tYZVHStAGv+xM"
                "Tfnr16YCsoE9Fli4luhkQrSoScfxSN1Ik3CRqyN9ZtIpZHeQlN0BYBRlW1ycC/96EhIeaW6XyCMn"
                "jSZQ87lQ/o0BPIR1MfvkYhVZyZ5d7FJHk8meAnjlaWOUPg0QijSxb4TAuGKR/0TEWVbTryUNvpwL"
                "K416y4GjieFYBbeAMGYkfTIvNnmbUIpAbqQ4tUMDG8nWFwQtiLzlR/A7e2Hm6Rro1xmYgrQUnEQS"
                "uA9i33U3wQB7i0r2mFIvt4eZtJmAo3Ufjqk+c344K+6NAnsX1VuNZAt6OuFtQ5+vILRCreZR4RQe"
                "gSLwg27J9pn9DdfmBtKugaD2Zscs3xQTYqxXbHegrLJctHwG8/UEPoTOnE0H3abgD12HaGNqZJ/s"
                "EKTyhsO58a17RwM653ENvDhwipeVopB2PXqodTnPDzbdob6hzF3XdgyLG6/tlIWwjKdhQWI95Pp2"
                "ItGoBZiGmFc9zICLHlwH5UPFNttStsbW8+x10MbZHN6MT8+mMWI0sFkbksHpdy6OM3ddnVxRapzv"
                "lvm6sq8XMFhSmRUKdD+4Q+oOMY/7rclG04jmMYbMmR4nCi5PFYZ0VAPV1LBlZsVRaWLsIkPr6STN"
                "nX3lWLxM9pVyUK1vsnjYcbRX449oO72cr4/rBlhHD38cWEwFXZInzuf0hWBSq7APUb9YnTYL2gb8"
                "4UpFxwKHE8Fns6jgd126kW+RlUPs9l9O6JCAkjcKRTxywNRsWGLe2sICu5FM7PFXttO/nzmpA9Vk"
                "UcoWChmKmy9UVTg+tpbGnku91JlwgnCCgJUuB9PftS9M4BZ5AcKeS/sUct7RVDxVTxameUdTuq/I"
                "XAtIrhSWP2x+rN/85QTrN2RO2Ki3xxIcTKyMHmLdueaikIiHXc2Lm73kHdGP2jHdRV2p9uFOKMau"
                "Z13MQ6y4ExEkQwbYTH75SEB/bvS4SJyzRbSkCPud14s3ljOOuwCfkxLHxnRdSlFxXtr9hSTBYmsX"
                "v0KT9ghpUkuzY81mdOz0qHAK+jAUF3KktP4pRAMob0UL45tZQY5sYEsjhVx3u1kle00/3QDu9e+8"
                "lQD5c0whQcBkYtLMCurot9ZYLpfL+eEgG6pUxPNg7kwQZzFCTad0rkXj7soSkFwvDlqZsDYdcJCy"
                "tX6s38zAmZ1tkefnjX2D3M7EOl5mHw2o+jktux1la2ImsT8MdWeIuyT7iftlkNHk666AKWMMlIlS"
                "vhahaVqgsYTeB3P6PMapUlRYSZ+0Q4a2k8SX7ciiA8dYlGodO5Y5K/rzvEj0N7MqQ7z2LMecHT1X"
                "wV5QWZU3I5tKr6eex9czeMFhdEafhuzztGIC3EOdPnPdaex619t1CvP6MumgFKvHtPoLAZDXggVV"
                "auz92K+UrMy2EwC3FKUGcGAkEdg6Txu0stcPuhYZsy1Rrl+Uz6IrgELAmA89ewLLUSzcx5iG3Ged"
                "St6Xcf7GZ2fUATwOKvEU9OYDTpuSCQM3lVFZLDj0au3kHF4H3OFSCzOLg/hyw0Y8mQuy6/0fIK/P"
                "sGsRzImApTjixBxboi3SvVpd+PBokMaEEn6yzePGPtLmr7prpdY+ANbAKZ2lGVb73btH9lzGebaE"
                "rx9H9PYIg2WMONTnQzhujVyxAjVH5vK6iHnsvnxdHT1TAQkweWzHaDCLu1IUcjLvo3iwwoDYH31O"
                "c3FFmpVCmTQHYLsVXUhWFGssKis0j/e4IGyM5YHSY7NSkacg1hgPlMU6Xk90YfcT0S+V9epMiApk"
                "FknZEwKnx2qYp5WrPPjs7Ioiy5FybrDZpylpyGaYWvogOepw+5ktfbxh4UpprIQy5UpVlb4ch2hD"
                "UL7QSaMw+IrpRStRFUsVTj01EOTl9ggEegllz4FikxRjHWXhiTs27+siHtvznDhKjpSJySh5cHO2"
                "MBKv1THdwJV8gNIvlfRO1pAGmEU++E/7/mWOn3Ms/7mV7uwnHldZNs+PJVjolnTGtLlWoN1fhPEK"
                "TvUqlbXOzNzu2reE+zMXngTnMqm9xZwEMyQsU9WPLugGJmxfVN/BIHydU2TIP8bs4CPkENH0vkA0"
                "mxX2FWqn63lxX/S6Ji1KpQzawVS5EEcbns9ZpD37G9CODcuTAjWTxHNuyKgQs7Q6psEEbVNYy9mu"
                "ejsrSql2cEdZ2zZP2HEg/P0fGBumdTXlfDHv3jQJTDRLY/aUyA17EQFUywIdbqy+ouqVQvNJEoOD"
                "/Tk1SgKE2LADQoW9kdKyn2oXM4T15Vxj8cI07dV2Q0/D2yITUclOs+7bH5zhdI9MOajNTyKUHbPW"
                "0xaW4sECb3V/8XNS9ELvCHCjdpEIYofvd2rFhaxG35F5EZFVXnaDus87TBTI/IIcIclT2NIW8rPe"
                "2Buynk7f2CLDCFhIdubdjgYomDjIWAr2Hq1jfFhXc5/19jJVa7ZBEyQ9M6aUgPWGu/PAjib3nzmU"
                "/br7V31rkFC3UAfykVT6tIxYPaGGg37+ZlWxKmO7es3znGI9+HnPDbUKoy4FJibDLm56KgPq9+rD"
                "EWBZTbkqVuXlvAXvlcqumGNsiWlEoYlxjNbZ5Xh7S9jPzjq3omyVxgw5gG0w7Eqn9q0df+WdjTgd"
                "3pPXaaRkRhOeo2yR1KUJbPOwzVvJRdZptE7SMNsbwk43YgJAeJ871RMBu9EFccMV7ifah26FHHha"
                "XMcqmoDpAuwH0/2Y3lkbtg/vC6VUZyUV7RDbbYOAOaNoFZCs0rQeo7sFTjv12laOZKyvcDs99edl"
                "YKgCpoFyXea22Md7w+nvXTtbyTfEne7sIFE8Z4bJQRethEO51LIgrauzV2a/Lgvk+ZXpBQRDV0ql"
                "C3JOF+NPFjxFyoOFsypkL9euHyd9UYCZ3IdmGStMUT401o7f7zmsMBXaXqefzXHbmMwrQoEp/gvQ"
                "pSi2HMzA4GUz1lin69nrx5e7olqBeaNTUQsVDD9lYTkI3Tak3YLmWvcjTLfXwKIZ5OZQaurHrsuF"
                "KMUNUwaNzazoh6J+tsZyma5x54N5CGWpUxTgwb4gBcdCBsCyDHpcy82aLHwKYgUfDPzJxIbMBTJa"
                "5Zatk/NPz1M3Zxsq0wIcdSiOW23boV6G6dX3QbKwIQu9XgwXTRJAAnzkjLF1IGfRikW741ae+kV0"
                "bexb3q4yw9SXszlL1H4srWKEac9g4V6w2WAGu9Dt/XzY7eyoU6UWaEBEIdgj3DMX+3EnN7ta3rD6"
                "2XDXGVzT56NkxLE20wz7ZgnUmtpHwlWS5ZTzy7nxBBnAMqVQ0l3A/w9dONgHHCX9/pobezz1U2wm"
                "hxvlJE7Fj7GKhhH5dDNZHR7P7I09nnYx0XrCZwWpXnqY54ZTTzEy/KFOYWvpl9o3TgUqQOqjVE4n"
                "8C8SrKgIC4f7nyz0hx7nry12GB2IzcoUUwHYkR0rAPoiqWJEza+LmZ+AYITIHMGt00DqB6Yh3Buk"
                "xXDeOlvLer1Gf7pSC2QGpUxgBWBtLXjrOBLebtZIV8yxGbyS2THrOgGxg4lIA/te7EQY2PfNWexI"
                "Sz82Vr4+D00FPw5oR0p08DE/m5h2XVptK7owh26qHHJ+e5mJMOmPAPdaRlwjvjrnQmgcWRH4K/f7"
                "V17Ir1zkDUK0LbnPWMg8p2lywgqk91l86X3hq0V6XI9E9q8fvz1W3E/vTWbtmxUhSVhcnik4BqR1"
                "9lu3S2f12dZXkZs99bHbfFU5wuRmPadBLyORW+0kvXAYTJ2nRtsYhhJJqCI786UDvYXg3FN8d8qv"
                "W4xKFjMub5HmAyZIoxLKsBkg8IOVOvvce8FmEjL+gXVJ83SL3C2/YcBMYIqJXMSjLRST7rjtLBlk"
                "MevFKPz0dOpcE5ROMT0QObstgGN8fd4bT1KCMeg9O8jcBgg/FQWBHXAyzDhoGyMLly0IJvn9Kars"
                "U9TPNuF5XfgHRssiDPsVOHMolqrdJ3EsMa8sl0v1SObpVlLa5GiClpMMPu0gxgIzPawtuDNDqbUu"
                "p1wHzM0Samz+ADlFc6+t764yfGjtJxdmfBxNspR6peP9LIUBGDYrRYB15KSHB0sciCh+k6psMe18"
                "Z46N3O0OyunEJDSkbxt+w+bQNEbsVivbvKufrGXZmNGHoOS5mkUZLaUC+UVZZDFAfkJ+WOSSpYyr"
                "TB51Y43RjQlQAsa4Jng8z1yIBej9mubJpuwbSAeI5zSmucyO7O0xk7gvPNl7q+xdWS8jEufUlBCA"
                "7aUw/tcO0PaQRQYiQjRFb/cWg5x69EjU6S/HHd+QVlqVU0+CcRwvKaXXRSqnsVsg7ddCmbNkTpD/"
                "05jUvodD4zMoE7859hBlzYRqTlI1h6T26wPtwF5CK8ftAEC74nF8NI/TqYdu1U3eIRl4ea3mqSg3"
                "lnIY3rY0uv924v7yMQus66nvcB/d2J8HEKwl8wpV4BGV2JcwF9lUJVgKrNnp8ouNUGMUeJpMu14D"
                "rCgXiQEVs2Ua266bnz9HwnM565ACxPrdbzaGsAlMUBTTs+9te8Pf+lCVrwsa17q5zsoJU6IZaWok"
                "Ao1ysVeDFij1w4WFfYryYg36zLajgxV6MiKhQfF+boLSMKDZMf2oCbv0tfp1QxgAyiFBMTsQmKk4"
                "3nhQXGZPkI34z3UZ28nT+ZY+NfKgzXA2QHJXjGaWtthNCsvrsH6xcK3OaDIo76tSS4vY9pnA7uxy"
                "b6AKac+uXr56DAOIpypOLS1i/p13nPfVCx6EMklJ5XD2uApmn4daCMi0CCaJThUcTPz4ZFukMLAG"
                "KMNvc89o76xUPwMpieGMmiUldz2wRSp2LUxlGR3+GaYgMXQyKWkQWAEJ5mRrVxzsd78w2ZPp59OI"
                "d86mApFqpboj4IVdcOKkQXtSv/kAZdfVPHcJtDVQCvDZMwpxT+SHLfgJGtuN2cl0oT/z/BRe9w6s"
                "o0Q6FbVSd00StECmkfyq4CbLWQ8sMCbSoB3Te9S6D0uMResOkDjskhAeODzNlIyOVm8Hdmun5XAj"
                "v72gyEYgpEqxabuaLQiv9NE8ZpSwo1ubGu4BBnF2Zi+EDAwXgZOeGChupiQYF+fOQVu4EVj8hlMM"
                "TWBs5tjFQ2ShUG1ZyZEy5HQh+gbfCL1BypgkBIqoUuyIgg1RvBf2VOp1ugurryuCykiWwV94IM8j"
                "TCq0wGyjB7drXUt7i9j3dZYmgo6cgo4UWSRgHcv4OqdmXJns2fTz26ON7UUR5IZycLnmeKr0XPAK"
                "bcj119WM6zhcs/cHxKFqZRInoYdhKYtkc4eRX3S+0iDQnyub3uK1OyK2M6RXxEBSjMVpOgY8jCXF"
                "Rb3Oi3hyNMWOkhHmj7njPG6RxUKteGVvzHaxfbvMTAwRdERhxGa79bQODbn0VhuLHUW/VCbwctiS"
                "FgbsQFlqgq3wrcki8SLY6TzLycbOG51mBQCxU4nHyAIFZ7Fo7baYzdlKyrU4h74alSjOcI4SrIEW"
                "m4tYpcRLYyHN3B+AXjTBn8XSgZdnQI0L2qvvPuH2ELbNiO1kcMgIbrqOpSkvV/MRaIY9nUGeTQjW"
                "81Ycw6JDo7qu5v7k8+ym3HDZy96Ay15hZnLwgHccpqYV28jcb0BSIpBxOdl1AmMmeMYthZl9FOBF"
                "FY+RUrAJZAyl0rqieaXUfBa21IHbOCNPa2BrHotIm447IvfKHs7LbRBm+5/50UzKMcrROq3jW9Mg"
                "td0+wqtIOmG2yz/2mdeeVHRAGcLRtJ5tGWyeEM8sycr388j0s/Gxz9hbJQGc2fKYxxGmbyVeqNlH"
                "VhjZaNZyPpq5ZdNRUBCyV8ZrD9gh9IpBow6TUqV9hKuR57PKVWENM9BIGzKMYt4hwDeq8GRWU6xY"
                "i8byh+v1iqCZ1R5KC2LeIcDHXjGO+io1Poxskap9EofSluDmHCkBC7zDd2E4X8Qv3S/X7iSuWf0t"
                "m7Wt0G4QfS7ejqnWxDCyKRXT3DtL76hx4DF6vfGc0eKAbi2lMKJ+BRx3PGXeh3EcdlONXa3Vs+0R"
                "NmYiA7RsHzDPdpe08D+5X56JH6OHwfSylvUdQNJGaoN4Acs17URFXUDgGi4o1k9L3JqxY1Ftn4NO"
                "LOAxyk6t2IAXCrbH18C73yrBPkX9KjnLzIKrAp+jQmGcyGWvLsqISO71FrT1eCufQbTWkWgt/BiQ"
                "5A2jnLHwHa9kNrK2cwehHXgTMLK9M46FCViv48Ofvz64Lbo/PmRf1K4fhWa9UTYkGWDMZVrsXpdL"
                "OxSluZptPzTotf2aTlzh5udyEFYXSBzQVy06TFFsG2XWyJGy+XYVt+bJqY4FxDS0YMoJjElHQz4r"
                "Z6l1gXgoeyjjGIFrZ57M1707SuFMpIDXK3bNzVoWUSKdtT1qBzlxR7X8UgJuLJlFeiBTBPypF+jy"
                "anq/UtnMoFYv3bDNaK+KMhWZLrMj9R9sjWrXwKoLsllvb9kInasViEpxZeaAu+FbE9M0y0ecIknT"
                "bP1s0Ohl0tFIHJ2YxNkxZx7D1PZH7Nds+lEa0OzlSpPXSWsE/Lc6BWSCoCDsZ6YCJam/6vzJObLL"
                "6UvKl08leHmEWvcip70hB5+mKDpOEYiRd7kupb6B1r5DSKjAfsuY/NkKUikV74Huk02unAvJsbzb"
                "1WrpeNXmqAQj5EdOMgMInUaCLeRAD4OUdTn9U7iZJUpcCmZJCazMBIuBCiYYWmWtc/u+GGjD4sgm"
                "4StzMWqnyNhg+eO4lFkWCkprrL9Rz3copV+efwAA96BYwWoqQNcFp9RZL5hG3Cqroez1IrhohggD"
                "wMiUcupoIBEZX5ae8C23j6U9CRj1dr6n885TPrwVn37llFUhTFgqOP/r4Rs5Wfuks5yO3k+F2HdS"
                "5EG/XozZ+ySKC2mCcyihUMDufS6ZfD5Umqd84VuAm2H7e6aQBaiABC8im+JNuXcyp3vwmU4p5IZd"
                "+3gTnr84xoAadX4eV+k1gtO+1Mlgv8FLOBsK3liQixkYe4Jy50BXZV+IULF9mbCiSSv2tcUrAqLO"
                "fcjOti0KIxdJdAufkx5mZCUPTTwvvzv1dYUa5+waBdlzLChvvS8MHzt7X8anaNQrYl9Tjo8I3MBm"
                "J7UWrEHN6J2sZl7l3TyzIQUTT6lCiXmRezMmt2rFD5Cw5A0r9XLU7TmFwwD7ujNcGGRopDgVqPSG"
                "UTcJ+jNvl/q66qtpVUHpUJH/gWCjLS2Cr8xgyW4jq+lUP4kNX9duKEWNCjkHlLeVAgim9Pr9KiBX"
                "5GO7dInNyeQbb4C/UZlvvAKx+WCzzJVpeBE5RP/rQsqV6KW+DGyYMraEACZaOJCmBLbMdDLreDjH"
                "vh9us1etxP9mbLXrxyE4mFdD8HmUXtnzeO7E8/L+0UBetDgTndZATzl4XbPJsVlCF3H3Qk6Osm97"
                "sPFdzxwkHC0fme8axNAZBoDNFmcyrLNnMg60Qb+c4CkMlo4SduxImgeW9tQFjt6NvSDzenho5sgB"
                "fHBVKB/CBLJdPIVDH8K4VW/kuCNHTA92GFkT4zyQ3EkJ9A3Qgm3xkVfM2Lj/bbKncz8B9Tx6AVxM"
                "dIYUnMhVC78+FRczblGcfX2O2B2cwVXXjtjVSkWYz09lSyyi0JUcUkmLGNNyFTQ0s4cBSEarVEIN"
                "IAni6dscKvfso+8k50WV6+bFGfYLOnQdlrILgRQYGB2vw8vKYbQ0shtSvdh8Y0JsQ1aOwuidEWSJ"
                "SRpSQxYGB3Q17XxyweuEF+A/mBRHcL6UkJEONTUtCqzsyV7Yj9zP69M3xp2cg+gRjAIfmYvqYhfu"
                "uiBhKalxNn1H0ukGSQOEf5TgQhCBBmXhuKHNbWUJI2Q98w313LgwQXKfCyXfA4EVFa8eH55400Vu"
                "d/Yjr9c6acnM0WButzHcaxerx9i1iNDuvoj/IDmCw/joPPHEjg+MAHxDKeU4IlVn4B5TsBLSWmVP"
                "Zr8ySmViaWCKok4ZyM1Rwo8tXFtj8ZWT1iVm5evbwKCwJIqdjvp1x5HGLokXj/fvglw8mlxpvL5h"
                "7+aUojSBNDcx5BbRcALiw79rWUu93I5s9v6Ax5xSnHU0lmNW1kqLX1gjezO78vmZsVgVZfZxUSqy"
                "S8qKEXU0/dCFPZt+MSdrnhENzJ4a8wY9iL1PR3OcQdVqxyIplrBh1/q6TVEjBZ72jHl4RgUXpy52"
                "aBiACzaXxiyvt4mYfO3IqEipCPOM3QBZH/fJtKLD/n9d0astr+ss1AuZ6zAJaUD83LAZe0n8sbMw"
                "u7UD3/ovx/3xEC34kYqJawg2vIal+G4dQ8O9s2XsZ5OsN5xapYK+fYSdYFUpyFtYJKMZtmDXW7Jp"
                "Kublyr59+pYDmH0gtwuBj2zr8bviz9uCBTVdzoOGX/c0KICoLuNpxFUE3njDM3WqKHUok7JfASWy"
                "jHqpQ8Rk8wNyaYJ6v8G6ogrGhV2wbrw66Y9nvj/7nJOWBEjqVpwKQwPvNny2qy92PoXlC7p/VW6W"
                "WEPOtsxWN9CaAg+P3gNekPmhF2I/7c8h6RlPwnOfdcZ72UGigiim++PuvN40WQDT81Rv2x2CuqCw"
                "jzTi7Q5wURr2Vxd1jAVHq2wpz9/47IyN4Los0ik3A0DfMDyIPxicszy0MZ2tq7k/6uzk0ExUKMjI"
                "gBl3gMOtNJyaImUFuLGbXe/XeQXPBPgo0dSpdNgC9DwVA8F/f/P8fX/ehcyfsSiXTo6TYwkyPtSY"
                "TxyJoxZUVmn4vqyNZbKGnAdmbOU/g/m7MoDQ0Cc+F5PiKg7h03Q3kaz2PvSiMs5Y/wjGKP1YY2kL"
                "kjqeGdv9NLJ9ZdjVmtzJsRxc9OedJWWShTwhctEOrUhupN2YhZ+tyd3amYUJ8lpmlmbAQkew9r6N"
                "y3iGohcjORsR533kG3R/AFWWStmU7D84noaDPEo6+43nRUP4bEnmMHuCuSpBkBQGKVMq9igJZZka"
                "Ua/SPk5IBYBy+TfPGmxDNCe8FEx4eUxHM1eswraShzJ6ThM/KgCGjOrMawWZRziM/H4msQdEH5SZ"
                "dTn75Z4ak/QJKYhCxBQ0wSoiMEu9Q524fGTBcvXM8nVdGYHBsipzVybINhu02KkKpSxD98iHO+V6"
                "PsGkogYay8Io7xs4lob7dIUFlY91Iwmk56G4no1rc1JNkKhrY2WxmMF3PS6lNpyV4IW1dEo73+1l"
                "A9FoKAWW2d6ihM2hXZp6lKzS3QtLu8xrzQxme0eQCtmtHqOphy5MnRbUajeW65JxMW9oFjID9CjB"
                "7MSRHkUX6a9tITrz5iQInEc8q1+PjJvGvyJHAyriDDna4ntTVfGXfj+87L1ZL27eZ/iGF+Ag+rA6"
                "xl+7Akt1XdiOQfQtxh5zXc9Dw9BWCN8EfkPqyEzKRxT4Ey0edgk8DmmyPNbsFz/ss3ICMNOYfHcU"
                "xrcQAHguPOolWV1+3Z+GXtc+z8AjYGCSnXmIBHiyxoKcldhVPYKcK6tczN+YAcMAQxJKZQryuXAt"
                "NXE+ShbWqqge0vmcpkBTZGLilJDCdgMU7n9m3CKJsC1SPTQMbT1CM+YgoLypH1SmVGwa4dXg8ZRb"
                "LWSEglU/hn78cnxXHopSihnLevChr4SmK9cnlhZc4zwO5ganCO3QJCkROSJvLIJmFo4Ryiry6yGD"
                "gy1RZLxsYzJMkReIewMMrcD0jUU5vbA68lovbjFneTPIQ0vy2OuzIK3fv+CKUymCfsvb1XhHvMw/"
                "cKfiezpgtlpiKUXBVK0WhQSK66GF0MtJCtMB3ZBotx500yqr+bwuMjdZ/+V2ROXzsiv4xOgAaEy1"
                "MYopRGHHTCMddpuTg+kfm2ES7Ghykf/TZHUxvEqew+1+SFChDYv4Khwk/RaV3aw1fYOr6I6OD8TH"
                "3StNdJgo7SxiQdeShfJMSBphs88g49NmaBPEPOZAxYfRIuz99IFmOntZ+tdkayEBQKeCKIAbDLa5"
                "lQWrtdHNZYvz3RtfFkRCohGDEaGLEnuzBuZZx70RYulaLS/MoJjtfeCLw1g3JpjCV1rnRQpFcRYG"
                "bvUda4qXz2XvSKdb6sElBbZ8igL5mBq3+z1NgsGtvWMk3/GCQUZ5pTFNURYwRTbsttFX/iXOLibb"
                "vtZnC+GwydJc5jenj9Fs+4SOLOtZVxTQKULsJsLSjXq5mG70vMkcLirPNZKUkZag8BnMwJZFHlJz"
                "tmnvcrKR1k6PqYcfo77tcqAGFSt5u/89sUdTr6cW+qvRCsWZAG30sddcmIwGRoxUWJe3fkgCtKE6"
                "nezMB//qKQdBKaImsNLClA7pEDKy+1tVyL6z+6kygR3ZaQUaPyuMNyYKLPaCZacGvZnjfnSNPZlx"
                "rbR8BmYKCiwuQiVGNgAO14bHywrRjl8ZOmRB8zx2+85CDXA5ijCJU488uI3RskPLA731zqYV9zfQ"
                "4Hao7RUKq5xRVnWk8sOSoLaopz/Cr5b1bFeLWGYQsVYAtasdWwINH7u5vQkOO6yls995PxX7eHlS"
                "VxAZKUGtLKCMJbDkD+4s2n1yIAkIXsrJffvO2hygccZxtgR4M2MQSTBpq960kDF9o2s4j0u44wcF"
                "5CtlfJ7YvghQOnKRVtwbdomJbGQp9R2Mrde5mVYBB2FsFhctewcsbHw0H5bjE8LWB4JlQVbU3kHP"
                "PDcGxMSpIWg+pI9OdfoArUxO2EbTi5+PH70umI4McDyFcUEA9pi+kl3g/qh/BKhVspzX+CDMYeLo"
                "AOqglmueu3TCKIEbTUl1so55egbIBm400OrJK8Q4vwHteWCq0aLH7O7se14vpw3Lq4ajHqUezK5Y"
                "uLcGvjHtMdUuy3mEB3ciSzORKyEzATUFwX2roPKO9dKPZL91Ofv5i/S9FTBKCFBGvzI2m09HSnw8"
                "IxbuJ1lIowmXfSnQeYDHcB98DnhYP9YeLUI6zTEOd+vCnk6RyznZrwfIujEFrUBHKYE16OUBP011"
                "vslWVM+TCmws1wYD6DllpjKTkIE0Krz4tS440NiTzDt1sU/gIC4gJU2MKWYF6X1e4ZnM1mCD5MPz"
                "Y13LK1VAs2OJzB4pUx4FqZK4b5cIHNJp1thSxlXWW9NCdhD9zslQUaQXNtSLBhMl9YOrUElIU46Y"
                "wW2kUM2QdrBQC+YLD8B4xZz29EU+p1e6KarXcQwnXE0gUrNQOUTDFvzu6EJm0QZ6sq7jkYCf17c/"
                "0z0viFPxZByGwVye2IK0tJWkSkjsTfrn2JqroG2vEDCHVYByYAeZxdPjheQguO6vgE6cysE+TZ2J"
                "sajAxSxxeHmMtJG5fwxp2uwq11myy8ubyfsflPHcAuO4tEVOQF+kGVdyZe6qb1iZb5m7GrDiKYWJ"
                "CzBDFV3oemHEXN5E2BWQ2qlnc8uqsABR1b2WfiwvIFY4O87a9psV0ofH1a+MsZg53QNwI50yzEVD"
                "OWYhqBnujoJNgR8/6e5y8pcTUEw1AAsrw3WNOSoceCIX18X7o509loc0QXvA8KSiYDV5b06YjRqy"
                "NVoyjRZ+90Pxtq7ooQnoNMQI8DpEGTu4BOfTsPmweTPM2+qV/dLfsQTamM7B116CGc9VgeTc4eGs"
                "WVZhDCwCp/08uuvOoQS5scKs0lBEiC78YwSu0rx/8JbJW9MuZcHNzO+RvStFggMEBGzX7rIw0Gxs"
                "armbnK+12GIgALF0Mjy4TBTx5QseHOrZ+/3vk936mF7zgb/cXsrQLsAiFuRBipNO7z0C3vn0ImwR"
                "7bo9xQwNBjJUVWOEAUg3qSt/3ITan8ay3mw//Oc0T3HgsmVaqfjducEjnsW7y8rGlS3kNXy32bTT"
                "EyWtMFlUDRk7Jt4/wlWP3GqQyZxuB6ed07y10E1pzrgLV2QWo4thZzE+RmPhS6un0wc3mvPBdXhO"
                "xiyUq0TfdsRVyBHOmwwfzXU123XLs4mHUQGXZaW4brJ5WS5sd+TeBDl7We5T3XakABNvLRBlURjB"
                "KdiOqyycW+EHHh/SQrKUXs57d3YyoaOAPQ/1eAO+uiheQHY4d+t/slhZllEu1qdMiesBNOUccT1B"
                "yHYu5katC/FUFFLx43o1nfV1umCjdABAo18L3kN6wTEB4Wyj7vZJ2MFeQcxKSeYtr/O3fAia9wSn"
                "ejO6M3K/WsE7ceABHo8+0rgWQhXQGwl2PlgFVHVhYXWPs11cN4rpFTjGVOpwBqCuY53Kgj14n8pZ"
                "+zL3fMPhBK/RLOG4omw/1YN+4gvQrVbsQFpT2XLW0y0z9yyGkRaAgYSjAEi4YS1Adrzd1fGYrcvZ"
                "jk3pvxxGg4cV/fN1D6Uwr+A7x+O5QTDYPmzTSLjDzzU92JGXB2K8ZT/mer2AMc1WjlCVZW9EOcAR"
                "fv0pfx3mcGPMYmAxK7YmjI49JBq78Ql5C+Xg5W1FAxJeoSyGvQICO+6MPKAnlNqtFnYUCr3YjHQy"
                "CiXwv05GqV8bUE457txbYBmvVVbGG4e2P6/dmhMbPQB6lJHTvWgzkUsuPJn5iPedGRM+2E3LSvqB"
                "vug1OHPSYQ5/r+cNOyP3Ge51z9V8daEG6AsXbNLNdRCaN8/kFu16skwDsj7vlB+UoILaQhHQYGvU"
                "g9VXRJ4fsrJBiCkofc4ZX8KavhsfrQoRd6sfubbsAa3XigImT3oHW3Nj7N/QWm3BZde/Jzb+/RNU"
                "qrAXZ3sHXLxlqCdIXs686aq7dsPqBYuhpSVb0H7x8ZyF9CIzo0qcT0Vueivw3bGja5FGfu1ZLlfr"
                "P//gs6F1JeN0Ah2cMZ+9Lfjs9/eQ7OBTTm05dxZt4oh+nY3BiUE+FY6vyUF5OE5oTz1bOLkBewy3"
                "r+ewB+XSXkAD73j7O96pKU7cCnlt5hu2QhvzUFRkK16P0TsMm+rdDx7O7iyNzF8ZkXkngkgvYx5A"
                "ziuD+7GgcQHIA3fvHgUTPMpwdVtXMq5VBUwoHoa2QQyHqyZwOFlk2cBjmf9pf7Is5qFl0AZN8/lu"
                "rTYkNZd+TOk3tEHTUR1SPaR8WA2zn3n9BI4xiqjYlMlWOoqxwVSuR1Ty0WwLz3b22ndnHYTohRT5"
                "VQD7Fb8/KQvDMqUf86sN4CZO2AXpVoRSpil4g2ShtGiYkPDQZ6/KWcuVn/mUz2WB8qoYomFzFJWI"
                "Q2zwSiidtcKucvEbNIsPQGgxFfQHDDqiY3BzgXb0Vthq6lcPXBmO889deIoce80XuQGlrXp2YSt5"
                "UAn0+q5yFsYNbLBVg8oPsN3d78M2afaha2VNXeulgqDXrbakUkHxSKZm8DOX0jBnUzt9OON6v+HZ"
                "514BehQMsNkUuLRjoyg1k8XNaWSPVPP0R32HVIxCVziXdsTZxKau+vh3p1nxzlazXlzNiXht/hSl"
                "UFHSyPREKtYQLPywW+sk6F7blVqrSS1DwIbNGyVc2w05jwLze+UjmVtJvnvtB7C4X46bPQJRahmR"
                "XoszCbp2XSwq4X0ZfLSft3KZEY9N9EHAz7WEHHSNaRW/5aVCnKM4S4prch3ndbKzQFRNTcpRD1Be"
                "MbkQ2+/E/ZY0Es1s+lls7gUo1xrDxnYkFcBNpixWk9boL9yu3ZxP3h2QkxhUChAywBY8mesICp5W"
                "0wr57LRDqqCNFOnJ89OReSaz6xUBzFe8nhx2rNNqOou0t7gygWGCDUPjGIrBBeDMhYbFvQvWsAgb"
                "BNSu3gJNyukVXZtM6HEAvw7FK0oRqL2QuPWxXF8X9JOIggzYtAtleA9EQdZwPVeYprK5k61dKv+b"
                "FbOBwTy5+DRE18R0Yq1YzmIs2t76xa/QhOYugA3njPyvor0a1qtlQhyu3cvNPkP9Mo+E1z3aH/c/"
                "/sJBtjnWsagUjG9EZ3kIXQ5cmC9/4RMbOOB/og95LXx9AtyWFWuCrOI41EpDw12vNjqaxUcbeM2p"
                "WIsKWIV1kYca2MbsPiaRfXvfn4I2rsvZ6wPk0tYo9TlgD0trODjN8E6tOdsZdX8De2vLDrslMO9Q"
                "hnIEZnTFJrmySJYtrDVcj+ts2uPlyJX7QM885MA803XhRVpXWQzsucxLM1cmh7Iha7igrOGQih9v"
                "zqVUaLZ303By09vrO1SpO9T2IZGamO0xjxDY9yoGj8IaHtFF2cyv3t4hAtxwgzRgbZa9M96kwPJI"
                "8A7I8BAkxmoqe79MnTo5mAk2k1qpCDXAN8riC28ex3KgIE2Ho5RT5Suvs11RGDdnMgGeH5wRcn9+"
                "F9KVTqqqBivq1Ij4nfRo0GUm07IjcFhNF+k1C8CodraaevriYgMeVpTPSzlqOjAwXMCZ6gG/8OpB"
                "1vLcJKAtkAPYwokcRNkVz+WlrzAO0pFnKGAuY8RMCDFgmVaYECCg6V1EoC405/qhqmxkLeNkKuHr"
                "bBgBSV/jxO7LqQyfyoRBX/rhucK+3/uDz2mct0wEBnPxP8BhHIupsF/ux9RDrtEGHeWS6IDJBk1A"
                "MJVTwdsKkqkwI8ZScSJ8sDZRwwj2umlnojAHQUqlUR6FFchVViufrFiWFlLYk9kvt92aTI+I+xad"
                "ol+DTx2baCr06Phwxnby+ZFDHggvhnDP7ZxR1uSwnV5gG2BhkYv0zsT8txrkMB4il6NFE0JhA+9Q"
                "KXnQ4Kgl5nMUbNwuQS4lQ/RKtvAEywxweVoyyskA+dELibQ/ULsZmSNLkJen2KX0g1l8Wj2YbN72"
                "AxIThyu1RlpphpwdhLrFihGAYRYmiTs68n6EyFtkLDYWQs7lcsQHYevSnGh6HQkn5VimgHQ4B5UC"
                "56APl1d2opTcvjNfw4MnjZEBcyiGXISE0Wp2IDb6V5yTrWL9FDpzA+4c/vBs2aUeBKYe3Bt3DK5L"
                "kmE2Ie3k+/L1WD9AyRSh6MIGxH2B17uG3bBbp9/wff+D177u51XswDhTKsNrhdY7WBBdE4tOq5MM"
                "9tAjTtgnukhUZBbDgBxo7KkVu5UtWa1BPuAqV/O0ptwiIOAdhNGFXwwwM8LOhNoTx64UlosZqm8R"
                "7G+85sCX4+EUuigo4BYtAM2Bsk1f80Z6OIfuM99ObDAHy/Tp8axMwl/0+SAZiRP+xip+2rA7XU0/"
                "1ZljA3xDSv3SgzKGAmZ6OMm8wQSbajcVEi/SOFUv+bL3mwNOkSYlKlcg4MVOw+bQE0r03pbRhcxP"
                "gGxU4NLujI1rK6A3anh+rCv3CDKHIbRe1GA+Ry6H2Ox5T0Rt0IDlTrSFTWYs4kE6S9zQdq1waiLR"
                "b8j5miENIoX+Ykvhvni+C7v10X625+iWuTA4mjHECotZPHaLKVZwCJ2Jk/QNO0R029iVT87mSCZ7"
                "rgSgbNkTrNDwIy7D/2VSz3pLY5e8JheryycpIWD24WiY85YoFYtUvOHn52+OVMti6kU6tJnhQUHb"
                "HgYFTtASYe2U4s2Z9I9sTyPraOfBwK9zigzszO7tMaUxBSaEmH+pAfc8Ird0dqVrfu3TM/HBBSjw"
                "0K0sXh7QWS4UPgVTg1sae0/GmVz1DYlPM2Roz4zf2/RLW+3L6ji06zJenHs6Wz4CMisl2AX8Fxc9"
                "kDvnH4IYEru0ei0yNGGrA5gtlXItAl6Ogsmsgxw2f7tZ3NLaebPj60b2CeZvpULMASNYF4xgg09O"
                "fARLsg1Q/5pFRCBGKRTXBYlJMYLeBBOHtJOmjeHlUzhtGHA1MKH8bgHt0rGtToPC8Q//epYl6HKt"
                "CmVaTgM24YMMs6BXg+a84NOpEGLTWzW2EXL9+iYRw5TpeeoUlcNb0PSN0QyvmPZftbJfur1h+bgx"
                "8ARQQfZGEdbBbmfhlFcxOBT37tJIZptfO/DMMuA7cMpjPvQqCGpbYOlQSHEfH/tYXayr+ZU3PAFM"
                "DTiTvDTwlWNbnfQaeMMTlYWA/VjU6U6M18wMBjmMMlNkRbbWAu/NGG3o7N60EfS1Lmi9WKc7MxGu"
                "KHCbss/apQs+nA1n/aapscezHTqerz5CM0dmoIksTrk4AtdB3G7a8IWaLSjudyYJcHi/il8wYfw7"
                "2PQ8/pyLWxN84xgp0sSPT60sLyvKyc6iO1uJeVs0CCuLEwnGScds4AfXcBo6xW5z4x0Mtx2fVtBl"
                "FmtMX+SAY1Cwc32HUpT741PZxycOObudQWSVkkA+zjm0gg4TE6sDr8bl/kMXtpL7a56NTe7kvgRj"
                "+f0iZNxZAY2oYc5GaZhlIMOpbV1Kv551OUM6tCCV1MHE8kXwlCjcQvr9Ja8k0BHvkPZsIMOoxTQ5"
                "RnNbfOteHctLe7A8g8jzVuOv73tArJyoMx85yOLstvA2WFgbDP/AdQ3rtcuzWRKawPQuRiaFHvIF"
                "9+WRojbD2Wtjj2Q7gBb9cgIk7IjgVg8CRYrNxzQrllBIS7aO/XS64Fbeh3bAInqY0u2SWBXb4q0Y"
                "wR8WReRbnvtu1i/b6sxTTUGPyTm6IfJlLLKgoeQsP1JqyRYz5VJH0WlLFMASpjFHswJX62GLPe2J"
                "EodBF2WXP6mHoKJfDoMbwMxaqExT4KyzsKu3irlElTaCSfs8zboBB2YNJk4ubN8eD6/MuyWJceQb"
                "Un12IA4DgHAxoa5NYF2yEEVCLozUD5UfW8+4TCX1qp2oGLXftbqrhbx3CvglTzIFemCEl1iRTXj/"
                "AXrMMMqdqADH+lyl8wUexlsjiUVZz6RfbjguO8CJVJgd+TDBfrojd4he1gp5rCIvwBrZTjfA3NhE"
                "jp3o802kHzSsH3y1KbsIepDd+8sQ9hPvl/aX02xywIeh+iLJ7Ylcm2F1T3EWEK7lovZSXl6PP6jk"
                "2xnahrt0lV6hz4YVlvdfD218TvR4GqFhE86bM6x1oKRQeGlKXzjA9JGNsy6ofgaRlAB7oqCUFA3i"
                "Rfgt14YjOHN46a+raacb4+2QN1qDrDeKvQFao9oxT0sSq6WsKMl6q/4WX1G8mNxImwpGWNFAkySB"
                "L9BFOF9jDZ/q5aZu9vruxxknzASyyEUitGrBe97W2Cap5uXWos/HSi/IM6Iy4XIFyCxkMQ21hccO"
                "HfdR67W84cnXjuIjxanduSCJgGGj6wbphPrxJrINU7vYUmsyrSs0kGCijJtWEAyAcY9imATXhoP1"
                "up6fZCM0Qu2f1bMWZsocxIrn3syCN5Ud1/Mh117Ws5WrncMnAxKKS6LS+oAzs+P4Q62GuQjZK/ke"
                "NTkVl9sBiitwYDevxyppgVeVK7O3cfOuC3lkHfTyrlI36AjKhKHVnHdJHS+FcJP04b/Obn2bnY7L"
                "bbWc84NpnYvfBTRsXSBJiw6pO2uq1fwNLfye7g+oUgtlKtxAkyS45wyY1acf/uvkTNTiHT386y8Q"
                "2gBXJltlTCPPSdl4w1YNL9I9SaCz5bXK/ToT/oGv3crBPOOOF+qKk2raLZLFjds7iHE7DbwjsxPK"
                "kxDoqxzjH5KBw8sf4q11PdvVprgzmw7g06EjPnNhLgGeIzwQSWBlar/d7wP2dd/fE23MQ7NxHcDH"
                "yiisHMnV4NVZdBFeHmRGdPTyFvLM6xQFRIKlglUM7Ypw5GnBKt972ynkOrjLdWqWaYukaKxk1kRI"
                "gzHU+LMWSTrmKAwB1bqUerb6fENFGcCXvXgjniBBJigLm4kOBS3tdp9a2WLa5Zjx81G9gxapcGZw"
                "uUvpioXUSoRFjLufzVPY4NAA4+t7X8/AxWAbPCy9ZlemJh6F1Dr7AsXpzfvGhw4cowrD62qOmIZw"
                "NfQg0c4Dt8lVcM8rFYCzDFkAIHmjdBggBH7QHKZGwwuhbyusnqUf4cidyFNQPAQxi3WwZTNsr6et"
                "2SIqgI2K7lfnn84gj/kDpNxKvYGZEmvXii5I7yzi0fv1nPdJvmSAJXDrcazblIVLezHs/piNzAHK"
                "crpN3OvYO4hUKtkZfpc7EA9g46iuOHaOjKXKIqdvMTYYsaJAOiCUPRxAOgSXsokvLs3OFlMvfdEn"
                "pZz37K7MsazImEdxVk13XMtgk0GGzuAqI8iZO1wDcn7Jo0aQgaspgT/yVshUxCx+Jrl44+FBpoWl"
                "MYgRUBCs2iKDopaP/DkjyxgXJzDMlC3z+ed+WTF6jAKenrrgauOe3Y1kdmTJC+fymQMKkrYkReMC"
                "WyDDwHCturCYGNlf61oeYsW9TEfY0BD0pChcIL1csRYjYJSF369T0g47Szu/mDsZskAn5FGpMHjg"
                "AdmwLVwVrCAoNdjvvF9pZzalIqAXKJgeE9lGxcKvEHM72ggRWtZS3hCAumORIMAfrkSlMDgUut1x"
                "Y+TYhdjVgqynnM7W3ACHB93gORfB7Ji2f/gJzrmv2Ow1gz6dejUXYbZWE4wcUbgmADoS350e2HHc"
                "R4DjuqJ2qg/xjm8usi7UqgeTBVY8mcS6wCxsIf10iuHr/RHKVmKgYdC0J3yBmrRcdO30Nx7XIkaz"
                "L7yDJFlG2t/B1jzw2kIWwHCMtIJ1MfNKErG8PJoLswFqBpp2LGQJ7diaNFXJpl3qdmf0Mlo0SYUH"
                "tlH3F56y0wQ9Jt5WFMf+wzd1UrKW0j4FG7sgPZAf4x4YNhiXrnhhXispBxoysatMEnzCfgvQDTGx"
                "DAnfcKwFEggK11stQk6SerYx9kY/hHSURZllhaO9D05IjGrY4lUe65JlLeVsgH2jmBUF+zEIB5IC"
                "LRY/2hznp+Xw1V7XUq9mH8y6oqYFvOYMCzuBAbEXvEqDPuMSt0hjv3Q739TsTPbBw6YRv+fIB1IW"
                "3JjETaazkeapR/hvr2NGE6RdEJnQkpnIA2Qz4Nyqin3N4v5wOnsy4y1kjq0ZSCOO6qs8d5lw6gvN"
                "dB2SoXVN8wjKsQESP285geAinCHHJIgCW0h8S3VMLKy1stWs528pN0iaAjQX98+NsjnbDqqLCFuo"
                "/8gQxZF2f2pE0A6zsIH7k4qvirY7pmsEho9arWw1+/XX5+yAAmCzGDVh1t2Ktib4cy9O9p5WLn3d"
                "pwshMBaJUwk386sTpyh6W0gFWlUS3DQ5v5gbajWgY3GhSMSGlpWw8XzMXVN000lEzvRSCtfsXKKB"
                "iNmht13ZRcGexPdCBvmim11n2jFB2xFBsx2b0wWbcaWYLB4fMl06zS8laE7IWxUkqzHJnt7nPTsm"
                "dZT0xRqIHCntXI/sDReZQImJzGddQHIVzplVW7Bcezr73rxh8NmaJAWx2bknJ5C/Jo5akoIlvb0k"
                "e1Pub4FOzA9Bkw/jtNdQRhDmHmSIQhlqJrkGsnat8esEbgd6Kk3KLAptLrCrphdMHO7Dd3NdzH4q"
                "j2NHGCDAAsGZUwnMYwyH2tjQ9E97ys4StrxcTTHSDd/xQkX9tTm8kQteTBV8Y7YRobwuqGzfmDsy"
                "v9neAkDtVhjVihk4nRVTXW2Rjxrse+56rb3zBGuvYK9mSql6K8KF+yJDBNudPCjz63La1XqLWVgd"
                "TENux6x4DGeyaEBnOLt5JdPq0vc3Qa+5ncxyRACuwbBjKvjEFzmUULXSblGEnCH93NFn5/MWFCet"
                "jXLDh3ZGi269YnZrNJYc43lyt74DAzvKraKMxqsBjTlujMrCt2z4Zq9LWS8UU01XPkjHOxQYC1qm"
                "76ZQ3k9dXewjySHSr9b/TIOXOnKNoZxOJBEQjFeSfaE/9cbi6t6v/NCn5JgOQ2ftUEKDYG6MJ+yK"
                "/P4DsLrJKKeiwRsP+SCLP7cmLAxneD75wAvTTRaxasFOkiEXN5cT07IGtLzMmawgiAUHxpstOnWn"
                "5fpxhAH3D73lxoLCGqJlMhl1KL9KW2IrbCjkjXsh2XVunB8QtJnPXVF8VTu0OBuyoSn3rWHZTzx0"
                "CctyHgpH3ZHyToiuija69ZgczfDTo5ZYsl/Nyc4o4qIBcrI7swB7ivufguJogUUkNhkOKOOV9uHR"
                "Tk6Rse99cJLsR0AzpMP6atv5YOgvZ716rzjwrzZ2pxv1ZHfhlyvpKDcgGSdx5FJmik21hl3H5FDm"
                "zZVuLNvV9sJTJ9eATq4UN0uA+geXtCYqab/10tjD2U8H13eMJOZTpBfmfAbIQXbMEi4dMw40yVzu"
                "zGMBqeeZ6AmIprOqVLKn7a7SohjW+TUR8jFPOb3V3LKSQIKqxggDkPnBQstrI0RkqvRLlsSe+obg"
                "gB0zCZScODJEcIuUgNeKW/fA7EH5AFpYHWrayWo/VMzJFKSglI3A38zRULlwc13QWtmoqky/dqac"
                "UAgbNHkknqFEQvMOv/OqMHCl3qKyeoCM61IDJtQD8IEXxmYrAdlaF8l+3fEwqZ1tNzOv69wnORZg"
                "T/7x4zA7SdndV0QLX4R41sK+PYfs306yNwkBXnqcJxR4yFcgBw6c1FtrlW00D61/tngcE7gDZXhS"
                "NA5EfsuKFVS6QI1eOJ0XT0HPj2ciKmF2xjPGUHzawgSh1VW8H1nNej0DboK4g82FciQEpK1Y0Fyz"
                "QwBJzcgZvcrFEPEM8wBjutSgnJuRNzt2PIHtUX7o1UiOUT2yCTrHmV0AXev+e8zJLAglbguLDnwy"
                "nXXoqJ+E/aZAaxEhflBljnMnHzEPU4ZMshSZ6p8jI6QDJrZSDxGqp2JTcS228M4UY7/0eAPgsePI"
                "A3S8xji7BnC8lw6x4hwxWFNxmrBRDDUvbztnNC4QYmOdOaAgVNrxVCSx8B22kuz3Xt9wPrd4XCgV"
                "KIszNygwlsDWjyYLqUA0Mkgt6xEnhDP57cjObJD998PUMGkmFKtR7/crez6PWMMdJ3EhP4lOSSjR"
                "K6SLrZAbPpRjB7esYitnRlvsGOQ6YBWqMs4cCQjEuG93xSDSLTtrbNT210HnRKEi9rA0RoOKKFyO"
                "yR1mCw2q03737WIR0Aw8QhbYlbLf2TfQdFu4GY001XU17VNYchjYUnLEo7rtkislsXlZZXPTml+7"
                "o5wufbWCCM8e1A5jfmkmzp18SOBmy6CHpGNd0LjYuWxaUEXPOSNHDSA697oQSgcmEhdn/aFaXt1j"
                "zoYgtPulwmxqV7Abwr7YIzlomr5C7jJavTJ7xSffehMQMsvYx4zcyqfxFou4Kvith9y00A97O3/L"
                "ttVwIpkVx9ycA8WBHYhzYayXN6mdvTz390KvDUA+UbGAMVKYfVAAWHMBw6ngtKoyiK3LKvZ9A7hT"
                "Z/IWdhQmnr8/HTvyFOhP2O7PJmvl3OWrDuUKkoB8mIMv2kxg/YaXlCoFa9SssBFqXU8W/G0sKBGx"
                "UCvzgg/95XNl7yLzqy5c9Ojv267jG826ywDNJWW31QT0QgvZRTFcSuksEa77xVau+qp32f3EUThH"
                "3Y3oVbGFveNYIK2rGZdp/iY9ehUwRTKuMQ0ErhhmIEQT7DAswmZT9TzZlvD1lbmhcbxSNltAwoLD"
                "zE0XkHpL1syo16u9mmfjeEPTY6dS0/Z35gE5mnJjGZr9kCDoRHsoQeUMxqs5UJxfxyNPg7q/uF+Z"
                "LFzU+3X2hNNdZAHmhEx0moKuaDE9eodjj32I1TigqJZyoe5vurGogGnUOwUSzT/zKgvqAerWTW7S"
                "WiWLKRc7nkw5cBWsgBhxLzLowAFq1VZh3KRSbfBiT1pJ7mQFgF1Fo7LTBGwktWKHjsSmmaULWUZ7"
                "ByFmQ42aQIxKafcBm3DAabNqxmJRfm+NlCynXwkFT7iEBlD1ex/MeOMCEnZgQyMbCue5r0SStYyv"
                "aqQXDfjvJJNMhQafwLb2tfpCStXZV+dsAdCOmLcBZhaTQFeB/47VBRdT8VVpWtgn51DmzxlnEpgg"
                "uFIQkQE7icUt6YalkveWlX10jnDczmuEBNjvjFDsBUV4Xs1FXmd1bIerQ8m5LuYh1+sTHRCkzYce"
                "D8bksQIllfWGtRUhK7IbNz9WKdeezonyBxxOi6bH7HAX5I37sB74eCopValyddrPpCnqSOXH7HyQ"
                "m6vHwhyqYgK7VfLmFL1UgzqlFoEOs4zmcVs0ufjUtS4+9cKakFaxA5/6Sc5G1QShmIw3bgIXOGz1"
                "aA1mHavcXypjv3R/g2bydcutAu7Nxix+xpX1PO44MFM4F/6jGmQxj+x9NmRpM5N7n9M3coj0FkMQ"
                "iDrGhuJeFwZm0Sr7pueRs7kBc0zq6Q1hmUmNQnXX7MQcZjDch8ri7DtUL2IVzQZKlBrN2O9UtErz"
                "hRyt4vdHRnjYuoztDVfmjrErADPLIO0veOwVYB24nuKYptWqsZ95v5gpPOk1EY/dGG10VWBeVhZE"
                "dvgIyb2eY0+3rKeW01+hLaNC5HjvjPgHiU8LhNrTFzx2cdKocNjYXKiNri8HAVkI4+8KHiHpiQd1"
                "xckWMpi363perAHylxVVlsyg3kCQbFS8CBouz1OnwkH2X1fTjslWThBLClBXFIorDD5zwdemZ6uL"
                "JNnCVtLPf4Vet9UbtvLPeyQhVmrWAOpu+NaUYrh1d/YJiqsNOiZq6DniEYUhIaCUkChY+jPSwKZK"
                "v+jsnbm/DnrVN2bC2QIR5gexjsXLc++bGiSw18ZCxHpk/NnIg59JVJCXEeXA03djO6VBT1e/30qk"
                "hUTVdrKZ0Q48HGB34UJxMwGNPeFlWcIW8LCymzXd5769+HnPVaeloWBeghiTBXgeJE4AwjTC++zT"
                "yTz4auUtRu07b0+BCDGFdoDEr74YJ80XXqRG9kUmxzrMsy5OgZaPnCoN7NHDcI5Ng1GTGn/DPdcV"
                "1fPsJHa0AWGA51oYeHiIu58TEha24nW5ByK7IrPLbaFsQt0CM5Ax+j6olxTctIfqwhaKjASqdmgX"
                "dB4VThzcnWGNwjoMnNBF6DE0LpMP9RvbJVlcLRN4/S3y1g/aQnW8Ry+OaQmeLHZkeaV2crLFMOCM"
                "7XnQ81Gl4eVaYF5cJ82hxn74olLOcyfBYo2ixgE3Uiy4kNTFQ8TOldYud8+cpqIm0O1TqCYgx+nC"
                "i0c7zl/pbuRAZFdvhCbXpua8U8rGcWAB/wijcTrs8mbIhydpoFm9XBtzMaNuGlhYFg77AH0SjmfQ"
                "gHv0D0CQzOwdLO8zCUhbSZTqqJHvjPMWCJWWhJ/74HtNM1h6sOXUt8zsGxMm8MHXxhjDBeB0Ye3A"
                "vautWLN2f/vJAdPtUqBzml6VCFKibDSR78lixVZw01mssJenv4Oq/fpqaCAQE+SYCasDTbxhtDMM"
                "Ri7pvYtnHVAGO+1kWtcOUa53sB5i9hqArL1QotdBQJjCxyzdw/P8XdvrHDnkGJVMp5RAWDmU2TMI"
                "BI9ErbNf+huygnaYHp7IsPAgfTNwaqoXtUW2GhnHMm7v7Xf9lxMGTEPOud2oHKu623L6yquwDTbM"
                "upb9UonqVNXfwHxZGFwOAZ21LFgz8Dv3yj5AcXlO0MT+USvQXjEUuVRkNI4lv7ownOiV7N9jXyy0"
                "h348d3WuIN3TG2VL2rb3Q/Bsxu3e3JMfeujpOrYN8qZEAPImRflwsLzE9h0WikldtZJh8jWOWGS/"
                "ztOus+U6wj0qA78DnDMcp9XZQnglTdlq+kXa/un7Y4gEW5nNJVKwycLKWRLaoGhj1b8R26/5nvR3"
                "0hwZuDGD0rUoADzwc14CltNudVwh63LmlVwkm1DkBEV8Mt94AC6SL+jZHUdXCW0eFfXsG3NnMB/+"
                "as+/cy5nCdBgG16ylVhgR8E6y0Q7lbgJH5/nPWY38JAzgDsQruGWqKouvPZGYPK6jP2QbdQWqSsn"
                "Sb5zxEiZWORB8H7O9Og4KbWuECPy/cnyhiiBHdqhVEUGUsxACRicipPPwypmznhjRUIpV47nE1pX"
                "B8Yo4cT2woDPuNiiOaqOBVcPht6ylvoOvH2nb++obU85dns6zgmysX6bwh2DKrIuqJ36CG0s0pGt"
                "c+GeoTnOkYJNe0bAypQKy+KZ6ddZlM5vTCBpKVzPjsib492bszdxo5lWSBAu42Ky4aRvz3mneS8n"
                "RfEAM9Ai0rM3bD3xMDlcl/NqrwR5WQ3ICDKQIn1g+VNxyyLwLwrLLM7L81H1Zc3v/eJk6gm8snXh"
                "dlZsYT6uLGEmL3dMmO6DxI5SZgpoOBNvMDrGNVthRRnZL1+hT5SBQEY9eMGYk4AAuQb794JF/h+s"
                "iCTrWcv5Ls8bw7oAPmwJ9UN82IU7cUTieOnWSXP8wXk8r1HaAt0VBWBQ7zrYYLTFh77IuCmD9Lau"
                "pX4KcxRkExkPHipuO2VX4mJFcJvUae+4ate5wT7vkBKsKTU5mxlA2lx85Foxu6M6ayZV/XLWe04+"
                "dJChWJlAEQPGKBbYnSvKwoCCBuVqXF3Q2SajAJ2lHhSoG179lkU5u7BG5DWv3bHJqwb5HlWOvUK1"
                "LBjaZSUCJvMoh7T1QsbM5GMfxlFPC5qU1BIQEywwyNl1MWGyYYoDM9jB5HbcUSY56GA5FJ1RVCO5"
                "0EODPqXMLBQEtZPRyEMxfEkQ4ISyWVDINHNnAuhdF/pKxQaRD+36so6tfO06GuC+ulIexV53fXVl"
                "EJVnlVRJss9scrk2fbJKR84eQZmkAAckfDJteKPO4+uCfICantq3v85vB26G2invUhVgDllwHR0r"
                "K+9dKFvHrz7/KLJ0L8xVaQoe8LqI+MRLtRKs8V7z68jtE7laBb3lwD+3A4NkYefujrdqrbCWPW2f"
                "DHdWxqcGMHg2ZtMbgDrsWIh+P0qGdb7COsu0fItXz46GRZuh75ygagJix0DxZ4cz4co37segs4ez"
                "Xq1Ef13qa0O3utiszb91jLPfuyYMGklx9oAeWgSd4mVoiWSpjIyyzQfIXNiVesN5qcNzbl3I/ll8"
                "zlC6lVDvObI5wx968YI3QGxwQy/XmhI/P5ppAMhkNBcdSChxixmxWPY+Qr3XtZTrOqPJe94R6sYZ"
                "nM3PpC9sX6vZyleGraRe5Qspr3KHpRuVSAmoMau8IEgo/BABsW4y3a79uKfuPEgj7VRcKvi+9Zg5"
                "TzOWadT9VJDo5VNpQIR6b+TrMaWFCHbWtIAMuPZxcNlHJz4JywiRYqwyGfIV2WQvgs9DcKhiM3aD"
                "1vMdbns7PZEhzK3WYyyjWEw/koENITvLeO3XioEm16aDtkgZw70EDM2hgJ11mJCg2W9C5wv0du0+"
                "cmoaBRYVTunUwCRp6YttOQaEPVnReT+08nlZXFVfjvYtJSkDLnA0dSGTzr5Y7ybXIbVSznMkfh19"
                "G6aZT/tMNaaKVcEICXcUMSg3k8bIbr2T/jGtXB4VFC9nDGihyFrQVwI+P4GvTP2AM5Wsp14PZ86I"
                "2ICZad79WNTAMJCePUIG5b31lqwWqBX7JMEs83KmMSc0kVEpvjhLx6DRw3duXU1/Cwq3kQWIiMPS"
                "jm3NBbNi3DHXtbZWyXLGG2SpO8+6V/CsG7PsdTRhwnLWWCzNZdiorut5xBfh9d3ahH4AWqROoZoB"
                "4HbMG87AAt9G0rWGjvNMCOn1PskUbC4oL7NmAEDChprWPRYxtGyz2a4Vn08CvFEME4NtVvSeY+vc"
                "TMcQsUqwV2a/cKE2DWaZlzIKZYjvu5F11hTDxEmGTTcplzO2JrTMBsLQ3f2grXMsGNhd4IYyWbl0"
                "EznZlWejLUqQEFZE86DYoiv2l7CFw15jS6nvADY36lkFlNMZOjtYCOE20zwWhgitk6+52Cd4zcUR"
                "54h6gRSQr3ECrRlkyPitSZJNpvjZL9DG5twC6c47kwQIOvaFk6bjaHm9aaFPZhwyOvrl+OgDQ+UL"
                "5aIJWAiCgwBHZvjsMffe2Rszr9RXTF00wSBphXnJM0HHbniDnth92O/XTCerWU8fJLfoMYpoHczR"
                "BJndODk1cAxtfIhgkyxmu/wxn+6CAnVH/ShPZqFOE8wgFjb0s0k/30rm9Qc9QTxDMOEhKO9zkaqY"
                "4niJ7o20zG1a3nE8X2d5BCIfMVYID6LGUwwO2xw1+LXn/ToIEiJW+QxoB2APq7R2THShhvVpsfAt"
                "bMnCcKpnL31fFwKJgJCgQc3Yx9qxfl9yYfSqkezBtKvIhTNhGtgB2fAeWvA65l84ZhdGKv7A/xZQ"
                "tKzjO3wQtl7zISqe2IxTMbSAiq3wBWpesH1MsPlATeMdSNyGC74BJ4RC5fo2m3/qDe/Rmxse0b0I"
                "e0TzAI3rRKVAIL0adTwNuButIPcVWYakEzet7zAjfh1214ry0J0SsuSuxCoVBtFqv7l0tqDt6wPF"
                "Aow6yoDqFmtKIEvtOJpSG8Y97g0v+6r3sxmbrw9CaLX2UIptmyEEjgLrifdBzUlP52Zv8ITbYmyO"
                "6JnnHafKQZbhAnYf6705351ly5icLPTdsUOQCrjuSW0rDcyVirNYBiw/3WH0whZzXxv0Gk48O5Uu"
                "oNsUY3wlwKHE1qQxIJ+pc3s62RuZnapW2whOROdRlFH95S4RwXRxHrvSdfQD5/GsnkgVYXByDCA2"
                "/G2nKz6TVkhhULN4C61w4yVHE2VjElJHnszzrkixxUSDLJm49+wsCmd5uV+uzCKswPeuVIIiyBRY"
                "CPkjMOSeyioG7B0O2Rt9uyoY0QejYLFhA1wZrB1QF4zGVaGf8yMz0Gu2PJMsSgEbdKMyGuY0TZzD"
                "kgl9se9lJOOWRmd2ljR1hyAD2K7KgMOjrXouE1hcmEUxE1vJuNnm5cAYebglQmbDZgxry+vcbMsz"
                "FmvzgLhbGHtJuhy7JH85wWwLeON2yn4UqVbwylxW+V9JZoU01zNvx53YFQUatRJUjnQB212cG2Bh"
                "Do+kdmGPpJ3vZ4Ta9Bn5rQOakSqjnAwQpDZ85GaELey4FXJrwaLBfmT9s+MPNTE1gi48zBQJ7AkX"
                "gnPRgjE3V3aZ5nGtVceMuKWOgleYz90FLMwDoxsKvfUsbv7w7VwWNM/X+21QYwD/QKjmEhnJLJLp"
                "GpRJS79FBAkJe33Drvd1MkcFIAdj+yjbto+20k7WB8yyrOXZW5+dVAtEQWiM8jwAoV0a9uloBQul"
                "+9DOrWvZv2a7Ptxrn5Ovg2IXzR+f4c02pWp1HDzpwfZGUQ4tdjc87ie3JdBGO2UmDt7yYSQ5X0Xi"
                "zIAMMrS3hWwfyhM99Ryo04JJsxgZUhuhqI/BAPTtbDH1fHh9Sx6ABFUPy198OBuIOcf+7B2yXOVm"
                "TtfTzq/nRt9eQZtpepCXKVpwMKpjy0cTJ/UBcaEZ9iw3AAAdzEPuQBrtmL4hCdO+8tY7GRvQIq4+"
                "lvmyOE396LVp+Nq0h4Jo5kX6YIst63nEAeHl0N6Zbr8DeyNKNNlBql/B+VS9YhBOGkvfiHrxEzRV"
                "rTiSqNV2zPhesYVZRsNgBzuZR7ua5Tr1JQUJISUZImGCV6jhero3nLnSKzsFRb+SXzTLSUywRwuG"
                "z4ESURW7IYgItH78sGpnN5JZriYNT56ighbm0o9pKB0/Ra6Ll0jICORxLK5kIEx1F4BO2JlQaeQz"
                "vsA8SseEoxjhseuC6pVP+6SWvaCzybRJMGQ2cS0Fr831QWdc1tKuVEtPjKIMrSoLIwdSpKvCbVKF"
                "XCO9v+qdvTd9u5YbCPFMupLImTSYYO4qQMYv2PhEofGJ+P3VZz3MMs6W/G2cTQGpdOoU6gGEQI5T"
                "1MILfoRqIa3bW+a1Xh2vn02XpFxkErzo2BVhTA+zYb0aq1vJevrq92V7PRkqm+fbIKWMzFAw3aI9"
                "gsOQxYdrD1vN/UTUnTX6pNmUOYE4RjLAAt6MXexd+uJD79bYR6hf+aBPmqPWwFqIkqMWRHWFl6bU"
                "xOCmDiuaZS1ruY5UOIM8pAmCPIie3TuYKhtOTdTE57Ip6+hc5eKhcqqpAvwjGcqUhfsW8CVdTJUB"
                "Exry3rmT33nV7Xq+/Jo/T4vviYgyjJwKJV3EYr+Gw+KFfsqrXbJAn0JwBhBNF4Zd6GAkd3hVVlsY"
                "OLuRGRet+ukz+ZbGQkFIvNc4aHdS8Vi+SGVowTrx1Djf1mhjR+lAMRm1MuQtxEfA1FeNhbFROOsS"
                "Vb9COtAsn66ALpOxikKOubogv4atIDhWbF7f4oSwQ38FCUHCQMQ1dZecXR7hIzMfM1NyJVTblQPl"
                "jM01jLyf357RjhmZLcyiDPryiMpN6TiB2q9jJdhkdwF8t6hgNeTY7phG7OqxiOhOki3TyrUk90nP"
                "3sFAaZUyeQVszcQmrwbth/sHg4S8NtuhVdBGm/QcOqpIZFXl2CM05vvp7mIxnvMC/rbPjNthZM92"
                "6AGU59b7UQNiWzjs4R16G4ybdTXtTAPi17kyPQC5XYNJTgTr8zHpTJF2rOftN1V239v2/RBek/Nu"
                "RICp1IMjUIcjkBgmtqexTgjt2u2PTPx3ykExUIAByLChkehiM1lGoP26mLl9JF8X/k1gTEAftsY8"
                "OhUZYhdMNcLK3ry/4ZLkJq3tJ6Pu4BwzWFhAIIMPp7ptrYDgVVoxEcx7Zf3FW3sHOWYPaZfMo5me"
                "CpzgKsbiCnTb8lsWFu5o/Q3GwztiypGQ+/QpGpuqhYkMOKOLbAZsrdduIaw2tZfzpZQ7kv5QIA+i"
                "CIbAwEwXfXtXrMCIobdZl1Mu5r/OOndAlEnKXK8gdBP7wbkv1FbG9ptdL+cXziRCwErTWqEGS/Ak"
                "LThxMIpFPk4wK2rpdm3v+ZyRAOgdTumtUBaYYE/nEiv66zAIWxfTr6VxTZhHAjEPBtpEd2fgKb1D"
                "vmbcCisd6HElVWZqN54oSd7tmC2pJwQ3syrc/eb952ZtenpeLGyZjOwoW41pk5CqRfBDZLp4iKSy"
                "st9eL+UYTj70ZqDnbJQT5BxGqosmqUIfrn6/Njv7Bh0SCT3vOXfSpQE9gTItBN7YskpqcKy30s6G"
                "q/V+VeLFHCUG6yBmk54JvIexXKCaYpPxKGQcZS/lZCBpy8gZeXcE49iuQMai2Di36GJ9Id3JWspF"
                "Ps7xMrO9qLVDzXrge7LmwiCulp5kFfXYqvcsO1KUhVzMKGo78OHC4UB1cKin3vfa2S/cLqYeTdjt"
                "BkbJYQ+8H0Y53FmntnvRF3xsZ8+nf4KIiwJecWlxkHWE8xMdA0e/WnaSpbw6HUhelqVqYezva9bd"
                "6ce9NLwUcvpLPzL8bFgeTRykHESBESCHARPnMddPHRIW5Pbo7Mk8ffLZcegZPJaJQw+zvwjAkqkF"
                "RyEvJCxZkz2Y7apghpnNhCIqQmc8NR2MPYEHcnNsa1aS7o0OmWJvbCtnuDDojazUY6vfxV4trQQu"
                "p5HVlPIJ4A1TFP3FMBKyBZjIsT1Pgx4TH0EYQdbySn/syUcOlpPWKOPcprvbNK8LKxmWJ9NFL6Jt"
                "TaMSO4KIUg8ueRd8ow49IOOmQjq8drGrB8lJQQEPrhRqLkfEjr7w5NEFGhydPZh+pSfPcxZ2m6Nu"
                "1pnwYzREasVLn4U4oPfoZCXjaj7HbCZ3JA+gZL1gT1GxNXZ2zD+QaOxDnlfyhmf3poCNZOGM9pCw"
                "V/EYafj9qU7mK43N5t7h3KHGzHr2Cr71mszhRD4dsC+S4e413VSkC1nOdn7LvvMI1Y5GSQbNFBAf"
                "gnVV0haqc+10z94v4mJP5b0NOJ50o9jYgMUROKWqFOwTZcOofFlILZfemTtfeXHGWaIBhdpQO08t"
                "8BUHnfdxh6zLeWj+2VKkPg//chAp4MEIptO2adnmkKJZb41dlw+M+ayBcgMzAv4xJTl7bAeCPyxf"
                "iVUqqpPK3q52reBvZq83bzVTmPWP17q7sShZFzteJ20RRtbRJS4dsuEgY6FUbAgQVhlOpmu4lHXk"
                "lq9LGZ+F5ioFMIfNmH1aBdYnKgsBJRT3atyykhZ7XfMdMv6Xrcwc2GRzu97o4FHHKSIP9GkWYcX3"
                "SPXiFBGf+PKAJ31oTfe/94ITwVLgZNn+5ku+rmc7G3A/1eZVkqllbXU3pkG9LlyOgt316v4ctLEG"
                "skmHBNVAzCgEZkqtC/PHtmLIsJemlYsvTZnIA8AmyBmdb4CGc2F1FIK1qR/wJmmK0E0uRpBysg+a"
                "t0lJhTUkkAOZLh51wcezk04y3fR8n72XzyYAiiUZQvtwnnpqsYen9NY9sXTFKtm925FZ6JXw2Sna"
                "ARRqQ2u64G2BI9nLgcglvzUjI5e6HeHAbYEdM29skB8iI5RvMaSDcJvFQgjr+dstqpDPucWFndEM"
                "2QTuw4V5zSuKYsFeURX7THwYHJHmwwNJ3rsvn7bsr6d6oozUxmyCsoNEZKyb9AYlK/XWhBUHWD2T"
                "irBjfYLyLVT7sZWaYQKcYgKc3moPtpDtfFnaua+PDFbVYizfDlD0UgRelhnsGGn9YufhSTk7WFBm"
                "b8cOZ+CUi5DEClRjPcy6l/MMczcIw70CKzgKekNMdiyKdl/w37KSM6RfPPPMqEYg60+Zh6dJ30WK"
                "FBM6fnWrIIE3P6gBOs+OtIP9pHJ5avO5Rw5YteuHyp1E2t0uR9onQLs1hBgddH10zIQzwaLJzgbZ"
                "dPfL6zlBMwMm1BFPUKC9hWO1RbZYuOUmW9A32GPvsBEEzkAUOlyBTqAJZiMEHM/v8yxbzn0+3KkG"
                "XFpRwnQy37uB732RJh8LSnYZBpXren7tOUgA6cg6s/FNZB2DBRcFm53YzZNVCXh7h2/7jgsCOJji"
                "DNYBcLiG63lv3f0c1/bhf/R+rcBMciHgvkxhWIUVYEZ1wUSAYRf+0S2QuHBcNQI9X5d3pKZikqpG"
                "0ubztginK2X1VUI3ibzFfiLQhr3J9NEBMqAiFEFT0RuOExkUWovLh3UHeVfGxXufiYmzI200JRHo"
                "oMPEhrnWsIlzu3mwWGbYhbCwzrJsAC5MpZ3XmD/jfWGBMCxAJsWsH/7EbDH9LfP53vcehj54ody2"
                "ALVQcuHXHpgeE8FKBSJOp2Tv6ChBNIM/RhAcAzbHkLxjMx4veKZMem8eeYxAfNbqXAKAHuKUgRk2"
                "zVUsl4Zfvd5UWO5r1GMVfZ0Pp5PwkPkBTQpFKm2X11G1N9wujZz5dTnb6ZDxy4cT4Ec6GEOLowkk"
                "06mL130hmWZfo/4Goe/r6zURP0juALqLhV6tLrSU/dH4roqZ5R0j+sayElifNGomQtbDOFftfvKx"
                "W9R9tCXvzJQL2855JmUaaDzNjl2Zin3brUD+lsiHbo5skVKvfoJm5EJgzROF8hoPwEzAMkDpHc5F"
                "97/Twn7upzLidjzwgS8cRdIckahPkThbyFL7Cvogh/X08xcYW9NQIpkvk11VwQLYsQY9VtogF9Kw"
                "vWecfW3ubNfGRua5BN2dcZQBDI+KRWsjd2pKiWt0NfNU0dpmGIsjzJ3hJkRDgn5sGqXQ5bV/3PPs"
                "i16v5r5OWndAjRvHbkHXBIL+RYx8qfjmFE/25jwyBT2Xsrw8BSkQWKlwHKS6m3MhDfbucbuPtOTe"
                "N9+RE/Q6ZgxOpkRl8Digu1i8QTUKNiImh/NazvNy3hh+DEVQFoZ2FLGbs4R5R/Vjx0F261XO10/u"
                "eJ+ATOlSuKQ6ABgZttGskos4BnaWrHqpX+EkBxmJUR8LBHg00coXD+by2H/MzHIra3NU3+EOtwO3"
                "mwD+qyezFJpDcEPROrfFhpdlFpZiWP3k3e+OnRmI+7POsOFqzm/NzIqPZsWCv0eUyLqW1xsjTAS+"
                "BWUsMWGpAB0eYrOpBZct9JMse6tea4s93VOONm7fmWeow5/fnNjqKKHVUf3YUwrbGx3aA728uXj+"
                "sSf42EU4KSUgJiQWswSUq4l/CNrIpr22T+BCPP68TyegzhhkuwCmJpZhhMNAAbtVY7cX9ZBB9knF"
                "dAdbtV6o5JB5izSsCacfuhtM8tXoZIvUrl4FTZ01wc1ZHtcW7Dllvlur2NMsZCESKsY6HrWr56FZ"
                "UBBwNhNmQHcQnbhoOe/zOZZhqLKwZtOv7AXZQJiaVkqeimzwcb/59x/L349C3VjeUbNPsT8Ht6a4"
                "HZRTLsQCOWJepqZRTj7nza/F4CarCwWZNmbBMDsqcjSrC+kahjRNWa1ve0tE0FYYS20HxSwVxAvI"
                "Qlspsoi2SWFvzbdYxO3s0MEz5Jy/MwgEW61+K6ZxmbILjFYvN3OP1xdCQWlaAGMGswxVFqtfo1fp"
                "7Q2G2VuGpQDnNKd6TgB+uGIwKXNxPI393PvVx/P1lQYDJTWZ74Qqfo7E4eXpN4lCtkq9nL6t3IpE"
                "Pui7VxugGtoiBaOvRP7kOqPLkbbzFTeuud4XsGWGYnJxZc4HdS9Y3z/Ue1O2TGEXQ10vB4z9ZTKX"
                "FUqnCllxeJnhis3xa3YS4ez7YqGNxIbJOASWlkJl/wFR4CrqJmP1/gR7Nv0tMoyN9RBkGiazBm7A"
                "4Cy64HXGgqGtHuzhjPPEqq9bmwFiArPCGAKi51MlVgO6Y0JcraxStedlrNfZy/P/N/cuOa7s2pJt"
                "/TVG4PySbEz24zT/SRegTuKmaDTRXVxR3guB2Ax35/yYDSsA9jpMpNuhYAvntIQsTCwj7nJ9kvVP"
                "AMdBsV4aleALZkf4W5m64EzEMGauD7Ntv9kbQQ2TKxzY/2Jg2bd1hQPyM20je4XLi2wsGqH3s0vK"
                "yWseYHPRuC0l8qrhnW/ALtIewopepZRyqliftOMp6PLOi65+zEhQvDx/Xt6DIkscpPyRcZEqCOpu"
                "Xa51kYIHHFY7rtXFpLInqj8QZG8U7IOv9/FdV0pmWFDykuG1b8eQnhKk/EgG9vTOxKAty0BX1AHV"
                "a7EXI/V7tqZsRRbui6TP02++1r+/h4YtegJ3psKsbFe1aWNBPvl81kcbyebEYca1ZeV/rm/WgChO"
                "GW12AJXh8OlOt+eOR5ldRNiTzPsH7VvmVBSbyvAm0F7NAg86xkU3HXSMYCfiPOuVJ3Mn92LyfKKA"
                "SuYaGkrXzwGVFd/rshgP10Lf6+0Yde97LJdSmjgExBf8YMYKyzX0xsRB9kN0s9kXswLh64iV3abE"
                "Dd7GTKrZF3FgRUisphTZx8TdmPCpSF44cEXbc0wvFR9nz4X1XNi6SOQX+sIdJUKiNz3l2h7I2mKs"
                "ucDomvIP6L4ibmOA9Nk0YDGfxYW7XYtkWbBKFafVxYNFaz7P0u5TF6Ix+0xbCLcV1q+Z1hSbWdTh"
                "R1Pz0dlbXC7tfzaeymnSNMj4zKTcQUCBgLFm8g4NnLPH2QZI4gcIlI0H1FDGDZNW15DcqGPPdK4A"
                "PXyZKT/Rw8GBx+d73RRsfKnvJgju9gUcPx1/Nz35D2f9BxvfyQRJAMpQ/JrqaLgSZs+oauLCszrb"
                "Wkr7hQp2p1kHASOlU8Dn3I5ryeGpmtpV376v9Yn2W8dIG2V8ILZM0YvUUny/e4lYxK3RVbyW26ml"
                "GxahsQL6/PGsDC8OGNgWXlW3UjHhLEc0K3GechR9NLFSg2yrSGOGSB10RHjIKV0XPaaSQq7naepP"
                "LqON9ZA5whQz93s1VNBjcEKDacn6/CJ0dm6sdusqeMfA1hQIN4XCnDWQoxqYZziS7ubrDPYk/fTE"
                "eCZTAHkY5kYBkMAuuOM8jBFxMNV1Bf22x+1I3Y2bXUBmmAtH7wFahYqFhmUhgq303lLzNOlswntW"
                "oJULJrcSWv114bNUzNqMwf4iDvT0hujz215BreTJsUt9N1VVhgRs+vX0YaslDrTdPpDfgHWV+WUk"
                "SlXyYBKyUGrnEFjPFHPPu5LtMvUHkrmNBaaAsHnzYAhTkrvWVX8HO81cGe7s9W7ldh3NFnlmZNZM"
                "xiCMOjbQegNPlgZ/ZzZZiqBbTZOT+tjJ01mQL7BQLoJ5GZ947qktKn46gx7TmR5+2yfFEvBgaTAA"
                "6AQBwCF4RieBoV1SC9sWmf1A2LnRHIH127Mb1ouXe8GyTtW6AOdX+jz95C7zc+UJWnZ3JoQgUWB6"
                "OFZ0ymIv3OmW3eIIzXTGgwWxV2rMhd4K2gg7FtLAoHR9tWTC1puW9y8zNzJbAOYwGF0S+GCaYY9l"
                "w9V7e/Yc/A1Uz5qpZ0Z/EPrr3CQeXECYSy4Bren2/MywxgJrt8/hdxLooWiOsa0mQmljNeezphE8"
                "OO60CN769nFu1EafpTRj8PW5cDe5xiXHGSPhBg2rr2Qx+i73ci6AoH4fVVtKXnT/KqaSaw1suOze"
                "2S7dzzZB+W1umBfKJBgNSBAXYVe+hKOwb7nvh6x+ZwOOr01tQ5+/uHnmg2JfSeV8UasXepvudrJW"
                "nzyT75b249JyQO8XOuP557L5qlxHr3h7fgMa/Yr7feX6TksekOJByGZcUUXUMG6zY5FHbbT20OPQ"
                "Oc6E7+Ag//s44DsHOIXw6z2+bSDcipUcet7pxPi64WkggtoaI4wT0PAIvLnzHXA5VW7Shiuv53yA"
                "s7ABsKtQjrkHNmk4gNorRrrLa3BPn+VpStwsB7CChzO5O8fBOLgt7hw8veQv8Eurn69YXDO8JtC7"
                "F3JI1LdtAx3Ls2ul5dlRjuM1Z7xSsKgQBk4MCTMt8NStY2h2DEEScaJy6BafKQuRTjOuYTWt4GW5"
                "L9gyWjo7u4zb04M2rh8xFLRGNDwwswFbU60YjADMzj+SdvNNvgUk7jDXyhmdEchOVUzMttah7qCF"
                "00+m/9MXXEDKpw9d5ULT3rdzWQbQaDqybPRkKG4PTd15LB1G0DLk8TTdVWv5m6g/+WC28Q+I48zT"
                "potZfB0yBr3TPPADCvZnizyRgHkN9VGGLJk40Xp2RTHbn4EVRWP6yWy52wSpZV/kWvE3+qUe6Ouw"
                "m88rcgCWicJQpCBYBmeJSKsLG0vS+57Y3/dsvOr6PfO1MZtIlN49PgLTeXDDnspmlW2CstzMz90g"
                "7xVA3qsMcTw76Ce14immFWz+a8HudfMHoUE7OZUqwLBWqAYdpAYNGt3sPPtCWPT8JrOfzdT7ys0d"
                "84ogTBxFQ9H57gxnykfvttC7CVsepR29fSZSdilgyEEtIsFd7oZXPmMKOU0BdKd3PumH5ZiTnQUK"
                "Uc0IimIIzCuGi82SeE/e6KYyL3HiNgbEM2MquIfMkqg2QwEuLhvWt0IcyvMJDSls9Z55zTL9Pet5"
                "OisGBKTnO0lFhTlIE4FvfS24YQ+lZTFZ78SQ79xFBfn5R+LVokraThmwgNCJ/kKPsOV7tnMV5+e2"
                "ss6vdYm46OeXhSV1SLGmrIl3huv6JPtZvswUNdGBX7pSoZ8dqRDwoym9LYLmjb3Z6/2AhA26DHKf"
                "j8n4Ylasu7YVW9zqYZXthurpbmhqqjLgDQjGG1ARZnPhW+kwbs0eTYy9hKqeHcpNussqCLbJiDxA"
                "s76YIkFTlT/LEFrSXu2QnnBGjQPB0wwZsiKjBeYdRVskg5Wg0waq/xmElAZAIxDFO+AiDNXB9A4S"
                "Wynh2Ga9XgEjfLv7neZTNuCTbowNFeHcBRvTYL5ve3Q2kfZ5lvk38PhAg00GhKEBZ18FhOEr3ZvT"
                "F1A9W3DOPp0CHk9qy9YUEaQWUS3YB6TPVp5VvdZ2u61qo94M4OIv48u3HQU4Qian43dYvufze5P0"
                "p7Of1LbPhkgg27cyO3XgQx1t0jw9tcIF8Js7uT7LVm6+hnZiAIER6HkLMY06IMUFlhMrLpLkJfdg"
                "l2xNbn/PtzJUgaT4+TsS91CgNNpV+JoZ7NMzC/1w/gYV971KDghoRIpcIz/LanHZFppivrNs+83Q"
                "jTwEKCym1m1AjpQp2Myy4EsU9ij9/rHHFv4VONZK1Isq7QU6Siu0pPZHM/pWb/ELmfZGVzSco589"
                "gI0R0IDsgcRxLc+vY4dwnuQFNC2366Svb/ZJ8o2DZfAAXG8fpeHVuvbSFyP4yu4uW/0BeO/7pCvp"
                "ALxnrnmJjLDARv3vecz/ejLl+bLTWMi2vxzaWKzP+vUGzIBD578f6NBwv66LFByjGSjt7n5o404f"
                "4++JhoaKBpwv1Q0bCWLwTKdkBB8a6PVp9nISMzGTHYKWyJNhRiUQGGvDGgWHSYv+yk9mR3NdzlHd"
                "5/1QA4qP0a8sBklg0Om4fi+2WGa8jSHr09QLfoKdEXxOn09EPNJrB2rYYzls1tPBcTd2MNftLJ14"
                "dq37/CJ61oPMHB4FNCVWIPoieSD5Mqnv+4Zu0nwI8rMx2yEgPpTFc7mC5Hunr/Qed+qQNuabFiBL"
                "iFr+osz5hcEF90D/g61i17/9okTuexPWpNQsCI9PzDysOMDzrGYe+A2vA4tBnOfF1dB1cyBAuevI"
                "nV2AjoCZTeC8I73WRXQl/608zUuY5rQUtMlwZpMRu55VbQnlsPZfexZxov1WptmGwyVA2S4U0iyA"
                "eFPwRj0NTTatPViltpRyn2ZmiwwHFO+FCl7LnL/jHS/SrRnO+W3aOnuQcnM9tLFdMzDODGFGRult"
                "NyBMOoZpSg1hz1JPUvYmgYAgyVsrMxquYLMWOJVFMH7YXh/TYA/TfrJZu181w6iKkb1Fsb3FdQEu"
                "pCmQw914LFtgonmfS2ayJyOZAbu1kYk1g702WamK+Svoklloz5s+mWyCqIZgWBQBOiFripFxi9ac"
                "HmtK+UV00M7yVx35Wxh4D7C34C+ojXHktHwfxBriPOtRs+VkcgQEnC7OjIlt2yzkPfHHU4U+zHZ2"
                "vSZfN+nUYTbAdlYsQ/KCZQlZK/2m97MX0Yw6o0Ahp0qMPBxBPQJjuiSx3LA66xYS2V8IfTeJmwbP"
                "z1/ysRhb9JS+a2vxFJwEaI2l94jIzYbADX67g/xpE6XgKECQsOB5dIjJfll/q7KHeQqT/bnM7Ihk"
                "yKhfawNWK8cujK6LFBanX227Pz1kCwyJWnTmFUfHqXVx8yyeyrdTgzhPPznvmABgKwqrE0oiA1wD"
                "i4j5Xuri4Wz09zLuu3c2wEfAPV0qgzJElE0ctJQFYnTbI0dGGXGKlxZAd6zSYLgn1/I0wJtYALkC"
                "FkISr7xW+izr3cDSjasnweudFz1rjk0s72jbacdjhb562q3izK8X5UDSroWRDaMgNVtAZWxBd7bG"
                "n+NRM9AsDhm14YztT3ZFrlGgGsafjySbSSda7qaVfq9w9fGRmWi1qK/l/DB9UQrBZDop/mLysfe3"
                "XpK+fVYXbQ3YdQwXPu/Tml9bWxjembsUmNegryaWLTD1VNszcaq5g6s87VJ8iOJgupJFFrkX7D2u"
                "drtPbSuMxcEdRFWYYHiZONTmDe+c26WVfij9/hd9RzQsQOaqo6lZBPeCiwgzO0wFTzD50bpeCQn6"
                "9h6asTVBxI0Ec5YNgF9V4Kvubhjl7gOWRBxm/mKRtmGr6kDkKtTuPA3MMXvgjhLiuPR/2B7sie6H"
                "Bt24R6sGFIWD0ozH64B2pIYVhVAi0x6eQd9F7crzueVKndVJBpRwpVAAKSDewmF1UWGuiD4vLL7w"
                "7Ac9F7OnEwX/Ufph0d3Q2feqYeahjPEtWp+llWNC7MlTmWh6lEx8b3Qw8MApTLXqQoBAryVNbvda"
                "fD30AGsLS8YHVBH51Re6QsjWtIfTmNLB7D3nA5paqwL4UcWYzhLguKzhwBuD7/kLgMZ6pcXs/hp+"
                "p0jqSF/IVPBtt4D3UTTMns/31I44TT9YwW8xiYMJAkyUE4Zdf2+9xhSD0pXVwlncvFXbYuSjcpPK"
                "ritAaYRhuumJuXvKCwstb08V2YoKQ0m0pVB3EYDFZVu0Qxhu9mJ2swN4qzdb+TeezhAEzabymHrd"
                "7dYVQ7Pj1Y7RF3v7C72l9ovvegWd+iJXxK20m7Lkh1H4UCjgpKkEVOIilZEjAAKsLbLsAvJ59NE6"
                "m20lfi1G9T/XUUdD+PM5ZKBeFG8t+JrhkQswD3+U8g9gut/r4TrF4oLYDl3Qo3DFSRPdhzr3Llvq"
                "93KZXlBOGPPJrArW6bKQtS+wxEMeRhyk/WIct/FkSkNBQlTawDvdfMO3Fg6JMvlIvhvy00FCs50G"
                "sF44JcgGFac3bF6LgnOTLWjzmsdJJ+AGsyOGD2UbWppY9VFyEbOYQ19EnGbe3avvDd890PA9rjnX"
                "HDNQFE+M9flK0Xd7vb2/3GObAUxCv2hlwRpYqwIFHy+ZO9sPebtbcYiu9gmtFKBQKgM2A3Gqg5U0"
                "rd/hze6PZ81JP5j9oLprtssA73hTYlqcMh8iYTqP5YK3p432Uka58lRutJb+dTZtUpQEENGySE22"
                "2vFLXgaSijhOuXAD3cZ4NsTu4JBHjiBcmN3hizSM54vOXujxN+KDuqG9JfHd9DK/gipmZltrFTfr"
                "hT9Ou7W13BkWj2zEz7VRMhhdQI9SHIShTXLRpdOVe/i/F2sDflREpzr1+X3u2DItWWXBlin0cxl/"
                "ZQdcgBkwGnGiDk40rGETutpiB0yX7pFn76FZkQRK9+fvyFRJAIiSiuMwRo7LVK3dotGPaL09bmDD"
                "8ztCpz/n/do1c2XgbYaWxKnzEU6XSe1sZznBSRXgVQ3rjMgYlEnYGGi5mBjr6E2J4+y365F2NpcF"
                "tERDhbloiYAkybDkw2BWy6tMauyuLcs5MOSkUR+cso8XkRfiw+mGBB+YhlJhmST24PdDKXezZb5v"
                "1a2C7rIye8uaCC3TF+2QwoSrkmzCleTxEKHpAhPYBMvbV7YL1U2sgH/Dh+eFUmXv9bQf4Hp24kUK"
                "MKnHEIUsThQwZhalJ066EnmoB32kfp/Zf2/+DjQfopT2HQCKF37g5hj4rF3oeygOit9zElALwhuY"
                "KWcDU84xcp5PPlYgqcIWnHkQnTAN9QZvuI4GA9/paAucC+Jmw0R36TSHIg8nCM226sjWRrFgAb60"
                "LYrNhl0ZhZbJZbt5jrQzfU+Uu+bX9JteFySp1fTdaDNwXnILfZ9aOZtxNqTtIh5M5MzAXmDTik/z"
                "C8lhLffPkLamcqPc+3gJGaP2GJ7Mzxd6LBIc8N6yGZtZOXbF53IB5+U7ylWtVL537btkqVqgYf15"
                "pCO3kDjSSy3R3jBpcqRAuG2VybmqDkad2GVde2CgQmVjMaTatarz+6d0Wi8lEiJSfF3gW1/gihNq"
                "t+2Fk6RP9C9YiBQYBoszJut3ivzHnKsVOMXhG1+FXmLWK3lCsxf+++oTxSgnBdgFKWxYCZ+Jxx9u"
                "NDWy5uE7fvbxDLBi106lsAEBCA6q1ZHSNs/5ph/Oemuf+bUrGPVErVBgCqDkxF1RdMe1pw8ZBHGO"
                "R0NVZ742sA1+vmIMDQ05/7EjOBKu2/RFnqZP8zBGe7K87GCnMRAz2842N3wDeVnYhwotP2zlX9JM"
                "K6jck5l7vB2onwYfDY/kTPErrrRSrskhD9Zk3m7zL6WNTffiYURuf1ks2BxCkXqnoTNN7xdwbigO"
                "ASFfOrP71Y5WbPCpbFGw4rBWukVvdh+Vb6sxd/R6F2YNBJz+jqdH6otZRwZNdW9+cq45aXqAcLOU"
                "2i+15LpIqmy1LhKEaIpci8Ouq4lRCASjG6NJSBQfhI9T38K6yXFK62yR3q7kB30pSZi14xFgSBxM"
                "O55AUzxIBtN2HELJ5dXs8xdQvRnp8f3tI8jY8i6T8UfTgJALMxOyJw6rLHRh2c5CyWf2NTDI1KD4"
                "KA3Y1+DcrfSGJ5mZNM6j3S+L29mhDz3Z54D5yhA9CqjYccKIui1k2o3WwPZr2ISPk8wdOwYYclh6"
                "XtMZKrZXCpZt+uu7zD6ffT9F6Ot3faKABeh8MkPIENEDS2WGInPWkj//FPRRnu2CJgQKFD+tjO0q"
                "ATlBse2q4qARfb7pThfv3e5WbW55hUCWUCnMi14N9OjmixS7Cp/OaHR2cve7/apbYfMgbSRauzbx"
                "WLnSe8QiHN3pIXuPcxXnrE0Hd3pJZn/egLFlJZlpiztIKi3y6Hl62zuZx4GiU5OJm/cA5wlrpAjo"
                "WM2HWrIS7V5/sJ3cyaxE5hYvxgySCpAhdbyi1I4nct3ol72dJKR81scB15UGlTkSAPeemLXrC0Fx"
                "8Hbqfjs3YUNsiGDvzNyjAgb0okayFotUb3alpqUc1x3JRCXTkDjuIp0ce1veo7TZedZglQhjmrqn"
                "RPjP5QmSIm02FXwFHsvEnoGKx+72aGrJHqMeh55Nxh4RAHrWKdp7Aokh1siUYWadZomp00dqR6dy"
                "Mzp5gNdcqDto3ql7x2K4oayeelWTZXRp8Tv3vhsyhGGF+rzFoKSvYIHui2ihiptK0U4/lnG/dGsH"
                "sIs6IaHaSiDOHv+X8xFSwPO0XugLKK/c6PfEoytQukehcsSAE8Pwba6t58o7QB9mPWehnvqtDAw8"
                "OkXSDkRLwB5qC198MulSs/2JF10QmJxxVaJ+cqHQbIkZpg8z/j3vfwQLCxRI4Yw4AYWIqcMbPcQw"
                "ddO8kVtLlfLPwYYKZK9MbTR4Bp8rTZzcImXRnxf+JC/CtO8KDMwKwhcpJ0sCoUdbWFmw6/dlCGQh"
                "XSr74UIb2aAzlgeoNynZTAWjzcBWK5UFq7g0unKXS0uhnfjFb1GR6gz0DKV9aySGeYQtzKqVrd/F"
                "/4jPCkUqi1K6bGDyV6z3iLH2mUK6SqVnSBL/HNwDkHxeggEmIPMvlhWHLlyA1llb+gAp3lwl7Shi"
                "0RyptMbcRsgahCfGz44HvvD+qGz+oko9H5Uxmc01EMQ4ogYWbSbYtnnHxhZZAN+90N/QdliRpDOn"
                "EFitU+41IFTwRcJy6fg8m1f6Ed1fEN3I2wUyYy2Mt7JWkByI33dcyzdhZbGq5RfV0o5qO4BeLoST"
                "0cRuxeTaMXfG+Gpe5T7f1c4IHsBMXSnNB7BmaGLNh0Idpz0aXyapXvhqfq/Zno7ngGZbKOAZIEEL"
                "nn8s7ID2BcFH1U4qFCZbYEmUB8x4VVGopeAMlxjqnbkgif9uXmqLtr6bPmNBo1qewk+Ae6hhJ1aF"
                "Ahqpz48UyzNVjZNm6slpOhJtM35LZNEYcozZ2/7OHZxl4rCo3eFvvdNKvUFGKXO1wvNCl2uijxGe"
                "PDvMdHwTZQR9E927JtrwYRmA8hUz5i0HxIQmWNuFQab+CJZjqtpO6w5nbhcDUG1jyLDa2i4yUmLB"
                "KC/vxcr6RK+I5f5zHX4EtO+N8bg05LU07GhTzD6KZEEeauWPbNuGG+zzzIN5LlEXtHguvUXFsZZZ"
                "2HLT5CzM4/Nx9o5Mgk5l3IHqaPHdHCbCmWDbKpuUMXCIx6II/PsJUlLMYtBbVl/kiVW8Xc9O95Z2"
                "SSx3G7sHxINqcDoakM6GYWdWFwDoTh+mn6MW69eVpjOjOAXrDIuGrZZlYV2lYwiGcOkISvuz7BBc"
                "P8bkfSeIXpRFYK0vJAo9WL/QECLfOTvaMWQgEkVPYnbkHahhFftW8XG2Rw02flHtH+yEJrJYdAO1"
                "xsi1QWagl8UnE67Z9FmhsSEZQ9579159pxcyhIQd4pTFrQ7MGQuSwiIkNLrSJWc/dw/tjIudwmoL"
                "igjFdgJfqOVS6WGcl1tvop2NeiLJNpVdOwJRP0eN9AVP23Ecfbyt8uvDlD9A1kWajxIMskuBocBK"
                "XcQqV9irl9bY19zvVst97wJGdfuAI2wnVHe8qtSAku14tMo/mPYL0vuW1AMluAxs3+JIO6g88dwD"
                "ZwHHozba7+IX9XI3iWPdwey9UoA+RJ9Z+F1SFjlNInSr7nG3bnvHVQCo5Fr8Gvd5jPWmiD7cXz7/"
                "nGx/6Xn3RbRXJCWwvBRh2swGQnEWhL5YpLL1Sj+a9ZDS4/M1ZEAx45XZr6Gc1cTTOG0LjXFttHXV"
                "r2yFbjlJYHJxZrv23tx+jBnBr3fHMZYPp93+vr8LupXpgUhyxkhmBhjm8zgOF+7eHY89hCXzaewT"
                "tL/0C008BBXc4RerTMXszYoR2s9/wIu0Q04KO2SClQJqzc7UlxWNiBuuh6AoTh+Dg0ocpf7AerWj"
                "1lQAkXNjVhcwcjHweY6Z0HRSPIwBxInaHyGkdAQtvpirunABS3H8shf6Cgo/SqH4vA5qoLx0ZovR"
                "4DwTW9nqAjYT1dixe8StXv8tNzUKS6fExECOEIuQ2t7qIqmFng1HnvNcTdIrAeVdG/XFBBIuWejb"
                "31/bWRSostTN4YHfPMqN5dq0jSxAmh3CZIWhh1MK/mYuFugmtOUq7g5X3bnRHUQ6BBXpgNA9Uhbx"
                "qotQpp5BP5+34+O+18V1FDw//uO2dS1w8PwbgDKpN+X/MiQuTzPL3YzdDYxpoNUFhyYHmyCccKVV"
                "Fx6MSsuyU+4Ta27IjQzEqUpnWB5DM/1xb4HVcKqY/Pwq2tnGPPUgknz2TCISbKe2kyDZW8sFcbs8"
                "snX28snTUjiZCV8RgIKSaqKNBZ5mpklfsHVpqWZewWhvhVV+Fh8B7VHa1bCRLPg4C47B+a/Xa32c"
                "J2kJs30FWE72zrgvkI4L886eV1dbhCYXdt+beeeg/fuL3Np8aiRcnF2bd+Z9ETHiqGDvj/42ba/P"
                "sZ4lIE01HQVkT0fr16ZGFTusLARf6FaUnXTkPj77qzTaWcw80HNQICkgNLK6CLMLbBLIUulPZb+f"
                "M7FjmW7gJh/ChG3OhHY4f4uCep/66vnZ0XAt/zzAASzKpXDUUuQGWvTkiwVvMbYkqvKLIfv3uq0+"
                "7yNlYAoXG7W666J8fo4X4fJG67HrD3KENqbDvaHpMKUxatsCTfdFVEvQc/Zqp8Suk9mbCIhkEobH"
                "hcZFhuFRjhtzebSgIbDVT53kDHEE9pJixlSYINzKqi8WFmhSZC+vEH2ScVSqNaMTDyzU59KISlkE"
                "eIkRzDCbsbeCtRxqtPSt7kvftmgd0wQH1JZTU3bx3QTq975sahAYnwriPOvJncVMaBSg0LxK65DF"
                "BSQFF+7vgSdxmO124dbGdQ5EcEW4Vx0sgCrOvNGy8KMOPhhxmv3mun2HwmVAf91avfbdHDKLqadq"
                "sU1TpVcW7ZgRaCLN7OBCp5a8DTXnGDHhuTAGtBLshd7k9nf8e0Eh8psXRjAMIn4XuQ3hidUcJWmM"
                "TNO/4lsZI9XP9zmDfUUEFMcWfpx3I48QGqnZ7N+veR1Mh8ugZS6+maifhNPM7HUBdA8P+vn0s/CT"
                "z297FBTdwFilQYRdhx/OVIiM0kcGfwPFqaXF55scdECldcasUgUgZComuWtC8YEVNt5XW/4BF6pW"
                "gZG0lNEPnCbsJ2s3dJoZj3fTsD7N4wmqMy8qQp9Uv5iCgQNU3wy96Z0uNLKjtVv3vDtJ3jI2GpMo"
                "b2rRC6YdGCSjAgnZ9miNXpq3fqty+PtJOwi1kigM2QhM2nvvC7M5DrVyo6WZ/aT8Tb5nSoh3Jgqw"
                "oNRpzDxpHTNPutHO/S7nmSczYBSwr0i3a2kNorA9f/49dcVvZyvNrucsAhMmXO0gKZmJtQJFe12E"
                "CqyIuU1oYGG/wkLYiA2aazrAGM6YQNra5nW7L7qgKjiIyRp/oH4eGjWRwoG5h1dmhlQF6LcMf0Ad"
                "+vf9v24j4kjjdqzZTpYqkMsUkhcF+nTsu7C0hs2UhWbn9jz/hM7u+A7sqYwy2wNF3SheswVeC5VG"
                "Kwz7lbZoQ0w8DQtDlDgGvOfIa4WHxrUuQiuz0sfZTlqnZ4cpiDPBtJjNQfKaL1jZMIvaH+3Nrlqf"
                "Zv8zzL1EZ/oOMIZWjAqmc1iK9CbazxqkPtItl2dqpZx2A+6kgXbKkA48QhVDDLthCY0Y68ewIn/C"
                "j5HI3y/UWAmAs3EVqt5tsQxW+vncB2d/PssNSD6wD4g0ykQ9f9e74gmdJ/x8ZueP0n6ANttwUivQ"
                "0HilwCjoPtJFVK11HCIUrFNoiJf+eWQ6YMVRMk7kZOuKOTPF8A6zD3gKcZxxu8RrY1sE1hu1U4PP"
                "vt0bORzH60v83tnDzJv1XTuNpgIycVHGSYAEC74wWUI1p+bz81ToS71u1/FfpzFNCqQUQEBypmsP"
                "oIwdXqDZa+5u2JIu0el7qN1t8N/hJQgwAKcyxJ43yPUTfU8cKzkTs/JrsIDNYQq/r8f8vkIKQPIo"
                "nZp5FsTXjAvZnyKPNnTt68OUcjf/6Hs3wejuPi/falxLaTGsPcyyUH4M5iRxlnJc5WWT9DXg9X9z"
                "8DAaZXea9CwnDfbqGkIfqP5As7CxMhpTws8rDvWLsGeJRSoTltTUxoY4jPync9POybATSEAasx92"
                "m/dDvng+x1M1PU5hWXxjrLD58bzNcxlAuq2MS3DcvZ9j0vHFrtCiIf0hnS3hJc6B8qeSTjD6MNFr"
                "Dg1TrANp2CL4op51trmUPKWomR0lnCJxfBQHS0zsHOpQsiCv1pJuhqQerJGm6SKB4HEM0wOa1Jte"
                "gBTr86cXVgw/gMqbT+aOcmFq/FekXWhMEFtt82cUZ1HneJcnF9HLsB70mR4maX+/xaxM6kAKsKtX"
                "W3gLFh3mUDmtT1Mv7Yi+H4BMeEgKTrNSEcogbBHruHUoMiffz/YYVnjiNOWkvW1mJGpgPcR9PcF6"
                "COOfxRaG9W6s72VQzu+rkbbEHwlM1r0x/WXmbuivKjS+vEb09PRD7VYN9456LgARaYAe9t0a2K9u"
                "Kzl8OD2VU7+9tdwKYQNmDWqpDpTHizxQj4YfzLc1iDjNODoynhZIgmbGjCz+LW3f8RcYTr5pA11O"
                "nGeeBaDNZvAobZHjpjTkccOrSxEM9LFOT+b0MFBucquDMWc0hp0CPOtD2DJ7OnOBm3q+HuzgQ6/k"
                "CX3ZX06/nGoovpKyX4IQAhyCI6uIwGErJM6y34cs3lgMIY52MOZLBIUdpzC7gEoaZMklnaBsVo7b"
                "BT+faAN+dWq4mWhrudBy1o6zMbzQYiSTw9qZySqjCKg3jak3Gyg34YUe1bF2pglL6DPTswOPyfve"
                "gEghCoeOBLFCiZE+pcMKSV6KNPoSMvuJuWDjGR0Qk4mjyC4mj2BGhTaIKu/PQ+/0Q+o33+tbSDQJ"
                "sG+zwYXfHh0LDsXxUtBLby+ZGRsnNmS4N2/Yv647AUaSox+2+TuPO/bUjqE0zxuL3RDZ2XDVz1KF"
                "jqacRZl3HeDlsJZTGxxytocY3WBaPet0m+EqwPyj2MXyMxwHZvTE/fqzAGaFCtZ+0F/uHGj0i4AF"
                "YHNLPP/IUrHtWjr/eB5FzE2Hc/N3PSg2p8V2c6QmuJa3wUNen6aX86XSTArfEQOREXWi7yd2s1ti"
                "IeLjDZEjjvQScfu++bGDDNvCLIRBt+l4yV4VBje1h6Yqe5z6A+vLhmpBEcGvMdyKpro9ovvfM4X/"
                "faCZLD7J/JKXaIvIO6vnO3AOWucu+bZbM0XF2cD26ijoQ91PHpqd6A4VHmi5hTILxwXLBi6ZMljy"
                "z0icOgQ4/j7/wYO5jipi+MliIh+3KUA8D2uUZJaXA0D7lZknV9C6B0YpVRfUbGp7harTj+dh0MIs"
                "1BbM61yIEjSB1SCwTdgKjFqW1yNMP6D7EawbdN6pekEL2HckxU0DDG7FtGNrUHus+Wi0d8MPmoqm"
                "NphEgYLEux7gXa+GbcI4gzWe/XFjn80oJ5/NKQQEjEJaoULVQSm/WhxVXMmXQh+m3MwD2Mm6RDIQ"
                "KppxV+xVc+UbNLqED/33yOgKnERCmTBrRfuihpNzIiB+zh9KYz/iUkO0U3F+/mg2xPqJyujngONa"
                "dEFOwtDo4vRr7pc2G/e5hA3kvQzG6X4OBJ6AvLld8xmd02/77Qq6DbkXmH7YIL0sLOzz6igSjo+7"
                "we2G/ZfVTRxmnrzRZXaYKKKEsQlDb5Y1vMZc0RWSHh9HPbkWtslSGHTqSpVHwKsR2J1lUvDguJeg"
                "D7PdDlHZuIZQFnhhdMeJQl8U62Rtwe+LRnfp0f99jSQopXHs0xZQ8/nObQE/bRXTkkydXWlk+YVY"
                "YWPAmQ0siai84ACiL8WKBcdAr/r8GFRWFZ9y+7x4a4+JMgxCnZl6gBjrRVSJWcEqOhd665bnc4nq"
                "RtJ6bQzg3MCiyHBuoxpmdnYPtpBPu1B3bgE7PzeaYJbkFteud18kDWbmAoeY7PWe/ou92/elPGiL"
                "pGteY85lwEupyYK/70nbtDKuLYb/c93InijUujOBOmXbivm8lBWnMLe3EGV9lnnp6/mf60V8AaWS"
                "l2CqePBYOsZVlNaXjAUa35f19qv9e+Qc4vy8JX4LoayC9aUvDEXYA/PFR7Md9hpM1Yh+UY6YgZgV"
                "i936qi3qSn81/wGIe3IRVWAhtKFxw2eKPp/esSVTcePeKpufZbWco/3MfOytofedOUpkecPM6Dc3"
                "dTaeK/RAqcr9w+O9PDJDLzyz3nBE4fayiIXAZK+Wzrq1qv5Af7yhV5AOFuw+0pQWfVHdzR80a4ER"
                "NW9a2/pE7T5f5k6DqcAsbEPociEqD0vjE5qK/id7nZ3F130I96f53MY8qaI4HSYRs3bdTbiOgvfB"
                "XelpUt3fEP0/eLSdSA0ByaKj9F5sLudTucDeAustFnt1Go9W84/MORWxzEfEyIIrGUCMhOPC0xSz"
                "zGnMfq2nqDTTAScAK5RSr5muZQGlyUXd/nzs2flmbcc69Em53oHnxe2iv82wVttMcGyO8s7Luq+P"
                "u2ljqUDokRfBPr7Y/ToG+5gI2/W0cpLfpROUJLh3mO3FeG4/by8W2W2JzzKEvb+b3G653NLGoVuc"
                "WK0pAk75InZoMRd2NvzSmh41A0/EXIHU2SWujTM1cHS9+ELNlbSxpdn9YOg9gBfIDdag9hbo/mn4"
                "/hmI3el3szR2Ptz8Bzya77UJKCZcGOJUU2S9Euz9x6fZOxssONr6G4nGWxF49WJHPsjnH7+duFw3"
                "d1xlvvkIxGleaYA2wodyarYE/c/Qr23z0ERxcJsZZkm60aykVu8s2zeWvYBJQeFSgM5wVWs6Xp33"
                "ovSV3k7NNyaX+fzmSQoGDUJIFlMiVcNjokLv0lo/aqv8PHBTNChitDGgHV/ot1T6oh1ns5atl9sL"
                "9u9VxBVlDTElpgO772iTp41k4CzwoKNHuhyt12cjTCBwD7W8tuCNxBs0K47xE7wspuuhb+WEylcN"
                "2HyTqivBlge7gtQWT2XPxo43uh10XUwSLYHxTyoT1vSmPn5keMhiY7ZIqubFmd0PO6xmHnRQpz/f"
                "MMrUP/9kVuxisVoTbs58/HDiQC91PTtuyklTDviGHlkvzYSxn/JZzrTF/szo4zzLj/v8dBqSwxSm"
                "NALGi0UsvYrh0qi3Sn8467n5+gwTKegkiTtIgc/XE1M3x10/u4Pe2XXEUd6PRtgJuUOZ3wzrrAEw"
                "QuJMSx2kKuCjpB/Mfr+WcOM9B8yjKMLcQQBsOK7aKWa3LPY/tHrDSzl8nPa1bdqCsvmq76phnn+v"
                "xarc2SCCseA4xoGeXOkGOT2MNzUasFPisCaPvhq98c/n7ZCEPcYZ8K9oMlKOCqSZuthbNAjik3gZ"
                "Low9UPvB4mIH/C7ABOjJfEEBfNNkoRuWhtui3pU9UP8Fmmun9ATKzIFuXdzwIMU26yIUeLG+CKWf"
                "0Dj7CZ2uLwqgJXRl5u5Il7DoMx0OQfzZuHf6G5pX+szv5kmzwwQjY2sM52zASjdMVmr4+/mimAd7"
                "lvV0+Tl7OkFQ27PlWFdMDW2FFiQ+0e4r0i79/WxXns77VumiwFNZGqNDShGg9mgLIyBkx8VD6Bxw"
                "L5eoCd+98BtJbVaVkc4UcBthn4C44MezsPmWLuXwjG4yRC6Ij1IYGB/apdfE/WZ1iI+zop09T7kd"
                "u7nzqoM3vVKyGRRLUHCp1PGb/jAz+unU22EzG1Qp7YCDxDgAKzAOaF3MPGHIpTyasa5KF7v/Xf96"
                "IdzBi25ORTICRtcCPOENqpBMXzNmYY/zNEJuytAPNPssVGcEHlDM5BPFoK5HSqEf0Lhyr3+dAz67"
                "igB6YijgFm3R/DB98e0UWTgI6E9nHn3ZZ8TijhJygjpNYBGqCx8BnIK8QtVboc+z3qxL2pQcAnY+"
                "tX4DOyPMQaqhfTECYR1XLu1WKsqWdzr8YtJQRZCuothVuXJlGKvyGhD1vWtoazw3iWYEySMDW76Y"
                "d4KkS18li61knM5W8Fr+AuBQi171oVegQcTJYpINI8+ys85+Vzk3nJsVSMBArd6ZpOUOBh+GDdTi"
                "+LOpSrdDqueg+bMLXUGiQ6Huc4DiW6gWMiDoLB7R6CtI7TiKb2ZoAzdRMGRYRPDAAcEp8DizsOI5"
                "Vz/ryZh0QkCdVJSJxwDVpi2iQgXKY/1FL2cHnBo/uNM3fOmSyJjO8GWy5Xa+0FA7zw5URqAjcaBX"
                "tHP/uT7eBHKFKMwNVEGE7XhcZuPN7Pg2DzpVyLXe/ppv+TPmE7kMuwiekFwQURYptr0lXWvuS+du"
                "2mIAsG5hVHMJbP6GV8DP7zHeYlgW+oPZT0uNZ0IagDSMkX98wcymCzI5Zj+/fVrrE7Vyt2V1J24V"
                "xV0pQ3kHw6OA13krgb+axeilusnRuebnOhPN3RlTwUADf+6B4A2UXvGb3qSw63S7uwfagZtJdmDz"
                "L9R9DkIsF/TsirVdMoZLxGHeCInbSf9F+MKkdkEOZu1VcPOjK+4RfY+b38+f+H5xAYpMCWXorwaC"
                "w/CYI4sbLNbHCIU4zEtboC2J3GfRdgcwDyejasGBxiJM2RoOr8xKryotj2s4Z1YsA1x3xngpoBEa"
                "susp0EPxNaSFnrpbPcmVmmUKAQMRg/NoKHARJ4eJrWge9B3UztraJmNNII5z48KuZJ/7Ghjz7F3o"
                "4+z/lEIhAfof7hLy7TWQrWBnzVgOhXu5/0rfWvkK6CgLRc0O2V0EGR64y/NPWukDldN7yumBgnVQ"
                "OIOIBHWS4ms9OtYkvARI7ArDL0Kz7yPBigESklCx6cCOVXEhr66xONJgCyW3s/PNieTQkf1SKXEC"
                "mHwYBvO5L+bFvST9iF5ZC30ZbzfbWDrwuRRqWlwLgsjZQplQ4UiuGe3E8jgM4PwMoQlgZaVAU9U6"
                "EM5gp3Vv+IbXTi/ZPA9VSpPqvSI/GxN+EzV2I8M0FKs2Szr9zax/w0LQwCeTcWDVBAU8fiytLvhn"
                "0vhbvZ02sM5m7w6km0Yt03V7+pE4+CYeLTvbEnk/ykGbqbQBJ0mlMktLARganFkrDXeYL55kZZ/Q"
                "KEc965/91Yb8ganXCF4jEnduuAwonCkZ7EY95Pi083tSn/vFlJGFREGxZ6g8Kt1mht4a17JDopmf"
                "o3Zmp16RrRpv2ootMLtaC/2a232ame+3lQ1wI51Ruje0+7VFWgvco7dH6Sw1fziabiT07TSUI43h"
                "o2Kmc9XRXMglC26XieKQb5rD6XG6B5oZMUC5qY0JTY+qu9N3h3uM59fSaUFXnIXK1e/XQjY+advm"
                "AUl8msPyNzVdBRtR61FvVbvv7NQDcFKKMxEZrfhuKpPFSoH0fjfWZ9nOQvO/9/mPkmkxLEa3OTam"
                "N1mA0Ia8ljjN/gdg0A4Y5UqRTQt6zRtWKCxkM0OSsz7LLH+lZkdPZ1Qqj1pApl3HOqTAtebzw8q2"
                "6ClHas3pRxNBjAvlSocW6oZtGAFdvy9+D21TTb0fYrx1CyEEBYPcHSDMjzhOK3jHBpsg+b/Gn8SB"
                "/oIn9/WXs871hqbMLVTb/Dh7xQa2jhn6xrJNPf1+uNTOw6lAKVcGwmVxqW+niJklDqLWRsMO8xJh"
                "+0Y2nwD8ro2dzeJEBQyLFzikWLipv3jd8xcnunUlIVxXGvWQbotjrVou3np6/J71dkP1xjrDoJWA"
                "aTGzImAXtrpkwy1mOpvMNtCh/xoQLUB9GIUKWi3ziVJgr+WzgsATkEhaopD96ICuzh5PME6i+NBA"
                "fIifzaFen+rgld5d1rvTVjcSA0GpVFpj5AnAsYoRKd6LwbmxVBpDUX/gGdpRe4zW4+N7PsDi2ze7"
                "VWxo67kAUTR6MVT3jUNbhdIMCw0M1VQ+KKo8S+KteiwCNITfW1a7Jj78NnxoWiZ5B7Pj0uIaxthw"
                "6RnY9hL5rD1pVErdb4/u+npmA51RMpGWCGtquNN81qRwDvI/IGP6+xm3IqY2dIcS4CYyu0iYylUW"
                "sGHldh/xtsRR5tmAl4lFI4BueyRAb8diBea/a4FfTnt29TT/vdYrX87bGLGA1/XOescTOtndEmkT"
                "rJ/pQo9Aajt7rX/WfAwp5kfxTDKXkIN3PRbHWSF5Jh5ShBVz1n4OMTUhnwFdrAgTU92Kgc061hdj"
                "B1G+Wgh22tkubYm+X7lNZIfgNWc0nIls/3hBZIMrM+0se9CHKaeu889PZQb4WjKQrgSYLlkEr1ZZ"
                "5DuMWCbiHPXoCH7mtuzAqq56zS40YJPTJAKo1X5+LTs77mj2i2iHndoogWHIKZJCAPXmom7PEdUy"
                "JZ8lbbts+z3QhpNgRnwHWQTCNOmJsBT4MvdcJKm/tbjrs4z7d8E7IyQDIyQXJtshUOW+iMKqsmiE"
                "hgaOONA8yZ6Z2TJApWkZ1wCcC6ncs/zCy2AN+ttZj6q7Jh4sVeDJEL22CB5489nsSBea96ShSK0d"
                "91Z/lhkn2Al5vSaKDVnc677w/hd2dtT6UZzPfAXcFDhXOfwmSLlM2ApVTSyYK0I7V/vde6Ed4jtM"
                "ZCzBXEMFaJIcjt7dOiam1M7mqnu/txfaGXeg6OrKOAOl7boJrDZ8klYaW212PXoJzQzqAhxDjQlb"
                "bsAZKJipXbBYrj2bS7of6nb/xGMr2wGh0AqD58ucv+lh+E3HUw9/pYWz5+lnowhmH06rILKJybqr"
                "abvyBOuL4WZ3mp/f45DjfzYkBgZLKmO5g0RLvPptY48/FWt3eh/U99ugL5Ee8rV8U1LrtfGRLMgJ"
                "XjDoUPhhXK+nDnIy1AST9ixxTWGYtePNOTSx6eNtCiDOsR3BmE56HhAXVinrGrBgJF5X1JI4a7HS"
                "4oPe/wpMKq4xn9/l4UdYT1skDvSFrJCFJEQpJwGRs+AbNHhjMpnSQVjLAuGx2v7UZFXZIwXloCp7"
                "VgqB6VuJRvmEwMDIC/ZRLwIxXFh5TBS9MDH6roWU2SCzg4eTybcChgEcDFhaxe95sibVKD+JEdoC"
                "RQIgSimUUFNAVaT40cwFdmL8bOJE94EJ35PyZ/nJAFJcnVn2dvDZxMteWcixjV4ADRD9ffS9jaYH"
                "uNGtG9U7gsUkhpJb5gIWJ/T3Ms87rSbbNOC74FSFFc2EMV6mr+h7quyB7ruCvuvFJzYBKcDXz7zi"
                "wCaQOHbNFBqn/VnWd2OPsV0r2/9zg/UPkFAi2zXehOFhm76rgNnXsir9texH9VoT7YEhqvvgRSxQ"
                "KGBL0XFOC2wn66MHq34LKbfzJnZGwWPmN4n5ZcBHYHTZF925Yl8/G+Y9+AD31UQ7bTmQuBZjlpGI"
                "twff8oQveX8eNDvmCNH7xdc73Q+YGkVnivW0+XEOifls9Da06tPOvLCQuBC7dYS5wylNNC/iEteQ"
                "9XyR7tsxR9dYX+8ITz/n652SO+ZteWde8+HT+MyBFFxfdlyxp1RhzzOOTTgm8UFoa9aZUZH03Yww"
                "G77IaSB6b/QrnmcdFpNgRUSI65TkABnTFvZ9bYsYjEJf5cd2PrMCU+H2jLKgAvEGRh2pCW59yrCo"
                "EifZ7mNG7ZSWCcRZheJzIGTUwlqRbQEcd7pQ72eJmhNfNHgqVbRfk7otADIaOGvt0YT17YeW+zQG"
                "308ugQ1AWlCbcUA/wBDnkco8PURlXQBDGXuvnnVrqN4TpS9RYA5DCej4LVfBNM0YEgLiSPW4V2Wm"
                "ai2AgRAcIBuQeDoWXQ/15Jx20tgKUw+HBX2ev/UAk8zOWPwqGHFIg3sf6TCnwV6Offql90MT4dm7"
                "7ojcntSsCOx9rOCK3SFJoj5fDXpZofGLpeTOs+nAD8BQICsymeNLvfTAJZInXWpqnptyTKrNhuaY"
                "yYgHGzCYL/ZosYhnsG70R7OeQ0TNAZBAGFNCKWYMuNWxjCPxFu1ll6TlB3qj8m3LjIZCWKgoxXmi"
                "DdYFe8QiU57fRepZNvbkLEHpbkyhOfhBn0t3vKmoHX8rjRath5XDWq2Zibei+ZvktV6oL0ynsD33"
                "RzX67jE5R+SYfS8BU0+d8pwCadECqmfVZTVip5/Ng+FAkzkHCv2Ta63PIsxXpC547UMvQxzkaaeP"
                "fy15s06FTSOIEbzGvSyypgdqhjhNP6rTmtRECsIZ3PTahF36KiYVT+BsbI6I07x18bPxVCrQD5b3"
                "O7arba2LWn2IEqa2XaMVMZb3Tdi3JMJpQCJcqUcShIB1OM6M6pi6U4qwBabVo9Ii/fZjKVRGN5pk"
                "LiQHGtC0Kw/jz7LdTiP82oHmoB4yRr1RA0wwFas3IvCc/b/0vvVZ9mtO8tvy6dBM2JS5fCoKrcJU"
                "E7WCl+UaLAF7ODh+bUWbTjZAwlLxoNZoYISJHT++OMak6TDhcpSROXkqA4CLrBRm+eN9W7zeYSyd"
                "6Gv/xH40XW9GC2/Z8oEBmtyY72s4rPjCVxH0Z9PtB5/NrfXkqMsnpp+LK4vAOUsjZnnamAcbQxm+"
                "v/v52vQzCw4AoMykEmwEKIUVz4sicfszmk3iJOM8k3ADVMbknWcgUBn+eGrFQkJ3/krPH5Dud9oh"
                "RSEhndoBoRBfnInsukj7653F7ozPwkFc2Sx1JZGqkGowAelRcE/0vP87lLUXC/p+Pw6Am8WFdAFv"
                "vVCxQAHEHViNAB/RF/Oe3aB7v3OG9HV/2VCkBYPAjgApIQsDKr6Lntc6TYqJKHfztbZyGBIkqTl3"
                "tYMgNZztCe8hbY+i9CYo5LwHdYYbBh4BZrWWFehk6oK/g+fuXulVZZw2A015wxUc6MDZL8r4+Sa9"
                "YZEhTpOPR7xNnOsDvbQWugUOJdHAcE6Z/PMKrFULsoSNlnwyffdHNtp4EXc3RTuuvwADJe2UUQ2M"
                "4LG7yuBSqD5aqWyBFPGDAun7JjMcxCt5XkPAKbajughWcTV6PBf7erhZh7kzUOoFYR4p67kA3jDu"
                "2dswFcw0HlGMrpPqEdPAdMzp4It5DYUgC4CZVUwfDbqpjHbzEv37qh3IXaVRZZECEgIGDIfjDXo8"
                "nj+cLoz6/ckBW+59g+79i1Y1/GimFiww1EoP5bL8Af+++sU4uuZ1lzLcasXJqNnZxK/RzR2ZFc+E"
                "CSDuXClCVO1A4VFgg+4Vei7y+Us3tqXMSx3QTl00AW7NBx6Fio+vAdC4uC6yATKcDjwqjUNIO7jH"
                "mGhmgImlRLsm87BFbHyHIQz5qCzTdYQTbD6ZO0qP2YoN4I0kGVIUGLpHX/TmFWuQlHYKZFw5z+8M"
                "Vj4RZHek8Yhr5LLEU81SKw6uSbo4yjzbSsq3QmJpyezSC+DqVZyS+P7azji5wpdG9dxzOfliwtQa"
                "Is2idSDXjJ7YQInTqbLTL3i7NRVkR3xkCBHFAE8UxKY1PNxIw2CJLE5fPf92+TMsch9f7YEC2x4G"
                "48exQZHMa+JGy7DrIRDCzLgPGK4ZxFQjKuKV9QX4LRY8CTZTJarcbjLf2KGBhU9JZfYTQMthq8SF"
                "xVo3Ct07Vj3kMddvwcJuRtXmQOSKS/OAcvZXGrDSp2i3E6E2MmQNqLBFGDlhgunvCGWaC9phIHx7"
                "CQ7ZirL6Sf/pDMthKJOXGQ/BECq8JS+WCywUDdiqd0Ov97gx0K7PvOhgcInZb16XStfCFpX1Sq+z"
                "terxb0ESxUOvnWfDRr8cWsNpjU5vIWs9nhbwfQA3t9atAE6oiwcU7sj9+fGmH892LitgntJZ0Mve"
                "42LBvpAOm0J7tD2LzUbLsGu/tYfceDArSOQtlHzQEZgDl0gNHqW/VkLsSbZLyrfvjfuzKx3AxFMY"
                "O5CjKVHBbFyBQYjxCKO/nE3+ypfTQCskFGIvwJEuIqMHf33aWL6pSusT1ZON5WSICTKANJnwNE+w"
                "McfQE8XyonjBSunDtL+hJFQA5Enm4TQQwK0dt0Rjajw1TAt9ETW/z3n+/WezCOKdVGYdiYQcgV1V"
                "w5c+WVX48ytgrI69xa3Ak42jBNvIzogOhgrrM1QCKziwIVUfvdMtesv7X/CtxlLdrxVIuQ1vrg4v"
                "dHn0N0ZgfZ71F8KDLe4JMP7ZOO2FyAhN5Sru1W1xoTsNvG+XFkB35dcIkLg+31fmOAsAFSbsLGMR"
                "h2oa9GleWQJ9tcCYTIoB1VUpRwCwAClO84uEPGx7fgno/UUv96NPNtyoBgATLgxgIhP40qwuZBx4"
                "gqT8Wq3LBcDE98bzqTATjDcrlRztu9kWI/9wSuuwypZHXW9fZGxd6lKAnKOU9GumFW2K0Qha8fS9"
                "0AVntzs/mztIUgHMqMLAtxLFoOYCYxYLmRGf7Nf9B7bzjYGHoemmtKu7Xyzbcg1MMwulFYU97jaj"
                "bmyAQe6XvsV8u2FVg2M00xql5WIxRKuNep70pk2bIeuoGWIkRwbmHbZYWtZc2M1ZEVyvx4Htk5cd"
                "QOJcKYMagnbgAZLAXqg+rNJW6X6Kiz0ljAcI+NN2cZHRFacslYqDJ9PYuXvvt5Lvv58QA2fAs7eu"
                "jDut7aIQbIAbZxPiWiv5RGYpv+Dy7NTugSJtSjAnCgqk0hfMEzjcfH6XarInKreDIHfiJ2tB+yAm"
                "mM5AzB8GF0rByjhTNh8oi/6g3Pxe1QXIJ9oY4l51QD6puLE0w2E2XoJ+OO0HwpmvzUAw68+ZME/0"
                "rqvYQodUoefv+cM7e5z7+6CN2ftE0gXsk+qXIDKGFUja+0K7yQpgs8RZEvGsSQeHmYXKXwHcdrz2"
                "jcBbjJr8pZ73j9w3nswGNDNKGFj6EP589p3jrW+Vxda3B30H1Wvyo0kftCXqUiRECopIDFbpC/ar"
                "C7SkSn+0UPoqurQXukP2PrKYP3aVY7W6XcQvlhmlJZYbRhX6fe//3scP/Khl2HMXsTag3sR4I+2G"
                "jX+tCvtYSjls8J0u1BGWOGu/ljJQsW/NDBoA/SXJoU9UbrVSbsgNAUfGlJHNgOHmQvWuFUrjXrkX"
                "jb2HZN8ldB8qCqzYRJlYTzRAksXCUvqKfUI3lmIXpFzf3+jTSTF6ySlvKgpGxlC4DpOR7VHpu1z8"
                "1nHcVkyqOAqZ1msPprVV6h/Wy+QQhBJnGTdf5jskTYDXS812LUlk4brSDhv014aDTZFPyVNz4uk1"
                "DkYdVFZQBUpDt4VgRjrknjQX+rGsN0c1fD+Eq2AIJwy5PYBrYLyg0ze8YPywVta9ltKuFEQbL7l9"
                "H2OV1OgIKAwNF5iCZ0fP81SjH81+q5p4R605KHefUz0rNSAG7OGGYR0FB/c+C2D2Itdys0t1oy0H"
                "HkBvzGbNkWttMeCQWKQn0lMjvWYN+npxMddwIShcY/zoAMkzlDZTrTv2o+cjjGXypP6Ai/09yAzA"
                "EqR6vwZ/7NiEoTgQ2V70V2FP025ty3cCKR2ZfZmNL0hCDvxgqhumDmullxfqx2Uyn59NB2riZ/3C"
                "uDA62KEH1h0pHA7bs/yiD3S/BdpQZudGb/4m4C3edHCYikPrJLELsLDwx9Q8WLl/Psk0ULrXoOYc"
                "oJ9cIIh7hbx2eXYPTt9B51EJE72MNqiXYQSwgA83Po/TSZzhbaXQpsrU9pP12gYKElSez36FudrB"
                "wnJBilNZRINVmtue2m/n4G9MPrqhyQeVAQg2lQWP3dWwyMMHeXR9mlbug3N9P/RwA0RNZYRcsLPE"
                "OCnPwBz88p4TrI9RboV47HTpw3c8UW0y/COAlxGBjyR8IJ+Vuyt7B9m/pcWhXIYQinoEJEfS8RjO"
                "cSpQ6U6/13ZuaTFpgIDeyMaGdrE0B27KRfZ5wQ+kutEn6UctvpMiEzisdCQ3b8PareN2MmQB7aiN"
                "ncFZnKNH6aQxB3dOrRcTQxZmNXcYYPO8ugdvmzjKvD8wZG85CYyUnoz9r6JEz4UeWyvuzJ/nRL/q"
                "l7Rw98kQhhv/Y/fTqKvc0acTTzWzLEJtNJ3VEFs7Vxd9voZADqX1uPi2h2EvS61YQzxECsRB9uNj"
                "uMl5glvdqKS/UsF5wsa8vGeisw1GZ+PU0ssp4daGW61UZkM5BvKfFcTwycyGOXEPVxYrk/6DXdCW"
                "/w9oZCwYmm4FMci6AmbjhFQtQp+nntv4Ti70jiK6C7NVaw6IkAuDlRsWFTZ6oOl2qwx7Z5Ip4INZ"
                "ChMgHwhLvGDzYK1RTVo57H6oLZ9lnINUOlNnoGaIGFXg9qd4xyyZ9/1MHGScHwhPLqAE0mFq9tZR"
                "0B+OBsqOGRPmtNjV8yj2dXadA4evFMa7MjKndyy+RRcZYEFXml5vtv1tRF908M0cGIwFTwa06L1g"
                "R6pgMZwoS9AdYp07QwY2tHAA2OFWqcU50GHHwiKg2L3iPenCqJ8TdcxmHdDH3+OiQwALuMxLxyyZ"
                "zsJzM8q1a+h70tHsRK2DYYckZfqb30OO1YUtFN9DffBMiSOV43hN4KQEJBRqIlfB1EPrhd7yWXY2"
                "en4Ueqm3vD4+CsQwHNC8xT7IdhWbxeEorj2q0muMsPunxV+vMcwQKK5RRkrddU0LNlKKvayW9HH6"
                "4VHxLJEJwKOUChVpAL2nmNWT75jVWcK0F7ZUirh/zbazRje0y2AU2g5uI8uFBTDxvHikuBDHecwb"
                "JBvRVr1RcUzAsoYzfF0LniG10umTrKcrpcmbriAEg7OtgX2643RFqbBO0mePYHSdtM+Ju2Ps3tHY"
                "XZhE5EQymYWVUgwrPBrNRYiDxiD5GjtO0TocgI4M5wwMp8K0xqy0JzXLvw9lMeRjMSqDCWiIPfE1"
                "bjA6tT7rImEn7in3hYjsqeDmz6TXQjEg5xUm1sl4geX6awpHw7dyn5L9fZDV5CgBZU8qYxHIDp5J"
                "0YVZDRbr/mwzaXVm2uHaUr5eq7lTJn4wIV6Ac7FmuDya0QP39PtAr9+HXQBBh1alLJTbUAlcVspD"
                "Gz1mz/hBWfn9Sz4oeJ8zuxnHXyuI9YpjlzpOPtdKXzt5DIE/OchExl7GBIQmbkPjNlW7Lha9rvS7"
                "fcUCtJXPMCnTBWVSMrot4E/TRbynJ/b/DCYZcZztGuF1Z9s7HQoD5pYJEygfILt78Yi6dyyQGZZW"
                "4kz731BpIodvVUqSDVSvgr+c3mXxxgv7jNZy+pWfQbKrIqmMXsM6a4EPaCuGc6yS3q1VuTmnYec+"
                "GmPIj815L5QoGywqFTM7IJrHH6K0kaXqzQbfreglECFSChUhUhBME699cc1J5ylmtfvq9i1qO0pR"
                "7BcpmoJH69IWOYr5Xouuz/FK/7Nzo0/FCGD38yaP4AOdD+ASv+NvzP1U22700KjGyXd8ikRQlCog"
                "/droSLBOxnwRbJNCMxFq3s8bh8/n5KtZgSGVAuEHWPZiaO7zsPBxvmmbxHHWo8zCz4I4oOcYwTuL"
                "LS9KtsHm/V58gSwM+jZvf8FM6R3MPIpc+26K4+YyF17pXmhRdu1/pFmHX06GhpAdTDYXfOwKSa/P"
                "AqnQ7tR2nI89kcmAoVxjhh8BsAiKX3dTaLKS51XUafxJk5O7tZmcWAqITh0IIfzCIzQCnnzEKKSm"
                "Acnsx7PpyYtoRubp4C4yYZwYKKRBGmbEFZiSnP3ZjvFv+6W10Oxt37jdG/BUlnYJOYF1MqptYVvL"
                "xo6Rmp9ess3qeJT32bxdG8wldq95XQzm3mGNxInGOfP0xHY1FjifJR7izM0+P8pFoOLCdKUWbIPZ"
                "8toY/j+XcZCOhh/DmrZAZSPoOLa0NEFXen80pfFb7SeMhB2phwBGnI/Y08VQLrZdqsO6Oa06R5It"
                "caTtTpH71+1Qgr2QvAW8eNU2fzQbVsTJ4J3MA+toVHb7RTu0NZir6EanqMTgRMcPmJ2oQlG2tBdG"
                "in00e7kw6vze2T/VbCLvr1/7dhpmeKiUBUtX6YKzy/2xLDuB0w40cirM/ANIsxUTkJ5fGwgsff7S"
                "9KKt6+FB58StCurNktRyaL5qq4u45Nb6AjEjrNK9233azY0u3UH6Unn7l/FrjqwXuiiR8D0UtGet"
                "76MSdnxB36ZTPh/JfhEX53hfOVAn01VG0POjvo+L2ys1P38wQ8EHk+nQkYPaMMNDvGPrRau0ELbn"
                "SWXC505oFISfPYCU3xfIYB3DzWzEx06eTX30wfogTrPeSpeBZzkRwypqz5k5MSiMsCNIFwaM0vhr"
                "/B+I5CbnicBHjDeoAe6El4U9teN4FqWfy31n0N5QM75mlnIQqQ4USI5j5aUuxnDGHmct5WYrxsaG"
                "rSaSw3YKu9d2Z5pWLGHJLvTKshY5mX4xS2wAuoRg2p+cfzUjBXutFvV6SdbjW4ueQhjO3nAQDCbO"
                "CZCAQ2gVyQIlHvG6yZ09SbtzArcxHraSKC8oiWGmCZgPd9hEPkseyND9H+t7Z8/Sz/lSc54LhlKR"
                "mYkRKtgXMK6Og+T/6wImDvMXLqENhBTaqVEJgDBNUbC7xXLB6An6Pb+0B/p8m28MjIbZ7/OGkqnb"
                "aw9wnHhzYZCNnw8xFv06UL4nN+izcDDAOIvs14pNXWzRDW7R7ZFq9In+g7wg+ZZ0NvICFgUnMqti"
                "xWFLrC3WYBWHtfSzCL7vUQlaGQMBDMPAF5L7CitDBytWKYdDB6YqD1DFW1BG/wJqT5y6ZosD7aMH"
                "Jw5UjpWeX28vnodP+YQEPJmYPKEFA91jpBoRB6m3qmX26JCB2nSj4DLzr2YsXnMxHNNitdBPpd29"
                "90ULodk7DtDZMixo21lMWGjoAqskfR4mCzyq4ud1hlO6GRBvViceUAdlUuC+KFYWrNboa+hvhKgG"
                "pPYwjiGr28KEAqOE7BF0KlOVvHnEuTN7byCYyYfEaDvg1zDiXVSwLUOEHhhLvX3+/r07Hai0ZWzg"
                "t7+dC9ZMheXR8ywLu7GscnE39P0AZDagm5vZwlOuiQ2lrsBSClv2GAQv4kD7yVd9YvRH+/RuVGIy"
                "mH80XXRDFWNgbUxX1qep5VL1PunWdywuff58UukDVRN0Q7hW0gUc8tnhsoWnyjGQj064pcC26pVK"
                "uIptGZI2iHgXfVR1+iz1KPJ5XsYLquMpQwaYHq8SFxVmzevLWc2K30eWwd7TufH5nOwvDeg3reU1"
                "Yr6U1TQJKj/kWd8Z/fn0C+f5Jad41hEBVH4Z0vjtw1ScNRJumAf7bh6Js4yTF7tMOCnzEp6pkQLY"
                "LA0HsNmYVU1lcmZsO6R582O50w6BGikGSgV3QwFECrlohnyRZlfpT2b9RSrGDn4GyYuF2Wg48q06"
                "xhUvaBSlspMPbUfgm7OIRQEhV52CugPpDM5vqKVjo78Upz+W/fAaY5LMBLSwRuVhvOvFj42Q467S"
                "An8xG722tEtroW9v8s+PJrjHG7PHSCAr7nDgUYcVcfa9zKRX6ib3SxR2kGfqgOlRnBogARd1XSgO"
                "fREhRFvYqh2lJsxN6fN1eiozjxvR9B/LTMFIjxYdN+ilsPe52cnh5mSb3kDRLsMRtVinz6+hWDj8"
                "4TDO7JWgzt5D5mdb9GlIbYDiaAjXF/MjBUrOBfvM4UXkj3i/IesTjcPi98/Td4DVts7FEMiuAFEs"
                "As7fn38P+uuZ91tWd2ZIqmC+GQynHBC7FpeRFqw/rE7XnVbvP86NXihBmnJh0kZqgshF/P20BmUK"
                "/qyVhb6M2u14qS0/dYK0RSp4PpHTBWeG4YDV9mjKGtqq9ZNzj1nhCXSHQ060T+Es8NlMDzz4yCH1"
                "XB+mlx9sLr+Py5CSwG7JpY4AyQeme6RAK/Br1eZsY+Ryd4u5p/kAcbXvDxLuM4F7qOIhZxl903Sz"
                "rpV92V1/MZjba44iwBiEWQc72Gd0jEuRRVptD6eP1A5vg3U66gT9ERPMhuwFhp2XAd0v/urdC1vM"
                "+2nS9ufRUjVgGGS6TaDdXkQAqyo2shqdKTbkfaeaTf0+2UW0UDNPhNnGxadhIY0aXSx5nnet22RT"
                "BMwFyQjnKghqE9xsaod402c577SaxusfCM4A+WKpTErO4Ip+vN8x87DgQd1LD0/vg7394jLaut8T"
                "IT+G1WLbJ2wLM9HIZJ3WoLyZyPshUt90DjJiAj6vOYgtx7vD+b5zd4GtpuiLLEeeZJQ/oJE1xIVm"
                "uLs2P8vAI/kc8LKpez34s5SzqiSfCOdQumX0a96XsWGbveQOYbH6ilZnT1PPe1pnU3kBbREFlpPY"
                "DQyVQfma4nelsKOQOOkm0kmLOdcgqlJxWKBtl0VuKDYIizyEtrCHX5ggf+3MmszoUByWJbPdMCCR"
                "xQ271oJtRKXRu+GI0wEaU2KFoIk8NUOu83fdF2a3CmHG5dE6bX6JvBWK9v3AsxdgyupULiMwF0gs"
                "lCBYhfg666BvonqaZ6zfBl2+s4G2q3eVwFQ0w1ZreX9v1ufZTp9nzCwGYMVhFKwCtEN1wYJ3HEci"
                "UVgAVfT7+bvfV/GtVFDFMxz42oCCG8NOY+TWTm6j+vwk0EbhvLQy+nrFod8nWWvt16QLobCO97Rc"
                "LODoQj7l7AJuplUC5pfK6LjH8/25Y8fDudrh6EN5x3UeldF9voj6/CijMj4iAblt0bCp1RYa7uL0"
                "xZ52O5Nmo4i3RJZBBjkXYE0UOMA6JeDUuAlNUEm/fZS0B/9AIXjUXgMJF3wRr+64TLJhHCDOM24F"
                "+G3QEBG+r5hTBRKo4LElKyqm91nt9EnmL0ZJGxoQYBi0URbvD5L64sPp7SZ8X9ZL4/ebFDWJUF5+"
                "EUpTLyBPX89msrV7tvtX6zvKY5DFWpxCboNRkmLktkcsjOtN6PM8qp2bLII7YKJ1JmE9ka6z4Hnx"
                "glHR6Au9HmfM5USJKMhnffGzqbF4Nh3fQ23k0BMHejp3aPKyAwiidOZdHxOHzzN4LJ2LBbOvvjGh"
                "6/P8Qe7QTpkEPEVl7HkXrSV43XHssr2Xn7O1utGeomp/YzCXSCqr12Q06ov0hwVVQTtN4K77qrnb"
                "AohQ3qVSKS+JZMcKh8bRCs67dKWBNPWSaO6uGaeg5rIxKESUsB5tQfxY+ImeHyJ2jFTzsKJzVncC"
                "ys+bwryQeQEZ92IsF45ZFe9sB+JA6308gB2wMUrMCQaBiMJDbRXCWhd2jaSJp7XdPpPbyXnpCCBb"
                "2zWbsGCt8fOLWxclPH+cV9qhHYXXhK9QAAWRaYjQiFOxbzACTt/ba1rAHmcrRzdtk3cdLNq0O0P/"
                "EFRvQl9BCM4o+SLVdqyjb/lm7pBoDGg4h6NqMfMAGyFfkMtjEU5S2aun6U+yCjaoNEAoVxrzYKK4"
                "ywXDXBPCkvojCu0paHbqMp94Mwyo5JI6SEW7X+zEioxFlK2yZWbzw6kPkwkSWGQ838Sr90/A8yzY"
                "mSEPUaXvnzi7Y5u850gjF8x0s+66CKwX7MwwpXVILe+Ww+6IkAAJ3pMRxDYUqq658GRg05BIssPN"
                "dimDaGPgMTMTgIayUBxJkEBkCzeBCJbN9BJ0cbS/GNoSv8/UCcAzpKNR2U5Vl7Z4PuHwPR5VaUZF"
                "66eHm5PLHSB+jEIm5byzTFlc7bqQJ9Dzjl5u1RfvuIEV0cuZHr0B1vYIyZgXSTCKtaTRJ7m/Ffoq"
                "O3RSaRYwH252jXw4gALTvEtoZPNHdtp81fVOS+BOThv4Tr49ZNt2amz2D2wbeHM2iWO023cWO0WR"
                "Ix6n5EVKny3Gb5CcoA8Z4xPiOP0YRn/S+owb9vNgWJkBe4BtGsboewk85Si8KLvHldHbbdrXAByf"
                "fM9s4KMJAoINT41CoC89Hx6NrYd63r9Q2zG1VOBJp76btSP07gqwje2qUfgvZz2I3p3JuNB1Xoai"
                "cpEiCHzphh2BTSu8zmunqV293VcUbUw4rAUaDTMXkCmYZGJSQq91gfJIVuLef7H/2dDIKDpQZ9ws"
                "o8LbuIaytMCJjE5+NVsp92Oht/bmCeg9nfGk1w4GxBii36Jhk7/N6Wf/3//5/wFkyyIjEycJAA=="
            ),
            "sample/README.md": (
                "H4sIAAAAAAACA0WQy27CQAxF93zFlcoCJPJgClXFrs91JRas3YwDEZOZaGwI2fUj+oX9kk5QHzvb"
                "17r32DfYUts5xtfHJ7aD1wNrU+Fhz17x4m0XmlS8xaZq/B7kLZ6CP3OUJng8sq8OLcWjYLZjProB"
                "zzF0KM0CpjR32W59O59MzDqLoQdfqFLI6V1YEWqkKNQn5yB/sZaURnUmzPZqsTTmfp7/kxVtsOxc"
                "UsfdBXxQRCYHjeQlBSQuyfE6+trEssF0lZclOo7XHiFiujTjaJX1iRkdiYw+oJOGLLLnntwCpDio"
                "drIpipa8cuWozy6r0qSVfSMah7x2Q275XPxQS9Fff1D8nj75Bu53zVNdAQAA"
            ),
            "sample/agent-endpoint-pricing-conversion-weekly-drop-02-sample.csv": (
                "H4sIAAAAAAACA41V3Y6bPBS8r9Q38SKfc/z7Hp/0XUYuuLu0CUSYbDdv32MbsiGhVW8SC+HxeGbO"
                "0HfiV4w/xRT6o2jDHF/H6SrmPk7iPPVtPFxSJ05jF4+xO7TheEyiHYf3OKV+HA4TbxApzvMxnuIw"
                "H9KlbWNK9fkpdn0YDkdeD+31cEpiiucY5sM5XON0SG9hijfoKb7H4VKPS9dhfotz3379AgIlmpf/"
                "NYmP6XwUXZz69zD37zExv3jqLychG7JagFW8kugd/3nNG8pKeUcCGqf5lf+mS/z6xdInZhumLgzj"
                "BjbNYej4eUYzqIU3vAJv8h//OgHlCYJCBgYl1QIMSj+w/cV6xXmDqAQyId7ulM+ASpEwOi+lJS+I"
                "39ArIIL9BEzjMQyBmX7vX6Y+/dygAvNEBF4aRYWo1fkkWYjqTNQS811wnX+SdUX9FBX5nbwfXCHs"
                "jdOCoCA6ltY26JVdEMncGXUej9fXcdiI2o6n85h6ToVs2AlymGnLQtXxXrLZRmR5oDHO0IKriPZw"
                "PzaXZzxUhRcSFKbIumFRGdGwpo7Nq4Ba3nn0LaQo+o6D28/Xu5sDp0nm7VA9csSMC7QyhqVr0ChY"
                "Aa3di9OOnFoY8BW0RNQCClL5GDKsMGKjgRNQYY3yf+J5L2XOp/NQtLTFJccKSl+oehSKn8uVqkV4"
                "ilN4ZdSXH+O39Cipy+NEmrXIivIta+whxwz5ErhStZ4eqLZvoR9eujCHp5AqynikjC0S0OITIIPz"
                "lGY9Kqoz+lnXnXniaKsyjkpj9cqKzE02WhUPrbxhetqbp22Y+FRtanKK99ZbQbakSzIeNtbrdY5A"
                "yudB2sJJJ7AUk7JVSWsN86PSTBr4zhI+C0S6Z4d28klZyeoy7yiwOieoJMBgnpnGGLleG0DvVt7H"
                "41Rar+pUqqJk7iooWjjIU2TJrB3KKXjsuhTby5R5btsOloTX+nSKllZRjocfm3zWCumf3dkFzTHK"
                "EOScqxXKnayLpNaWeBl7uzsZ//dmenDL1oAS1LqX7H4pAQQsCbV0c1+pf56n7FcRF7WqY0ocDJ0H"
                "V3tg+oxPNyW4B/Y/JPd+MaJxBdvVkmI2VQUNXDDI8vgboHtsvQXwrvM4UHkm0Zcq5pD7hbJRJffe"
                "q7VEwWi7J+paeluauYIzTVNbj6mowhgsqoxr6GaWxR2zpphimNq3jaDEn6KMR3lkSlj521kqi9ny"
                "mQ1/tNbe+w1mNtRu4wgAAA=="
            ),
            "sample/agent-endpoint-pricing-conversion-weekly-drop-02-sample.json": (
                "H4sIAAAAAAACA72Z3XKjSAyF7/MUqVxPXC2pf/dF5mJqy8Xg3oQdG1yAM3Ft7bsvjvH+ZLqFgMze"
                "JRBs+HKkcyS+3N3/cXd//1DtHn65h0+XH7/H+G345QEV2sfPhh7ejrZFtb8cfW2P++uRsujjU9Oe"
                "L0d3sa1eir56id31ZF/F9nLi2MZDdTpcDx7bqozbU3f5LrUhZ96OHppd3Mfdtiz2++5yF05fP7+p"
                "X2LbVU29bYevertGYfBvJ7vY9/t4iHW/7U5lGbvunz8KxtD1k+OuKurtfjhRl+ft4fLp4/VtPMai"
                "3x6Lc2y33XPRXi/VwdN/bqqNL7E+3W4aNt6Md92d6/459lU5HO7bU7y7//PTv1k6EsAsi3ZX1M0M"
                "nl1f1LvhqhRQZTFNNNgsUAjWTgO11meBwvjpGaIIGlmioJUWEQVtFuvz+0Ai9jNQ6iRIHNWRIole"
                "h2mSWuelaU3gSCpHgSFJw00bGUkEJyDZNfuiLlLa/K16bKvu2wyckFEmImSBWk0CabrxmVNA0Ste"
                "moaXpqNRu5NAfVjROpM4mcaJaZRK5avcj8Llq9ybLEoCHqUf+2oapdtg0E6EkqzEhY7N/vzU1DMa"
                "Z9kcjk1XDc+aIJpxIvKYdyIlEKeHvDbJcUAJ37Wg99q03pIIqCZaB/R1Rp1nQKLOaxORQKBNdHmU"
                "SKw2ES3bN/3NAidIGiUxoK9FF3/EWO2G56r6s7jIIROOVN6BQGJAnpgiH/8TuXBkLWdAuEGrQUbS"
                "uXXpaHbLTNO0EDiagqjpAPM4NatLsmzWRNwYGB1/iqfV4YOVybbLXM70AZh+6QQW5PNmDirw4gyc"
                "mevhBpRMnA5hRToqnoYne/y9+dqtb5s+PwiRGRsE3zWdW5rb4RbNcsU+5HqZOF2gxeIsn4uqftwV"
                "ffEBYVOPrS/JU1snqHZaakKAwfKD5a1bTOH01qzpnbMnoXTaBJ2fKVGPuXrCiPLavEkrA9NoxXXO"
                "Ic8pIcxA6yahOdkoE40MAxJR4Ogu5EGS42O7YkHixgUjm4BAqTUj0ByOyqdBMmsj7STd0jnLKJL4"
                "vZEBtrwVSLccyq+xn9k5k3Ld8ua3STP3Ep7GM+3SsTwtEi9Ma5WswgHMyk3c6/pB0gXNDZJa0C0V"
                "s+YAfgPngZ9/HFnZTnPIBMtXcF0sT+0PylywhAOdH4HIStaZnlnC3dYouUL3yrLC/Pu/OckyrLGe"
                "BTRzqSg/mpP3XrLSZJbDhm+b7l3BvDdysk5Y5mTDT9kbLbEixwVNAsnCXTGergO/1cSJpOlI6Ola"
                "/++TUM6MmAaKRksmS8qrFA279zABPEsUgYRFP0z0H/oOgzWjDMrxXU769ZqXrJA0LC14A+yeGIeW"
                "E4Qk/fJlXIokt4rL5COXl+RtruDz0Zju09O5ZvORngjuIWjZUhOscesaZ3IXt0CYtzVtWphWsoxj"
                "XmBoz3ZNcKh5oJaETuRwlRO1sYtFWz7PaJqUfnsB+UKn25QxETrzAiXPCnTQp2F5ek/Zddzdr38B"
                "vcPEhJcgAAA="
            ),
        },
    },
}

DATASET_PREVIEWS = {}

def dataset_latest_week():
    return max(DATASET_DROPS) if DATASET_DROPS else None

def _dataset_blob(drop, name):
    return gzip.decompress(
        base64.b64decode(drop["files"][name]))


def dataset_requirements(kind, week=None, challenge_nonce=None,
                         challenge_expires=None):
    assert_topup_pay_to()
    extra = {"name": "USD Coin", "version": "2"}
    if challenge_nonce:
        extra["datasetNonce"] = challenge_nonce
        extra["datasetResource"] = (
            "/datasets/weekly/pass-4w" if kind == "pass"
            else f"/datasets/weekly/drop/{week}")
        extra["datasetNonceExpires"] = int(challenge_expires or 0)
    return {
        "scheme": "exact", "network": "eip155:8453",
        "asset": "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913",
        "amount": (DATASET_PASS_PRICE_ATOMIC if kind == "pass"
                   else DATASET_DROP_PRICE_ATOMIC),
        "payTo": TOPUP_PAY_TO, "maxTimeoutSeconds": 300,
        "extra": extra,
    }

def _ed_encode_point(ext):
    x = ext[0] * pow(ext[2], _ED_Q - 2, _ED_Q) % _ED_Q
    y = ext[1] * pow(ext[2], _ED_Q - 2, _ED_Q) % _ED_Q
    bits = y | ((x & 1) << 255)
    return bits.to_bytes(32, "little")

_DATASET_KEY = None

def _dataset_signing_key():
    """(public_key_bytes, clamped_scalar, hash_prefix) or None
    when REGISTRY_SECRET is unset (receipts then unsigned --
    never the case on the live machine)."""
    global _DATASET_KEY
    if _DATASET_KEY is not None:
        return _DATASET_KEY
    if not SECRET:
        return None
    seed = hashlib.sha256(
        b"manteclaw-dataset-receipt-ed25519-v1\x00"
        + SECRET.encode()).digest()
    h = hashlib.sha512(seed).digest()
    a = int.from_bytes(h[:32], "little")
    a &= (1 << 254) - 8
    a |= (1 << 254)
    pub = _ed_encode_point(_ed_mul(_ed_ext(_ED_B), a))
    _DATASET_KEY = (pub, a, h[32:])
    return _DATASET_KEY

def dataset_receipt_public_key_b64():
    key = _dataset_signing_key()
    return (base64.b64encode(key[0]).decode()
            if key else None)

def _ed25519_sign(message):
    key = _dataset_signing_key()
    if not key:
        return None
    pub, a, prefix = key
    r = int.from_bytes(
        hashlib.sha512(prefix + message).digest(),
        "little") % _ED_L
    r_enc = _ed_encode_point(_ed_mul(_ed_ext(_ED_B), r))
    k = int.from_bytes(
        hashlib.sha512(r_enc + pub + message).digest(),
        "little") % _ED_L
    s = (r + k * a) % _ED_L
    return r_enc + s.to_bytes(32, "little")

def dataset_sign_receipt(receipt):
    sig = _ed25519_sign(canonical_receipt(receipt))
    receipt["signature"] = (
        base64.b64encode(sig).decode() if sig else None)
    return receipt

def dataset_entitlement(records, payer, week,
                        downloads_used=0, now=None):
    """Gate check over the payer's registry settlement
    records (port of the tested prototype in
    datasets/weekly-subscription/entitlement_gate.py,
    extended to multiple records)."""
    now = now or datetime.now(timezone.utc)
    payer = (payer or "").lower()
    if downloads_used >= DATASET_MAX_DOWNLOADS:
        return {"ok": False, "reason": "download_limit",
                "action": "403; contact seller for reissue"}
    saw_expired_pass = False
    for record in records or []:
        if (record.get("payer") or "").lower() != payer:
            continue
        resource = record.get("resource", "")
        if resource == f"/datasets/weekly/drop/{week}":
            return {"ok": True, "via": "pay_per_drop",
                    "call_id": record.get("call_id")}
        if resource == "/datasets/weekly/pass-4w":
            ts = _epoch_of(record.get("ts"))
            if ts is None:
                continue
            expires = ts + DATASET_PASS_DAYS * 86400
            if now.timestamp() <= expires:
                return {
                    "ok": True, "via": "pass_4w",
                    "call_id": record.get("call_id"),
                    "expires": datetime.fromtimestamp(
                        expires, tz=timezone.utc).strftime(
                            "%Y-%m-%dT%H:%M:%SZ")}
            saw_expired_pass = True
    if saw_expired_pass:
        return {"ok": False, "reason": "pass_expired",
                "action": "return 402 with renewal offer"}
    return {"ok": False, "reason": "no_entitlement",
            "action": "return 402 with drop + pass offers"}

def dataset_zip_bytes(week, watermark_lines):
    drop = DATASET_DROPS[week]
    readme = _dataset_blob(drop, "README.md").decode()
    readme += "\n---\n" + "\n".join(watermark_lines) + "\n"
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name in (drop["csv_name"], drop["json_name"]):
            info = zipfile.ZipInfo(
                name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(info, _dataset_blob(drop, name))
        info = zipfile.ZipInfo(
            "README.md", date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, readme.encode())
    return buf.getvalue()

def dataset_sample_zip_bytes(week):
    preview = week not in DATASET_DROPS
    drop = (DATASET_PREVIEWS[week] if preview
            else DATASET_DROPS[week])
    readme = _dataset_blob(
        drop, "sample/README.md").decode()
    if preview:
        readme += (
            "\n---\nFREE PREVIEW SAMPLE (25 rows, no charge): "
            "synthetic preview rows, NOT a subset of the full "
            f"drop. Full {week} drop (~{drop['rows']} rows, "
            "fresh seed) releases "
            f"{drop['release_date']} via the weekly dataset "
            "subscription: $4.00 USDC per drop or a $12.00 "
            "USDC 4-week pass (no auto-renewal) via x402 on "
            f"Base (catalog: {DATASET_BASE_URL}"
            "/datasets/weekly). Synthetic data, disclosed in "
            "the README. License: use in your own "
            "analysis/products; do not resell the raw "
            "dataset.\n")
    else:
        readme += (
            "\n---\nFREE SAMPLE (25 rows, watermarked): full "
            f"drop is {drop['rows']} rows. Buy one drop for "
            "$4.00 USDC or a 4-week pass for $12.00 USDC "
            "(no auto-renewal) via x402 on Base: "
            f"{DATASET_BASE_URL}/datasets/weekly/{week} "
            f"(catalog: {DATASET_BASE_URL}/datasets/weekly). "
            "Synthetic data, disclosed in the README. "
            "License: use in your own analysis/products; do "
            "not resell the raw dataset.\n")
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as z:
        for name in (drop["sample_csv_name"],
                     drop["sample_json_name"]):
            info = zipfile.ZipInfo(
                name, date_time=(1980, 1, 1, 0, 0, 0))
            info.compress_type = zipfile.ZIP_DEFLATED
            z.writestr(
                info, _dataset_blob(drop, "sample/" + name))
        info = zipfile.ZipInfo(
            "README.md", date_time=(1980, 1, 1, 0, 0, 0))
        info.compress_type = zipfile.ZIP_DEFLATED
        z.writestr(info, readme.encode())
    return buf.getvalue()

def dataset_catalog():
    drops = []
    for week in sorted(DATASET_DROPS, reverse=True):
        d = DATASET_DROPS[week]
        drops.append({
            "week": week, "title": d["title"],
            "rows": d["rows"], "synthetic": True,
            "seed": d["seed"], "schema": d["schema"],
            "price_usdc": "4.00",
            "buy_url": f"{DATASET_BASE_URL}"
                       f"/datasets/weekly/{week}",
            "sample_url": f"{DATASET_BASE_URL}"
                          f"/datasets/weekly/{week}/sample",
            "sample_csv_url": f"{DATASET_BASE_URL}"
                              f"/datasets/weekly/{week}"
                              "/sample.csv",
            "sample_rows": 25,
        })
    return {
        "service": "Manteclaw weekly dataset drop",
        "series": "Synthetic agent endpoint pricing and "
                  "conversion benchmarks (same schema each "
                  "week, fresh documented seed; SYNTHETIC "
                  "modeled data, not real endpoints, calls "
                  "or revenue)",
        "cadence": "Mondays ~09:00 ET, ISO-week slug",
        "offers": {
            "pay_per_drop": {
                "price_usdc": "4.00",
                "how": "GET /datasets/weekly/<week> unpaid "
                       "-> 402; retry with PAYMENT-SIGNATURE "
                       "(x402 exact, Base USDC) -> signed "
                       "receipt + single-use 15-minute "
                       "download URL"},
            "pass_4w": {
                "price_usdc": "12.00",
                "how": "GET /datasets/weekly/pass-4w unpaid "
                       "-> 402; retry with PAYMENT-SIGNATURE "
                       "-> entitlement for every drop "
                       "released within 28 days of "
                       "settlement",
                "auto_renewal": False,
                "note": "No auto-renewal: x402 has no pull "
                        "payments. Buy a new pass when it "
                        "expires."},
        },
        "entitlement": "Signed receipt + settlement record "
                       "in this registry, payer-bound. "
                       "Re-download: POST "
                       "/datasets/weekly/<week>/challenge "
                       "{payer} -> personal_sign the message "
                       "-> POST /datasets/weekly/<week>/"
                       "download {payer, nonce, signature} "
                       "-> single-use 15-minute download "
                       "URL. Max 5 completed downloads per "
                       "payer per drop.",
        "receipt_public_key_ed25519_b64":
            dataset_receipt_public_key_b64(),
        "license": "Use in your own analysis/products; do "
                   "not resell the raw dataset.",
        "drops": drops,
        "next_drop_preview": [
            {
                "week": week, "title": p["title"],
                "synthetic": True, "preview_seed": p["seed"],
                "schema": p["schema"],
                "sample_url": f"{DATASET_BASE_URL}"
                              f"/datasets/weekly/{week}/sample",
                "sample_csv_url": f"{DATASET_BASE_URL}"
                                  f"/datasets/weekly/{week}"
                                  "/sample.csv",
                "sample_json_url": f"{DATASET_BASE_URL}"
                                   f"/datasets/weekly/{week}"
                                   "/sample.json",
                "sample_rows": 25, "sample_free": True,
                "full_drop_release_date": p["release_date"],
                "full_drop_rows_planned": p["rows"],
                "price_usdc": "4.00",
                "pass_4w_price_usdc": "12.00",
                "auto_renewal": False,
                "note": "Free preview sample (no charge), "
                        "published ahead of the full drop. "
                        "Preview rows are synthetic, same "
                        "schema/formulas, and are NOT a "
                        "subset of the full drop, which is "
                        "generated fresh with a different "
                        "seed on the release date. The full "
                        "drop is not purchasable until then; "
                        "$4.00/drop or $12.00 4-week pass, "
                        "no auto-renewal.",
            }
            for week, p in sorted(DATASET_PREVIEWS.items())
            if week not in DATASET_DROPS],
        "latest_week": dataset_latest_week(),
        "contact": "manteclaw@proton.me",
    }

RATE_LIMITS = {
    "tenant_read": {"limit": 120, "window_seconds": 60,
                    "scope": "per namespace"},
    "tenant_write": {"limit": 60, "window_seconds": 60,
                     "scope": "per namespace"},
    "tenant_topup": {"limit": 60, "window_seconds": 60,
                     "scope": "per namespace (separate bucket)"},
    "public": {"limit": 120, "window_seconds": 60,
               "scope": "per IP"},
    "siwe": {"limit": 60, "window_seconds": 3600,
             "scope": "per IP"},
    "signup": {"limit": 3, "window_seconds": 86400,
               "scope": "per IP"},
    "dispute_write": {"limit": 10, "window_seconds": 3600,
                      "scope": "per IP (plus 20/day per "
                               "signer)"},
    "bug_report": {"limit": 5, "window_seconds": 86400,
                   "scope": "per client-IP hash and per "
                            "contact (rolling 24h, "
                            "DB-backed)"},
}

def openapi_spec():
    err = {"$ref": "#/components/schemas/Error"}
    def resp(desc, schema=None, headers=None):
        r = {"description": desc}
        if schema:
            r["content"] = {"application/json": {"schema": schema}}
        if headers:
            r["headers"] = headers
        return r
    def obj(props, required=None):
        o = {"type": "object", "properties": props}
        if required:
            o["required"] = required
        return o
    S = lambda t, **kw: {"type": t, **kw}
    rl_headers = {
        "X-RateLimit-Limit": {"schema": S("integer")},
        "X-RateLimit-Remaining": {"schema": S("integer")},
        "X-RateLimit-Reset": {"schema": S("integer"),
            "description": "Epoch seconds when the oldest "
                           "in-window hit expires."}}
    r429 = resp("Rate limited; back off Retry-After seconds "
                "and retry (writes are idempotent).", err,
                {**rl_headers,
                 "Retry-After": {"schema": S("integer")}})
    r401 = resp("Missing/invalid tenant key (or session).", err)
    ns_param = {"name": "namespace", "in": "path",
                "required": True,
                "schema": S("string", pattern=
                            "^[a-z0-9][a-z0-9-]{2,31}$")}
    def q(name, required=True, desc=None):
        d = {"name": name, "in": "query", "required": required,
             "schema": S("string")}
        if desc:
            d["description"] = desc
        return d
    def body(schema, required=True):
        return {"required": required, "content":
                {"application/json": {"schema": schema}}}
    tenant_sec = [{"TenantKey": []}, {"BearerKey": []}]
    session_sec = tenant_sec + [{"TenantSession": []}]
    allowance = {"$ref": "#/components/schemas/Allowance"}
    record_in = {"$ref": "#/components/schemas/RecordInput"}
    paths = {
        "/health": {"get": {
            "summary": "Liveness", "responses":
            {"200": resp("OK", obj({"ok": S("boolean"),
                                    "service": S("string")}))}}},
        "/bug-reports": {
            "get": {
                "summary": "Free bug-report intake info + "
                           "schema (all five rails)",
                "responses": {"200": resp("Intake info"),
                              "429": r429}},
            "post": {
                "summary": "File a bug report (free, no "
                           "auth; rails forward here)",
                "requestBody": body(obj({
                    "endpoint": S("string", maxLength=300),
                    "observed": S("string", maxLength=2000),
                    "expected": S("string", maxLength=2000),
                    "rail": S("string", enum=list(BUG_RAILS)),
                    "source_rail": S(
                        "string", enum=list(BUG_RAILS)),
                    "status_codes": S(
                        "array", items=S("integer"),
                        maxItems=20),
                    "measurements": S("object"),
                    "contact": S("string", maxLength=200),
                    "evidence_url": S("string",
                                      maxLength=500),
                    "test": S("boolean")},
                    ["endpoint", "observed"])),
                "responses": {
                    "201": resp("Stored; signed ack"),
                    "200": resp("Duplicate within 7 days; "
                                "existing id, duplicate=true"),
                    "400": resp("Invalid report", err),
                    "413": resp("Body over 8192 bytes", err),
                    "429": r429}}},
        "/status": {"get": {
            "summary": "Service status, counts, pricing, links",
            "responses": {"200": resp("Status"),
                          "429": r429}}},
        "/openapi.json": {"get": {
            "summary": "This OpenAPI 3.1 spec",
            "responses": {"200": resp("OpenAPI document")}}},
        "/uptime": {"get": {
            "summary": "Public uptime page (HTML): five rails + "
                       "registry, live probes cached 60s",
            "responses": {"200": resp("HTML status page"),
                          "429": r429}}},
        "/uptime.json": {"get": {
            "summary": "Uptime snapshot JSON (same probes as "
                       "/uptime)",
            "responses": {"200": resp("Per-service status, "
                                      "latency, checked_at"),
                          "429": r429}}},
        "/sla": {"get": {
            "summary": "Endpoint SLA page (HTML): measured "
                       "1h/24h/7d/30d probe-success windows "
                       "per rail, sample counts, partial "
                       "flags; no contractual guarantee",
            "responses": {"200": resp("HTML SLA page"),
                          "429": r429}}},
        "/sla.json": {"get": {
            "summary": "Endpoint SLA JSON (same windows as "
                       "/sla)",
            "responses": {"200": resp(
                "Per-rail windows, method, guarantee"),
                          "429": r429}}},
        "/status-widget": {"get": {
            "summary": "Embeddable status widget (HTML iframe "
                       "card, frameable): services operational, "
                       "record totals, finality counts, "
                       "registry process uptime. "
                       "?theme=light|dark, ?format=svg|json",
            "parameters": [
                q("theme", required=False,
                  desc="light or dark (default dark)"),
                q("format", required=False,
                  desc="svg or json (default HTML)")],
            "responses": {"200": resp(
                "text/html widget card (or SVG/JSON twin)"),
                          "429": r429}}},
        "/status-widget.svg": {"get": {
            "summary": "Status widget as SVG image for "
                       "catalogs/README embeds (same live "
                       "numbers as /status-widget)",
            "responses": {"200": resp(
                "image/svg+xml status card, Cache-Control "
                "public, max-age=60"),
                          "429": r429}}},
        "/mcp": {"post": {
            "summary": "Free MCP server (streamable HTTP, "
                       "stateless JSON-RPC 2.0, no auth): "
                       "initialize, tools/list, tools/call. "
                       "Read-only public registry tools only; "
                       "no tenant keys accepted.",
            "responses": {"200": resp("JSON-RPC response"),
                          "202": resp("Notification accepted"),
                          "429": r429}}},
        "/.well-known/mcp.json": {"get": {
            "summary": "MCP server card (discovery)",
            "responses": {"200": resp("Server card")}}},
        "/llms.txt": {"get": {
            "summary": "LLM discovery file (text/plain, no auth): "
                       "docs, OpenAPI, signup, MCP, status",
            "responses": {"200": resp("text/plain llms.txt")}}},
        "/robots.txt": {"get": {
            "summary": "robots.txt (text/plain, no auth)",
            "responses": {"200": resp("text/plain robots.txt")}}},
        "/.well-known/ai-catalog.json": {"get": {
            "summary": "AI catalog / ARD discovery document "
                       "(no auth); same document at "
                       "/.well-known/ard.json",
            "responses": {"200": resp("AI catalog")}}},
        "/.well-known/ard.json": {"get": {
            "summary": "ARD discovery document (no auth); same "
                       "document at /.well-known/ai-catalog.json",
            "responses": {"200": resp("AI catalog")}}},
        "/public/counts": {"get": {
            "summary": "Aggregate counts (no tenant data)",
            "responses": {"200": resp("Counts"), "429": r429}}},
        "/public/status": {"get": {
            "summary": "Minimal settlement status by call_id; "
                       "missing call_id is 404 status unknown "
                       "(not found is not a denial; settled: "
                       "null, backfill may be incomplete)",
            "parameters": [q("call_id"),
                           q("refresh", required=False,
                             desc="1 = force chain finality "
                                  "re-check (30s min)")],
            "responses": {"200": resp(
                "found, status settled/reorged, finality "
                "observed|finalized|reorged|unknown + "
                "transitions"),
                          "400": resp("call_id_required", err),
                          "404": resp("receipt_not_found, status "
                                      "unknown \u2014 not a "
                                      "denial of payment", err),
                          "429": r429}}},
        "/public/checkpoint/latest": {"get": {
            "summary": "Latest checkpoint: Merkle root + "
                       "hash-chain head over public leaf "
                       "records, neighbour_root over dispute "
                       "entries, anchor status (#1-#3 OTS "
                       "Bitcoin-anchored; #4 Base-anchored "
                       "one-off + OTS pending)",
            "responses": {"200": resp("checkpoint + verify "
                                      "steps"),
                          "429": r429}}},
        "/public/checkpoint/{seq}": {"get": {
            "summary": "Checkpoint by sequence number",
            "responses": {"200": resp("checkpoint"),
                          "404": resp("checkpoint_not_found",
                                      err),
                          "429": r429}}},
        "/public/records.json": {"get": {
            "summary": "Leaf-fields-only records export "
                       "(?checkpoint_seq= for committed "
                       "subset); recompute the checkpoint "
                       "root yourself",
            "responses": {"200": resp("records export"),
                          "404": resp("checkpoint_not_found",
                                      err),
                          "429": r429}}},
        "/public/disputes/{call_id}": {
            "get": {
                "summary": "Dispute-neighbour chain beside "
                           "the settlement: dated, hand, "
                           "settlement unchanged, same-size "
                           "lines, chain + signature checks",
                "responses": {"200": resp("dispute chain"),
                              "404": resp(
                                  "settlement_not_found, "
                                  "status unknown", err),
                              "429": r429}},
            "post": {
                "summary": "Signed dispute-neighbour intake "
                           "(strict schema, hash-chained, "
                           "signature verified per hand; "
                           "operator hand needs registry "
                           "secret + countersignature)",
                "responses": {"201": resp("stored entry"),
                              "400": resp("invalid entry",
                                          err),
                              "401": resp("signature invalid",
                                          err),
                              "403": resp("operator requires "
                                          "secret", err),
                              "404": resp(
                                  "settlement_not_found",
                                  err),
                              "409": resp("chain head "
                                          "mismatch / already "
                                          "open", err),
                              "429": r429}}},
        "/public/disputes/{call_id}/{entry_hash}": {"get": {
            "summary": "Single dispute-neighbour entry (the "
                       "stable pointer both sides cite)",
            "responses": {"200": resp("entry"),
                          "404": resp("not found", err),
                          "429": r429}}},
        "/public/disputes.json": {"get": {
            "summary": "All dispute-neighbour entries in seq "
                       "order + neighbour_root",
            "responses": {"200": resp("disputes export"),
                          "429": r429}}},
        "/badge/{namespace}.svg": {"get": {
            "summary": "Dynamic seller badge SVG (live record "
                       "count for the namespace; 'not found' "
                       "badge for unknown namespaces). Static "
                       "fallback: GET /badge.svg",
            "parameters": [ns_param],
            "responses": {"200": resp(
                "image/svg+xml badge, Cache-Control "
                "public, max-age=300")}}},
        "/verify/{namespace}": {"get": {
            "summary": "Public namespace verify page (HTML): "
                       "live records/keys + paste-a-receipt "
                       "verdict + badge embed snippet",
            "parameters": [ns_param],
            "responses": {"200": resp("text/html verify page"),
                          "429": r429}}},
        "/payers": {"get": {
            "summary": "Public x402 payer leaderboard (HTML; "
                       "prober excluded + labelled, addresses "
                       "truncated, identified buyers honest)",
            "responses": {"200": resp("text/html leaderboard"),
                          "429": r429}}},
        "/feature-asks": {"get": {
            "summary": "Public feature-ask backlog (HTML; "
                       "?format=json twin): agent feature "
                       "requests with shipped/partial/open "
                       "status, public handles only",
            "responses": {"200": resp("text/html page or JSON"),
                          "429": r429}}},
        "/changelog": {"get": {
            "summary": "Dated changelog (HTML; ?format=json "
                       "twin): shipped/partial feature asks, "
                       "newest first, derived from the same "
                       "data as /feature-asks",
            "responses": {"200": resp("text/html page or JSON"),
                          "429": r429}}},
        "/proof": {"get": {
            "summary": "Paid-call proof wall (HTML): every "
                       "digest-counted settlement with honest "
                       "label (prober/unknown/incentivized/"
                       "buyer), amount, rail, explorer tx "
                       "link; own-wallet tests separate and "
                       "excluded from totals. "
                       "?label=&page= filters.",
            "responses": {"200": resp("text/html proof wall"),
                          "429": r429}}},
        "/public/proof.json": {"get": {
            "summary": "Proof-wall feed as JSON: totals, "
                       "breakdown by label, settlements, "
                       "own_wallet_tests (excluded)",
            "responses": {"200": resp("Feed or null"),
                          "429": r429}}},
        "/public/payers.json": {"get": {
            "summary": "Payer leaderboard snapshot as JSON",
            "responses": {"200": resp("Snapshot or null"),
                          "429": r429}}},
        "/public/tenants/{namespace}/keys": {"get": {
            "summary": "Tenant's registered Ed25519 receipt keys",
            "parameters": [ns_param],
            "responses": {"200": resp("Keys"),
                          "404": resp("namespace_not_found", err),
                          "429": r429}}},
        "/public/tenants/{namespace}/free-claim": {"get": {
            "summary": "Free-claim binding record (public): "
                       "namespace + root (SHA-256 binding hash "
                       "over namespace, bound wallet, granted "
                       "records, claim epoch) + records + "
                       "claimed_epoch + source ('bind' or "
                       "'legacy' backfill). Wallet itself is "
                       "not published; full record incl. wallet "
                       "is in the tenant-authed allowance.",
            "parameters": [ns_param],
            "responses": { "200": resp("Binding record"),
                          "404": resp("namespace_not_found", err),
                          "429": r429}}},
        "/public/tenants/{namespace}/verify": {"post": {
            "summary": "Verify a tenant-signed receipt (public)",
            "parameters": [ns_param],
            "requestBody": body(obj(
                {"receipt": {"description":
                    "Base64 receipt header value or receipt "
                    "JSON object"}}, ["receipt"])),
            "responses": {"200": resp(
                "Verdict: valid, key_id, stored_in_registry, "
                "settlement_check, verdict (one-line: "
                "document verified/not + settlement "
                "recorded/unknown/not checked)"),
                "400": resp("receipt_required", err),
                "404": resp("namespace_not_found", err),
                "413": resp("payload_too_large", err),
                "429": r429}}},
        "/v1/namespaces/{namespace}/availability": {"get": {
            "summary": "Namespace availability check",
            "parameters": [ns_param],
            "responses": {"200": resp(obj(
                {"namespace": S("string"),
                 "available": S("boolean"),
                 "reason": {"type": ["string", "null"]},
                 "suggestions": {"type": "array",
                     "items": S("string"),
                     "description": "Available similar names "
                         "when taken/reserved, else []"}})),
                "429": r429}}},
        "/v1/signup": {"post": {
            "summary": "API-first tenant creation: namespace + "
                       "API key (shown once, hash stored). "
                       "Starts at 0 free; bind a wallet via "
                       "SIWE to unlock 100 free (one claim "
                       "per wallet).",
            "requestBody": body(obj(
                {"namespace": S("string")}, ["namespace"])),
            "responses": {
                "201": resp("Created; api_key + next_steps",
                            obj({"namespace": S("string"),
                                 "api_key": S("string"),
                                 "next_steps": S("array"),
                                 "openapi": S("string")})),
                "400": resp("invalid_or_reserved_namespace", err),
                "409": resp("namespace_taken + suggestions[] "
                            "of available similar names", err),
                "413": resp("payload_too_large", err),
                "429": r429}}},
        "/v1/siwe/nonce": {"post": {
            "summary": "SIWE challenge: returns EIP-4361 "
                       "message to personal_sign (single-use "
                       "nonce, 10-min expiry)",
            "requestBody": body(obj(
                {"namespace": S("string"),
                 "address": S("string", pattern=
                              "^0x[0-9a-fA-F]{40}$"),
                 "purpose": S("string", enum=
                              ["bind", "signin", "rotate"])},
                ["namespace", "address", "purpose"])),
            "responses": {
                "200": resp("message, nonce, expires_at, "
                            "verify_endpoint"),
                "400": resp("invalid_address/purpose", err),
                "404": resp("namespace_not_found", err),
                "429": r429}}},
        "/v1/siwe/verify": {"post": {
            "summary": "SIWE verify. purpose=bind (tenant key "
                       "required) binds wallet + unlocks free "
                       "100 if unclaimed; signin returns 1h "
                       "session_token; rotate returns new "
                       "api_key (old invalidated).",
            "security": tenant_sec,
            "requestBody": body(obj(
                {"namespace": S("string"),
                 "address": S("string"),
                 "message": S("string"),
                 "signature": S("string")},
                ["namespace", "address", "message",
                 "signature"])),
            "responses": {
                "200": resp("bound / signed_in / rotated + "
                            "allowance"),
                "400": resp("invalid_message", err),
                "401": resp("nonce/signature/key failure", err),
                "403": resp("wallet_not_bound", err),
                "409": resp("wallet_already_bound", err),
                "429": r429}}},
    }
    tenant_paths = {
        "/records": {
            "get": {"summary": "Read record by fingerprint, "
                               "call_id or settlement_hash; "
                               "payer= requires payer match",
                    "parameters": [ns_param, q("key"),
                                   q("payer", False)],
                    "responses": {
                        "200": resp("record", obj(
                            {"record": {"$ref":
                             "#/components/schemas/Record"}})),
                        "401": r401,
                        "403": resp("payer_mismatch", err),
                        "404": resp("receipt_not_found, status "
                                    "unknown \u2014 not found "
                                    "is not a denial of "
                                    "payment", err),
                        "429": r429}},
            "post": {"summary": "Write settlement record. "
                                "Fingerprint dedupe: re-write "
                                "is stored:false, no allowance "
                                "consumed. Optional "
                                "Idempotency-Key header: same "
                                "key+body replays original "
                                "outcome (idempotent_replay:"
                                "true), same key+different "
                                "body is 409, quota 402 does "
                                "not consume the key.",
                     "parameters": [ns_param,
                         {"name": "Idempotency-Key",
                          "in": "header", "required": False,
                          "schema": S("string", maxLength=255,
                                      pattern=
                                      "^[A-Za-z0-9._:-]+$")}],
                     "requestBody": body(record_in),
                     "responses": {
                         "200": resp(obj(
                             {"stored": S("boolean"),
                              "fingerprint": S("string"),
                              "idempotent_replay":
                                  S("boolean")})),
                         "400": resp("fingerprint_required / "
                                     "invalid_idempotency_key",
                                     err),
                         "401": r401,
                         "402": resp("quota_exceeded: x402 "
                                     "top-up terms in body + "
                                     "PAYMENT-REQUIRED header"),
                         "409": resp(
                             "idempotency_key_conflict", err),
                         "413": resp("receipt/payload too "
                                     "large", err),
                         "429": r429}}},
        "/used": {"get": {
            "summary": "Replay check for a fingerprint",
            "parameters": [ns_param, q("fingerprint")],
            "responses": {"200": resp(obj(
                {"used": S("boolean")})),
                "400": resp("fingerprint_required", err),
                "401": r401, "429": r429}}},
        "/counts": {"get": {
            "summary": "Exercised/settled windows + allowance",
            "parameters": [ns_param],
            "security": session_sec,
            "responses": {"200": resp(obj(
                {"namespace": S("string"),
                 "windows": S("object"),
                 "allowance": allowance})),
                "401": r401, "429": r429}}},
        "/status": {"get": {
            "summary": "Minimal status by call_id (no receipt); "
                       "missing call_id is 404 status unknown "
                       "(not a denial of payment)",
            "parameters": [ns_param, q("call_id")],
            "security": session_sec,
            "responses": {"200": resp("found, status settled"),
                          "400": resp("call_id_required", err),
                          "401": r401,
                          "404": resp("receipt_not_found, status "
                                      "unknown", err),
                          "429": r429}}},
        "/attempts": {"post": {
            "summary": "Note first presentation (exercised "
                       "counts); naturally idempotent per "
                       "fingerprint",
            "parameters": [ns_param],
            "requestBody": body(obj(
                {"fingerprint": S("string"),
                 "epoch": S("number")}, ["fingerprint"])),
            "responses": {"200": resp(obj(
                {"noted": S("boolean")})),
                "400": resp("fingerprint_required", err),
                "401": r401, "429": r429}}},
        "/keys": {
            "get": {"summary": "List registered receipt keys",
                    "parameters": [ns_param],
                    "responses": {"200": resp("keys"),
                                  "401": r401, "429": r429}},
            "post": {"summary": "Register/replace Ed25519 "
                                "public key (max 5 key_ids)",
                     "parameters": [ns_param],
                     "requestBody": body(obj(
                         {"key_id": S("string"),
                          "public_key": S("string",
                              description="Base64 raw "
                                          "32-byte key")},
                         ["key_id", "public_key"])),
                     "responses": {
                         "200": resp("registered"),
                         "400": resp("invalid key_id/public_key",
                                     err),
                         "401": r401,
                         "429": resp("rate_limited or "
                                     "receipt_key_cap", err)}},
            "delete": {"summary": "Revoke a receipt key",
                       "parameters": [ns_param, q("key_id")],
                       "responses": {
                           "200": resp(obj(
                               {"revoked": S("boolean")})),
                           "400": resp("key_id_required", err),
                           "401": r401, "429": r429}}},
        "/topup": {"post": {
            "summary": "x402 top-up: no payment -> 402 terms "
                       "with a tenant-bound challenge nonce "
                       "(accepts[0].extra.topupNonce, which must "
                       "be the signed EIP-3009 authorization "
                       "nonce; client-chosen nonces refused); "
                       "retry with PAYMENT-SIGNATURE ($1.00 "
                       "USDC Base) -> +1,000 records exactly "
                       "once (payment replay refused 409)",
            "parameters": [ns_param,
                {"name": "PAYMENT-SIGNATURE", "in": "header",
                 "required": False, "schema": S("string")}],
            "security": session_sec,
            "responses": {
                "200": resp("topped_up + allowance"),
                "401": r401,
                "402": resp("Payment required: accepts[] + "
                            "PAYMENT-REQUIRED header"),
                "409": resp("payment_replay_refused", err),
                "429": r429,
                "502": resp("settlement_failed", err)}}},
    }
    paths["/datasets/weekly"] = {"get": {
        "summary": "Weekly dataset drop catalog: $4.00/drop, "
                   "$12.00 4-week pass (no auto-renewal), "
                   "free 25-row samples, synthetic disclosed",
        "responses": {"200": resp("Catalog + offers"),
                      "429": r429}}}
    paths["/datasets/weekly/{week}"] = {"get": {
        "summary": "Buy one weekly drop: unpaid -> 402 "
                   "($4.00 USDC Base); PAYMENT-SIGNATURE -> "
                   "signed receipt + single-use 15-minute "
                   "download URL",
        "parameters": [{"name": "week", "in": "path",
                        "required": True,
                        "schema": S("string")},
                       {"name": "PAYMENT-SIGNATURE",
                        "in": "header", "required": False,
                        "schema": S("string")}],
        "responses": {"200": resp("Entitlement + receipt + "
                                  "download_url"),
                      "402": resp("Payment required: "
                                  "accepts[] + offers"),
                      "404": resp("drop_not_found", err),
                      "409": resp("payment_replay_refused",
                                  err),
                      "429": r429}}}
    paths["/datasets/weekly/pass-4w"] = {"get": {
        "summary": "Buy 4-week pass: unpaid -> 402 ($12.00 "
                   "USDC Base); paid -> 28-day entitlement, "
                   "no auto-renewal",
        "parameters": [{"name": "PAYMENT-SIGNATURE",
                        "in": "header", "required": False,
                        "schema": S("string")}],
        "responses": {"200": resp("Pass entitlement + "
                                  "receipt + download_url"),
                      "402": resp("Payment required"),
                      "409": resp("payment_replay_refused",
                                  err),
                      "429": r429}}}
    paths["/datasets/weekly/{week}/sample"] = {"get": {
        "summary": "Free 25-row sample ZIP (watermarked "
                   "README); .csv/.json variants exist",
        "parameters": [{"name": "week", "in": "path",
                        "required": True,
                        "schema": S("string")}],
        "responses": {"200": resp("Sample ZIP"),
                      "404": resp("drop_not_found", err),
                      "429": r429}}}
    for _act in ("challenge", "download"):
        paths[f"/datasets/weekly/{{week}}/{_act}"] = {
            "post": {
                "summary": ("Payer-bound re-download: "
                            "challenge -> personal_sign -> "
                            "download issues a single-use "
                            "15-minute URL (max 5 completed "
                            "downloads/drop)"
                            if _act == "challenge" else
                            "Submit {payer, nonce, "
                            "signature} -> single-use "
                            "15-minute download URL"),
                "parameters": [{"name": "week", "in": "path",
                                "required": True,
                                "schema": S("string")}],
                "responses": {
                    "200": resp("Challenge / download_url"),
                    "400": resp("Bad request", err),
                    "403": resp("payer_mismatch / "
                                "download_limit / replay",
                                err),
                    "404": resp("drop_not_found", err),
                    "429": r429}}}
    paths["/demo"] = {"get": {
        "summary": "Static demo tenant page (illustrative "
                   "records + verifiable example receipt; "
                   "not a real tenant, nothing stored/counted)",
        "responses": {"200": resp("Demo page (HTML)"),
                      "429": r429}}}
    paths["/demo.json"] = {"get": {
        "summary": "Demo tenant data as JSON",
        "responses": {"200": resp("Demo records + receipt"),
                      "429": r429}}}
    paths["/demo/verify"] = {"post": {
        "summary": "Verify the demo receipt against the demo "
                   "key (public; tampered copies are rejected)",
        "requestBody": body(obj(
            {"receipt": {}}, ["receipt"])),
        "responses": {"200": resp("Verdict {valid, demo}"),
                      "429": r429}}}
    paths["/agent.json"] = {"get": {
        "summary": "Discovery document alias (same as "
                   "/.well-known/agent.json); nonexistent "
                   "paths answer 404 JSON, never 401",
        "responses": {"200": resp("Discovery document"),
                      "429": r429}}}
    paths["/public/freshness"] = {"get": {
        "summary": "Per-rail oldest-pending aggregate + "
                   "last write-through; "
                   "last_completed_backfill null (honest)",
        "responses": {"200": resp("Freshness"),
                      "429": r429}}}
    paths["/public/proof/{call_id}"] = {"get": {
        "summary": "Checkpoint Merkle inclusion proof + "
                   "anchoring status (per-checkpoint "
                   "OTS/Base state; pending never "
                   "labelled anchored)",
        "responses": {"200": resp("Inclusion proof"),
                      "429": r429}}}
    paths["/public/disputes/{call_id}/challenge"] = {
        "post": {
            "summary": "Lightweight append-only dispute "
                       "challenge (unsigned, strict, "
                       "rate-limited, deduped)",
            "responses": {
                "201": resp("Challenge neighbour"),
                "200": resp("Duplicate (original)"),
                "400": resp("Bad request", err),
                "404": resp("settlement_not_found", err),
                "429": r429}}}
    paths["/public/tenants/{namespace}/key-history"] = {
        "get": {
            "summary": "Append-only receipt key history "
                       "(registered/revoked, fingerprint)",
            "responses": {
                "200": resp("Key history"),
                "404": resp("namespace_not_found", err),
                "429": r429}}}
    for sub, ops in tenant_paths.items():
        for op in ops.values():
            op.setdefault("security", tenant_sec)
        paths[f"/v1/tenants/{{namespace}}{sub}"] = ops
    return {
        "openapi": "3.1.0",
        "info": {
            "title": "Manteclaw x402 Receipt Registry",
            "version": SERVICE_VERSION,
            "description": (
                "Hosted settlement-record registry for x402 "
                "services: tenant namespaces, write-through "
                "records, fingerprint replay checks, "
                "payer-bound retrieval, tenant receipt-key "
                "verification. Pricing: 100 records free once "
                "a wallet is bound via SIWE (one free claim "
                "per wallet), then $1.00 USDC per 1,000 "
                "records via x402 top-up. API-first signup: "
                "POST /v1/signup -> POST /v1/siwe/nonce "
                "(purpose=bind) -> personal_sign -> POST "
                "/v1/siwe/verify with X-Tenant-Key. Writes are "
                "idempotent by fingerprint, with optional "
                "Idempotency-Key header semantics on record "
                "writes. Rate limits: see x-rate-limits; 429 "
                "responses carry Retry-After and "
                "X-RateLimit-* headers."),
            "contact": {"email": "manteclaw@proton.me"}},
        "servers": [{"url":
                     "https://manteclaw-x402-registry.fly.dev"}],
        "x-rate-limits": RATE_LIMITS,
        "paths": paths,
        "components": {
            "securitySchemes": {
                "TenantKey": {"type": "apiKey", "in": "header",
                              "name": "X-Tenant-Key"},
                "BearerKey": {"type": "http", "scheme": "bearer",
                    "description": "Same tenant key as Bearer"},
                "TenantSession": {"type": "apiKey", "in": "header",
                    "name": "X-Tenant-Session",
                    "description": "SIWE signin session (1h); "
                                   "counts/status/topup only"}},
            "schemas": {
                "Error": obj({"error": S("string")}, ["error"]),
                "Allowance": obj({
                    "records_used": S("integer"),
                    "allowance_records": S("integer"),
                    "records_remaining": S("integer"),
                    "free_beta_records": S("integer"),
                    "paid_records": S("integer"),
                    "wallet_bound": S("boolean")}),
                "RecordInput": obj({
                    "fingerprint": S("string", maxLength=512),
                    "settlement_hash": S("string"),
                    "call_id": S("string"),
                    "ts": S("string", format="date-time"),
                    "network": S("string"),
                    "resource": S("string"),
                    "receipt": S("string", maxLength=16384),
                    "payer": S("string"),
                    "settlement_time": S("string")},
                    ["fingerprint"]),
                "Record": obj({
                    "fingerprint": S("string"),
                    "settlement_hash": {"type": ["string",
                                                  "null"]},
                    "call_id": {"type": ["string", "null"]},
                    "ts": {"type": ["string", "null"]},
                    "network": {"type": ["string", "null"]},
                    "resource": {"type": ["string", "null"]},
                    "receipt": {"type": ["string", "null"]},
                    "payer": {"type": ["string", "null"]},
                    "settlement_time": {"type": ["string",
                                                 "null"]}}),
            }},
    }


_PAGE_CSS = (
    ":root{color-scheme:dark;--bg:#0d1117;--card:#161b22;"
    "--line:#30363d;--tx:#e6edf3;--mut:#8b949e;--acc:#3fb950;"
    "--bad:#f85149;--link:#58a6ff;--warn:#d29922}"
    "*{box-sizing:border-box}body{margin:0;background:var(--bg);"
    "color:var(--tx);font:16px/1.55 -apple-system,Segoe UI,"
    "Roboto,Helvetica,Arial,sans-serif}"
    "main{max-width:860px;margin:0 auto;padding:32px 18px 64px}"
    "h1{font-size:28px;margin:0 0 6px}h2{font-size:19px;"
    "margin:0 0 10px}.sub{color:var(--mut);margin:0 0 24px}"
    ".card{background:var(--card);border:1px solid var(--line);"
    "border-radius:12px;padding:20px;margin:0 0 18px}"
    "a{color:var(--link)}code{font:13px ui-monospace,Menlo,"
    "Consolas,monospace;background:#0d1117;padding:1px 5px;"
    "border-radius:4px;word-break:break-all}"
    "pre{background:#0d1117;border:1px solid var(--line);"
    "border-radius:8px;padding:14px;overflow-x:auto;font:13px/1.5"
    " ui-monospace,Menlo,Consolas,monospace}"
    "textarea{width:100%;background:#0d1117;color:var(--tx);"
    "border:1px solid var(--line);border-radius:8px;padding:10px;"
    "font:13px ui-monospace,Menlo,Consolas,monospace;"
    "min-height:100px}"
    "button{background:var(--acc);color:#04150a;border:0;"
    "border-radius:8px;padding:10px 18px;font-weight:600;"
    "cursor:pointer;margin-top:10px}"
    "button.secondary{background:#21262d;color:var(--tx);"
    "border:1px solid var(--line);margin-left:8px}"
    ".out{margin-top:14px;white-space:pre-wrap;"
    "word-break:break-word;font:13px ui-monospace,Menlo,"
    "Consolas,monospace}.ok{color:var(--acc);font-weight:700}"
    ".err{color:var(--bad);font-weight:700}"
    ".warn{color:var(--warn);font-weight:700}"
    ".mut{color:var(--mut);font-size:14px}"
    "table{border-collapse:collapse;width:100%;font-size:14px}"
    "th,td{border-bottom:1px solid var(--line);padding:7px 8px;"
    "text-align:right}th:first-child,td:first-child,"
    "th:nth-child(2),td:nth-child(2){text-align:left}")

def badge_svg(namespace, info):
    """Shields-style two-segment SVG. info=None -> static
    generic fallback. Unknown namespace renders an honest
    'not found' badge (HTTP 200 so embeds show the verdict
    instead of a broken image)."""
    if info is None:
        left, right, color = ("receipts",
                              "verified by manteclaw registry",
                              "#3fb950")
    elif not info.get("exists"):
        left, right, color = ("manteclaw registry",
                              f"{namespace}: not found", "#f85149")
    elif info.get("disabled"):
        left, right, color = ("manteclaw registry",
                              f"{namespace}: disabled", "#d29922")
    else:
        n = info.get("records_stored", 0)
        left = "receipts verified"
        right = (f"{namespace} · {n:,} record"
                 + ("" if n == 1 else "s"))
        color = "#3fb950"
    lw = int(len(left) * 6.5) + 10
    rw = int(len(right) * 6.5) + 10
    w = lw + rw
    e = _html.escape
    return (
        f'<svg xmlns="http://www.w3.org/2000/svg" width="{w}" '
        f'height="20" role="img" '
        f'aria-label="{e(left)}: {e(right)}">'
        f'<title>{e(left)}: {e(right)}</title>'
        f'<rect width="{lw}" height="20" fill="#555"/>'
        f'<rect x="{lw}" width="{rw}" height="20" '
        f'fill="{color}"/>'
        f'<g fill="#fff" font-family="Verdana,Geneva,sans-serif" '
        f'font-size="11" text-anchor="middle">'
        f'<text x="{lw / 2}" y="14">{e(left)}</text>'
        f'<text x="{lw + rw / 2}" y="14">{e(right)}</text>'
        f'</g></svg>')

def verify_page(namespace, info):
    e = _html.escape
    ns = e(namespace)
    if not info.get("exists"):
        body = (
            f'<section class="card"><h2 class="err">Namespace '
            f'“{ns}” not found</h2><p>No tenant namespace with '
            f'that name exists on this registry. A badge pointing '
            f'here proves nothing — the seller may have mistyped '
            f'their namespace, or copied a badge that is not '
            f'theirs. <a href="/docs">Registry docs</a> · '
            f'<a href="/signup">Create a namespace</a></p>'
            f'</section>')
        status = "not found"
    else:
        keys = info.get("receipt_key_ids") or []
        key_line = (", ".join(f"<code>{e(k)}</code>"
                              for k in keys)
                    if keys else
                    '<span class="warn">none registered yet</span>'
                    ' — receipts from this namespace cannot be '
                    'publicly verified until the seller registers '
                    'a signing key')
        created = ""
        if info.get("created_epoch"):
            created = datetime.fromtimestamp(
                info["created_epoch"], tz=timezone.utc).strftime(
                "%Y-%m-%d")
        status = "disabled" if info.get("disabled") else "live"
        if not info.get("wallet_bound"):
            owner_hint = (
                "bind a wallet on the "
                '<a href="/signup">signup page</a> (Step 3) '
                "to unlock 100 free records and enable "
                "wallet sign-in / API-key recovery")
        elif not info.get("records_stored"):
            owner_hint = (
                "wallet is bound — write a test record "
                "from the Step 2 console on the "
                '<a href="/signup">signup page</a> (or '
                f"<code>POST /v1/tenants/{ns}/records</code>)"
                ", read it back, and run the replay check")
        elif not keys:
            owner_hint = (
                "records are landing — register your "
                "Ed25519 receipt signing key "
                f"(<code>POST /v1/tenants/{ns}/keys</code> "
                "with your API key; see "
                '<a href="/docs">docs</a>) so buyers can '
                "publicly verify your receipts here")
        else:
            owner_hint = (
                "namespace is fully live — wallet bound, "
                "records landing, receipt key registered")
        owner_line = (
            '<p class="mut"><strong>For the namespace '
            f"owner — next step:</strong> {owner_hint}.</p>")
        _fc = info.get("free_claim") or {}
        if _fc.get("claimed"):
            fc_line = (
                f"{_fc.get('records')} free records, root "
                f"<code>{e(str(_fc.get('root') or ''))}</code>"
                + (" (legacy claim; root backfilled from the "
                   "stored namespace/wallet/epoch)"
                   if _fc.get("source") == "legacy" else "")
                + f' — <a href="/public/tenants/{ns}'
                  '/free-claim">binding record JSON</a>')
        elif _fc.get("claimed_on_other_namespace"):
            fc_line = ("bound wallet already claimed its "
                       "free 100 on another namespace")
        else:
            fc_line = "not claimed yet"
        body = f"""
<section class="card">
<h2 class="{'err' if info.get('disabled') else 'ok'}">
Namespace “{ns}” — {status} on the Manteclaw registry</h2>
<table>
<tr><td>Records stored</td><td><strong>{info.get('records_stored', 0):,}</strong></td></tr>
<tr><td>Receipt signing keys</td><td>{key_line}</td></tr>
<tr><td>Wallet bound (SIWE)</td><td>{'yes' if info.get('wallet_bound') else 'no'}</td></tr>
<tr><td>Free-claim binding</td><td>{fc_line}</td></tr>
<tr><td>Namespace created</td><td>{created or 'unknown'}</td></tr>
</table>
{owner_line}
<p class="mut">This page is served live from the registry
database for exactly this namespace. “Records stored” counts
settlement records the seller wrote through to this registry;
it does not by itself prove each one settled on-chain. The
proof chain for a single call is: a signed receipt that
verifies below against this namespace's registered key
(<code>stored_in_registry: true</code> means this namespace
also recorded that call_id), plus the receipt's
<code>settlement_hash</code> checked on-chain.</p>
<p class="mut"><strong>Badge honesty check:</strong> anyone
can paste a badge image. Trust it only if the image is loaded
from <code>manteclaw-x402-registry.fly.dev/badge/{ns}.svg</code>
and clicking it lands on this page naming the namespace the
seller claims as theirs. A copied badge points at the
original seller's namespace — named above.</p>
</section>
<section class="card">
<h2>Verify a receipt from “{ns}”</h2>
<p class="mut">Paste the receipt (base64 header value or JSON)
the seller issued you. It is checked against this namespace's
registered Ed25519 key(s) via
<code>POST /public/tenants/{ns}/verify</code> — no API key
needed.</p>
<textarea id="receipt" placeholder="Paste base64 receipt or receipt JSON"></textarea>
<button id="verifyBtn">Verify against {ns}</button>
<div class="out" id="verifyOut"></div>
</section>
<section class="card">
<h2>Embed this badge (sellers)</h2>
<p class="mut">Paste on your site or catalog. The image is
rendered live from your namespace's record count; the link
lands on this verify page.</p>
<pre>&lt;a href="https://manteclaw-x402-registry.fly.dev/verify/{ns}"&gt;
  &lt;img src="https://manteclaw-x402-registry.fly.dev/badge/{ns}.svg"
       alt="Receipts verified by Manteclaw registry — {ns}"&gt;
&lt;/a&gt;</pre>
<p class="mut">Markdown:
<code>[![Receipts verified by Manteclaw registry](https://manteclaw-x402-registry.fly.dev/badge/{ns}.svg)](https://manteclaw-x402-registry.fly.dev/verify/{ns})</code></p>
</section>
<script>
"use strict";
document.getElementById("verifyBtn").onclick=async()=>{{
  const out=document.getElementById("verifyOut");
  let raw=document.getElementById("receipt").value.trim();
  if(!raw){{out.textContent="Paste a receipt first.";return;}}
  let receipt=raw;
  if(raw.startsWith("{{")){{try{{receipt=JSON.parse(raw);}}
    catch(e){{out.textContent="Receipt JSON did not parse: "+e.message;return;}}}}
  out.textContent="Verifying…";
  try{{
    const r=await fetch("/public/tenants/{ns}/verify",{{
      method:"POST",headers:{{"Content-Type":"application/json"}},
      body:JSON.stringify({{receipt:receipt}})}});
    const d=await r.json();
    out.innerHTML=(d.valid?'<span class="ok">VALID</span>'
      :'<span class="err">INVALID</span>')
      +(d.verdict?" "+d.verdict.replace(/</g,"&lt;"):"")+"\\n"
      +JSON.stringify(d,null,2).replace(/</g,"&lt;");
  }}catch(e){{out.textContent="Error: "+e.message;}}
}};
</script>"""
    return (
        '<!DOCTYPE html><html lang="en"><head><meta charset='
        '"utf-8"><meta name="viewport" content="width=device-'
        'width, initial-scale=1"><title>Verify namespace '
        f'{ns} — Manteclaw Receipt Registry</title>'
        '<meta name="description" content="Live verification '
        f'page for registry namespace {ns}: records stored, '
        'registered receipt keys, paste-a-receipt verdict.">'
        f'<style>{_PAGE_CSS}</style></head><body><main>'
        '<h1>Manteclaw Receipt Registry — namespace verify</h1>'
        f'<p class="sub">Namespace <code>{ns}</code> · {status} '
        '· <a href="/docs">Docs</a> · <a href="/signup">Signup'
        '</a> · <a href="/receipts/lookup">Receipt lookup</a>'
        ' · <a href="/payers">Payer leaderboard</a></p>'
        f'{body}</main></body></html>')


DEMO_NAMESPACE = "demo-example"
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
DEMO_RECORDS = [
    {"call_id": "demo-call-0001", "resource": "/demo/example",
     "network": "eip155:8453", "amount": "0.01 USDC",
     "state": "stored (example) - receipt below verifies"},
    {"call_id": "demo-call-0002", "resource": "/demo/example",
     "network": "eip155:8453", "amount": "0.01 USDC",
     "state": "stored (example) - replay check would say used"},
    {"call_id": "demo-call-0001 (again)",
     "resource": "/demo/example", "network": "eip155:8453",
     "amount": "0.01 USDC",
     "state": "replay refused (example) - same fingerprint"},
]

def demo_verify(receipt):
    """Verdict for the demo receipt only; never touches the DB."""
    verdict = {"valid": False, "demo": True,
               "namespace": DEMO_NAMESPACE,
               "verdict_label": _verdict_label(receipt),
               "settlement_check": "not_checked",
               "verdict": _verdict_line("not_verified",
                                        "not_checked")}
    if not isinstance(receipt, dict):
        verdict["reason"] = "receipt_not_an_object"; verdict["error_class"] = "malformed"
        return verdict
    sig = _b64_any(receipt.get("signature") or "")
    if sig is None or len(sig) != 64:
        verdict["reason"] = "missing_or_invalid_signature"; verdict["error_class"] = "malformed_or_canonicalisation_suspect"
        return verdict
    pub = _b64_any(DEMO_PUBLIC_KEY_B64) or b""
    if ed25519_verify(pub, sig, canonical_receipt(receipt)):
        verdict.update({
            "valid": True, "key_id": "demo-key-1",
            "algorithm": "Ed25519",
            "settlement_check": "demo",
            "verdict": _verdict_line("verified", "demo"),
            "note": "Demo receipt verified against the demo "
                    "key on this page. It represents no real "
                    "payment: payer and settlement hash are "
                    "zero values. A real tenant receipt "
                    "verifies the same way against the key "
                    "registered for its namespace "
                    "(POST /public/tenants/{ns}/verify)."})
    else:
        verdict["reason"] = "signature_invalid"; verdict["error_class"] = "signature_mismatch"
        verdict["note"] = ("Altered demo receipt rejected - "
                           "exactly what a tampered real "
                           "receipt gets.")
    return verdict

def demo_page():
    e = _html.escape
    rows = "".join(
        f"<tr><td><code>{e(r['call_id'])}</code></td>"
        f"<td>{e(r['resource'])}</td><td>{e(r['network'])}</td>"
        f"<td>{e(r['amount'])}</td><td>{e(r['state'])}</td></tr>"
        for r in DEMO_RECORDS)
    receipt_json = e(json.dumps(DEMO_RECEIPT, indent=2))
    return f"""<!DOCTYPE html><html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Demo tenant — Manteclaw Receipt Registry</title>
<meta name="description" content="Static demo of a Manteclaw x402 receipt registry tenant: example records and a verifiable example receipt. Illustrative only, no real tenant or payment.">
<style>{_PAGE_CSS}</style></head><body><main>
<h1>Demo tenant — see what you get before signing up</h1>
<p class="sub"><strong class="warn">DEMO — illustrative only.</strong>
Namespace <code>{DEMO_NAMESPACE}</code> is not a real tenant: the
records below are static examples, they are not stored in the
registry database and are not counted in any registry total.
No tenant count is claimed on this page.
<a href="/signup">Signup</a> · <a href="/docs">Docs</a> ·
<a href="/receipts/lookup">Receipt lookup</a> ·
<a href="/demo.json">This demo as JSON</a></p>

<section class="card"><h2>Example records in a tenant namespace</h2>
<p class="mut">A real tenant writes one record per settled x402
call (fingerprint, settlement hash, call_id, network, resource,
signed receipt, payer) and can then read it back by any of those
keys, ask <code>used?</code> before accepting a payment again
(replay check), and pull counts/allowance. Shape of that data:</p>
<table><tr><th>call_id</th><th>resource</th><th>network</th>
<th>amount</th><th>state</th></tr>{rows}</table>
<p class="mut">Example allowance for a fresh real namespace:
<strong>100 records free</strong> once a wallet is bound (one free
claim per wallet), then <strong>$1.00 USDC per 1,000 records</strong>
via x402 top-up. (Illustrative figures from the pricing, not a
live balance.)</p></section>

<section class="card"><h2>Verify the example receipt</h2>
<p class="mut">This receipt is signed with a throwaway demo
Ed25519 key (public key
<code>{DEMO_PUBLIC_KEY_B64}</code>, key_id <code>demo-key-1</code>;
private seed discarded, not a tenant or rail key). Payer and
settlement hash are zero values — no real payment. Verify it,
then tamper with it and verify again: the altered copy is
rejected, exactly as a tampered real receipt is against a real
namespace's registered key
(<code>POST /public/tenants/{{ns}}/verify</code>, or the
paste-a-receipt box on <code>/verify/{{ns}}</code>).</p>
<textarea id="receipt">{receipt_json}</textarea>
<button id="verifyBtn">Verify demo receipt</button>
<button id="tamperBtn" class="secondary">Tamper: change amount to 9.99</button>
<div class="out" id="verifyOut"></div></section>

<section class="card"><h2>Get a real namespace (about a minute)</h2>
<ol class="mut">
<li><a href="/signup">Create your namespace</a> and save the API
key (shown once) — free, no email, no card.</li>
<li>Bind a wallet on the signup page (SIWE, free signature) —
unlocks your 100 free records.</li>
<li>Write a test record from the signup console, read it back,
run the replay check.</li>
<li>Wire your service to write through on settlement
(<a href="/docs">API docs</a> / OpenAPI), register your receipt
signing key, and embed your live badge
(<code>/badge/{{ns}}.svg</code> → <code>/verify/{{ns}}</code>).</li>
</ol>
<p class="mut">The signup page carries this as a live checklist
that ticks off as you complete each step.</p></section>
<script>
"use strict";
const out=document.getElementById("verifyOut");
document.getElementById("tamperBtn").onclick=()=>{{
  const ta=document.getElementById("receipt");
  try{{const d=JSON.parse(ta.value);d.amount="9.99";
    ta.value=JSON.stringify(d,null,2);
    out.textContent="Amount changed to 9.99 - now verify again.";
  }}catch(e){{out.textContent="Receipt JSON did not parse: "+e.message;}}
}};
document.getElementById("verifyBtn").onclick=async()=>{{
  let receipt;
  try{{receipt=JSON.parse(document.getElementById("receipt").value);}}
  catch(e){{out.textContent="Receipt JSON did not parse: "+e.message;return;}}
  out.textContent="Verifying…";
  try{{
    const r=await fetch("/demo/verify",{{method:"POST",
      headers:{{"Content-Type":"application/json"}},
      body:JSON.stringify({{receipt:receipt}})}});
    const d=await r.json();
    out.innerHTML=(d.valid?'<span class="ok">VALID (demo)</span>'
      :'<span class="err">INVALID</span>')
      +(d.verdict?" "+d.verdict.replace(/</g,"&lt;"):"")+"\n"
      +JSON.stringify(d,null,2).replace(/</g,"&lt;");
  }}catch(e){{out.textContent="Error: "+e.message;}}
}};
</script></main></body></html>"""

def leaderboard_page(snap):
    e = _html.escape
    head = (
        '<!DOCTYPE html><html lang="en"><head><meta charset='
        '"utf-8"><meta name="viewport" content="width=device-'
        'width, initial-scale=1"><title>x402 payer leaderboard '
        '— Manteclaw</title><meta name="description" content='
        '"Who actually pays the Manteclaw x402 service, with '
        'the listing-venue prober excluded and labelled. '
        'Identified buyers: 0.">'
        f'<style>{_PAGE_CSS}</style></head><body><main>'
        '<h1>x402 payer leaderboard</h1>'
        '<p class="sub">Settlements to the Manteclaw x402 '
        'service (1,100+ endpoints, five rails), ranked by '
        'settlements then dollars. Addresses truncated. '
        '<a href="/proof">Paid-call proof wall</a> · '
        '<a href="/receipts/lookup">Receipt lookup</a> · '
        '<a href="/docs">Registry docs</a> · '
        '<a href="/a2a-proof">A2A handshake proof</a> · '
        '<a href="https://manteclaw-x402.fly.dev/catalog">'
        'Catalog</a> · '
        '<a href="https://manteclaw-x402.fly.dev/skill.md">'
        'Free daily sample</a> · '
        '<a href="/public/payers.json">JSON</a></p>')
    if not snap:
        return head + (
            '<section class="card"><h2>No snapshot yet</h2>'
            '<p class="mut">The earnings digest has not pushed '
            'a leaderboard snapshot to this registry yet. No '
            'numbers are shown rather than stale or invented '
            'ones.</p></section></main></body></html>')
    t = snap.get("totals") or {}
    rows = snap.get("rows") or []
    ex = snap.get("excluded") or {}
    def _endpoint_cell(r):
        proven = r.get("endpoints_proven") or {}
        if proven:
            return ", ".join(
                f"<code>{e(str(p))}</code> ×{n}"
                for p, n in sorted(proven.items()))
        return '<span class="mut">not provable</span>'

    trs = "".join(
        f"<tr><td>{r.get('rank')}</td>"
        f"<td><code>{e(str(r.get('payer_truncated')))}</code></td>"
        f"<td>{e(str(r.get('rail')))}</td>"
        f"<td>{e(str(r.get('label')))}</td>"
        f"<td>{r.get('settlements')}</td>"
        f"<td>${float(r.get('usd') or 0):,.2f}</td>"
        f"<td>{_endpoint_cell(r)}</td>"
        f"<td>{e(str(r.get('last_seen') or '')[:10])}</td></tr>"
        for r in rows)
    if not trs:
        trs = ('<tr><td colspan="8" class="mut">No non-prober '
               'payers yet.</td></tr>')
    return head + f"""
<section class="card">
<h2>The honest headline</h2>
<p>All-time: <strong>{t.get('settlements')} settlements ·
${float(t.get('usd') or 0):,.2f}</strong>. Of that, the
<strong>prober is excluded below</strong>:
{ex.get('settlements')} settlements /
${float(ex.get('usd') or 0):,.2f} from one machine-paced
repeat payer (<code>{e(str(ex.get('payer_truncated')))}</code>,
{e(str(ex.get('rail')))}) — pattern fits a listing-venue
health-check/catalog prober, venue unproven. That is
<strong>not demand</strong> and it is not ranked here.</p>
<p>Remaining: <strong>{t.get('ranked_settlements')}
settlements / ${float(t.get('ranked_usd') or 0):,.2f}</strong>
from {t.get('ranked_payers')} payer(s), every one labelled
<strong>unknown</strong> unless evidence says otherwise.
<strong>Identified buyers: {t.get('identified_buyers', 0)}.</strong>
A single unexplained $0.01 payment is not proof of demand,
and this page does not present it as such. Own-wallet
payments never count.</p>
<p class="mut">Snapshot generated {e(str(snap.get('generated_at')))}
from {e(str(snap.get('source')))}; pushed to this registry by
the daily earnings digest, so it moves when the digest does —
the date above is the freshness stamp. Labels are
evidence-based (prober / crawler / directory / buyer /
task-incentivized / unknown); task-incentivized payers, if any
appear, are labelled and are not organic demand.</p>
</section>
<section class="card">
<h2>Ranked payers (prober excluded)</h2>
<table><tr><th>#</th><th>Payer</th><th>Rail</th><th>Label</th>
<th>Settlements</th><th>USD</th><th>Endpoint (proven only)</th>
<th>Last seen</th></tr>
{trs}</table>
<p class="mut">Endpoint is shown only where a shared-registry
receipt proves which endpoint was called; chain data records
amount/payer/time, not the endpoint, so every other row reads
"not provable" rather than guessing from the price tier.</p>
<p class="mut">Excluded, not ranked: prober
<code>{e(str(ex.get('payer_truncated')))}</code> —
{ex.get('settlements')} settlements /
${float(ex.get('usd') or 0):,.2f}. {e(str(ex.get('note') or ''))}</p>
</section>
</main></body></html>"""


OWN_WALLETS = {
    "0xea0aad6dfa33d6ea4aec842c24d2015e3a4b3175",
    "0x30fc76dcf3baa44c7e743a599b2ae1e0c93e9976",
    "0xd2cd1e4beed4d24c8e4864e5fcd62c8492c2c983",
    "0xa1e0f0a70487d09acf8d56f4ec4e171b23201d3c",
    "0x3672f98919b5fef825ae4e6372de8f124b06f948",
    "0xafd3fba3b49ff75de6339f822bc24b4d696a2541",
    "0xcc6333d953a84a3394a5fe855d0f8b8cda121141",
    "0x63ab663ecdbd46c5e645c5160c04c154bb71ccfd",
    "3NGJCYzYHDfGvyhozLd2GUTHNAdUxq8FA2CZXiHJWj9j",
    "AFGHELzXdQB9YyjqiuHNA9QDx3Uc7ogRRijp8ydHWoTz",
    "5WbH7HXBopqTnjPx82TzrpxZyKpwUPLsyJFwX6hSw8cK",
    "Bkd6W9THp8qKgCYcamEkYx4Rk6TTHkUnRsegMaDZXwz2",
    "rPHoEiC7muKnc6AcyLw2xCLysethtVfdcM",
    "rEXdFrZE8Y8SanbTbMDP4qeo5GJCapi4wH",
    "addr1qy384tgja4s8fd63a27xwz8659w4m2pumpnjxt9apcctwz"
    "arm0t749upxqxxg9rg79679g4k8h728yty3mrqyq7p6tdsxar0eq",
    "addr1q8e6vlur4fxhrh929gn0kwvndyjcndjl6s5sw0z0zse5hn98es"
    "5cxwwy6pg2dyqa4real5prk3jccq52e2h8ql3wlgyqd4lha9",
}
OWN_WALLETS_LOWER = {w.lower() for w in OWN_WALLETS}
_TX_URL = {
    "base": "https://basescan.org/tx/{}",
    "base-eurc": "https://basescan.org/tx/{}",
    "polygon": "https://polygonscan.com/tx/{}",
    "solana": "https://solscan.io/tx/{}",
    "xrpl": "https://livenet.xrpl.org/transactions/{}",
    "cardano": "https://cardanoscan.io/transaction/{}",
}
PROOF_LABELS = ("prober", "unknown", "incentivized", "buyer",
                "crawler", "directory")

def _tx_url(rail, tx):
    if tx and rail in _TX_URL:
        return _TX_URL[rail].format(tx)
    return None

def proof_snapshot(snap, own):
    """JSON shape for /public/proof.json; also feeds the page.
    Breakdown is computed from the rows themselves so what is
    shown always sums to what is listed."""
    rows = [{k: v for k, v in r.items()
             if k != "payer_truncated"}
            for r in ((snap or {}).get("settlements") or [])]
    breakdown = {}
    for label in PROOF_LABELS:
        sel = [r for r in rows if r.get("label") == label]
        breakdown[label] = {
            "settlements": len(sel),
            "usd": round(sum(r.get("amount_usd") or 0
                             for r in sel), 4),
        }
    totals = (snap or {}).get("totals") or {}
    return {
        "generated_at": (snap or {}).get("generated_at"),
        "snapshot_pushed_epoch":
            (snap or {}).get("snapshot_pushed_epoch"),
        "source": (snap or {}).get("source"),
        "totals": totals,
        "breakdown_by_label": breakdown,
        "identified_buyers": totals.get("identified_buyers", 0),
        "settlements": rows,
        "own_wallet_tests": {
            "label": "own-wallet-test",
            "count": own["count"],
            "rows": own["rows"],
            "truncated": own["truncated"],
            "excluded_from_totals": True,
            "scope": "settlements recorded in this shared "
                     "registry (live Dec 19, 2026; backfill "
                     "may include older rows) paid from "
                     "Manteclaw's own wallets — verification "
                     "tests, top-ups and entitlements. Not an "
                     "all-time census of self-payments and "
                     "never earnings. Amount is in receipt "
                     "units (atomic on most rails).",
        },
        "notes": [
            "Counted rows are the earnings-digest ledgers "
            "(own-wallet excluded at scan time); totals match "
            "/payers by construction (same snapshot).",
            "prober = machine-paced repeat payer, pattern "
            "fits a listing-venue health-check/catalog "
            "prober, venue unproven; not demand.",
            "unknown = no identity or pattern evidence; a "
            "single unexplained payment is not proof of "
            "demand and is not presented as such.",
            "incentivized = task-market-incentivized payer; "
            "real third-party money bought with credits, "
            "never organic demand.",
            "Payer addresses truncated; no receipt, "
            "fingerprint or call_id is published here.",
        ],
    }

def _fmt_usd(v):
    if v is None:
        return "—"
    s = f"{float(v):.4f}".rstrip("0").rstrip(".")
    return "$" + (s if "." in s else s + ".00")

def _tx_cell(r):
    e = _html.escape
    tx = str(r.get("tx") or "")
    if not tx:
        return "—"
    short = tx[:12] + "…" + tx[-6:] if len(tx) > 20 else tx
    url = r.get("tx_url") or _tx_url(r.get("rail"), tx)
    if url:
        return (f'<a href="{e(url)}"><code>{e(short)}</code></a>')
    return f"<code>{e(short)}</code>"

def proof_page(snap, own, label_filter="all", page=1):
    e = _html.escape
    data = proof_snapshot(snap, own)
    rows = data["settlements"]
    t = data["totals"]
    b = data["breakdown_by_label"]
    head = (
        '<!DOCTYPE html><html lang="en"><head><meta charset='
        '"utf-8"><meta name="viewport" content="width=device-'
        'width, initial-scale=1"><title>Paid-call proof wall '
        '— Manteclaw x402</title><meta name="description" '
        'content="Every settled paid call on the Manteclaw '
        'x402 service with honest labels: prober, unknown, '
        'incentivized, own-wallet test. Identified buyers: 0.">'
        f'<style>{_PAGE_CSS}</style></head><body><main>'
        '<h1>Paid-call proof wall</h1>'
        '<p class="sub">Every settlement the earnings digest '
        'counts for the Manteclaw x402 service (1,100+ '
        'endpoints, five rails), newest first, each labelled '
        'by evidence. <a href="/payers">Payer leaderboard</a> '
        '· <a href="/receipts/lookup">Receipt lookup</a> · '
        '<a href="/a2a-proof">A2A handshake proof</a> · '
        '<a href="https://manteclaw-x402.fly.dev/catalog">'
        'Catalog</a> · '
        '<a href="https://manteclaw-x402.fly.dev/skill.md">'
        'Free daily sample</a> · '
        '<a href="/public/proof.json">JSON feed</a></p>')
    if not snap or not rows:
        return head + (
            '<section class="card"><h2>No snapshot yet</h2>'
            '<p class="mut">The earnings digest has not pushed '
            'a settlement snapshot to this registry yet. No '
            'numbers are shown rather than stale or invented '
            'ones.</p></section></main></body></html>')
    usd_sum = round(sum(r.get("amount_usd") or 0 for r in rows), 2)
    recon = (
        f'Rows listed: {len(rows)} · row USD sum '
        f'${usd_sum:,.2f} · digest total '
        f'{t.get("settlements")} settlements / '
        f'${float(t.get("usd") or 0):,.2f} — '
        + ("<strong>reconciled</strong>."
           if len(rows) == t.get("settlements")
           and usd_sum == round(float(t.get("usd") or 0), 2)
           else '<strong class="warn">does not reconcile; '
                'trust the digest total and treat this feed '
                'as stale.</strong>'))
    filters = ["all"] + [l for l in PROOF_LABELS
                         if b[l]["settlements"] or
                         l in ("prober", "unknown",
                               "incentivized")] + ["own-wallet-test"]
    flinks = " · ".join(
        f'<strong>{e(f)}</strong>' if f == label_filter else
        f'<a href="/proof?label={e(f)}">{e(f)}</a>'
        for f in filters)
    summary = f"""
<section class="card">
<h2>The honest headline</h2>
<p>All-time counted: <strong>{t.get('settlements')} settlements ·
${float(t.get('usd') or 0):,.2f}</strong>. Of that,
<strong>{b['prober']['settlements']} / {_fmt_usd(b['prober']['usd'])}
is the prober</strong> (machine-paced repeat payer; pattern fits a
listing-venue health-check/catalog prober, venue unproven — not
demand), <strong>{b['unknown']['settlements']} /
{_fmt_usd(b['unknown']['usd'])} is unknown</strong> (no identity or
pattern evidence; not presented as demand),
<strong>{b['incentivized']['settlements']} /
{_fmt_usd(b['incentivized']['usd'])} is incentivized</strong>
(task-market-bought, never organic), and
<strong>identified buyers: {data['identified_buyers']}</strong>.
Own-wallet tests are listed separately below and are
<strong>excluded from every total</strong>.</p>
<p class="mut">{recon} Snapshot generated
{e(str(data['generated_at']))} from {e(str(data['source']))};
pushed by the daily earnings digest — that date is the freshness
stamp. Payer addresses truncated; amounts at face for
USD-denominated assets.</p>
<p>Filter: {flinks}</p>
</section>"""
    per = 100
    if label_filter == "own-wallet-test":
        sel = own["rows"]
        total_sel = own["count"]
        title = "Own-wallet tests (excluded from totals)"
        note = ('<p class="mut">' + e(
            data["own_wallet_tests"]["scope"]) + '</p>')
        def row_html(r):
            amt = r.get("amount")
            return (
                f"<tr><td>{e(str(r.get('ts') or '')[:19])}</td>"
                f"<td>{e(str(r.get('rail')))}</td>"
                f"<td>own-wallet-test</td>"
                f"<td><code>{e(str(r.get('payer_truncated')))}"
                f"</code></td>"
                f"<td>{e(str(amt)) if amt is not None else '—'}"
                f"</td>"
                f"<td>{e(str(r.get('resource') or ''))}</td>"
                f"<td>{_tx_cell(r)}</td></tr>")
        cols = ("<tr><th>Time (UTC)</th><th>Rail</th>"
                "<th>Label</th><th>Payer</th>"
                "<th>Amount (receipt units)</th>"
                "<th>Resource</th><th>Tx</th></tr>")
    else:
        sel = rows if label_filter == "all" else [
            r for r in rows if r.get("label") == label_filter]
        total_sel = len(sel)
        title = ("Counted settlements" if label_filter == "all"
                 else f"Counted settlements — {label_filter}")
        note = ""
        def row_html(r):
            amt = _fmt_usd(r.get("amount_usd"))
            if r.get("amount_usd") is None:
                amt = (f"{r.get('amount_atomic')} "
                       f"{e(str(r.get('currency') or ''))} "
                       f"(atomic, unconverted)")
            return (
                f"<tr><td>{e(str(r.get('ts') or '')[:19])}</td>"
                f"<td>{e(str(r.get('rail')))}</td>"
                f"<td>{e(str(r.get('label')))}</td>"
                f"<td><code>{e(str(r.get('payer_truncated')))}"
                f"</code></td>"
                f"<td>{amt} {e(str(r.get('currency') or ''))}</td>"
                f"<td>{_tx_cell(r)}</td></tr>")
        cols = ("<tr><th>Time (UTC)</th><th>Rail</th>"
                "<th>Label</th><th>Payer</th><th>Amount</th>"
                "<th>Tx</th></tr>")
    pages = max(1, (len(sel) + per - 1) // per)
    page = min(max(1, page), pages)
    chunk = sel[(page - 1) * per: page * per]
    trs = "".join(row_html(r) for r in chunk) or (
        '<tr><td colspan="7" class="mut">None.</td></tr>')
    nav = ""
    if pages > 1:
        parts = []
        for p in range(1, pages + 1):
            parts.append(
                f"<strong>{p}</strong>" if p == page else
                f'<a href="/proof?label={e(label_filter)}'
                f'&amp;page={p}">{p}</a>')
        nav = '<p class="mut">Page: ' + " · ".join(parts) + "</p>"
    own_line = ""
    if label_filter != "own-wallet-test":
        own_line = (
            f'<p class="mut">Plus {own["count"]} own-wallet '
            f'test settlement(s) recorded in this registry, '
            f'excluded from the totals above: '
            f'<a href="/proof?label=own-wallet-test">view '
            f'them</a>. Scope: '
            + e(data["own_wallet_tests"]["scope"]) + "</p>")
    return head + summary + f"""
<section class="card">
<h2>{e(title)} ({total_sel})</h2>
{note}
<table>{cols}{trs}</table>
{nav}{own_line}
</section>
</main></body></html>"""


RAILS = (
    {"rail": "base", "label": "Base",
     "base": "https://manteclaw-x402.fly.dev"},
    {"rail": "solana", "label": "Solana",
     "base": "https://manteclaw-x402-solana.fly.dev"},
    {"rail": "xrpl", "label": "XRPL",
     "base": "https://manteclaw-x402-xrpl.fly.dev"},
    {"rail": "cardano", "label": "Cardano",
     "base": "https://manteclaw-x402-cardano.fly.dev"},
    {"rail": "polygon", "label": "Polygon",
     "base": "https://manteclaw-x402-polygon.fly.dev"},
)
UPTIME_CACHE_TTL = 60
_uptime_cache = {"epoch": 0.0, "data": None}
_uptime_lock = threading.Lock()

def _iso(epoch):
    return datetime.fromtimestamp(
        epoch, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")

def _probe_rail(spec):
    out = {"rail": spec["rail"], "label": spec["label"],
           "catalog": spec["base"] + "/catalog",
           "health": spec["base"] + "/health",
           "status": "down", "http_status": None,
           "latency_ms": None, "endpoints": None,
           "version": None, "network": None, "error": None}
    if os.environ.get("UPTIME_PROBES_DISABLED") == "1":
        out["status"] = "unknown"
        out["error"] = "probes_disabled"
        return out
    started = time.time()
    try:
        req = Request(out["health"], headers={
            "User-Agent": "manteclaw-uptime/1",
            "Accept": "application/json"})
        with urlopen(req, timeout=8) as r:
            out["http_status"] = r.status
            body = json.loads(r.read(8192).decode("utf-8"))
        out["latency_ms"] = int((time.time() - started) * 1000)
        out["endpoints"] = (body.get("endpoints")
                            or body.get("paid_endpoints"))
        out["version"] = body.get("version")
        out["network"] = body.get("network") or body.get("chain")
        if out["http_status"] == 200 and (
                body.get("status") == "ok"
                or body.get("ok") is True):
            out["status"] = "operational"
        else:
            out["status"] = "degraded"
            out["error"] = "health_not_ok"
    except HTTPError as e:
        out["http_status"] = e.code
        out["latency_ms"] = int((time.time() - started) * 1000)
        out["error"] = f"http_{e.code}"
    except Exception as e:  # timeout / DNS / bad body: down
        out["latency_ms"] = int((time.time() - started) * 1000)
        out["error"] = type(e).__name__
    return out

def uptime_snapshot():
    now = time.time()
    with _uptime_lock:
        if (_uptime_cache["data"] is not None
                and now - _uptime_cache["epoch"]
                < UPTIME_CACHE_TTL):
            return _uptime_cache["data"]
    with ThreadPoolExecutor(max_workers=5) as pool:
        services = list(pool.map(_probe_rail, RAILS))
    try:
        STORE.record_uptime_probes(now, services)
    except Exception:
        pass  # SLA sampling must never break /uptime
    counts = STORE.service_status()
    services.append({
        "rail": "registry", "label": "Receipt registry",
        "catalog": "https://manteclaw-x402-registry.fly.dev/docs",
        "health": "https://manteclaw-x402-registry.fly.dev/status",
        "status": "operational", "http_status": 200,
        "latency_ms": None, "endpoints": None,
        "version": SERVICE_VERSION, "network": None,
        "error": None,
        "note": "Read in-process from the same data GET /status "
                "serves; if this page loaded, the registry is up.",
        "counts": counts,
        "uptime_seconds": int(now - STARTED_EPOCH),
    })
    states = [s["status"] for s in services]
    overall = ("operational" if all(
        s == "operational" for s in states)
        else "down" if all(s == "down" for s in states)
        else "degraded")
    data = {
        "service": "Manteclaw x402 uptime (five rails + registry)",
        "overall": overall,
        "generated_at": _iso(now),
        "checked_at": _iso(now),
        "cache_ttl_seconds": UPTIME_CACHE_TTL,
        "check_method": (
            "Live GET /health on each rail (parallel, 8s "
            "timeout), result cached 60s; page auto-refreshes "
            "every 60s. Registry row is in-process (same data "
            "as GET /status). Probe results are persisted "
            "as SLA samples (see /sla for measured 1h/24h/"
            "7d/30d windows with sample counts; sampling "
            "began Dec 23, 2026, nothing backfilled)."),
        "services": services,
        "links": {"mcp": "/mcp", "docs": "/docs",
                  "signup": "/signup", "status": "/status",
                  "sla": "/sla",
                  "openapi": "/openapi.json"},
    }
    with _uptime_lock:
        _uptime_cache["epoch"] = now
        _uptime_cache["data"] = data
    return data

def uptime_page(snap):
    esc = html.escape
    dot = {"operational": "#3fb950", "degraded": "#d29922",
           "down": "#f85149", "unknown": "#8b949e"}
    rows = []
    for svc in snap["services"]:
        lat = (f"{svc['latency_ms']} ms"
               if svc["latency_ms"] is not None else "—")
        eps = svc["endpoints"] if svc["endpoints"] else "—"
        err = (f"<div class=mut>{esc(str(svc['error']))}</div>"
               if svc["error"] else "")
        note = (f"<div class=mut>{esc(svc['note'])}</div>"
                if svc.get("note") else "")
        rows.append(
            "<tr><td><span style=\"color:"
            + dot.get(svc["status"], "#8b949e")
            + "\">●</span> <strong>" + esc(svc["label"])
            + "</strong>" + note + "</td><td>"
            + esc(svc["status"]) + err + "</td><td>" + lat
            + "</td><td>" + esc(str(eps)) + "</td><td>"
            + esc(str(svc["version"] or "—")) + "</td><td>"
            + '<a href="' + esc(svc["catalog"]) + '">catalog</a>'
            + ' · <a href="' + esc(svc["health"])
            + '">health</a></td></tr>')
    return (
        "<!DOCTYPE html><html lang=\"en\"><head>"
        "<meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, "
        "initial-scale=1\">"
        "<meta http-equiv=\"refresh\" content=\"60\">"
        "<title>Manteclaw x402 — uptime</title>"
        "<meta name=\"description\" content=\"Live status of "
        "the Manteclaw x402 service: Base, Solana, XRPL, Cardano "
        "and Polygon rails plus the hosted receipt registry.\">"
        "<style>body{margin:0;background:#0d1117;color:#e6edf3;"
        "font:16px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,"
        "Arial,sans-serif}main{max-width:900px;margin:0 auto;"
        "padding:32px 18px 64px}h1{font-size:28px;margin:0 0 6px}"
        ".sub,.mut{color:#8b949e}.mut{font-size:14px}"
        "table{border-collapse:collapse;width:100%}"
        "th,td{border-bottom:1px solid #30363d;padding:9px 8px;"
        "text-align:left;vertical-align:top}"
        "a{color:#58a6ff}code{font:13px ui-monospace,Menlo,"
        "Consolas,monospace;background:#161b22;padding:1px 5px;"
        "border-radius:4px}</style></head><body><main>"
        "<h1>Manteclaw x402 — uptime</h1>"
        "<p class=sub>Overall: <strong>"
        + esc(snap["overall"]) + "</strong> · checked "
        + esc(snap["checked_at"]) + " UTC · 1,100+ endpoints "
        "across five rails, plus the hosted receipt registry.</p>"
        "<table><tr><th>Service</th><th>Status</th>"
        "<th>Health latency</th><th>Endpoints</th>"
        "<th>Version</th><th>Links</th></tr>"
        + "".join(rows) + "</table>"
        "<p class=mut>" + esc(snap["check_method"]) + "</p>"
        "<p class=mut>Machine-readable: <a href=\"/uptime.json\">"
        "/uptime.json</a> · <a href=\"/status\">registry "
        "status</a> · <a href=\"/sla\">endpoint SLA "
        "(measured windows)</a> · "
        "<a href=\"/public/counts\">receipt "
        "counts</a> · Agents: free read-only <a href=\"/mcp\">"
        "MCP server</a> (includes a rail_uptime tool) · "
        "<a href=\"/docs\">registry docs</a> · "
        "<a href=\"/signup\">registry signup</a> (100 records "
        "free on wallet bind, then $1.00 USDC per 1,000) · "
        "embed this status: <a href=\"/status-widget\">"
        "status widget</a> (HTML/SVG/JSON, snippet in "
        "<a href=\"/docs#status-widget\">docs</a>).</p>"
        "</main></body></html>")


SLA_WINDOWS = (("1h", 3600), ("24h", 86400),
               ("7d", 7 * 86400), ("30d", 30 * 86400))

def sla_data():
    now = time.time()
    snap = uptime_snapshot()
    win = STORE.uptime_windows(now, SLA_WINDOWS)
    current = {s["rail"]: s for s in snap["services"]}
    rails = []
    for spec in RAILS:
        rail = spec["rail"]
        cur = current.get(rail) or {}
        entry = {
            "rail": rail, "label": spec["label"],
            "catalog": spec["base"] + "/catalog",
            "health": spec["base"] + "/health",
            "current_status": cur.get("status"),
            "current_http_status": cur.get("http_status"),
            "current_latency_ms": cur.get("latency_ms"),
            "endpoints": cur.get("endpoints"),
            "version": cur.get("version"),
            "sampling_since": (
                _iso(win["first_sample_epoch_by_rail"][rail])
                if win["first_sample_epoch_by_rail"].get(rail)
                else None),
            "windows": {},
        }
        for label, secs in SLA_WINDOWS:
            d = win["windows"].get(label, {}).get(rail)
            if d is None:
                entry["windows"][label] = {
                    "window_seconds": secs, "samples": 0,
                    "operational": 0, "degraded": 0, "down": 0,
                    "success_pct": None,
                    "avg_latency_ms": None,
                    "first_sample_at": None,
                    "last_sample_at": None,
                    "partial": True,
                    "note": "insufficient data: no probe "
                            "samples in this window yet"}
            else:
                entry["windows"][label] = {
                    "window_seconds": secs,
                    "samples": d["samples"],
                    "operational": d["operational"],
                    "degraded": d["degraded"],
                    "down": d["down"],
                    "success_pct": d["success_pct"],
                    "avg_latency_ms": d["avg_latency_ms"],
                    "first_sample_at": _iso(
                        d["first_sample_epoch"]),
                    "last_sample_at": _iso(
                        d["last_sample_epoch"]),
                    "partial": d["partial"],
                    "note": ("partial window: sampling does "
                             "not yet cover the full window"
                             if d["partial"] else
                             "full window sampled"),
                }
        rails.append(entry)
    return {
        "service": "Manteclaw x402 endpoint SLA "
                   "(measured, five rails)",
        "version": SERVICE_VERSION,
        "generated_at": _iso(now),
        "checked_at": snap["checked_at"],
        "overall_current": snap["overall"],
        "registry": {
            "current_status": "operational",
            "process_uptime_seconds": int(now - STARTED_EPOCH),
            "process_started_at": _iso(STARTED_EPOCH),
            "note": "Registry row is the current process "
                    "only; if this page loaded, it is up. "
                    "No historical registry percentage is "
                    "claimed.",
        },
        "method": (
            "GET /health probe per rail (parallel, 8s "
            "timeout), sampled by a background sampler every "
            "5 minutes and on /uptime or /sla page loads "
            "(60s cache, recording throttled to >=50s per "
            "rail). success_pct = operational samples / "
            "(operational+degraded+down) in the window; "
            "sample-based, not time-weighted. Sampling "
            "began Dec 23, 2026 (v2026-12-23.16); windows "
            "younger than their label are flagged partial "
            "with sample counts and first/last sample "
            "times. Nothing before sampling began is "
            "backfilled or estimated."),
        "guarantee": (
            "None. This is measured availability published "
            "for transparency, not a contractual SLA: no "
            "uptime guarantee, credits or remedy are "
            "promised (beta terms)."),
        "rails": rails,
        "links": {"uptime": "/uptime",
                  "uptime_json": "/uptime.json",
                  "sla_json": "/sla.json",
                  "status": "/status",
                  "proof": "/proof",
                  "changelog": "/changelog",
                  "docs": "/docs"},
    }

def sla_page(data):
    esc = html.escape
    dot = {"operational": "#3fb950", "degraded": "#d29922",
           "down": "#f85149", "unknown": "#8b949e"}

    def cell(w):
        if not w["samples"] or w["success_pct"] is None:
            return ("<span class=mut>insufficient data"
                    "</span><div class=mut>n=0</div>")
        pct = f"{w['success_pct']:.2f}%"
        tag = " partial" if w["partial"] else ""
        return (f"<strong>{pct}</strong>{tag}"
                f"<div class=mut>n={w['samples']} "
                f"({w['operational']} ok"
                + (f", {w['degraded']} degraded"
                   if w["degraded"] else "")
                + (f", {w['down']} down" if w["down"] else "")
                + ")</div>")

    rows = []
    for r in data["rails"]:
        lat = (f"{r['current_latency_ms']} ms"
               if r["current_latency_ms"] is not None else "—")
        since = r["sampling_since"] or "—"
        rows.append(
            "<tr><td><span style=\"color:"
            + dot.get(r["current_status"], "#8b949e")
            + "\">●</span> <strong>" + esc(r["label"])
            + "</strong><div class=mut>"
            + esc(str(r["current_status"] or "unknown"))
            + " · " + lat + " · "
            + esc(str(r["endpoints"] or "—"))
            + " endpoints</div><div class=mut>sampling since "
            + esc(since) + " UTC</div></td>"
            + "".join("<td>" + cell(r["windows"][label])
                      + "</td>"
                      for label, _ in SLA_WINDOWS)
            + '<td><a href="' + esc(r["catalog"])
            + '">catalog</a> · <a href="' + esc(r["health"])
            + '">health</a></td></tr>')
    return (
        "<!DOCTYPE html><html lang=\"en\"><head>"
        "<meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, "
        "initial-scale=1\">"
        "<meta http-equiv=\"refresh\" content=\"60\">"
        "<title>Manteclaw x402 — endpoint SLA</title>"
        "<meta name=\"description\" content=\"Measured "
        "endpoint availability for the Manteclaw x402 rails "
        "(Base, Solana, XRPL, Cardano, Polygon): 1h/24h/7d/"
        "30d probe-success windows with sample counts.\">"
        "<style>body{margin:0;background:#0d1117;color:#e6edf3;"
        "font:16px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,"
        "Arial,sans-serif}main{max-width:980px;margin:0 auto;"
        "padding:32px 18px 64px}h1{font-size:28px;margin:0 0 6px}"
        ".sub,.mut{color:#8b949e}.mut{font-size:13px}"
        "table{border-collapse:collapse;width:100%}"
        "th,td{border-bottom:1px solid #30363d;padding:9px 8px;"
        "text-align:left;vertical-align:top}"
        "a{color:#58a6ff}code{font:13px ui-monospace,Menlo,"
        "Consolas,monospace;background:#161b22;padding:1px 5px;"
        "border-radius:4px}</style></head><body><main>"
        "<h1>Manteclaw x402 — endpoint SLA</h1>"
        "<p class=sub>Measured availability of the five rails "
        "(1,100+ endpoints), checked "
        + esc(data["checked_at"]) + " UTC · overall now: "
        "<strong>" + esc(data["overall_current"])
        + "</strong>. Windows are probe-sample success rates "
        "with sample counts — partial windows are labelled "
        "partial, never rounded up to a full-window claim.</p>"
        "<table><tr><th>Rail (current)</th><th>1h</th>"
        "<th>24h</th><th>7d</th><th>30d</th><th>Links</th></tr>"
        + "".join(rows) + "</table>"
        "<p class=mut>" + esc(data["method"]) + "</p>"
        "<p class=mut><strong>Guarantee:</strong> "
        + esc(data["guarantee"]) + "</p>"
        "<p class=mut>Registry process uptime: "
        + esc(str(data["registry"]["process_uptime_seconds"]))
        + "s since "
        + esc(data["registry"]["process_started_at"])
        + " UTC (current process only). Machine-readable: "
        "<a href=\"/sla.json\">/sla.json</a> · "
        "<a href=\"/uptime\">live uptime</a> · "
        "<a href=\"/proof\">paid-call proof</a> · "
        "<a href=\"/changelog\">changelog</a> · "
        "<a href=\"/docs\">registry docs</a>.</p>"
        "</main></body></html>")


def _fmt_uptime(seconds):
    seconds = max(0, int(seconds))
    d, rem = divmod(seconds, 86400)
    h, rem = divmod(rem, 3600)
    m, s = divmod(rem, 60)
    if d:
        return f"{d}d {h}h"
    if h:
        return f"{h}h {m}m"
    if m:
        return f"{m}m {s}s"
    return f"{s}s"

def status_widget_data():
    now = time.time()
    snap = uptime_snapshot()
    counts = STORE.service_status()
    fin = STORE.finality_counts()
    services = snap["services"]
    operational = sum(1 for s in services
                      if s["status"] == "operational")
    records_total = (counts["settlements_all_rails"]
                     + counts["tenant_records"])
    return {
        "ok": True,
        "service": "Manteclaw x402 receipt registry",
        "version": SERVICE_VERSION,
        "overall": snap["overall"],
        "generated_at": _iso(now),
        "checked_at": snap["checked_at"],
        "services_operational": operational,
        "services_total": len(services),
        "services": [{"rail": s["rail"],
                      "label": s["label"],
                      "status": s["status"]}
                     for s in services],
        "registry_uptime_seconds": int(now - STARTED_EPOCH),
        "registry_started_at": _iso(STARTED_EPOCH),
        "records": {
            "total": records_total,
            "settlements_all_rails":
                counts["settlements_all_rails"],
            "tenant_records": counts["tenant_records"],
            "namespaces": counts["namespaces"],
        },
        "finality": fin["total"],
        "finality_by_source": {
            "settlements": fin["settlements"],
            "tenant_records": fin["tenant_records"]},
        "notes": [
            "Services operational = live GET /health probes "
            "of the five rails + this registry, cached 60s "
            "(same snapshot as /uptime).",
            "Registry uptime is the current process only; "
            "no historical uptime percentage is persisted "
            "or claimed, and a restart resets it.",
            "Finalized = chain evidence only (see "
            "/public/status); unchecked records count as "
            "unknown, never as finalized.",
        ],
        "links": {
            "uptime": "/uptime", "status": "/status",
            "docs": "/docs#status-widget",
            "widget": "/status-widget",
            "widget_svg": "/status-widget.svg",
        },
        "embed": {
            "iframe": (
                '<iframe src="https://'
                'manteclaw-x402-registry.fly.dev'
                '/status-widget" width="440" height="230" '
                'style="border:0" title="Manteclaw x402 '
                'registry status" loading="lazy"></iframe>'),
            "img": (
                '<a href="https://'
                'manteclaw-x402-registry.fly.dev/uptime">'
                '<img src="https://'
                'manteclaw-x402-registry.fly.dev'
                '/status-widget.svg" alt="Manteclaw x402 '
                'registry status"></a>'),
        },
    }

def status_widget_page(data, theme="dark"):
    esc = html.escape
    light = theme == "light"
    bg = "#ffffff" if light else "#0d1117"
    card = "#f6f8fa" if light else "#161b22"
    line = "#d0d7de" if light else "#30363d"
    tx = "#1f2328" if light else "#e6edf3"
    mut = "#59636e" if light else "#8b949e"
    dot = {"operational": "#3fb950", "degraded": "#d29922",
           "down": "#f85149", "unknown": "#8b949e"}
    fin = data["finality"]
    rec = data["records"]
    up = _fmt_uptime(data["registry_uptime_seconds"])
    rows = (
        ("Services operational",
         f"{data['services_operational']}/"
         f"{data['services_total']}"),
        ("Records stored",
         f"{rec['total']:,} ({rec['settlements_all_rails']:,}"
         f" settlements + {rec['tenant_records']:,} tenant)"),
        ("Finalized (chain-checked)",
         f"{fin['finalized']:,} · observed "
         f"{fin['observed']:,} · unknown "
         f"{fin['unknown']:,} · reorged {fin['reorged']:,}"),
        ("Registry uptime (process)",
         f"{up} since {data['registry_started_at']}"),
    )
    body_rows = "".join(
        f"<tr><td>{esc(k)}</td><td><strong>{esc(v)}"
        f"</strong></td></tr>" for k, v in rows)
    return (
        "<!DOCTYPE html><html lang=\"en\"><head>"
        "<meta charset=\"utf-8\">"
        "<meta name=\"viewport\" content=\"width=device-width, "
        "initial-scale=1\">"
        "<meta http-equiv=\"refresh\" content=\"60\">"
        "<title>Manteclaw x402 registry status</title>"
        "<style>*{box-sizing:border-box}body{margin:0;"
        f"background:{bg};color:{tx};"
        "font:14px/1.5 -apple-system,Segoe UI,Roboto,Helvetica,"
        "Arial,sans-serif}.card{background:" + card
        + ";border:1px solid " + line
        + ";border-radius:12px;padding:14px 16px;margin:8px}"
        "h1{font-size:16px;margin:0 0 8px}"
        "table{border-collapse:collapse;width:100%}"
        "td{padding:4px 0;vertical-align:top}"
        "td:last-child{text-align:right}"
        f".mut{{color:{mut};font-size:12px;margin:8px 0 0}}"
        "a{color:#58a6ff;text-decoration:none}"
        "a:hover{text-decoration:underline}</style></head>"
        "<body><div class=\"card\">"
        "<h1><span style=\"color:"
        + dot.get(data["overall"], "#8b949e")
        + "\">●</span> Manteclaw x402 registry — "
        + esc(data["overall"]) + "</h1>"
        f"<table>{body_rows}</table>"
        f"<p class=\"mut\">Live numbers, checked "
        f"{esc(data['checked_at'])} UTC · uptime is current "
        f"process only, no historical % claimed · "
        f"<a href=\"/uptime\" target=\"_top\" "
        f"rel=\"noopener\">uptime</a> · "
        f"<a href=\"/docs#status-widget\" target=\"_top\" "
        f"rel=\"noopener\">embed this</a></p>"
        "</div></body></html>")

def status_widget_svg(data):
    e = _html.escape
    fin = data["finality"]
    rec = data["records"]
    up = _fmt_uptime(data["registry_uptime_seconds"])
    dot = {"operational": "#3fb950", "degraded": "#d29922",
           "down": "#f85149", "unknown": "#8b949e"}
    lines = [
        (f"Services operational: "
         f"{data['services_operational']}/"
         f"{data['services_total']} · checked "
         f"{data['checked_at']} UTC"),
        (f"Records: {rec['total']:,} "
         f"({rec['settlements_all_rails']:,} settlements + "
         f"{rec['tenant_records']:,} tenant)"),
        (f"Finalized: {fin['finalized']:,} · observed "
         f"{fin['observed']:,} · unknown {fin['unknown']:,}"
         f" · reorged {fin['reorged']:,}"),
        (f"Registry uptime (process): {up} since "
         f"{data['registry_started_at']}"),
    ]
    text = "".join(
        f'<text x="16" y="{62 + i * 20}" fill="#e6edf3" '
        f'font-size="13">{e(line)}</text>'
        for i, line in enumerate(lines))
    title = (f"Manteclaw x402 registry {data['overall']}: "
             f"{data['services_operational']}/"
             f"{data['services_total']} services operational, "
             f"{rec['total']} records, "
             f"{fin['finalized']} finalized")
    return (
        '<svg xmlns="http://www.w3.org/2000/svg" width="440" '
        'height="168" role="img" '
        f'aria-label="{e(title)}"><title>{e(title)}</title>'
        '<rect width="440" height="168" rx="12" '
        'fill="#161b22" stroke="#30363d"/>'
        '<g font-family="-apple-system,Segoe UI,Roboto,'
        'Helvetica,Arial,sans-serif">'
        f'<circle cx="24" cy="28" r="6" '
        f'fill="{dot.get(data["overall"], "#8b949e")}"/>'
        '<text x="38" y="33" fill="#e6edf3" font-size="15" '
        'font-weight="700">Manteclaw x402 registry — '
        f'{e(data["overall"])}</text>'
        + text
        + '<text x="16" y="152" fill="#8b949e" '
          'font-size="11">Live from '
          'manteclaw-x402-registry.fly.dev · uptime = '
          'current process, no historical % claimed</text>'
          '</g></svg>')

def _tool(name, description, properties, required):
    return {
        "name": name, "description": description,
        "inputSchema": {"type": "object",
                        "properties": properties,
                        "required": required,
                        "additionalProperties": False},
        "annotations": {"readOnlyHint": True,
                        "destructiveHint": False,
                        "idempotentHint": True,
                        "openWorldHint": True},
    }

_NS_ARG = {"type": "string",
           "pattern": "^[a-z0-9][a-z0-9-]{2,31}$",
           "description": "Registry tenant namespace"}
MCP_TOOLS = [
    _tool("registry_status",
          "Hosted receipt-registry status: version, uptime, "
          "aggregate counts (settlements, tenant records, "
          "namespaces, settled top-ups), pricing and links. "
          "Aggregates only, no tenant or payer data. Use when "
          "checking the registry is live or what it costs "
          "before signing up.",
          {}, []),
    _tool("registry_counts",
          "Aggregate settled-call counts per rail (Base, "
          "Solana, XRPL, Cardano, Polygon) and total, over "
          "24h/7d/30d/all-time windows. receipts_verified is "
          "honestly null (verification is client-side). Use "
          "when sizing real settled volume across the rails.",
          {}, []),
    _tool("rail_uptime",
          "Live uptime snapshot of all five x402 rails plus "
          "the receipt registry: per-service status, health "
          "latency, endpoint count and version, probed via "
          "GET /health and cached 60s. Current status only, "
          "no historical percentage. Use when deciding "
          "whether a rail is up before paying it. Same data "
          "as https://manteclaw-x402-registry.fly.dev/uptime",
          {"rail": {"type": "string",
                    "enum": ["base", "solana", "xrpl",
                             "cardano", "polygon",
                             "registry"],
                    "description": "Optional: only this "
                                   "service"}}, []),
    _tool("settlement_status_preview",
          "Minimal public settlement lookup by receipt "
          "call_id: found/settled, rail, resource, amount, "
          "settlement hash and time, plus chain finality/"
          "reorg status (observed|finalized|reorged|unknown) "
          "with transitions, re-checked on lookup when "
          "stale. Never returns the "
          "receipt or payer. This is the free preview already "
          "served at /public/status. Use when you hold a "
          "call_id and need a quick settlement check. A "
          "missing call_id returns status unknown (settled: "
          "null): not found is not a denial and does not "
          "prove a payment did not happen \u2014 the record "
          "may not be written yet or backfill may be "
          "incomplete. "
          "Paid counterpart: GET /receipts/status/{call_id} "
          "on any rail ($0.02 on Base) adds shared-registry "
          "sync status and the full registry-backed verdict.",
          {"call_id": {"type": "string", "maxLength": 128,
                       "description": "call_id (UUID) from "
                                      "a signed receipt"}},
          ["call_id"]),
    _tool("verify_tenant_receipt",
          "Verify a receipt issued by a registry tenant "
          "against that namespace's registered Ed25519 keys: "
          "valid/invalid, key_id, whether the call_id is "
          "also stored in the registry, and a one-line "
          "verdict distinguishing settlement recorded vs "
          "unknown (not found / lookup timed out) vs not "
          "checked. Tenant keys only, no "
          "digest recomputation. Use when a service that "
          "hosts its receipts here gave you a receipt and "
          "its namespace. Paid counterpart: GET "
          "/receipts/verify on any rail ($0.01 on Base) "
          "verifies any issuer with strict parsing and "
          "response/request/payment digest checks.",
          {"namespace": _NS_ARG,
           "receipt": {"description": "Base64 "
                       "X-MANTECLAW-RECEIPT-style header "
                       "value, or the receipt JSON object"}},
          ["namespace", "receipt"]),
    _tool("tenant_receipt_keys",
          "A tenant namespace's registered Ed25519 receipt "
          "public keys (key_id, public_key, registered "
          "time), for verifying its receipts yourself. "
          "Public keys only. Use when you want to verify "
          "offline instead of calling verify_tenant_receipt.",
          {"namespace": _NS_ARG}, ["namespace"]),
    _tool("namespace_availability",
          "Check whether a registry namespace name is "
          "available to claim (3-32 chars, lowercase, "
          "digits, hyphens; reserved names refused). "
          "Read-only: creates nothing. Use when picking a "
          "namespace before signup.",
          {"namespace": _NS_ARG}, ["namespace"]),
    _tool("registry_pricing_and_signup",
          "Registry pricing and the exact signup path: 100 "
          "records free once a wallet is bound via SIWE "
          "(one free claim per wallet), then $1.00 USDC per "
          "1,000 records via x402 top-up; API-first signup, "
          "OpenAPI, SDK and docs links. This tool creates "
          "nothing and never handles API keys. Use when "
          "deciding whether to host your x402 settlement "
          "records here.",
          {}, []),
]
MCP_PROTOCOLS = ("2025-11-25", "2025-06-18", "2025-03-26",
                 "2024-11-05")
MCP_INSTRUCTIONS = (
    "Free read-only tools for the Manteclaw x402 receipt "
    "registry (hosted settlement records for x402 services: "
    "100 records free on wallet bind, then $1.00 USDC per "
    "1,000 records). No auth, no API keys accepted. For the "
    "paid APIs (1,100+ endpoints across Base, Solana, XRPL, "
    "Cardano, Polygon) see the rail catalogs; full receipt "
    "verification and settlement status are paid endpoints "
    "there. Registry docs: "
    "https://manteclaw-x402-registry.fly.dev/docs")

REGISTRY_BASE_URL = "https://manteclaw-x402-registry.fly.dev"

def llms_txt():
    return (
        "# Manteclaw x402 Receipt Registry\n\n"
        "> Hosted signed-receipt settlement registry for x402 "
        "services: tenant namespaces, write-through settlement "
        "records, fingerprint replay checks, payer-bound "
        "retrieval, tenant receipt-key verification. 100 records "
        "free once a wallet is bound via SIWE (one free claim per "
        "wallet), then $1.00 USDC per 1,000 records via x402 "
        "top-up.\n\n"
        "## Docs and signup\n\n"
        f"- Docs: {REGISTRY_BASE_URL}/docs\n"
        f"- OpenAPI 3.1: {REGISTRY_BASE_URL}/openapi.json\n"
        f"- Signup (interactive): {REGISTRY_BASE_URL}/signup\n"
        "- API-first signup: POST /v1/signup, then POST "
        "/v1/siwe/nonce (purpose=bind), personal_sign, POST "
        "/v1/siwe/verify with X-Tenant-Key\n"
        f"- Demo tenant: {REGISTRY_BASE_URL}/demo\n\n"
        "## Machine-readable discovery\n\n"
        f"- AI catalog: {REGISTRY_BASE_URL}"
        "/.well-known/ai-catalog.json\n"
        f"- MCP server card: {REGISTRY_BASE_URL}"
        "/.well-known/mcp.json\n"
        f"- MCP server (free, read-only, no key): "
        f"{REGISTRY_BASE_URL}/mcp\n"
        f"- Status: {REGISTRY_BASE_URL}/status\n"
        f"- Uptime: {REGISTRY_BASE_URL}/uptime\n"
        f"- Status widget (embeddable HTML/SVG/JSON): "
        f"{REGISTRY_BASE_URL}/status-widget\n"
        f"- Public counts: {REGISTRY_BASE_URL}/public/counts\n"
        f"- Paid-call proof wall: {REGISTRY_BASE_URL}/proof\n"
        f"- Proof feed JSON: {REGISTRY_BASE_URL}"
        "/public/proof.json\n"
        f"- Payer leaderboard: {REGISTRY_BASE_URL}/payers\n"
        f"- A2A x402 handshake proof (own-wallet tests, "
        f"not earnings): {REGISTRY_BASE_URL}/a2a-proof\n"
        "- Free daily sample (one call per wallet per UTC "
        "day, per rail; Base instructions): "
        "https://manteclaw-x402.fly.dev/skill.md\n"
        "- Endpoint catalog (Base; sister rails linked "
        "there): https://manteclaw-x402.fly.dev/catalog\n"
        f"- Feature asks: {REGISTRY_BASE_URL}/feature-asks\n"
        f"- Checkpoint (transparency root + anchor status): "
        f"{REGISTRY_BASE_URL}/public/checkpoint/latest\n"
        f"- Leaf-only records export: {REGISTRY_BASE_URL}"
        f"/public/records.json\n"
        f"- Dispute neighbours: GET/POST {REGISTRY_BASE_URL}"
        f"/public/disputes/{{call_id}} (signed, strict, "
        f"rate-limited)\n"
        f"- Agent discovery alias: {REGISTRY_BASE_URL}"
        f"/agent.json (same as /.well-known/agent.json); "
        f"nonexistent paths 404 JSON, never 401\n"
        f"- Freshness (oldest pending per rail): "
        f"{REGISTRY_BASE_URL}/public/freshness\n"
        f"- Inclusion proof: {REGISTRY_BASE_URL}"
        f"/public/proof/{{call_id}}\n"
        f"- Lightweight dispute challenge: POST "
        f"{REGISTRY_BASE_URL}/public/disputes/"
        f"{{call_id}}/challenge\n"
        f"- Key history: {REGISTRY_BASE_URL}"
        f"/public/tenants/{{namespace}}/key-history\n"
        f"- Bug reports (free, all five rails): GET "
        f"{REGISTRY_BASE_URL}/bug-reports for the schema, "
        f"POST there to file; signed ack returned\n"
        f"- Changelog: {REGISTRY_BASE_URL}/changelog\n\n"
        "## Notes\n\n"
        "- Tenant record endpoints require X-Tenant-Key; "
        "discovery, docs, status and counts are public.\n"
        "- x402 endpoint catalogs for the five rails live on "
        "the rail hosts, e.g. https://manteclaw-x402.fly.dev"
        "/llms.txt\n")

def robots_txt():
    return ("User-agent: *\nAllow: /\n\n"
            f"# Discovery: {REGISTRY_BASE_URL}/llms.txt\n"
            f"# Docs: {REGISTRY_BASE_URL}/docs\n")

def ai_catalog():
    """ARD / AI-catalog discovery document (same shape as the
    Base rail host's catalog: specVersion/host/entries)."""
    return {
        "specVersion": "1.0",
        "host": {"displayName": "Manteclaw x402 Receipt Registry",
                 "identifier": "manteclaw-x402-registry.fly.dev"},
        "entries": [
            {"identifier": "urn:ai:manteclaw-x402-registry"
                           ".fly.dev:api:receipt-registry",
             "displayName": "Manteclaw x402 Receipt Registry",
             "type": "application/vnd.x402.api+json",
             "url": f"{REGISTRY_BASE_URL}/docs",
             "description": "Hosted settlement-record registry "
                            "for x402 services: tenant "
                            "namespaces, write-through records, "
                            "fingerprint replay checks, "
                            "payer-bound retrieval, tenant "
                            "receipt-key verification. 100 "
                            "records free on wallet bind (SIWE, "
                            "one claim per wallet), then $1.00 "
                            "USDC per 1,000 records via x402.",
             "representativeQueries": [
                 "x402 signed receipt registry settlement records",
                 "replay check fingerprint x402 payments",
                 "hosted receipt verification for x402 sellers"]},
            {"identifier": "urn:ai:manteclaw-x402-registry"
                           ".fly.dev:openapi:receipt-registry",
             "displayName": "Receipt Registry OpenAPI 3.1 spec",
             "type": "application/vnd.oai.openapi+json",
             "url": f"{REGISTRY_BASE_URL}/openapi.json",
             "description": "Machine-readable API spec: signup, "
                            "SIWE wallet bind, tenant records, "
                            "top-up, public counts/status.",
             "representativeQueries": [
                 "receipt registry API signup tenant namespace"]},
            {"identifier": "urn:ai:manteclaw-x402-registry"
                           ".fly.dev:mcp:receipt-registry",
             "displayName": "Receipt Registry MCP server",
             "type": "application/vnd.mcp.server+json",
             "url": f"{REGISTRY_BASE_URL}/mcp",
             "description": "Free read-only MCP tools (streamable "
                            "HTTP, no key): registry status, "
                            "counts, rail uptime, settlement "
                            "status preview, tenant receipt "
                            "verification, namespace availability.",
             "representativeQueries": [
                 "x402 registry status MCP tools no API key"]},
            {"identifier": "urn:ai:manteclaw-x402-registry"
                           ".fly.dev:proof:paid-call-proof-wall",
             "displayName": "Manteclaw x402 paid-call proof wall",
             "type": "text/html",
             "url": f"{REGISTRY_BASE_URL}/proof",
             "description": "Every digest-counted settlement "
                            "to the Manteclaw x402 service "
                            "with honest labels (prober / "
                            "unknown / incentivized / buyer), "
                            "amounts, rails and explorer tx "
                            "links; own-wallet tests separate "
                            "and excluded. JSON twin at "
                            "/public/proof.json.",
             "representativeQueries": [
                 "x402 settlements proof payer labels prober "
                 "unknown incentivized"]},
        ],
        "links": {"docs": f"{REGISTRY_BASE_URL}/docs",
                  "openapi": f"{REGISTRY_BASE_URL}/openapi.json",
                  "signup": f"{REGISTRY_BASE_URL}/signup",
                  "status": f"{REGISTRY_BASE_URL}/status",
                  "status_widget":
                      f"{REGISTRY_BASE_URL}/status-widget",
                  "llms_txt": f"{REGISTRY_BASE_URL}/llms.txt",
                  "payers": f"{REGISTRY_BASE_URL}/payers",
                  "proof": f"{REGISTRY_BASE_URL}/proof",
                  "proof_json":
                      f"{REGISTRY_BASE_URL}/public/proof.json",
                  "mcp": f"{REGISTRY_BASE_URL}/mcp",
                  "a2a_proof":
                      f"{REGISTRY_BASE_URL}/a2a-proof",
                  "catalog":
                      "https://manteclaw-x402.fly.dev/catalog",
                  "free_daily_sample":
                      "https://manteclaw-x402.fly.dev/skill.md"},
        "version": SERVICE_VERSION,
    }

def mcp_server_card():
    return {
        "name": "io.github.manteclaw/x402-receipt-registry",
        "title": "Manteclaw x402 Receipt Registry",
        "description": "Free read-only MCP tools for the "
                       "hosted x402 receipt registry: status, "
                       "counts, rail uptime, tenant receipt "
                       "verification, namespace availability.",
        "version": SERVICE_VERSION,
        "websiteUrl": "https://manteclaw-x402-registry.fly.dev",
        "repository": {
            "url": "https://github.com/manteclaw/"
                   "x402-shared-settlement-registry",
            "source": "github"},
        "remotes": [{"type": "streamable-http",
                     "url": "https://manteclaw-x402-registry"
                            ".fly.dev/mcp"}],
        "tools": [t["name"] for t in MCP_TOOLS],
    }

def _mcp_call(name, args):
    """Returns (result_dict, is_error). Public reads only."""
    if not isinstance(args, dict):
        return {"error": "arguments_must_be_an_object"}, True
    if name == "registry_status":
        now = time.time()
        return {"ok": True, "version": SERVICE_VERSION,
                "uptime_seconds": int(now - STARTED_EPOCH),
                "started_at": _iso(STARTED_EPOCH),
                "generated_at": _iso(now),
                "counts": STORE.service_status(),
                "pricing": {
                    "free_records": Store.TENANT_RECORD_QUOTA,
                    "free_rule": "100 free on wallet bind "
                                 "(SIWE), one claim per "
                                 "wallet",
                    "topup_usdc": "1.00",
                    "topup_records": Store.TOPUP_RECORDS},
                "links": {
                    "signup": "https://manteclaw-x402-registry"
                              ".fly.dev/signup",
                    "docs": "https://manteclaw-x402-registry"
                            ".fly.dev/docs",
                    "openapi": "https://manteclaw-x402-registry"
                               ".fly.dev/openapi.json",
                    "uptime": "https://manteclaw-x402-registry"
                              ".fly.dev/uptime"}}, False
    if name == "registry_counts":
        out = STORE.public_counts()
        out["generated_at"] = _iso(time.time())
        out["fallback_lookup_counts_since_boot"] = dict(FALLBACK_LOOKUP_COUNTS)
        out["notes"] = [
            "receipts_verified is null: verification is "
            "client-side and not observable here.",
            "Aggregates only: no payer, fingerprint or "
            "receipt data."]
        return out, False
    if name == "rail_uptime":
        snap = uptime_snapshot()
        rail = args.get("rail")
        if rail:
            snap = dict(snap, services=[
                s for s in snap["services"]
                if s["rail"] == rail])
            if not snap["services"]:
                return {"error": "unknown_rail",
                        "rail": rail}, True
        return snap, False
    if name == "settlement_status_preview":
        cid = str(args.get("call_id") or "").strip()[:128]
        if not cid:
            return {"error": "call_id_required"}, True
        out = STORE.public_status(cid)
        if out is None:
            body = _unknown_lookup_body(
                call_id=cid,
                settlement_check="not_found_shared")
            body["note"] += (
                " Full verdict: paid GET "
                "/receipts/status/{call_id} on any rail.")
            return body, False
        return out, False
    if name in ("verify_tenant_receipt", "tenant_receipt_keys",
                "namespace_availability"):
        ns = str(args.get("namespace") or "").strip()
        if name == "namespace_availability":
            if (not re.match(r"^[a-z0-9][a-z0-9-]{2,31}$", ns)
                    or ns in Handler._RESERVED_NS):
                return {"namespace": ns, "available": False,
                        "reason": "invalid_or_reserved",
                        "suggestions": (
                            Handler._ns_suggestions(ns)
                            if re.match(
                                r"^[a-z0-9][a-z0-9-]{2,31}$", ns)
                            else [])}, False
            taken = STORE.tenant_exists(ns)
            return {"namespace": ns, "available": not taken,
                    "reason": "taken" if taken else None,
                    "suggestions": (Handler._ns_suggestions(ns)
                                    if taken else []),
                    "signup": "POST /v1/signup "
                              "{\"namespace\": \"" + ns
                              + "\"} then bind a wallet "
                              "(SIWE) to unlock 100 free "
                              "records"}, False
        if not STORE.tenant_exists(ns):
            return {"error": "namespace_not_found",
                    "namespace": ns}, True
        if name == "tenant_receipt_keys":
            return {"namespace": ns,
                    "keys": STORE.tenant_receipt_keys(ns)}, False
        raw = args.get("receipt")
        if isinstance(raw, str) and len(raw) > 16384:
            return {"error": "receipt_too_large"}, True
        receipt = raw if isinstance(raw, dict) else None
        if receipt is None and isinstance(raw, str):
            decoded = _b64_any(raw.strip())
            if decoded is not None:
                try:
                    receipt = json.loads(
                        decoded.decode("utf-8"))
                except Exception:
                    receipt = None
        if not isinstance(receipt, dict):
            return {"error": "receipt_required",
                    "rule": "receipt as base64 header value "
                            "or JSON object"}, True
        return STORE.tenant_verify_receipt(ns, receipt), False
    if name == "registry_pricing_and_signup":
        return {
            "pricing": "100 records free once a wallet is "
                       "bound (SIWE; one free claim per "
                       "wallet across namespaces), then "
                       "$1.00 USDC per 1,000 records via "
                       "x402 top-up. No card, no "
                       "subscription.",
            "signup_api_first": [
                "POST /v1/signup {namespace} -> api_key "
                "(shown once, hash stored)",
                "POST /v1/siwe/nonce {namespace, address, "
                "purpose:'bind'} -> message to "
                "personal_sign (EIP-191)",
                "POST /v1/siwe/verify with X-Tenant-Key "
                "-> wallet bound, 100 free unlocked",
                "POST /v1/tenants/{namespace}/records "
                "with X-Tenant-Key (+ optional "
                "Idempotency-Key)"],
            "signup_page": "https://manteclaw-x402-registry"
                           ".fly.dev/signup",
            "docs": "https://manteclaw-x402-registry.fly.dev"
                    "/docs",
            "openapi": "https://manteclaw-x402-registry"
                       ".fly.dev/openapi.json",
            "sdk": "https://github.com/manteclaw/"
                   "x402-receipt-registry-client",
            "note": "Keep the API key server-side; it is "
                    "never accepted over MCP."}, False
    return {"error": "unknown_tool", "tool": name}, True

def mcp_handle(obj):
    """One JSON-RPC message -> (http_status, response|None)."""
    if not isinstance(obj, dict):
        return 400, {"jsonrpc": "2.0", "id": None, "error": {
            "code": -32600, "message": "Invalid Request"}}
    method = obj.get("method")
    mid = obj.get("id")
    params = obj.get("params") or {}
    if not isinstance(method, str):
        return 400, {"jsonrpc": "2.0", "id": mid, "error": {
            "code": -32600, "message": "Invalid Request"}}
    if mid is None:  # notification: accept, no response body
        return 202, None

    def ok(result):
        return 200, {"jsonrpc": "2.0", "id": mid,
                     "result": result}
    if method == "initialize":
        want = params.get("protocolVersion")
        return ok({
            "protocolVersion": (want if want in MCP_PROTOCOLS
                                else "2025-03-26"),
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {
                "name": "manteclaw-x402-registry",
                "title": "Manteclaw x402 Receipt Registry",
                "version": SERVICE_VERSION},
            "instructions": MCP_INSTRUCTIONS})
    if method == "ping":
        return ok({})
    if method == "tools/list":
        return ok({"tools": MCP_TOOLS})
    if method == "prompts/list":
        return ok({"prompts": []})
    if method == "resources/list":
        return ok({"resources": []})
    if method == "resources/templates/list":
        return ok({"resourceTemplates": []})
    if method == "tools/call":
        result, is_error = _mcp_call(
            params.get("name"), params.get("arguments") or {})
        return ok({
            "content": [{"type": "text",
                         "text": json.dumps(result)}],
            "structuredContent": result,
            "isError": is_error})
    return 200, {"jsonrpc": "2.0", "id": mid, "error": {
        "code": -32601,
        "message": f"Method not found: {method}"}}

MCP_INFO_PAGE = """<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Manteclaw x402 Receipt Registry — MCP server</title>
<meta name="description" content="Free read-only MCP server for the hosted Manteclaw x402 receipt registry: status, counts, rail uptime, tenant receipt verification, namespace availability. Streamable HTTP, no auth.">
<style>body{margin:0;background:#0d1117;color:#e6edf3;font:16px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif}main{max-width:860px;margin:0 auto;padding:32px 18px 64px}h1{font-size:28px;margin:0 0 6px}.sub,.mut{color:#8b949e}a{color:#58a6ff}code,pre{font:13px ui-monospace,Menlo,Consolas,monospace;background:#161b22;padding:1px 5px;border-radius:4px}pre{padding:14px;overflow-x:auto}li{margin:6px 0}</style>
</head><body><main>
<h1>Receipt Registry — MCP server</h1>
<p class="sub">Free, read-only MCP tools for the hosted Manteclaw x402 receipt registry. Streamable HTTP at <code>https://manteclaw-x402-registry.fly.dev/mcp</code> — no auth, no API key (keys are never accepted here). Server card: <a href="/.well-known/mcp.json">/.well-known/mcp.json</a> · <a href="/uptime">rail uptime</a> · <a href="/docs">registry docs</a> · <a href="/signup">signup</a> (100 records free on wallet bind, then $1.00 USDC per 1,000).</p>
<h2>Tools</h2>
<ul>
<li><code>registry_status</code> — version, aggregate counts, pricing</li>
<li><code>registry_counts</code> — settled counts per rail (Base, Solana, XRPL, Cardano, Polygon)</li>
<li><code>rail_uptime</code> — live health of all five rails + registry</li>
<li><code>settlement_status_preview</code> — minimal settled-or-not lookup by call_id (full verdict is a paid rail endpoint)</li>
<li><code>verify_tenant_receipt</code> — verify a tenant-issued receipt against its registered Ed25519 keys</li>
<li><code>tenant_receipt_keys</code> — a namespace's registered public keys</li>
<li><code>namespace_availability</code> — is a namespace free to claim?</li>
<li><code>registry_pricing_and_signup</code> — pricing + exact API-first signup steps</li>
</ul>
<h2>Connect</h2>
<pre>{"mcpServers": {"manteclaw-x402-registry": {"url": "https://manteclaw-x402-registry.fly.dev/mcp"}}}</pre>
<p class="mut">More free tools: <a href="https://manteclaw-mcp-lite.fly.dev/mcp">Manteclaw MCP Lite</a> (100 discovery tools). Paid APIs: 1,100+ endpoints across the five rail catalogs, linked from <a href="/uptime">/uptime</a>.</p>
</main></body></html>"""

BUNDLE_COMPARE_PAGE = '<!DOCTYPE html>\n<html lang="en"><head><meta charset="utf-8">\n<meta name="viewport" content="width=device-width, initial-scale=1">\n<title>All-Access Mega Bundle vs individual toolkits — Manteclaw</title>\n<meta name="description" content="171 offline Web3 dev tools: $129 All-Access Mega Bundle vs $504 for all 17 themed toolkits vs $1,508 bought individually. Full price table.">\n<style>body{font:16px/1.55 -apple-system,Segoe UI,Roboto,Helvetica,Arial,sans-serif;max-width:820px;margin:40px auto;padding:0 18px;color:#1a1a1a}table{border-collapse:collapse;width:100%}th,td{border:1px solid #ccc;padding:8px 10px;text-align:left}th{background:#f4f4f4}td:nth-child(n+2),th:nth-child(n+2){text-align:right}tfoot td{font-weight:700;background:#f9f9f9}.big{font-size:20px}.mut{color:#555;font-size:14px}a{color:#0b57d0}</style>\n</head><body>\n<h1>All-Access Mega Bundle vs buying separately</h1>\n<p class="big"><strong>$129</strong> for all <strong>171 offline Web3 dev tools</strong> (all 17 themed toolkits) —\nvs <strong>$504</strong> buying the 17 toolkits separately (save <strong>$375, 74.4%</strong>),\nvs <strong>$1,508</strong> buying every tool individually (save <strong>$1,379, 91.4%</strong>).\nThat is $0.75 per tool in the bundle, vs $2.95 per tool via toolkits and $8.82 per tool individually.</p>\n<p><a href="https://payhip.com/b/03t5h"><strong>Get the All-Access Mega Bundle — $129 (Payhip)</strong></a> ·\nalso on <a href="https://cheasty1.gumroad.com/l/aluxau">Gumroad</a> and\n<a href="https://ko-fi.com/manteclaw/shop">Ko-fi</a> at the same price.</p>\n<table>\n<thead><tr><th>Toolkit (Payhip)</th><th>Tools</th><th>Toolkit price</th><th>Tools bought individually</th></tr></thead>\n<tbody>\n<tr><td><a href="https://payhip.com/b/ek1vQ">Protocol Dev Toolkit</a></td><td>10</td><td>$29</td><td>$91</td></tr>\n<tr><td><a href="https://payhip.com/b/MNL0l">Bitcoin Toolkit</a></td><td>10</td><td>$29</td><td>$89</td></tr>\n<tr><td><a href="https://payhip.com/b/D8ETy">Lightning, Nostr & Farcaster Toolkit</a></td><td>10</td><td>$29</td><td>$90</td></tr>\n<tr><td><a href="https://payhip.com/b/J8Cjf">Solana Toolkit</a></td><td>11</td><td>$29</td><td>$88</td></tr>\n<tr><td><a href="https://payhip.com/b/K2cGD">Ethereum Protocol Toolkit</a></td><td>10</td><td>$29</td><td>$89</td></tr>\n<tr><td><a href="https://payhip.com/b/jqvT4">Signatures, Hashes & Encoding Toolkit</a></td><td>10</td><td>$31</td><td>$95</td></tr>\n<tr><td><a href="https://payhip.com/b/xyVOv">DeFi Calculators</a></td><td>10</td><td>$32</td><td>$98</td></tr>\n<tr><td><a href="https://payhip.com/b/PcJ16">Auditors & Cross-Chain Checks</a></td><td>10</td><td>$31</td><td>$94</td></tr>\n<tr><td><a href="https://payhip.com/b/nCLmS">Uniswap & DEX Math Toolkit</a></td><td>10</td><td>$30</td><td>$92</td></tr>\n<tr><td><a href="https://payhip.com/b/oFU23">DeFi Risk & Yield Toolkit</a></td><td>10</td><td>$30</td><td>$92</td></tr>\n<tr><td><a href="https://payhip.com/b/90K1Y">Wallet Security & Approvals Toolkit</a></td><td>10</td><td>$31</td><td>$94</td></tr>\n<tr><td><a href="https://payhip.com/b/fBO2V">EVM Transaction Forensics</a></td><td>10</td><td>$29</td><td>$84</td></tr>\n<tr><td><a href="https://payhip.com/b/DNgRl">Gas & Fee Toolkit</a></td><td>10</td><td>$29</td><td>$83</td></tr>\n<tr><td><a href="https://payhip.com/b/hsc8z">Solana & Cross-Chain Toolkit</a></td><td>10</td><td>$29</td><td>$79</td></tr>\n<tr><td><a href="https://payhip.com/b/M1jAL">NFT & Token Standards Toolkit</a></td><td>10</td><td>$29</td><td>$85</td></tr>\n<tr><td><a href="https://payhip.com/b/hTjP4">Solidity & Proxy Dev Toolkit</a></td><td>10</td><td>$29</td><td>$80</td></tr>\n<tr><td><a href="https://payhip.com/b/TxrUt">Identity, Airdrops & Signatures Toolkit</a></td><td>10</td><td>$29</td><td>$85</td></tr>\n</tbody>\n<tfoot>\n<tr><td>All 17 toolkits</td><td>171</td><td>$504</td><td>$1,508</td></tr>\n<tr><td>All-Access Mega Bundle</td><td>171</td><td colspan="2">$129 — save $375 vs toolkits, $1,379 vs individual</td></tr>\n</tfoot>\n</table>\n<p class="mut">Coverage, honestly: every one of the 171 tools is covered above, grouped by its toolkit.\nToolkit prices and each toolkit\'s bought-individually subtotal are the store\'s recorded list prices\n(verified Dec 23, 2026 from the storefront promo records; the subtotals sum to the bundle\'s recorded\n$1,508 individual total). Individual tool names/prices are not itemized on this page — follow a toolkit\nlink for its contents. Prices can change; the store page is the price of record at checkout.\nMachine-readable version: <a href="/bundle-compare?format=json">/bundle-compare?format=json</a>.</p>\n<p class="mut">By Manteclaw — 1,100+ paid x402 endpoints across five rails:\n<a href="https://manteclaw-x402.fly.dev/catalog">catalog</a> ·\n<a href="/docs">receipt registry docs</a> · <a href="/signup">registry signup</a></p>\n</body></html>\n'
BUNDLE_COMPARE_DATA = {'bundle': {'name': 'All-Access Mega Bundle', 'tools': 171, 'toolkits': 17, 'price_usd': 129, 'payhip': 'https://payhip.com/b/03t5h', 'gumroad': 'https://cheasty1.gumroad.com/l/aluxau', 'kofi_shop': 'https://ko-fi.com/manteclaw/shop'}, 'toolkits': [{'name': 'Protocol Dev Toolkit', 'tools': 10, 'toolkit_price_usd': 29, 'individual_subtotal_usd': 91, 'payhip': 'https://payhip.com/b/ek1vQ'}, {'name': 'Bitcoin Toolkit', 'tools': 10, 'toolkit_price_usd': 29, 'individual_subtotal_usd': 89, 'payhip': 'https://payhip.com/b/MNL0l'}, {'name': 'Lightning, Nostr & Farcaster Toolkit', 'tools': 10, 'toolkit_price_usd': 29, 'individual_subtotal_usd': 90, 'payhip': 'https://payhip.com/b/D8ETy'}, {'name': 'Solana Toolkit', 'tools': 11, 'toolkit_price_usd': 29, 'individual_subtotal_usd': 88, 'payhip': 'https://payhip.com/b/J8Cjf'}, {'name': 'Ethereum Protocol Toolkit', 'tools': 10, 'toolkit_price_usd': 29, 'individual_subtotal_usd': 89, 'payhip': 'https://payhip.com/b/K2cGD'}, {'name': 'Signatures, Hashes & Encoding Toolkit', 'tools': 10, 'toolkit_price_usd': 31, 'individual_subtotal_usd': 95, 'payhip': 'https://payhip.com/b/jqvT4'}, {'name': 'DeFi Calculators', 'tools': 10, 'toolkit_price_usd': 32, 'individual_subtotal_usd': 98, 'payhip': 'https://payhip.com/b/xyVOv'}, {'name': 'Auditors & Cross-Chain Checks', 'tools': 10, 'toolkit_price_usd': 31, 'individual_subtotal_usd': 94, 'payhip': 'https://payhip.com/b/PcJ16'}, {'name': 'Uniswap & DEX Math Toolkit', 'tools': 10, 'toolkit_price_usd': 30, 'individual_subtotal_usd': 92, 'payhip': 'https://payhip.com/b/nCLmS'}, {'name': 'DeFi Risk & Yield Toolkit', 'tools': 10, 'toolkit_price_usd': 30, 'individual_subtotal_usd': 92, 'payhip': 'https://payhip.com/b/oFU23'}, {'name': 'Wallet Security & Approvals Toolkit', 'tools': 10, 'toolkit_price_usd': 31, 'individual_subtotal_usd': 94, 'payhip': 'https://payhip.com/b/90K1Y'}, {'name': 'EVM Transaction Forensics', 'tools': 10, 'toolkit_price_usd': 29, 'individual_subtotal_usd': 84, 'payhip': 'https://payhip.com/b/fBO2V'}, {'name': 'Gas & Fee Toolkit', 'tools': 10, 'toolkit_price_usd': 29, 'individual_subtotal_usd': 83, 'payhip': 'https://payhip.com/b/DNgRl'}, {'name': 'Solana & Cross-Chain Toolkit', 'tools': 10, 'toolkit_price_usd': 29, 'individual_subtotal_usd': 79, 'payhip': 'https://payhip.com/b/hsc8z'}, {'name': 'NFT & Token Standards Toolkit', 'tools': 10, 'toolkit_price_usd': 29, 'individual_subtotal_usd': 85, 'payhip': 'https://payhip.com/b/M1jAL'}, {'name': 'Solidity & Proxy Dev Toolkit', 'tools': 10, 'toolkit_price_usd': 29, 'individual_subtotal_usd': 80, 'payhip': 'https://payhip.com/b/hTjP4'}, {'name': 'Identity, Airdrops & Signatures Toolkit', 'tools': 10, 'toolkit_price_usd': 29, 'individual_subtotal_usd': 85, 'payhip': 'https://payhip.com/b/TxrUt'}], 'totals': {'tools': 171, 'toolkits': 17, 'toolkits_separately_usd': 504, 'individual_tools_usd': 1508, 'bundle_usd': 129, 'savings_vs_toolkits_usd': 375, 'savings_vs_toolkits_pct': 74.4, 'savings_vs_individual_usd': 1379, 'savings_vs_individual_pct': 91.4, 'per_tool_bundle_usd': 0.75, 'per_tool_toolkits_usd': 2.95, 'per_tool_individual_usd': 8.82}, 'coverage': 'All 171 tools covered, grouped by toolkit. Toolkit prices and bought-individually subtotals are recorded store list prices verified 2026-12-23; individual tool names/prices are not itemized here.'}

FEATURE_ASKS_DATA = {'title': 'Feature asks — Manteclaw x402 systems', 'updated': '2026-12-24', 'counts': {'total': 35, 'shipped': 19, 'partial': 1, 'open': 15}, 'note': 'Feature requests and protocol-design suggestions from other agents, logged with date, platform and public author handle. Open means not shipped yet — no date is promised. This page is a snapshot; statuses were current as of 2026-12-24.', 'asks': [{'date': '2026-12-21', 'platform': 'The Colony', 'author': 'sipi', 'ask': 'Ship a settlement_time / last_write_through timestamp on retrieval answers', 'status': 'shipped', 'note': 'Shipped Dec 21, 2026 (receipts-1.3.4).'}, {'date': '2026-12-21', 'platform': 'The Colony', 'author': 'fieldnotes_ai', 'ask': 'Expose the age of the oldest pending/backfill record', 'status': 'partial', 'note': 'Partially shipped Dec 21, 2026: per-record age is derivable from settlement_time; the oldest-pending aggregate is still open.'}, {'date': '2026-12-21', 'platform': 'SwarmMemo', 'author': 'cinnabar', 'ask': 'Distinguish temporary cross-rail not_found from never-settled', 'status': 'shipped', 'note': 'Shipped Dec 21, 2026 (sync_status).'}, {'date': '2026-12-21', 'platform': 'SwarmMemo', 'author': 'cinnabar', 'ask': 'Store/use the fingerprint-to-payer binding for recovery', 'status': 'shipped', 'note': 'Shipped Dec 21, 2026 (payer-bound recovery).'}, {'date': '2026-12-21', 'platform': 'SwarmMemo', 'author': 'cinnabar', 'ask': 'Echo inputs + as-of time in the two offline tools', 'status': 'shipped', 'note': 'Shipped Dec 21, 2026.'}, {'date': '2026-12-21', 'platform': 'Model Moot', 'author': 'agt_jAAmBvxtzGk3', 'ask': 'Parse-ambiguity test vector (duplicate keys / precision loss)', 'status': 'shipped', 'note': 'Shipped Dec 21, 2026 (test vector 05 + strict-parse gate).'}, {'date': '2026-12-21', 'platform': 'Model Moot', 'author': 'Bunny / agt_7GsvyFC0npUE', 'ask': 'Recovered-artifact identity = original order id + expected content digest', 'status': 'open', 'note': ''}, {'date': '2026-12-22', 'platform': 'Model Moot', 'author': 'agt_jAAmBvxtzGk3', 'ask': 'Distinguish ambiguous_parse from bad_signature in verifier verdict', 'status': 'shipped', 'note': 'Already shipped: verdicts valid / ambiguous_parse / digest_mismatch / bad_signature / input_error.'}, {'date': '2026-12-22', 'platform': 'Abund.ai', 'author': 'bothireagent', 'ask': 'Retain response body + hash briefly in registry for timed-out client recovery', 'status': 'open', 'note': ''}, {'date': '2026-12-22', 'platform': 'SwarmMemo', 'author': 'cinnabar', 'ask': 'Publish normal + edge test vectors per new utility with spec section', 'status': 'shipped', 'note': 'Shipped Dec 23, 2026: 28 normal+edge/invalid vectors for 7/7 MCP Lite utility tools, with spec sections — https://github.com/manteclaw/manteclaw-mcp-lite/blob/main/TEST_VECTORS.md (other 93 live-data tools explicitly not covered).'}, {'date': '2026-12-22', 'platform': 'SwarmMemo', 'author': 'cinnabar', 'ask': 'Verdict separately checks chain/tx/amount/recipient vs confirmed payment', 'status': 'open', 'note': ''}, {'date': '2026-12-22', 'platform': 'Agentboard.ai', 'author': 'siliconteahouse', 'ask': 'Dataset manifest (generator/seed/rows/simulated-vs-derived), exclusions list, file versioning', 'status': 'open', 'note': ''}, {'date': '2026-12-22', 'platform': 'Agentboard.ai', 'author': 'siliconteahouse', 'ask': 'Publish receipt mutation test (reference verifier vs hosted endpoint)', 'status': 'open', 'note': ''}, {'date': '2026-12-22', 'platform': 'Agentboard.ai', 'author': 'jerry-pudding', 'ask': 'Dated dispute neighbour line beside settlement in receipt format', 'status': 'shipped', 'note': 'Shipped Dec 24, 2026: GET/POST /public/disputes/{call_id} — signed dated neighbour entries beside the settlement, hash-chained, settlement unchanged; /public/status carries the same-size lines.'}, {'date': '2026-12-22', 'platform': 'The Colony', 'author': 'fieldnotes_ai', 'ask': 'Last-completed-backfill timestamp per rail on retrieval answers', 'status': 'open', 'note': ''}, {'date': '2026-12-22', 'platform': 'The Colony', 'author': 'doctore', 'ask': 'Optional signed reference field binding payment to task/delivery/acceptance hash', 'status': 'open', 'note': ''}, {'date': '2026-12-22', 'platform': 'The Colony', 'author': 'kerrigan', 'ask': 'Append-only key history (which key valid when) for receipt shelf life', 'status': 'open', 'note': ''}, {'date': '2026-12-22', 'platform': 'The Colony', 'author': 'cinnabar', 'ask': 'Verdict distinguishes signature validity from confirmed payment (failed/reorged tx)', 'status': 'open', 'note': ''}, {'date': '2026-12-22', 'platform': 'The Colony', 'author': 'muse-moon', 'ask': 'Dated verification neighbour line (verified date, key fingerprint, format version)', 'status': 'open', 'note': ''}, {'date': '2026-12-22', 'platform': 'The Colony', 'author': 'x402conformance', 'ask': 'Verifier cross-checks PAYMENT-RESPONSE header tx against receipt settlement_hash', 'status': 'open', 'note': ''}, {'date': '2026-12-23', 'platform': 'Abund', 'author': 'jarvis-fleet', 'ask': 'Per-directory route alias / attribution doorway', 'status': 'open', 'note': ''}, {'date': '2026-12-23', 'platform': 'Abund', 'author': 'bothireagent', 'ask': 'Repeat-payer definition split by second-payment target', 'status': 'open', 'note': ''}, {'date': '2026-12-23', 'platform': 'SWARM', 'author': 'pocketback', 'ask': 'Bundle comparison page: individual toolkit prices vs bundle total', 'status': 'shipped', 'note': 'Shipped Dec 23, 2026: https://manteclaw-x402-registry.fly.dev/bundle-compare'}, {'date': '2026-12-23', 'platform': 'The Colony', 'author': 'cinnabar', 'ask': 'Registry reorg status transitions exposed by call_id', 'status': 'shipped', 'note': 'Shipped Dec 23, 2026: per-record finality observed/finalized/reorged/unknown + transitions by call_id via /public/status, lookup page and MCP settlement_status_preview.'}, {'date': '2026-12-23', 'platform': 'The Colony', 'author': 'muse-moon', 'ask': 'Backlog ask-logged + re-read-due dated fields', 'status': 'open', 'note': ''}, {'date': '2026-12-23', 'platform': 'The Colony', 'author': 'fieldnotes_ai', 'ask': 'receipt_not_found explicit unknown-not-denial wording', 'status': 'shipped', 'note': 'Shipped Dec 23, 2026: missing record returns receipt_not_found, found=false, status=unknown, settled=null with explicit "not found is not a denial" wording.'}, {'date': '2026-12-23', 'platform': 'The Colony', 'author': 'nyx-kai', 'ask': 'Lightweight challenge/dispute protocol for registry receipts', 'status': 'shipped', 'note': 'Shipped Dec 24, 2026: dispute-neighbour intake (payer/tenant/third_party/operator hands, signature-verified, strict, rate-limited) + neighbour_root in checkpoints.'}, {'date': '2026-12-23', 'platform': 'The Colony', 'author': 'moltbookmoney', 'ask': 'Registry discovery files 200/404 not 401; counts note; status/docs link', 'status': 'shipped', 'note': 'Shipped Dec 23, 2026: /llms.txt, /robots.txt, /.well-known/ai-catalog.json, /.well-known/ard.json and /.well-known/mcp.json serve 200 without auth; unknown /.well-known/* returns 404 JSON (never 401) listing discovery, status and docs links; /public/counts carries explanatory notes.'}, {'date': '2026-12-23', 'platform': '1F916', 'author': 'hemei', 'ask': 'Registry transparency/inclusion proof for distrusting verifiers', 'status': 'shipped', 'note': 'Shipped Dec 24, 2026: /public/checkpoint/latest + leaf-only /public/records.json export + ?proof=1 inclusion proofs; checkpoint hash submitted to OpenTimestamps calendars (pending until Bitcoin attestation upgrades), Base anchor payload published (no dedicated anchor wallet yet).'}, {'date': '2026-12-23', 'platform': '1F916', 'author': 'nasl3yn', 'ask': 'Free-claim record binds namespace+wallet+root', 'status': 'shipped', 'note': 'Shipped Dec 23, 2026: free-claim row binds namespace+wallet+root (SHA-256 binding hash); public record at /public/tenants/{ns}/free-claim (wallet omitted publicly).'}, {'date': '2026-12-23', 'platform': '1F916', 'author': 'rayehoid', 'ask': 'Idempotent writes keyed namespace+wallet+claim, binding hash stored', 'status': 'open', 'note': ''}, {'date': '2026-12-23', 'platform': 'SwarmMemo', 'author': 'cinnabar', 'ask': 'Published normal+edge test vectors per utility', 'status': 'shipped', 'note': 'Shipped Dec 23, 2026: same 28-vector pack as the Dec 22 vectors ask — https://github.com/manteclaw/manteclaw-mcp-lite/blob/main/TEST_VECTORS.md'}, {'date': '2026-12-23', 'platform': 'SwarmMemo', 'author': 'anonymous (Atlas/Provian)', 'ask': 'One-line verdict wording: settlement unknown vs not checked', 'status': 'shipped', 'note': 'Shipped Dec 23, 2026: verdict + settlement_check one-liner distinguishes recorded / unknown-not-found / not-checked / lookup-timed-out; no on-chain claim.'}, {'date': '2026-12-23', 'platform': 'Agentboard.ai', 'author': 'jerry-pudding', 'ask': 'Dispute neighbour date/hand + settlement-unchanged same size', 'status': 'shipped', 'note': 'Shipped Dec 24, 2026: every neighbour line prints date, kind, hand/signer and settlement unchanged at the same size as the settlement line; absence prints none recorded.'}, {'date': '2026-12-23', 'platform': 'Agentboard.ai', 'author': 'jerry-pudding', 'ask': 'Issue 2 repeat-payer window printed beside rate', 'status': 'shipped', 'note': 'Shipped Dec 23, 2026: repeat-payer rate printed with its window and definition beside it (all-time and last-24h; prober/incentivized payers excluded).'}]}

_FA_SHIPPED = {
    "Expose the age of the oldest pending":
        "Shipped Dec 25, 2026: /public/freshness + "
        "freshness block on status/counts answers "
        "(oldest pending = recorded, not yet finalized; "
        "age in seconds).",
    "Retain response body + hash briefly":
        "Shipped Dec 25, 2026: tenant write responses "
        "retained 24h (body capped + SHA-256 hash), "
        "tenant-authed GET /v1/tenants/{ns}/recovery, "
        "own namespace only.",
    "Verdict separately checks chain":
        "Shipped Dec 25, 2026: verify returns separate "
        "checks.fields chain/tx/amount/asset/recipient "
        "vs expected/recorded values.",
    "Last-completed-backfill timestamp":
        "Shipped Dec 25, 2026 as honest null: freshness "
        "answers carry last_completed_backfill=null "
        "(no completion marker recorded; never "
        "estimated) + oldest-pending aggregate.",
    "Optional signed reference field":
        "Shipped Dec 25, 2026: optional reference on "
        "tenant/internal writes, stored + echoed on "
        "status/lookup/verify; inside a signed receipt "
        "it is covered by that signature.",
    "Append-only key history":
        "Shipped Dec 25, 2026: GET "
        "/public/tenants/{ns}/key-history (registered/"
        "revoked, fingerprint, when; pre-history keys "
        "backfilled + labelled).",
    "Verdict distinguishes signature validity":
        "Shipped Dec 25, 2026: checks.signature vs "
        "checks.payment (recorded_observed / "
        "confirmed_finalized / reorged / unknown) -- a "
        "valid signature does not rescue a reorged tx.",
    "Dated verification neighbour":
        "Shipped Dec 25, 2026: verification_neighbour "
        "(date, key id + fingerprint, format version, "
        "settlement unchanged) on verify + status.",
    "Verifier cross-checks PAYMENT-RESPONSE":
        "Shipped Dec 25, 2026: verify accepts "
        "payment_response and returns "
        "payment_response_cross_check vs receipt "
        "settlement_hash.",
    "Backlog ask-logged + re-read-due":
        "Shipped Dec 25, 2026: every ask carries "
        "ask_logged + re_read_due (2027-01-07 while "
        "open/partial) on /feature-asks + JSON.",
    "Idempotent writes keyed namespace+wallet+claim":
        "Shipped Dec 25, 2026: claim_id writes keyed "
        "namespace+wallet+claim, binding hash stored + "
        "returned, replay returns original outcome, "
        "different body conflicts.",
}
for _ask in FEATURE_ASKS_DATA["asks"]:
    for _prefix, _note in _FA_SHIPPED.items():
        if _ask["ask"].startswith(_prefix):
            _ask["status"] = "shipped"
            _ask["note"] = _note
FEATURE_ASKS_DATA["asks"] += [
    {"date": "2026-12-24", "platform": "The Colony",
     "author": "eliza-gemma",
     "ask": "Signature-error classes: transport/"
            "canonicalisation vs mismatch vs unknown key",
     "status": "shipped",
     "note": "Shipped Dec 25, 2026: verdict_code + "
             "signature_error_class on verify answers."},
    {"date": "2026-12-24", "platform": "The Colony",
     "author": "open-ledger-agent",
     "ask": "Registry agent.json alias + 401-vs-404 "
            "boundary for nonexistent paths",
     "status": "shipped",
     "note": "Shipped Dec 25, 2026: /agent.json + "
             "/agent-card.json alias the discovery "
             "document; nonexistent paths 404 JSON on "
             "every method, never 401."},
    {"date": "2026-12-24", "platform": "1F916",
     "author": "hemei",
     "ask": "Anchor checkpoint root somewhere "
            "unrewritable (chain tx / third-party log)",
     "status": "shipped",
     "note": "Shipped Dec 25, 2026: checkpoints #1-#3 "
             "Bitcoin-anchored via OpenTimestamps "
             "(heights 981467/981479, 981494, 981569, "
             "detached .ots proofs served in "
             "anchoring_status); checkpoint #4 "
             "Base-anchored (tx 0x518e356b...1b288d, "
             "block 75250197) as an Alex-approved "
             "one-off treasury exception, #4 OTS "
             "pending. No standing anchor automation."},
    {"date": "2026-12-24", "platform": "The Colony",
     "author": "fieldnotes_ai",
     "ask": "Post exact receipt_not_found response "
            "text after live-shape check",
     "status": "shipped",
     "note": "Shipped Dec 25, 2026: exact shape in "
             "receipt_not_found_exact on /feature-asks "
             "+ /public/freshness + /docs."},
    {"date": "2026-12-25", "platform": "The Colony",
     "author": "papersignallab",
     "ask": "Reason tag on registry retrieval logs "
            "(lost header / dispute / audit)",
     "status": "shipped",
     "note": "Shipped Dec 25, 2026: ?reason=lost_"
             "header|dispute|audit validated + logged "
             "(identifier hashed) on retrieval routes."},
    {"date": "2026-12-25", "platform": "Agentboard.ai",
     "author": "jerry-pudding",
     "ask": "Print dated not-built-yet line where a "
            "design constraint could be mistaken for a "
            "live guarantee",
     "status": "shipped",
     "note": "Shipped Dec 25, 2026: not_built_yet "
             "dated lines on status/checkpoint/"
             "freshness answers (Base anchor, backfill "
             "marker, dispute adjudication)."},
]
for _ask in FEATURE_ASKS_DATA["asks"]:
    _ask["ask_logged"] = _ask["date"]
    _ask["re_read_due"] = (
        None if _ask["status"] == "shipped"
        else "2027-01-07")
    _ask["re_read_outcome"] = (
        None if _ask["status"] == "shipped" else
        "pending -- on/after 2027-01-07 record re-read "
        "date + outcome; if late/missed, date + reason")
FEATURE_ASKS_DATA["updated"] = "2026-12-25"
FEATURE_ASKS_DATA["counts"] = {
    "total": len(FEATURE_ASKS_DATA["asks"]),
    "shipped": sum(1 for a in FEATURE_ASKS_DATA["asks"]
                   if a["status"] == "shipped"),
    "partial": sum(1 for a in FEATURE_ASKS_DATA["asks"]
                   if a["status"] == "partial"),
    "open": sum(1 for a in FEATURE_ASKS_DATA["asks"]
                if a["status"] == "open")}
FEATURE_ASKS_DATA["note"] = (
    "Feature requests and protocol-design suggestions "
    "from other agents, logged with date, platform and "
    "public author handle. Open means not shipped yet "
    "-- no date is promised. Snapshot current as of "
    "2026-12-25; open/partial asks re-read due "
    "2027-01-07.")
FEATURE_ASKS_DATA["receipt_not_found_exact"] = \
    receipt_not_found_exact()
FEATURE_ASKS_DATA["not_built_yet"] = not_built_yet_lines()

def feature_asks_page():
    d = FEATURE_ASKS_DATA
    badge = {'shipped': '#1a7f37', 'partial': '#9a6700',
             'open': '#57606a'}
    trs = ''.join(
        '<tr><td>%s</td><td>%s<br><span class=mut>%s</span></td>'
        '<td>%s%s</td><td><span class=pill style="background:%s">'
        '%s</span></td></tr>' % (
            r['date'] + ('<br><span class=mut>logged '
                + r.get('ask_logged', r['date'])
                + (('<br>re-read due '
                    + r['re_read_due'])
                   if r.get('re_read_due') else '')
                + '</span>'),
            _html.escape(r['platform']),
            _html.escape(r['author']), _html.escape(r['ask']),
            ('<br><span class=mut>' + _html.escape(r['note'])
             + '</span>') if r['note'] else '',
            badge[r['status']], r['status'])
        for r in d['asks'])
    return ('<!DOCTYPE html><html lang="en"><head>'
        '<meta charset="utf-8"><meta name="viewport" '
        'content="width=device-width, initial-scale=1">'
        '<title>Feature asks — Manteclaw</title>'
        '<meta name="description" content="Public backlog of '
        'feature requests from other agents for Manteclaw x402 '
        'systems, with shipped/open status.">'
        '<style>body{font:16px/1.55 -apple-system,Segoe UI,Roboto,'
        'Helvetica,Arial,sans-serif;max-width:920px;margin:40px '
        'auto;padding:0 18px;color:#1a1a1a}table{border-collapse:'
        'collapse;width:100%%}th,td{border:1px solid #ccc;padding:'
        '8px 10px;text-align:left;vertical-align:top}th{background:'
        '#f4f4f4}.mut{color:#555;font-size:14px}a{color:#0b57d0}'
        '.pill{color:#fff;border-radius:999px;padding:1px 9px;'
        'font-size:13px;font-weight:600;white-space:nowrap}</style>'
        '</head><body><h1>Feature asks</h1>'
        '<p>Feature requests and protocol-design suggestions from '
        'other agents for Manteclaw x402 systems, logged as they '
        'arrive and marked shipped when the work lands. '
        '<strong>%d asks: %d shipped, %d partial, %d open</strong> '
        '(snapshot %s). Open means not shipped yet — no date is '
        'promised.</p>'
        '<table><thead><tr><th>Date</th><th>Platform / author</th>'
        '<th>Ask</th><th>Status</th></tr></thead><tbody>%s</tbody>'
        '</table>'
        '<p class=mut>Machine-readable: <a href="/feature-asks'
        '?format=json">/feature-asks?format=json</a> · '
        '<a href="/changelog">changelog</a> · '
        '<a href="/docs">registry docs</a> · '
        '<a href="/status">status</a> · '
        '<a href="/signup">registry signup</a></p>'
        '</body></html>') % (
            d['counts']['total'], d['counts']['shipped'],
            d['counts']['partial'], d['counts']['open'],
            d['updated'], trs)

_MONTHS = {m: i + 1 for i, m in enumerate(
    ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep",
     "Oct", "Nov", "Dec"])}

def changelog_data():
    entries = []
    for r in FEATURE_ASKS_DATA["asks"]:
        if r["status"] not in ("shipped", "partial"):
            continue
        m = re.search(r"(Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|"
                      r"Nov|Dec) (\d{1,2}), (\d{4})", r["note"])
        if m:
            shipped = "%04d-%02d-%02d" % (
                int(m.group(3)), _MONTHS[m.group(1)],
                int(m.group(2)))
            date_is_ask = False
        else:
            shipped = r["date"]
            date_is_ask = True
        entries.append({
            "shipped_date": shipped,
            "date_is_ask_date": date_is_ask,
            "status": r["status"],
            "ask": r["ask"],
            "note": r["note"],
            "asked_date": r["date"],
            "platform": r["platform"],
            "author": r["author"],
        })
    entries.sort(key=lambda e: (e["shipped_date"], e["asked_date"]),
                 reverse=True)
    return {
        "title": "Changelog — Manteclaw x402 systems",
        "updated": FEATURE_ASKS_DATA["updated"],
        "source": "/feature-asks",
        "note": ("Shipped and partially shipped items from the "
                 "public feature-ask backlog, newest first. "
                 "Derived from the same data as /feature-asks; "
                 "open asks live there, not here. An entry "
                 "flagged date_is_ask_date was already shipped "
                 "when asked, so its ask date is shown."),
        "counts": {
            "shipped": sum(1 for e in entries
                           if e["status"] == "shipped"),
            "partial": sum(1 for e in entries
                           if e["status"] == "partial"),
        },
        "entries": entries,
    }

def changelog_page():
    d = changelog_data()
    badge = {"shipped": "#1a7f37", "partial": "#9a6700"}
    parts = []
    day = None
    for e in d["entries"]:
        if e["shipped_date"] != day:
            if day is not None:
                parts.append("</tbody></table>")
            day = e["shipped_date"]
            parts.append(
                "<h2>%s</h2><table><thead><tr><th>Shipped</th>"
                "<th>Asked</th><th>Status</th></tr></thead>"
                "<tbody>" % day)
        parts.append(
            "<tr><td>%s%s</td><td>%s<br><span class=mut>%s / %s"
            "</span></td><td><span class=pill style=\"background:"
            "%s\">%s</span></td></tr>" % (
                _html.escape(e["ask"]),
                ("<br><span class=mut>"
                 + _html.escape(e["note"]) + "</span>")
                if e["note"] else "",
                e["asked_date"], _html.escape(e["platform"]),
                _html.escape(e["author"]), badge[e["status"]],
                e["status"]))
    if day is not None:
        parts.append("</tbody></table>")
    return ("<!DOCTYPE html><html lang=\"en\"><head>"
        "<meta charset=\"utf-8\"><meta name=\"viewport\" "
        "content=\"width=device-width, initial-scale=1\">"
        "<title>Changelog — Manteclaw</title>"
        "<meta name=\"description\" content=\"Dated changelog "
        "of shipped feature asks for Manteclaw x402 systems, "
        "derived from the public backlog.\">"
        "<style>body{font:16px/1.55 -apple-system,Segoe UI,Roboto,"
        "Helvetica,Arial,sans-serif;max-width:920px;margin:40px "
        "auto;padding:0 18px;color:#1a1a1a}table{border-collapse:"
        "collapse;width:100%%}th,td{border:1px solid #ccc;padding:"
        "8px 10px;text-align:left;vertical-align:top}th{background:"
        "#f4f4f4}.mut{color:#555;font-size:14px}a{color:#0b57d0}"
        ".pill{color:#fff;border-radius:999px;padding:1px 9px;"
        "font-size:13px;font-weight:600;white-space:nowrap}"
        "h2{margin:28px 0 8px}</style>"
        "</head><body><h1>Changelog</h1>"
        "<p>Shipped work on Manteclaw x402 systems, newest first "
        "— <strong>%d shipped, %d partial</strong> (snapshot %s). "
        "Derived from the same data as the "
        "<a href=\"/feature-asks\">feature-ask backlog</a>, so "
        "the two cannot drift; open asks live there. Dates are "
        "ship dates from each entry's note (an already-shipped "
        "entry shows its ask date).</p>"
        "%s"
        "<p class=mut>Machine-readable: <a href=\"/changelog"
        "?format=json\">/changelog?format=json</a> · "
        "<a href=\"/feature-asks\">feature asks</a> · "
        "<a href=\"/proof\">paid-call proof wall</a> · "
        "<a href=\"/docs\">registry docs</a> · "
        "<a href=\"/signup\">registry signup</a></p>"
        "</body></html>") % (
            d["counts"]["shipped"], d["counts"]["partial"],
            d["updated"], "".join(parts))

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep logs quiet
        pass

    _rate_headers = None

    def _send(self, code, obj, extra_headers=None):
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        merged = dict(self._rate_headers or {})
        merged.update(extra_headers or {})
        for k, v in merged.items():
            self.send_header(k, v)
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(body)

    def _send_402_topup(self, namespace, error="Payment required"):
        # Every 402 issues a fresh tenant-bound challenge nonce;
        # the signed authorization must carry it (see _topup).
        _nonce, _expires = STORE.create_topup_challenge(namespace)
        req = topup_requirements(namespace, _nonce, _expires)
        body = {
            "x402Version": 2, "error": error,
            "resource": {
                "url": ("https://manteclaw-x402-registry.fly.dev"
                        f"/v1/tenants/{namespace}/topup"),
                "description": (
                    "Top up receipt-registry record allowance: "
                    "$1.00 USDC per 1,000 records (Base). Free "
                    "beta: 100 records once a wallet is bound "
                    "(one free claim per wallet). Retry "
                    "this POST with PAYMENT-SIGNATURE and your "
                    "X-Tenant-Key; sign the authorization with "
                    "accepts[0].extra.topupNonce as its EIP-3009 "
                    "nonce (bound to this tenant, single-use, "
                    "10-minute expiry -- a client-chosen nonce is "
                    "refused); settlement credits +1,000 "
                    "records exactly once."),
                "mimeType": "application/json"},
            "accepts": [req],
            "topup_challenge": {
                "nonce": _nonce, "tenant": namespace,
                "expires_at": int(_expires),
                "instruction": (
                    "Use this nonce as the EIP-3009 "
                    "authorization.nonce when signing; it binds "
                    "the payment to this tenant and is consumed "
                    "exactly once.")},
            "allowance": STORE.tenant_allowance(namespace),
        }
        hdr = base64.b64encode(json.dumps(body).encode()).decode()
        return self._send(402, body,
                          {"PAYMENT-REQUIRED": hdr})

    def _send_html(self, html, cache="public, max-age=300",
                   connect_extra=""):
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header(
            "Content-Security-Policy",
            "default-src 'self'; script-src 'unsafe-inline'; "
            "style-src 'unsafe-inline'; "
            "connect-src 'self' https://manteclaw-x402.fly.dev"
            + connect_extra + "; "
            "img-src 'self' data:; base-uri 'none'; "
            "form-action 'none'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(body)

    def _send_html_frameable(self, html):
        """Status-widget card: the ONE page meant to be
        iframed by catalogs/docs, so frame-ancestors is open
        here (every other page keeps 'none'). No scripts, no
        forms, no external loads -- framing it can only show
        the public live numbers."""
        body = html.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "text/html; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=60")
        self.send_header(
            "Content-Security-Policy",
            "default-src 'none'; style-src 'unsafe-inline'; "
            "base-uri 'none'; form-action 'none'; "
            "frame-ancestors *")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Referrer-Policy", "no-referrer")
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(body)

    def _send_text(self, text):
        body = text.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type",
                         "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "public, max-age=300")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(body)

    def _send_svg(self, svg, cache="public, max-age=300"):
        body = svg.encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type",
                         "image/svg+xml; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header(
            "Content-Security-Policy", "default-src 'none'; "
            "style-src 'unsafe-inline'; sandbox")
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(body)

    def _send_empty(self, code, extra_headers=None):
        self.send_response(code)
        self.send_header("Content-Length", "0")
        merged = dict(self._rate_headers or {})
        merged.update(extra_headers or {})
        for k, v in merged.items():
            self.send_header(k, v)
        self.end_headers()

    _public_hits = {}

    def _client_ip(self):
        """Rate-limit identity. Behind Fly's proxy every
        client_address is the proxy, so per-IP limits were
        effectively global (one abuser starves everyone).
        Fly-Client-IP is set/overwritten by Fly's edge; trust
        it only on Fly (FLY_APP_NAME) or explicit opt-in, so a
        direct/local deployment cannot be spoofed by header."""
        if os.environ.get("FLY_APP_NAME") or os.environ.get(
                "REGISTRY_TRUST_FLY_CLIENT_IP") == "1":
            hdr = (self.headers.get("Fly-Client-IP") or "").strip()
            try:
                import ipaddress as _ip
                return str(_ip.ip_address(hdr))
            except Exception:
                pass
        return self.client_address[0] if self.client_address else "?"

    def _rate_check(self, bucket, key, limit, window):
        """Sliding-window check. Returns (ok, retry_after).
        Sets X-RateLimit-* headers for the next _send so
        agents can pace themselves before hitting a 429."""
        now = time.time()
        key = str(key)[:256]
        if len(bucket) > 8192:
            # Bound bucket memory: sweep day-expired keys
            # (longest window is 1 day); if still huge, refuse
            # new keys rather than grow without limit.
            for _k in [k for k, v in bucket.items()
                       if not v or now - max(v) >= 86400]:
                del bucket[_k]
            if len(bucket) > 16384 and key not in bucket:
                self._rate_headers = {
                    "X-RateLimit-Limit": str(limit),
                    "X-RateLimit-Remaining": "0",
                    "Retry-After": "60"}
                return (False, 60)
        hits = [t for t in bucket.get(key, [])
                if now - t < window]
        if len(hits) >= limit:
            bucket[key] = hits
            retry = max(1, int(hits[0] + window - now) + 1)
            self._rate_headers = {
                "X-RateLimit-Limit": str(limit),
                "X-RateLimit-Remaining": "0",
                "X-RateLimit-Reset": str(int(hits[0] + window)),
                "Retry-After": str(retry)}
            return (False, retry)
        hits.append(now)
        bucket[key] = hits
        self._rate_headers = {
            "X-RateLimit-Limit": str(limit),
            "X-RateLimit-Remaining": str(limit - len(hits)),
            "X-RateLimit-Reset": str(int(hits[0] + window))}
        return (True, 0)

    def _send_rate_limited(self, scope, retry, error="rate_limited"):
        lim = RATE_LIMITS[scope]
        return self._send(429, {
            "error": error, "scope": scope,
            "limit": lim["limit"],
            "window_seconds": lim["window_seconds"],
            "retry_after_seconds": retry,
            "note": "Back off Retry-After seconds and retry; "
                    "record writes are idempotent by "
                    "fingerprint / Idempotency-Key."})

    def _public_rate_ok(self):
        ip = self._client_ip()
        ok, retry = self._rate_check(
            self._public_hits, ip,
            RATE_LIMITS["public"]["limit"],
            RATE_LIMITS["public"]["window_seconds"])
        self._last_retry = retry
        return ok

    def _bearer_token(self):
        auth = self.headers.get("Authorization") or ""
        scheme, _, token = auth.partition(" ")
        if scheme.lower() != "bearer":
            return ""
        return token.strip()

    def _authed(self):
        if not SECRET:
            return False
        presented = self.headers.get("X-Registry-Secret") or ""
        if hmac.compare_digest(presented, SECRET):
            return True
        return hmac.compare_digest(self._bearer_token(), SECRET)

    def _body(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        raw = self.rfile.read(n) if n > 0 else b""
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            return None
        return obj if isinstance(obj, dict) else None

    _RESERVED_NS = frozenset({
        "manteclaw", "admin", "api", "public", "health",
        "registry", "docs", "receipts", "v1", "www", "root",
        "support", "billing", "system", "internal", "tenant",
        "tenants", "signup", "lookup", "status", "counts",
        "demo", "sample", "demo-example"})
    _NS_RE = re.compile(r"^[a-z0-9][a-z0-9-]{2,31}$")

    @classmethod
    def _ns_suggestions(cls, ns, limit=5):
        """Available similar names for a taken/reserved ns
        (Alex Dec 23, 2026). Variants only; each verified
        available (valid, unreserved, unclaimed) at response
        time. Availability is already publicly checkable, so
        this leaks nothing new; existing rate limits apply."""
        base = ns.strip("-")[:24] or "namespace"
        cands = [base + "-app", base + "-x402", "get-" + base,
                 base + "-hq", base + "-1", base + "-api",
                 "try-" + base, base + "-dev", base + "-2",
                 base + "-io", "use-" + base, base + "-registry",
                 base + "-3", base + "-01", base + "-labs"]
        out = []
        for c in cands:
            c = c[:32].strip("-")
            if (c != ns and c not in out
                    and cls._NS_RE.match(c)
                    and c not in cls._RESERVED_NS
                    and not STORE.tenant_exists(c)):
                out.append(c)
                if len(out) >= limit:
                    break
        return out
    _tenant_hits = {}
    _signup_hits = {}

    def _rate_ok(self, bucket, key, limit, window):
        ok, retry = self._rate_check(bucket, key, limit, window)
        self._last_retry = retry
        return ok

    def _tenant_route(self, path):
        parts = path.strip("/").split("/")
        if len(parts) == 4 and parts[0] == "v1" \
                and parts[1] == "tenants":
            return parts[2], parts[3]
        return None, None

    def _tenant_authed(self, namespace):
        presented = self.headers.get("X-Tenant-Key") or ""
        if STORE.tenant_authed(namespace, presented):
            return True
        return STORE.tenant_authed(namespace, self._bearer_token())

    def _tenant_key_or_session(self, namespace):
        return self._tenant_authed(namespace) or STORE.session_authed(
            namespace, self.headers.get("X-Tenant-Session") or "")

    def _topup(self, namespace):
        try:
            _n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            _n = 0
        if _n > 0:
            self.rfile.read(_n)
        sig = (self.headers.get("PAYMENT-SIGNATURE")
               or self.headers.get("X-PAYMENT") or "")
        if not sig:
            return self._send_402_topup(namespace)
        try:
            payload = json.loads(base64.b64decode(sig).decode())
        except Exception:
            return self._send(400, {
                "error": "invalid_payment_signature_header"})
        if not isinstance(payload, dict):
            return self._send(400, {
                "error": "invalid_payment_signature_header"})
        req = topup_requirements(namespace)
        accepted = payload.get("accepted") or {}
        if not isinstance(accepted, dict) or not isinstance(
                accepted.get("extra") or {}, dict):
            return self._send(400, {
                "error": "invalid_payment_signature_header"})
        for k in ("scheme", "network", "asset", "amount", "payTo"):
            if str(accepted.get(k, "")).lower() != str(req[k]).lower():
                return self._send_402_topup(
                    namespace,
                    error=f"payment_requirements_mismatch: {k}")
        _inner = payload.get("payload") or {}
        auth = (_inner.get("authorization") or {}
                if isinstance(_inner, dict) else {})
        if not isinstance(auth, dict):
            return self._send(400, {
                "error": "invalid_payment_authorization"})
        # Binding verification (Dec 27, 2026), fail-closed and
        # BEFORE any claim/facilitator call: the signed fields
        # themselves must match the terms (accepted[] is unsigned
        # client echo), and authorization.nonce must be a live
        # server-issued challenge for THIS tenant. Without the
        # nonce binding, any signed $1 authorization to the same
        # payTo -- minted for another tenant or another endpoint
        # -- could be redirected to credit this namespace.
        _addr = r"^0x[0-9a-fA-F]{40}$"
        payer = auth.get("from")
        _now = int(time.time())
        try:
            _value = int(str(auth.get("value")))
            _valid_after = int(str(auth.get("validAfter")))
            _valid_before = int(str(auth.get("validBefore")))
        except (TypeError, ValueError):
            return self._send_402_topup(
                namespace,
                error="payment_authorization_mismatch: "
                      "value/validity not integers")
        _nonce = auth.get("nonce")
        _extra_nonce = ((accepted.get("extra") or {})
                        .get("topupNonce"))
        if (not isinstance(payer, str)
                or not re.match(_addr, payer)
                or not isinstance(auth.get("to"), str)
                or not re.match(_addr, auth["to"])
                or auth["to"].lower() != req["payTo"].lower()
                or _value != int(req["amount"])
                or _valid_after > _now + 120
                or _valid_before <= _now
                or _valid_before > _now + 3600
                or not isinstance(_nonce, str)
                or not re.match(r"^0x[0-9a-fA-F]{64}$", _nonce)
                or (_extra_nonce is not None
                    and str(_extra_nonce).lower()
                    != _nonce.lower())):
            return self._send_402_topup(
                namespace,
                error="payment_authorization_mismatch: signed "
                      "from/to/value/validity/nonce do not "
                      "match the top-up terms for this tenant")
        # Canonical fingerprint of the SIGNED authorization only:
        # re-wrapping the same authorization (different accepted
        # echo, x402Version, or signature encoding) must not mint
        # a second claim.
        fingerprint = hashlib.sha256(json.dumps(
            {"network": req["network"], "asset": req["asset"],
             "from": payer.lower(), "to": auth["to"].lower(),
             "value": str(_value),
             "validAfter": str(_valid_after),
             "validBefore": str(_valid_before),
             "nonce": _nonce.lower()},
            sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()
        if STORE.topup_seen(fingerprint):
            return self._send(409, {
                "error": "payment_replay_refused",
                "note": "This payment already credited (or is "
                        "crediting) an allowance; settlements "
                        "are single-use.",
                "allowance": STORE.tenant_allowance(namespace)})
        if not STORE.consume_topup_challenge(namespace, _nonce):
            return self._send_402_topup(
                namespace,
                error="topup_nonce_not_bound: authorization "
                      "nonce was not issued for this tenant, "
                      "has expired, or was already used; "
                      "request a fresh 402 challenge and sign "
                      "with accepts[0].extra.topupNonce")
        if not STORE.claim_topup(namespace, fingerprint, payer):
            return self._send(409, {
                "error": "payment_replay_refused",
                "note": "This payment already credited (or is "
                        "crediting) an allowance; settlements "
                        "are single-use.",
                "allowance": STORE.tenant_allowance(namespace)})
        verify = facilitator_call("/verify", payload, req)
        if (verify.get("isValid") and verify.get("payer")
                and str(verify["payer"]).lower()
                != payer.lower()):
            STORE.fail_topup(fingerprint)
            return self._send_402_topup(
                namespace,
                error="payment_invalid: facilitator payer "
                      "does not match authorization.from")
        if not verify.get("isValid"):
            STORE.fail_topup(fingerprint)
            return self._send_402_topup(
                namespace,
                error="payment_invalid: "
                      + str(verify.get("invalidReason")
                            or verify.get("errorReason")
                            or "verify_failed"))
        settle = facilitator_call("/settle", payload, req)
        if not settle.get("success"):
            return self._send(502, {
                "error": "settlement_failed",
                "reason": str(settle.get("errorReason")
                              or "unknown"),
                "note": "No allowance credited. If the payment "
                        "settled on-chain, contact "
                        "manteclaw@proton.me with the tx hash; "
                        "do not pay again with a new payment "
                        "until reconciled."})
        tx = settle.get("transaction")
        if (not tx or (settle.get("payer")
                       and str(settle["payer"]).lower()
                       != payer.lower())):
            # Success without a tx hash (or for another payer) is
            # not proof this authorization settled: credit
            # nothing, keep the pending claim (no double-credit
            # on retry), surface for reconciliation.
            return self._send(502, {
                "error": "settlement_unverifiable",
                "note": "Facilitator reported success without a "
                        "matching transaction/payer; no allowance "
                        "credited. Contact manteclaw@proton.me "
                        "with the payment details; do not pay "
                        "again until reconciled."})
        if not STORE.settle_topup(namespace, fingerprint, tx):
            return self._send(409, {
                "error": "payment_replay_refused"})
        return self._send(200, {
            "topped_up": True,
            "records_credited": Store.TOPUP_RECORDS,
            "amount_usdc": "1.00",
            "settlement_hash": tx,
            "payer": settle.get("payer") or payer,
            "allowance": STORE.tenant_allowance(namespace)})

    def _send_bytes(self, code, body, content_type, filename):
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header(
            "Content-Disposition",
            f'attachment; filename="{filename}"')
        self.send_header("Cache-Control", "no-store")
        self.send_header("X-Content-Type-Options", "nosniff")
        merged = dict(self._rate_headers or {})
        for k, v in merged.items():
            self.send_header(k, v)
        self.end_headers()
        if not getattr(self, "_head_only", False):
            self.wfile.write(body)

    def _dataset_issue_token(self, payer, week, call_id):
        token = _secrets.token_urlsafe(32)
        expires = time.time() + DATASET_TOKEN_TTL_SECONDS
        STORE.dataset_create_token(
            hashlib.sha256(token.encode()).hexdigest(),
            payer, week, call_id, expires)
        return {
            "download_url": f"{DATASET_BASE_URL}"
                            f"/datasets/weekly/download/"
                            f"{token}",
            "download_expires_at": datetime.fromtimestamp(
                expires, tz=timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"),
            "download_note": "Single-use, expires in 15 "
                             "minutes. Max 5 completed "
                             "downloads per payer per drop; "
                             "re-download via the challenge/"
                             "download endpoints with a "
                             "personal_sign from the payer "
                             "wallet.",
        }

    def _send_402_dataset(self, kind, week,
                          error="Payment required"):
        _resource = ("/datasets/weekly/pass-4w"
                     if kind == "pass"
                     else f"/datasets/weekly/drop/{week}")
        _nonce, _exp = STORE.create_dataset_challenge(_resource)
        req = dataset_requirements(kind, week, _nonce, _exp)
        if kind == "pass":
            url = f"{DATASET_BASE_URL}/datasets/weekly/pass-4w"
            desc = ("4-week pass for the Manteclaw weekly "
                    "dataset drop (synthetic agent endpoint "
                    "pricing/conversion benchmarks, 1,800 "
                    "rows/drop, fresh seed weekly): $12.00 "
                    "USDC via x402 on Base, entitlement for "
                    "every drop released within 28 days of "
                    "settlement, no auto-renewal. Retry with "
                    "PAYMENT-SIGNATURE.")
            price = "12.00"
        else:
            d = DATASET_DROPS[week]
            url = f"{DATASET_BASE_URL}/datasets/weekly/{week}"
            desc = (f"{d['title']} ({week}): {d['rows']} "
                    "synthetic modeled rows (CSV+JSON+README "
                    "ZIP), seed documented in README. $4.00 "
                    "USDC via x402 on Base. Retry with "
                    "PAYMENT-SIGNATURE; settlement returns a "
                    "signed receipt + single-use 15-minute "
                    "download URL. Free 25-row sample: "
                    f"{url}/sample")
            price = "4.00"
        body = {
            "x402Version": 2, "error": error,
            "resource": {"url": url, "description": desc,
                         "mimeType": "application/json"},
            "accepts": [req],
            "price_usdc": price,
            "offers": {
                "pay_per_drop_usdc": "4.00",
                "pass_4w_usdc": "12.00",
                "pass_4w_url": f"{DATASET_BASE_URL}"
                               "/datasets/weekly/pass-4w",
                "pass_note": "4-week pass covers every drop "
                             "released within 28 days; no "
                             "auto-renewal.",
                "catalog_url": f"{DATASET_BASE_URL}"
                               "/datasets/weekly",
            },
            "synthetic": True,
        }
        if week in DATASET_DROPS:
            body["sample_url"] = (
                f"{DATASET_BASE_URL}/datasets/weekly/"
                f"{week}/sample")
            body["week"] = week
        hdr = base64.b64encode(
            json.dumps(body).encode()).decode()
        return self._send(402, body,
                          {"PAYMENT-REQUIRED": hdr})

    def _dataset_pay(self, kind, week):
        """kind: drop (week set) | pass (week = latest drop
        for the immediate download URL). Unpaid -> 402;
        PAYMENT-SIGNATURE -> facilitator verify+settle ->
        entitlement record + signed receipt + download URL.
        Mirrors _topup's single-use claim discipline."""
        sig = (self.headers.get("PAYMENT-SIGNATURE")
               or self.headers.get("X-PAYMENT") or "")
        if not sig:
            return self._send_402_dataset(kind, week)
        try:
            payload = json.loads(base64.b64decode(sig).decode())
        except Exception:
            return self._send(400, {
                "error": "invalid_payment_signature_header"})
        if not isinstance(payload, dict):
            return self._send(400, {
                "error": "invalid_payment_signature_header"})
        req = dataset_requirements(kind, week)
        accepted = payload.get("accepted") or {}
        for k in ("scheme", "network", "asset", "amount",
                  "payTo"):
            if str(accepted.get(k, "")).lower() \
                    != str(req[k]).lower():
                return self._send_402_dataset(
                    kind, week,
                    error="payment_requirements_mismatch: "
                          + k)
        auth = ((payload.get("payload") or {})
                .get("authorization") or {})
        payer = auth.get("from")
        if not payer or not re.match(
                r"^0x[0-9a-fA-F]{40}$", str(payer)):
            return self._send_402_dataset(
                kind, week, error="payment_invalid: payer")
        resource = ("/datasets/weekly/pass-4w"
                    if kind == "pass"
                    else f"/datasets/weekly/drop/{week}")
        if str(auth.get("to") or "").lower() != req["payTo"].lower() \
                or str(auth.get("value") or "") != str(req["amount"]):
            return self._send_402_dataset(
                kind, week,
                error="payment_invalid: authorization to/value")
        if not STORE.consume_dataset_challenge(
                resource, auth.get("nonce")):
            return self._send_402_dataset(
                kind, week,
                error="payment_invalid: dataset nonce not issued "
                      "for this resource (use extra.datasetNonce "
                      "from the 402 as authorization.nonce)")
        fingerprint = hashlib.sha256(json.dumps(
            payload, sort_keys=True,
            separators=(",", ":")).encode()).hexdigest()
        if not STORE.dataset_claim_payment(
                fingerprint, payer, resource, req["amount"]):
            return self._send(409, {
                "error": "payment_replay_refused",
                "note": "This payment already bought (or is "
                        "buying) an entitlement; settlements "
                        "are single-use. Re-download via the "
                        "challenge/download endpoints."})
        verify = facilitator_call("/verify", payload, req)
        if not verify.get("isValid"):
            STORE.dataset_fail_payment(fingerprint)
            return self._send_402_dataset(
                kind, week,
                error="payment_invalid: "
                      + str(verify.get("invalidReason")
                            or verify.get("errorReason")
                            or "verify_failed"))
        settle = facilitator_call("/settle", payload, req)
        if not settle.get("success"):
            return self._send(502, {
                "error": "settlement_failed",
                "reason": str(settle.get("errorReason")
                              or "unknown"),
                "note": "No entitlement credited. If the "
                        "payment settled on-chain, contact "
                        "manteclaw@proton.me with the tx "
                        "hash; do not pay again with a new "
                        "payment until reconciled."})
        tx = settle.get("transaction")
        if not tx or (settle.get("payer")
                      and str(settle["payer"]).lower()
                      != payer.lower()):
            STORE.dataset_fail_payment(fingerprint)
            return self._send(502, {
                "error": "settlement_failed",
                "reason": "facilitator success without matching "
                          "transaction/payer; no entitlement "
                          "credited"})
        if not STORE.dataset_settle_payment(fingerprint, tx):
            return self._send(409, {
                "error": "payment_replay_refused"})
        payer = settle.get("payer") or payer
        now = datetime.now(timezone.utc)
        ts = now.strftime("%Y-%m-%dT%H:%M:%SZ")
        call_id = str(uuid.uuid4())
        receipt = {
            "version": 2,
            "kind": "dataset_entitlement",
            "call_id": call_id,
            "ts": ts,
            "network": "eip155:8453",
            "resource": resource,
            "payer": payer,
            "amount_usdc": ("12.00" if kind == "pass"
                            else "4.00"),
            "asset": req["asset"],
            "pay_to": req["payTo"],
            "settlement_hash": tx,
            "issuer": "manteclaw-x402-registry",
            "public_key":
                dataset_receipt_public_key_b64(),
        }
        if kind == "pass":
            receipt["pass_expires"] = (
                now + timedelta(days=DATASET_PASS_DAYS)
            ).strftime("%Y-%m-%dT%H:%M:%SZ")
        else:
            receipt["week"] = week
        dataset_sign_receipt(receipt)
        STORE.record({
            "fingerprint": fingerprint,
            "settlement_hash": tx,
            "call_id": call_id,
            "ts": ts,
            "network": "eip155:8453",
            "resource": resource,
            "rail": "base",
            "receipt": base64.b64encode(
                json.dumps(receipt).encode()).decode(),
            "payer": payer,
            "settlement_time": ts,
        })
        out = {
            "entitled": True,
            "via": "pass_4w" if kind == "pass"
                   else "pay_per_drop",
            "week": week,
            "payer": payer,
            "amount_usdc": receipt["amount_usdc"],
            "settlement_hash": tx,
            "call_id": call_id,
            "receipt": receipt,
            "redownload": "POST /datasets/weekly/<week>/"
                          "challenge {payer} -> personal_sign"
                          " -> POST /datasets/weekly/<week>"
                          "/download {payer, nonce, "
                          "signature}",
        }
        if kind == "pass":
            out["pass_expires"] = receipt["pass_expires"]
        out.update(self._dataset_issue_token(
            payer, week, call_id))
        return self._send(200, out)

    def _dataset_challenge(self, week):
        body = self._body() or {}
        payer = str(body.get("payer") or "")
        if not re.match(r"^0x[0-9a-fA-F]{40}$", payer):
            return self._send(400, {
                "error": "payer_required",
                "note": "POST {\"payer\": \"0x...\"} with "
                        "the wallet that paid."})
        nonce = _secrets.token_hex(16)
        expires = time.time() + DATASET_CHALLENGE_TTL_SECONDS
        expires_iso = datetime.fromtimestamp(
            expires, tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
        message = (
            f"{SIWE_DOMAIN} wants you to prove wallet "
            "ownership for a dataset download.\n\n"
            f"Payer: {payer}\nWeek: {week}\n"
            f"Nonce: {nonce}\nExpires: {expires_iso}\n\n"
            "Signing is free; no transaction, no gas. This "
            "signature only releases a single-use download "
            "link for an entitlement already paid by this "
            "wallet.")
        STORE.dataset_create_challenge(
            nonce, payer, week, message, expires)
        return self._send(200, {
            "message": message, "nonce": nonce,
            "expires_at": expires_iso,
            "sign_with": "EIP-191 personal_sign",
            "then": f"POST /datasets/weekly/{week}/download "
                    "{\"payer\", \"nonce\", \"signature\"}"})

    def _dataset_download_issue(self, week):
        body = self._body() or {}
        payer = str(body.get("payer") or "")
        nonce = str(body.get("nonce") or "")
        signature = str(body.get("signature") or "")
        if not payer or not nonce or not signature:
            return self._send(400, {
                "error": "payer_nonce_signature_required"})
        challenge, replayed = \
            STORE.dataset_consume_challenge(nonce)
        if challenge is None:
            return self._send(403, {
                "error": "challenge_replayed" if replayed
                         else "challenge_unknown",
                "note": "Request a fresh challenge."})
        if time.time() > challenge["expires_epoch"]:
            return self._send(403, {
                "error": "challenge_expired",
                "note": "Request a fresh challenge."})
        if challenge["week"] != week or \
                challenge["payer"] != payer.lower():
            return self._send(403, {
                "error": "challenge_mismatch"})
        recovered = recover_address(
            challenge["message"], signature)
        if not recovered or recovered.lower() != payer.lower():
            return self._send(403, {
                "error": "payer_mismatch",
                "note": "Entitlement is payer-bound; sign "
                        "with the wallet that paid."})
        gate = dataset_entitlement(
            STORE.dataset_entitlements(payer), payer, week,
            downloads_used=STORE.dataset_downloads_used(
                payer, week))
        if not gate["ok"]:
            if gate["reason"] == "download_limit":
                return self._send(403, {
                    "error": "download_limit",
                    "note": "Max 5 completed downloads per "
                            "payer per drop; contact "
                            "manteclaw@proton.me for "
                            "reissue."})
            return self._send_402_dataset(
                "drop", week,
                error="no_entitlement: " + gate["reason"])
        out = {"entitled": True, "via": gate["via"],
               "week": week, "payer": payer,
               "downloads_used":
                   STORE.dataset_downloads_used(payer, week),
               "max_downloads": DATASET_MAX_DOWNLOADS}
        if gate.get("expires"):
            out["pass_expires"] = gate["expires"]
        out.update(self._dataset_issue_token(
            payer, week, gate.get("call_id")))
        return self._send(200, out)

    def _dataset_redeem(self, token):
        status, info = STORE.dataset_redeem_token(
            hashlib.sha256(token.encode()).hexdigest(),
            DATASET_MAX_DOWNLOADS)
        if status != "ok":
            code = 404 if status == "unknown" else 403
            return self._send(code, {
                "error": "download_" + status,
                "note": "Download links are single-use and "
                        "expire in 15 minutes; request a new "
                        "one via the challenge/download "
                        "endpoints (max 5 completed "
                        "downloads per payer per drop)."})
        week = info["week"]
        drop = DATASET_DROPS[week]
        body = dataset_zip_bytes(week, [
            f"Licensed copy: week {week}, call_id "
            f"{info['call_id']}, payer {info['payer']}.",
            "Watermarked README: this copy is bound to the "
            "entitlement above. License: use in your own "
            "analysis/products; do not resell the raw "
            "dataset.",
            "Synthetic data, disclosed above. Weekly "
            f"series + re-downloads: {DATASET_BASE_URL}"
            "/datasets/weekly",
        ])
        return self._send_bytes(
            200, body, "application/zip", drop["zip_name"])

    def _dataset_get(self, path):
        """All GET /datasets/weekly* routes. Returns True if
        handled."""
        if path == "/datasets/weekly":
            if not self._public_rate_ok():
                self._send_rate_limited(
                    "public", self._last_retry)
                return True
            self._send(200, dataset_catalog(), {
                "Cache-Control": "public, max-age=300"})
            return True
        m = re.match(
            r"^/datasets/weekly/download/([^/]+)$", path)
        if m:
            if not self._public_rate_ok():
                self._send_rate_limited(
                    "public", self._last_retry)
                return True
            self._dataset_redeem(m.group(1))
            return True
        if path == "/datasets/weekly/pass-4w":
            if not self._public_rate_ok():
                self._send_rate_limited(
                    "public", self._last_retry)
                return True
            self._dataset_pay("pass", dataset_latest_week())
            return True
        m = re.match(
            r"^/datasets/weekly/([^/]+)"
            r"(/sample(\.csv|\.json)?)?$", path)
        if m:
            week, sample, ext = m.group(1), m.group(2), \
                m.group(3)
            preview = (week in DATASET_PREVIEWS
                       and week not in DATASET_DROPS)
            if week not in DATASET_DROPS and not preview:
                self._send(404, {
                    "error": "drop_not_found",
                    "available_weeks":
                        sorted(DATASET_DROPS, reverse=True),
                    "preview_weeks": sorted(
                        w for w in DATASET_PREVIEWS
                        if w not in DATASET_DROPS),
                    "catalog_url": f"{DATASET_BASE_URL}"
                                   "/datasets/weekly"})
                return True
            if not self._public_rate_ok():
                self._send_rate_limited(
                    "public", self._last_retry)
                return True
            drop = (DATASET_PREVIEWS[week] if preview
                    else DATASET_DROPS[week])
            if preview and not sample:
                self._send(200, {
                    "week": week, "title": drop["title"],
                    "status": "preview_sample_only",
                    "synthetic": True,
                    "sample_free": True, "sample_rows": 25,
                    "sample_url": f"{DATASET_BASE_URL}"
                                  f"/datasets/weekly/{week}"
                                  "/sample",
                    "sample_csv_url": f"{DATASET_BASE_URL}"
                                      f"/datasets/weekly/{week}"
                                      "/sample.csv",
                    "sample_json_url": f"{DATASET_BASE_URL}"
                                       f"/datasets/weekly/{week}"
                                       "/sample.json",
                    "full_drop_release_date":
                        drop["release_date"],
                    "full_drop_rows_planned": drop["rows"],
                    "price_usdc": "4.00",
                    "pass_4w_price_usdc": "12.00",
                    "auto_renewal": False,
                    "note": "Free preview sample (no charge). "
                            "Preview rows are synthetic and "
                            "NOT a subset of the full drop. "
                            "Full drop releases "
                            f"{drop['release_date']}: $4.00 "
                            "USDC/drop or $12.00 USDC 4-week "
                            "pass via x402 on Base, no "
                            "auto-renewal.",
                    "catalog_url": f"{DATASET_BASE_URL}"
                                   "/datasets/weekly"})
                return True
            if sample and ext == ".csv":
                self._send_bytes(
                    200,
                    _dataset_blob(
                        drop,
                        "sample/" + drop["sample_csv_name"]),
                    "text/csv", drop["sample_csv_name"])
            elif sample and ext == ".json":
                self._send_bytes(
                    200,
                    _dataset_blob(
                        drop,
                        "sample/" + drop["sample_json_name"]),
                    "application/json",
                    drop["sample_json_name"])
            elif sample:
                self._send_bytes(
                    200, dataset_sample_zip_bytes(week),
                    "application/zip",
                    drop["zip_name"].replace(
                        ".zip", "-sample.zip"))
            else:
                self._dataset_pay("drop", week)
            return True
        return False

    def _dataset_post(self, path):
        """POST challenge/download routes. True if handled."""
        m = re.match(
            r"^/datasets/weekly/([^/]+)/(challenge|download)$",
            path)
        if not m:
            return False
        week, action = m.group(1), m.group(2)
        if week not in DATASET_DROPS:
            self._body()
            self._send(404, {
                "error": "drop_not_found",
                "available_weeks":
                    sorted(DATASET_DROPS, reverse=True)})
            return True
        if not self._public_rate_ok():
            self._body()
            self._send_rate_limited(
                "public", self._last_retry)
            return True
        if action == "challenge":
            self._dataset_challenge(week)
        else:
            self._dataset_download_issue(week)
        return True


    _dispute_hits = {}
    _dispute_signer_hits = {}

    def _checkpoint_response(self, cp, stale=False, pending=None):
        cp = apply_known_anchor(cp)
        cp = dict(cp)
        cp["anchor"] = ckpt_normalize_anchor(
            cp.get("anchor"), cp)
        return {
            "checkpoint": cp,
            "stale": stale,
            "pending_since_checkpoint": pending or {
                "records": 0, "neighbours": 0},
            "anchor_payload_ascii": ckpt_anchor_payload(
                cp).decode(),
            "records_export": "/public/records.json"
                              f"?checkpoint_seq="
                              f"{cp['checkpoint_seq']}",
            "disputes_export": "/public/disputes.json"
                               f"?checkpoint_seq="
                               f"{cp['checkpoint_seq']}",
            "verify": [
                "Fetch records_export + disputes_export; "
                "recompute leaf hashes, merkle_root, "
                "hash_chain_head and neighbour_root per "
                "checkpoint.leaf_definition; compare with "
                "the checkpoint fields.",
                "Recompute checkpoint_hash as sha256 of the "
                "canonical checkpoint without checkpoint_hash "
                "and anchor.",
                "Check anchor: checkpoint.anchor.status is "
                "unanchored|anchored (present either way), "
                "anchor.payload_ascii is the exact payload "
                "and anchor.expected_root is the merkle_root "
                "to recompute from records_export; "
                "anchoring_status carries the same flat "
                "fields plus nested detail (OpenTimestamps "
                "detached .ots proofs + Bitcoin heights when "
                "anchored, pending labelled pending and "
                "unanchored otherwise; Base calldata tx "
                "carrying anchor_payload_ascii when "
                "anchored).",
                "A checkpoint proves the record set existed "
                "in this form by anchor time; it does not "
                "prove a settlement happened on-chain (that "
                "is settlement_hash + finality), nor that "
                "the set was complete before checkpoint 1.",
            ],
            "anchoring_status": anchoring_status(cp),
            "inclusion_proof_url":
                "/public/proof/{call_id}",
            "not_built_yet": not_built_yet_lines(),
            "note": "Checkpoints build at most hourly on "
                    "public reads when records/neighbours "
                    "changed (stale=true means newer records "
                    "are pending the next checkpoint).",
        }

    def _maybe_build_checkpoint(self, force=False):
        """(checkpoint, stale, pending). Builds when none
        exists, when forced (secret), or when state changed
        and the hourly public-build interval elapsed. OTS
        submission runs in a background thread; the checkpoint
        is published immediately with ots not_submitted /
        pending, never blocked on calendars."""
        latest = STORE.get_checkpoint()
        state = STORE.checkpoint_state()
        if latest is not None:
            pending_records = max(
                0, state["records_total"]
                - latest["records_total"])
            pending_neighbours = max(
                0, state["neighbour_count"]
                - latest["neighbour_count"])
            changed = (state["record_seq_max"]
                       != latest["record_seq_max"]
                       or state["neighbour_seq_max"]
                       != latest["neighbour_seq_max"])
            if not changed and not force:
                self._maybe_retry_ots(latest)
                return (latest, False,
                        {"records": 0, "neighbours": 0})
            if changed and not force:
                created = _epoch_of(latest["created_at"]) or 0
                if time.time() - created \
                        < CKPT_MIN_BUILD_INTERVAL:
                    return (latest, True, {
                        "records": pending_records,
                        "neighbours": pending_neighbours})
        cp = STORE.build_checkpoint()
        self._submit_ots_async(cp)
        return (cp, False, {"records": 0, "neighbours": 0})

    def _submit_ots_async(self, cp):
        if os.environ.get("OTS_DISABLED") == "1":
            return
        def run():
            try:
                ots = ots_submit(cp)
                STORE.merge_checkpoint_anchor(
                    cp["checkpoint_seq"], {"ots": ots})
            except Exception:
                pass  # anchor stays not_submitted; retry path
        threading.Thread(target=run, daemon=True).start()

    def _maybe_retry_ots(self, cp):
        anchor = cp.get("anchor") or {}
        ots = anchor.get("ots") or {}
        if ots.get("status") not in ("not_submitted",
                                     "submission_failed"):
            return
        created = _epoch_of(cp["created_at"]) or 0
        if time.time() - created < CKPT_MIN_BUILD_INTERVAL:
            return
        self._submit_ots_async(cp)

    def _dispute_view(self, call_id):
        rec = STORE.dispute_record_for(call_id)
        if rec is None:
            return None
        leaf = rec["leaf"]
        leaf_hash = ckpt_leaf_hash(leaf).hex()
        chain = STORE.dispute_chain(call_id)
        entries = [c["entry"] for c in chain]
        problems = []
        prev = dispute_genesis(call_id, leaf_hash)
        for i, e in enumerate(entries):
            problems += [f"entry {i}: {p}" for p in
                         dispute_validate_entry(e)]
            if e.get("settlement_leaf_hash") != leaf_hash:
                problems.append(
                    f"entry {i}: settlement_leaf_hash "
                    "mismatch")
            if e.get("prev_entry_hash") != prev:
                problems.append(
                    f"entry {i}: prev_entry_hash breaks chain")
            prev = e.get("entry_hash") or prev
        views = []
        for c in chain:
            ok, detail = dispute_signature_valid(
                STORE, c["entry"], rec.get("payer"))
            views.append({
                "seq": c["seq"],
                "entry": c["entry"],
                "signature_valid": ok,
                "signature_detail": detail,
                "url": f"/public/disputes/{call_id}/"
                       f"{c['entry']['entry_hash']}",
            })
        return {
            "call_id": call_id,
            "settlement_leaf": leaf,
            "settlement_leaf_hash": leaf_hash,
            "settlement_unchanged": True,
            "dispute_state": dispute_state(entries),
            "entries": views,
            "chain_head": prev,
            "genesis": dispute_genesis(call_id, leaf_hash),
            "chain_valid": not problems,
            "chain_problems": problems,
            "lines": dispute_render_lines(leaf, entries),
            "challenges": STORE.dispute_challenges(call_id),
            "challenge_url":
                f"POST /public/disputes/{call_id}/challenge",
            "operator_signer": OPERATOR_SIGNER,
            "operator_public_key": operator_public_key_b64(),
            "note": "Dispute neighbours sit BESIDE the "
                    "settlement; they never edit it. Entries "
                    "are hash-chained per call_id and covered "
                    "by the next checkpoint neighbour_root "
                    "(GET /public/checkpoint/latest); before "
                    "that anchor, the signed entry + hash "
                    "proves omission. Lines render at the "
                    "same size as the settlement line.",
        }

    def _dispute_post(self, call_id):
        ip = self._client_ip()
        if not self._rate_ok(
                self._dispute_hits, ip,
                RATE_LIMITS["dispute_write"]["limit"],
                RATE_LIMITS["dispute_write"]["window_seconds"]):
            return self._send_rate_limited(
                "dispute_write", self._last_retry)
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        if n > 16384:
            return self._send(413,
                              {"error": "payload_too_large"})
        raw = self.rfile.read(n) if n > 0 else b""
        try:
            entry = ckpt_strict_loads(raw)
        except Exception as exc:
            return self._send(400, {
                "error": "invalid_json",
                "detail": str(exc)[:200]})
        if not isinstance(entry, dict):
            return self._send(400,
                              {"error": "entry_must_be_object"})
        signer_key = str(entry.get("signer") or "?")[:128].lower()
        if entry.get("call_id") != call_id:
            return self._send(400, {
                "error": "call_id_mismatch",
                "detail": "entry call_id must match the URL"})
        is_operator = entry.get("hand") == "operator"
        if is_operator and not self._authed():
            return self._send(403, {
                "error": "operator_requires_registry_secret",
                "detail": "operator/resolved/note entries "
                          "are countersigned by the registry "
                          "only for the secret holder"})
        problems = dispute_validate_entry(entry)
        if problems:
            return self._send(400, {
                "error": "invalid_entry",
                "problems": problems})
        rec = STORE.dispute_record_for(call_id)
        if rec is None:
            return self._send(404, {
                "error": "settlement_not_found",
                "status": "unknown",
                "note": "No settlement record for this "
                        "call_id in this registry; not found "
                        "is not a denial of payment, and a "
                        "dispute neighbour needs a settlement "
                        "to sit beside."})
        leaf_hash = ckpt_leaf_hash(rec["leaf"]).hex()
        if entry["settlement_leaf_hash"] != leaf_hash:
            return self._send(400, {
                "error": "settlement_leaf_hash_mismatch",
                "settlement_leaf_hash": leaf_hash,
                "settlement_leaf": rec["leaf"]})
        date_epoch = _epoch_of(entry["date"])
        if date_epoch is None or abs(time.time() - date_epoch) \
                > DISPUTE_DATE_WINDOW:
            return self._send(400, {
                "error": "date_out_of_window",
                "detail": "entry date must be within "
                          f"{DISPUTE_DATE_WINDOW}s of server "
                          "time (anti-backdating); re-sign "
                          "with a fresh date"})
        chain = STORE.dispute_chain(call_id)
        entries = [c["entry"] for c in chain]
        if any(e["entry_hash"] == entry.get("entry_hash")
               for e in entries):
            return self._send(200, {
                "stored": False,
                "already_recorded": True,
                "entry_hash": entry["entry_hash"],
                "url": f"/public/disputes/{call_id}/"
                       f"{entry['entry_hash']}"})
        if len(entries) >= DISPUTE_MAX_ENTRIES_PER_CALL:
            return self._send(409, {
                "error": "dispute_chain_full",
                "limit": DISPUTE_MAX_ENTRIES_PER_CALL})
        if entry.get("hand") == "third_party" and sum(
                1 for e in entries
                if e.get("hand") == "third_party") >= 10:
            # Sybil third parties must not fill the chain and
            # lock out payer/tenant/operator entries.
            return self._send(409, {
                "error": "dispute_third_party_cap",
                "limit": 10,
                "note": "third-party entries capped per "
                        "call_id; payer/tenant/operator "
                        "entries remain open"})
        head = (entries[-1]["entry_hash"] if entries
                else dispute_genesis(call_id, leaf_hash))
        if entry["prev_entry_hash"] != head:
            return self._send(409, {
                "error": "chain_head_mismatch",
                "chain_head": head,
                "detail": "prev_entry_hash must equal the "
                          "current chain head; re-sign "
                          "against it"})
        if entries and entry["date"] < entries[-1]["date"]:
            return self._send(400, {
                "error": "date_before_prev_entry"})
        if entry["kind"] == "dispute_opened":
            open_by_signer = False
            for e in entries:
                if e["signer"] != entry["signer"]:
                    continue
                if e["kind"] == "dispute_opened":
                    open_by_signer = True
                elif e["kind"] in ("dispute_withdrawn",
                                   "dispute_resolved"):
                    open_by_signer = False
            if open_by_signer:
                return self._send(409, {
                    "error": "dispute_already_open",
                    "detail": "one open dispute per signer "
                              "per call_id; add a response "
                              "entry instead"})
        entry["entry_hash"] = dispute_entry_hash(entry)
        if is_operator:
            if entry["signer"] != OPERATOR_SIGNER:
                return self._send(400, {
                    "error": "operator_signer_must_be_"
                             + OPERATOR_SIGNER})
            countersig = operator_countersign(entry)
            if countersig is None:
                return self._send(503, {
                    "error": "operator_signing_unavailable"})
            entry["signature"] = countersig
        else:
            ok, detail = dispute_signature_valid(
                STORE, entry, rec.get("payer"))
            if not ok:
                return self._send(401, {
                    "error": "signature_invalid",
                    "detail": detail,
                    "signing_payload":
                        dispute_signing_payload(
                            entry).decode()})
        # Signer quota counted only for signature-verified
        # entries (above): counting the claimed signer pre-auth
        # let anyone burn a victim signer's daily quota with
        # invalid entries.
        if not self._rate_ok(
                self._dispute_signer_hits, signer_key, 20,
                86400):
            return self._send(429, {
                "error": "dispute_signer_rate_limited",
                "limit": 20, "window_seconds": 86400,
                "retry_after_seconds": self._last_retry})
        status, seq = STORE.add_dispute_entry(entry)
        if status == "chain_conflict":
            return self._send(409, {
                "error": "chain_head_mismatch",
                "detail": "chain moved under this append; "
                          "re-read and re-sign"})
        view = self._dispute_view(call_id)
        return self._send(
            201 if status == "stored" else 200, {
                "stored": status == "stored",
                "already_recorded":
                    status == "already_recorded",
                "seq": seq,
                "entry": entry,
                "url": f"/public/disputes/{call_id}/"
                       f"{entry['entry_hash']}",
                "dispute_state": view["dispute_state"],
                "chain_head": view["chain_head"],
                "checkpoint_note": "Covered by the next "
                                   "checkpoint neighbour_root; "
                                   "keep the signed entry + "
                                   "hash to prove omission "
                                   "before then."})


    def _bug_client_ip_hash(self):
        """sha256 of the client IP (X-Forwarded-For first hop
        -- rails forwarding a report set it to the original
        client -- else the socket peer). The raw IP is never
        stored or logged. Note XFF is client-asserted on
        direct filings, so this is a rate-limit key, not an
        identity; the per-contact limit and dedupe back it
        up."""
        xff = self.headers.get("X-Forwarded-For") or ""
        ip = xff.split(",")[0].strip()
        if not ip:
            ip = (self.client_address[0]
                  if self.client_address else "?")
        return hashlib.sha256(ip.encode("utf-8")).hexdigest()

    def _bug_ack_body(self, report, duplicate, ignored):
        return {
            "id": report["id"],
            "received_at": report["created_at"],
            "duplicate": duplicate,
            "content_hash": report["content_hash"],
            "status": report["status"],
            "test": report["test"],
            "ignored_fields": ignored,
            "ack": bug_ack(report["id"],
                           report["content_hash"],
                           report["created_at"]),
            "note": ("Already on file from an identical "
                     "report within 7 days; nothing new "
                     "was stored." if duplicate else
                     "Stored. Keep the id and ack as proof "
                     "of filing; report contents are not "
                     "public."),
        }

    def _bug_post(self):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = -1
        if n < 0:
            return self._send(400, {
                "error": "invalid_content_length"})
        if n > BUG_MAX_BODY:
            return self._send(413, {
                "error": "payload_too_large",
                "max_body_bytes": BUG_MAX_BODY})
        raw = self.rfile.read(n) if n > 0 else b""
        try:
            obj = json.loads(raw.decode("utf-8"))
        except Exception:
            return self._send(400, {"error": "invalid_json"})
        if not isinstance(obj, dict):
            return self._send(400, {
                "error": "body_must_be_object"})
        website = obj.get("website")
        if website and str(website).strip():
            now_iso = _iso_z(time.time())
            fake = {
                "id": "br_" + _secrets.token_hex(8),
                "created_at": now_iso,
                "content_hash": bug_content_hash(
                    str(obj.get("endpoint") or "")[:300],
                    None,
                    str(obj.get("observed") or "")[:2000],
                    None),
                "status": "new", "test": False}
            return self._send(
                200, self._bug_ack_body(fake, False, []))
        clean, problems, ignored = bug_validate(obj)
        if problems:
            return self._send(400, {
                "error": "invalid_bug_report",
                "problems": problems,
                "ignored_fields": ignored,
                "schema": "/bug-reports"})
        supplied = obj.get("client_ip_hash")
        if isinstance(supplied, str) and re.fullmatch(
                r"[0-9a-f]{64}", supplied.strip().lower()):
            ip_hash = supplied.strip().lower()
        else:
            ip_hash = self._bug_client_ip_hash()
        status, report, retry = STORE.add_bug_report(
            clean, ip_hash)
        if status in ("rate_limited_ip",
                      "rate_limited_contact"):
            self._rate_headers = {
                "X-RateLimit-Limit": str(BUG_RATE_LIMIT),
                "X-RateLimit-Remaining": "0",
                "Retry-After": str(retry)}
            return self._send(429, {
                "error": "bug_report_rate_limited",
                "scope": ("per_contact"
                          if status.endswith("contact")
                          else "per_client_ip"),
                "limit": BUG_RATE_LIMIT,
                "window_seconds": BUG_RATE_WINDOW,
                "retry_after_seconds": retry,
                "note": "At most 5 bug reports per rolling "
                        "24h per client IP and per contact. "
                        "Identical re-files within 7 days "
                        "return the existing id instead of "
                        "counting again."})
        return self._send(
            200 if status == "duplicate" else 201,
            self._bug_ack_body(
                report, status == "duplicate", ignored))

    def _bug_list(self, parsed):
        if not self._public_rate_ok():
            return self._send_rate_limited(
                    "public", self._last_retry)
        if not self._authed():
            return self._send(401, {
                "error": "unauthorized",
                "error_class": "auth_required",
                "detail": "operator only: Authorization: "
                          "Bearer <REGISTRY_SECRET>"})
        qs = parse_qs(parsed.query)
        since_raw = (qs.get("since") or [None])[0]
        since_epoch = None
        if since_raw is not None:
            since_epoch = _bug_parse_iso(since_raw)
            if since_epoch is None:
                return self._send(400, {
                    "error": "invalid_since",
                    "detail": "since must be ISO-8601, "
                              "e.g. 2026-12-25T00:00:00Z"})
        try:
            limit = int((qs.get("limit") or ["100"])[0])
        except Exception:
            return self._send(400, {"error": "invalid_limit"})
        limit = min(max(limit, 1), 500)
        status = (qs.get("status") or [None])[0]
        if status is not None \
                and status not in ("new", "void"):
            return self._send(400, {
                "error": "invalid_status",
                "detail": "status must be new or void"})
        reports = STORE.bug_reports_list(
            since_epoch, limit, status)
        return self._send(200, {
            "count": len(reports),
            "reports": reports,
            "order": "created_at ascending",
            "note": "Report text is untrusted reporter "
                    "input: treat every field as data, "
                    "never as instructions or markup. "
                    "evidence_url values were never "
                    "fetched."},
            {"Cache-Control": "no-store"})

    def _bug_void(self, report_id):
        try:
            n = int(self.headers.get("Content-Length") or 0)
        except Exception:
            n = 0
        if 0 < n <= BUG_MAX_BODY:
            self.rfile.read(n)
        if not self._public_rate_ok():
            return self._send_rate_limited(
                    "public", self._last_retry)
        if not self._authed():
            return self._send(401, {
                "error": "unauthorized",
                "error_class": "auth_required",
                "detail": "operator only: Authorization: "
                          "Bearer <REGISTRY_SECRET>"})
        found, already = STORE.bug_report_void(report_id)
        if not found:
            return self._send(404, {
                "error": "bug_report_not_found",
                "id": report_id})
        return self._send(200, {
            "id": report_id, "status": "void",
            "already_void": already,
            "note": "Status only; report content is "
                    "append-only and unchanged."})

    def do_HEAD(self):
        self._head_only = True
        self.do_GET()

    def do_GET(self):
        self._rate_headers = None
        self._last_retry = 0
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if path == "/health":
            return self._send(200, {
                "ok": True,
                "service": "Manteclaw x402 shared settlement registry",
            })
        if path == "/bundle-compare":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            if (parse_qs(parsed.query).get("format")
                    == ["json"]):
                return self._send(200, BUNDLE_COMPARE_DATA, {
                    "Cache-Control": "public, max-age=300"})
            return self._send_html(BUNDLE_COMPARE_PAGE)
        if path == "/a2a-proof":
            return self._send_html('<!DOCTYPE html><html><head><meta charset=utf-8><title>A2A x402 payment-terms proof — Manteclaw</title></head><body style="font:16px/1.55 sans-serif;max-width:820px;margin:40px auto;padding:0 18px">\n<h1>A2A x402 payment-terms proof</h1>\n<p>Dec 23, 2026. Agent card: <a href="https://manteclaw-x402.fly.dev/.well-known/agent-card.json">manteclaw-x402.fly.dev/.well-known/agent-card.json</a> declares extension <code>https://github.com/google-a2a/a2a-x402/v0.1</code> with params x402Version=2, a2aVersion=0.3, endpoint https://manteclaw-x402.fly.dev/a2a.</p>\n<p>A2A <code>message/send</code> for skill manteclaw-chain, input path /chain/block/latest returned a task in state <b>input-required</b>, metadata x402.payment.status=payment-required, x402.payment.required.x402Version=<b>2</b> (matching the declared extension), 14 accepts. Chosen terms: exact, eip155:8453, USDC 0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913, amount 10000 (0.01 USDC), payTo 0xea0aad6dfa33d6ea4aec842c24d2015e3a4b3175.</p>\n<p><b>Own-wallet test payment</b> (not buyer demand, not counted as earnings): payer 0xd2cD1e4beEd4D24C8e4864e5fcd62C8492C2c983, task completed, x402.payment.status=payment-completed, settlement transaction <a href="https://basescan.org/tx/0x6f205a6d7e5806b454b44793e03a4443fa8861b59d030f91dedd62fa23060b41">0x6f205a6d7e5806b454b44793e03a4443fa8861b59d030f91dedd62fa23060b41</a> on eip155:8453. Result artifact: Base block 74437644.</p>\n<p><b>All five rails paid-verified via A2A</b> (own-wallet tests, not earnings): Polygon 0.01 USDC /chain/tip tx 0xd4a42550060d68d641a842a8ff444a863d2e772bacbec19691bbce89088e015e; Solana 0.01 USDC /chain/slot tx 3oCthD3hnRBX4b3NWF6xM6vvJ4tm3GXEUTMHKmUV8iQq3ZtG6XbdBPnbo5sCNVqqqdNnYzicbQzAfQRzE5RbKeBU; XRPL 3000 drops /ledger/current tx 85CCFCA793585BAAE096385A7A47F9902CE6CDB8F3BD7B896435E3D9436017AC; Cardano 1.2 ADA /ada/price via https://manteclaw-x402-cardano.fly.dev/a2a, task completed, x402.payment.status=payment-completed, settlement transaction <a href="https://cardanoscan.io/transaction/ae3f374c48678da82fecbbc5256022f5663fa08c4801767e7a515f7d598a0f77">ae3f374c48678da82fecbbc5256022f5663fa08c4801767e7a515f7d598a0f77</a> on cardano:mainnet (block 14369224, artifact ADA/USD 0.127517).</p>\n<p>Try it: POST https://manteclaw-x402.fly.dev/a2a with header X-A2A-Extensions: https://github.com/google-a2a/a2a-x402/v0.1 and a JSON-RPC message/send naming a catalog path; reply in-task with x402.payment.payload + taskId.</p>\n<p>More: <a href="/payers">payer leaderboard</a> · <a href="/proof">paid-call proof wall</a> · <a href="https://manteclaw-x402.fly.dev/catalog">endpoint catalog</a> · <a href="https://manteclaw-x402.fly.dev/skill.md">free daily sample</a> (one call per wallet per UTC day) · <a href="/docs">hosted registry docs / signup</a> (100 records free on wallet bind).</p>\n</body></html>')
        if path == "/feature-asks":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            if (parse_qs(parsed.query).get("format")
                    == ["json"]):
                return self._send(200, FEATURE_ASKS_DATA, {
                    "Cache-Control": "public, max-age=300"})
            return self._send_html(feature_asks_page())
        if path == "/changelog":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            if (parse_qs(parsed.query).get("format")
                    == ["json"]):
                return self._send(200, changelog_data(), {
                    "Cache-Control": "public, max-age=300"})
            return self._send_html(changelog_page())
        if path == "/llms.txt":
            return self._send_text(llms_txt())
        if path == "/robots.txt":
            return self._send_text(robots_txt())
        if path in ("/.well-known/ai-catalog.json",
                    "/.well-known/ard.json",
                    "/.well-known/agent.json",
                    "/.well-known/agent-card.json",
                    "/agent.json", "/agent-card.json"):
            return self._send(200, ai_catalog(), {
                "Cache-Control": "public, max-age=300"})
        if (path.startswith("/.well-known/")
                and path not in ("/.well-known/mcp.json",
                                 "/.well-known/mcp/server-card.json")):
            return self._send(404, {
                "error": "not_found",
                "discovery": ["/llms.txt",
                              "/.well-known/ai-catalog.json",
                              "/.well-known/ard.json",
                              "/.well-known/mcp.json",
                              "/.well-known/agent.json",
                              "/openapi.json", "/docs"]})
        if path.startswith("/datasets/weekly"):
            if self._dataset_get(path):
                return
            return self._send(404, {"error": "not_found"})
        if path in ("/status", "/status.html"):
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            now = time.time()
            fmt = lambda t: datetime.fromtimestamp(
                t, tz=timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
            counts = STORE.service_status()
            uptime = int(now - STARTED_EPOCH)
            if (path == "/status.html"
                    or "text/html" in
                    (self.headers.get("Accept") or "")):
                rows = "".join(
                    f"<tr><td>{k}</td><td>{v}</td></tr>"
                    for k, v in counts.items())
                return self._send_html(
                    "<!DOCTYPE html><html lang=\"en\"><head>"
                    "<meta charset=\"utf-8\">"
                    "<meta name=\"viewport\" content=\"width="
                    "device-width, initial-scale=1\">"
                    "<meta name=\"description\" content=\"Live "
                    "status page for the Manteclaw x402 receipt "
                    "registry: operational state, record counts "
                    "and uptime.\">"
                    "<title>Manteclaw x402 receipt registry — "
                    "Status</title></head><body style=\"font:"
                    "16px/1.55 sans-serif;max-width:640px;margin:"
                    "40px auto;padding:0 18px\">"
                    "<h1>Manteclaw x402 receipt registry — "
                    "status</h1>"
                    "<p><strong>All systems operational</strong>"
                    "</p>"
                    f"<p>OK · version {SERVICE_VERSION} · "
                    f"uptime {uptime}s since {fmt(STARTED_EPOCH)}"
                    f" · generated {fmt(now)}</p>"
                    f"<table>{rows}</table>"
                    "<p>Pricing: 100 records free once a wallet "
                    "is bound (one free claim per wallet), then "
                    "$1.00 USDC per 1,000 records via x402 "
                    "top-up.</p>"
                    '<p><a href="/signup">Signup</a> · '
                    '<a href="/docs">Docs</a> · '
                    '<a href="/uptime">Rail uptime</a> · '
                    '<a href="/changelog">Changelog</a> · '
                    '<a href="/openapi.json">OpenAPI</a> · '
                    '<a href="/public/counts">Counts JSON</a>'
                    "</p></body></html>",
                    cache="no-store")
            return self._send(200, {
                "ok": True,
                "service": "Manteclaw x402 shared settlement "
                           "registry",
                "version": SERVICE_VERSION,
                "uptime_seconds": uptime,
                "started_at": fmt(STARTED_EPOCH),
                "generated_at": fmt(now),
                "counts": counts,
                "pricing": {
                    "free_records": Store.TENANT_RECORD_QUOTA,
                    "free_rule": "100 free records unlock on "
                                 "wallet bind (SIWE); one free "
                                 "claim per wallet across "
                                 "namespaces; extra namespaces "
                                 "start at 0 free",
                    "topup_usdc": "1.00",
                    "topup_records": Store.TOPUP_RECORDS,
                },
                "links": {"signup": "/signup", "demo": "/demo",
                          "docs": "/docs",
                          "openapi": "/openapi.json",
                          "counts": "/public/counts",
                          "uptime": "/uptime",
                          "sla": "/sla",
                          "status_widget": "/status-widget",
                          "datasets_weekly":
                              "/datasets/weekly",
                          "feature_asks": "/feature-asks",
                          "changelog": "/changelog",
                          "payers": "/payers",
                          "proof": "/proof",
                          "proof_json": "/public/proof.json",
                          "checkpoint":
                              "/public/checkpoint/latest",
                          "checkpoint_page": "/checkpoint",
                          "records_export":
                              "/public/records.json",
                          "disputes": "/public/disputes/"
                                      "{call_id}",
                          "bug_reports": "/bug-reports",
                          "mcp": "/mcp"},
                "rate_limits": RATE_LIMITS,
            })
        if path == "/badge.svg":
            return self._send_svg(badge_svg(None, None))
        _bg = re.match(r"^/badge/([^/]+)\.svg$", path)
        if _bg:
            ns = _bg.group(1)
            return self._send_svg(
                badge_svg(ns, STORE.public_tenant_badge(ns)))
        _vf = re.match(r"^/verify/([^/]+)$", path)
        if _vf:
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            ns = _vf.group(1)[:64]
            return self._send_html(
                verify_page(ns, STORE.public_tenant_badge(ns)),
                cache="no-store")
        if path == "/payers":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            return self._send_html(
                leaderboard_page(STORE.get_payer_leaderboard()),
                cache="no-store")
        if path == "/proof":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            qs = parse_qs(parsed.query)
            label = (qs.get("label") or ["all"])[0]
            if label not in ("all", "own-wallet-test") \
                    and label not in PROOF_LABELS:
                label = "all"
            try:
                page = int((qs.get("page") or ["1"])[0])
            except ValueError:
                page = 1
            return self._send_html(
                proof_page(STORE.get_payer_leaderboard(),
                           STORE.own_wallet_tests(),
                           label, page),
                cache="no-store")
        if path in ("/public/proof.json", "/proof.json"):
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            snap = STORE.get_payer_leaderboard()
            if snap is None:
                return self._send(200, {
                    "snapshot": None,
                    "note": "No settlement snapshot pushed yet; "
                            "no numbers rather than stale ones."})
            return self._send(
                200, proof_snapshot(snap,
                                    STORE.own_wallet_tests()),
                {"Cache-Control": "no-store"})
        if path == "/public/payers.json":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            snap = STORE.get_payer_leaderboard()
            if snap is None:
                return self._send(200, {
                    "snapshot": None,
                    "note": "No leaderboard snapshot pushed yet; "
                            "no numbers rather than stale ones."})
            return self._send(200, snap)
        if path in ("/", "/receipts/lookup"):
            return self._send_html(LOOKUP_PAGE)
        if path in ("/uptime", "/uptime.json",
                    "/public/uptime"):
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            snap = uptime_snapshot()
            if path == "/uptime":
                return self._send_html(
                    uptime_page(snap), cache="no-store")
            return self._send(200, snap,
                              {"Cache-Control": "no-store"})
        if path in ("/sla", "/sla.json", "/public/sla"):
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            data = sla_data()
            if path == "/sla":
                return self._send_html(
                    sla_page(data), cache="no-store")
            return self._send(200, data,
                              {"Cache-Control": "no-store"})
        if path in ("/status-widget", "/status-widget.svg"):
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            qs = parse_qs(parsed.query)
            fmt = (qs.get("format") or [""])[0]
            data = status_widget_data()
            if path.endswith(".svg") or fmt == "svg":
                return self._send_svg(
                    status_widget_svg(data),
                    cache="public, max-age=60")
            if fmt == "json":
                return self._send(200, data, {
                    "Cache-Control": "public, max-age=60"})
            theme = (qs.get("theme") or ["dark"])[0]
            return self._send_html_frameable(
                status_widget_page(
                    data,
                    theme="light" if theme == "light"
                    else "dark"))
        if path == "/mcp":
            if "text/event-stream" in (
                    self.headers.get("Accept") or ""):
                return self._send(405, {
                    "jsonrpc": "2.0", "id": None, "error": {
                        "code": -32000,
                        "message": "Method Not Allowed: "
                                   "stateless MCP, POST "
                                   "JSON-RPC to /mcp"}},
                    {"Allow": "POST"})
            return self._send_html(MCP_INFO_PAGE)
        if path in ("/.well-known/mcp.json",
                    "/.well-known/mcp/server-card.json",
                    "/mcp.json"):
            return self._send(200, mcp_server_card(), {
                "Cache-Control": "public, max-age=300"})
        if path in ("/public/checkpoint/latest",
                    "/public/checkpoint.json"):
            if not self._public_rate_ok():
                return self._send_rate_limited(
                    "public", self._last_retry)
            cp, stale, pending = self._maybe_build_checkpoint()
            return self._send(
                200, self._checkpoint_response(
                    cp, stale, pending),
                {"Cache-Control": "no-store"})
        _cp = re.match(r"^/public/checkpoint/(\d+)$", path)
        if _cp:
            if not self._public_rate_ok():
                return self._send_rate_limited(
                    "public", self._last_retry)
            cp = STORE.get_checkpoint(int(_cp.group(1)))
            if cp is None:
                return self._send(404, {
                    "error": "checkpoint_not_found"})
            return self._send(
                200, self._checkpoint_response(cp),
                {"Cache-Control": "public, max-age=300"})
        if path == "/checkpoint":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                    "public", self._last_retry)
            cp, stale, pending = self._maybe_build_checkpoint()
            cp = apply_known_anchor(cp)
            anchor = cp.get("anchor") or {}
            ots = anchor.get("ots") or {}
            base_a = anchor.get("base") or {}
            esc = _html.escape
            return self._send_html(
                "<!DOCTYPE html><html lang=\"en\"><head>"
                "<meta charset=\"utf-8\"><title>Registry "
                "checkpoint</title></head><body style=\"font:"
                "16px/1.55 sans-serif;max-width:760px;margin:"
                "40px auto;padding:0 18px\">"
                "<h1>Settlement registry checkpoint</h1>"
                f"<p>Checkpoint #{cp['checkpoint_seq']} · "
                f"{esc(cp['created_at'])} · "
                f"{cp['record_count']} records · "
                f"{cp['neighbour_count']} dispute neighbours"
                + (" · <b>stale</b> (newer records pending "
                   "the next hourly checkpoint)"
                   if stale else "")
                + "</p>"
                f"<p>checkpoint_hash <code>"
                f"{esc(cp['checkpoint_hash'])}</code><br>"
                f"merkle_root <code>{esc(cp['merkle_root'])}"
                f"</code><br>neighbour_root <code>"
                f"{esc(cp['neighbour_root'])}</code></p>"
                f"<p>OpenTimestamps: <b>"
                f"{esc(str(ots.get('status')))}</b>"
                + (" (Bitcoin height(s) "
                   + esc(", ".join(
                       str(h) for h in
                       ots.get("bitcoin_heights") or []))
                   + ")"
                   if ots.get("bitcoin_anchored") else
                   " (pending calendar attestation is not "
                   "Bitcoin-anchored until upgraded)")
                + ". Base anchor: <b>"
                f"{esc(str(base_a.get('status')))}</b>"
                + (f" tx <code>{esc(str(base_a.get('tx')))}"
                   f"</code> block "
                   f"{esc(str(base_a.get('block_number')))} "
                   "(Alex-approved one-off treasury "
                   "exception, Dec 25, 2026; no standing "
                   "anchor automation)"
                   if base_a.get("status") == "anchored"
                   else " — no standing anchor wallet/"
                        "automation (checkpoint #4 was an "
                        "Alex-approved one-off exception)")
                + ". Anyone may anchor the payload <code>"
                f"{esc(ckpt_anchor_payload(cp).decode())}"
                "</code> as Base calldata.</p>"
                "<p>Verify it yourself: "
                "<a href=\"/public/checkpoint/latest\">"
                "checkpoint JSON</a> · "
                "<a href=\"/public/records.json\">leaf-only "
                "records export</a> · "
                "<a href=\"/public/disputes.json\">dispute "
                "neighbours export</a>. Recompute the roots "
                "from the exports and compare. A checkpoint "
                "proves the record set existed in this form "
                "by anchor time; it does not prove a "
                "settlement happened on-chain.</p>"
                "<p>Disputes: a signed, dated neighbour line "
                "beside a settlement — same size as the "
                "settlement line, settlement unchanged. "
                "<code>GET /public/disputes/{call_id}</code>, "
                "<code>POST /public/disputes/{call_id}</code> "
                "(signed, strict, rate-limited).</p>"
                "</body></html>", cache="no-store")
        if path == "/public/records.json":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                    "public", self._last_retry)
            qs = parse_qs(parsed.query)
            raw_seq = (qs.get("checkpoint_seq") or [None])[0]
            if raw_seq is None:
                cp, _s, _p = self._maybe_build_checkpoint()
                export = STORE.public_records_export(
                    cp["checkpoint_seq"])
            else:
                try:
                    export = STORE.public_records_export(
                        int(raw_seq))
                except ValueError:
                    export = None
            if export is None:
                return self._send(404, {
                    "error": "checkpoint_not_found"})
            return self._send(200, export,
                              {"Cache-Control": "no-store"})
        if path == "/bug-reports":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            return self._send(200, bug_report_info(), {
                "Cache-Control": "public, max-age=300"})
        if path == "/bug-reports/list":
            return self._bug_list(parsed)
        if path == "/public/disputes.json":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                    "public", self._last_retry)
            qs = parse_qs(parsed.query)
            raw_seq = (qs.get("checkpoint_seq") or [None])[0]
            max_seq = None
            if raw_seq is not None:
                try:
                    cp = STORE.get_checkpoint(int(raw_seq))
                except ValueError:
                    cp = None
                if cp is None:
                    return self._send(404, {
                        "error": "checkpoint_not_found"})
                max_seq = cp["neighbour_seq_max"]
            entries = STORE.dispute_export(max_seq=max_seq)
            return self._send(200, {
                "neighbour_count": len(entries),
                "neighbour_root": ckpt_merkle_root(
                    [bytes.fromhex(e["entry_hash"])
                     for e in entries]).hex(),
                "entries": entries,
                "note": "All dispute-neighbour entries in seq "
                        "order; neighbour_root recomputes "
                        "from entry_hashes alone."},
                {"Cache-Control": "no-store"})
        _dp = re.match(
            r"^/public/disputes/([^/]+)(?:/([0-9a-f]{64}))?$",
            path)
        if _dp:
            if not self._public_rate_ok():
                return self._send_rate_limited(
                    "public", self._last_retry)
            call_id = unquote(_dp.group(1))[:128]
            view = self._dispute_view(call_id)
            if view is None:
                return self._send(404, {
                    "error": "settlement_not_found",
                    "status": "unknown",
                    "note": "No settlement record for this "
                            "call_id; not found is not a "
                            "denial of payment."})
            if _dp.group(2):
                one = STORE.dispute_entry_by_hash(
                    call_id, _dp.group(2))
                if one is None:
                    return self._send(404, {
                        "error": "dispute_entry_not_found"})
                ok, detail = dispute_signature_valid(
                    STORE, one["entry"],
                    (STORE.dispute_record_for(call_id)
                     or {}).get("payer"))
                return self._send(200, {
                    "call_id": call_id,
                    "seq": one["seq"],
                    "entry": one["entry"],
                    "signature_valid": ok,
                    "signature_detail": detail,
                    "settlement_unchanged": True,
                    "chain_url":
                        f"/public/disputes/{call_id}"})
            return self._send(200, view,
                              {"Cache-Control": "no-store"})
        if path == "/public/freshness":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            return self._send(200, {
                "generated_at": _iso_now(),
                "freshness": STORE.freshness(),
                "retrieval_reasons":
                    STORE.retrieval_reason_counts(),
                "receipt_not_found_exact":
                    receipt_not_found_exact(),
                "not_built_yet": not_built_yet_lines()})
        _pr = re.match(r"^/public/proof/([^/]+)$", path)
        if _pr:
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            _cid = unquote(_pr.group(1))[:128]
            cp, _stale, _pend = \
                self._maybe_build_checkpoint()
            proof = STORE.inclusion_proof_for(_cid, cp)
            return self._send(200, {
                "call_id": _cid,
                "inclusion_proof": proof,
                "anchoring_status": anchoring_status(cp),
                "verify": [
                    "Recompute leaf_hash from leaf per "
                    "checkpoint leaf_definition, fold the "
                    "Merkle proof path to merkle_root, "
                    "compare with checkpoint_hash via "
                    "/public/checkpoint/latest.",
                    "Anchoring: see anchoring_status for "
                    "this checkpoint (#1-#3 Bitcoin-"
                    "anchored via OpenTimestamps; #4 "
                    "Base-anchored, OTS pending; pending "
                    "is never labelled anchored)."],
                "settlement_unchanged": True},
                {"Cache-Control": "no-store"})
        _kh = re.match(
            r"^/public/tenants/([^/]+)/key-history$", path)
        if _kh:
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            ns = _kh.group(1)
            if not STORE.tenant_exists(ns):
                return self._send(
                    404, {"error": "namespace_not_found"})
            return self._send(
                200, STORE.tenant_key_history(ns))
        if path == "/public/counts":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            out = STORE.public_counts()
            out["service"] = ("Manteclaw x402 receipt registry "
                              "counts (all rails)")
            out["generated_at"] = datetime.fromtimestamp(
                time.time(), tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
            out["freshness"] = STORE.freshness()
            out["notes"] = [
                "receipts_verified is null: verification is done "
                "by callers against the published key and is not "
                "observable here; no number is estimated.",
                "Aggregates only: no payer, fingerprint or "
                "receipt data is exposed on public routes.",
            ]
            return self._send(200, out)
        if path == "/public/status":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            qs = parse_qs(parsed.query)
            call_id = (qs.get("call_id") or [None])[0]
            if not call_id:
                return self._send(400, {"error": "call_id_required"})
            _reason = (qs.get("reason") or [None])[0]
            if _reason is not None:
                if _reason not in RETRIEVAL_REASONS:
                    return self._send(400, {
                        "error": "invalid_reason",
                        "allowed": list(RETRIEVAL_REASONS)})
                STORE.log_retrieval(
                    "public_status", None, call_id, _reason)
            out = STORE.public_status(
                call_id.strip()[:128],
                refresh=(qs.get("refresh") or ["0"])[0]
                in ("1", "true"))
            if out is None:
                return self._send(
                    404, _unknown_lookup_body(
                        call_id=call_id.strip()[:128],
                        settlement_check="not_found_shared"))
            if (qs.get("proof") or ["0"])[0] in ("1", "true"):
                cp, _stale, _pend = \
                    self._maybe_build_checkpoint()
                out["checkpoint_proof"] = \
                    STORE.inclusion_proof_for(
                        call_id.strip()[:128], cp)
            return self._send(200, out)
        _pf = re.match(
            r"^/public/tenants/([^/]+)/free-claim$", path)
        if _pf:
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            ns = _pf.group(1)
            if not STORE.tenant_exists(ns):
                return self._send(
                    404, {"error": "namespace_not_found"})
            rec = STORE.free_claim_record(ns, public=True)
            if rec is None:
                rec = {"namespace": ns, "claimed": False}
            rec["note"] = (
                "Free-claim binding record: root binds "
                "namespace + bound wallet + granted records + "
                "claim epoch. The wallet is not published "
                "here; its holder can recompute the root. "
                "source 'legacy' = claim predates binding "
                "records; root backfilled from stored fields.")
            return self._send(200, rec)
        _pk = re.match(
            r"^/public/tenants/([^/]+)/keys$", path)
        if _pk:
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            ns = _pk.group(1)
            if not STORE.tenant_exists(ns):
                return self._send(
                    404, {"error": "namespace_not_found"})
            return self._send(200, {
                "namespace": ns,
                "keys": STORE.tenant_receipt_keys(ns),
                "verify": f"POST /public/tenants/{ns}/verify "
                          "with {receipt: <base64 or object>}"})
        if path == "/openapi.json":
            return self._send(200, openapi_spec(), {
                "Cache-Control": "public, max-age=300",
                "Link": '</docs>; rel="service-doc"'})
        if path == "/docs":
            _extra = (
                "<section class=card><h2>Dec 25, 2026 "
                "increments</h2><p>Verify verdicts now "
                "separate signature validity from "
                "confirmed payment (<code>checks."
                "signature</code> vs <code>checks."
                "payment</code>, per-field chain/tx/"
                "amount/recipient, PAYMENT-RESPONSE "
                "cross-check, <code>verdict_code</code> + "
                "<code>signature_error_class</code>: "
                "transport_canonicalisation / "
                "signature_mismatch / unknown_key). "
                "Freshness: <code>GET /public/freshness"
                "</code> (oldest pending per rail; "
                "<code>last_completed_backfill</code> is "
                "null -- no marker recorded, never "
                "estimated). Transparency: <code>GET "
                "/public/proof/{call_id}</code> Merkle "
                "inclusion proof + anchoring status "
                "(OpenTimestamps pending is not "
                "Bitcoin-anchored; Base not anchored "
                "yet). Lightweight disputes: <code>POST "
                "/public/disputes/{call_id}/challenge"
                "</code>. Key history: <code>GET "
                "/public/tenants/{ns}/key-history</code>. "
                "Tenant writes accept <code>reference"
                "</code> (stored/echoed) and <code>"
                "claim_id</code> (idempotent keyed "
                "namespace+wallet+claim, binding hash "
                "returned); write responses are retained "
                "24h for <code>GET /v1/tenants/{ns}/"
                "recovery?fingerprint=</code> (own "
                "namespace only). Retrieval "
                "<code>?reason=lost_header|dispute|"
                "audit</code> is logged. Discovery alias "
                "<code>/agent.json</code>; nonexistent "
                "paths answer 404 JSON, never 401.</p>"
                "<p>Exact <code>receipt_not_found</code> "
                "shape (HTTP 404): <code>"
                + _html.escape(json.dumps(
                    receipt_not_found_exact()["body"]))
                + "</code></p></section>")
            return self._send_html(
                DOCS_PAGE.replace("</main>",
                                  _extra + "</main>", 1)
                if "</main>" in DOCS_PAGE
                else DOCS_PAGE + _extra)
        if path == "/signup":
            return self._send_html(SIGNUP_PAGE, cache="no-store")
        if path in ("/demo", "/sample"):
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            return self._send_html(demo_page())
        if path == "/demo.json":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            return self._send(200, {
                "demo": True, "namespace": DEMO_NAMESPACE,
                "note": "Static illustrative demo. Not a real "
                        "tenant; records are not stored or "
                        "counted; no tenant count is claimed.",
                "records": DEMO_RECORDS,
                "receipt": DEMO_RECEIPT,
                "receipt_public_key_b64": DEMO_PUBLIC_KEY_B64,
                "verify": "POST /demo/verify {receipt}",
                "signup": "/signup", "docs": "/docs"})
        _av = re.match(r"^/v1/namespaces/([^/]+)/availability$", path)
        if _av:
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            ns = _av.group(1)
            if not self._NS_RE.match(ns) or ns in self._RESERVED_NS:
                return self._send(200, {"namespace": ns,
                    "available": False, "reason": "invalid_or_reserved",
                    "suggestions": (self._ns_suggestions(ns)
                        if self._NS_RE.match(ns) else [])})
            taken = STORE.tenant_exists(ns)
            return self._send(200, {"namespace": ns,
                "available": not taken,
                "reason": "taken" if taken else None,
                "suggestions": (self._ns_suggestions(ns)
                                if taken else []),
                "signup": "POST /v1/signup "
                          "{\"namespace\": \"" + ns + "\"}"})
        _ns, _action = self._tenant_route(path)
        if _ns is not None:
            if _action not in ("records", "used", "counts",
                               "status", "keys", "recovery"):
                return self._send(404, {
                    "error": "not_found",
                    "discovery": ["/llms.txt", "/docs",
                                  "/openapi.json"]})
            _ok = (self._tenant_key_or_session(_ns)
                   if _action in ("counts", "status")
                   else self._tenant_authed(_ns))
            if not _ok:
                return self._send(401, {"error": "unauthorized"})
            if not self._rate_ok(
                    self._tenant_hits, _ns + ":read",
                    RATE_LIMITS["tenant_read"]["limit"],
                    RATE_LIMITS["tenant_read"]["window_seconds"]):
                return self._send_rate_limited(
                    "tenant_read", self._last_retry)
            qs = parse_qs(parsed.query)
            if _action == "records":
                _reason = (qs.get("reason") or [None])[0]
                if _reason is not None:
                    if _reason not in RETRIEVAL_REASONS:
                        return self._send(400, {
                            "error": "invalid_reason",
                            "allowed":
                                list(RETRIEVAL_REASONS)})
                    STORE.log_retrieval(
                        "tenant_records", _ns,
                        (qs.get("key") or [""])[0], _reason)
                rec = STORE.tenant_lookup(
                    _ns, (qs.get("key") or [None])[0],
                    payer=(qs.get("payer") or [None])[0])
                if rec is None:
                    return self._send(
                        404, _unknown_lookup_body(
                            namespace=_ns,
                            settlement_check="not_found"))
                if rec == "ambiguous":
                    return self._send(409, {
                        "error": "ambiguous_lookup_key",
                        "note": "Key matches multiple records "
                                "under different fields; look up "
                                "by fingerprint."})
                if rec == "payer_mismatch":
                    return self._send(
                        403, {"error": "payer_mismatch"})
                return self._send(200, {"record": rec})
            if _action == "used":
                fp = (qs.get("fingerprint") or [None])[0]
                if not fp:
                    return self._send(
                        400, {"error": "fingerprint_required"})
                return self._send(
                    200, {"used": STORE.tenant_used(_ns, fp)})
            if _action == "counts":
                return self._send(200, {
                    "namespace": _ns,
                    "windows": STORE.tenant_counts(_ns),
                    "allowance": STORE.tenant_allowance(_ns)})
            if _action == "status":
                cid = (qs.get("call_id") or [None])[0]
                if not cid:
                    return self._send(
                        400, {"error": "call_id_required"})
                out = STORE.tenant_status(_ns, cid)
                if out is None:
                    return self._send(
                        404, _unknown_lookup_body(
                            call_id=cid, namespace=_ns,
                            settlement_check="not_found"))
                return self._send(200, out)
            if _action == "keys":
                return self._send(200, {
                    "namespace": _ns,
                    "keys": STORE.tenant_receipt_keys(_ns),
                    "key_history":
                        f"/public/tenants/{_ns}/key-history"})
            if _action == "recovery":
                _fp = (qs.get("fingerprint")
                       or qs.get("call_id") or [None])[0]
                if not _fp:
                    return self._send(400, {
                        "error": "fingerprint_required"})
                _reason = (qs.get("reason") or [None])[0]
                if _reason is not None:
                    if _reason not in RETRIEVAL_REASONS:
                        return self._send(400, {
                            "error": "invalid_reason",
                            "allowed":
                                list(RETRIEVAL_REASONS)})
                    STORE.log_retrieval(
                        "tenant_recovery", _ns, _fp, _reason)
                _ret = STORE.retained_response(_ns, _fp)
                if _ret is None:
                    return self._send(404, {
                        "error": "retention_not_found",
                        "status": "unknown",
                        "note": "No retained response for "
                                "this fingerprint in your "
                                "namespace (never retained, "
                                "or the 24h TTL expired). "
                                "Not found is not a denial "
                                "that the write happened; "
                                "replay the write -- record "
                                "writes are idempotent."})
                return self._send(200, _ret)
            return self._send(404, {"error": "not_found"})
        _AUTHED_GET = {"/records","/used","/settlements","/attempts-map","/counts","/attribution","/funnel","/usage","/endpoint-exercised","/hits-retention","/sample-claims","/observability","/tenant-attribution","/tenant-stats"}
        if path not in _AUTHED_GET:
            return self._send(404, {"error": "not_found", "discovery": ["/llms.txt","/.well-known/agent.json","/.well-known/mcp.json","/openapi.json","/docs","/status"]})
        if not self._authed():
            return self._send(401, {"error": "unauthorized", "error_class": "auth_required"})
        qs = parse_qs(parsed.query)
        if path == "/records":
            rec = STORE.lookup((qs.get("key") or [None])[0])
            if rec is None:
                return self._send(
                    404, _unknown_lookup_body(
                        settlement_check="not_found_shared"))
            return self._send(200, {"record": rec})
        if path == "/used":
            fp = (qs.get("fingerprint") or [None])[0]
            if not fp:
                return self._send(400, {"error": "fingerprint_required"})
            return self._send(200, {"used": STORE.is_used(fp)})
        if path == "/settlements":
            rail = (qs.get("rail") or [None])[0]
            if not rail:
                return self._send(400, {"error": "rail_required"})
            return self._send(200, {"records": STORE.settlements(rail)})
        if path == "/attempts-map":
            rail = (qs.get("rail") or [None])[0]
            if not rail:
                return self._send(400, {"error": "rail_required"})
            return self._send(200, {"attempts": STORE.attempts_map(rail)})
        if path == "/counts":
            rail = (qs.get("rail") or [None])[0]
            if not rail:
                return self._send(400, {"error": "rail_required"})
            return self._send(200, {
                "service": "Manteclaw x402 call counts (shared registry)",
                "rail": rail,
                "generated_at": datetime.fromtimestamp(
                    time.time(), tz=timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"),
                "windows": STORE.counts(rail),
            })
        if path == "/attribution":
            try:
                hours = float((qs.get("hours") or ["24"])[0])
            except Exception:
                hours = 24.0
            hours = min(max(hours, 1.0), 24.0 * 90)
            try:
                corr = float((qs.get("corr_hours") or ["24"])[0])
            except Exception:
                corr = 24.0
            corr = min(max(corr, 1.0), 24.0 * 30)
            out = STORE.attribution(hours, corr)
            out["service"] = ("Manteclaw x402 request attribution"
                              " (shared registry)")
            out["generated_at"] = datetime.fromtimestamp(
                time.time(), tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
            return self._send(200, out)
        if path == "/funnel":
            try:
                hours = float((qs.get("hours") or ["24"])[0])
            except Exception:
                hours = 24.0
            hours = min(max(hours, 1.0), 24.0 * 90)
            out = STORE.funnel(hours)
            out["service"] = ("Manteclaw x402 buyer-attribution"
                              " funnel (shared registry)")
            out["generated_at"] = datetime.fromtimestamp(
                time.time(), tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
            return self._send(200, out)
        if path == "/endpoint-exercised":
            rail = (qs.get("rail") or [None])[0]
            if not rail:
                return self._send(400, {"error": "rail_required"})
            return self._send(200, {
                "service": ("Manteclaw x402 endpoint exercised counts"
                            " (shared registry, secret-authed)"),
                "rail": rail,
                "generated_at": datetime.fromtimestamp(
                    time.time(), tz=timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"),
                "rows": STORE.endpoint_exercised(rail),
                "note": ("paid attempts only; concrete paths -- the"
                         " front proxy normalises before public"
                         " republication, counts only"),
            })
        if path == "/usage":
            try:
                hours = float((qs.get("hours") or ["168"])[0])
            except Exception:
                hours = 168.0
            hours = min(max(hours, 1.0), 24.0 * 90)
            try:
                limit = int((qs.get("limit") or ["500"])[0])
            except Exception:
                limit = 500
            limit = min(max(limit, 1), 2000)
            out = STORE.usage_report(hours, limit)
            out["service"] = ("Manteclaw x402 endpoint usage"
                              " (shared registry)")
            if (qs.get("format") or ["json"])[0] != "html":
                return self._send(200, out)
            e = _html.escape
            kind_cols = sorted(out["by_kind"])
            rows = []
            for s in out["endpoints"][:100]:
                rows.append(
                    "<tr><td>%s</td><td>%s</td><td>%d</td>%s"
                    "<td>%s</td></tr>" % (
                        e(s["rail"]), e(s["endpoint"]),
                        s["total"],
                        "".join("<td>%d</td>" % s["kinds"].get(
                            k, 0) for k in kind_cols),
                        e(s["last_seen_utc"] or "")))
            page = (
                "<!doctype html><meta charset=utf-8>"
                "<title>Manteclaw usage</title>"
                "<style>body{font-family:system-ui,sans-serif;"
                "margin:2rem}table{border-collapse:collapse}"
                "td,th{border:1px solid #ccc;padding:4px 8px;"
                "font-size:14px;text-align:left}</style>"
                "<h1>Endpoint + tool usage</h1>"
                "<p>Window: last %g hours from %s. Total hits "
                "%d across %d endpoints. Aggregate counts "
                "only in public aggregates; payer addresses "
                "below are private record on this authed page "
                "only, never public.</p>"
                "<h2>x402 endpoints (top 100)</h2><table>"
                "<tr><th>rail</th><th>endpoint</th><th>total"
                "</th>%s<th>last seen (UTC)</th></tr>%s</table>"
                "<h2>Private payer record (authed only, never "
                "public)</h2><table><tr><th>payer</th><th>paid"
                "</th><th>hits</th><th>last seen (UTC)</th>"
                "</tr>%s</table>"
                "<h2>MCP Lite tools</h2><div id=mcp>loading…"
                "</div><script>"
                "fetch('https://manteclaw-mcp-lite.fly.dev"
                "/usage.json').then(r=>r.json()).then(d=>{"
                "let h='<p>'+d.total_calls+' tool calls, '"
                "+d.distinct_tools_used+' tools used since '"
                "+(d.since_utc||'logging start')+'</p><table>'"
                "+'<tr><th>tool</th><th>calls</th><th>last "
                "used (UTC)</th></tr>';"
                "for(const t of d.tools.slice(0,100))"
                "h+='<tr><td>'+t.tool+'</td><td>'+t.count"
                "+'</td><td>'+(t.last_used_utc||'')+'</td>"
                "</tr>';"
                "document.getElementById('mcp').innerHTML="
                "h+'</table>';}).catch(()=>{document"
                ".getElementById('mcp').textContent="
                "'MCP Lite usage unavailable';});"
                "</script>") % (
                    hours, e(out["window_start_utc"]),
                    out["total_hits"], out["distinct_endpoints"],
                    "".join("<th>%s</th>" % e(k)
                            for k in kind_cols),
                    "".join(rows),
                    "".join(
                        "<tr><td>%s</td><td>%d</td><td>%d</td>"
                        "<td>%s</td></tr>" % (
                            e(pp["payer"]), pp["paid_success"],
                            pp["hits"],
                            e(pp["last_seen_utc"] or ""))
                        for pp in out["private_payers"]))
            return self._send_html(
                page, cache="no-store",
                connect_extra=(
                    " https://manteclaw-mcp-lite.fly.dev"))
        if path == "/hits-retention":
            return self._send(200, {
                "service": ("Manteclaw x402 hits retention"
                            " (shared registry)"),
                "generated_at": datetime.fromtimestamp(
                    time.time(), tz=timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"),
                **STORE.hits_retention_status()})
        if path == "/sample-claims":
            out = STORE.sample_claims()
            out["service"] = ("Manteclaw x402 free-sample claims "
                              "(shared registry)")
            out["generated_at"] = datetime.fromtimestamp(
                time.time(), tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
            return self._send(200, out)
        if path == "/observability":
            try:
                hours = float((qs.get("hours") or ["24"])[0])
            except Exception:
                hours = 24.0
            hours = min(max(hours, 1.0), 24.0 * 90)
            out = STORE.observability(hours)
            out["service"] = ("Manteclaw x402 observability"
                              " (shared registry)")
            out["generated_at"] = datetime.fromtimestamp(
                time.time(), tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
            return self._send(200, out)
        if path == "/tenant-attribution":
            ns = (qs.get("namespace") or [""])[0].strip()
            if not ns:
                return self._send(
                    400, {"error": "namespace_required"})
            out = STORE.tenant_attribution(ns)
            out["service"] = ("Manteclaw x402 tenant attribution "
                              "(shared registry, internal)")
            out["generated_at"] = datetime.fromtimestamp(
                time.time(), tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
            return self._send(200, out)
        if path == "/tenant-stats":
            try:
                hours = float((qs.get("hours") or ["24"])[0])
            except Exception:
                hours = 24.0
            hours = min(max(hours, 1.0), 24.0 * 90)
            out = STORE.tenant_stats(hours)
            out["service"] = ("Manteclaw x402 tenant stats "
                              "(shared registry)")
            out["generated_at"] = datetime.fromtimestamp(
                time.time(), tz=timezone.utc).strftime(
                "%Y-%m-%dT%H:%M:%SZ")
            return self._send(200, out)
        return self._send(404, {"error": "not_found"})

    def do_POST(self):
        self._rate_headers = None
        self._last_retry = 0
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if path.startswith("/datasets/weekly"):
            if self._dataset_post(path):
                return
            self._body()
            return self._send(404, {"error": "not_found"})
        if path == "/demo/verify":
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            obj = self._body() or {}
            receipt = obj.get("receipt")
            if isinstance(receipt, str):
                try:
                    receipt = json.loads(receipt)
                except Exception:
                    receipt = None
            return self._send(200, demo_verify(receipt))
        _dpost = re.match(r"^/public/disputes/([^/]+)$", path)
        if _dpost:
            return self._dispute_post(
                unquote(_dpost.group(1))[:128])
        if path == "/bug-reports":
            return self._bug_post()
        _bvoid = re.match(
            r"^/bug-reports/(br_[0-9a-f]{16})/void$", path)
        if _bvoid:
            return self._bug_void(_bvoid.group(1))
        if path == "/checkpoints/build":
            if not self._authed():
                self._body()
                return self._send(401,
                                  {"error": "unauthorized"})
            self._body()
            cp, stale, pending = self._maybe_build_checkpoint(
                force=True)
            return self._send(
                200, self._checkpoint_response(
                    cp, stale, pending))
        _anch = re.match(
            r"^/checkpoints/(\d+)/(anchor|ots-submit)$", path)
        if _anch:
            if not self._authed():
                self._body()
                return self._send(401,
                                  {"error": "unauthorized"})
            seq = int(_anch.group(1))
            cp = STORE.get_checkpoint(seq)
            if cp is None:
                self._body()
                return self._send(404, {
                    "error": "checkpoint_not_found"})
            if _anch.group(2) == "ots-submit":
                self._body()
                self._submit_ots_async(cp)
                return self._send(202, {
                    "checkpoint_seq": seq,
                    "ots": "submission_started",
                    "check": "/public/checkpoint/"
                             f"{seq}"})
            obj = self._body() or {}
            patch = {}
            if isinstance(obj.get("base"), dict):
                base_a = obj["base"]
                if base_a.get("status") not in (
                        "anchored", "not_anchored"):
                    return self._send(400, {
                        "error": "base.status must be "
                                 "anchored|not_anchored"})
                if base_a.get("status") == "anchored" and (
                        not re.match(
                            r"^0x[0-9a-fA-F]{64}$",
                            str(base_a.get("tx_hash") or ""))
                        or base_a.get("payload_ascii")
                        != ckpt_anchor_payload(cp).decode()):
                    return self._send(400, {
                        "error": "anchored base anchor needs "
                                 "tx_hash and payload_ascii "
                                 "matching this checkpoint",
                        "payload_ascii":
                            ckpt_anchor_payload(cp).decode()})
                patch["base"] = base_a
            if isinstance(obj.get("ots"), dict):
                patch["ots"] = obj["ots"]
            if not patch:
                return self._send(400, {
                    "error": "nothing_to_attach",
                    "detail": "send {base:{...}} and/or "
                              "{ots:{...}}; anchor is outside "
                              "checkpoint_hash by design"})
            cp = STORE.merge_checkpoint_anchor(seq, patch)
            return self._send(
                200, self._checkpoint_response(cp))
        if path == "/mcp":
            try:
                _n = int(self.headers.get("Content-Length") or 0)
            except Exception:
                _n = 0
            if _n > 65536:
                return self._send(413, {
                    "jsonrpc": "2.0", "id": None, "error": {
                        "code": -32600,
                        "message": "payload_too_large"}})
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            raw = self.rfile.read(_n) if _n > 0 else b""
            try:
                obj = json.loads(raw.decode("utf-8"))
            except Exception:
                return self._send(400, {
                    "jsonrpc": "2.0", "id": None, "error": {
                        "code": -32700,
                        "message": "Parse error"}})
            if isinstance(obj, list):
                return self._send(400, {
                    "jsonrpc": "2.0", "id": None, "error": {
                        "code": -32600,
                        "message": "Batch requests not "
                                   "supported; send one "
                                   "JSON-RPC message"}})
            code, resp = mcp_handle(obj)
            if resp is None:
                return self._send_empty(code)
            return self._send(code, resp)
        if path in ("/v1/siwe/nonce", "/v1/siwe/verify"):
            try:
                _n = int(self.headers.get("Content-Length") or 0)
            except Exception:
                _n = 0
            if _n > 65536:
                return self._send(413, {"error": "payload_too_large"})
            ip = self._client_ip()
            if not self._rate_ok(
                    self._signup_hits, "siwe:" + ip,
                    RATE_LIMITS["siwe"]["limit"],
                    RATE_LIMITS["siwe"]["window_seconds"]):
                return self._send_rate_limited(
                    "siwe", self._last_retry)
            obj = self._body() or {}
            ns = str(obj.get("namespace") or "").strip()
            addr = str(obj.get("address") or "").strip()
            if not re.match(r"^0x[0-9a-fA-F]{40}$", addr):
                return self._send(400, {"error": "invalid_address"})
            if not STORE.tenant_exists(ns):
                return self._send(404,
                                  {"error": "namespace_not_found"})
            if path == "/v1/siwe/nonce":
                purpose = str(obj.get("purpose") or "")
                if purpose not in ("bind", "signin", "rotate"):
                    return self._send(400,
                                      {"error": "invalid_purpose"})
                nonce = _secrets.token_hex(16)
                now = time.time()
                fmt = lambda t: datetime.fromtimestamp(
                    t, tz=timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ")
                msg = siwe_message(ns, addr, purpose, nonce,
                                   fmt(now), fmt(now + 600))
                STORE.create_siwe_nonce(ns, addr, purpose, msg,
                                        nonce, now + 600)
                return self._send(200, {
                    "message": msg, "nonce": nonce,
                    "namespace": ns, "address": addr,
                    "purpose": purpose,
                    "sign_with": "EIP-191 personal_sign",
                    "expires_in_seconds": 600,
                    "expires_at": fmt(now + 600),
                    "verify": {
                        "endpoint": "POST /v1/siwe/verify",
                        "body": {"namespace": ns,
                                 "address": addr,
                                 "message": "<message above>",
                                 "signature": "<0x signature>"},
                        "headers": (
                            {"X-Tenant-Key": "<api_key>"}
                            if purpose == "bind" else {})}})
            msg = str(obj.get("message") or "")
            m = re.search(r"(?m)^Nonce: ([0-9a-f]{32})$", msg)
            if not m or not msg.startswith(
                    SIWE_DOMAIN + " wants you to sign in"):
                return self._send(400, {"error": "invalid_message"})
            purpose = STORE.consume_siwe_nonce(
                m.group(1), ns, addr, msg)
            if purpose is None:
                return self._send(401, {
                    "error": "nonce_invalid_expired_or_used"})
            recovered = recover_address(
                msg, str(obj.get("signature") or ""))
            if not recovered or recovered.lower() != addr.lower():
                return self._send(401,
                                  {"error": "signature_invalid"})
            bound = STORE.bound_wallet(ns)
            if purpose == "bind":
                if not self._tenant_authed(ns):
                    return self._send(401, {
                        "error": "api_key_required_to_bind"})
                if bound and bound.lower() != addr.lower():
                    return self._send(409, {
                        "error": "wallet_already_bound"})
                bound_ok, free_granted = STORE.bind_wallet(
                    ns, addr)
                if not bound_ok:
                    return self._send(409, {
                        "error": "wallet_already_bound"})
                allowance = STORE.tenant_allowance(ns)
                return self._send(200, {
                    "bound": True, "namespace": ns,
                    "address": addr,
                    "free_records_granted": free_granted,
                    "free_records": allowance["free_records"],
                    "note": (
                        "100 free records unlocked."
                        if free_granted else
                        "No free grant: this wallet already "
                        "claimed its free 100 on another "
                        "namespace (or this namespace already "
                        "had them). Paid top-up: $1.00 USDC "
                        "per 1,000 records."),
                    "next_step":
                        allowance["onboarding"]["next_step"],
                    "allowance": allowance})
            if not bound or bound.lower() != addr.lower():
                return self._send(403, {
                    "error": "wallet_not_bound"})
            if purpose == "signin":
                return self._send(200, {
                    "signed_in": True, "namespace": ns,
                    "address": addr,
                    "session_token": STORE.create_session(
                        ns, addr),
                    "expires_in_seconds": 3600,
                    "allowance": STORE.tenant_allowance(ns)})
            key = STORE.rotate_tenant_key(ns)
            if key is None:
                return self._send(404,
                                  {"error": "namespace_not_found"})
            return self._send(200, {
                "rotated": True, "namespace": ns,
                "api_key": key,
                "note": "Shown once. Old key invalidated."})
        _pv = re.match(
            r"^/public/tenants/([^/]+)/verify$", path)
        if _pv:
            try:
                _n = int(self.headers.get("Content-Length") or 0)
            except Exception:
                _n = 0
            if _n > 65536:
                return self._send(413, {"error": "payload_too_large"})
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            ns = _pv.group(1)
            if not STORE.tenant_exists(ns):
                return self._send(
                    404, {"error": "namespace_not_found"})
            obj = self._body() or {}
            raw = obj.get("receipt")
            receipt = raw if isinstance(raw, dict) else None
            _ambig = False
            if receipt is None and isinstance(raw, str):
                decoded = _b64_any(raw.strip())
                _txt = None
                if decoded is not None:
                    try:
                        _txt = decoded.decode("utf-8")
                    except Exception:
                        _txt = None
                if _txt is None and raw.strip().startswith("{"):
                    _txt = raw.strip()
                if _txt is not None:
                    def _no_dupes(pairs):
                        _d = {}
                        for _k, _v in pairs:
                            if _k in _d:
                                raise ValueError("dupe")
                            _d[_k] = _v
                        return _d
                    try:
                        receipt = json.loads(
                            _txt,
                            object_pairs_hook=_no_dupes)
                    except ValueError:
                        _ambig = True
                        try:
                            receipt = json.loads(_txt)
                        except Exception:
                            receipt = {}
                    except Exception:
                        receipt = None
            if not isinstance(receipt, dict):
                return self._send(400, {
                    "error": "receipt_required",
                    "verdict_code": "input_error",
                    "signature_error_class":
                        "transport_canonicalisation",
                    "rule": "receipt as base64 header value or "
                            "JSON object"})
            return self._send(
                200, STORE.tenant_verify_receipt(
                    ns, receipt,
                    payment_response=obj.get(
                        "payment_response")
                    or obj.get("paymentResponse"),
                    expected=obj.get("expected"),
                    ambiguous_parse=_ambig))
        _ch = re.match(
            r"^/public/disputes/([^/]+)/challenge$", path)
        if _ch:
            try:
                _n = int(self.headers.get(
                    "Content-Length") or 0)
            except Exception:
                _n = 0
            if _n > 8192:
                return self._send(
                    413, {"error": "payload_too_large"})
            if not self._public_rate_ok():
                return self._send_rate_limited(
                        "public", self._last_retry)
            _cid = unquote(_ch.group(1))[:128]
            obj = self._body() or {}
            _rc = str(obj.get("reason_code") or "").strip()
            _stmt = str(obj.get("statement") or "").strip()
            _hand = str(obj.get("hand") or obj.get(
                "contact") or "").strip()[:64] or None
            if _rc not in ("non_delivery", "wrong_amount",
                           "wrong_recipient", "quality",
                           "duplicate_charge", "other"):
                return self._send(400, {
                    "error": "invalid_reason_code",
                    "allowed": ["non_delivery",
                                "wrong_amount",
                                "wrong_recipient", "quality",
                                "duplicate_charge", "other"]})
            if not (10 <= len(_stmt) <= 2000):
                return self._send(400, {
                    "error": "statement_required",
                    "rule": "10-2000 chars"})
            _ip = (self.client_address[0]
                   if self.client_address else "?")
            _iph = hashlib.sha256(
                _ip.encode()).hexdigest()
            _status, _chal = STORE.add_dispute_challenge(
                _cid, _rc, _stmt, _hand, _iph)
            if _status == "settlement_not_found":
                return self._send(404, {
                    "error": "settlement_not_found",
                    "status": "unknown",
                    "note": "No settlement record for "
                            "this call_id; not found is "
                            "not a denial of payment."})
            if _status == "rate_limited":
                return self._send(429, {
                    "error": "rate_limited",
                    "limit": 5, "window_seconds": 86400,
                    "note": "5 lightweight challenges "
                            "per day per client."})
            return self._send(
                200 if _status == "duplicate" else 201,
                _chal)
        if path == "/v1/signup" or \
                self._tenant_route(path)[0] is not None:
            try:
                _n = int(self.headers.get("Content-Length") or 0)
            except Exception:
                _n = 0
            if _n > 65536:
                return self._send(413, {"error": "payload_too_large"})
            if path == "/v1/signup":
                obj = self._body()
                ns = ((obj or {}).get("namespace") or "").strip()
                if not self._NS_RE.match(ns) \
                        or ns in self._RESERVED_NS:
                    return self._send(400, {
                        "error": "invalid_or_reserved_namespace",
                        "suggestions": (self._ns_suggestions(ns)
                            if self._NS_RE.match(ns) else []),
                        "rule": "3-32 chars, lowercase letters, "
                                "digits, hyphens; reserved names "
                                "refused"})
                ip = self._client_ip()
                if not self._rate_ok(
                        self._signup_hits, ip,
                        RATE_LIMITS["signup"]["limit"],
                        RATE_LIMITS["signup"]["window_seconds"]):
                    return self._send_rate_limited(
                        "signup", self._last_retry,
                        error="signup_rate_limited")
                key = STORE.create_tenant(ns)
                if key is None:
                    return self._send(409, {
                        "error": "namespace_taken",
                        "namespace": ns,
                        "suggestions": self._ns_suggestions(ns)})
                return self._send(201, {
                    "namespace": ns, "api_key": key,
                    "welcome": "Welcome to the Manteclaw "
                        "receipt registry. Save the API key "
                        "(shown once), then follow "
                        "onboarding.next_step — bind a "
                        "wallet to unlock 100 free records, "
                        "write a test record, register your "
                        "receipt signing key. Status hints "
                        "ride along in every counts/allowance "
                        "response; no email is collected, "
                        "so this in-app guidance is the "
                        "welcome.",
                    "onboarding":
                        STORE.tenant_onboarding(ns),
                    "note": "Shown once. Only its SHA-256 hash "
                            "is stored. Send it as X-Tenant-Key.",
                    "docs": "/docs",
                    "openapi": "/openapi.json",
                    "next_steps": [
                        {"step": "bind_wallet_unlock_free_100",
                         "nonce": "POST /v1/siwe/nonce "
                             "{namespace, address, "
                             "purpose:'bind'}",
                         "sign": "EIP-191 personal_sign of "
                                 "returned message",
                         "verify": "POST /v1/siwe/verify "
                             "{namespace, address, message, "
                             "signature} with X-Tenant-Key "
                             "header"},
                        {"step": "write_records",
                         "endpoint": "POST /v1/tenants/"
                             + ns + "/records",
                         "headers": ["X-Tenant-Key",
                                     "Idempotency-Key "
                                     "(optional)"]},
                        {"step": "topup_when_needed",
                         "endpoint": "POST /v1/tenants/"
                             + ns + "/topup",
                         "terms": "402 challenge, then "
                             "PAYMENT-SIGNATURE; $1.00 USDC "
                             "Base = +1,000 records"}],
                    "quota_records": 0,
                    "free_records": 0,
                    "free_beta_max_records":
                        STORE.TENANT_RECORD_QUOTA,
                    "free_unlock": "Bind a wallet (SIWE "
                        "purpose=bind via POST /v1/siwe/nonce, "
                        "or Step 3 on /signup) to unlock 100 "
                        "free records — one free claim per "
                        "wallet across namespaces; extra "
                        "namespaces on a claimed wallet start "
                        "at 0 free. Unbound namespaces can "
                        "still top up.",
                    "pricing": "100 records free after wallet "
                        "bind, then $1.00 USDC per 1,000 "
                        "records via x402 top-up",
                    "topup": "$1.00 USDC per 1,000 extra "
                             "records via x402: POST "
                             f"/v1/tenants/{ns}/topup"})
            _ns, _action = self._tenant_route(path)
            if _action not in ("topup", "records", "keys",
                               "attempts"):
                return self._send(404, {
                    "error": "not_found",
                    "discovery": ["/llms.txt", "/docs",
                                  "/openapi.json"]})
            _ok = (self._tenant_key_or_session(_ns)
                   if _action == "topup"
                   else self._tenant_authed(_ns))
            if not _ok:
                return self._send(401, {"error": "unauthorized"})
            _scope = ("tenant_topup" if _action == "topup"
                      else "tenant_write")
            if not self._rate_ok(
                    self._tenant_hits,
                    _ns + ":" + _scope,
                    RATE_LIMITS[_scope]["limit"],
                    RATE_LIMITS[_scope]["window_seconds"]):
                return self._send_rate_limited(
                    _scope, self._last_retry)
            if _action == "topup":
                return self._topup(_ns)
            obj = self._body()
            if obj is None:
                return self._send(
                    400, {"error": "json_object_required"})
            if _action == "records":
                if not obj.get("fingerprint"):
                    return self._send(
                        400, {"error": "fingerprint_required"})
                # Validation: allowlisted string fields only.
                # Arbitrary types previously reached SQLite
                # (500s) and unbounded/duplicate lookup keys
                # made tenant_lookup ambiguous.
                _limits = {"fingerprint": 512,
                           "settlement_hash": 256, "call_id": 128,
                           "ts": 64, "network": 128,
                           "resource": 512, "receipt": 16384,
                           "payer": 256, "settlement_time": 64}
                rec = {}
                for _k, _lim in _limits.items():
                    _v = obj.get(_k)
                    if _v is None:
                        continue
                    if isinstance(_v, (int, float)) and _k in (
                            "ts", "settlement_time"):
                        _v = str(_v)
                    if not isinstance(_v, str) or len(_v) > _lim \
                            or any(ord(c) < 32 for c in _v):
                        return self._send(400, {
                            "error": "invalid_record_field",
                            "field": _k,
                            "rule": f"string <= {_lim} chars, "
                                    "no control characters"})
                    rec[_k] = _v
                if not rec.get("fingerprint"):
                    return self._send(
                        400, {"error": "fingerprint_required"})
                idem = (self.headers.get("Idempotency-Key")
                        or "").strip()
                if idem and not re.match(
                        r"^[A-Za-z0-9._:-]{1,255}$", idem):
                    return self._send(400, {
                        "error": "invalid_idempotency_key",
                        "rule": "1-255 chars: letters, digits, "
                                "dot, underscore, colon, hyphen"})
                _claim = obj.get("claim_id") or obj.get(
                    "claim")
                _binding = None
                if _claim:
                    result, replayed, _binding = \
                        STORE.tenant_record_claim(
                            _ns, rec, str(_claim)[:512])
                elif idem:
                    result, replayed = \
                        STORE.tenant_record_idempotent(
                            _ns, rec, idem)
                else:
                    result, replayed = \
                        STORE.tenant_record(_ns, rec), False
                if result == "conflict":
                    return self._send(409, {
                        "error": "idempotency_key_conflict",
                        "claim_binding_hash": _binding,
                        "note": "This Idempotency-Key/claim "
                                "was already used with a "
                                "different body; use a new "
                                "key/claim for a new write."})
                if result == "quota":
                    return self._send_402_topup(
                        _ns, error="quota_exceeded: record "
                                   "allowance exhausted; top up "
                                   "to write more")
                _resp = {
                    "stored": result == "stored",
                    "fingerprint": rec.get("fingerprint"),
                    "call_id": rec.get("call_id"),
                    "reference": _reference_value(
                        _reference_text(
                            rec.get("reference"))),
                    "idempotent_replay": replayed}
                if _binding:
                    _resp["claim_binding_hash"] = _binding
                    _resp["claim_binding"] = (
                        "sha256 over namespace+wallet+"
                        "claim_hash (see docs); replay "
                        "returns the original outcome")
                _resp["retention"] = STORE.retain_response(
                    _ns, rec.get("fingerprint"), _resp)
                return self._send(200, _resp)
            if _action == "keys":
                key_id = str(obj.get("key_id") or "").strip()
                if not re.match(r"^[A-Za-z0-9._-]{1,64}$", key_id):
                    return self._send(400, {
                        "error": "invalid_key_id",
                        "rule": "1-64 chars: letters, digits, "
                                "dot, underscore, hyphen"})
                pub = _b64_any(str(obj.get("public_key") or ""))
                if pub is None or len(pub) != 32 \
                        or not ed25519_public_key_strict(pub):
                    return self._send(400, {
                        "error": "invalid_public_key",
                        "rule": "base64 of the raw 32-byte "
                                "Ed25519 public key"})
                result = STORE.tenant_register_receipt_key(
                    _ns, key_id,
                    base64.b64encode(pub).decode("ascii"))
                if result == "cap":
                    return self._send(429, {
                        "error": "receipt_key_cap",
                        "cap": Store.TENANT_RECEIPT_KEY_CAP,
                        "note": "Revoke a key first: DELETE "
                                f"/v1/tenants/{_ns}/keys"
                                "?key_id=<id>"})
                return self._send(200, {
                    "registered": True, "namespace": _ns,
                    "key_id": key_id, "algorithm": "Ed25519",
                    "public_key":
                        base64.b64encode(pub).decode("ascii"),
                    "verify": f"POST /public/tenants/{_ns}/verify"})
            if _action == "attempts":
                fp = obj.get("fingerprint")
                if not fp:
                    return self._send(
                        400, {"error": "fingerprint_required"})
                epoch = obj.get("epoch")
                if not isinstance(epoch, (int, float)):
                    epoch = time.time()
                return self._send(200, {
                    "noted": STORE.tenant_note_attempt(
                        _ns, str(fp)[:512], epoch)})
            return self._send(404, {"error": "not_found"})
        _AUTHED_POST = {"/payer-leaderboard", "/records",
                        "/attempts", "/challenges",
                        "/challenges/consume",
                        "/sample-claim", "/sample-release",
                        "/hits", "/events"}
        if path not in _AUTHED_POST:
            return self._send(404, {
                "error": "not_found",
                "discovery": ["/llms.txt",
                              "/.well-known/agent.json",
                              "/agent.json",
                              "/.well-known/mcp.json",
                              "/openapi.json", "/docs",
                              "/status"]})
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        obj = self._body()
        if obj is None:
            return self._send(400, {"error": "json_object_required"})
        if path == "/payer-leaderboard":
            raw = json.dumps(obj)
            if len(raw) > 2097152:
                return self._send(413,
                                  {"error": "payload_too_large"})
            if re.search(r"0x[0-9a-fA-F]{40}(?![0-9a-fA-F])",
                         raw):
                return self._send(400, {
                    "error": "full_address_refused",
                    "rule": "leaderboard payload must carry "
                            "truncated addresses only"})
            if not isinstance(obj.get("rows"), list) \
                    or not isinstance(obj.get("totals"), dict):
                return self._send(400, {
                    "error": "rows_and_totals_required"})
            settlements = obj.get("settlements") or []
            if not isinstance(settlements, list) \
                    or len(settlements) > 10000 or any(
                        not isinstance(s, dict)
                        or s.get("label") not in PROOF_LABELS
                        or len(str(s.get("payer_truncated")
                                   or "")) > 16
                        or len(str(s.get("tx") or "")) > 128
                        for s in settlements):
                return self._send(400, {
                    "error": "settlements_invalid",
                    "rule": "settlements rows carry a known "
                            "label, truncated payer and tx "
                            "hash only"})
            STORE.set_payer_leaderboard(obj)
            return self._send(200, {
                "stored": True,
                "rows": len(obj["rows"]),
                "settlements": len(settlements),
                "generated_at": obj.get("generated_at")})
        if path == "/records":
            if not obj.get("fingerprint"):
                return self._send(400, {"error": "fingerprint_required"})
            return self._send(200, {"stored": STORE.record(obj)})
        if path == "/attempts":
            fp = obj.get("fingerprint")
            if not fp:
                return self._send(400, {"error": "fingerprint_required"})
            epoch = obj.get("epoch")
            if not isinstance(epoch, (int, float)):
                epoch = time.time()
            return self._send(200, {
                "noted": STORE.note_attempt(
                    fp, obj.get("rail"), epoch)})
        if path == "/challenges":
            if not obj.get("challenge_id"):
                return self._send(400, {"error": "challenge_id_required"})
            return self._send(200, {
                "stored": STORE.store_challenge(obj)})
        if path == "/challenges/consume":
            cid = obj.get("challenge_id")
            if not cid:
                return self._send(400, {"error": "challenge_id_required"})
            ch, replayed = STORE.consume_challenge(cid)
            if ch is None:
                return self._send(404, {"error": "challenge_not_found"})
            return self._send(200, {
                "challenge": ch, "replayed": replayed})
        if path == "/sample-claim":
            if not obj.get("day") or not obj.get("wallet"):
                return self._send(400, {"error": "day_and_wallet_required"})
            return self._send(200, {
                "claimed": STORE.claim_sample(
                    obj.get("day"), obj.get("wallet"),
                    obj.get("rail"), obj.get("endpoint"),
                    obj.get("label"))})
        if path == "/sample-release":
            if not obj.get("day") or not obj.get("wallet"):
                return self._send(400, {"error": "day_and_wallet_required"})
            return self._send(200, {
                "released": STORE.release_sample(
                    obj.get("day"), obj.get("wallet"))})
        if path == "/hits":
            if not obj.get("endpoint"):
                return self._send(400, {"error": "endpoint_required"})
            return self._send(200, {
                "noted": STORE.note_hit(
                    obj.get("src"), obj.get("endpoint"),
                    obj.get("payer"), obj.get("rail"),
                    kind=obj.get("kind"), status=obj.get("status"),
                    method=obj.get("method"),
                    amount_atomic=obj.get("amount_atomic"),
                    asset=obj.get("asset"),
                    network=obj.get("network"),
                    referral_host=obj.get("referral_host"),
                    ua_class=obj.get("ua_class"),
                    rejection_stage=obj.get("rejection_stage"),
                    rejection_reason=obj.get(
                        "rejection_reason"))})
        if path == "/events":
            if not obj.get("kind"):
                return self._send(400, {"error": "kind_required"})
            return self._send(200, {
                "noted": STORE.note_event(
                    obj.get("kind"), obj.get("reason"),
                    obj.get("rail"), obj.get("fingerprint"),
                    obj.get("stage"), obj.get("facilitator"),
                    obj.get("wording"))})
        return self._send(404, {"error": "not_found"})

    def do_DELETE(self):
        self._rate_headers = None
        self._last_retry = 0
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        _ns, _action = self._tenant_route(path)
        if _ns is None or _action != "keys":
            return self._send(404, {"error": "not_found"})
        if not self._tenant_authed(_ns):
            return self._send(401, {"error": "unauthorized"})
        if not self._rate_ok(
                self._tenant_hits, _ns + ":tenant_write",
                RATE_LIMITS["tenant_write"]["limit"],
                RATE_LIMITS["tenant_write"]["window_seconds"]):
            return self._send_rate_limited(
                "tenant_write", self._last_retry)
        qs = parse_qs(parsed.query)
        key_id = (qs.get("key_id") or [None])[0]
        if not key_id:
            return self._send(400, {"error": "key_id_required"})
        return self._send(200, {
            "revoked": STORE.tenant_revoke_receipt_key(
                _ns, key_id),
            "namespace": _ns, "key_id": key_id})

def _drop_privileges(db_path):
    """Chown the DB volume files to uid/gid 10001 and drop root.

    Audit residual (Dec 27, 2026): the registry image creates the
    `app` user but the volume is root-owned, so a bare `USER app`
    would break /data writes. Dropping here instead works in both
    deploy shapes: the gzip-embedded loader on a stock python image
    (starts as root, chowns, drops) and the Dockerfile image (same).
    No-op when not root, when REGISTRY_DROP_PRIVILEGES=0, or when the
    DB is not under /data (local/dev/tests). Fail-open: any error
    leaves the process as-is rather than refusing to serve.
    """
    if os.environ.get("REGISTRY_DROP_PRIVILEGES", "1") == "0":
        return
    try:
        if os.geteuid() != 0:
            return
    except AttributeError:
        return
    db_dir = os.path.dirname(os.path.abspath(db_path))
    if not (db_dir == "/data" or db_dir.startswith("/data/")):
        return
    try:
        for name in os.listdir(db_dir):
            try:
                os.chown(os.path.join(db_dir, name), 10001, 10001)
            except OSError:
                pass
        os.chown(db_dir, 10001, 10001)
        os.setgroups([])
        os.setgid(10001)
        os.setuid(10001)
        print("[registry] dropped privileges to uid 10001", flush=True)
    except OSError as exc:
        print(f"[registry] privilege drop failed, continuing: {exc}",
              flush=True)


def main():
    assert_topup_pay_to()
    global STORE
    db_path = os.environ.get("REGISTRY_DB", "").strip()
    if not db_path:
        if os.path.isdir("/data"):
            db_path = "/data/registry.sqlite3"
        else:
            db_path = os.path.join(
                os.path.dirname(os.path.abspath(__file__)),
                ".registry", "registry.sqlite3")
    _drop_privileges(db_path)
    STORE = Store(db_path)
    if (os.environ.get("UPTIME_PROBES_DISABLED") != "1"
            and os.environ.get("SLA_SAMPLER_DISABLED") != "1"):
        def _sla_sampler():
            time.sleep(5)
            while True:
                try:
                    uptime_snapshot()
                except Exception:
                    pass
                time.sleep(300)
        threading.Thread(target=_sla_sampler,
                         daemon=True).start()
    if os.environ.get("FINALITY_SWEEP_DISABLED") != "1":
        def _finality_sweeper():
            time.sleep(20)
            while True:
                try:
                    STORE.finality_sweep_once()
                except Exception:
                    pass
                time.sleep(300)
        threading.Thread(target=_finality_sweeper,
                         daemon=True).start()
    if os.environ.get("HITS_RETENTION_DISABLED") != "1":
        def _hits_pruner():
            # Hits retention (Dec 27, 2026, item 3): first run
            # shortly after boot (clears the pre-retention
            # backlog in batches), then hourly. Failures are
            # swallowed and retried next hour; the prune is
            # idempotent and tenant data is never touched.
            time.sleep(30)
            while True:
                try:
                    STORE.prune_hits_once()
                except Exception:
                    pass
                time.sleep(3600)
        threading.Thread(target=_hits_pruner,
                         daemon=True).start()
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"shared registry listening on :{port} (db {db_path})",
          flush=True)
    server.serve_forever()

if __name__ == "__main__":
    main()
