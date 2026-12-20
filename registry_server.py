#!/usr/bin/env python3
"""
Shared settlement registry for multi-server x402 services.

One small service (a single process, SQLite on a persistent disk)
holding the used-settlement records of ALL the payment rails /
server instances behind one x402 API, so receipt retrieval, replay
checks and call counts are global instead of per-machine.

Why this exists: if each server instance keeps its own local
``used_settlements.jsonl`` on its own disk, then on a multi-instance
deployment a caller's first ``GET /receipt`` lookup — or a replay
check for an already-settled payment — can land on a machine that
has never seen the record, and the answer comes back wrong ("not
found", or worse, "not used yet"). The servers still keep their
local registries as the fast path and write through to this
service; a lookup or replay check that misses locally consults this
service before answering.

This service is never on the settlement path: if it is down, the
servers fall back to their local registries, and the payment
schemes' on-chain single-use property still refuses a second
settlement of the same payment.

Authentication: every endpoint except ``GET /health`` requires a
shared secret in the ``X-Registry-Secret`` header, compared in
constant time against the ``REGISTRY_SECRET`` environment variable
(supply it via your platform's secret store; never hard-code it,
never commit it). The secret authenticates the RAIL SERVERS, not
callers: caller-facing receipt retrieval still requires the payer
to present the original payment header to the rail, exactly as
before — this service stores records, it does not vouch for
callers.

Endpoints (JSON in/out):
  GET  /health                     -> {"ok": true, ...} (no auth)
  POST /records                    -> record a settled call
       body: {fingerprint, settlement_hash, call_id, ts, network,
              resource, receipt}   -> {"stored": bool}
  GET  /records?key=<k>            -> {"record": {...}} | 404
       (key may be a fingerprint, call ID or settlement hash)
  GET  /used?fingerprint=<fp>      -> {"used": bool}
  POST /attempts                   -> note a first presentation
       body: {fingerprint, rail, epoch} -> {"noted": bool}
  GET  /settlements?rail=<rail>    -> {"records": [{fingerprint, ts}]}
  GET  /attempts-map?rail=<rail>   -> {"attempts": {fp: epoch}}
  GET  /counts?rail=<rail>         -> per-window counts (24h / 7d /
       30d / all-time): exercised, settled, receipts issued, and
       receipts verified (always null here — verification happens
       client-side and is not observable by the registry; it is
       reported as null rather than estimated).

Storage: SQLite at $REGISTRY_DB (default /data/registry.sqlite3 if
/data exists, else ./.registry/registry.sqlite3 next to this file).
Records are keyed by payment fingerprint; the rail is derived from
the record's CAIP-2 network id with the prefix table below — adapt
that table to your own rails.

Configuration (environment variables):
  REGISTRY_SECRET   required; shared secret for the rail servers
  REGISTRY_DB       SQLite path (optional, see above)
  PORT              listen port (default 8080)

Pure standard library. Run:  python3 registry_server.py
"""

import hmac
import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

# Example CAIP-2 network-prefix -> rail-name mapping. Adapt to the
# networks your own service settles on.
_RAIL_BY_NETWORK_PREFIX = (
    ("eip155:8453", "base"),
    ("eip155:137", "polygon"),
    ("solana:", "solana"),
    ("xrpl:", "xrpl"),
    ("cardano:", "cardano"),
)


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
            " network TEXT, resource TEXT, rail TEXT, receipt TEXT)")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_records_tx"
            " ON records(settlement_hash)")
        self._db.execute(
            "CREATE INDEX IF NOT EXISTS idx_records_call"
            " ON records(call_id)")
        self._db.execute(
            "CREATE TABLE IF NOT EXISTS attempts ("
            " fingerprint TEXT PRIMARY KEY, rail TEXT, epoch REAL)")
        self._db.commit()

    def record(self, rec):
        rail = rec.get("rail") or rail_for_network(rec.get("network"))
        with self._lock:
            cur = self._db.execute(
                "INSERT OR IGNORE INTO records (fingerprint,"
                " settlement_hash, call_id, ts, network, resource,"
                " rail, receipt) VALUES (?,?,?,?,?,?,?,?)",
                (rec.get("fingerprint"), rec.get("settlement_hash"),
                 rec.get("call_id"), rec.get("ts"),
                 rec.get("network"), rec.get("resource"), rail,
                 rec.get("receipt")))
            self._db.commit()
            return cur.rowcount > 0

    def lookup(self, key):
        if not key:
            return None
        with self._lock:
            row = self._db.execute(
                "SELECT fingerprint, settlement_hash, call_id, ts,"
                " network, resource, rail, receipt FROM records"
                " WHERE fingerprint=? OR call_id=? OR settlement_hash=?"
                " LIMIT 1", (key, key, key)).fetchone()
        if not row:
            return None
        return {
            "fingerprint": row[0], "settlement_hash": row[1],
            "call_id": row[2], "ts": row[3], "network": row[4],
            "resource": row[5], "rail": row[6], "receipt": row[7],
        }

    def is_used(self, fingerprint):
        with self._lock:
            row = self._db.execute(
                "SELECT 1 FROM records WHERE fingerprint=? LIMIT 1",
                (fingerprint,)).fetchone()
        return row is not None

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
        records = self.settlements(rail)
        out = {}
        for name, span in windows:
            cutoff = None if span is None else now - span
            ex = sum(1 for e in attempts.values()
                     if cutoff is None or e >= cutoff)
            st = 0
            for rec in records:
                e = _epoch_of(rec.get("ts"))
                if cutoff is None or (e is not None and e >= cutoff):
                    st += 1
            out[name] = {
                "exercised": ex, "settled": st,
                "receipts_issued": st, "receipts_verified": None,
            }
        return out


STORE = None
SECRET = os.environ.get("REGISTRY_SECRET", "").strip()


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *args):  # keep logs quiet
        pass

    def _send(self, code, obj):
        body = json.dumps(obj, separators=(",", ":")).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authed(self):
        if not SECRET:
            return False
        presented = self.headers.get("X-Registry-Secret") or ""
        return hmac.compare_digest(presented, SECRET)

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

    def do_GET(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if path == "/health":
            return self._send(200, {
                "ok": True,
                "service": "x402 shared settlement registry",
            })
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        qs = parse_qs(parsed.query)
        if path == "/records":
            rec = STORE.lookup((qs.get("key") or [None])[0])
            if rec is None:
                return self._send(404, {"error": "not_found"})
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
                "service": "x402 call counts (shared registry)",
                "rail": rail,
                "generated_at": datetime.fromtimestamp(
                    time.time(), tz=timezone.utc).strftime(
                    "%Y-%m-%dT%H:%M:%SZ"),
                "windows": STORE.counts(rail),
            })
        return self._send(404, {"error": "not_found"})

    def do_POST(self):
        parsed = urlparse(self.path)
        path = parsed.path.rstrip("/") or "/"
        if not self._authed():
            return self._send(401, {"error": "unauthorized"})
        obj = self._body()
        if obj is None:
            return self._send(400, {"error": "json_object_required"})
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
        return self._send(404, {"error": "not_found"})


def main():
    global STORE
    db_path = os.environ.get("REGISTRY_DB", "").strip()
    if not db_path:
        if os.path.isdir("/data"):
            db_path = "/data/registry.sqlite3"
        else:
            db_path = os.path.join(
                os.path.dirname(os.path.abspath(__file__)),
                ".registry", "registry.sqlite3")
    STORE = Store(db_path)
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"shared registry listening on :{port} (db {db_path})",
          flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
