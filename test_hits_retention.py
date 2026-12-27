#!/usr/bin/env python3
"""Hits retention/rollup test (Dec 27, 2026, item 3). Synthetic DB:
old anonymous bulk rolls up+deletes; payer/free-sample/paid-kind and
tenant records preserved; attribution/funnel long-window counts exact."""
import importlib.util, os, sqlite3, sys, tempfile, time

HERE = os.path.dirname(os.path.abspath(__file__))
spec = importlib.util.spec_from_file_location(
    "reg", os.path.join(HERE, "registry_server.py"))
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)

now = time.time(); old = now - 5 * 86400; recent = now - 3600
with tempfile.TemporaryDirectory() as td:
    db = os.path.join(td, "r.sqlite3")
    s = m.Store(db)
    rows = [
        # (epoch, rail, src, endpoint, payer, kind)
        (old, "base", "none", "/a", None, None),
        (old, "base", "none", "/a", None, None),
        (old, "base", "idx402", "/b", None, "unpaid_402"),
        (old, "solana", "none", "/c", None, "discovery"),
        (old, "base", "none", "/a", "0xPAYER", None),          # keep
        (old, "base", "free-sample", "/a", "0xSAMPLE", None),  # keep
        (old, "base", "none", "/a", None, "paid_success"),     # keep
        (recent, "base", "none", "/a", None, None),            # keep
    ]
    s._db.executemany(
        "INSERT INTO hits (epoch,rail,src,endpoint,payer,kind)"
        " VALUES (?,?,?,?,?,?)", rows)
    s._db.execute(
        "INSERT INTO tenant_records (tenant,fingerprint)"
        " VALUES ('pulseworks-x402','fp1')")
    s._db.commit()
    a0, f0 = s.attribution(24 * 30), s.funnel(24 * 30)
    r = s.prune_hits_once(now=now)
    assert r["pruned"] == 4, r
    st = s.hits_retention_status()
    assert st["raw_hits"] == 4 and st["rollup_hits_total"] == 4, st
    assert st["preserved_raw_hits"] == 3, st
    assert s.prune_hits_once(now=now)["pruned"] == 0
    a1, f1 = s.attribution(24 * 30), s.funnel(24 * 30)
    assert a1["hits_total"] == a0["hits_total"] == 8, (a0, a1)
    assert a1["hits_by_src"] == a0["hits_by_src"], (a0, a1)
    assert f1["stages"] == f0["stages"], (f0, f1)
    assert f1["legacy_hits_excluded"] == f0["legacy_hits_excluded"]
    c = sqlite3.connect(db)
    assert c.execute("SELECT COUNT(*) FROM tenant_records"
                     " WHERE tenant='pulseworks-x402'"
                     ).fetchone()[0] == 1
    assert c.execute("PRAGMA integrity_check").fetchone()[0] == "ok"
print("PASS hits retention/rollup")
