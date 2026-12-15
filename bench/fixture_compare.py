#!/usr/bin/env python3
"""Print pgBadger vs pglens headline numbers for one fixture."""
import json, sys
name, a, b = sys.argv[1:4]
try:
    pgb = json.load(open(a))
except Exception as e:
    print(f"{name:18} pgBadger failed: {e}"); sys.exit(0)
pgl = json.load(open(b))
ov = pgl["overview"]
RELABELED = ("still waiting", "database system was", "database system is", "could not receive data",
             "incomplete startup packet", "unexpected EOF on client connection")
def g(d, *ks, default=0):
    for k in ks:
        if not isinstance(d, dict) or k not in d: return default
        d = d[k]
    return d
ei = g(pgb, "error_info", "postgres", default={}) or {}
real_err = sum(v["count"] for k, v in ei.items() if not any(r in k for r in RELABELED))
dbi = g(pgb, "database_info", "postgres", default={}) or {}
pairs = [
    ("queries", g(pgb, "overall_stat", "queries_number"), ov["queries"]),
    ("query ms", round(sum(v.get("duration", 0) for v in dbi.values()), 2), round(ov["queries_total_ms"], 2)),
    ("errors", real_err, ov["errors"]),
    ("connections", g(pgb, "connection_info", "postgres", "count"), ov["connections"]),
    ("sessions", g(pgb, "session_info", "postgres", "count"), ov["sessions"]),
    ("temp files", g(pgb, "tempfile_info", "postgres", "count"), ov["temp_files"]),
    ("temp bytes", g(pgb, "tempfile_info", "postgres", "size"), ov["temp_bytes"]),
    ("autovacuum", g(pgb, "autovacuum_info", "postgres", "count"), ov["autovacuum_runs"]),
    ("autoanalyze", g(pgb, "autoanalyze_info", "postgres", "count"), ov["autoanalyze_runs"]),
]
p = pgl.get("pgbouncer") or {}
if p or g(pgb, "pgb_connection_info", "count"):
    pairs += [
        ("pgb logins", g(pgb, "pgb_connection_info", "count"), p.get("logins", 0)),
        ("pgb closes (client+server)", g(pgb, "pgb_session_info", "count"), sum(c["count"] for c in p.get("close_reasons", []) + p.get("server_close_reasons", []))),
        ("pgb errors", sum(v.get("count", 0) for v in (g(pgb, "pgb_error_info", default={}) or {}).values() if isinstance(v, dict)), sum(e["count"] for e in p.get("errors", []))),
    ]
diffs = [(k, x, y) for k, x, y in pairs if (x or 0) != (y or 0) and not (isinstance(x, float) and abs(x - y) < 0.01)]
shown = ", ".join(f"{k} {y}" for k, x, y in pairs if y)
status = "OK  " if not diffs else "DIFF"
print(f"{status} {name:16} {shown}")
for k, x, y in diffs:
    print(f"       {k}: pgBadger={x} pglens={y}")
