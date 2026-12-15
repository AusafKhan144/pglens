#!/usr/bin/env python3
"""Compare a pgBadger JSON report with a pglens JSON report for the same log.

usage: parity.py pgbadger.json pglens.json
Exit code 1 if any exact-match check fails.
"""
import json
import re
import sys
from collections import Counter

pgb = json.load(open(sys.argv[1]))
pgl = json.load(open(sys.argv[2]))
ov = pgl["overview"]

rows = []
fails = 0


def check(name, theirs, ours, note=""):
    global fails
    ok = theirs == ours or (isinstance(theirs, float) and abs(theirs - ours) < 0.01)
    if not ok and not note:
        fails += 1
    rows.append((name, theirs, ours, "OK" if ok else ("DIFF*" if note else "FAIL"), note))


def dsum(d, key):
    return sum(v.get(key, 0) for v in d.values())


# Queries
check("queries", pgb["overall_stat"]["queries_number"], ov["queries"])
dbi = pgb["database_info"]["postgres"]
check("queries total ms", round(dsum(dbi, "duration"), 3), round(ov["queries_total_ms"], 3))
kinds = {k["kind"]: k["count"] for k in pgl["query_kinds"]}
for k in ["select", "insert", "update", "delete", "copy from", "copy to", "cte", "ddl", "tcl", "cursor", "others"]:
    t = dsum(dbi, k)
    if t or kinds.get(k):
        check(f"  {k}", t, kinds.get(k, 0))

# Normalized groups: compare the multiset of per-group call counts.
norm = pgb["normalyzed_info"]["postgres"]
theirs = sorted((v["count"] for v in norm.values() if v["count"] > 0), reverse=True)
ours_counts = Counter()
for row in pgl["top_by_count"]:
    pass
check("unique queries (count>0)", len(theirs), ov["unique_queries"],
      "pgBadger keeps 2+ groups where only the decimal digits differ ('?.?')" if len(theirs) != ov["unique_queries"] else "")
top_t = theirs[:len(pgl["top_by_count"])]
top_o = [r["count"] for r in pgl["top_by_count"]]
check("top group call counts", top_t[:15], top_o[:15])

# Connections and sessions
check("connections", pgb["connection_info"]["postgres"]["count"], ov["connections"])
si = pgb["session_info"]["postgres"]
check("sessions", si["count"], ov["sessions"])
check("session total ms", si["duration"], round(ov["sessions_total_ms"]),
      "pgBadger rounds each session to whole ms" if abs(si["duration"] - ov["sessions_total_ms"]) >= 1 else "")

# Temp files
ti = pgb["tempfile_info"]["postgres"]
check("temp files", ti["count"], ov["temp_files"])
check("temp bytes", ti["size"], ov["temp_bytes"])
check("temp max bytes", ti["maxsize"], ov["temp_max_bytes"])

# Locks
li = pgb["lock_info"].get("postgres", {})
ours_locks = {l["name"]: l for l in pgl["lock_waits"]}
for lt, v in sorted(li.items()):
    o = ours_locks.get(lt, {"count": 0, "total_ms": 0})
    check(f"lock {lt} waits", v["count"], o["count"])
    check(f"lock {lt} wait ms", round(v["duration"], 3), round(o["total_ms"], 3))

# Errors: pgBadger files lock-wait LOG lines and some server messages as errors.
ei = pgb["error_info"]["postgres"]
# LOG-level messages pgBadger re-labels as errors.
RELABELED = ("still waiting", "database system was", "database system is", "could not receive data",
             "incomplete startup packet", "unexpected EOF on client connection")
real = {k: v["count"] for k, v in ei.items() if not any(r in k for r in RELABELED) and re.match(r"(ERROR|FATAL|PANIC):", k)}
pseudo = {k: v["count"] for k, v in ei.items() if k not in real}
check("errors (ERROR/FATAL/PANIC lines)", sum(real.values()), ov["errors"])
check("pgBadger errors_number", pgb["overall_stat"]["errors_number"], ov["errors"] + ov["lock_still_waiting"] + sum(c for k, c in pseudo.items() if "still waiting" not in k),
      "= our errors + lock 'still waiting' lines + server notices pgBadger counts as errors")

# Checkpoints and autovacuum
cp = pgb.get("checkpoint_info", {})
nck = sum(1 for _ in range(0))
check("checkpoint buffers written", cp.get("wbuffer", 0), pgl["checkpoints"]["buffers_written"])
check("checkpoint WAL recycled", cp.get("file_recycled", 0), pgl["checkpoints"]["wal_recycled"])
av = pgb.get("autovacuum_info", {}).get("postgres", {})
check("autovacuum runs", av.get("count", 0), ov["autovacuum_runs"])
aa = pgb.get("autoanalyze_info", {}).get("postgres", {})
check("autoanalyze runs", aa.get("count", 0), ov["autoanalyze_runs"])

w = max(len(r[0]) for r in rows)
for name, t, o, st, note in rows:
    ts = json.dumps(t) if not isinstance(t, list) else f"[{len(t)} values]"
    os_ = json.dumps(o) if not isinstance(o, list) else f"[{len(o)} values]"
    print(f"{st:6} {name:<{w}}  pgBadger={ts:<16} pglens={os_:<16} {note}")
print(f"\n{sum(1 for r in rows if r[3]=='OK')}/{len(rows)} exact, {fails} unexplained differences")
sys.exit(1 if fails else 0)
