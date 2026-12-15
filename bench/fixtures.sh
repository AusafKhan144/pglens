#!/usr/bin/env bash
# Compare pglens with pgBadger on pgBadger's own test fixtures.
# usage: PGBADGER=/path/to/pgbadger-repo bench/fixtures.sh
set -uo pipefail
PGB=${PGBADGER:?set PGBADGER to a pgbadger checkout}
B=${PGLENS:-target/release/pglens}
OUT=${OUT:-/tmp/pglens-fixtures}
mkdir -p "$OUT"
F=$PGB/t/fixtures
run() { # name, file, pgbadger args, pglens args
  local name=$1 file=$2 pa=$3 la=$4
  (cd "$PGB" && eval perl pgbadger -q --no-fork -x json -o "$OUT/$name.pgb.json" $pa "$file") 2>/dev/null
  eval "$B" -q -o "$OUT/$name.pgl.json" $la "$file"
  python3 "$(dirname "$0")/fixture_compare.py" "$name" "$OUT/$name.pgb.json" "$OUT/$name.pgl.json"
}
run alloydb_lines     "$F/alloydb_lines.json"          "-p '%m [%p]: [%l-1] db=%d,user=%u '" ""
run alloydb_pretty    "$F/alloydb_pretty.json"         "-p '%m [%p]: [%l-1] db=%d,user=%u '" ""
run cloudsql_pretty   "$F/cloudsql_pretty.json"        "-p '%m [%p]: [%l-1] db=%d,user=%u,host=%h '" ""
run cloudsql_lines    "$F/cloudsql.log.gz"             "" ""
run syslog_1          "$F/pg-syslog.1.bz2"             "" "--year 2019"
run syslog_2          "$F/pg-syslog.2.gz"              "" "--year 2019"
run rds               "$F/rds.log.bz2"                 "-f rds" "-f rds"
run rds_interleaved   "$F/interleaved_backends.log"    "-f rds -p '%t:%r:%u@%d:[%p]:'" "-f rds"
run light_stderr      "$F/light.postgres.log.bz2"      "" ""
run queryid           "$F/queryid.log.gz"              "" ""
run tempfile_multi    "$F/tempfile_multiline_query.log" "-p '%m [%p]: user=%u,db=%d,app=%a,client=%h,xid=%x '" ""
run tempfile_only     "$F/tempfile_only.log.gz"        "" ""
run vacuums           "$F/pg_vacuums.log.gz"           "" ""
run pgbouncer         "$F/pgbouncer.log.gz"            "" ""
run pgbouncer_121     "$F/pgbouncer.1.21.log.gz"       "" ""
