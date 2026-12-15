#!/usr/bin/env bash
# Time pgBadger on the benchmark corpus. Writes <name>.json and <name>.time
# into $OUT. Run on an otherwise idle machine.
set -euo pipefail
CORPUS=${CORPUS:-corpus}
OUT=${OUT:-bench/results}
P='%m [%p] user=%u,db=%d,app=%a,client=%h '
mkdir -p "$OUT"
run() {
  local name=$1; shift
  /usr/bin/time -v pgbadger -q "$@" -x json -o "$OUT/$name.json" 2> "$OUT/$name.time"
  grep -E "Elapsed|Maximum resident" "$OUT/$name.time" | sed "s/^/$name: /"
}
run pgb_stderr_j1 -j 1 -f stderr -p "$P" "$CORPUS/full.log"
run pgb_stderr_j2 -j 2 -f stderr -p "$P" "$CORPUS/full.log"
run pgb_csv_j1    -j 1 -f csv "$CORPUS/full.csv"
run pgb_gz_j2     -j 2 -f stderr -p "$P" "$CORPUS/full.log.gz"
