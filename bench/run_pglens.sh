#!/usr/bin/env bash
# Time pglens on the benchmark corpus with hyperfine.
set -euo pipefail
CORPUS=${CORPUS:-corpus}
OUT=${OUT:-bench/results}
B=${PGLENS:-target/release/pglens}
P='%m [%p] user=%u,db=%d,app=%a,client=%h '
mkdir -p "$OUT"
hyperfine -N --warmup 1 --runs 5 --export-json "$OUT/pglens.json" \
  -n "stderr 1 thread"  "$B -q -j 1 -p '$P' $CORPUS/full.log -o /tmp/pglens.json" \
  -n "stderr 2 threads" "$B -q -j 2 -p '$P' $CORPUS/full.log -o /tmp/pglens.json" \
  -n "csvlog 2 threads" "$B -q -j 2 $CORPUS/full.csv -o /tmp/pglens.json" \
  -n "jsonlog 2 threads" "$B -q -j 2 $CORPUS/full.json -o /tmp/pglens.json" \
  -n "stderr.gz 2 threads" "$B -q -j 2 -p '$P' $CORPUS/full.log.gz -o /tmp/pglens.json"
