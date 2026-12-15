#!/bin/bash
for i in $(seq 1 40); do
  psql -h "${PGHOST:-/tmp/pg}" -U postgres -d bench -qc "BEGIN; LOCK TABLE pgbench_branches IN ACCESS EXCLUSIVE MODE; SELECT pg_sleep(0.3); COMMIT;" &
  sleep 0.05
  psql -h "${PGHOST:-/tmp/pg}" -U postgres -d bench -qc "SELECT count(*) FROM pgbench_branches;" >/dev/null
  wait
done
