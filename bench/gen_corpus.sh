#!/usr/bin/env bash
# Build the benchmark corpus: a throwaway Postgres cluster with pgBadger's
# recommended logging, driven by pgbench plus scripts that cause errors, lock
# waits and temp files. Writes stderr, csvlog and jsonlog copies to $CORPUS.
# Needs: PostgreSQL server binaries (initdb, pg_ctl), psql, pgbench. Run as root
# (it uses the postgres OS user) or adapt the su calls.
set -euo pipefail
PGBIN=${PGBIN:-/usr/lib/postgresql/16/bin}
CORPUS=${CORPUS:-corpus}
SECS=${SECS:-120}
HERE=$(cd "$(dirname "$0")" && pwd)
D=/tmp/pglens-bench
rm -rf "$D" && mkdir -p "$D/logs" && chown -R postgres "$D" && chmod 700 "$D"
su postgres -c "$PGBIN/initdb -D $D/data --no-locale -E UTF8" > /dev/null
cat >> "$D/data/postgresql.conf" <<CONF
listen_addresses = ''
unix_socket_directories = '$D'
logging_collector = on
log_destination = 'stderr,csvlog,jsonlog'
log_directory = '$D/logs'
log_filename = 'pg'
log_rotation_size = 0
log_rotation_age = 0
log_line_prefix = '%m [%p] user=%u,db=%d,app=%a,client=%h '
log_min_duration_statement = 0
log_checkpoints = on
log_connections = on
log_disconnections = on
log_lock_waits = on
deadlock_timeout = '100ms'
log_temp_files = 0
log_autovacuum_min_duration = 0
lc_messages = 'C'
checkpoint_timeout = '30s'
work_mem = '64kB'
CONF
su postgres -c "$PGBIN/pg_ctl -D $D/data -l $D/server.log start" > /dev/null
sleep 2
C="-h $D -U postgres"
psql $C -qc "CREATE DATABASE bench"
pgbench $C -i -s 10 -q bench
( for i in $(seq 1 300); do psql $C -d bench -f "$HERE/load/errors.sql" > /dev/null 2>&1; sleep 0.3; done ) &
PGHOST=$D "$HERE/load/locks.sh" > /dev/null 2>&1 &
pgbench $C -c 4 -j 2 -T "$SECS" -f "$HERE/load/mixed.sql@1" -b tpcb-like@3 bench > /dev/null
pgbench $C -c 2 -j 1 -T 30 -M extended -b select-only bench > /dev/null
pgbench $C -c 2 -j 1 -T 20 -M prepared -b simple-update bench > /dev/null
psql $C -d bench -qc "VACUUM ANALYZE"
wait
su postgres -c "$PGBIN/pg_ctl -D $D/data stop" > /dev/null
mkdir -p "$CORPUS"
cp "$D/logs/pg" "$CORPUS/full.log"
cp "$D/logs/pg.csv" "$CORPUS/full.csv"
cp "$D/logs/pg.json" "$CORPUS/full.json"
gzip -k -6 -c "$CORPUS/full.log" > "$CORPUS/full.log.gz"
ls -la "$CORPUS"
