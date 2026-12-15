# pglens

[![crates.io](https://img.shields.io/crates/v/pglens.svg)](https://crates.io/crates/pglens) [![CI](https://github.com/AusafKhan144/pglens/actions/workflows/ci.yml/badge.svg)](https://github.com/AusafKhan144/pglens/actions/workflows/ci.yml)

A fast PostgreSQL log analyzer written in Rust. It reads the same logs as
[pgBadger](https://github.com/darold/pgbadger), with the same `postgresql.conf`
settings, and produces the same core numbers more than 100x faster. Output is a
text summary, JSON, a single self-contained HTML report, Parquet tables, or a
state file you can merge later.

It reads stderr (any `log_line_prefix`, detected automatically), csvlog,
jsonlog, syslog/journald, Amazon RDS, Google Cloud SQL and AlloyDB exports, and
PgBouncer logs, plain or compressed with gzip, zstd, xz, bzip2 or lz4.

```
$ pglens postgresql.log -o report.html -o -
pglens: postgresql.log: log_line_prefix looks like '%m [%p] user=%u,db=%d,app=%a,client=%h ' (pass -p to set it)
pglens 0.2.0  ·  2026-12-15 04:59:29.604 PKT → 2026-12-15 05:02:41.802 PKT
5,291,456 lines, 801.0 MiB

Queries               2,165,286   total 5.7 min
Unique queries               36
Errors                    1,200
Connections                 394
Sessions                    394   total 10.1 min
...
pglens: 5,291,456 lines, 839.9 MB in 1.00 s (841 MB/s, 2 threads)
```

## Benchmarks

Measured on one corpus: an 840 MB stderr log (5.29 million lines, 2.17 million
queries) from PostgreSQL 16.15 under pgbench, with errors, lock waits, temp
files, checkpoints and autovacuum mixed in. The same run also wrote csvlog and
jsonlog copies.

Machine: a 2-vCPU cloud VM with 8 GB RAM, Ubuntu 24.04. Versions: pgBadger 12.4,
pglens 0.1.0. pglens times are the mean of 5 hyperfine runs after a warm-up.
pgBadger times are single runs, since each takes minutes. The page cache was
warm for both.

| Input | pgBadger, 1 core | pgBadger, 2 cores | pglens, 1 thread | pglens, 2 threads |
| --- | --- | --- | --- | --- |
| stderr | 218.2 s | 128.0 s | 1.59 s | 0.95 s |
| csvlog | 202.2 s | not supported | 1.65 s | 0.96 s |
| jsonlog | 224.2 s | not timed | 4.04 s | 2.33 s |
| stderr, gzip | 228.3 s (`-j 2` still runs on 1 core) | not supported | 1.63 s | 1.19 s |

On one core each, pglens is 137x faster on stderr, 123x on csvlog, 140x on gzip
and 55x on jsonlog (where JSON decoding dominates). At two cores on stderr it
is 134x faster (128.0 s vs 0.95 s), about 880 MB/s.

Peak memory was about 32 MB for pgBadger and 55 MB (1 thread) to 97 MB
(2 threads) for pglens. pglens trades some memory for speed: each worker holds
an 8 MB chunk plus its own aggregates.

These are numbers from one machine and one synthetic workload. Run the scripts
in `bench/` on your own logs before quoting them.

## Same numbers as pgBadger

`bench/parity.py` compares pgBadger's JSON output with pglens's on the same log.
On the benchmark corpus, all 29 checks match exactly for stderr and for csvlog,
and 28 of 29 for jsonlog (see the last bullet below):

- query count, total query time, and counts per type (select, insert, update, tcl, ddl, copy, others)
- number of normalized queries and the call counts of the top 15
- connections, sessions and total session time
- temp file count, total bytes and largest file
- lock waits and total wait time per lock type
- errors, checkpoint buffers and WAL files, autovacuum and autoanalyze runs

### pgBadger's own test fixtures

`bench/fixtures.sh` runs pgBadger (from a checkout of its repo) and pglens on
15 of pgBadger's test fixtures and compares queries, query time, errors,
connections, sessions, temp files, autovacuum, and PgBouncer logins and closes.
14 of 15 match exactly:

| Fixture | Format | Result |
| --- | --- | --- |
| alloydb_lines.json, alloydb_pretty.json | AlloyDB Cloud Logging export | match (4 queries, 1,057.75 ms, 2 errors) |
| cloudsql_pretty.json | Cloud SQL export, JSON array | match |
| cloudsql.log.gz | Cloud SQL export, one entry per line | 1 difference, see below |
| pg-syslog.1.bz2, pg-syslog.2.gz | syslog | match (59,871 queries) |
| rds.log.bz2, interleaved_backends.log | RDS | match (114,594 queries) |
| light.postgres.log.bz2, queryid.log.gz, tempfile_*.log | stderr, other prefixes | match |
| pg_vacuums.log.gz | stderr | match (2,094 autovacuum, 1,450 autoanalyze) |
| pgbouncer.log.gz, pgbouncer.1.21.log.gz | PgBouncer 1.9 and 1.21 | match (63,943 and 49,626 logins) |

Where pglens deliberately differs from pgBadger:

- **Errors are errors.** pgBadger counts some LOG lines as errors: lock-wait
  "still waiting" messages, "incomplete startup packet", "unexpected EOF on
  client connection" and notices like "database system was shut down". pglens
  counts only ERROR, FATAL and PANIC and reports lock waits separately. The
  parity scripts reconstruct pgBadger's total from both.
- **Decimals normalize to one `?`.** pgBadger turns `pg_sleep(0.3)` into
  `pg_sleep(?.?)`; pglens writes `pg_sleep(?)`. Grouping is unchanged.
- **`b-2` becomes `b-?`.** pgBadger's regex leaves a number after a minus sign
  that follows an identifier.
- **A FATAL during startup.** In `cloudsql.log.gz`, pgBadger drops one
  `FATAL: the database system is starting up` line; pglens counts it (4 FATAL
  lines in the log, 4 errors reported).
- **PgBouncer server closes** are reported in their own table. pgBadger adds
  them to client sessions; the fixture script compares the sum.
- **jsonlog largest temp file.** From the jsonlog copy, pgBadger 12.4 reports a
  3.59 GB largest temp file, while its own stderr and csvlog reports of the same
  run say 14.0 MB. pglens reports 14.0 MB for all three formats.

## Install

```
cargo install pglens
```

Or download a prebuilt binary for Linux (x86_64, ARM), macOS (Intel, Apple
Silicon) or Windows from the
[releases page](https://github.com/AusafKhan144/pglens/releases), or use Docker:

```
docker run --rm -v /var/log/postgresql:/logs ghcr.io/ausafkhan144/pglens /logs/postgresql.log -o /logs/report.html
```

One binary, no Perl or other runtime.

## Usage

```
pglens [OPTIONS] <FILES>...

Input
  -f, --format <F>        auto (default, per file) | stderr | csv | json | rds | syslog | gcp | pgbouncer
  -p, --prefix <PREFIX>   your log_line_prefix; detected automatically when omitted
      --year <YEAR>       year for syslog timestamps (default: this year)

Output
  -o, --output <FILE>     .html, .json, .txt or .pglens (state); "-" prints the summary; repeatable
  -x, --extension <EXT>   html | json | text | state: write out.<ext> when no -o is given
  -O, --outdir <DIR>      directory for outputs
      --parquet <DIR>     write queries, minutes, errors, slowest and temp_files tables
  -t, --top <N>           rows in each top-N list (default 20)

Modes
  -I, --incremental       per-day and per-week reports under --outdir, resuming each run
  -R, --retention <N>     incremental mode: keep N weeks
      --follow            keep reading a growing log and refresh the outputs
      --refresh <SECS>    seconds between refreshes (default 10)
      --group-by <G>      normalized (default) | query-id (uses %Q / query_id)

Filters
  -d, --dbname / -u, --dbuser / -N, --appname     only these (comma-separated)
      --exclude-db / --exclude-user / --exclude-appname
  -b, --begin / -e, --end "YYYY-MM-DD HH:MM:SS"

  -j, --jobs <N>          worker threads (default: all cores)
  -q, --quiet
```

Most pgBadger flags work the same way (`-f`, `-p`, `-o`, `-x`, `-O`, `-I`,
`-R`, `-j`, `-t`, `-d`, `-u`, `-N`, `-b`, `-e`, `--exclude-*`).

Examples:

```
pglens /var/log/postgresql/*.log -o report.html                 # prefix detected
pglens -p '%t [%p]: user=%u,db=%d ' postgresql.log -o report.html
pglens postgresql.csv postgresql.json -o report.json             # csvlog + jsonlog
pglens -f rds postgresql.log.2026-12-15-10 -o report.html        # RDS / Aurora
pglens alloydb-export.json -o report.html                         # gcloud logging read --format=json
pglens /var/log/syslog --year 2026 -o report.html                 # syslog
pglens pgbouncer.log postgresql.log -o report.html                # one report for both
pglens logs/*.gz logs/*.zst logs/*.xz -o report.html             # compressed
zcat old.log.gz | pglens - -o -                                   # stdin
```

### Incremental reports from cron

```
pglens -I -O /var/www/pglens -R 8 /var/log/postgresql/postgresql.log
```

Each run reads only what was added since the last one (tracked per file in
`.pglens/last_parsed.json`; a rotated file is read from the start), merges it
into per-day state files, and rewrites `YYYY/MM/DD/index.html`,
`YYYY/week-WW/index.html` and a top-level `index.html`. A line still being
written is left for the next run.

### Live mode

```
pglens --follow --refresh 5 /var/log/postgresql/postgresql.log -o /var/www/live.html
```

Reads the whole file, then keeps reading new lines and rewrites the outputs
when something changed. Only whole records are parsed, so a statement that is
still being written is never split. Rotation and truncation are handled.

### State files and Parquet

```
pglens monday.log -o monday.pglens
pglens tuesday.log -o tuesday.pglens
pglens monday.pglens tuesday.pglens -o both-days.html      # merged
pglens postgresql.log --parquet out/                        # then: duckdb -c "select * from 'out/queries.parquet' order by total_ms desc limit 10"
```

### PostgreSQL settings

Same as pgBadger:

```
log_line_prefix = '%m [%p] user=%u,db=%d,app=%a,client=%h '   # needs a time and a pid escape
log_min_duration_statement = 0
log_checkpoints = on
log_connections = on
log_disconnections = on
log_lock_waits = on
log_temp_files = 0
log_autovacuum_min_duration = 0
lc_messages = 'C'
```

## What it reports

- Overview: queries, unique queries, errors, connections, sessions, temp files, lock waits, checkpoints, autovacuum
- Activity charts with adaptive buckets (1 minute up to 1 day, at most ~120 bars)
- Query types, duration histogram, extended-protocol parse/bind/execute totals
- Top queries by total time, by call count and by average time, each with its slowest example
- The slowest individual queries
- Errors grouped by normalized message, with an example statement
- Lock waits by lock type, temp files and the queries that wrote them, checkpoints, autovacuum/autoanalyze per table
- Workload by database, user, application and client; connections and sessions by database
- PgBouncer: queries per second and client wait over time, logins by database, user and host, why client and server connections closed, warnings and errors

## How it works

```
read ─► split at record boundaries ─► N workers (parse ─► normalize ─► aggregate) ─► merge ─► report
```

- The reader cuts the input into chunks only where a new log record begins.
  A chunk never starts on a continuation line, a DETAIL, or a STATEMENT, so no
  query is lost or split. That's the failure mode of pgBadger's `-j`.
- `log_line_prefix` is compiled once into a matcher; lines are parsed as
  borrowed byte slices without regexes.
- Queries are normalized in one pass, following pgBadger's rules (literals,
  `$n` and `= null` become `?`, `IN (...)` lists collapse), and hashed with xxh3.
- Every aggregate is mergeable, so workers never share state.

## Formats

| Format | Notes |
| --- | --- |
| stderr | any `log_line_prefix` incl. `%q` and `%Q`; common prefixes detected automatically, unknown ones parsed heuristically |
| csvlog, jsonlog | query_id read when present |
| RDS / Aurora | `-f rds` preset, or detected |
| syslog, journald, rsyslog RFC 3339 | continuation lines joined per backend, `#011` tabs restored |
| Cloud SQL, AlloyDB | `gcloud logging read --format=json` arrays and one-entry-per-line sink exports; AlloyDB source locations removed |
| PgBouncer 1.9 to 1.21+ | logins, server connections, close reasons, stats lines, errors |
| gzip, zstd, xz, bzip2, lz4, stdin | detected from the file's first bytes |

## Roadmap

- Heroku logplex and CloudNativePG JSON
- Optional pg_query normalization behind a cargo feature
- HTML report sections pgBadger has that pglens lacks: per-hour query tables, prepared-statement parameters, EXPLAIN plans from auto_explain

## Reproduce the benchmarks

```
CORPUS=corpus bench/gen_corpus.sh        # needs Postgres, psql, pgbench
cargo build --release
CORPUS=corpus bench/run_pglens.sh        # needs hyperfine
CORPUS=corpus bench/run_pgbadger.sh      # needs pgbadger
target/release/pglens -p '%m [%p] user=%u,db=%d,app=%a,client=%h ' corpus/full.log -o pglens.json
python3 bench/parity.py bench/results/pgb_stderr_j1.json pglens.json
git clone https://github.com/darold/pgbadger /tmp/pgbadger
PGBADGER=/tmp/pgbadger bench/fixtures.sh            # pgBadger's own fixtures
```

The benchmark table above was measured with v0.1.0. v0.2.0 adds the formats and
modes in this README; on the same host and log it runs at the same speed
(1.012 s vs 1.014 s, 2 threads, mean of 6 runs).

## License

MIT
