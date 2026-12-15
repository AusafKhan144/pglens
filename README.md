# pglens

A fast PostgreSQL log analyzer written in Rust. It reads the same logs as
[pgBadger](https://github.com/darold/pgbadger), with the same `postgresql.conf`
settings, and produces the same core numbers more than 100x faster. Output is a
text summary, a JSON report, or a single self-contained HTML report.

```
$ pglens -p '%m [%p] user=%u,db=%d,app=%a,client=%h ' postgresql.log -o report.html -o -
pglens 0.1.0  ·  2026-12-15 04:59:29.604 PKT → 2026-12-15 05:02:41.802 PKT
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

Where pglens deliberately differs from pgBadger:

- **Errors are errors.** pgBadger counts some LOG lines as errors: lock-wait
  "still waiting" messages and server notices like "database system was shut
  down". pglens counts only ERROR, FATAL and PANIC and reports lock waits
  separately. The parity script reconstructs pgBadger's total from both.
- **Decimals normalize to one `?`.** pgBadger turns `pg_sleep(0.3)` into
  `pg_sleep(?.?)`; pglens writes `pg_sleep(?)`. Grouping is unchanged.
- **`b-2` becomes `b-?`.** pgBadger's regex leaves a number after a minus sign
  that follows an identifier.
- **jsonlog largest temp file.** From the jsonlog copy, pgBadger 12.4 reports a
  3.59 GB largest temp file, while its own stderr and csvlog reports of the same
  run say 14.0 MB. pglens reports 14.0 MB for all three formats.

## Install

```
cargo install --path .
```

This gives one static binary with no Perl or other runtime.

## Usage

```
pglens [OPTIONS] <FILES>...

  -f, --format <auto|stderr|csv|json|rds>  input format (default: auto)
  -p, --prefix <PREFIX>      your log_line_prefix, for stderr logs (default: "%m [%p] ")
  -o, --output <FILE>        .html, .json or .txt; "-" prints the text summary
  -j, --jobs <N>             worker threads (default: all cores)
      --top <N>              rows in each top-N list (default: 20)
      --chunk-mb <MB>        chunk size per worker (default: 8)
```

Examples:

```
pglens -p '%t [%p]: user=%u,db=%d ' /var/log/postgresql/*.log -o report.html
pglens postgresql.csv -o report.json                      # csvlog, detected automatically
pglens -f rds postgresql.log.2026-12-15-10 -o report.html  # RDS / Aurora prefix preset
zcat old.log.gz | pglens -p '%m [%p] ' - -o -             # stdin
pglens logs/*.log.gz logs/*.log.zst -o report.html        # gzip and zstd read natively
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
- Lock waits by lock type, temp files, checkpoints, autovacuum/autoanalyze per table
- Workload by database, user, application and client; connections and sessions by database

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

| Format | Status |
| --- | --- |
| stderr with any `log_line_prefix` (including `%q`) | yes |
| csvlog | yes |
| jsonlog | yes |
| RDS / Aurora prefix preset | yes |
| gzip, zstd (and stdin) | yes |
| syslog, PgBouncer, Cloud Logging JSON | planned |

## Roadmap

- Incremental mode with saved state files (daily, weekly reports)
- Parquet export for DuckDB and BigQuery
- `--follow` live mode
- Cloud Logging JSON (AlloyDB, Cloud SQL), syslog, PgBouncer logs
- Grouping by `query_id` when the log has it; optional pg_query normalization

## Reproduce the benchmarks

```
CORPUS=corpus bench/gen_corpus.sh        # needs Postgres, psql, pgbench
cargo build --release
CORPUS=corpus bench/run_pglens.sh        # needs hyperfine
CORPUS=corpus bench/run_pgbadger.sh      # needs pgbadger
target/release/pglens -p '%m [%p] user=%u,db=%d,app=%a,client=%h ' corpus/full.log -o pglens.json
python3 bench/parity.py bench/results/pgb_stderr_j1.json pglens.json
```

## License

MIT
