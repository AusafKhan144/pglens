//! Turns merged `Stats` into a serializable report and renders it as JSON,
//! plain text or a single self-contained HTML file.

use crate::normalize::Kind;
use crate::stats::{CountDur, Group, HIST_MS, SEVERITIES, Stats};
use ahash::AHashMap;
use serde::Serialize;
use std::fmt::Write;

fn ms(us: u64) -> f64 {
    (us as f64) / 1000.0
}

#[derive(Serialize)]
pub struct Report {
    pub title: String,
    pub tool: &'static str,
    pub version: &'static str,
    pub inputs: Vec<String>,
    pub format: String,
    pub overview: Overview,
    pub query_kinds: Vec<KindRow>,
    pub extended_protocol: Extended,
    pub duration_histogram: Vec<Bucket>,
    pub top_by_total_time: Vec<QueryRow>,
    pub top_by_count: Vec<QueryRow>,
    pub top_by_avg_time: Vec<QueryRow>,
    pub slowest: Vec<SlowRow>,
    pub errors: Vec<ErrRow>,
    pub severities: Vec<NameCount>,
    pub per_minute: Vec<MinuteRow>,
    pub by_database: Vec<NameDur>,
    pub by_user: Vec<NameDur>,
    pub by_application: Vec<NameDur>,
    pub by_client: Vec<NameDur>,
    pub connections_by_database: Vec<NameCount>,
    pub connections_by_user: Vec<NameCount>,
    pub connections_by_host: Vec<NameCount>,
    pub sessions_by_database: Vec<NameDur>,
    pub lock_waits: Vec<NameDur>,
    pub checkpoints: CheckpointOut,
    pub autovacuum: Vec<NameCount>,
    pub autoanalyze: Vec<NameCount>,
    pub temp_file_queries: Vec<TempRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pgbouncer: Option<PgbOut>,
    /// Every normalized query (Parquet export); not repeated in JSON.
    #[serde(skip)]
    pub all_queries: Vec<QueryRow>,
}

#[derive(Serialize)]
pub struct TempRow {
    pub query: String,
    pub files: u64,
    pub bytes: u64,
    pub example: String,
}

#[derive(Serialize)]
pub struct PgbStat {
    pub minute: String,
    pub xacts_per_s: f64,
    pub queries_per_s: f64,
    pub bytes_in_per_s: f64,
    pub bytes_out_per_s: f64,
    pub avg_xact_us: f64,
    pub avg_query_us: f64,
    pub avg_wait_us: f64,
}

#[derive(Serialize)]
pub struct PgbErr {
    pub severity: String,
    pub message: String,
    pub count: u64,
}

#[derive(Serialize)]
pub struct PgbOut {
    pub lines: u64,
    pub logins: u64,
    pub server_connections: u64,
    pub client_session_s: u64,
    pub logins_by_database: Vec<NameCount>,
    pub logins_by_user: Vec<NameCount>,
    pub logins_by_host: Vec<NameCount>,
    pub server_connections_by_database: Vec<NameCount>,
    pub close_reasons: Vec<NameCount>,
    pub server_close_reasons: Vec<NameCount>,
    pub errors: Vec<PgbErr>,
    pub stats: Vec<PgbStat>,
}

#[derive(Serialize)]
pub struct Overview {
    pub lines: u64,
    pub bytes: u64,
    pub first_timestamp: String,
    pub last_timestamp: String,
    pub queries: u64,
    pub queries_total_ms: f64,
    pub unique_queries: usize,
    pub errors: u64,
    pub connections: u64,
    pub sessions: u64,
    pub sessions_total_ms: f64,
    pub temp_files: u64,
    pub temp_bytes: u64,
    pub temp_max_bytes: u64,
    pub lock_waits: u64,
    pub lock_still_waiting: u64,
    pub checkpoints: u64,
    pub autovacuum_runs: u64,
    pub autoanalyze_runs: u64,
}

#[derive(Serialize)]
pub struct KindRow {
    pub kind: &'static str,
    pub count: u64,
    pub total_ms: f64,
}

#[derive(Serialize)]
pub struct Extended {
    pub execute: NameDur,
    pub parse: NameDur,
    pub bind: NameDur,
}

#[derive(Serialize)]
pub struct Bucket {
    pub label: String,
    pub count: u64,
}

#[derive(Serialize, Clone)]
pub struct QueryRow {
    pub query: String,
    pub kind: &'static str,
    pub count: u64,
    pub total_ms: f64,
    pub avg_ms: f64,
    pub min_ms: f64,
    pub max_ms: f64,
    pub slowest_example: String,
}

#[derive(Serialize)]
pub struct SlowRow {
    pub ms: f64,
    pub timestamp: String,
    pub database: String,
    pub user: String,
    pub query: String,
}

#[derive(Serialize)]
pub struct ErrRow {
    pub severity: String,
    pub message: String,
    pub count: u64,
    pub first_seen: String,
    pub example_statement: String,
}

#[derive(Serialize)]
pub struct NameCount {
    pub name: String,
    pub count: u64,
}

#[derive(Serialize)]
pub struct NameDur {
    pub name: String,
    pub count: u64,
    pub total_ms: f64,
}

#[derive(Serialize)]
pub struct MinuteRow {
    pub minute: String,
    pub queries: u64,
    pub total_ms: f64,
    pub errors: u64,
    pub connections: u64,
    pub temp_files: u64,
    pub temp_bytes: u64,
    pub checkpoints: u64,
    pub lock_waits: u64,
}

#[derive(Serialize)]
pub struct CheckpointOut {
    pub count: u64,
    pub buffers_written: u64,
    pub write_s: f64,
    pub sync_s: f64,
    pub total_s: f64,
    pub wal_added: u64,
    pub wal_removed: u64,
    pub wal_recycled: u64,
    pub reasons: Vec<NameCount>,
}

fn name_counts(m: &AHashMap<String, u64>) -> Vec<NameCount> {
    let mut v: Vec<_> = m
        .iter()
        .map(|(k, &c)| NameCount {
            name: display_name(k),
            count: c,
        })
        .collect();
    v.sort_by(|a, b| b.count.cmp(&a.count).then(a.name.cmp(&b.name)));
    v
}

fn name_durs(m: &AHashMap<String, CountDur>) -> Vec<NameDur> {
    let mut v: Vec<_> = m
        .iter()
        .map(|(k, c)| NameDur {
            name: display_name(k),
            count: c.count,
            total_ms: ms(c.us),
        })
        .collect();
    v.sort_by(|a, b| b.total_ms.total_cmp(&a.total_ms).then(a.name.cmp(&b.name)));
    v
}

fn display_name(k: &str) -> String {
    if k.is_empty() {
        "(none)".into()
    } else {
        k.to_owned()
    }
}

fn qrow(g: &Group) -> QueryRow {
    QueryRow {
        query: g.text.clone(),
        kind: g.kind.name(),
        count: g.count,
        total_ms: ms(g.us),
        avg_ms: ms(g.us) / g.count.max(1) as f64,
        min_ms: ms(if g.min_us == u64::MAX { 0 } else { g.min_us }),
        max_ms: ms(g.max_us),
        slowest_example: g.sample.clone(),
    }
}

fn minute_label(k: u64) -> String {
    let s = format!("{k:012}");
    format!(
        "{}-{}-{} {}:{}",
        &s[0..4],
        &s[4..6],
        &s[6..8],
        &s[8..10],
        &s[10..12]
    )
}

pub fn build(st: &Stats, inputs: &[String], format: &str, top: usize) -> Report {
    let mut groups: Vec<&Group> = st.groups.values().collect();
    let top_by = |groups: &mut Vec<&Group>,
                  f: &dyn Fn(&&Group, &&Group) -> std::cmp::Ordering|
     -> Vec<QueryRow> {
        groups.sort_by(|a, b| f(a, b).then(a.text.cmp(&b.text)));
        groups.iter().take(top).map(|g| qrow(g)).collect()
    };
    let by_total = top_by(&mut groups, &|a, b| b.us.cmp(&a.us));
    let by_count = top_by(&mut groups, &|a, b| b.count.cmp(&a.count));
    let by_avg = top_by(&mut groups, &|a, b| {
        (b.us as f64 / b.count as f64).total_cmp(&(a.us as f64 / a.count as f64))
    });

    let mut errors: Vec<ErrRow> = st
        .errors
        .values()
        .map(|e| ErrRow {
            severity: e.severity.clone(),
            message: e.text.clone(),
            count: e.count,
            first_seen: e.first_ts.clone(),
            example_statement: e.sample.clone(),
        })
        .collect();
    errors.sort_by(|a, b| b.count.cmp(&a.count).then(a.message.cmp(&b.message)));

    let mut minutes: Vec<_> = st.minutes.iter().filter(|(k, _)| **k != 0).collect();
    minutes.sort_by_key(|(k, _)| **k);
    let per_minute = minutes
        .into_iter()
        .map(|(k, m)| MinuteRow {
            minute: minute_label(*k),
            queries: m.queries,
            total_ms: ms(m.us),
            errors: m.errors,
            connections: m.connections,
            temp_files: m.temp_files,
            temp_bytes: m.temp_bytes,
            checkpoints: m.checkpoints,
            lock_waits: m.lock_waits,
        })
        .collect();

    let mut hist = Vec::new();
    for (i, &c) in st.hist.iter().enumerate() {
        let label = match i {
            0 => format!("< {} ms", HIST_MS[0]),
            i if i < HIST_MS.len() => format!("{}-{} ms", HIST_MS[i - 1], HIST_MS[i]),
            _ => format!(">= {} ms", HIST_MS[HIST_MS.len() - 1]),
        };
        hist.push(Bucket { label, count: c });
    }

    let lock_waits: u64 = st.locks.values().map(|c| c.count).sum();
    let nd = |name: &str, c: &CountDur| NameDur {
        name: name.into(),
        count: c.count,
        total_ms: ms(c.us),
    };
    let mut slowest: Vec<_> = st
        .slowest
        .iter()
        .map(|s| SlowRow {
            ms: ms(s.us),
            timestamp: s.ts.clone(),
            database: s.db.clone(),
            user: s.user.clone(),
            query: s.query.clone(),
        })
        .collect();
    slowest.sort_by(|a, b| b.ms.total_cmp(&a.ms));

    let mut temp_q: Vec<TempRow> = st
        .temp_queries
        .values()
        .map(|t| TempRow {
            query: t.text.clone(),
            files: t.count,
            bytes: t.bytes,
            example: t.sample.clone(),
        })
        .collect();
    temp_q.sort_by(|a, b| b.bytes.cmp(&a.bytes).then(a.query.cmp(&b.query)));
    temp_q.truncate(top);
    let all_queries = {
        let mut g: Vec<&Group> = st.groups.values().collect();
        g.sort_by(|a, b| b.us.cmp(&a.us).then(a.text.cmp(&b.text)));
        g.into_iter().map(qrow).collect()
    };
    let p = &st.pgb;
    let pgbouncer = (p.lines > 0).then(|| {
        let mut mins: Vec<_> = p.samples.iter().collect();
        mins.sort_by_key(|(k, _)| **k);
        let mut errs: Vec<PgbErr> = p
            .errors
            .iter()
            .map(|(k, (sev, n))| PgbErr {
                severity: sev.clone(),
                message: k.clone(),
                count: *n,
            })
            .collect();
        errs.sort_by(|a, b| b.count.cmp(&a.count).then(a.message.cmp(&b.message)));
        PgbOut {
            lines: p.lines,
            logins: p.logins,
            server_connections: p.server_conns,
            client_session_s: p.session_s,
            logins_by_database: name_counts(&p.logins_by_db),
            logins_by_user: name_counts(&p.logins_by_user),
            logins_by_host: name_counts(&p.logins_by_host),
            server_connections_by_database: name_counts(&p.server_conns_by_db),
            close_reasons: name_counts(&p.closes),
            server_close_reasons: name_counts(&p.server_closes),
            errors: errs,
            stats: mins
                .into_iter()
                .filter(|(k, _)| **k != 0)
                .map(|(k, m)| {
                    let n = m.n.max(1) as f64;
                    PgbStat {
                        minute: minute_label(*k),
                        xacts_per_s: m.xacts as f64 / n,
                        queries_per_s: m.queries as f64 / n,
                        bytes_in_per_s: m.bytes_in as f64 / n,
                        bytes_out_per_s: m.bytes_out as f64 / n,
                        avg_xact_us: m.xact_us as f64 / n,
                        avg_query_us: m.query_us as f64 / n,
                        avg_wait_us: m.wait_us as f64 / n,
                    }
                })
                .collect(),
        }
    });

    Report {
        title: String::new(),
        temp_file_queries: temp_q,
        pgbouncer,
        all_queries,
        tool: "pglens",
        version: env!("CARGO_PKG_VERSION"),
        inputs: inputs.to_vec(),
        format: format.into(),
        overview: Overview {
            lines: st.lines,
            bytes: st.bytes,
            first_timestamp: st.first_ts.clone(),
            last_timestamp: st.last_ts.clone(),
            queries: st.queries.count,
            queries_total_ms: ms(st.queries.us),
            unique_queries: st.groups.len(),
            errors: st.errors_total,
            connections: st.connections,
            sessions: st.sessions.count,
            sessions_total_ms: st.sessions.us as f64,
            temp_files: st.temp_files,
            temp_bytes: st.temp_bytes,
            temp_max_bytes: st.temp_max,
            lock_waits,
            lock_still_waiting: st.lock_still_waiting,
            checkpoints: st.checkpoints.count,
            autovacuum_runs: st.autovacuum.values().sum(),
            autoanalyze_runs: st.autoanalyze.values().sum(),
        },
        query_kinds: Kind::ALL
            .iter()
            .map(|k| KindRow {
                kind: k.name(),
                count: st.by_kind[k.idx()].count,
                total_ms: ms(st.by_kind[k.idx()].us),
            })
            .filter(|r| r.count > 0)
            .collect(),
        extended_protocol: Extended {
            execute: nd("execute", &st.execute),
            parse: nd("parse", &st.prepare),
            bind: nd("bind", &st.bind),
        },
        duration_histogram: hist,
        top_by_total_time: by_total,
        top_by_count: by_count,
        top_by_avg_time: by_avg,
        slowest,
        errors,
        severities: SEVERITIES
            .iter()
            .enumerate()
            .filter(|(i, _)| st.severities[*i] > 0)
            .map(|(i, s)| NameCount {
                name: (*s).into(),
                count: st.severities[i],
            })
            .collect(),
        per_minute,
        by_database: name_durs(&st.by_db),
        by_user: name_durs(&st.by_user),
        by_application: name_durs(&st.by_app),
        by_client: name_durs(&st.by_client),
        connections_by_database: name_counts(&st.conn_by_db),
        connections_by_user: name_counts(&st.conn_by_user),
        connections_by_host: name_counts(&st.conn_by_host),
        // session durations are stored in ms, not µs
        sessions_by_database: name_durs(&st.sessions_by_db)
            .into_iter()
            .map(|mut r| {
                r.total_ms *= 1000.0;
                r
            })
            .collect(),
        lock_waits: name_durs(&st.locks),
        checkpoints: CheckpointOut {
            count: st.checkpoints.count,
            buffers_written: st.checkpoints.buffers,
            write_s: st.checkpoints.write_ms as f64 / 1000.0,
            sync_s: st.checkpoints.sync_ms as f64 / 1000.0,
            total_s: st.checkpoints.total_ms as f64 / 1000.0,
            wal_added: st.checkpoints.wal_added,
            wal_removed: st.checkpoints.wal_removed,
            wal_recycled: st.checkpoints.wal_recycled,
            reasons: name_counts(&st.checkpoints.reasons),
        },
        autovacuum: name_counts(&st.autovacuum),
        autoanalyze: name_counts(&st.autoanalyze),
    }
}

// ---------- helpers ----------

pub fn human_bytes(b: u64) -> String {
    let units = ["B", "KiB", "MiB", "GiB", "TiB"];
    let mut v = b as f64;
    let mut i = 0;
    while v >= 1024.0 && i < units.len() - 1 {
        v /= 1024.0;
        i += 1;
    }
    if i == 0 {
        format!("{b} B")
    } else {
        format!("{v:.1} {}", units[i])
    }
}

pub fn human_ms(m: f64) -> String {
    if m < 1.0 {
        format!("{m:.3} ms")
    } else if m < 1000.0 {
        format!("{m:.1} ms")
    } else if m < 60_000.0 {
        format!("{:.2} s", m / 1000.0)
    } else if m < 3_600_000.0 {
        format!("{:.1} min", m / 60_000.0)
    } else {
        format!("{:.1} h", m / 3_600_000.0)
    }
}

pub fn thousands(n: u64) -> String {
    let s = n.to_string();
    let mut out = String::new();
    for (i, c) in s.chars().enumerate() {
        if i > 0 && (s.len() - i).is_multiple_of(3) {
            out.push(',');
        }
        out.push(c);
    }
    out
}

fn one_line(s: &str, max: usize) -> String {
    let flat: String = s.split_whitespace().collect::<Vec<_>>().join(" ");
    if flat.chars().count() > max {
        format!("{}…", flat.chars().take(max).collect::<String>())
    } else {
        flat
    }
}

// ---------- text ----------

pub fn text(r: &Report) -> String {
    let o = &r.overview;
    let mut t = String::new();
    let _ = writeln!(
        t,
        "pglens {}  ·  {} → {}",
        r.version, o.first_timestamp, o.last_timestamp
    );
    let _ = writeln!(t, "{} lines, {}", thousands(o.lines), human_bytes(o.bytes));
    let _ = writeln!(t);
    let _ = writeln!(
        t,
        "Queries          {:>14}   total {}",
        thousands(o.queries),
        human_ms(o.queries_total_ms)
    );
    let _ = writeln!(
        t,
        "Unique queries   {:>14}",
        thousands(o.unique_queries as u64)
    );
    let _ = writeln!(t, "Errors           {:>14}", thousands(o.errors));
    let _ = writeln!(t, "Connections      {:>14}", thousands(o.connections));
    let _ = writeln!(
        t,
        "Sessions         {:>14}   total {}",
        thousands(o.sessions),
        human_ms(o.sessions_total_ms)
    );
    let _ = writeln!(
        t,
        "Temp files       {:>14}   {} (max {})",
        thousands(o.temp_files),
        human_bytes(o.temp_bytes),
        human_bytes(o.temp_max_bytes)
    );
    let _ = writeln!(t, "Lock waits       {:>14}", thousands(o.lock_waits));
    let _ = writeln!(t, "Checkpoints      {:>14}", thousands(o.checkpoints));
    let _ = writeln!(
        t,
        "Autovacuum       {:>14}   autoanalyze {}",
        thousands(o.autovacuum_runs),
        thousands(o.autoanalyze_runs)
    );
    let _ = writeln!(t, "\nQuery types");
    for k in &r.query_kinds {
        let _ = writeln!(
            t,
            "  {:<10} {:>12}  {:>10}",
            k.kind,
            thousands(k.count),
            human_ms(k.total_ms)
        );
    }
    let _ = writeln!(t, "\nTop queries by total time");
    for (i, q) in r.top_by_total_time.iter().take(10).enumerate() {
        let _ = writeln!(
            t,
            "{:>3}. {:>10}  {:>10} calls  avg {:>10}  {}",
            i + 1,
            human_ms(q.total_ms),
            thousands(q.count),
            human_ms(q.avg_ms),
            one_line(&q.query, 80)
        );
    }
    if let Some(p) = &r.pgbouncer {
        let closes: u64 = p.close_reasons.iter().map(|c| c.count).sum();
        let _ = writeln!(
            t,
            "\nPgBouncer        {:>14} logins   {} server connections   {} client closes",
            thousands(p.logins),
            thousands(p.server_connections),
            thousands(closes)
        );
        for e in p.errors.iter().take(5) {
            let _ = writeln!(
                t,
                "  {:>8}  {}:  {}",
                thousands(e.count),
                e.severity,
                one_line(&e.message, 90)
            );
        }
    }
    if !r.errors.is_empty() {
        let _ = writeln!(t, "\nMost frequent errors");
        for e in r.errors.iter().take(10) {
            let _ = writeln!(
                t,
                "  {:>8}  {}:  {}",
                thousands(e.count),
                e.severity,
                one_line(&e.message, 90)
            );
        }
    }
    t
}

// ---------- html ----------

struct Series {
    bucket_min: u64,
    labels: Vec<String>,
    full: Vec<String>,
    queries: Vec<f64>,
    ms: Vec<f64>,
    errors: Vec<f64>,
    temp: Vec<f64>,
    temp_bytes: Vec<u64>,
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    era * 146097 + doe - 719468
}

/// "YYYY-MM-DD HH:MM" -> minutes since the epoch.
fn label_to_min(l: &str) -> i64 {
    let n = |a: usize, b: usize| l[a..b].parse::<i64>().unwrap_or(0);
    days_from_civil(n(0, 4), n(5, 7), n(8, 10)) * 1440 + n(11, 13) * 60 + n(14, 16)
}

fn min_to_label(m: i64) -> String {
    let days = m.div_euclid(1440);
    let rem = m.rem_euclid(1440);
    let z = days + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let mo = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + if mo <= 2 { 1 } else { 0 };
    format!("{y:04}-{mo:02}-{d:02} {:02}:{:02}", rem / 60, rem % 60)
}

fn bucketize(rows: &[MinuteRow]) -> Series {
    let mut out = Series {
        bucket_min: 1,
        labels: vec![],
        full: vec![],
        queries: vec![],
        ms: vec![],
        errors: vec![],
        temp: vec![],
        temp_bytes: vec![],
    };
    if rows.is_empty() {
        return out;
    }
    let first = label_to_min(&rows[0].minute);
    let last = label_to_min(&rows[rows.len() - 1].minute);
    let span = (last - first + 1).max(1) as u64;
    let bucket = [1u64, 2, 5, 10, 15, 30, 60, 120, 180, 360, 720, 1440]
        .into_iter()
        .find(|b| span.div_ceil(*b) <= 120)
        .unwrap_or(1440);
    out.bucket_min = bucket;
    let start = first - first.rem_euclid(bucket as i64);
    let n = ((last - start) as u64 / bucket + 1) as usize;
    out.queries = vec![0.0; n];
    out.ms = vec![0.0; n];
    out.errors = vec![0.0; n];
    out.temp = vec![0.0; n];
    out.temp_bytes = vec![0; n];
    for r in rows {
        let i = ((label_to_min(&r.minute) - start) as u64 / bucket) as usize;
        out.queries[i] += r.queries as f64;
        out.ms[i] += r.total_ms;
        out.errors[i] += r.errors as f64;
        out.temp[i] += r.temp_files as f64;
        out.temp_bytes[i] += r.temp_bytes;
    }
    let multi_day = rows[0].minute[..10] != rows[rows.len() - 1].minute[..10];
    for i in 0..n {
        let l = min_to_label(start + (i as u64 * bucket) as i64);
        out.labels.push(if bucket >= 1440 {
            l[5..10].to_string()
        } else if multi_day {
            format!("{} {}", &l[5..10], &l[11..])
        } else {
            l[11..].to_string()
        });
        out.full.push(if bucket == 1 {
            l
        } else {
            format!("{l} (+{bucket} min)")
        });
    }
    out
}

fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => o.push_str("&amp;"),
            '<' => o.push_str("&lt;"),
            '>' => o.push_str("&gt;"),
            '"' => o.push_str("&quot;"),
            _ => o.push(c),
        }
    }
    o
}

/// Nice round axis maximum and tick step.
fn nice_max(v: f64) -> (f64, f64) {
    if v <= 0.0 {
        return (1.0, 0.25);
    }
    let raw = v / 4.0;
    let mag = 10f64.powf(raw.log10().floor());
    let step = [1.0, 2.0, 2.5, 5.0, 10.0]
        .iter()
        .map(|m| m * mag)
        .find(|s| *s >= raw)
        .unwrap();
    ((v / step).ceil() * step, step)
}

fn fmt_tick(v: f64) -> String {
    if v >= 1e6 {
        format!("{}M", trim(v / 1e6))
    } else if v >= 1e3 {
        format!("{}k", trim(v / 1e3))
    } else {
        trim(v)
    }
}

fn trim(v: f64) -> String {
    let s = format!("{v:.1}");
    s.trim_end_matches('0').trim_end_matches('.').to_string()
}

/// Column chart over time, one series. `tips` are per-bar tooltip lines.
fn column_chart(
    title: &str,
    sub: &str,
    labels: &[String],
    vals: &[f64],
    tips: &[String],
    color: &str,
) -> String {
    let w = 960.0;
    let h = 240.0;
    let (ml, mr, mt, mb) = (52.0, 12.0, 12.0, 28.0);
    let pw = w - ml - mr;
    let ph = h - mt - mb;
    let n = vals.len().max(1) as f64;
    let max = vals.iter().cloned().fold(0.0, f64::max);
    let (top, step) = nice_max(max);
    let bw = pw / n;
    let gap = if bw > 6.0 {
        2.0
    } else if bw > 3.0 {
        1.0
    } else {
        0.0
    };
    let mut svg = format!(
        r#"<svg viewBox="0 0 {w} {h}" class="chart" role="img" aria-label="{}">"#,
        esc(title)
    );
    let mut t = 0.0;
    while t <= top + 1e-9 {
        let y = mt + ph - t / top * ph;
        let _ = write!(
            svg,
            r#"<line x1="{ml}" x2="{}" y1="{y:.1}" y2="{y:.1}" class="{}"/><text x="{}" y="{:.1}" class="tick" text-anchor="end">{}</text>"#,
            w - mr,
            if t == 0.0 { "base" } else { "grid" },
            ml - 6.0,
            y + 4.0,
            fmt_tick(t)
        );
        t += step;
    }
    for (i, v) in vals.iter().enumerate() {
        let x = ml + i as f64 * bw;
        let bh = if top > 0.0 { v / top * ph } else { 0.0 };
        let y = mt + ph - bh;
        let r = ((bw - gap) / 2.0).clamp(0.0, 4.0);
        let _ = write!(
            svg,
            r#"<g class="hit"><rect x="{x:.2}" y="{mt}" width="{bw:.2}" height="{ph}" fill="transparent"/><path d="{}" fill="{color}"/><title>{}</title></g>"#,
            bar_path(x + gap / 2.0, y, (bw - gap).max(0.5), bh, r),
            esc(&tips[i])
        );
    }
    // x labels: about 8, evenly spaced
    let every = ((labels.len() as f64) / 8.0).ceil().max(1.0) as usize;
    for (i, l) in labels.iter().enumerate() {
        if i % every == 0 {
            let x = ml + (i as f64 + 0.5) * bw;
            let _ = write!(
                svg,
                r#"<text x="{x:.1}" y="{}" class="tick" text-anchor="middle">{}</text>"#,
                h - 8.0,
                esc(l)
            );
        }
    }
    svg.push_str("</svg>");
    format!(
        r#"<figure><figcaption><b>{}</b><span>{}</span></figcaption>{svg}</figure>"#,
        esc(title),
        esc(sub)
    )
}

/// A bar rounded only at its top (the data end).
fn bar_path(x: f64, y: f64, w: f64, h: f64, r: f64) -> String {
    if h <= 0.0 {
        return String::new();
    }
    let r = r.min(h).min(w / 2.0);
    format!(
        "M{x:.2},{:.2}V{:.2}Q{x:.2},{y:.2} {:.2},{y:.2}H{:.2}Q{:.2},{y:.2} {:.2},{:.2}V{:.2}Z",
        y + h,
        y + r,
        x + r,
        x + w - r,
        x + w,
        x + w,
        y + r,
        y + h
    )
}

/// Horizontal bars with a label column, for a handful of categories.
fn hbars(rows: &[(String, f64, String)], color: &str) -> String {
    let max = rows.iter().map(|r| r.1).fold(0.0, f64::max).max(1e-9);
    let mut o = String::from(r#"<div class="hbars">"#);
    for (label, v, shown) in rows {
        let pct = v / max * 100.0;
        let _ = write!(
            o,
            r#"<div class="hrow" title="{}: {}"><span class="hl">{}</span><span class="track"><span class="fill" style="width:{pct:.2}%;background:{color}"></span></span><span class="hv">{}</span></div>"#,
            esc(label),
            esc(shown),
            esc(label),
            esc(shown)
        );
    }
    o.push_str("</div>");
    o
}

fn query_table(rows: &[QueryRow], id: &str) -> String {
    let mut o = format!(
        r#"<table id="{id}"><thead><tr><th>#</th><th>Query</th><th class="n">Calls</th><th class="n">Total</th><th class="n">Avg</th><th class="n">Max</th></tr></thead><tbody>"#
    );
    for (i, q) in rows.iter().enumerate() {
        let _ = write!(
            o,
            r#"<tr><td class="n">{}</td><td><details><summary><code>{}</code></summary><div class="ex"><span class="tag">{}</span> Slowest example ({}):<pre>{}</pre></div></details></td><td class="n">{}</td><td class="n">{}</td><td class="n">{}</td><td class="n">{}</td></tr>"#,
            i + 1,
            esc(&one_line(&q.query, 140)),
            q.kind,
            human_ms(q.max_ms),
            esc(&q.slowest_example),
            thousands(q.count),
            human_ms(q.total_ms),
            human_ms(q.avg_ms),
            human_ms(q.max_ms)
        );
    }
    o.push_str("</tbody></table>");
    o
}

fn simple_table(head: &[&str], rows: Vec<Vec<String>>, numeric_from: usize) -> String {
    let mut o = String::from("<table><thead><tr>");
    for (i, h) in head.iter().enumerate() {
        let _ = write!(
            o,
            r#"<th{}>{}</th>"#,
            if i >= numeric_from {
                r#" class="n""#
            } else {
                ""
            },
            esc(h)
        );
    }
    o.push_str("</tr></thead><tbody>");
    if rows.is_empty() {
        let _ = write!(
            o,
            r#"<tr><td colspan="{}" class="empty">None in this log.</td></tr>"#,
            head.len()
        );
    }
    for r in rows {
        o.push_str("<tr>");
        for (i, c) in r.iter().enumerate() {
            let _ = write!(
                o,
                r#"<td{}>{}</td>"#,
                if i >= numeric_from {
                    r#" class="n""#
                } else {
                    ""
                },
                c
            );
        }
        o.push_str("</tr>");
    }
    o.push_str("</tbody></table>");
    o
}

fn tile(label: &str, value: &str, note: &str) -> String {
    format!(
        r#"<div class="tile"><div class="tl">{}</div><div class="tv">{}</div><div class="tn">{}</div></div>"#,
        esc(label),
        esc(value),
        esc(note)
    )
}

fn pgbouncer_html(p: &PgbOut) -> String {
    let mut b = String::from(r#"<section id="pgbouncer"><h2>PgBouncer</h2><div class="tiles">"#);
    b.push_str(&tile(
        "Client logins",
        &thousands(p.logins),
        &format!("{} log lines", thousands(p.lines)),
    ));
    b.push_str(&tile(
        "Server connections",
        &thousands(p.server_connections),
        "opened to PostgreSQL",
    ));
    let errs: u64 = p.errors.iter().map(|e| e.count).sum();
    b.push_str(&tile(
        "Warnings and errors",
        &thousands(errs),
        "WARNING, ERROR, FATAL",
    ));
    let closes: u64 = p.close_reasons.iter().map(|c| c.count).sum();
    b.push_str(&tile(
        "Avg client session",
        &format!("{:.1} s", p.client_session_s as f64 / closes.max(1) as f64),
        &format!("{} closed sessions", thousands(closes)),
    ));
    b.push_str("</div>");
    if !p.stats.is_empty() {
        // At most ~120 bars: average consecutive stats lines.
        let k = p.stats.len().div_ceil(120).max(1);
        let mut labels = Vec::new();
        let mut qps = Vec::new();
        let mut tips = Vec::new();
        let mut wait = Vec::new();
        let mut wtips = Vec::new();
        for c in p.stats.chunks(k) {
            let n = c.len() as f64;
            let q = c.iter().map(|x| x.queries_per_s).sum::<f64>() / n;
            let w = c.iter().map(|x| x.avg_wait_us).sum::<f64>() / n;
            let xq = c.iter().map(|x| x.avg_query_us).sum::<f64>() / n;
            labels.push(c[0].minute[11..].to_string());
            qps.push(q);
            tips.push(format!(
                "{}  ·  {q:.1} queries/s  ·  avg query {xq:.0} µs",
                c[0].minute
            ));
            wait.push(w);
            wtips.push(format!("{}  ·  avg wait {w:.0} µs", c[0].minute));
        }
        b.push_str(&column_chart(
            "Queries per second",
            "Average of PgBouncer's stats lines",
            &labels,
            &qps,
            &tips,
            "var(--series-1)",
        ));
        b.push_str(&column_chart(
            "Average client wait (µs)",
            "Time clients waited for a server connection",
            &labels,
            &wait,
            &wtips,
            "var(--series-1)",
        ));
    }
    b.push_str(r#"<div class="two"><div><h3>Why client connections closed</h3>"#);
    b.push_str(&simple_table(
        &["Reason", "Count"],
        p.close_reasons
            .iter()
            .take(20)
            .map(|x| vec![esc(&x.name), thousands(x.count)])
            .collect(),
        1,
    ));
    b.push_str("<h3>Why server connections closed</h3>");
    b.push_str(&simple_table(
        &["Reason", "Count"],
        p.server_close_reasons
            .iter()
            .take(20)
            .map(|x| vec![esc(&x.name), thousands(x.count)])
            .collect(),
        1,
    ));
    b.push_str("<h3>Logins by database</h3>");
    b.push_str(&simple_table(
        &["Database", "Logins"],
        p.logins_by_database
            .iter()
            .take(20)
            .map(|x| vec![esc(&x.name), thousands(x.count)])
            .collect(),
        1,
    ));
    b.push_str("</div><div><h3>Logins by user</h3>");
    b.push_str(&simple_table(
        &["User", "Logins"],
        p.logins_by_user
            .iter()
            .take(20)
            .map(|x| vec![esc(&x.name), thousands(x.count)])
            .collect(),
        1,
    ));
    b.push_str("<h3>Logins by host</h3>");
    b.push_str(&simple_table(
        &["Host", "Logins"],
        p.logins_by_host
            .iter()
            .take(20)
            .map(|x| vec![esc(&x.name), thousands(x.count)])
            .collect(),
        1,
    ));
    b.push_str("</div></div><h3>Warnings and errors</h3>");
    b.push_str(&simple_table(
        &["Count", "Level", "Message"],
        p.errors
            .iter()
            .take(50)
            .map(|e| {
                vec![
                    thousands(e.count),
                    esc(&e.severity),
                    format!("<code>{}</code>", esc(&e.message)),
                ]
            })
            .collect(),
        9,
    ));
    b.push_str("</section>");
    b
}

pub fn html(r: &Report, elapsed_s: f64) -> String {
    let o = &r.overview;
    let mut b = String::new();
    let _ = write!(
        b,
        r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>pglens · {}</title><style>{CSS}</style></head><body><div class="viz-root"><header><div><h1>{}</h1><p class="sub">{} → {} · {} lines · {} · {}pglens {}</p></div></header>"#,
        esc(if r.title.is_empty() {
            &o.first_timestamp
        } else {
            &r.title
        }),
        esc(if r.title.is_empty() {
            "PostgreSQL log report"
        } else {
            &r.title
        }),
        esc(&o.first_timestamp),
        esc(&o.last_timestamp),
        thousands(o.lines),
        human_bytes(o.bytes),
        if elapsed_s > 0.0 {
            format!("parsed in {elapsed_s:.2} s by ")
        } else {
            "by ".into()
        },
        r.version
    );
    b.push_str(r#"<nav>"#);
    for (id, name) in [
        ("overview", "Overview"),
        ("activity", "Activity"),
        ("queries", "Queries"),
        ("slowest", "Slowest"),
        ("errors", "Errors"),
        ("locks", "Locks & temp files"),
        ("maintenance", "Checkpoints & vacuum"),
        ("sessions", "Connections"),
        ("pgbouncer", "PgBouncer"),
    ] {
        if id == "pgbouncer" && r.pgbouncer.is_none() {
            continue;
        }
        let _ = write!(b, r##"<a href="#{id}">{name}</a>"##);
    }
    b.push_str("</nav><main>");

    // Overview
    b.push_str(r#"<section id="overview"><div class="tiles">"#);
    b.push_str(&tile(
        "Queries",
        &thousands(o.queries),
        &format!("{} total", human_ms(o.queries_total_ms)),
    ));
    b.push_str(&tile(
        "Unique queries",
        &thousands(o.unique_queries as u64),
        "after normalization",
    ));
    b.push_str(&tile("Errors", &thousands(o.errors), "ERROR, FATAL, PANIC"));
    b.push_str(&tile(
        "Connections",
        &thousands(o.connections),
        &format!("{} sessions", thousands(o.sessions)),
    ));
    b.push_str(&tile(
        "Temp files",
        &thousands(o.temp_files),
        &human_bytes(o.temp_bytes),
    ));
    b.push_str(&tile(
        "Lock waits",
        &thousands(o.lock_waits),
        "acquired after waiting",
    ));
    b.push_str(&tile(
        "Checkpoints",
        &thousands(o.checkpoints),
        &format!("{} buffers", thousands(r.checkpoints.buffers_written)),
    ));
    b.push_str(&tile(
        "Autovacuum",
        &thousands(o.autovacuum_runs),
        &format!("{} autoanalyze", thousands(o.autoanalyze_runs)),
    ));
    b.push_str("</div></section>");

    // Activity charts: adaptive buckets (at most ~120 bars), gaps filled with zeros.
    let series = bucketize(&r.per_minute);
    let bucket_note = match series.bucket_min {
        1 => "per minute".to_string(),
        m if m < 60 => format!("per {m} minutes"),
        m if m < 1440 => format!("per {} hour{}", m / 60, if m >= 120 { "s" } else { "" }),
        _ => "per day".to_string(),
    };
    let _ = write!(
        b,
        r#"<section id="activity"><h2>Activity {}</h2>"#,
        esc(&bucket_note)
    );
    let lab = &series.labels;
    let qt: Vec<String> = (0..lab.len())
        .map(|i| {
            format!(
                "{}  ·  {} queries  ·  {} total",
                series.full[i],
                thousands(series.queries[i] as u64),
                human_ms(series.ms[i])
            )
        })
        .collect();
    let et: Vec<String> = (0..lab.len())
        .map(|i| {
            format!(
                "{}  ·  {} errors",
                series.full[i],
                thousands(series.errors[i] as u64)
            )
        })
        .collect();
    let tft: Vec<String> = (0..lab.len())
        .map(|i| {
            format!(
                "{}  ·  {} temp files, {}",
                series.full[i],
                thousands(series.temp[i] as u64),
                human_bytes(series.temp_bytes[i])
            )
        })
        .collect();
    b.push_str(&column_chart(
        "Queries",
        "Completed statements with a logged duration",
        lab,
        &series.queries,
        &qt,
        "var(--series-1)",
    ));
    b.push_str(&column_chart(
        "Errors",
        "ERROR, FATAL and PANIC messages",
        lab,
        &series.errors,
        &et,
        "var(--critical)",
    ));
    b.push_str(&column_chart(
        "Temporary files",
        "Sorts and hashes that spilled to disk",
        lab,
        &series.temp,
        &tft,
        "var(--series-1)",
    ));
    b.push_str("</section>");

    // Queries
    b.push_str(r#"<section id="queries"><h2>Queries</h2><div class="two">"#);
    let kinds: Vec<(String, f64, String)> = r
        .query_kinds
        .iter()
        .map(|k| {
            (
                k.kind.to_string(),
                k.count as f64,
                format!("{} · {}", thousands(k.count), human_ms(k.total_ms)),
            )
        })
        .collect();
    let _ = write!(
        b,
        r#"<figure><figcaption><b>Query types</b><span>Calls and total time by statement type</span></figcaption>{}</figure>"#,
        hbars(&kinds, "var(--series-1)")
    );
    let hist: Vec<(String, f64, String)> = r
        .duration_histogram
        .iter()
        .map(|h| (h.label.clone(), h.count as f64, thousands(h.count)))
        .collect();
    let _ = write!(
        b,
        r#"<figure><figcaption><b>Query duration</b><span>Statements per duration bucket</span></figcaption>{}</figure>"#,
        hbars(&hist, "var(--series-1)")
    );
    b.push_str("</div>");
    let ex = &r.extended_protocol;
    if ex.parse.count + ex.bind.count + ex.execute.count > 0 {
        let _ = write!(
            b,
            r#"<p class="note">Extended protocol: {} parse ({}), {} bind ({}), {} execute ({}).</p>"#,
            thousands(ex.parse.count),
            human_ms(ex.parse.total_ms),
            thousands(ex.bind.count),
            human_ms(ex.bind.total_ms),
            thousands(ex.execute.count),
            human_ms(ex.execute.total_ms)
        );
    }
    b.push_str(r#"<h3>Top queries by total time</h3><p class="note">Click a query to see its slowest example.</p>"#);
    b.push_str(&query_table(&r.top_by_total_time, "t-total"));
    b.push_str(r#"<h3>Most frequent queries</h3>"#);
    b.push_str(&query_table(&r.top_by_count, "t-count"));
    b.push_str(r#"<h3>Slowest on average</h3>"#);
    b.push_str(&query_table(&r.top_by_avg_time, "t-avg"));
    b.push_str("</section>");

    // Slowest
    b.push_str(r#"<section id="slowest"><h2>Slowest individual queries</h2>"#);
    b.push_str(&simple_table(
        &["Duration", "When", "Database", "User", "Query"],
        r.slowest
            .iter()
            .map(|s| {
                vec![
                    human_ms(s.ms),
                    esc(&s.timestamp),
                    esc(&s.database),
                    esc(&s.user),
                    format!(
                        "<details><summary><code>{}</code></summary><pre>{}</pre></details>",
                        esc(&one_line(&s.query, 120)),
                        esc(&s.query)
                    ),
                ]
            })
            .collect(),
        9,
    ));
    b.push_str("</section>");

    // Errors
    b.push_str(r#"<section id="errors"><h2>Errors</h2>"#);
    b.push_str(&simple_table(
        &["Count", "Severity", "Message", "First seen"],
        r.errors
            .iter()
            .take(100)
            .map(|e| {
                let msg = if e.example_statement.is_empty() {
                    format!("<code>{}</code>", esc(&e.message))
                } else {
                    format!(
                        "<details><summary><code>{}</code></summary><pre>{}</pre></details>",
                        esc(&e.message),
                        esc(&e.example_statement)
                    )
                };
                vec![
                    thousands(e.count),
                    esc(&e.severity),
                    msg,
                    esc(&e.first_seen),
                ]
            })
            .collect(),
        9,
    ));
    b.push_str("</section>");

    // Locks and temp
    b.push_str(r#"<section id="locks"><h2>Locks and temporary files</h2><div class="two"><div><h3>Lock waits by lock type</h3>"#);
    b.push_str(&simple_table(
        &["Lock", "Waits", "Total wait", "Avg wait"],
        r.lock_waits
            .iter()
            .map(|l| {
                vec![
                    esc(&l.name),
                    thousands(l.count),
                    human_ms(l.total_ms),
                    human_ms(l.total_ms / l.count.max(1) as f64),
                ]
            })
            .collect(),
        1,
    ));
    let _ = write!(
        b,
        r#"<p class="note">{} "still waiting" messages logged after deadlock_timeout.</p></div><div><h3>Temporary files</h3>"#,
        thousands(o.lock_still_waiting)
    );
    b.push_str(&simple_table(
        &["Measure", "Value"],
        vec![
            vec!["Files".into(), thousands(o.temp_files)],
            vec!["Total size".into(), human_bytes(o.temp_bytes)],
            vec!["Largest file".into(), human_bytes(o.temp_max_bytes)],
            vec![
                "Average size".into(),
                human_bytes(o.temp_bytes / o.temp_files.max(1)),
            ],
        ],
        1,
    ));
    b.push_str("</div></div>");
    if !r.temp_file_queries.is_empty() {
        b.push_str(r#"<h3>Queries writing the most temporary files</h3><p class="note">From the STATEMENT logged with each temp file.</p>"#);
        b.push_str(&simple_table(
            &["Query", "Files", "Total size", "Avg size"],
            r.temp_file_queries
                .iter()
                .map(|t| {
                    vec![
                        format!(
                            "<details><summary><code>{}</code></summary><pre>{}</pre></details>",
                            esc(&one_line(&t.query, 140)),
                            esc(&t.example)
                        ),
                        thousands(t.files),
                        human_bytes(t.bytes),
                        human_bytes(t.bytes / t.files.max(1)),
                    ]
                })
                .collect(),
            1,
        ));
    }
    b.push_str("</section>");

    // Maintenance
    let c = &r.checkpoints;
    b.push_str(r#"<section id="maintenance"><h2>Checkpoints and vacuum</h2><div class="two"><div><h3>Checkpoints</h3>"#);
    let mut rows = vec![
        vec!["Completed".into(), thousands(c.count)],
        vec!["Buffers written".into(), thousands(c.buffers_written)],
        vec!["Write time".into(), format!("{:.1} s", c.write_s)],
        vec!["Sync time".into(), format!("{:.3} s", c.sync_s)],
        vec!["Total time".into(), format!("{:.1} s", c.total_s)],
        vec![
            "WAL files added / removed / recycled".into(),
            format!("{} / {} / {}", c.wal_added, c.wal_removed, c.wal_recycled),
        ],
    ];
    for rs in &c.reasons {
        rows.push(vec![
            format!("Started by: {}", esc(&rs.name)),
            thousands(rs.count),
        ]);
    }
    b.push_str(&simple_table(&["Measure", "Value"], rows, 1));
    b.push_str("</div><div><h3>Autovacuum and autoanalyze by table</h3>");
    let mut tables: AHashMap<String, (u64, u64)> = AHashMap::new();
    for v in &r.autovacuum {
        tables.entry(v.name.clone()).or_default().0 += v.count;
    }
    for v in &r.autoanalyze {
        tables.entry(v.name.clone()).or_default().1 += v.count;
    }
    let mut trows: Vec<_> = tables.into_iter().collect();
    trows.sort_by(|a, b| (b.1.0 + b.1.1).cmp(&(a.1.0 + a.1.1)).then(a.0.cmp(&b.0)));
    b.push_str(&simple_table(
        &["Table", "Vacuum", "Analyze"],
        trows
            .into_iter()
            .map(|(t, (v, a))| vec![esc(&t), thousands(v), thousands(a)])
            .collect(),
        1,
    ));
    b.push_str("</div></div></section>");

    // Sessions
    b.push_str(r#"<section id="sessions"><h2>Connections and workload by source</h2><div class="two"><div><h3>Queries by database</h3>"#);
    let nd_rows = |v: &Vec<NameDur>| {
        v.iter()
            .take(20)
            .map(|x| vec![esc(&x.name), thousands(x.count), human_ms(x.total_ms)])
            .collect::<Vec<_>>()
    };
    b.push_str(&simple_table(
        &["Database", "Queries", "Total time"],
        nd_rows(&r.by_database),
        1,
    ));
    b.push_str("<h3>Queries by user</h3>");
    b.push_str(&simple_table(
        &["User", "Queries", "Total time"],
        nd_rows(&r.by_user),
        1,
    ));
    b.push_str("</div><div><h3>Queries by application</h3>");
    b.push_str(&simple_table(
        &["Application", "Queries", "Total time"],
        nd_rows(&r.by_application),
        1,
    ));
    b.push_str("<h3>Connections by database</h3>");
    b.push_str(&simple_table(
        &["Database", "Connections"],
        r.connections_by_database
            .iter()
            .take(20)
            .map(|x| vec![esc(&x.name), thousands(x.count)])
            .collect(),
        1,
    ));
    b.push_str("<h3>Sessions by database</h3>");
    b.push_str(&simple_table(
        &["Database", "Sessions", "Total time"],
        nd_rows(&r.sessions_by_database),
        1,
    ));
    b.push_str("</div></div></section>");

    if let Some(p) = &r.pgbouncer {
        b.push_str(&pgbouncer_html(p));
    }

    let _ = write!(
        b,
        r#"</main><footer>Generated by pglens {} from {}.</footer></div></body></html>"#,
        r.version,
        esc(&r.inputs.join(", "))
    );
    b
}

pub const CSS: &str = r#"
.viz-root{color-scheme:light;--surface:#ffffff;--page:#f9f9f9;--ink:#191919;--ink2:#666666;--grid:#e7e7e7;--axis:#c2c2c2;--ring:rgba(11,11,11,0.10);--series-1:#257de0;--critical:#dc3c3d;--track:#f0f0f0}
@media (prefers-color-scheme:dark){.viz-root{color-scheme:dark;--surface:#191919;--page:#0b0b0b;--ink:#efefef;--ink2:#9c9c9c;--grid:#303030;--axis:#474747;--ring:rgba(255,255,255,0.10);--series-1:#338ced;--critical:#dc3c3d;--track:#262626}}
*{box-sizing:border-box}html,body{margin:0}
.viz-root{background:var(--page);color:var(--ink);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,Roboto,sans-serif;min-height:100vh}
header{padding:28px 32px 12px;max-width:1200px;margin:0 auto}h1{font-size:22px;margin:0}.sub{color:var(--ink2);margin:4px 0 0}
nav{position:sticky;top:0;z-index:2;background:var(--page);border-bottom:1px solid var(--grid);padding:8px 32px;display:flex;gap:18px;flex-wrap:wrap;max-width:1200px;margin:0 auto}
a{color:var(--series-1);text-decoration:none}a:hover{text-decoration:underline}h2 a{color:var(--ink)}nav a{color:var(--ink2);text-decoration:none;font-size:13px}nav a:hover{color:var(--ink)}
main{max-width:1200px;margin:0 auto;padding:8px 32px 40px}section{margin-top:28px}
h2{font-size:17px;margin:0 0 12px}h3{font-size:14px;margin:20px 0 8px}
.tiles{display:grid;grid-template-columns:repeat(auto-fill,minmax(170px,1fr));gap:12px}
.tile{background:var(--surface);border:1px solid var(--ring);border-radius:10px;padding:14px 16px}
.tl{color:var(--ink2);font-size:12px}.tv{font-size:24px;font-weight:600;font-variant-numeric:tabular-nums;margin-top:2px}.tn{color:var(--ink2);font-size:12px}
figure{margin:0 0 16px;background:var(--surface);border:1px solid var(--ring);border-radius:10px;padding:14px 16px}
figcaption{display:flex;gap:10px;align-items:baseline;margin-bottom:6px}figcaption span{color:var(--ink2);font-size:12px}
.chart{width:100%;height:auto;display:block}.chart .grid{stroke:var(--grid);stroke-width:1}.chart .base{stroke:var(--axis);stroke-width:1}
.chart .tick{fill:var(--ink2);font-size:11px;font-variant-numeric:tabular-nums}.chart .hit:hover path{opacity:.75}
.two{display:grid;grid-template-columns:1fr 1fr;gap:16px}@media (max-width:860px){.two{grid-template-columns:1fr}}
.hbars{display:flex;flex-direction:column;gap:6px}.hrow{display:grid;grid-template-columns:110px 1fr 150px;gap:10px;align-items:center;font-size:13px}
.hl{color:var(--ink2);white-space:nowrap;overflow:hidden;text-overflow:ellipsis}.hv{font-variant-numeric:tabular-nums;text-align:right;white-space:nowrap}
.track{height:12px;background:var(--track);border-radius:0 4px 4px 0;overflow:hidden}.fill{display:block;height:100%;border-radius:0 4px 4px 0;min-width:2px}
table{width:100%;border-collapse:collapse;background:var(--surface);border:1px solid var(--ring);border-radius:10px;overflow:hidden;font-size:13px}
th,td{padding:7px 10px;text-align:left;vertical-align:top;border-bottom:1px solid var(--grid)}th{color:var(--ink2);font-weight:500;font-size:12px}
tr:last-child td{border-bottom:0}.n{text-align:right;font-variant-numeric:tabular-nums;white-space:nowrap}
code,pre{font-family:ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;font-size:12px}summary{cursor:pointer;list-style:none;position:relative;padding-left:14px}summary::-webkit-details-marker{display:none}summary::before{content:"\25B8";position:absolute;left:0;top:0;color:var(--ink2);font-size:11px}details[open]>summary::before{content:"\25BE"}
summary code{word-break:break-word}pre{white-space:pre-wrap;word-break:break-word;background:var(--page);border-radius:6px;padding:8px;margin:6px 0 0}
.ex{color:var(--ink2);font-size:12px;margin-top:6px}.tag{display:inline-block;border:1px solid var(--ring);border-radius:4px;padding:0 5px;margin-right:4px}
.note{color:var(--ink2);font-size:12px;margin:6px 0}.empty{color:var(--ink2)}footer{color:var(--ink2);font-size:12px;max-width:1200px;margin:0 auto;padding:0 32px 32px}
"#;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minute_roundtrip() {
        for l in ["2026-12-15 04:59", "2024-02-29 23:59", "1999-12-31 00:00"] {
            assert_eq!(min_to_label(label_to_min(l)), l);
        }
    }
}
