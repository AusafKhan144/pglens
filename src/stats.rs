//! Mergeable aggregates and the per-record analyzer. Every worker owns one
//! `Analyzer`; at the end the workers' `Stats` are merged into one.

use crate::normalize::{Kind, classify, normalize_error, normalize_query};
use crate::prefix::Meta;
use ahash::AHashMap;
use memchr::memmem;
use xxhash_rust::xxh3::xxh3_64;

pub const SEVERITIES: [&str; 15] = [
    "LOG",
    "ERROR",
    "FATAL",
    "PANIC",
    "WARNING",
    "NOTICE",
    "INFO",
    "DETAIL",
    "HINT",
    "CONTEXT",
    "STATEMENT",
    "QUERY",
    "LOCATION",
    "DEBUG",
    "OTHER",
];
/// Upper bounds (ms) of the query-duration histogram buckets; the last bucket is open.
pub const HIST_MS: [u64; 9] = [1, 5, 10, 25, 50, 100, 500, 1000, 10000];
const SAMPLE_MAX: usize = 4096;

fn sev_index(s: &[u8]) -> usize {
    match s {
        b"LOG" => 0,
        b"ERROR" => 1,
        b"FATAL" => 2,
        b"PANIC" => 3,
        b"WARNING" => 4,
        b"NOTICE" => 5,
        b"INFO" => 6,
        b"DETAIL" => 7,
        b"HINT" => 8,
        b"CONTEXT" => 9,
        b"STATEMENT" => 10,
        b"QUERY" => 11,
        b"LOCATION" => 12,
        _ if s.starts_with(b"DEBUG") => 13,
        _ => 14,
    }
}

/// True for severities that start a new event (as opposed to DETAIL/HINT/...).
pub fn is_primary(sev: &[u8]) -> bool {
    !matches!(sev_index(sev), 7..=12)
}

#[derive(serde::Serialize, serde::Deserialize, Default, Clone, Copy, Debug)]
pub struct CountDur {
    pub count: u64,
    pub us: u64,
}

impl CountDur {
    #[inline]
    fn add(&mut self, us: u64) {
        self.count += 1;
        self.us += us;
    }
    fn merge(&mut self, o: &CountDur) {
        self.count += o.count;
        self.us += o.us;
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Group {
    pub text: String,
    pub kind: Kind,
    pub count: u64,
    pub us: u64,
    pub min_us: u64,
    pub max_us: u64,
    pub sample: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone)]
pub struct Slow {
    pub us: u64,
    pub ts: String,
    pub db: String,
    pub user: String,
    pub query: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub struct ErrGroup {
    pub severity: String,
    pub text: String,
    pub count: u64,
    pub first_ts: String,
    pub sample: String,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, Default)]
pub struct Minute {
    pub queries: u64,
    pub us: u64,
    pub errors: u64,
    pub connections: u64,
    pub temp_files: u64,
    pub temp_bytes: u64,
    pub checkpoints: u64,
    pub lock_waits: u64,
}

impl Minute {
    fn merge(&mut self, o: &Minute) {
        self.queries += o.queries;
        self.us += o.us;
        self.errors += o.errors;
        self.connections += o.connections;
        self.temp_files += o.temp_files;
        self.temp_bytes += o.temp_bytes;
        self.checkpoints += o.checkpoints;
        self.lock_waits += o.lock_waits;
    }
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub struct Checkpoints {
    pub count: u64,
    pub buffers: u64,
    pub write_ms: u64,
    pub sync_ms: u64,
    pub total_ms: u64,
    pub wal_added: u64,
    pub wal_removed: u64,
    pub wal_recycled: u64,
    pub reasons: AHashMap<String, u64>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub struct TempQuery {
    pub text: String,
    pub sample: String,
    pub count: u64,
    pub bytes: u64,
}

/// One PgBouncer `stats:` line, summed per minute (rates are averaged at report time).
#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Copy, Default)]
pub struct PgbSample {
    pub n: u64,
    pub xacts: u64,
    pub queries: u64,
    pub bytes_in: u64,
    pub bytes_out: u64,
    pub xact_us: u64,
    pub query_us: u64,
    pub wait_us: u64,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub struct Pgb {
    pub lines: u64,
    pub logins: u64,
    pub logins_by_db: AHashMap<String, u64>,
    pub logins_by_user: AHashMap<String, u64>,
    pub logins_by_host: AHashMap<String, u64>,
    pub server_conns: u64,
    pub server_conns_by_db: AHashMap<String, u64>,
    pub closes: AHashMap<String, u64>,
    pub server_closes: AHashMap<String, u64>,
    pub session_s: u64,
    pub samples: AHashMap<u64, PgbSample>,
    pub errors: AHashMap<String, (String, u64)>,
}

#[derive(serde::Serialize, serde::Deserialize, Debug, Clone, Default)]
pub struct Stats {
    pub lines: u64,
    pub bytes: u64,
    pub severities: [u64; 15],
    pub first_ts: String,
    pub last_ts: String,
    pub queries: CountDur,
    pub by_kind: [CountDur; 11],
    pub execute: CountDur,
    pub prepare: CountDur,
    pub bind: CountDur,
    pub hist: [u64; 10],
    pub groups: AHashMap<u64, Group>,
    pub slowest: Vec<Slow>,
    pub minutes: AHashMap<u64, Minute>,
    pub by_db: AHashMap<String, CountDur>,
    pub by_user: AHashMap<String, CountDur>,
    pub by_app: AHashMap<String, CountDur>,
    pub by_client: AHashMap<String, CountDur>,
    pub errors: AHashMap<u64, ErrGroup>,
    pub errors_total: u64,
    pub connections: u64,
    pub conn_by_db: AHashMap<String, u64>,
    pub conn_by_user: AHashMap<String, u64>,
    pub conn_by_host: AHashMap<String, u64>,
    pub sessions: CountDur,
    pub sessions_by_db: AHashMap<String, CountDur>,
    pub temp_files: u64,
    pub temp_bytes: u64,
    pub temp_max: u64,
    pub locks: AHashMap<String, CountDur>,
    pub lock_still_waiting: u64,
    pub checkpoints: Checkpoints,
    pub autovacuum: AHashMap<String, u64>,
    pub autoanalyze: AHashMap<String, u64>,
    pub temp_queries: AHashMap<u64, TempQuery>,
    pub pgb: Pgb,
}

fn s(b: &[u8]) -> &str {
    std::str::from_utf8(b).unwrap_or("?")
}

fn bump(map: &mut AHashMap<String, u64>, key: &[u8], n: u64) {
    let k = s(key);
    if let Some(v) = map.get_mut(k) {
        *v += n;
    } else {
        map.insert(k.to_owned(), n);
    }
}

fn bump_cd(map: &mut AHashMap<String, CountDur>, key: &[u8], us: u64) {
    let k = s(key);
    if let Some(v) = map.get_mut(k) {
        v.add(us);
    } else {
        let mut cd = CountDur::default();
        cd.add(us);
        map.insert(k.to_owned(), cd);
    }
}

fn truncate(b: &[u8], max: usize) -> String {
    let b = if b.len() > max { &b[..max] } else { b };
    String::from_utf8_lossy(b).into_owned()
}

/// "12.345" -> 12345 (thousandths). Log durations always print three decimals.
fn parse_milli(b: &[u8]) -> Option<(u64, usize)> {
    let mut whole: u64 = 0;
    let mut frac: u64 = 0;
    let mut fd = 0;
    let mut i = 0;
    let mut seen = false;
    while i < b.len() && b[i].is_ascii_digit() {
        whole = whole * 10 + (b[i] - b'0') as u64;
        i += 1;
        seen = true;
    }
    if i < b.len() && b[i] == b'.' {
        i += 1;
        while i < b.len() && b[i].is_ascii_digit() {
            if fd < 3 {
                frac = frac * 10 + (b[i] - b'0') as u64;
                fd += 1;
            }
            i += 1;
            seen = true;
        }
    }
    while fd < 3 {
        frac *= 10;
        fd += 1;
    }
    if seen {
        Some((whole * 1000 + frac, i))
    } else {
        None
    }
}

fn parse_u64(b: &[u8]) -> Option<(u64, usize)> {
    let mut v = 0u64;
    let mut i = 0;
    while i < b.len() && b[i].is_ascii_digit() {
        v = v * 10 + (b[i] - b'0') as u64;
        i += 1;
    }
    if i == 0 { None } else { Some((v, i)) }
}

/// Number right after `key` in `msg`.
fn num_after(msg: &[u8], key: &[u8]) -> Option<u64> {
    let p = memmem::find(msg, key)?;
    parse_u64(&msg[p + key.len()..]).map(|x| x.0)
}

fn milli_after(msg: &[u8], key: &[u8]) -> Option<u64> {
    let p = memmem::find(msg, key)?;
    parse_milli(&msg[p + key.len()..]).map(|x| x.0)
}

/// "YYYY-MM-DD HH:MM..." -> YYYYMMDDHHMM. Also accepts epoch seconds (%n).
pub fn minute_key(ts: &[u8]) -> Option<u64> {
    if ts.len() >= 16 && ts[4] == b'-' {
        let mut k = 0u64;
        for &i in &[0usize, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15] {
            let d = ts[i];
            if !d.is_ascii_digit() {
                return None;
            }
            k = k * 10 + (d - b'0') as u64;
        }
        return Some(k);
    }
    let (secs, _) = parse_u64(ts)?;
    let days = (secs / 86400) as i64;
    let rem = secs % 86400;
    let (y, m, d) = civil_from_days(days);
    Some(
        ((y as u64 * 100 + m as u64) * 100 + d as u64) * 10000
            + (rem / 3600) * 100
            + (rem % 3600) / 60,
    )
}

fn civil_from_days(z: i64) -> (i64, u32, u32) {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = (doy - (153 * mp + 2) / 5 + 1) as u32;
    let m = if mp < 10 { mp + 3 } else { mp - 9 } as u32;
    (if m <= 2 { y + 1 } else { y }, m, d)
}

impl Stats {
    pub fn merge(&mut self, mut o: Stats) {
        self.lines += o.lines;
        self.bytes += o.bytes;
        for i in 0..self.severities.len() {
            self.severities[i] += o.severities[i];
        }
        if !o.first_ts.is_empty() && (self.first_ts.is_empty() || o.first_ts < self.first_ts) {
            self.first_ts = o.first_ts;
        }
        if o.last_ts > self.last_ts {
            self.last_ts = o.last_ts;
        }
        self.queries.merge(&o.queries);
        for i in 0..self.by_kind.len() {
            self.by_kind[i].merge(&o.by_kind[i]);
        }
        self.execute.merge(&o.execute);
        self.prepare.merge(&o.prepare);
        self.bind.merge(&o.bind);
        for i in 0..self.hist.len() {
            self.hist[i] += o.hist[i];
        }
        for (k, g) in o.groups {
            match self.groups.get_mut(&k) {
                Some(m) => {
                    m.count += g.count;
                    m.us += g.us;
                    m.min_us = m.min_us.min(g.min_us);
                    if g.max_us > m.max_us {
                        m.max_us = g.max_us;
                        m.sample = g.sample;
                    }
                }
                None => {
                    self.groups.insert(k, g);
                }
            }
        }
        self.slowest.extend(o.slowest);
        self.slowest.sort_by_key(|b| std::cmp::Reverse(b.us));
        for (k, m) in o.minutes {
            self.minutes.entry(k).or_default().merge(&m);
        }
        for (dst, src) in [
            (&mut self.by_db, o.by_db),
            (&mut self.by_user, o.by_user),
            (&mut self.by_app, o.by_app),
            (&mut self.by_client, o.by_client),
            (&mut self.sessions_by_db, o.sessions_by_db),
            (&mut self.locks, o.locks),
        ] {
            for (k, v) in src {
                dst.entry(k).or_default().merge(&v);
            }
        }
        for (k, e) in o.errors {
            match self.errors.get_mut(&k) {
                Some(m) => {
                    m.count += e.count;
                    if e.first_ts < m.first_ts {
                        m.first_ts = e.first_ts;
                    }
                    if m.sample.is_empty() {
                        m.sample = e.sample;
                    }
                }
                None => {
                    self.errors.insert(k, e);
                }
            }
        }
        self.errors_total += o.errors_total;
        self.connections += o.connections;
        for (dst, src) in [
            (&mut self.conn_by_db, o.conn_by_db),
            (&mut self.conn_by_user, o.conn_by_user),
            (&mut self.conn_by_host, o.conn_by_host),
            (&mut self.autovacuum, o.autovacuum),
            (&mut self.autoanalyze, o.autoanalyze),
            (
                &mut self.checkpoints.reasons,
                std::mem::take(&mut o.checkpoints.reasons),
            ),
        ] {
            for (k, v) in src {
                *dst.entry(k).or_default() += v;
            }
        }
        self.sessions.merge(&o.sessions);
        self.temp_files += o.temp_files;
        self.temp_bytes += o.temp_bytes;
        self.temp_max = self.temp_max.max(o.temp_max);
        self.lock_still_waiting += o.lock_still_waiting;
        let c = &mut self.checkpoints;
        let oc = &o.checkpoints;
        c.count += oc.count;
        c.buffers += oc.buffers;
        c.write_ms += oc.write_ms;
        c.sync_ms += oc.sync_ms;
        c.total_ms += oc.total_ms;
        c.wal_added += oc.wal_added;
        c.wal_removed += oc.wal_removed;
        c.wal_recycled += oc.wal_recycled;
        for (k, t) in o.temp_queries {
            match self.temp_queries.get_mut(&k) {
                Some(m) => {
                    m.count += t.count;
                    m.bytes += t.bytes;
                }
                None => {
                    self.temp_queries.insert(k, t);
                }
            }
        }
        let (p, op) = (&mut self.pgb, o.pgb);
        p.lines += op.lines;
        p.logins += op.logins;
        p.server_conns += op.server_conns;
        p.session_s += op.session_s;
        for (dst, src) in [
            (&mut p.logins_by_db, op.logins_by_db),
            (&mut p.logins_by_user, op.logins_by_user),
            (&mut p.logins_by_host, op.logins_by_host),
            (&mut p.server_conns_by_db, op.server_conns_by_db),
            (&mut p.closes, op.closes),
            (&mut p.server_closes, op.server_closes),
        ] {
            for (k, v) in src {
                *dst.entry(k).or_default() += v;
            }
        }
        for (k, v) in op.samples {
            let m = p.samples.entry(k).or_default();
            m.n += v.n;
            m.xacts += v.xacts;
            m.queries += v.queries;
            m.bytes_in += v.bytes_in;
            m.bytes_out += v.bytes_out;
            m.xact_us += v.xact_us;
            m.query_us += v.query_us;
            m.wait_us += v.wait_us;
        }
        for (k, (sev, n)) in op.errors {
            p.errors.entry(k).or_insert((sev, 0)).1 += n;
        }
    }

    /// Keep only the top-N slowest queries (after merges).
    pub fn trim(&mut self, top: usize) {
        self.slowest.sort_by_key(|b| std::cmp::Reverse(b.us));
        self.slowest.truncate(top);
    }
}

/// Include/exclude filters and time window (pgBadger's -d/-u/-N, --exclude-*, -b/-e).
#[derive(Debug, Clone, Default)]
pub struct Filters {
    pub dbs: Vec<String>,
    pub users: Vec<String>,
    pub apps: Vec<String>,
    pub exclude_dbs: Vec<String>,
    pub exclude_users: Vec<String>,
    pub exclude_apps: Vec<String>,
    pub begin: String,
    pub end: String,
}

impl Filters {
    pub fn active(&self) -> bool {
        !(self.dbs.is_empty()
            && self.users.is_empty()
            && self.apps.is_empty()
            && self.exclude_dbs.is_empty()
            && self.exclude_users.is_empty()
            && self.exclude_apps.is_empty()
            && self.begin.is_empty()
            && self.end.is_empty())
    }

    /// Should this record be skipped? Background records (no db/user) are kept
    /// by include filters, as pgBadger does.
    fn skip(&self, m: &Meta) -> bool {
        let has = |list: &Vec<String>, v: &[u8]| list.iter().any(|x| x.as_bytes() == v);
        if !self.begin.is_empty() && !m.ts.is_empty() && m.ts < self.begin.as_bytes() {
            return true;
        }
        if !self.end.is_empty()
            && !m.ts.is_empty()
            && &m.ts[..m.ts.len().min(self.end.len())] > self.end.as_bytes()
        {
            return true;
        }
        (!self.dbs.is_empty() && !m.db.is_empty() && !has(&self.dbs, m.db))
            || (!self.users.is_empty() && !m.user.is_empty() && !has(&self.users, m.user))
            || (!self.apps.is_empty() && !m.app.is_empty() && !has(&self.apps, m.app))
            || has(&self.exclude_dbs, m.db)
            || has(&self.exclude_users, m.user)
            || has(&self.exclude_apps, m.app)
    }
}

#[derive(Debug, Clone, Default)]
pub struct AnalyzerOpts {
    pub top: usize,
    /// Group queries by the server's query_id when the log carries one.
    pub group_by_qid: bool,
    /// Keep one `Stats` per calendar day (incremental mode).
    pub split_days: bool,
    pub filters: Filters,
}

pub struct Analyzer {
    pub stats: Stats,
    opts: AnalyzerOpts,
    filter: bool,
    buf: Vec<u8>,
    ebuf: Vec<u8>,
    slow_min: u64,
    /// pid hash and error key of the last ERROR, to attach its STATEMENT.
    last_err: Option<(u64, u64)>,
    /// pid hash and size of the last temp file, to attach its STATEMENT.
    last_temp: Option<(u64, u64)>,
    /// Last statement per pid, for log_duration lines that carry no text.
    last_stmt: AHashMap<u64, (u64, Kind)>,
    cur_day: u32,
    days: AHashMap<u32, (Stats, u64)>,
}

/// "YYYY-MM-DD..." -> YYYYMMDD
pub fn day_key(ts: &[u8]) -> Option<u32> {
    minute_key(ts).map(|m| (m / 10000) as u32)
}

impl Analyzer {
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(top: usize) -> Self {
        Self::with(AnalyzerOpts {
            top,
            ..Default::default()
        })
    }

    pub fn with(opts: AnalyzerOpts) -> Self {
        Analyzer {
            stats: Stats::default(),
            filter: opts.filters.active(),
            opts,
            buf: Vec::with_capacity(4096),
            ebuf: Vec::new(),
            slow_min: 0,
            last_err: None,
            last_temp: None,
            last_stmt: AHashMap::new(),
            cur_day: 0,
            days: AHashMap::new(),
        }
    }

    /// Finish and return stats per day (key 0 when not splitting by day).
    pub fn finish(mut self) -> AHashMap<u32, Stats> {
        let mut out: AHashMap<u32, Stats> = self.days.drain().map(|(k, (s, _))| (k, s)).collect();
        let cur = std::mem::take(&mut self.stats);
        match out.get_mut(&self.cur_day) {
            Some(s) => s.merge(cur),
            None => {
                out.insert(self.cur_day, cur);
            }
        }
        out
    }

    /// Switch the active `Stats` to the record's day.
    fn route_day(&mut self, ts: &[u8]) {
        let Some(day) = day_key(ts) else { return };
        if day == self.cur_day {
            return;
        }
        let old = std::mem::take(&mut self.stats);
        let old_min = self.slow_min;
        if old.lines > 0 || old.queries.count > 0 || !old.first_ts.is_empty() || self.cur_day != 0 {
            match self.days.get_mut(&self.cur_day) {
                Some(e) => e.0.merge(old),
                None => {
                    self.days.insert(self.cur_day, (old, old_min));
                }
            }
        }
        let (st, m) = self.days.remove(&day).unwrap_or_default();
        self.stats = st;
        self.slow_min = m;
        self.cur_day = day;
    }

    /// Count physical input (lines and bytes) against the active day.
    pub fn add_input(&mut self, lines: u64, bytes: u64) {
        self.stats.lines += lines;
        self.stats.bytes += bytes;
    }

    /// Feed one log record. `stmt` carries the statement for formats that
    /// keep it in the same record (csvlog, jsonlog).
    pub fn record(&mut self, meta: &Meta, sev: &[u8], msg: &[u8], stmt: Option<&[u8]>) {
        if self.filter && self.opts.filters.skip(meta) {
            return;
        }
        if self.opts.split_days {
            self.route_day(meta.ts);
        }
        let st = &mut self.stats;
        let si = sev_index(sev);
        st.severities[si] += 1;
        let ts = meta.ts;
        if !ts.is_empty() {
            if st.first_ts.is_empty() || ts < st.first_ts.as_bytes() {
                st.first_ts = s(ts).to_owned();
            }
            if ts > st.last_ts.as_bytes() {
                st.last_ts = s(ts).to_owned();
            }
        }
        let minute = minute_key(ts).unwrap_or(0);
        match si {
            0 => {
                self.log_line(meta, msg, minute);
                // csvlog/jsonlog carry the temp file's statement in the same record.
                if let (Some((_, size)), Some(q)) = (self.last_temp, stmt)
                    && msg.starts_with(b"temporary file: ")
                {
                    self.last_temp = None;
                    self.temp_statement(q, size);
                }
            }
            1..=3 => {
                st.errors_total += 1;
                st.minutes.entry(minute).or_default().errors += 1;
                normalize_error(msg, &mut self.ebuf);
                let key = xxh3_64(&self.ebuf) ^ (si as u64);
                let e = st.errors.entry(key).or_insert_with(|| ErrGroup {
                    severity: s(sev).to_owned(),
                    text: String::from_utf8_lossy(&self.ebuf).into_owned(),
                    count: 0,
                    first_ts: s(ts).to_owned(),
                    sample: String::new(),
                });
                e.count += 1;
                if let Some(q) = stmt
                    && e.sample.is_empty()
                    && !q.is_empty()
                {
                    e.sample = truncate(q, SAMPLE_MAX);
                }
                self.last_err = Some((xxh3_64(meta.pid), key));
            }
            10 => {
                let pid = xxh3_64(meta.pid);
                if let Some((p, key)) = self.last_err.take()
                    && p == pid
                    && let Some(e) = st.errors.get_mut(&key)
                    && e.sample.is_empty()
                {
                    e.sample = truncate(msg, SAMPLE_MAX);
                }
                if let Some((p, size)) = self.last_temp.take()
                    && p == pid
                {
                    self.temp_statement(msg, size);
                }
            }
            _ => {}
        }
    }

    fn log_line(&mut self, meta: &Meta, msg: &[u8], minute: u64) {
        let st = &mut self.stats;
        if let Some(rest) = msg.strip_prefix(b"duration: ") {
            let Some((us, n)) = parse_milli(rest) else {
                return;
            };
            let rest = &rest[n..];
            let Some(rest) = rest.strip_prefix(b" ms  ") else {
                return;
            };
            if rest.is_empty() || rest == b"\n" {
                // log_duration alone: add it to this session's last statement.
                self.attach_duration(meta, us, minute);
            } else if let Some(q) = rest.strip_prefix(b"statement: ") {
                self.query(meta, us, q, minute);
            } else if let Some(r) = rest.strip_prefix(b"execute ") {
                if let Some(p) = memmem::find(r, b": ") {
                    st.execute.add(us);
                    self.query(meta, us, &r[p + 2..], minute);
                }
            } else if rest.starts_with(b"parse ") {
                st.prepare.add(us);
            } else if rest.starts_with(b"bind ") {
                st.bind.add(us);
            }
            return;
        }
        if let Some(q) = msg.strip_prefix(b"statement: ") {
            // log_statement without a duration: count it, time unknown (pgBadger does the same).
            self.query(meta, 0, q, minute);
            return;
        }
        if msg.starts_with(b"connection received:") {
            if let Some(p) = memmem::find(msg, b"host=") {
                let h = &msg[p + 5..];
                let e = h.iter().position(|&b| b == b' ').unwrap_or(h.len());
                bump(&mut st.conn_by_host, &h[..e], 1);
            }
        } else if msg.starts_with(b"connection authorized:") {
            // Counted here, like pgBadger: failed handshakes never get this far.
            st.connections += 1;
            st.minutes.entry(minute).or_default().connections += 1;
            let field = |k: &[u8]| -> Option<&[u8]> {
                let p = memmem::find(msg, k)?;
                let v = &msg[p + k.len()..];
                let e = v
                    .iter()
                    .position(|&b| b == b' ' || b == b'\n')
                    .unwrap_or(v.len());
                Some(&v[..e])
            };
            if let Some(u) = field(b"user=") {
                bump(&mut st.conn_by_user, u, 1);
            }
            if let Some(d) = field(b"database=") {
                bump(&mut st.conn_by_db, d, 1);
            }
        } else if let Some(r) = msg.strip_prefix(b"disconnection: session time: ") {
            // H:MM:SS.mmm
            let mut ms = 0u64;
            let mut parts = r.splitn(3, |&b| b == b':');
            let h = parts.next().and_then(parse_u64).map_or(0, |x| x.0);
            let m = parts.next().and_then(parse_u64).map_or(0, |x| x.0);
            if let Some(sec) = parts.next().and_then(parse_milli) {
                ms = (h * 3600 + m * 60) * 1000 + sec.0;
            }
            st.sessions.add(ms);
            let db = memmem::find(r, b"database=").map(|p| {
                let v = &r[p + 9..];
                &v[..v.iter().position(|&b| b == b' ').unwrap_or(v.len())]
            });
            if let Some(db) = db {
                bump_cd(&mut st.sessions_by_db, db, ms);
            }
        } else if msg.starts_with(b"temporary file: ") {
            if let Some(size) = num_after(msg, b", size ") {
                st.temp_files += 1;
                st.temp_bytes += size;
                st.temp_max = st.temp_max.max(size);
                let m = st.minutes.entry(minute).or_default();
                m.temp_files += 1;
                m.temp_bytes += size;
                self.last_temp = Some((xxh3_64(meta.pid), size));
            }
        } else if let Some(r) = msg.strip_prefix(b"checkpoint starting: ") {
            let e = r.iter().position(|&b| b == b'\n').unwrap_or(r.len());
            bump(&mut st.checkpoints.reasons, &r[..e], 1);
        } else if msg.starts_with(b"checkpoint complete: ") {
            let c = &mut st.checkpoints;
            c.count += 1;
            c.buffers += num_after(msg, b"wrote ").unwrap_or(0);
            c.write_ms += milli_after(msg, b"write=").unwrap_or(0);
            c.sync_ms += milli_after(msg, b"sync=").unwrap_or(0);
            c.total_ms += milli_after(msg, b"total=").unwrap_or(0);
            if let Some(p) = memmem::find(msg, b"WAL file(s) added") {
                c.wal_added += msg[..p]
                    .rsplit(|&b| b == b' ')
                    .nth(1)
                    .and_then(parse_u64)
                    .map_or(0, |x| x.0);
            }
            c.wal_removed += num_after(msg, b"added, ").unwrap_or(0);
            c.wal_recycled += num_after(msg, b"removed, ").unwrap_or(0);
            st.minutes.entry(minute).or_default().checkpoints += 1;
        } else if msg.starts_with(b"automatic ") {
            // "automatic vacuum of table", "automatic aggressive vacuum (to prevent
            // wraparound) of table", "automatic analyze of table"
            let head_end = memchr::memchr(b'\n', msg).unwrap_or(msg.len());
            if let Some(p) = memmem::find(&msg[..head_end], b" of table \"") {
                let head = &msg[..p];
                let r = &msg[p + 11..];
                let e = memchr::memchr(b'"', r).unwrap_or(r.len());
                if memmem::find(head, b"vacuum").is_some() {
                    bump(&mut st.autovacuum, &r[..e], 1);
                } else if memmem::find(head, b"analyze").is_some() {
                    bump(&mut st.autoanalyze, &r[..e], 1);
                }
            }
        } else if msg.starts_with(b"process ") {
            if memmem::find(msg, b" still waiting for ").is_some() {
                st.lock_still_waiting += 1;
                st.minutes.entry(minute).or_default().lock_waits += 1;
            } else if let Some(p) = memmem::find(msg, b" acquired ") {
                let r = &msg[p + 10..];
                let e = r.iter().position(|&b| b == b' ').unwrap_or(r.len());
                let us = milli_after(msg, b" after ").unwrap_or(0);
                bump_cd(&mut st.locks, &r[..e], us);
            }
        }
    }

    fn attach_duration(&mut self, meta: &Meta, us: u64, minute: u64) {
        let Some(&(key, kind)) = self.last_stmt.get(&xxh3_64(meta.pid)) else {
            return;
        };
        let st = &mut self.stats;
        if let Some(g) = st.groups.get_mut(&key) {
            g.us += us;
            g.max_us = g.max_us.max(us);
        }
        st.queries.us += us;
        st.by_kind[kind.idx()].us += us;
        st.minutes.entry(minute).or_default().us += us;
    }

    fn temp_statement(&mut self, q: &[u8], size: u64) {
        let h = normalize_query(q, &mut self.buf);
        let t = self
            .stats
            .temp_queries
            .entry(h)
            .or_insert_with(|| TempQuery {
                text: String::from_utf8_lossy(&self.buf).into_owned(),
                sample: truncate(q, SAMPLE_MAX),
                count: 0,
                bytes: 0,
            });
        t.count += 1;
        t.bytes += size;
    }

    /// Feed one PgBouncer log line (already split into time, level and message).
    pub fn pgbouncer(&mut self, ts: &[u8], level: &[u8], msg: &[u8]) {
        if self.opts.split_days {
            self.route_day(ts);
        }
        let st = &mut self.stats;
        if !ts.is_empty() {
            if st.first_ts.is_empty() || ts < st.first_ts.as_bytes() {
                st.first_ts = s(ts).to_owned();
            }
            if ts > st.last_ts.as_bytes() {
                st.last_ts = s(ts).to_owned();
            }
        }
        let p = &mut st.pgb;
        p.lines += 1;
        // "C-0x55d0: db/user@host:port <event>"
        let (who, ev) = match memmem::find(msg, b": ") {
            Some(i) if msg.starts_with(b"C-0x") || msg.starts_with(b"S-0x") => {
                (&msg[i + 2..], &msg[i + 2..])
            }
            _ => (&msg[..0], msg),
        };
        let (db, user, host, ev) = match who.iter().position(|&b| b == b' ') {
            Some(sp) if !who.is_empty() => {
                let id = &who[..sp];
                let slash = id.iter().position(|&b| b == b'/').unwrap_or(0);
                let at = id.iter().rposition(|&b| b == b'@').unwrap_or(id.len());
                let hp = if at < id.len() {
                    &id[at + 1..]
                } else {
                    &id[..0]
                };
                let host = &hp[..hp.iter().rposition(|&b| b == b':').unwrap_or(hp.len())];
                (
                    &id[..slash],
                    if slash < at {
                        &id[slash + 1..at]
                    } else {
                        &id[..0]
                    },
                    host,
                    &who[sp + 1..],
                )
            }
            _ => (&msg[..0], &msg[..0], &msg[..0], ev),
        };
        if level == b"LOG" {
            if ev.starts_with(b"login attempt:") {
                p.logins += 1;
                bump(&mut p.logins_by_db, db, 1);
                bump(&mut p.logins_by_user, user, 1);
                bump(&mut p.logins_by_host, host, 1);
            } else if ev.starts_with(b"new connection to server") {
                p.server_conns += 1;
                bump(&mut p.server_conns_by_db, db, 1);
            } else if let Some(r) = ev.strip_prefix(b"closing because: ") {
                let end = memmem::find(r, b" (age=").unwrap_or(r.len());
                if msg.starts_with(b"C-0x") {
                    bump(&mut p.closes, &r[..end], 1);
                    if let Some(a) = num_after(r, b"(age=") {
                        p.session_s += a;
                    }
                } else {
                    bump(&mut p.server_closes, &r[..end], 1);
                }
            } else if let Some(r) = msg.strip_prefix(b"stats: ") {
                let minute = minute_key(ts).unwrap_or(0);
                let rate = |k: &[u8]| -> u64 {
                    // "<n> <key>" pairs: the number precedes the key.
                    memmem::find(r, k)
                        .and_then(|i| r[..i].rsplit(|&b| b == b' ').next().and_then(parse_u64))
                        .map_or(0, |x| x.0)
                };
                let after = |k: &[u8]| num_after(r, k).unwrap_or(0);
                let m = p.samples.entry(minute).or_default();
                m.n += 1;
                m.xacts += rate(b" xacts/s");
                m.queries += rate(b" queries/s");
                m.bytes_in += after(b"in ");
                m.bytes_out += after(b"out ");
                m.xact_us += after(b"xact ");
                m.query_us += after(b"query ");
                m.wait_us += after(b"wait ");
            }
        } else if matches!(level, b"WARNING" | b"ERROR" | b"FATAL") {
            normalize_error(ev, &mut self.ebuf);
            let k = String::from_utf8_lossy(&self.ebuf).into_owned();
            p.errors.entry(k).or_insert((s(level).to_owned(), 0)).1 += 1;
        }
    }

    fn query(&mut self, meta: &Meta, us: u64, raw: &[u8], minute: u64) {
        let st = &mut self.stats;
        let norm_h = normalize_query(raw, &mut self.buf);
        let h = if self.opts.group_by_qid && !meta.qid.is_empty() && meta.qid != b"0" {
            xxh3_64(meta.qid) ^ 0x9e37_79b9_7f4a_7c15
        } else {
            norm_h
        };
        let g = match st.groups.get_mut(&h) {
            Some(g) => g,
            None => {
                let kind = classify(&self.buf);
                st.groups.entry(h).or_insert(Group {
                    text: String::from_utf8_lossy(&self.buf).into_owned(),
                    kind,
                    count: 0,
                    us: 0,
                    min_us: u64::MAX,
                    max_us: 0,
                    sample: String::new(),
                })
            }
        };
        g.count += 1;
        g.us += us;
        g.min_us = g.min_us.min(us);
        if us > g.max_us || g.sample.is_empty() {
            g.max_us = g.max_us.max(us);
            g.sample = truncate(raw, SAMPLE_MAX);
        }
        let kind = g.kind;
        if us == 0 && !meta.pid.is_empty() {
            if self.last_stmt.len() > 100_000 {
                self.last_stmt.clear();
            }
            self.last_stmt.insert(xxh3_64(meta.pid), (h, kind));
        }
        st.queries.add(us);
        st.by_kind[kind.idx()].add(us);
        let ms = us / 1000;
        let b = HIST_MS
            .iter()
            .position(|&ub| ms < ub)
            .unwrap_or(HIST_MS.len());
        st.hist[b] += 1;
        let m = st.minutes.entry(minute).or_default();
        m.queries += 1;
        m.us += us;
        bump_cd(&mut st.by_db, meta.db, us);
        bump_cd(&mut st.by_user, meta.user, us);
        bump_cd(&mut st.by_app, meta.app, us);
        bump_cd(&mut st.by_client, meta.client, us);
        let top = self.opts.top;
        if st.slowest.len() < top || us > self.slow_min {
            let slow = Slow {
                us,
                ts: s(meta.ts).to_owned(),
                db: s(meta.db).to_owned(),
                user: s(meta.user).to_owned(),
                query: truncate(raw, SAMPLE_MAX),
            };
            if st.slowest.len() < top {
                st.slowest.push(slow);
            } else {
                let (i, _) = st
                    .slowest
                    .iter()
                    .enumerate()
                    .min_by_key(|(_, x)| x.us)
                    .unwrap();
                st.slowest[i] = slow;
            }
            if st.slowest.len() >= top {
                self.slow_min = st.slowest.iter().map(|x| x.us).min().unwrap_or(0);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn milli() {
        assert_eq!(parse_milli(b"0.150 ms").unwrap().0, 150);
        assert_eq!(parse_milli(b"17.178").unwrap().0, 17178);
        assert_eq!(parse_milli(b"26").unwrap().0, 26000);
    }

    #[test]
    fn minutes() {
        assert_eq!(
            minute_key(b"2026-12-15 04:59:29.604 PKT"),
            Some(202612150459)
        );
        assert_eq!(minute_key(b"0"), Some(197001010000));
        assert_eq!(minute_key(b"1765774769.604"), Some(202512150459));
    }

    #[test]
    fn events() {
        let mut a = Analyzer::new(5);
        let m = Meta {
            ts: b"2026-12-15 04:59:29.604 PKT",
            pid: b"1",
            user: b"u",
            db: b"d",
            app: b"a",
            client: b"c",
            qid: b"",
        };
        a.record(&m, b"LOG", b"duration: 1.500 ms  statement: SELECT 1", None);
        a.record(
            &m,
            b"LOG",
            b"duration: 2.000 ms  statement: select 2;",
            None,
        );
        a.record(
            &m,
            b"LOG",
            b"duration: 0.010 ms  execute <unnamed>: SELECT $1",
            None,
        );
        a.record(
            &m,
            b"LOG",
            b"duration: 0.010 ms  parse <unnamed>: SELECT $1",
            None,
        );
        a.record(&m, b"ERROR", b"division by zero", None);
        a.record(&m, b"STATEMENT", b"SELECT 1/0;", None);
        a.record(
            &m,
            b"LOG",
            b"temporary file: path \"base/pgsql_tmp/x\", size 8192",
            None,
        );
        a.record(
            &m,
            b"LOG",
            b"process 9 acquired ShareLock on transaction 5 after 302.764 ms",
            None,
        );
        a.record(
            &m,
            b"LOG",
            b"disconnection: session time: 0:01:00.020 user=u database=d host=[local]",
            None,
        );
        a.record(&m, b"LOG", b"checkpoint complete: wrote 4500 buffers (27.5%); 0 WAL file(s) added, 1 removed, 8 recycled; write=26.164 s, sync=0.010 s, total=26.179 s", None);
        let s = &a.stats;
        assert_eq!(s.queries.count, 3);
        assert_eq!(s.queries.us, 3510);
        assert_eq!(s.groups.len(), 1);
        assert_eq!(s.prepare.count, 1);
        assert_eq!(s.errors_total, 1);
        assert_eq!(s.errors.values().next().unwrap().sample, "SELECT 1/0;");
        assert_eq!(s.temp_bytes, 8192);
        assert_eq!(s.locks["ShareLock"].us, 302764);
        assert_eq!(s.sessions.us, 60020);
        assert_eq!(s.checkpoints.buffers, 4500);
        assert_eq!(s.checkpoints.wal_removed, 1);
        assert_eq!(s.checkpoints.wal_recycled, 8);
        assert_eq!(s.checkpoints.write_ms, 26164);
        a.record(
            &m,
            b"LOG",
            b"automatic vacuum of table \"d.public.t\": index scans: 1",
            None,
        );
        a.record(
            &m,
            b"LOG",
            b"automatic aggressive vacuum of table \"d.public.t\": index scans: 0",
            None,
        );
        a.record(
            &m,
            b"LOG",
            b"automatic aggressive vacuum to prevent wraparound of table \"d.public.u\": x",
            None,
        );
        a.record(
            &m,
            b"LOG",
            b"automatic analyze of table \"d.public.t\"",
            None,
        );
        assert_eq!(a.stats.autovacuum["d.public.t"], 2);
        assert_eq!(a.stats.autovacuum["d.public.u"], 1);
        assert_eq!(a.stats.autoanalyze["d.public.t"], 1);
    }
}
