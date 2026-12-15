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

#[derive(Default, Clone, Copy, Debug)]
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

#[derive(Debug, Clone)]
pub struct Group {
    pub text: String,
    pub kind: Kind,
    pub count: u64,
    pub us: u64,
    pub min_us: u64,
    pub max_us: u64,
    pub sample: String,
}

#[derive(Debug, Clone)]
pub struct Slow {
    pub us: u64,
    pub ts: String,
    pub db: String,
    pub user: String,
    pub query: String,
}

#[derive(Debug, Clone, Default)]
pub struct ErrGroup {
    pub severity: String,
    pub text: String,
    pub count: u64,
    pub first_ts: String,
    pub sample: String,
}

#[derive(Debug, Clone, Copy, Default)]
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

#[derive(Debug, Clone, Default)]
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

#[derive(Debug, Clone, Default)]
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
        self.slowest.sort_by(|a, b| b.us.cmp(&a.us));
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
    }
}

pub struct Analyzer {
    pub stats: Stats,
    top: usize,
    buf: Vec<u8>,
    ebuf: Vec<u8>,
    slow_min: u64,
    /// pid hash and error key of the last ERROR, to attach its STATEMENT.
    last_err: Option<(u64, u64)>,
}

impl Analyzer {
    pub fn new(top: usize) -> Self {
        Analyzer {
            stats: Stats::default(),
            top,
            buf: Vec::with_capacity(4096),
            ebuf: Vec::new(),
            slow_min: 0,
            last_err: None,
        }
    }

    /// Feed one log record. `stmt` carries the statement for formats that
    /// keep it in the same record (csvlog, jsonlog).
    pub fn record(&mut self, meta: &Meta, sev: &[u8], msg: &[u8], stmt: Option<&[u8]>) {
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
            0 => self.log_line(meta, msg, minute),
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
                if let Some(q) = stmt {
                    if e.sample.is_empty() && !q.is_empty() {
                        e.sample = truncate(q, SAMPLE_MAX);
                    }
                }
                self.last_err = Some((xxh3_64(meta.pid), key));
            }
            10 => {
                if let Some((pid, key)) = self.last_err.take() {
                    if pid == xxh3_64(meta.pid) {
                        if let Some(e) = st.errors.get_mut(&key) {
                            if e.sample.is_empty() {
                                e.sample = truncate(msg, SAMPLE_MAX);
                            }
                        }
                    }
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
            if let Some(q) = rest.strip_prefix(b"statement: ") {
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
        if msg.starts_with(b"connection received:") {
            st.connections += 1;
            st.minutes.entry(minute).or_default().connections += 1;
            if let Some(p) = memmem::find(msg, b"host=") {
                let h = &msg[p + 5..];
                let e = h.iter().position(|&b| b == b' ').unwrap_or(h.len());
                bump(&mut st.conn_by_host, &h[..e], 1);
            }
        } else if msg.starts_with(b"connection authorized:") {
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

    fn query(&mut self, meta: &Meta, us: u64, raw: &[u8], minute: u64) {
        let st = &mut self.stats;
        let h = normalize_query(raw, &mut self.buf);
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
        if st.slowest.len() < self.top || us > self.slow_min {
            let slow = Slow {
                us,
                ts: s(meta.ts).to_owned(),
                db: s(meta.db).to_owned(),
                user: s(meta.user).to_owned(),
                query: truncate(raw, SAMPLE_MAX),
            };
            if st.slowest.len() < self.top {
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
            if st.slowest.len() >= self.top {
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
