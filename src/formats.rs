//! Parsers for log shapes other than plain stderr/csvlog/jsonlog:
//! Google Cloud Logging exports (Cloud SQL, AlloyDB), syslog and PgBouncer.

use crate::prefix::{Meta, Prefix, ts_len};
use crate::stats::Analyzer;
use ahash::AHashMap;
use memchr::memmem;
use std::borrow::Cow;

const SEVERITY_WORDS: [&[u8]; 17] = [
    b"LOG",
    b"ERROR",
    b"FATAL",
    b"PANIC",
    b"WARNING",
    b"NOTICE",
    b"INFO",
    b"DETAIL",
    b"HINT",
    b"CONTEXT",
    b"STATEMENT",
    b"QUERY",
    b"LOCATION",
    b"DEBUG1",
    b"DEBUG2",
    b"DEBUG3",
    b"DEBUG4",
];

/// A log record split out of a line without knowing its `log_line_prefix`.
#[derive(Debug, Default, Clone, Copy)]
pub struct Generic<'a> {
    pub ts: &'a [u8],
    pub pid: &'a [u8],
    pub db: &'a [u8],
    pub user: &'a [u8],
    pub app: &'a [u8],
    pub client: &'a [u8],
    pub qid: &'a [u8],
    pub sev: &'a [u8],
    pub msg: &'a [u8],
}

fn kv<'a>(h: &'a [u8], key: &[u8]) -> Option<&'a [u8]> {
    let mut from = 0;
    while let Some(i) = memmem::find(&h[from..], key) {
        let at = from + i;
        if at == 0 || !(h[at - 1].is_ascii_alphanumeric() || h[at - 1] == b'_') {
            let v = &h[at + key.len()..];
            let e = v
                .iter()
                .position(|&b| matches!(b, b',' | b' ' | b']'))
                .unwrap_or(v.len());
            return Some(&v[..e]);
        }
        from = at + 1;
    }
    None
}

/// Split `PREFIX SEVERITY:  message` by finding the severity, then pick the
/// usual fields out of the prefix: `[pid]`, `db=`, `user=`, `app=`,
/// `host=`/`client=`, `user@db`, `queryid=`.
pub fn generic(p: &[u8]) -> Option<Generic<'_>> {
    let mut g = Generic::default();
    let mut pos = 0;
    if let Some(l) = ts_len(p, true).or_else(|| ts_len(p, false)) {
        g.ts = &p[..l];
        pos = l;
    }
    let mut from = pos;
    let (start, at) = loop {
        let at = from + memmem::find(&p[from..], b":  ")?;
        let mut st = at;
        while st > pos && (p[st - 1].is_ascii_uppercase() || p[st - 1].is_ascii_digit()) {
            st -= 1;
        }
        if (st == pos || matches!(p[st - 1], b' ' | b':' | b']'))
            && SEVERITY_WORDS.contains(&&p[st..at])
        {
            break (st, at);
        }
        from = at + 1;
    };
    let head = &p[pos..start];
    g.sev = &p[start..at];
    let mut msg = &p[at + 3..];
    // AlloyDB puts the source location after the level: "ERROR:  [heap.c:123]  msg".
    if msg.first() == Some(&b'[')
        && let Some(e) = memchr::memchr(b']', msg)
        && memmem::find(&msg[..e], b".c:").is_some()
    {
        msg = &msg[e + 1..];
        while msg.first() == Some(&b' ') {
            msg = &msg[1..];
        }
    }
    g.msg = msg;
    if let Some(i) = memchr::memchr(b'[', head) {
        let r = &head[i + 1..];
        let e = r
            .iter()
            .position(|b| !b.is_ascii_digit())
            .unwrap_or(r.len());
        if e > 0 && r.get(e) == Some(&b']') {
            g.pid = &r[..e];
        }
    }
    g.db = kv(head, b"db=").unwrap_or(b"");
    g.user = kv(head, b"user=").unwrap_or(b"");
    g.app = kv(head, b"app=").unwrap_or(b"");
    g.client = kv(head, b"host=")
        .or_else(|| kv(head, b"client="))
        .unwrap_or(b"");
    g.qid = kv(head, b"queryid=")
        .or_else(|| kv(head, b"query_id="))
        .unwrap_or(b"");
    if g.db.is_empty()
        && g.user.is_empty()
        && let Some(tok) = head
            .split(|&b| b == b' ')
            .map(|t| t.strip_suffix(b":").unwrap_or(t))
            .filter(|t| !t.is_empty())
            .rev()
            .find(|t| {
                t.contains(&b'@')
                    && t.iter().all(|&b| {
                        b.is_ascii_alphanumeric()
                            || matches!(b, b'_' | b'.' | b'-' | b'@' | b'[' | b']')
                    })
            })
    {
        let at = tok.iter().position(|&b| b == b'@').unwrap();
        g.user = &tok[..at];
        g.db = &tok[at + 1..];
    }
    Some(g)
}

fn to_meta<'a>(g: &Generic<'a>, ts: &'a [u8]) -> Meta<'a> {
    Meta {
        ts,
        pid: g.pid,
        user: g.user,
        db: g.db,
        app: g.app,
        client: g.client,
        qid: g.qid,
    }
}

/// "2022-12-16T04:00:10.100100Z" -> "2022-12-16 04:00:10.100 UTC"
pub fn rfc3339_to_pg(t: &str) -> String {
    let b = t.as_bytes();
    if b.len() < 19 || b[10] != b'T' {
        return t.to_owned();
    }
    let mut out = String::with_capacity(27);
    out.push_str(&t[..10]);
    out.push(' ');
    out.push_str(&t[11..19]);
    let mut i = 19;
    if b.get(19) == Some(&b'.') {
        let frac: String = t[20..].chars().take_while(|c| c.is_ascii_digit()).collect();
        i = 20 + frac.len();
        out.push('.');
        out.push_str(&format!("{:0<3}", &frac[..frac.len().min(3)]));
    } else {
        out.push_str(".000");
    }
    let zone = &t[i..];
    out.push(' ');
    out.push_str(if zone.is_empty() || zone == "Z" {
        "UTC"
    } else {
        zone
    });
    out
}

// ---------- stderr without a known prefix ----------

/// Common `log_line_prefix` values, tried when the user passes no -p.
pub const PREFIX_CANDIDATES: [&str; 14] = [
    "%m [%p] ",
    "%m [%p] %q%u@%d ",
    "%t [%p] ",
    "%t [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h ",
    "%m [%p]: [%l-1] user=%u,db=%d,app=%a,client=%h ",
    "%t [%p]: [%l-1] user=%u,db=%d,host=%h,app=%a ",
    "%t [%p]: [%l-1] user=%u,db=%d ",
    "%m [%p]: user=%u,db=%d,app=%a,client=%h,xid=%x ",
    "%m [%p] user=%u,db=%d,app=%a,client=%h ",
    "%m [%p]: [%l-1] db=%d,user=%u ",
    "%m [%p] [queryid=%Q] %u@%d ",
    "%t:%r:%u@%d:[%p]:",
    "%m:%r:%u@%d:[%p]:%l:%e:%s:%v:%x:%c:%q%a",
    "%t [%p-%l] %q%u@%d ",
];

/// Pick the candidate prefix that parses the most lines of `head`, if it
/// covers at least 80% of the lines that start with a timestamp.
pub fn guess_prefix(head: &[u8]) -> Option<&'static str> {
    let lines: Vec<&[u8]> = head
        .split(|&b| b == b'\n')
        .filter(|l| ts_len(l, false).is_some())
        .take(500)
        .collect();
    if lines.is_empty() {
        return None;
    }
    let mut best = (0usize, None);
    for c in PREFIX_CANDIDATES {
        let p = Prefix::compile(c);
        let n = lines.iter().filter(|l| p.parse(l).is_some()).count();
        if n > best.0 {
            best = (n, Some(c));
        }
    }
    if best.0 * 5 >= lines.len() * 4 {
        best.1
    } else {
        None
    }
}

pub fn generic_record_start(line: &[u8]) -> bool {
    if ts_len(line, false).is_none() {
        return false;
    }
    let end = memchr::memchr(b'\n', line).unwrap_or(line.len());
    generic(&line[..end]).is_some_and(|g| crate::stats::is_primary(g.sev))
}

/// stderr logs whose prefix we couldn't match: split each line with `generic`.
pub fn parse_stderr_auto(chunk: &[u8], a: &mut Analyzer) {
    let base = chunk.as_ptr() as usize;
    let mut cur: Option<(Generic, usize, usize)> = None; // record, msg start, record end
    let mut ls = 0;
    while ls < chunk.len() {
        let le = memchr::memchr(b'\n', &chunk[ls..]).map_or(chunk.len(), |p| ls + p);
        let line = &chunk[ls..le];
        let g = if ts_len(line, false).is_some() {
            generic(line)
        } else {
            None
        };
        match g {
            Some(g) => {
                if let Some((pg, ms, re)) = cur.take() {
                    a.record(&to_meta(&pg, pg.ts), pg.sev, &chunk[ms..re], None);
                }
                let ms = g.msg.as_ptr() as usize - base;
                cur = Some((g, ms, le));
            }
            None => {
                if let Some(c) = cur.as_mut() {
                    c.2 = le;
                }
            }
        }
        ls = le + 1;
    }
    if let Some((pg, ms, re)) = cur.take() {
        a.record(&to_meta(&pg, pg.ts), pg.sev, &chunk[ms..re], None);
    }
}

// ---------- Google Cloud Logging (Cloud SQL, AlloyDB) ----------

#[derive(serde::Deserialize)]
struct GcpEntry<'a> {
    #[serde(borrow, default, rename = "textPayload")]
    text: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    timestamp: Option<Cow<'a, str>>,
}

/// Turn a pretty-printed JSON array export into one entry per line.
pub fn gcp_array_to_lines(buf: &[u8]) -> Vec<u8> {
    #[derive(serde::Deserialize, serde::Serialize)]
    struct Owned {
        #[serde(
            default,
            rename = "textPayload",
            skip_serializing_if = "Option::is_none"
        )]
        text: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        timestamp: Option<String>,
    }
    let entries: Vec<Owned> = serde_json::from_slice(buf).unwrap_or_default();
    let mut out = Vec::with_capacity(buf.len() / 2);
    for e in entries {
        if e.text.is_some() {
            serde_json::to_writer(&mut out, &e).ok();
            out.push(b'\n');
        }
    }
    out
}

pub fn parse_gcp(prefix: Option<&Prefix>, chunk: &[u8], a: &mut Analyzer) {
    for line in chunk.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let Ok(e) = serde_json::from_slice::<GcpEntry>(line) else {
            continue;
        };
        let Some(text) = e.text.as_deref() else {
            continue;
        };
        let p = text.as_bytes();
        if let Some(pre) = prefix
            && let Some((m, pos)) = pre.parse(p)
        {
            let sl = crate::prefix::severity_len(&p[pos..]).unwrap_or(0);
            let entry_ts;
            let mut m = m;
            if m.ts.is_empty() {
                entry_ts = e
                    .timestamp
                    .as_deref()
                    .map(rfc3339_to_pg)
                    .unwrap_or_default();
                m.ts = entry_ts.as_bytes();
                let g = generic(&p[pos..]).unwrap_or_default();
                a.record(&m, &p[pos..pos + sl], g.msg, None);
            } else {
                let g = generic(&p[pos..]).unwrap_or_default();
                a.record(&m, &p[pos..pos + sl], g.msg, None);
            }
            continue;
        }
        let Some(g) = generic(p) else { continue };
        if g.ts.is_empty() {
            let ts = e
                .timestamp
                .as_deref()
                .map(rfc3339_to_pg)
                .unwrap_or_default();
            a.record(&to_meta(&g, ts.as_bytes()), g.sev, g.msg, None);
        } else {
            a.record(&to_meta(&g, g.ts), g.sev, g.msg, None);
        }
    }
}

// ---------- syslog ----------

const MONTHS: [&[u8]; 12] = [
    b"Jan", b"Feb", b"Mar", b"Apr", b"May", b"Jun", b"Jul", b"Aug", b"Sep", b"Oct", b"Nov", b"Dec",
];

/// Parsed syslog header: `Feb 11 13:15:39 host postgres[10808]: [3-2] rest`
/// or the RFC 3339 variant `2026-12-04T07:00:01+01:00 host postgres[812]: [1-1] rest`.
pub struct SyslogLine<'a> {
    pub ts: String,
    pub pid: &'a [u8],
    pub part: u64,
    pub rest: &'a [u8],
}

pub fn syslog_header(line: &[u8], year: i32) -> Option<SyslogLine<'_>> {
    let (ts, mut pos) = if line.len() > 15 && MONTHS.contains(&&line[..3]) && line[3] == b' ' {
        let mon = MONTHS.iter().position(|m| *m == &line[..3])? + 1;
        let d1 = if line[4] == b' ' { b'0' } else { line[4] };
        let day = [d1, line[5]];
        let time = &line[7..15];
        if !(day[0].is_ascii_digit()
            && day[1].is_ascii_digit()
            && time[2] == b':'
            && time[5] == b':')
        {
            return None;
        }
        (
            format!(
                "{year:04}-{mon:02}-{}{} {}",
                day[0] as char,
                day[1] as char,
                std::str::from_utf8(time).ok()?
            ),
            16,
        )
    } else if line.len() > 20 && line[4] == b'-' && line[10] == b'T' {
        let sp = memchr::memchr(b' ', line)?;
        let iso = std::str::from_utf8(&line[..sp]).ok()?;
        let mut t = format!("{} {}", &iso[..10], &iso[11..19]);
        if line.get(19) == Some(&b'.') {
            let f: String = iso[20..]
                .chars()
                .take_while(|c| c.is_ascii_digit())
                .take(3)
                .collect();
            t.push('.');
            t.push_str(&format!("{f:0<3}"));
        }
        (t, sp + 1)
    } else {
        return None;
    };
    // host
    let sp = memchr::memchr(b' ', &line[pos..])?;
    pos += sp + 1;
    // ident[pid]:
    let colon = memmem::find(&line[pos..], b": ")?;
    let ident = &line[pos..pos + colon];
    let lb = memchr::memchr(b'[', ident)?;
    let pid = ident[lb + 1..].strip_suffix(b"]")?;
    pos += colon + 2;
    // [N-M]
    let r = &line[pos..];
    if r.first() != Some(&b'[') {
        return None;
    }
    let rb = memchr::memchr(b']', r)?;
    let nm = &r[1..rb];
    let dash = memchr::memchr(b'-', nm)?;
    let part: u64 = std::str::from_utf8(&nm[dash + 1..]).ok()?.parse().ok()?;
    let mut rest = &r[rb + 1..];
    if rest.first() == Some(&b' ') {
        rest = &rest[1..];
    }
    Some(SyslogLine {
        ts,
        pid,
        part,
        rest,
    })
}

struct Pending {
    ts: Vec<u8>,
    pid: Vec<u8>,
    db: Vec<u8>,
    user: Vec<u8>,
    app: Vec<u8>,
    client: Vec<u8>,
    qid: Vec<u8>,
    sev: Vec<u8>,
    msg: Vec<u8>,
}

impl Pending {
    fn flush(&self, a: &mut Analyzer) {
        let m = Meta {
            ts: &self.ts,
            pid: &self.pid,
            user: &self.user,
            db: &self.db,
            app: &self.app,
            client: &self.client,
            qid: &self.qid,
        };
        a.record(&m, &self.sev, &self.msg, None);
    }
}

fn unescape_syslog(b: &[u8]) -> Cow<'_, [u8]> {
    if memmem::find(b, b"#011").is_none() {
        return Cow::Borrowed(b);
    }
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i..].starts_with(b"#011") {
            out.push(b'\t');
            i += 4;
        } else {
            out.push(b[i]);
            i += 1;
        }
    }
    Cow::Owned(out)
}

pub fn parse_syslog(prefix: Option<&Prefix>, year: i32, chunk: &[u8], a: &mut Analyzer) {
    // Lines from different backends interleave, so records are joined per pid.
    let mut open: AHashMap<Vec<u8>, Pending> = AHashMap::new();
    for line in chunk.split(|&b| b == b'\n') {
        let Some(h) = syslog_header(line, year) else {
            continue;
        };
        let rest = unescape_syslog(h.rest);
        let parsed = prefix
            .and_then(|p| p.parse(&rest))
            .and_then(|(m, pos)| {
                let g = generic(&rest[pos..])?;
                Some(Generic {
                    ts: m.ts,
                    pid: m.pid,
                    db: m.db,
                    user: m.user,
                    app: m.app,
                    client: m.client,
                    qid: m.qid,
                    ..g
                })
            })
            .or_else(|| generic(&rest));
        match parsed {
            Some(g) => {
                if let Some(prev) = open.remove(h.pid) {
                    prev.flush(a);
                }
                let ts = if g.ts.is_empty() {
                    h.ts.into_bytes()
                } else {
                    g.ts.to_vec()
                };
                open.insert(
                    h.pid.to_vec(),
                    Pending {
                        ts,
                        pid: if g.pid.is_empty() {
                            h.pid.to_vec()
                        } else {
                            g.pid.to_vec()
                        },
                        db: g.db.to_vec(),
                        user: g.user.to_vec(),
                        app: g.app.to_vec(),
                        client: g.client.to_vec(),
                        qid: g.qid.to_vec(),
                        sev: g.sev.to_vec(),
                        msg: g.msg.to_vec(),
                    },
                );
            }
            None if h.part > 1 => {
                if let Some(p) = open.get_mut(h.pid) {
                    p.msg.push(b'\n');
                    p.msg.extend_from_slice(&rest);
                }
            }
            None => {}
        }
    }
    // Flush in log order of their first line is not tracked; per-pid order is what matters.
    let mut rest: Vec<_> = open.into_values().collect();
    rest.sort_by(|x, y| x.ts.cmp(&y.ts));
    for p in rest {
        p.flush(a);
    }
}

pub fn syslog_record_start(line: &[u8], year: i32) -> bool {
    syslog_header(line, year).is_some_and(|h| h.part == 1)
}

// ---------- PgBouncer ----------

/// `2018-09-12 16:08:54.775 3392 LOG msg` or `2023-12-19 03:06:13.586 CET [10384] LOG msg`
pub fn pgbouncer_line(line: &[u8]) -> Option<(&[u8], &[u8], &[u8])> {
    let l = ts_len(line, true)?;
    let ts = &line[..l];
    let mut r = line.get(l + 1..)?;
    // pid: "[123] " or "123 "
    let sp = memchr::memchr(b' ', r)?;
    let pid = r[..sp]
        .strip_prefix(b"[")
        .and_then(|x| x.strip_suffix(b"]"))
        .unwrap_or(&r[..sp]);
    if pid.is_empty() || !pid.iter().all(u8::is_ascii_digit) {
        return None;
    }
    r = &r[sp + 1..];
    let sp = memchr::memchr(b' ', r)?;
    let level = &r[..sp];
    if !matches!(
        level,
        b"LOG" | b"WARNING" | b"ERROR" | b"FATAL" | b"NOISE" | b"DEBUG"
    ) {
        return None;
    }
    Some((ts, level, &r[sp + 1..]))
}

pub fn parse_pgbouncer(chunk: &[u8], a: &mut Analyzer) {
    for line in chunk.split(|&b| b == b'\n') {
        if let Some((ts, level, msg)) = pgbouncer_line(line) {
            a.pgbouncer(ts, level, msg);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn generic_cloudsql_and_alloydb() {
        let g = generic(b"[24667]: [2-1] db=cloudsqladmin,user=cloudsqladmin LOG:  connection authorized: user=x").unwrap();
        assert_eq!(g.pid, b"24667");
        assert_eq!(g.db, b"cloudsqladmin");
        assert_eq!(g.sev, b"LOG");
        assert!(g.ts.is_empty());
        let g = generic(b"2022-12-16 04:00:17.448 UTC [1598973]: [5-1] db=bsc,user=postgres ERROR:  [parse_relation.c:1449]  relation \"t\" does not exist").unwrap();
        assert_eq!(g.ts, b"2022-12-16 04:00:17.448 UTC");
        assert_eq!(g.msg, b"relation \"t\" does not exist");
        let g = generic(
            b"2026-01-01 10:00:00 UTC [691] [queryid=42] postgres@shop LOG:  duration: 1.0 ms",
        )
        .unwrap();
        assert_eq!(
            (g.user, g.db, g.qid),
            (&b"postgres"[..], &b"shop"[..], &b"42"[..])
        );
    }

    #[test]
    fn timestamps() {
        assert_eq!(
            rfc3339_to_pg("2022-12-16T04:00:10.100100Z"),
            "2022-12-16 04:00:10.100 UTC"
        );
        assert_eq!(
            rfc3339_to_pg("2020-05-02T13:00:20Z"),
            "2020-05-02 13:00:20.000 UTC"
        );
    }

    #[test]
    fn syslog_headers() {
        let h = syslog_header(
            b"Feb 11 13:15:40 test-pc postgres[10819]: [7-2] #011  pg_catalog.x",
            2019,
        )
        .unwrap();
        assert_eq!(h.ts, "2019-02-11 13:15:40");
        assert_eq!(h.pid, b"10819");
        assert_eq!(h.part, 2);
        let h = syslog_header(b"2026-12-04T07:00:01+01:00 db1 postgres[812]: [1-1] 2026-12-04 07:00:01.101 CET [812] LOG:  starting", 2026).unwrap();
        assert_eq!(h.part, 1);
        assert!(h.rest.starts_with(b"2026-12-04 07:00:01.101 CET"));
        assert!(
            syslog_header(
                b"2026-12-04T07:00:00+01:00 db1 systemd[1]: Starting x",
                2026
            )
            .is_none()
        );
    }

    #[test]
    fn syslog_join() {
        let log = b"Feb 11 13:15:40 h postgres[1]: [7-1] db=d,user=u LOG:  duration: 1.000 ms  statement: SELECT a,\nFeb 11 13:15:40 h postgres[2]: [3-1] db=d,user=u LOG:  duration: 2.000 ms  statement: SELECT 1\nFeb 11 13:15:40 h postgres[1]: [7-2] #011 b FROM t\n";
        let mut a = Analyzer::new(5);
        parse_syslog(None, 2019, log, &mut a);
        let s = a.finish().remove(&0).unwrap();
        assert_eq!(s.queries.count, 2);
        assert!(s.groups.values().any(|g| g.text == "select a, b from t"));
    }

    #[test]
    fn pgbouncer_lines() {
        let (ts, lvl, msg) = pgbouncer_line(b"2018-09-12 16:09:05.313 3394 LOG C-0x5623: pgbench/gilles@127.0.0.1:43866 login attempt: db=pgbench user=gilles tls=no").unwrap();
        assert_eq!(ts, b"2018-09-12 16:09:05.313");
        assert_eq!(lvl, b"LOG");
        assert!(msg.starts_with(b"C-0x"));
        let (ts, _, _) = pgbouncer_line(b"2023-12-19 03:06:13.586 CET [10384] LOG C-0x7f: retail/game_api@192.168.0.80:38296 closing because: client close request (age=5s)").unwrap();
        assert_eq!(ts, b"2023-12-19 03:06:13.586 CET");
        let mut a = Analyzer::new(5);
        parse_pgbouncer(b"2018-09-12 16:09:05.313 3394 LOG C-0x5623: pgbench/gilles@127.0.0.1:43866 login attempt: db=pgbench user=gilles tls=no\n2018-09-12 16:10:05.000 3394 LOG stats: 12 xacts/s, 34 queries/s, in 1234 B/s, out 5678 B/s, xact 900 us, query 45 us, wait 6 us\n2023-12-19 03:06:13.586 CET [10384] LOG C-0x7f: retail/game_api@192.168.0.80:38296 closing because: client close request (age=5s)\n", &mut a);
        let s = a.finish().remove(&0).unwrap();
        assert_eq!(s.pgb.logins, 1);
        assert_eq!(s.pgb.logins_by_user["gilles"], 1);
        assert_eq!(s.pgb.logins_by_host["127.0.0.1"], 1);
        let m = s.pgb.samples.values().next().unwrap();
        assert_eq!(
            (m.xacts, m.queries, m.bytes_in, m.bytes_out, m.xact_us),
            (12, 34, 1234, 5678, 900)
        );
        assert_eq!(s.pgb.closes["client close request"], 1);
        assert_eq!(s.pgb.session_s, 5);
    }

    #[test]
    fn gcp_entries_and_arrays() {
        let lines = br#"{"textPayload":"[24667]: [1-1] db=app,user=bob LOG:  duration: 2.500 ms  statement: SELECT 1","timestamp":"2020-05-02T13:00:20.382318Z"}
{"textPayload":"2022-12-16 04:00:17.448 UTC [7]: [5-1] db=bsc,user=postgres ERROR:  [parse_relation.c:1449]  relation \"t\" does not exist","timestamp":"2022-12-16T04:00:17.448Z"}
{"textPayload":"2022-12-16 04:00:17.448 UTC [7]: [6-1] db=bsc,user=postgres STATEMENT:  select * from t;","timestamp":"2022-12-16T04:00:17.448Z"}
"#;
        let mut a = Analyzer::new(5);
        parse_gcp(None, lines, &mut a);
        let s = a.finish().remove(&0).unwrap();
        assert_eq!(s.queries.count, 1);
        assert_eq!(s.queries.us, 2500);
        assert_eq!(s.by_db["app"].count, 1);
        assert_eq!(s.first_ts, "2020-05-02 13:00:20.382 UTC");
        let e = s.errors.values().next().unwrap();
        assert_eq!(e.text, "relation \"...\" does not exist");
        assert_eq!(e.sample, "select * from t;");
        // A pretty-printed array becomes the same lines.
        let arr = br#"[ {"textPayload": "[1]: [1-1] db=a,user=b LOG:  duration: 1.000 ms  statement: SELECT 2", "insertId": "x", "timestamp": "2020-05-02T13:00:20Z"} ]"#;
        let l = gcp_array_to_lines(arr);
        let mut a = Analyzer::new(5);
        parse_gcp(None, &l, &mut a);
        assert_eq!(a.finish().remove(&0).unwrap().queries.count, 1);
    }

    #[test]
    fn prefix_guessing_and_fallback() {
        let rds = b"2020-03-11 20:40:43 CET:10.0.0.1(5000):bob@shop:[12760]:LOG:  duration: 1.000 ms  statement: select 1\n";
        assert_eq!(guess_prefix(rds), Some("%t:%r:%u@%d:[%p]:"));
        let deb = b"2026-01-01 10:00:00.000 UTC [42] bob@shop LOG:  duration: 1.000 ms  statement: select 1\n";
        assert_eq!(guess_prefix(deb), Some("%m [%p] %q%u@%d "));
        // An odd prefix no candidate matches: the generic parser still finds the fields.
        let odd = b"2026-01-01 10:00:00.000 UTC <42> {db=shop,user=bob} LOG:  duration: 3.000 ms  statement: select a,\n\tb from t\n2026-01-01 10:00:01.000 UTC <42> {db=shop,user=bob} LOG:  duration: 1.000 ms  statement: select 1\n";
        assert_eq!(guess_prefix(odd), None);
        let mut a = Analyzer::new(5);
        parse_stderr_auto(odd, &mut a);
        let s = a.finish().remove(&0).unwrap();
        assert_eq!(s.queries.count, 2);
        assert_eq!(s.queries.us, 4000);
        assert!(s.groups.values().any(|g| g.text == "select a, b from t"));
        assert_eq!(s.by_db["shop"].count, 2);
    }
}
