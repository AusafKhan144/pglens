//! Reading, chunking and parsing. One reader thread cuts the input into
//! chunks at record boundaries; worker threads parse chunks independently.

use crate::prefix::{Meta, Prefix, severity_len};
use crate::stats::{Analyzer, Stats, is_primary};
use anyhow::{Context, Result};
use std::borrow::Cow;
use std::fs::File;
use std::io::{BufReader, Read};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Stderr,
    Csv,
    Json,
}

pub fn open(path: &str) -> Result<Box<dyn Read + Send>> {
    let raw: Box<dyn Read + Send> = if path == "-" {
        Box::new(std::io::stdin())
    } else {
        Box::new(File::open(path).with_context(|| format!("cannot open {path}"))?)
    };
    let mut r = BufReader::with_capacity(1 << 20, raw);
    let magic = {
        use std::io::BufRead;
        let b = r.fill_buf()?;
        [
            b.first().copied(),
            b.get(1).copied(),
            b.get(2).copied(),
            b.get(3).copied(),
        ]
    };
    Ok(match magic {
        [Some(0x1f), Some(0x8b), _, _] => Box::new(flate2::read::MultiGzDecoder::new(r)),
        [Some(0x28), Some(0xb5), Some(0x2f), Some(0xfd)] => {
            Box::new(zstd::stream::read::Decoder::with_buffer(r)?)
        }
        _ => Box::new(r),
    })
}

/// Guess the format from the first bytes of the (decompressed) input.
pub fn detect(path: &str) -> Result<Format> {
    if path == "-" {
        return Ok(Format::Stderr);
    }
    let mut r = open(path)?;
    let mut buf = vec![0u8; 64 * 1024];
    let mut n = 0;
    while n < buf.len() {
        let k = r.read(&mut buf[n..])?;
        if k == 0 {
            break;
        }
        n += k;
    }
    let head = &buf[..n];
    let first = head
        .iter()
        .position(|&b| !b.is_ascii_whitespace())
        .map(|p| head[p]);
    if first == Some(b'{') {
        return Ok(Format::Json);
    }
    if csv_start(head) {
        return Ok(Format::Csv);
    }
    Ok(Format::Stderr)
}

fn csv_start(line: &[u8]) -> bool {
    // "2026-12-15 04:59:29.604 PKT,..."
    if line.len() < 25
        || !line[..4].iter().all(|b| b.is_ascii_digit())
        || line[4] != b'-'
        || line[10] != b' '
    {
        return false;
    }
    let e = line.iter().take(40).position(|&b| b == b',');
    matches!(e, Some(p) if p >= 19 && line[..p].iter().all(|&b| b != b'"'))
}

/// Can a chunk start at `line`?
fn is_record_start(fmt: Format, prefix: &Prefix, line: &[u8]) -> bool {
    match fmt {
        Format::Json => line.first() == Some(&b'{'),
        Format::Csv => csv_start(line),
        Format::Stderr => {
            if line.first() == Some(&b'\t') {
                return false;
            }
            let end = memchr::memchr(b'\n', line).unwrap_or(line.len());
            match prefix.parse(&line[..end]) {
                Some((_, pos)) => {
                    let sl = severity_len(&line[pos..end]).unwrap_or(0);
                    is_primary(&line[pos..pos + sl])
                }
                None => false,
            }
        }
    }
}

/// Last offset in `buf` where a new record starts, so `buf[..cut]` holds
/// only whole records.
fn find_cut(fmt: Format, prefix: &Prefix, buf: &[u8]) -> Option<usize> {
    let mut end = buf.len();
    while let Some(nl) = memchr::memrchr(b'\n', &buf[..end]) {
        let start = nl + 1;
        if start < buf.len() && is_record_start(fmt, prefix, &buf[start..]) {
            return Some(start);
        }
        end = nl;
    }
    None
}

pub struct Options {
    pub format: Format,
    pub prefix: Prefix,
    pub threads: usize,
    pub chunk: usize,
    pub top: usize,
}

pub fn analyze(paths: &[String], opt: &Options) -> Result<Stats> {
    let (tx, rx) = crossbeam_channel::bounded::<Vec<u8>>(opt.threads * 2);
    let mut handles = Vec::new();
    for _ in 0..opt.threads {
        let rx = rx.clone();
        let prefix = opt.prefix.clone();
        let fmt = opt.format;
        let top = opt.top;
        handles.push(std::thread::spawn(move || {
            let mut a = Analyzer::new(top);
            for chunk in rx {
                parse_chunk(fmt, &prefix, &chunk, &mut a);
            }
            a.stats
        }));
    }
    drop(rx);
    for path in paths {
        let mut r = open(path)?;
        let mut carry: Vec<u8> = Vec::new();
        loop {
            let mut buf = std::mem::take(&mut carry);
            let want = buf.len() + opt.chunk;
            buf.reserve(opt.chunk);
            let mut eof = false;
            while buf.len() < want {
                let start = buf.len();
                buf.resize(want, 0);
                let k = r.read(&mut buf[start..])?;
                buf.truncate(start + k);
                if k == 0 {
                    eof = true;
                    break;
                }
            }
            if eof {
                if !buf.is_empty() {
                    tx.send(buf).ok();
                }
                break;
            }
            match find_cut(opt.format, &opt.prefix, &buf) {
                Some(cut) if cut > 0 => {
                    carry = buf[cut..].to_vec();
                    buf.truncate(cut);
                    tx.send(buf).ok();
                }
                // One record larger than a chunk: keep reading.
                _ => carry = buf,
            }
        }
    }
    drop(tx);
    let mut total = Stats::default();
    for h in handles {
        total.merge(h.join().expect("worker panicked"));
    }
    total.slowest.truncate(opt.top);
    Ok(total)
}

pub fn parse_chunk(fmt: Format, prefix: &Prefix, chunk: &[u8], a: &mut Analyzer) {
    a.stats.bytes += chunk.len() as u64;
    a.stats.lines += memchr::memchr_iter(b'\n', chunk).count() as u64
        + u64::from(!chunk.is_empty() && *chunk.last().unwrap() != b'\n');
    match fmt {
        Format::Stderr => parse_stderr(prefix, chunk, a),
        Format::Csv => parse_csv(chunk, a),
        Format::Json => parse_json(chunk, a),
    }
}

fn parse_stderr(prefix: &Prefix, chunk: &[u8], a: &mut Analyzer) {
    // Current record: meta, severity range, message start, record end.
    let mut cur: Option<(Meta, usize, usize, usize, usize)> = None;
    let mut ls = 0;
    while ls < chunk.len() {
        let le = memchr::memchr(b'\n', &chunk[ls..]).map_or(chunk.len(), |p| ls + p);
        let line = &chunk[ls..le];
        let parsed = if line.first() == Some(&b'\t') {
            None
        } else {
            prefix.parse(line)
        };
        match parsed {
            Some((meta, pos)) => {
                if let Some((m, s0, s1, ms, re)) = cur.take() {
                    a.record(&m, &chunk[s0..s1], &chunk[ms..re], None);
                }
                let sl = severity_len(&line[pos..]).unwrap_or(0);
                let s0 = ls + pos;
                cur = Some((meta, s0, s0 + sl, (s0 + sl + 3).min(le), le));
            }
            None => {
                if let Some(c) = cur.as_mut() {
                    c.4 = le;
                }
            }
        }
        ls = le + 1;
    }
    if let Some((m, s0, s1, ms, re)) = cur.take() {
        a.record(&m, &chunk[s0..s1], &chunk[ms..re], None);
    }
}

fn parse_csv(chunk: &[u8], a: &mut Analyzer) {
    let mut rdr = csv::ReaderBuilder::new()
        .has_headers(false)
        .flexible(true)
        .from_reader(chunk);
    let mut rec = csv::ByteRecord::new();
    while rdr.read_byte_record(&mut rec).unwrap_or(false) {
        let f = |i: usize| rec.get(i).unwrap_or(b"");
        let client = f(4);
        let client = match client.iter().rposition(|&b| b == b':') {
            Some(p) if !client.starts_with(b"[") => &client[..p],
            _ => client,
        };
        let meta = Meta {
            ts: f(0),
            user: f(1),
            db: f(2),
            pid: f(3),
            client,
            app: f(22),
        };
        let stmt = f(19);
        a.record(
            &meta,
            f(11),
            f(13),
            if stmt.is_empty() { None } else { Some(stmt) },
        );
    }
}

#[derive(serde::Deserialize)]
struct JsonRec<'a> {
    #[serde(borrow, default)]
    timestamp: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    user: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    dbname: Option<Cow<'a, str>>,
    #[serde(default)]
    pid: Option<i64>,
    #[serde(borrow, default)]
    remote_host: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    application_name: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    error_severity: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    message: Option<Cow<'a, str>>,
    #[serde(borrow, default)]
    statement: Option<Cow<'a, str>>,
}

fn parse_json(chunk: &[u8], a: &mut Analyzer) {
    let mut pidbuf = String::new();
    for line in chunk.split(|&b| b == b'\n') {
        if line.is_empty() {
            continue;
        }
        let Ok(r) = serde_json::from_slice::<JsonRec>(line) else {
            continue;
        };
        pidbuf.clear();
        if let Some(p) = r.pid {
            use std::fmt::Write;
            let _ = write!(pidbuf, "{p}");
        }
        let g = |o: &Option<Cow<str>>| o.as_deref().unwrap_or("").to_owned();
        let (ts, user, db, client, app) = (
            g(&r.timestamp),
            g(&r.user),
            g(&r.dbname),
            g(&r.remote_host),
            g(&r.application_name),
        );
        let meta = Meta {
            ts: ts.as_bytes(),
            pid: pidbuf.as_bytes(),
            user: user.as_bytes(),
            db: db.as_bytes(),
            app: app.as_bytes(),
            client: client.as_bytes(),
        };
        let sev = r.error_severity.as_deref().unwrap_or("");
        let msg = r.message.as_deref().unwrap_or("");
        a.record(
            &meta,
            sev.as_bytes(),
            msg.as_bytes(),
            r.statement.as_deref().map(str::as_bytes),
        );
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const LOG: &str = "2026-12-15 04:59:46.495 PKT [1806] LOG:  duration: 1.000 ms  statement: SELECT a,\n\tb FROM t\n\tWHERE x = 1\n2026-12-15 04:59:46.496 PKT [1806] ERROR:  division by zero\n2026-12-15 04:59:46.496 PKT [1806] STATEMENT:  SELECT 1/0;\n2026-12-15 04:59:46.497 PKT [1807] LOG:  duration: 2.000 ms  statement: select a, b from t where x = 2\n";

    #[test]
    fn stderr_multiline_and_cuts() {
        let p = Prefix::compile("%m [%p] ");
        let mut a = Analyzer::new(5);
        parse_chunk(Format::Stderr, &p, LOG.as_bytes(), &mut a);
        assert_eq!(a.stats.queries.count, 2);
        assert_eq!(a.stats.groups.len(), 1);
        assert_eq!(a.stats.lines, 6);
        assert_eq!(
            a.stats.errors.values().next().unwrap().sample,
            "SELECT 1/0;"
        );
        // A cut never lands on a continuation line or a STATEMENT line.
        let cut = find_cut(Format::Stderr, &p, LOG.as_bytes()).unwrap();
        assert!(LOG[cut..].starts_with("2026-12-15 04:59:46.497"));
    }

    #[test]
    fn same_result_any_chunking() {
        let p = Prefix::compile("%m [%p] ");
        let body = LOG.repeat(50);
        let mut whole = Analyzer::new(5);
        parse_chunk(Format::Stderr, &p, body.as_bytes(), &mut whole);
        // Cut at every allowed boundary: one record per chunk.
        let b = body.as_bytes();
        let mut starts: Vec<usize> = (0..b.len())
            .filter(|&i| {
                (i == 0 || b[i - 1] == b'\n') && is_record_start(Format::Stderr, &p, &b[i..])
            })
            .collect();
        starts.push(b.len());
        let mut a = Analyzer::new(5);
        for w in starts.windows(2) {
            parse_chunk(Format::Stderr, &p, &b[w[0]..w[1]], &mut a);
        }
        assert_eq!(a.stats.queries.count, whole.stats.queries.count);
        assert_eq!(a.stats.queries.us, whole.stats.queries.us);
        assert_eq!(a.stats.errors_total, whole.stats.errors_total);
    }

    #[test]
    fn csv_record() {
        let line = b"2026-12-15 04:59:51.012 PKT,\"postgres\",\"bench\",1825,\"[local]\",693f5a4b.721,3,\"SELECT\",2026-12-15 04:59:50 PKT,3/24,0,ERROR,22012,\"division by zero\",,,,,,\"SELECT 1/0;\",,,\"psql\",\"client backend\",,0\n2026-12-15 04:59:51.013 PKT,\"postgres\",\"bench\",1825,\"[local]\",693f5a4b.721,4,\"SELECT\",2026-12-15 04:59:50 PKT,3/0,0,LOG,00000,\"duration: 0.150 ms  statement: SELECT\n 1\",,,,,,,,,\"psql\",\"client backend\",,0\n";
        assert!(csv_start(line));
        let p = Prefix::compile("%m [%p] ");
        let mut a = Analyzer::new(5);
        parse_chunk(Format::Csv, &p, line, &mut a);
        assert_eq!(a.stats.errors_total, 1);
        assert_eq!(a.stats.queries.count, 1);
        assert_eq!(a.stats.by_app["psql"].count, 1);
    }

    #[test]
    fn json_record() {
        let line = br#"{"timestamp":"2026-12-15 04:59:51.013 PKT","user":"postgres","dbname":"bench","pid":1825,"error_severity":"LOG","message":"duration: 0.150 ms  statement: SELECT 1","application_name":"psql"}"#;
        let p = Prefix::compile("%m [%p] ");
        let mut a = Analyzer::new(5);
        parse_chunk(Format::Json, &p, line, &mut a);
        assert_eq!(a.stats.queries.count, 1);
        assert_eq!(a.stats.by_db["bench"].count, 1);
    }
}
