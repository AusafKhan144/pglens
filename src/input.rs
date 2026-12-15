//! Reading, chunking and parsing. One reader thread cuts the input into
//! chunks at record boundaries; worker threads parse chunks independently.
//! The format is detected per file, so PostgreSQL and PgBouncer logs can be
//! mixed in one run.

use crate::formats;
use crate::prefix::{Meta, Prefix, severity_len, ts_len};
use crate::stats::{Analyzer, AnalyzerOpts, Stats, is_primary};
use ahash::AHashMap;
use anyhow::{Context, Result};
use std::borrow::Cow;
use std::fs::File;
use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Format {
    Stderr,
    Csv,
    Json,
    /// Google Cloud Logging export (Cloud SQL, AlloyDB), one entry per line.
    Gcp,
    Syslog,
    Pgbouncer,
    /// stderr whose log_line_prefix is unknown: fields are found heuristically.
    StderrAuto,
    /// A saved pglens state file.
    State,
}

impl Format {
    pub fn name(self) -> &'static str {
        match self {
            Format::Stderr => "stderr",
            Format::Csv => "csvlog",
            Format::Json => "jsonlog",
            Format::Gcp => "cloud-logging",
            Format::Syslog => "syslog",
            Format::Pgbouncer => "pgbouncer",
            Format::StderrAuto => "stderr",
            Format::State => "state",
        }
    }
}

/// Parse context shared by all workers.
#[derive(Clone)]
pub struct Ctx {
    pub prefix: Prefix,
    /// The user passed -p, so it also applies to syslog and Cloud Logging payloads.
    pub explicit_prefix: bool,
    /// Year for syslog timestamps, which carry none.
    pub year: i32,
}

impl Ctx {
    pub fn new(prefix: Prefix) -> Self {
        Ctx {
            prefix,
            explicit_prefix: false,
            year: current_year(),
        }
    }
    fn opt_prefix(&self) -> Option<&Prefix> {
        self.explicit_prefix.then_some(&self.prefix)
    }
}

pub fn current_year() -> i32 {
    let secs = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs());
    crate::stats::minute_key(secs.to_string().as_bytes()).map_or(1970, |k| (k / 100_000_000) as i32)
}

const STATE_MAGIC: &[u8] = b"PGLENS-STATE";

fn decompress(r: BufReader<Box<dyn Read + Send>>) -> Result<Box<dyn Read + Send>> {
    let mut r = r;
    let b = r.fill_buf()?;
    let m = |sig: &[u8]| b.starts_with(sig);
    Ok(if m(&[0x1f, 0x8b]) {
        Box::new(flate2::read::MultiGzDecoder::new(r))
    } else if m(&[0x28, 0xb5, 0x2f, 0xfd]) {
        Box::new(zstd::stream::read::Decoder::with_buffer(r)?)
    } else if m(&[0xfd, b'7', b'z', b'X', b'Z', 0x00]) {
        Box::new(xz2::read::XzDecoder::new_multi_decoder(r))
    } else if m(b"BZh") {
        Box::new(bzip2::read::MultiBzDecoder::new(r))
    } else if m(&[0x04, 0x22, 0x4d, 0x18]) {
        Box::new(lz4_flex::frame::FrameDecoder::new(r))
    } else {
        Box::new(r)
    })
}

/// Open a file (or "-" for stdin) and undo gzip, zstd, xz, bzip2 or lz4.
pub fn open(path: &str) -> Result<Box<dyn Read + Send>> {
    let raw: Box<dyn Read + Send> = if path == "-" {
        Box::new(std::io::stdin())
    } else {
        Box::new(File::open(path).with_context(|| format!("cannot open {path}"))?)
    };
    decompress(BufReader::with_capacity(1 << 20, raw))
}

/// True when `path` is an uncompressed regular file, so byte offsets mean something.
pub fn is_plain_file(path: &str) -> bool {
    if path == "-" {
        return false;
    }
    let Ok(mut f) = File::open(path) else {
        return false;
    };
    let mut b = [0u8; 6];
    let n = f.read(&mut b).unwrap_or(0);
    let b = &b[..n];
    !(b.starts_with(&[0x1f, 0x8b])
        || b.starts_with(&[0x28, 0xb5, 0x2f, 0xfd])
        || b.starts_with(&[0xfd, b'7', b'z', b'X', b'Z', 0x00])
        || b.starts_with(b"BZh")
        || b.starts_with(&[0x04, 0x22, 0x4d, 0x18]))
}

pub fn detect_bytes(head: &[u8]) -> Format {
    if head.starts_with(STATE_MAGIC) {
        return Format::State;
    }
    let t = match head.iter().position(|b| !b.is_ascii_whitespace()) {
        Some(p) => &head[p..],
        None => return Format::Stderr,
    };
    let first_line = &t[..memchr::memchr(b'\n', t).unwrap_or(t.len())];
    let has_payload = memchr::memmem::find(t, b"\"textPayload\"").is_some();
    if t[0] == b'[' && has_payload {
        return Format::Gcp;
    }
    if t[0] == b'{' {
        return if memchr::memmem::find(first_line, b"\"textPayload\"").is_some() {
            Format::Gcp
        } else {
            Format::Json
        };
    }
    if csv_start(t) {
        return Format::Csv;
    }
    let lines = || t.split(|&b| b == b'\n').take(200);
    if lines().any(|l| formats::syslog_header(l, 2000).is_some()) {
        return Format::Syslog;
    }
    let pgb = lines()
        .filter(|l| formats::pgbouncer_line(l).is_some())
        .count();
    if pgb > 0 && pgb * 2 >= lines().filter(|l| !l.is_empty()).count() {
        return Format::Pgbouncer;
    }
    Format::Stderr
}

/// Guess the format from the first bytes of the (decompressed) input.
pub fn detect(path: &str) -> Result<Format> {
    Ok(sniff(path)?.0)
}

/// Format and the first 64 KiB of the decompressed input.
pub fn sniff(path: &str) -> Result<(Format, Vec<u8>)> {
    if path == "-" {
        return Ok((Format::Stderr, Vec::new()));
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
    buf.truncate(n);
    Ok((detect_bytes(&buf), buf))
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
fn is_record_start(fmt: Format, ctx: &Ctx, line: &[u8]) -> bool {
    match fmt {
        Format::Json | Format::Gcp => line.first() == Some(&b'{'),
        Format::Csv => csv_start(line),
        Format::Pgbouncer => ts_len(line, true).is_some(),
        Format::Syslog => {
            let end = memchr::memchr(b'\n', line).unwrap_or(line.len());
            formats::syslog_record_start(&line[..end], ctx.year)
        }
        Format::State => false,
        Format::StderrAuto => formats::generic_record_start(line),
        Format::Stderr => {
            if line.first() == Some(&b'\t') {
                return false;
            }
            let end = memchr::memchr(b'\n', line).unwrap_or(line.len());
            match ctx.prefix.parse(&line[..end]) {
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
pub fn find_cut(fmt: Format, ctx: &Ctx, buf: &[u8]) -> Option<usize> {
    let mut end = buf.len();
    while let Some(nl) = memchr::memrchr(b'\n', &buf[..end]) {
        let start = nl + 1;
        if start < buf.len() && is_record_start(fmt, ctx, &buf[start..]) {
            return Some(start);
        }
        end = nl;
    }
    None
}

pub struct Options {
    /// Force one format for every input; None = detect per file.
    pub format: Option<Format>,
    pub ctx: Ctx,
    pub threads: usize,
    pub chunk: usize,
    pub aopts: AnalyzerOpts,
    /// Resume plain files from these byte offsets (incremental mode).
    pub start_offsets: AHashMap<String, u64>,
    /// Leave a trailing partial line unread (for files still being written).
    pub hold_partial: bool,
    /// Say on stderr which prefix was detected.
    pub verbose: bool,
}

/// Where reading stopped in each plain input file.
#[derive(Debug, Clone)]
pub struct FileMark {
    pub path: String,
    pub offset: u64,
}

pub struct Outcome {
    /// Stats per day (YYYYMMDD), or one entry under key 0 when not splitting.
    pub days: AHashMap<u32, Stats>,
    pub marks: Vec<FileMark>,
    pub formats: Vec<Format>,
}

impl Outcome {
    pub fn total(self) -> Stats {
        let mut t = Stats::default();
        for (_, s) in self.days {
            t.merge(s);
        }
        t
    }
}

type Job = (Format, std::sync::Arc<Ctx>, Vec<u8>);

thread_local! {
    /// The rest of stdin after its head was read for format detection.
    static STDIN_REST: std::cell::RefCell<Option<Box<dyn Read + Send>>> =
        const { std::cell::RefCell::new(None) };
}

/// Read `r` in chunks cut at record boundaries and send them. Returns the
/// number of bytes consumed.
fn pump(
    mut r: impl Read,
    fmt: Format,
    ctx: &std::sync::Arc<Ctx>,
    opt: &Options,
    tx: &crossbeam_channel::Sender<Job>,
) -> Result<u64> {
    let mut carry: Vec<u8> = Vec::new();
    let mut consumed = 0u64;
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
            if opt.hold_partial {
                // Keep a line that is still being written for the next run.
                let keep = match memchr::memrchr(b'\n', &buf) {
                    Some(p) => p + 1,
                    None => 0,
                };
                buf.truncate(keep);
            }
            if !buf.is_empty() {
                consumed += buf.len() as u64;
                tx.send((fmt, ctx.clone(), buf)).ok();
            }
            break;
        }
        match find_cut(fmt, ctx, &buf) {
            Some(cut) if cut > 0 => {
                carry = buf[cut..].to_vec();
                buf.truncate(cut);
                consumed += buf.len() as u64;
                tx.send((fmt, ctx.clone(), buf)).ok();
            }
            // One record larger than a chunk: keep reading.
            _ => carry = buf,
        }
    }
    Ok(consumed)
}

pub fn analyze(paths: &[String], opt: &Options) -> Result<Outcome> {
    let (tx, rx) = crossbeam_channel::bounded::<Job>(opt.threads * 2);
    let mut handles = Vec::new();
    for _ in 0..opt.threads {
        let rx = rx.clone();
        let aopts = opt.aopts.clone();
        handles.push(std::thread::spawn(move || {
            let mut a = Analyzer::with(aopts);
            for (fmt, ctx, chunk) in rx {
                parse_chunk(fmt, &ctx, &chunk, &mut a);
            }
            a.finish()
        }));
    }
    drop(rx);
    let mut marks = Vec::new();
    let mut formats = Vec::new();
    let mut states: Vec<Stats> = Vec::new();
    let mut err = None;
    for path in paths {
        // stdin can't be reopened: read its head once and replay it below.
        let mut stdin_head: Option<Vec<u8>> = None;
        if path == "-"
            && (opt.format.is_none()
                || (opt.format == Some(Format::Stderr) && !opt.ctx.explicit_prefix))
        {
            let mut r = open("-")?;
            let mut h = vec![0u8; 64 * 1024];
            let mut n = 0;
            while n < h.len() {
                let k = r.read(&mut h[n..])?;
                if k == 0 {
                    break;
                }
                n += k;
            }
            h.truncate(n);
            stdin_head = Some(h);
            STDIN_REST.with(|c| *c.borrow_mut() = Some(r));
        }
        let (mut fmt, head) = match (opt.format, &stdin_head) {
            (_, Some(h)) => (opt.format.unwrap_or_else(|| detect_bytes(h)), h.clone()),
            (Some(f), None) if f != Format::Stderr || opt.ctx.explicit_prefix || path == "-" => {
                (f, Vec::new())
            }
            _ => match sniff(path) {
                Ok((f, h)) => (opt.format.unwrap_or(f), h),
                Err(e) => {
                    err = Some(e);
                    break;
                }
            },
        };
        let mut ctx = opt.ctx.clone();
        if fmt == Format::Stderr && !opt.ctx.explicit_prefix && !head.is_empty() {
            match formats::guess_prefix(&head) {
                Some(p) => {
                    ctx.prefix = Prefix::compile(p);
                    if opt.verbose {
                        eprintln!(
                            "pglens: {path}: log_line_prefix looks like '{p}' (pass -p to set it)"
                        );
                    }
                }
                None if ctx.prefix.parse_any(&head) => {}
                None => {
                    fmt = Format::StderrAuto;
                    if opt.verbose {
                        eprintln!(
                            "pglens: {path}: unknown log_line_prefix, finding fields heuristically (pass -p for exact parsing)"
                        );
                    }
                }
            }
        }
        let ctx = std::sync::Arc::new(ctx);
        formats.push(fmt);
        let res = (|| -> Result<()> {
            if fmt == Format::State {
                states.push(crate::state::load(path)?);
                return Ok(());
            }
            let start = opt.start_offsets.get(path).copied().unwrap_or(0);
            if start > 0 && is_plain_file(path) {
                let mut f = File::open(path).with_context(|| format!("cannot open {path}"))?;
                f.seek(SeekFrom::Start(start))?;
                let n = pump(BufReader::with_capacity(1 << 20, f), fmt, &ctx, opt, &tx)?;
                marks.push(FileMark {
                    path: path.clone(),
                    offset: start + n,
                });
                return Ok(());
            }
            let mut r: Box<dyn Read + Send> = match &stdin_head {
                Some(h) => {
                    let rest = STDIN_REST
                        .with(|c| c.borrow_mut().take())
                        .unwrap_or_else(|| Box::new(std::io::empty()));
                    Box::new(std::io::Cursor::new(h.clone()).chain(rest))
                }
                None => open(path)?,
            };
            let n = if fmt == Format::Gcp && starts_with_array(&mut r)? {
                let mut all = Vec::new();
                r.read_to_end(&mut all)?;
                let lines = formats::gcp_array_to_lines(&all);
                pump(&lines[..], fmt, &ctx, opt, &tx)?;
                all.len() as u64
            } else {
                pump(r, fmt, &ctx, opt, &tx)?
            };
            if is_plain_file(path) {
                marks.push(FileMark {
                    path: path.clone(),
                    offset: n,
                });
            }
            Ok(())
        })();
        if let Err(e) = res {
            err = Some(e);
            break;
        }
    }
    drop(tx);
    let mut days: AHashMap<u32, Stats> = AHashMap::new();
    for h in handles {
        for (d, s) in h.join().expect("worker panicked") {
            days.entry(d).or_default().merge(s);
        }
    }
    if let Some(e) = err {
        return Err(e);
    }
    for s in states {
        let d = if opt.aopts.split_days {
            crate::stats::day_key(s.first_ts.as_bytes()).unwrap_or(0)
        } else {
            0
        };
        days.entry(d).or_default().merge(s);
    }
    for s in days.values_mut() {
        s.trim(opt.aopts.top);
    }
    Ok(Outcome {
        days,
        marks,
        formats,
    })
}

/// Peek whether a stream starts with '[' (a JSON array export).
fn starts_with_array(r: &mut Box<dyn Read + Send>) -> Result<bool> {
    // Read a little and put it back by chaining.
    let mut head = Vec::new();
    let mut byte = [0u8; 1];
    loop {
        let n = r.read(&mut byte)?;
        if n == 0 {
            break;
        }
        head.push(byte[0]);
        if !byte[0].is_ascii_whitespace() {
            break;
        }
    }
    let is_array = head.last() == Some(&b'[');
    let rest = std::mem::replace(r, Box::new(std::io::empty()));
    *r = Box::new(std::io::Cursor::new(head).chain(rest));
    Ok(is_array)
}

pub fn parse_chunk(fmt: Format, ctx: &Ctx, chunk: &[u8], a: &mut Analyzer) {
    let lines = memchr::memchr_iter(b'\n', chunk).count() as u64
        + u64::from(!chunk.is_empty() && *chunk.last().unwrap() != b'\n');
    a.add_input(lines, chunk.len() as u64);
    match fmt {
        Format::Stderr => parse_stderr(&ctx.prefix, chunk, a),
        Format::Csv => parse_csv(chunk, a),
        Format::Json => parse_json(chunk, a),
        Format::Gcp => formats::parse_gcp(ctx.opt_prefix(), chunk, a),
        Format::Syslog => formats::parse_syslog(ctx.opt_prefix(), ctx.year, chunk, a),
        Format::Pgbouncer => formats::parse_pgbouncer(chunk, a),
        Format::StderrAuto => formats::parse_stderr_auto(chunk, a),
        Format::State => {}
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
            qid: f(25),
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
    #[serde(default)]
    query_id: Option<i64>,
}

fn parse_json(chunk: &[u8], a: &mut Analyzer) {
    let mut pidbuf = String::new();
    let mut qidbuf = String::new();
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
        qidbuf.clear();
        if let Some(q) = r.query_id {
            use std::fmt::Write;
            let _ = write!(qidbuf, "{q}");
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
            qid: qidbuf.as_bytes(),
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
        let c = Ctx::new(p.clone());
        let mut a = Analyzer::new(5);
        parse_chunk(Format::Stderr, &c, LOG.as_bytes(), &mut a);
        assert_eq!(a.stats.queries.count, 2);
        assert_eq!(a.stats.groups.len(), 1);
        assert_eq!(a.stats.lines, 6);
        assert_eq!(
            a.stats.errors.values().next().unwrap().sample,
            "SELECT 1/0;"
        );
        // A cut never lands on a continuation line or a STATEMENT line.
        let cut = find_cut(Format::Stderr, &c, LOG.as_bytes()).unwrap();
        assert!(LOG[cut..].starts_with("2026-12-15 04:59:46.497"));
    }

    #[test]
    fn same_result_any_chunking() {
        let c = Ctx::new(Prefix::compile("%m [%p] "));
        let body = LOG.repeat(50);
        let mut whole = Analyzer::new(5);
        parse_chunk(Format::Stderr, &c, body.as_bytes(), &mut whole);
        // Cut at every allowed boundary: one record per chunk.
        let b = body.as_bytes();
        let mut starts: Vec<usize> = (0..b.len())
            .filter(|&i| {
                (i == 0 || b[i - 1] == b'\n') && is_record_start(Format::Stderr, &c, &b[i..])
            })
            .collect();
        starts.push(b.len());
        let mut a = Analyzer::new(5);
        for w in starts.windows(2) {
            parse_chunk(Format::Stderr, &c, &b[w[0]..w[1]], &mut a);
        }
        assert_eq!(a.stats.queries.count, whole.stats.queries.count);
        assert_eq!(a.stats.queries.us, whole.stats.queries.us);
        assert_eq!(a.stats.errors_total, whole.stats.errors_total);
    }

    #[test]
    fn csv_record() {
        let line = b"2026-12-15 04:59:51.012 PKT,\"postgres\",\"bench\",1825,\"[local]\",693f5a4b.721,3,\"SELECT\",2026-12-15 04:59:50 PKT,3/24,0,ERROR,22012,\"division by zero\",,,,,,\"SELECT 1/0;\",,,\"psql\",\"client backend\",,0\n2026-12-15 04:59:51.013 PKT,\"postgres\",\"bench\",1825,\"[local]\",693f5a4b.721,4,\"SELECT\",2026-12-15 04:59:50 PKT,3/0,0,LOG,00000,\"duration: 0.150 ms  statement: SELECT\n 1\",,,,,,,,,\"psql\",\"client backend\",,0\n";
        assert!(csv_start(line));
        let c = Ctx::new(Prefix::compile("%m [%p] "));
        let mut a = Analyzer::new(5);
        parse_chunk(Format::Csv, &c, line, &mut a);
        assert_eq!(a.stats.errors_total, 1);
        assert_eq!(a.stats.queries.count, 1);
        assert_eq!(a.stats.by_app["psql"].count, 1);
    }

    #[test]
    fn json_record() {
        let line = br#"{"timestamp":"2026-12-15 04:59:51.013 PKT","user":"postgres","dbname":"bench","pid":1825,"error_severity":"LOG","message":"duration: 0.150 ms  statement: SELECT 1","application_name":"psql"}"#;
        let c = Ctx::new(Prefix::compile("%m [%p] "));
        let mut a = Analyzer::new(5);
        parse_chunk(Format::Json, &c, line, &mut a);
        assert_eq!(a.stats.queries.count, 1);
        assert_eq!(a.stats.by_db["bench"].count, 1);
    }
}
