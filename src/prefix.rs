//! Compiles a PostgreSQL `log_line_prefix` into a matcher that pulls fields
//! out of a stderr log line without regexes or allocation.

use memchr::memmem;

#[derive(Debug, Clone)]
enum Tok {
    Lit(Vec<u8>),
    Esc(u8),
    /// `%q`: non-session processes stop the prefix here.
    Q,
}

#[derive(Debug, Clone)]
pub struct Prefix {
    toks: Vec<Tok>,
    has_q: bool,
}

/// Fields borrowed from one log line.
#[derive(Debug, Default, Clone, Copy)]
pub struct Meta<'a> {
    pub ts: &'a [u8],
    pub pid: &'a [u8],
    pub user: &'a [u8],
    pub db: &'a [u8],
    pub app: &'a [u8],
    pub client: &'a [u8],
    /// Server query_id (`%Q`, csvlog/jsonlog query_id), when logged.
    pub qid: &'a [u8],
}

impl Prefix {
    pub fn compile(spec: &str) -> Prefix {
        let b = spec.as_bytes();
        let mut toks = Vec::new();
        let mut lit = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' && i + 1 < b.len() {
                let c = b[i + 1];
                i += 2;
                if c == b'%' {
                    lit.push(b'%');
                    continue;
                }
                if !lit.is_empty() {
                    toks.push(Tok::Lit(std::mem::take(&mut lit)));
                }
                toks.push(if c == b'q' { Tok::Q } else { Tok::Esc(c) });
            } else {
                lit.push(b[i]);
                i += 1;
            }
        }
        if !lit.is_empty() {
            toks.push(Tok::Lit(lit));
        }
        let has_q = toks.iter().any(|t| matches!(t, Tok::Q));
        Prefix { toks, has_q }
    }

    /// Match the prefix at the start of `line`. Returns the fields and the
    /// offset where the severity (`LOG:  `) starts.
    pub fn parse<'a>(&self, line: &'a [u8]) -> Option<(Meta<'a>, usize)> {
        if let Some(r) = self.try_parse(line, false) {
            return Some(r);
        }
        if self.has_q {
            return self.try_parse(line, true);
        }
        None
    }

    /// Does this prefix parse most timestamped lines of `head`?
    pub fn parse_any(&self, head: &[u8]) -> bool {
        let lines: Vec<&[u8]> = head
            .split(|&b| b == b'\n')
            .filter(|l| ts_len(l, false).is_some())
            .take(200)
            .collect();
        !lines.is_empty()
            && lines.iter().filter(|l| self.parse(l).is_some()).count() * 5 >= lines.len() * 4
    }

    fn try_parse<'a>(&self, line: &'a [u8], stop_at_q: bool) -> Option<(Meta<'a>, usize)> {
        let mut m = Meta::default();
        let mut pos = 0usize;
        let n = self.toks.len();
        for (ti, tok) in self.toks.iter().enumerate() {
            match tok {
                Tok::Q => {
                    if stop_at_q {
                        break;
                    }
                }
                Tok::Lit(l) => {
                    if !line[pos..].starts_with(l) {
                        return None;
                    }
                    pos += l.len();
                }
                Tok::Esc(c) => {
                    let rest = &line[pos..];
                    let len = match c {
                        b't' | b's' => ts_len(rest, false)?,
                        b'm' => ts_len(rest, true)?,
                        b'n' => num_len(rest, true),
                        b'p' | b'l' | b'x' => {
                            let l = num_len(rest, false);
                            if l == 0 {
                                return None;
                            }
                            l
                        }
                        b'P' => num_len(rest, false),
                        _ => {
                            // Free-form field: runs until the next literal.
                            let next = self.toks[ti + 1..n].iter().find_map(|t| match t {
                                Tok::Lit(l) => Some(l),
                                _ => None,
                            });
                            match next {
                                Some(l) => memmem::find(rest, l)?,
                                None => rest.iter().position(|&b| b == b' ').unwrap_or(rest.len()),
                            }
                        }
                    };
                    let v = &rest[..len];
                    match c {
                        b't' | b'm' | b'n' => m.ts = v,
                        b'p' => m.pid = v,
                        b'u' => m.user = v,
                        b'd' => m.db = v,
                        b'a' => m.app = v,
                        b'Q' => m.qid = v,
                        b'h' => m.client = v,
                        b'r' => {
                            m.client = match v.iter().position(|&b| b == b'(') {
                                Some(p) => &v[..p],
                                None => v,
                            }
                        }
                        _ => {}
                    }
                    pos += len;
                }
            }
        }
        if severity_len(&line[pos..]).is_some() {
            Some((m, pos))
        } else {
            None
        }
    }
}

/// Length of `YYYY-MM-DD HH:MM:SS[.mmm] TZ`.
pub fn ts_len(s: &[u8], millis: bool) -> Option<usize> {
    let base = if millis { 23 } else { 19 };
    if s.len() < base {
        return None;
    }
    let d = |i: usize| s[i].is_ascii_digit();
    if !(d(0)
        && d(1)
        && d(2)
        && d(3)
        && s[4] == b'-'
        && d(5)
        && d(6)
        && s[7] == b'-'
        && d(8)
        && d(9)
        && s[10] == b' '
        && d(11)
        && d(12)
        && s[13] == b':'
        && d(14)
        && d(15)
        && s[16] == b':'
        && d(17)
        && d(18))
    {
        return None;
    }
    if millis && !(s[19] == b'.' && d(20) && d(21) && d(22)) {
        return None;
    }
    // Optional " TZ": an abbreviation (PKT, UTC) or an offset (+05, -0330).
    let mut l = base;
    if s.len() > l + 1
        && s[l] == b' '
        && (s[l + 1].is_ascii_alphabetic() || s[l + 1] == b'+' || s[l + 1] == b'-')
    {
        let tz = s[l + 1..]
            .iter()
            .position(|&b| !(b.is_ascii_alphanumeric() || b == b'+' || b == b'-'))
            .unwrap_or(s.len() - l - 1);
        l += 1 + tz;
    }
    Some(l)
}

fn num_len(s: &[u8], allow_dot: bool) -> usize {
    let mut i = 0;
    while i < s.len() && (s[i].is_ascii_digit() || (allow_dot && s[i] == b'.')) {
        i += 1;
    }
    i
}

/// If `s` starts with `SEVERITY:  `, return the severity's length (without colon).
pub fn severity_len(s: &[u8]) -> Option<usize> {
    let mut i = 0;
    while i < s.len() && i < 10 && (s[i].is_ascii_uppercase() || s[i].is_ascii_digit()) {
        i += 1;
    }
    if i >= 3 && s.len() >= i + 3 && &s[i..i + 3] == b":  " {
        Some(i)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_prefix() {
        let p = Prefix::compile("%m [%p] ");
        let l = b"2026-12-15 04:59:29.604 PKT [1388] LOG:  starting";
        let (m, pos) = p.parse(l).unwrap();
        assert_eq!(m.ts, b"2026-12-15 04:59:29.604 PKT");
        assert_eq!(m.pid, b"1388");
        assert_eq!(&l[pos..pos + 3], b"LOG");
    }

    #[test]
    fn full_prefix() {
        let p = Prefix::compile("%m [%p] user=%u,db=%d,app=%a,client=%h ");
        let l = b"2026-12-15 04:59:46.495 PKT [1806] user=postgres,db=bench,app=psql,client=[local] LOG:  duration: 1.0 ms";
        let (m, _) = p.parse(l).unwrap();
        assert_eq!(m.user, b"postgres");
        assert_eq!(m.db, b"bench");
        assert_eq!(m.app, b"psql");
        assert_eq!(m.client, b"[local]");
        let bg = b"2026-12-15 04:59:29.604 PKT [1388] user=,db=,app=,client= LOG:  starting";
        let (m, _) = p.parse(bg).unwrap();
        assert_eq!(m.user, b"");
    }

    #[test]
    fn rds_prefix() {
        let p = Prefix::compile("%t:%r:%u@%d:[%p]:");
        let l = b"2026-01-01 10:00:00 UTC:10.0.0.5(53624):app@orders:[4242]:LOG:  duration: 2.5 ms  statement: SELECT 1";
        let (m, pos) = p.parse(l).unwrap();
        assert_eq!(m.ts, b"2026-01-01 10:00:00 UTC");
        assert_eq!(m.client, b"10.0.0.5");
        assert_eq!(m.user, b"app");
        assert_eq!(m.db, b"orders");
        assert_eq!(m.pid, b"4242");
        assert_eq!(&l[pos..pos + 4], b"LOG:");
    }

    #[test]
    fn q_prefix_background() {
        let p = Prefix::compile("%m [%p] %q%u@%d ");
        let fg = b"2026-12-15 04:59:46.495 PKT [1806] bob@shop LOG:  x";
        assert_eq!(p.parse(fg).unwrap().0.user, b"bob");
        let bg = b"2026-12-15 04:59:46.495 PKT [1390] LOG:  checkpoint starting: time";
        assert!(p.parse(bg).is_some());
    }

    #[test]
    fn rejects_continuation() {
        let p = Prefix::compile("%m [%p] ");
        assert!(p.parse(b"\tFROM t").is_none());
        assert!(p.parse(b"WHERE x = 1").is_none());
    }
}
