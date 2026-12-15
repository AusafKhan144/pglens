//! Single-pass SQL normalizer: replaces literals with `?`, lowercases, drops
//! comments, squeezes whitespace and collapses `IN (?, ?, ...)` lists. The
//! grouping rules follow pgBadger's `normalize_query` so reports line up.

use xxhash_rust::xxh3::xxh3_64;

#[inline]
fn is_ident(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b >= 0x80
}

/// Normalize `sql` into `out` (cleared first) and return its 64-bit fingerprint.
pub fn normalize_query(sql: &[u8], out: &mut Vec<u8>) -> u64 {
    out.clear();
    let n = sql.len();
    let mut i = 0;
    let mut space = false;
    macro_rules! emit {
        ($b:expr) => {{
            if space && !out.is_empty() {
                out.push(b' ');
            }
            space = false;
            out.push($b);
        }};
    }
    while i < n {
        let c = sql[i];
        match c {
            b' ' | b'\t' | b'\n' | b'\r' => {
                space = true;
                i += 1;
            }
            // A minus glued to a number after a non-identifier char is part of
            // the literal (pgBadger: `([^a-z0-9_$-])-?\d+`).
            b'-' if i + 1 < n
                && sql[i + 1].is_ascii_digit()
                && (i == 0
                    || !(sql[i - 1].is_ascii_alphanumeric()
                        || matches!(sql[i - 1], b'_' | b'$' | b'-'))) =>
            {
                i += 1;
                while i < n && (sql[i].is_ascii_digit() || sql[i] == b'.') {
                    i += 1;
                }
                emit!(b'?');
            }
            b'-' if i + 1 < n && sql[i + 1] == b'-' => {
                while i < n && sql[i] != b'\n' {
                    i += 1;
                }
                space = true;
            }
            b'/' if i + 1 < n && sql[i + 1] == b'*' => {
                i += 2;
                while i + 1 < n && !(sql[i] == b'*' && sql[i + 1] == b'/') {
                    i += 1;
                }
                i = (i + 2).min(n);
                space = true;
            }
            b'\'' => {
                // E'..', B'..', X'..', N'..' prefixes fold into the literal.
                if let Some(&p) = out.last() {
                    if matches!(p, b'e' | b'b' | b'x' | b'n')
                        && (out.len() < 2 || !is_ident(out[out.len() - 2]))
                        && !space
                    {
                        out.pop();
                    }
                }
                i += 1;
                while i < n {
                    if sql[i] == b'\\' && i + 1 < n {
                        i += 2;
                        continue;
                    }
                    if sql[i] == b'\'' {
                        if i + 1 < n && sql[i + 1] == b'\'' {
                            i += 2;
                            continue;
                        }
                        break;
                    }
                    i += 1;
                }
                i += 1;
                emit!(b'?');
            }
            b'"' => {
                // Quoted identifier: keep as written.
                emit!(b'"');
                i += 1;
                while i < n && sql[i] != b'"' {
                    out.push(sql[i]);
                    i += 1;
                }
                if i < n {
                    out.push(b'"');
                    i += 1;
                }
            }
            b'$' => {
                let mut j = i + 1;
                while j < n && sql[j].is_ascii_digit() {
                    j += 1;
                }
                if j > i + 1 {
                    // Bind parameter $1.
                    i = j;
                    emit!(b'?');
                    continue;
                }
                // Dollar-quoted string $tag$...$tag$.
                let mut k = i + 1;
                while k < n && (sql[k].is_ascii_alphanumeric() || sql[k] == b'_') {
                    k += 1;
                }
                if k < n
                    && sql[k] == b'$'
                    && (out.is_empty() || !is_ident(*out.last().unwrap()) || space)
                {
                    let tag = &sql[i..=k];
                    match memchr::memmem::find(&sql[k + 1..], tag) {
                        Some(end) => {
                            i = k + 1 + end + tag.len();
                            emit!(b'?');
                        }
                        None => {
                            i = n;
                            emit!(b'?');
                        }
                    }
                } else {
                    emit!(b'$');
                    i += 1;
                }
            }
            b'0'..=b'9' | b'.' => {
                let prev_ident = !space && out.last().map_or(false, |&p| is_ident(p));
                let starts_num = c != b'.' || (i + 1 < n && sql[i + 1].is_ascii_digit());
                if prev_ident || !starts_num {
                    emit!(c);
                    i += 1;
                    continue;
                }
                // Number literal: digits, fraction, exponent, hex.
                if c == b'0' && i + 1 < n && (sql[i + 1] == b'x' || sql[i + 1] == b'X') {
                    i += 2;
                    while i < n && sql[i].is_ascii_hexdigit() {
                        i += 1;
                    }
                } else {
                    while i < n && (sql[i].is_ascii_digit() || sql[i] == b'.' || sql[i] == b'_') {
                        i += 1;
                    }
                    if i < n && (sql[i] == b'e' || sql[i] == b'E') {
                        let mut j = i + 1;
                        if j < n && (sql[j] == b'+' || sql[j] == b'-') {
                            j += 1;
                        }
                        if j < n && sql[j].is_ascii_digit() {
                            i = j;
                            while i < n && sql[i].is_ascii_digit() {
                                i += 1;
                            }
                        }
                    }
                }
                emit!(b'?');
            }
            _ => {
                emit!(c.to_ascii_lowercase());
                i += 1;
            }
        }
    }
    // pgBadger drops a leading "begin;" when more statements follow.
    if out.starts_with(b"begin;") && out.len() > 6 {
        let rest = out[6..].iter().position(|&b| b != b' ').map(|p| 6 + p);
        if let Some(p) = rest {
            out.drain(..p);
        }
    }
    collapse_in_lists(out);
    null_to_param(out);
    while matches!(out.last(), Some(b';') | Some(b' ')) {
        out.pop();
    }
    xxh3_64(out)
}

/// `in (?, ?, ?)` -> `in (...)`
fn collapse_in_lists(out: &mut Vec<u8>) {
    let pat = b"in (";
    let mut start = 0;
    while let Some(p) = memchr::memmem::find(&out[start..], pat) {
        let at = start + p;
        let word_ok = at == 0 || !is_ident(out[at - 1]);
        let body = at + pat.len();
        let mut j = body;
        while j < out.len() && matches!(out[j], b'?' | b',' | b' ') {
            j += 1;
        }
        if word_ok && j < out.len() && out[j] == b')' && j > body && out[body..j].contains(&b'?') {
            out.splice(body..j, b"...".iter().copied());
            start = body + 4;
        } else {
            start = at + 1;
        }
    }
}

/// `= null` -> `= ?`
fn null_to_param(out: &mut Vec<u8>) {
    let mut start = 0;
    while let Some(p) = memchr::memmem::find(&out[start..], b"null") {
        let at = start + p;
        let end = at + 4;
        let word = (end >= out.len() || !is_ident(out[end])) && at > 0;
        let mut k = at;
        while k > 0 && out[k - 1] == b' ' {
            k -= 1;
        }
        if word && k > 0 && out[k - 1] == b'=' && (at == 0 || !is_ident(out[at - 1])) {
            out.splice(at..end, [b'?']);
            start = at + 1;
        } else {
            start = end;
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize, PartialOrd, Ord)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Select,
    Insert,
    Update,
    Delete,
    CopyFrom,
    CopyTo,
    Cte,
    Ddl,
    Tcl,
    Cursor,
    Others,
}

impl Kind {
    pub const ALL: [Kind; 11] = [
        Kind::Select,
        Kind::Insert,
        Kind::Update,
        Kind::Delete,
        Kind::CopyFrom,
        Kind::CopyTo,
        Kind::Cte,
        Kind::Ddl,
        Kind::Tcl,
        Kind::Cursor,
        Kind::Others,
    ];
    pub fn idx(self) -> usize {
        self as usize
    }
    pub fn name(self) -> &'static str {
        match self {
            Kind::Select => "select",
            Kind::Insert => "insert",
            Kind::Update => "update",
            Kind::Delete => "delete",
            Kind::CopyFrom => "copy from",
            Kind::CopyTo => "copy to",
            Kind::Cte => "cte",
            Kind::Ddl => "ddl",
            Kind::Tcl => "tcl",
            Kind::Cursor => "cursor",
            Kind::Others => "others",
        }
    }
}

/// Classify a normalized query by its first keyword, as pgBadger does.
pub fn classify(norm: &[u8]) -> Kind {
    let s = {
        let mut i = 0;
        while i < norm.len() && (norm[i] == b' ' || norm[i] == b'(') {
            i += 1;
        }
        &norm[i..]
    };
    let word_end = s
        .iter()
        .position(|&b| !b.is_ascii_alphabetic())
        .unwrap_or(s.len());
    match &s[..word_end] {
        b"select" => Kind::Select,
        b"insert" => Kind::Insert,
        b"update" => Kind::Update,
        b"delete" => Kind::Delete,
        b"with" => Kind::Cte,
        b"copy" => {
            if memchr::memmem::find(s, b"from stdin").is_some()
                || memchr::memmem::find(s, b"from ?").is_some()
            {
                Kind::CopyFrom
            } else {
                Kind::CopyTo
            }
        }
        b"create" | b"drop" | b"alter" | b"truncate" => Kind::Ddl,
        b"begin" | b"commit" | b"rollback" | b"start" | b"end" | b"savepoint" => Kind::Tcl,
        b"declare" | b"close" | b"fetch" | b"move" => Kind::Cursor,
        _ => Kind::Others,
    }
}

/// Normalize an error message: quoted names become "...", numbers become
/// `...`, and position suffixes are dropped.
pub fn normalize_error(msg: &[u8], out: &mut Vec<u8>) {
    out.clear();
    let mut m = msg;
    // Keep only the first line.
    if let Some(p) = memchr::memchr(b'\n', m) {
        m = &m[..p];
    }
    if let Some(p) = memchr::memmem::rfind(m, b" at character ") {
        if m[p + 14..].iter().all(|b| b.is_ascii_digit()) {
            m = &m[..p];
        }
    }
    let mut i = 0;
    while i < m.len() {
        let c = m[i];
        if c == b'"' {
            out.extend_from_slice(b"\"...\"");
            i += 1;
            while i < m.len() && m[i] != b'"' {
                i += 1;
            }
            i += 1;
        } else if c.is_ascii_digit() && (i == 0 || !is_ident(m[i - 1])) {
            while i < m.len() && (m[i].is_ascii_digit() || m[i] == b'.') {
                i += 1;
            }
            out.extend_from_slice(b"...");
        } else {
            out.push(c);
            i += 1;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn norm(s: &str) -> String {
        let mut v = Vec::new();
        normalize_query(s.as_bytes(), &mut v);
        String::from_utf8(v).unwrap()
    }

    #[test]
    fn literals_and_case() {
        assert_eq!(
            norm("SELECT abalance FROM pgbench_accounts WHERE aid = 574644;"),
            "select abalance from pgbench_accounts where aid = ?"
        );
        assert_eq!(
            norm("select * from t where name = 'O''Brien' and x > 3.5e10"),
            "select * from t where name = ? and x > ?"
        );
        assert_eq!(norm("SELECT pg_sleep(0.3)"), "select pg_sleep(?)");
        assert_eq!(
            norm("update b set x = x + -42 where id = 7"),
            "update b set x = x + ? where id = ?"
        );
        assert_eq!(norm("select a - 1, b-2"), "select a - ?, b-?");
    }

    #[test]
    fn identifiers_with_digits_survive() {
        assert_eq!(norm("select col1 from table2"), "select col1 from table2");
        assert_eq!(
            norm("SELECT \"MixedCase\" FROM t"),
            "select \"MixedCase\" from t"
        );
    }

    #[test]
    fn whitespace_comments_params() {
        assert_eq!(
            norm("SELECT bid,\n\t bbalance -- c\n  FROM b /* x */ WHERE bid = $1"),
            "select bid, bbalance from b where bid = ?"
        );
        assert_eq!(norm("select $$abc$$, $tag$x$tag$"), "select ?, ?");
    }

    #[test]
    fn in_lists_and_null() {
        assert_eq!(
            norm("select * from t where id in (1, 2, 3)"),
            "select * from t where id in (...)"
        );
        assert_eq!(
            norm("select * from t where id IN ('a','b')"),
            "select * from t where id in (...)"
        );
        assert_eq!(
            norm("update t set a = NULL where b = null"),
            "update t set a = ? where b = ?"
        );
        assert_eq!(
            norm("select * from t where a is null"),
            "select * from t where a is null"
        );
    }

    #[test]
    fn same_fingerprint_for_different_values() {
        let mut a = Vec::new();
        let mut b = Vec::new();
        assert_eq!(
            normalize_query(b"SELECT 1 FROM t WHERE x = 'a'", &mut a),
            normalize_query(b"select  2 from t where x = 'bb';", &mut b)
        );
    }

    #[test]
    fn kinds() {
        assert_eq!(classify(b"select 1"), Kind::Select);
        assert_eq!(classify(b"(select 1) union (select 2)"), Kind::Select);
        assert_eq!(classify(b"with x as (select 1) select * from x"), Kind::Cte);
        assert_eq!(
            classify(b"copy t from stdin with (freeze on)"),
            Kind::CopyFrom
        );
        assert_eq!(classify(b"copy t to stdout"), Kind::CopyTo);
        assert_eq!(classify(b"truncate pgbench_history"), Kind::Ddl);
        assert_eq!(classify(b"end"), Kind::Tcl);
        assert_eq!(classify(b"vacuum analyze t"), Kind::Others);
        assert_eq!(
            classify(b"lock table t in access exclusive mode; select pg_sleep(?)"),
            Kind::Others
        );
    }

    #[test]
    fn errors() {
        let mut o = Vec::new();
        normalize_error(
            b"relation \"no_such_table\" does not exist at character 15",
            &mut o,
        );
        assert_eq!(o, b"relation \"...\" does not exist");
        normalize_error(
            b"process 1825 still waiting for ShareLock on transaction 9 after 100.1 ms",
            &mut o,
        );
        assert_eq!(
            o,
            b"process ... still waiting for ShareLock on transaction ... after ... ms"
        );
    }
}
