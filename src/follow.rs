//! `--follow`: keep reading a live log and refresh the outputs.
//!
//! After the first full pass, new bytes are read every `--refresh` seconds.
//! Only whole records are parsed; the last record waits until the next one
//! starts (or the file has been quiet for two ticks), so a statement that is
//! still being written is never split. A file that shrinks was rotated or
//! truncated and is re-read from the start; totals keep growing.

use crate::input::{Format, Options, analyze, find_cut, parse_chunk};
use crate::stats::{Analyzer, Stats};
use anyhow::{Result, bail};
use std::io::{Read, Seek, SeekFrom};
use std::time::{Duration, Instant};

pub fn run(
    path: &str,
    opt: &Options,
    refresh: Duration,
    timeout: Option<Duration>,
    mut emit: impl FnMut(&Stats, f64) -> Result<()>,
) -> Result<()> {
    let (sniffed, head) = crate::input::sniff(path)?;
    let mut fmt = opt.format.unwrap_or(sniffed);
    let mut ctx = opt.ctx.clone();
    if fmt == Format::Stderr && !ctx.explicit_prefix {
        match crate::formats::guess_prefix(&head) {
            Some(p) => ctx.prefix = crate::prefix::Prefix::compile(p),
            None if ctx.prefix.parse_any(&head) => {}
            None => fmt = Format::StderrAuto,
        }
    }
    if matches!(fmt, Format::State | Format::Gcp) || !crate::input::is_plain_file(path) {
        bail!("--follow needs an uncompressed log file that is being written to");
    }
    let started = Instant::now();
    let mut o = Options {
        format: Some(fmt),
        ctx: {
            let mut c = ctx.clone();
            c.explicit_prefix = true;
            c
        },
        threads: opt.threads,
        chunk: opt.chunk,
        aopts: opt.aopts.clone(),
        start_offsets: Default::default(),
        hold_partial: true,
        verbose: false,
    };
    o.aopts.split_days = false;
    let first = analyze(&[path.to_string()], &o)?;
    let mut offset = first.marks.first().map_or(0, |m| m.offset);
    let base = first.total();
    let mut live = Analyzer::with(o.aopts.clone());
    let mut carry: Vec<u8> = Vec::new();
    let mut quiet_ticks = 0;
    emit(&base, started.elapsed().as_secs_f64())?;
    loop {
        if let Some(t) = timeout
            && started.elapsed() >= t
        {
            break;
        }
        std::thread::sleep(refresh);
        let len = std::fs::metadata(path).map(|m| m.len()).unwrap_or(0);
        if len < offset {
            // Rotated or truncated: start over on the new file.
            offset = 0;
            carry.clear();
        }
        let mut changed = false;
        if len > offset {
            let mut f = std::fs::File::open(path)?;
            f.seek(SeekFrom::Start(offset))?;
            let mut buf = std::mem::take(&mut carry);
            let before = buf.len();
            f.take(len - offset).read_to_end(&mut buf)?;
            offset += (buf.len() - before) as u64;
            // Parse whole lines up to the start of the last record.
            let complete = memchr::memrchr(b'\n', &buf).map_or(0, |p| p + 1);
            let cut = find_cut(fmt, &o.ctx, &buf[..complete]).unwrap_or(0);
            if cut > 0 {
                parse_chunk(fmt, &o.ctx, &buf[..cut], &mut live);
                changed = true;
            }
            carry = buf[cut..].to_vec();
            quiet_ticks = 0;
        } else if !carry.is_empty() {
            quiet_ticks += 1;
            if quiet_ticks >= 2 {
                let complete = memchr::memrchr(b'\n', &carry).map_or(0, |p| p + 1);
                if complete > 0 {
                    parse_chunk(fmt, &o.ctx, &carry[..complete], &mut live);
                    carry.drain(..complete);
                    changed = true;
                }
            }
        }
        if changed {
            let mut total = base.clone();
            total.merge(live.stats.clone());
            total.trim(o.aopts.top);
            emit(&total, started.elapsed().as_secs_f64())?;
        }
    }
    // Final flush of anything complete.
    let complete = memchr::memrchr(b'\n', &carry).map_or(0, |p| p + 1);
    if complete > 0 {
        parse_chunk(fmt, &o.ctx, &carry[..complete], &mut live);
    }
    let mut total = base;
    total.merge(live.stats);
    total.trim(o.aopts.top);
    emit(&total, started.elapsed().as_secs_f64())?;
    Ok(())
}
