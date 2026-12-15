//! Incremental mode (pgBadger's -I): run it from cron on growing or rotated
//! logs. Each run reads only what's new, merges it into per-day state files,
//! and rewrites the day and week reports plus an index page.
//!
//! Layout under the output directory:
//!   YYYY/MM/DD/state.pglens   merged stats for the day
//!   YYYY/MM/DD/index.html     the day's report
//!   YYYY/week-WW/index.html   ISO week report, merged from its days
//!   index.html                list of days and weeks
//!   .pglens/last_parsed.json  where each input file was left

use crate::input::{Options, analyze, is_plain_file};
use crate::report;
use crate::state;
use crate::stats::Stats;
use ahash::AHashMap;
use anyhow::{Context, Result};
use std::collections::BTreeMap;
use std::fmt::Write as _;
use std::io::Read;
use std::path::{Path, PathBuf};

#[derive(serde::Serialize, serde::Deserialize, Default)]
struct Marks {
    files: BTreeMap<String, Mark>,
}

#[derive(serde::Serialize, serde::Deserialize, Clone)]
struct Mark {
    offset: u64,
    /// Hash of the first 4 KiB, to notice a rotated or replaced file.
    head: u64,
}

#[derive(serde::Serialize, serde::Deserialize, Default, Clone)]
struct DaySummary {
    queries: u64,
    total_ms: f64,
    errors: u64,
    connections: u64,
    temp_files: u64,
}

fn head_hash(path: &str) -> u64 {
    let mut b = vec![0u8; 4096];
    let n = std::fs::File::open(path)
        .and_then(|mut f| f.read(&mut b))
        .unwrap_or(0);
    xxhash_rust::xxh3::xxh3_64(&b[..n])
}

fn ymd(day: u32) -> (i64, i64, i64) {
    (
        (day / 10000) as i64,
        ((day / 100) % 100) as i64,
        (day % 100) as i64,
    )
}

fn days_from_civil(y: i64, m: i64, d: i64) -> i64 {
    let y = if m <= 2 { y - 1 } else { y };
    let era = y.div_euclid(400);
    let yoe = y - era * 400;
    let mp = (m + 9) % 12;
    let doy = (153 * mp + 2) / 5 + d - 1;
    era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468
}

fn civil_from_days(z: i64) -> u32 {
    let z = z + 719468;
    let era = z.div_euclid(146097);
    let doe = z - era * 146097;
    let yoe = (doe - doe / 1460 + doe / 36524 - doe / 146096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    (y * 10000 + m * 100 + d) as u32
}

/// ISO 8601 (year, week) and the Monday that starts it.
pub fn iso_week(day: u32) -> (i64, u32, u32) {
    let (y, m, d) = ymd(day);
    let n = days_from_civil(y, m, d);
    let wd = (n + 3).rem_euclid(7); // Monday = 0
    let thursday = n - wd + 3;
    let ty = (civil_from_days(thursday) / 10000) as i64;
    let jan1 = days_from_civil(ty, 1, 1);
    let week = ((thursday - jan1) / 7 + 1) as u32;
    (ty, week, civil_from_days(n - wd))
}

fn day_dir(out: &Path, day: u32) -> PathBuf {
    let (y, m, d) = ymd(day);
    out.join(format!("{y:04}"))
        .join(format!("{m:02}"))
        .join(format!("{d:02}"))
}

fn fmt_day(day: u32) -> String {
    let (y, m, d) = ymd(day);
    format!("{y:04}-{m:02}-{d:02}")
}

fn write_report(
    dir: &Path,
    stats: &Stats,
    title: &str,
    inputs: &[String],
    top: usize,
) -> Result<()> {
    std::fs::create_dir_all(dir)?;
    let mut rep = report::build(stats, inputs, "incremental", top);
    rep.title = title.to_owned();
    std::fs::write(dir.join("index.html"), report::html(&rep, 0.0))?;
    Ok(())
}

pub fn run(
    paths: &[String],
    opt: &mut Options,
    out: &Path,
    retention_weeks: Option<u32>,
    quiet: bool,
) -> Result<()> {
    let meta_dir = out.join(".pglens");
    std::fs::create_dir_all(&meta_dir)
        .with_context(|| format!("cannot create {}", meta_dir.display()))?;
    let marks_path = meta_dir.join("last_parsed.json");
    let mut marks: Marks = std::fs::read(&marks_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();

    // Resume each plain file where the last run stopped, unless it was rotated.
    opt.start_offsets.clear();
    for p in paths {
        if let Some(m) = marks.files.get(p)
            && is_plain_file(p)
        {
            let len = std::fs::metadata(p).map(|m| m.len()).unwrap_or(0);
            if m.head == head_hash(p) && len >= m.offset {
                opt.start_offsets.insert(p.clone(), m.offset);
            }
        }
    }
    opt.aopts.split_days = true;
    opt.hold_partial = true;
    let outcome = analyze(paths, opt)?;
    let mut touched_weeks: BTreeMap<(i64, u32), u32> = BTreeMap::new();
    let mut new_queries = 0;
    for (day, stats) in outcome.days {
        if day == 0 {
            continue; // records without a timestamp
        }
        if stats.lines == 0 && stats.queries.count == 0 && stats.first_ts.is_empty() {
            continue;
        }
        new_queries += stats.queries.count;
        let dir = day_dir(out, day);
        std::fs::create_dir_all(&dir)?;
        let sp = dir.join("state.pglens");
        let sps = sp.to_string_lossy().into_owned();
        let mut merged = if sp.exists() {
            state::load(&sps)?
        } else {
            Stats::default()
        };
        merged.merge(stats);
        merged.trim(opt.aopts.top);
        state::save(&sps, &merged)?;
        write_report(
            &dir,
            &merged,
            &format!("Day {}", fmt_day(day)),
            paths,
            opt.aopts.top,
        )?;
        let sum = DaySummary {
            queries: merged.queries.count,
            total_ms: merged.queries.us as f64 / 1000.0,
            errors: merged.errors_total,
            connections: merged.connections,
            temp_files: merged.temp_files,
        };
        std::fs::write(dir.join("summary.json"), serde_json::to_vec(&sum)?)?;
        let (wy, wn, monday) = iso_week(day);
        touched_weeks.insert((wy, wn), monday);
    }

    // Rebuild each touched week from its days' state files.
    for ((wy, wn), monday) in &touched_weeks {
        let (y, m, d) = ymd(*monday);
        let start = days_from_civil(y, m, d);
        let mut week = Stats::default();
        for i in 0..7 {
            let p = day_dir(out, civil_from_days(start + i)).join("state.pglens");
            if p.exists() {
                week.merge(state::load(&p.to_string_lossy())?);
            }
        }
        week.trim(opt.aopts.top);
        let dir = out.join(format!("{wy:04}")).join(format!("week-{wn:02}"));
        write_report(
            &dir,
            &week,
            &format!("Week {wn:02}, {wy} (from {})", fmt_day(*monday)),
            paths,
            opt.aopts.top,
        )?;
    }

    // Remember where each file was left.
    for mk in &outcome.marks {
        marks.files.insert(
            mk.path.clone(),
            Mark {
                offset: mk.offset,
                head: head_hash(&mk.path),
            },
        );
    }
    std::fs::write(&marks_path, serde_json::to_vec_pretty(&marks)?)?;

    let days = list_days(out);
    if let Some(weeks) = retention_weeks
        && let Some(&newest) = days.last()
    {
        let (y, m, d) = ymd(newest);
        let cutoff = civil_from_days(days_from_civil(y, m, d) - 7 * weeks as i64);
        for &day in days.iter().filter(|&&d| d < cutoff) {
            std::fs::remove_dir_all(day_dir(out, day)).ok();
        }
        let (cy, cw, _) = iso_week(cutoff);
        for (wy, wn) in list_weeks(out) {
            if (wy, wn) < (cy, cw) {
                std::fs::remove_dir_all(out.join(format!("{wy:04}")).join(format!("week-{wn:02}")))
                    .ok();
            }
        }
    }
    write_index(out)?;
    if !quiet {
        eprintln!(
            "pglens: incremental run added {} queries; report in {}",
            report::thousands(new_queries),
            out.join("index.html").display()
        );
    }
    Ok(())
}

fn list_days(out: &Path) -> Vec<u32> {
    let mut v = Vec::new();
    let num = |p: &Path| {
        p.file_name()
            .and_then(|n| n.to_str())
            .and_then(|s| s.parse::<u32>().ok())
    };
    for y in std::fs::read_dir(out).into_iter().flatten().flatten() {
        let Some(yy) = num(&y.path()) else { continue };
        for m in std::fs::read_dir(y.path()).into_iter().flatten().flatten() {
            let Some(mm) = num(&m.path()) else { continue };
            for d in std::fs::read_dir(m.path()).into_iter().flatten().flatten() {
                if let Some(dd) = num(&d.path())
                    && d.path().join("state.pglens").exists()
                {
                    v.push(yy * 10000 + mm * 100 + dd);
                }
            }
        }
    }
    v.sort_unstable();
    v
}

fn list_weeks(out: &Path) -> Vec<(i64, u32)> {
    let mut v = Vec::new();
    for y in std::fs::read_dir(out).into_iter().flatten().flatten() {
        let Some(yy) = y.file_name().to_str().and_then(|s| s.parse::<i64>().ok()) else {
            continue;
        };
        for w in std::fs::read_dir(y.path()).into_iter().flatten().flatten() {
            if let Some(wn) = w
                .file_name()
                .to_str()
                .and_then(|s| s.strip_prefix("week-"))
                .and_then(|s| s.parse::<u32>().ok())
            {
                v.push((yy, wn));
            }
        }
    }
    v.sort_unstable();
    v
}

fn write_index(out: &Path) -> Result<()> {
    let days = list_days(out);
    let mut by_week: BTreeMap<(i64, u32), Vec<u32>> = BTreeMap::new();
    let mut sums: AHashMap<u32, DaySummary> = AHashMap::new();
    for &d in &days {
        let s = std::fs::read(day_dir(out, d).join("summary.json"))
            .ok()
            .and_then(|b| serde_json::from_slice(&b).ok())
            .unwrap_or_default();
        sums.insert(d, s);
        let (wy, wn, _) = iso_week(d);
        by_week.entry((wy, wn)).or_default().push(d);
    }
    let mut b = String::new();
    let _ = write!(
        b,
        r#"<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>pglens reports</title><style>{}</style></head><body><div class="viz-root"><header><div><h1>PostgreSQL log reports</h1><p class="sub">{} days in {} weeks · incremental mode</p></div></header><main>"#,
        report::CSS,
        days.len(),
        by_week.len()
    );
    for ((wy, wn), ds) in by_week.iter().rev() {
        let _ = write!(
            b,
            r#"<section><h2><a href="{wy:04}/week-{wn:02}/index.html">Week {wn:02}, {wy}</a></h2><table><thead><tr><th>Day</th><th class="n">Queries</th><th class="n">Query time</th><th class="n">Errors</th><th class="n">Connections</th><th class="n">Temp files</th></tr></thead><tbody>"#
        );
        for d in ds.iter().rev() {
            let s = &sums[d];
            let (y, m, dd) = ymd(*d);
            let _ = write!(
                b,
                r#"<tr><td><a href="{y:04}/{m:02}/{dd:02}/index.html">{}</a></td><td class="n">{}</td><td class="n">{}</td><td class="n">{}</td><td class="n">{}</td><td class="n">{}</td></tr>"#,
                fmt_day(*d),
                report::thousands(s.queries),
                report::human_ms(s.total_ms),
                report::thousands(s.errors),
                report::thousands(s.connections),
                report::thousands(s.temp_files)
            );
        }
        b.push_str("</tbody></table></section>");
    }
    b.push_str("</main></div></body></html>");
    std::fs::write(out.join("index.html"), b)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn iso_weeks() {
        assert_eq!(iso_week(20261215), (2026, 51, 20261214));
        assert_eq!(iso_week(20210103), (2020, 53, 20201228));
        assert_eq!(iso_week(20241230), (2025, 1, 20241230));
    }
}
