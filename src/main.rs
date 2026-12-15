mod follow;
mod formats;
mod incremental;
mod input;
mod normalize;
mod parquet_out;
mod prefix;
mod report;
mod state;
mod stats;

use anyhow::{Result, bail};
use clap::{Parser, ValueEnum};
use input::{Ctx, Format, Options, analyze};
use prefix::Prefix;
use stats::{AnalyzerOpts, Filters, Stats};
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq)]
enum Fmt {
    Auto,
    Stderr,
    Csv,
    #[value(alias = "jsonlog")]
    Json,
    /// stderr with Amazon RDS / Aurora's fixed prefix `%t:%r:%u@%d:[%p]:`
    Rds,
    /// syslog or journald (rsyslog's RFC 3339 timestamps too)
    #[value(alias = "syslog2")]
    Syslog,
    /// Google Cloud Logging export: Cloud SQL or AlloyDB
    #[value(alias = "cloudsql", alias = "alloydb")]
    Gcp,
    Pgbouncer,
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq)]
enum Ext {
    Html,
    Json,
    Text,
    /// pglens state file, mergeable later (pgBadger's "binary")
    #[value(alias = "binary")]
    State,
}

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq)]
enum GroupBy {
    /// Normalize query text (pgBadger's grouping)
    Normalized,
    /// Use the server's query_id when the log has it (%Q, csvlog, jsonlog)
    QueryId,
}

/// Fast PostgreSQL log analyzer. Reads stderr, csvlog, jsonlog, syslog,
/// Cloud SQL / AlloyDB exports and PgBouncer logs (plain or gzip, zstd, xz,
/// bzip2, lz4) and writes text, JSON, HTML, Parquet or state files.
#[derive(Parser, Debug)]
#[command(name = "pglens", version, about)]
struct Cli {
    /// Log files ("-" for stdin) or saved .pglens state files to merge.
    #[arg(required = true)]
    files: Vec<String>,

    /// Input format. Default: detected per file.
    #[arg(short, long, value_enum, default_value = "auto")]
    format: Fmt,

    /// Your server's log_line_prefix (stderr logs; optional for syslog and Cloud Logging).
    #[arg(short, long)]
    prefix: Option<String>,

    /// Output file(s). The extension picks the format: .html, .json, .txt, .pglens.
    /// "-" prints the text summary. Default: text summary on stdout.
    #[arg(short, long)]
    output: Vec<String>,

    /// Output format when no -o is given (writes out.<ext>, like pgBadger).
    #[arg(short = 'x', long = "extension", value_enum)]
    extension: Option<Ext>,

    /// Directory for outputs; required with --incremental.
    #[arg(short = 'O', long)]
    outdir: Option<PathBuf>,

    /// Incremental mode: per-day and per-week reports under --outdir, resuming each run.
    #[arg(short = 'I', long)]
    incremental: bool,

    /// Incremental mode: keep this many weeks of reports.
    #[arg(short = 'R', long)]
    retention: Option<u32>,

    /// Write Parquet tables (queries, minutes, errors, slowest, temp_files) to this directory.
    #[arg(long, value_name = "DIR")]
    parquet: Option<PathBuf>,

    /// Keep reading the file as it grows and refresh the outputs.
    #[arg(long)]
    follow: bool,

    /// Seconds between refreshes in --follow mode.
    #[arg(long, default_value_t = 10)]
    refresh: u64,

    /// Stop --follow after this many seconds.
    #[arg(long, value_name = "SECS")]
    follow_timeout: Option<u64>,

    /// How to group queries.
    #[arg(long, value_enum, default_value = "normalized")]
    group_by: GroupBy,

    /// Only these databases (repeat or comma-separate).
    #[arg(short = 'd', long = "dbname", value_delimiter = ',')]
    dbname: Vec<String>,
    /// Only these users.
    #[arg(short = 'u', long = "dbuser", value_delimiter = ',')]
    dbuser: Vec<String>,
    /// Only these application names.
    #[arg(short = 'N', long = "appname", value_delimiter = ',')]
    appname: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    exclude_db: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    exclude_user: Vec<String>,
    #[arg(long, value_delimiter = ',')]
    exclude_appname: Vec<String>,
    /// Skip records before this time ("YYYY-MM-DD HH:MM:SS").
    #[arg(short = 'b', long)]
    begin: Option<String>,
    /// Skip records after this time.
    #[arg(short = 'e', long)]
    end: Option<String>,

    /// Worker threads. Default: all cores.
    #[arg(short, long)]
    jobs: Option<usize>,

    /// Rows in each top-N list.
    #[arg(short = 't', long, default_value_t = 20)]
    top: usize,

    /// Year for syslog timestamps (they carry none). Default: this year.
    #[arg(long)]
    year: Option<i32>,

    /// Chunk size in MB handed to each worker.
    #[arg(long, default_value_t = 8)]
    chunk_mb: usize,

    /// Don't print timing to stderr.
    #[arg(short, long)]
    quiet: bool,
}

fn write_outputs(
    stats: &Stats,
    outs: &[String],
    parquet: Option<&Path>,
    inputs: &[String],
    fmt_name: &str,
    top: usize,
    elapsed: f64,
) -> Result<()> {
    let rep = report::build(stats, inputs, fmt_name, top);
    for out in outs {
        if out == "-" {
            print!("{}", report::text(&rep));
            continue;
        }
        let tmp = format!("{out}.tmp");
        if out.ends_with(".html") || out.ends_with(".htm") {
            std::fs::write(&tmp, report::html(&rep, elapsed))?;
        } else if out.ends_with(".json") {
            std::fs::write(&tmp, serde_json::to_vec_pretty(&rep)?)?;
        } else if out.ends_with(".pglens") {
            state::save(out, stats)?;
            continue;
        } else {
            std::fs::write(&tmp, report::text(&rep))?;
        }
        std::fs::rename(&tmp, out)?;
    }
    if let Some(dir) = parquet {
        parquet_out::export(&rep, dir)?;
    }
    Ok(())
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let started = Instant::now();
    let explicit = cli.prefix.is_some();
    let mut prefix = cli.prefix.clone().unwrap_or_else(|| "%m [%p] ".to_string());
    let forced = match cli.format {
        Fmt::Auto => None,
        Fmt::Stderr => Some(Format::Stderr),
        Fmt::Csv => Some(Format::Csv),
        Fmt::Json => Some(Format::Json),
        Fmt::Syslog => Some(Format::Syslog),
        Fmt::Gcp => Some(Format::Gcp),
        Fmt::Pgbouncer => Some(Format::Pgbouncer),
        Fmt::Rds => {
            if !explicit {
                prefix = "%t:%r:%u@%d:[%p]:".to_string();
            }
            Some(Format::Stderr)
        }
    };
    let threads = cli
        .jobs
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
        .max(1);
    let mut ctx = Ctx::new(Prefix::compile(&prefix));
    ctx.explicit_prefix = explicit;
    if let Some(y) = cli.year {
        ctx.year = y;
    }
    let filters = Filters {
        dbs: cli.dbname.clone(),
        users: cli.dbuser.clone(),
        apps: cli.appname.clone(),
        exclude_dbs: cli.exclude_db.clone(),
        exclude_users: cli.exclude_user.clone(),
        exclude_apps: cli.exclude_appname.clone(),
        begin: cli.begin.clone().unwrap_or_default(),
        end: cli.end.clone().unwrap_or_default(),
    };
    let mut opt = Options {
        format: forced,
        ctx,
        threads,
        chunk: cli.chunk_mb.max(1) << 20,
        aopts: AnalyzerOpts {
            top: cli.top,
            group_by_qid: cli.group_by == GroupBy::QueryId,
            split_days: false,
            filters,
        },
        start_offsets: Default::default(),
        hold_partial: false,
        verbose: !cli.quiet,
    };

    if cli.incremental {
        let Some(dir) = cli.outdir.as_deref() else {
            bail!("--incremental needs --outdir (-O)")
        };
        return incremental::run(&cli.files, &mut opt, dir, cli.retention, cli.quiet);
    }

    // Outputs: -o names, else out.<ext> from -x, else the text summary.
    let mut outs = cli.output.clone();
    if outs.is_empty() {
        outs.push(match cli.extension {
            Some(Ext::Html) => "out.html".into(),
            Some(Ext::Json) => "out.json".into(),
            Some(Ext::Text) => "out.txt".into(),
            Some(Ext::State) => "out.pglens".into(),
            None if cli.parquet.is_some() => String::new(),
            None => "-".into(),
        });
        outs.retain(|o| !o.is_empty());
    }
    if let Some(dir) = &cli.outdir {
        std::fs::create_dir_all(dir)?;
        for o in outs
            .iter_mut()
            .filter(|o| *o != "-" && Path::new(o.as_str()).is_relative())
        {
            *o = dir.join(&*o).to_string_lossy().into_owned();
        }
    }
    let parquet = cli.parquet.as_deref();

    if cli.follow {
        if cli.files.len() != 1 {
            bail!("--follow takes exactly one log file");
        }
        let fmt_name = forced.unwrap_or(input::detect(&cli.files[0])?).name();
        let quiet = cli.quiet;
        return follow::run(
            &cli.files[0],
            &opt,
            Duration::from_secs(cli.refresh.max(1)),
            cli.follow_timeout.map(Duration::from_secs),
            |st, elapsed| {
                let printing = outs.iter().any(|o| o == "-");
                let files: Vec<String> = outs.iter().filter(|o| *o != "-").cloned().collect();
                write_outputs(st, &files, parquet, &cli.files, fmt_name, cli.top, elapsed)?;
                if printing {
                    print!("\x1b[2J\x1b[H");
                    write_outputs(
                        st,
                        &["-".into()],
                        None,
                        &cli.files,
                        fmt_name,
                        cli.top,
                        elapsed,
                    )?;
                }
                if !quiet && !printing {
                    eprintln!(
                        "pglens: {} queries, {} errors (updated)",
                        report::thousands(st.queries.count),
                        report::thousands(st.errors_total)
                    );
                }
                Ok(())
            },
        );
    }

    let outcome = analyze(&cli.files, &opt)?;
    let mut names: Vec<&str> = outcome.formats.iter().map(|f| f.name()).collect();
    names.dedup();
    let fmt_name = names.join("+");
    let stderr_only = outcome.formats.iter().all(|f| *f == Format::Stderr);
    let stats = outcome.total();
    let elapsed = started.elapsed().as_secs_f64();
    if stderr_only && stats.severities.iter().sum::<u64>() == 0 && stats.lines > 0 {
        bail!("no line matched log_line_prefix {prefix:?}. Pass your server's prefix with -p.");
    }
    write_outputs(
        &stats, &outs, parquet, &cli.files, &fmt_name, cli.top, elapsed,
    )?;
    if !cli.quiet {
        let mb = stats.bytes as f64 / 1e6;
        eprintln!(
            "pglens: {} lines, {:.1} MB in {:.2} s ({:.0} MB/s, {} threads)",
            report::thousands(stats.lines),
            mb,
            elapsed,
            mb / elapsed.max(1e-9),
            threads
        );
    }
    Ok(())
}
