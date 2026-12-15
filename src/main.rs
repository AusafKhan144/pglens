mod input;
mod normalize;
mod prefix;
mod report;
mod stats;

use anyhow::{Result, bail};
use clap::{Parser, ValueEnum};
use input::{Format, Options, analyze, detect};
use prefix::Prefix;
use std::time::Instant;

#[derive(Clone, Copy, Debug, ValueEnum, PartialEq)]
enum Fmt {
    Auto,
    Stderr,
    Csv,
    Json,
    /// stderr with Amazon RDS / Aurora's fixed prefix `%t:%r:%u@%d:[%p]:`
    Rds,
}

/// Fast PostgreSQL log analyzer. Reads stderr, csvlog and jsonlog files
/// (plain, gzip or zstd) and writes text, JSON or HTML reports.
#[derive(Parser, Debug)]
#[command(name = "pglens", version, about)]
struct Cli {
    /// Log files to read ("-" for stdin). Compressed files are detected automatically.
    #[arg(required = true)]
    files: Vec<String>,

    /// Input format.
    #[arg(short, long, value_enum, default_value = "auto")]
    format: Fmt,

    /// Your server's log_line_prefix (stderr logs only).
    #[arg(short, long, default_value = "%m [%p] ")]
    prefix: String,

    /// Output file(s). The extension picks the format: .html, .json, .txt.
    /// "-" prints the text summary. Default: text summary on stdout.
    #[arg(short, long)]
    output: Vec<String>,

    /// Worker threads. Default: all cores.
    #[arg(short, long)]
    jobs: Option<usize>,

    /// Rows in each top-N list.
    #[arg(long, default_value_t = 20)]
    top: usize,

    /// Chunk size in MB handed to each worker.
    #[arg(long, default_value_t = 8)]
    chunk_mb: usize,

    /// Don't print timing to stderr.
    #[arg(short, long)]
    quiet: bool,
}

fn main() -> Result<()> {
    let cli = Cli::parse();
    let started = Instant::now();
    let (format, prefix) = match cli.format {
        Fmt::Auto => (detect(&cli.files[0])?, cli.prefix.clone()),
        Fmt::Stderr => (Format::Stderr, cli.prefix.clone()),
        Fmt::Csv => (Format::Csv, cli.prefix.clone()),
        Fmt::Json => (Format::Json, cli.prefix.clone()),
        Fmt::Rds => (Format::Stderr, "%t:%r:%u@%d:[%p]:".to_string()),
    };
    let threads = cli
        .jobs
        .unwrap_or_else(|| std::thread::available_parallelism().map_or(1, |n| n.get()))
        .max(1);
    let opt = Options {
        format,
        prefix: Prefix::compile(&prefix),
        threads,
        chunk: cli.chunk_mb.max(1) << 20,
        top: cli.top,
    };
    let stats = analyze(&cli.files, &opt)?;
    let elapsed = started.elapsed().as_secs_f64();
    let fmt_name = match format {
        Format::Stderr => "stderr",
        Format::Csv => "csvlog",
        Format::Json => "jsonlog",
    };
    if format == Format::Stderr
        && stats.queries.count == 0
        && stats.severities.iter().sum::<u64>() == 0
        && stats.lines > 0
    {
        bail!("no line matched log_line_prefix {prefix:?}. Pass your server's prefix with -p.");
    }
    let rep = report::build(&stats, &cli.files, fmt_name, cli.top);
    let outputs = if cli.output.is_empty() {
        vec!["-".to_string()]
    } else {
        cli.output.clone()
    };
    for out in &outputs {
        if out == "-" {
            print!("{}", report::text(&rep));
        } else if out.ends_with(".html") || out.ends_with(".htm") {
            std::fs::write(out, report::html(&rep, elapsed))?;
        } else if out.ends_with(".json") {
            std::fs::write(out, serde_json::to_vec_pretty(&rep)?)?;
        } else {
            std::fs::write(out, report::text(&rep))?;
        }
    }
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
