//! Parquet export: one file per table, ready for DuckDB, BigQuery or pandas.
//!
//!   queries.parquet   one row per normalized query
//!   minutes.parquet   per-minute activity
//!   errors.parquet    errors grouped by message
//!   slowest.parquet   the slowest individual queries
//!   temp_files.parquet queries that wrote temp files

use crate::report::Report;
use anyhow::{Context, Result};
use arrow_array::{ArrayRef, Float64Array, RecordBatch, StringArray, UInt64Array};
use arrow_schema::{DataType, Field, Schema};
use parquet::arrow::ArrowWriter;
use parquet::basic::{Compression, ZstdLevel};
use parquet::file::properties::WriterProperties;
use std::path::Path;
use std::sync::Arc;

enum Col {
    S(Vec<String>),
    U(Vec<u64>),
    F(Vec<f64>),
}

fn write(path: &Path, cols: Vec<(&str, Col)>) -> Result<()> {
    let mut fields = Vec::new();
    let mut arrays: Vec<ArrayRef> = Vec::new();
    for (name, c) in cols {
        match c {
            Col::S(v) => {
                fields.push(Field::new(name, DataType::Utf8, false));
                arrays.push(Arc::new(StringArray::from(v)));
            }
            Col::U(v) => {
                fields.push(Field::new(name, DataType::UInt64, false));
                arrays.push(Arc::new(UInt64Array::from(v)));
            }
            Col::F(v) => {
                fields.push(Field::new(name, DataType::Float64, false));
                arrays.push(Arc::new(Float64Array::from(v)));
            }
        }
    }
    let schema = Arc::new(Schema::new(fields));
    let batch = RecordBatch::try_new(schema.clone(), arrays)?;
    let props = WriterProperties::builder()
        .set_compression(Compression::ZSTD(ZstdLevel::try_new(3)?))
        .build();
    let f =
        std::fs::File::create(path).with_context(|| format!("cannot write {}", path.display()))?;
    let mut w = ArrowWriter::try_new(f, schema, Some(props))?;
    w.write(&batch)?;
    w.close()?;
    Ok(())
}

pub fn export(r: &Report, dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir).with_context(|| format!("cannot create {}", dir.display()))?;
    let q = &r.all_queries;
    write(
        &dir.join("queries.parquet"),
        vec![
            ("query", Col::S(q.iter().map(|x| x.query.clone()).collect())),
            (
                "kind",
                Col::S(q.iter().map(|x| x.kind.to_string()).collect()),
            ),
            ("calls", Col::U(q.iter().map(|x| x.count).collect())),
            ("total_ms", Col::F(q.iter().map(|x| x.total_ms).collect())),
            ("avg_ms", Col::F(q.iter().map(|x| x.avg_ms).collect())),
            ("min_ms", Col::F(q.iter().map(|x| x.min_ms).collect())),
            ("max_ms", Col::F(q.iter().map(|x| x.max_ms).collect())),
            (
                "slowest_example",
                Col::S(q.iter().map(|x| x.slowest_example.clone()).collect()),
            ),
        ],
    )?;
    let m = &r.per_minute;
    write(
        &dir.join("minutes.parquet"),
        vec![
            (
                "minute",
                Col::S(m.iter().map(|x| x.minute.clone()).collect()),
            ),
            ("queries", Col::U(m.iter().map(|x| x.queries).collect())),
            ("total_ms", Col::F(m.iter().map(|x| x.total_ms).collect())),
            ("errors", Col::U(m.iter().map(|x| x.errors).collect())),
            (
                "connections",
                Col::U(m.iter().map(|x| x.connections).collect()),
            ),
            (
                "temp_files",
                Col::U(m.iter().map(|x| x.temp_files).collect()),
            ),
            (
                "temp_bytes",
                Col::U(m.iter().map(|x| x.temp_bytes).collect()),
            ),
            (
                "checkpoints",
                Col::U(m.iter().map(|x| x.checkpoints).collect()),
            ),
            (
                "lock_waits",
                Col::U(m.iter().map(|x| x.lock_waits).collect()),
            ),
        ],
    )?;
    let e = &r.errors;
    write(
        &dir.join("errors.parquet"),
        vec![
            (
                "severity",
                Col::S(e.iter().map(|x| x.severity.clone()).collect()),
            ),
            (
                "message",
                Col::S(e.iter().map(|x| x.message.clone()).collect()),
            ),
            ("count", Col::U(e.iter().map(|x| x.count).collect())),
            (
                "first_seen",
                Col::S(e.iter().map(|x| x.first_seen.clone()).collect()),
            ),
            (
                "example_statement",
                Col::S(e.iter().map(|x| x.example_statement.clone()).collect()),
            ),
        ],
    )?;
    let s = &r.slowest;
    write(
        &dir.join("slowest.parquet"),
        vec![
            ("ms", Col::F(s.iter().map(|x| x.ms).collect())),
            (
                "timestamp",
                Col::S(s.iter().map(|x| x.timestamp.clone()).collect()),
            ),
            (
                "database",
                Col::S(s.iter().map(|x| x.database.clone()).collect()),
            ),
            ("user", Col::S(s.iter().map(|x| x.user.clone()).collect())),
            ("query", Col::S(s.iter().map(|x| x.query.clone()).collect())),
        ],
    )?;
    let t = &r.temp_file_queries;
    write(
        &dir.join("temp_files.parquet"),
        vec![
            ("query", Col::S(t.iter().map(|x| x.query.clone()).collect())),
            ("files", Col::U(t.iter().map(|x| x.files).collect())),
            ("bytes", Col::U(t.iter().map(|x| x.bytes).collect())),
            (
                "example",
                Col::S(t.iter().map(|x| x.example.clone()).collect()),
            ),
        ],
    )?;
    Ok(())
}
