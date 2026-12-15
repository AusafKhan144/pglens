//! Saved state: the full mergeable `Stats` of a run, zstd-compressed JSON
//! behind a magic line. State files can be passed back as inputs, so
//! `pglens mon.pglens tue.pglens -o week.html` merges two runs.

use crate::stats::Stats;
use anyhow::{Context, Result, bail};
use std::io::{Read, Write};

pub const MAGIC: &[u8] = b"PGLENS-STATE 1\n";

pub fn save(path: &str, stats: &Stats) -> Result<()> {
    let tmp = format!("{path}.tmp");
    {
        let mut f = std::fs::File::create(&tmp).with_context(|| format!("cannot write {tmp}"))?;
        f.write_all(MAGIC)?;
        let mut z = zstd::stream::write::Encoder::new(f, 3)?;
        serde_json::to_writer(&mut z, stats)?;
        z.finish()?;
    }
    std::fs::rename(&tmp, path)?;
    Ok(())
}

pub fn load(path: &str) -> Result<Stats> {
    let mut f = std::fs::File::open(path).with_context(|| format!("cannot open {path}"))?;
    let mut head = vec![0u8; MAGIC.len()];
    f.read_exact(&mut head)?;
    if head != MAGIC {
        bail!("{path} is not a pglens state file (or was written by another version)");
    }
    let z = zstd::stream::read::Decoder::new(f)?;
    serde_json::from_reader(z).with_context(|| format!("cannot read state {path}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::prefix::Meta;
    use crate::stats::Analyzer;

    #[test]
    fn roundtrip_and_merge() {
        let mut a = Analyzer::new(5);
        let m = Meta {
            ts: b"2026-12-15 04:59:29.604 PKT",
            pid: b"1",
            ..Default::default()
        };
        a.record(&m, b"LOG", b"duration: 1.500 ms  statement: SELECT 1", None);
        a.record(&m, b"ERROR", b"division by zero", None);
        let s = a.finish().remove(&0).unwrap();
        let dir = std::env::temp_dir().join(format!("pglens-state-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let p = dir.join("a.pglens").to_string_lossy().into_owned();
        save(&p, &s).unwrap();
        let mut back = load(&p).unwrap();
        assert_eq!(back.queries.count, 1);
        assert_eq!(back.groups.len(), 1);
        back.merge(load(&p).unwrap());
        assert_eq!(back.queries.count, 2);
        assert_eq!(back.groups.values().next().unwrap().count, 2);
        assert_eq!(back.errors_total, 2);
        std::fs::remove_dir_all(dir).ok();
    }
}
