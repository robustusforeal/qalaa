//! Audit export files: JSON lines, gzipped. The first line is a header that holds the
//! SHA-256 of the previous file, so the files form a chain. Removing or changing an
//! earlier file breaks every later link, and a gap in the row ids is visible too.

use std::io::{BufRead, BufReader, Write};

use flate2::Compression;
use flate2::read::GzDecoder;
use flate2::write::GzEncoder;
use serde::{Deserialize, Serialize};

use crate::digest::sha256_hex;

/// The "previous hash" of the first file.
pub const GENESIS: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Header {
    pub qalaa_audit_export: u32,
    pub first_id: i64,
    pub last_id: i64,
    pub rows: u64,
    pub prev_sha256: String,
    /// Unix seconds.
    pub created_at: i64,
}

#[derive(Debug, PartialEq, Eq, thiserror::Error)]
pub enum ChainError {
    #[error("no rows to export")]
    Empty,
    #[error("the file could not be written or read")]
    Io,
    #[error("the header is missing or invalid")]
    Header,
    #[error("the row count does not match the header")]
    Rows,
    #[error("file {0} does not link to the file before it")]
    Broken(usize),
    #[error("file {0} starts at an id that overlaps or skips back")]
    Order(usize),
}

pub struct ExportFile {
    pub gz: Vec<u8>,
    pub sha256: String,
    pub header: Header,
}

/// Builds one file. `rows` must be in id order and each must hold its `id`.
pub fn build(
    rows: &[(i64, serde_json::Value)],
    prev_sha256: &str,
    created_at: i64,
) -> Result<ExportFile, ChainError> {
    let (Some(first), Some(last)) = (rows.first(), rows.last()) else {
        return Err(ChainError::Empty);
    };
    let header = Header {
        qalaa_audit_export: 1,
        first_id: first.0,
        last_id: last.0,
        rows: rows.len() as u64,
        prev_sha256: prev_sha256.to_owned(),
        created_at,
    };
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    let mut put = |s: String| -> Result<(), ChainError> {
        enc.write_all(s.as_bytes()).map_err(|_| ChainError::Io)?;
        enc.write_all(b"\n").map_err(|_| ChainError::Io)
    };
    put(serde_json::to_string(&header).map_err(|_| ChainError::Io)?)?;
    for (_, row) in rows {
        put(serde_json::to_string(row).map_err(|_| ChainError::Io)?)?;
    }
    let gz = enc.finish().map_err(|_| ChainError::Io)?;
    Ok(ExportFile {
        sha256: sha256_hex(&gz),
        gz,
        header,
    })
}

/// Reads a file back: its header, and the number of row lines that follow.
pub fn read(gz: &[u8]) -> Result<(Header, u64), ChainError> {
    let mut lines = BufReader::new(GzDecoder::new(gz)).lines();
    let head = lines
        .next()
        .ok_or(ChainError::Header)?
        .map_err(|_| ChainError::Io)?;
    let header: Header = serde_json::from_str(&head).map_err(|_| ChainError::Header)?;
    if header.qalaa_audit_export != 1 {
        return Err(ChainError::Header);
    }
    let mut n = 0u64;
    for l in lines {
        l.map_err(|_| ChainError::Io)?;
        n += 1;
    }
    if n != header.rows {
        return Err(ChainError::Rows);
    }
    Ok((header, n))
}

/// Checks a run of consecutive files, oldest first. The first file may link to any
/// earlier hash: `start_prev` is what it must point at (`GENESIS` for a fresh chain).
pub fn verify_chain(files: &[&[u8]], start_prev: &str) -> Result<(), ChainError> {
    let mut prev_hash = start_prev.to_owned();
    let mut prev_last: Option<i64> = None;
    for (i, gz) in files.iter().enumerate() {
        let (h, _) = read(gz)?;
        if h.prev_sha256 != prev_hash {
            return Err(ChainError::Broken(i));
        }
        if prev_last.is_some_and(|l| h.first_id <= l) || h.first_id > h.last_id {
            return Err(ChainError::Order(i));
        }
        prev_hash = sha256_hex(gz);
        prev_last = Some(h.last_id);
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rows(a: i64, b: i64) -> Vec<(i64, serde_json::Value)> {
        (a..=b)
            .map(|id| (id, serde_json::json!({ "id": id, "action": "x" })))
            .collect()
    }

    #[test]
    fn a_file_carries_its_range_and_the_previous_hash() {
        let f = build(&rows(5, 9), GENESIS, 1000).unwrap();
        assert_eq!(f.header.first_id, 5);
        assert_eq!(f.header.last_id, 9);
        assert_eq!(f.header.prev_sha256, GENESIS);
        let (h, n) = read(&f.gz).unwrap();
        assert_eq!((h, n), (f.header.clone(), 5));
        assert_eq!(f.sha256, sha256_hex(&f.gz));
    }

    #[test]
    fn empty_input_is_refused() {
        assert_eq!(build(&[], GENESIS, 0).err(), Some(ChainError::Empty));
    }

    #[test]
    fn a_chain_of_files_verifies() {
        let a = build(&rows(1, 3), GENESIS, 1).unwrap();
        let b = build(&rows(4, 6), &a.sha256, 2).unwrap();
        let c = build(&rows(7, 7), &b.sha256, 3).unwrap();
        assert_eq!(verify_chain(&[&a.gz, &b.gz, &c.gz], GENESIS), Ok(()));
        // a later slice starts from the hash of the file before it
        assert_eq!(verify_chain(&[&b.gz, &c.gz], &a.sha256), Ok(()));
    }

    #[test]
    fn removing_or_swapping_a_file_breaks_the_chain() {
        let a = build(&rows(1, 3), GENESIS, 1).unwrap();
        let b = build(&rows(4, 6), &a.sha256, 2).unwrap();
        let c = build(&rows(7, 7), &b.sha256, 3).unwrap();
        assert_eq!(
            verify_chain(&[&a.gz, &c.gz], GENESIS),
            Err(ChainError::Broken(1))
        );
        assert_eq!(
            verify_chain(&[&b.gz, &a.gz], &a.sha256),
            Err(ChainError::Broken(1))
        );
    }

    #[test]
    fn a_changed_file_breaks_the_next_link() {
        let a = build(&rows(1, 3), GENESIS, 1).unwrap();
        let b = build(&rows(4, 6), &a.sha256, 2).unwrap();
        let tampered = build(&rows(1, 3), GENESIS, 99).unwrap();
        assert_eq!(
            verify_chain(&[&tampered.gz, &b.gz], GENESIS),
            Err(ChainError::Broken(1))
        );
    }

    #[test]
    fn overlapping_ranges_are_refused() {
        let a = build(&rows(1, 5), GENESIS, 1).unwrap();
        let b = build(&rows(5, 8), &a.sha256, 2).unwrap();
        assert_eq!(
            verify_chain(&[&a.gz, &b.gz], GENESIS),
            Err(ChainError::Order(1))
        );
    }

    #[test]
    fn a_truncated_file_is_detected() {
        let a = build(&rows(1, 3), GENESIS, 1).unwrap();
        assert!(read(&a.gz[..a.gz.len() / 2]).is_err());
    }
}
