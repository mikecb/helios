//! The write-ahead log (DESIGN 5.1).
//!
//! A record is acknowledged to its sender only once the segment holding it is
//! durable here. A segment is one immutable file, written whole: a temporary
//! file is written and synced, renamed into place, and the directory synced.
//! There is no appending, so the same code can later write segments to object
//! storage, where appending does not exist.
//!
//! Segments are numbered in the order they were written. The store records the
//! number of the last segment whose records it has committed, and segments up
//! to that number are then removed.
//!
//! The functions here block. Call them from a blocking thread.

use std::fs::{self, File};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use bytes::Bytes;
use helios_types::{Format, Record};

const MAGIC: &[u8; 5] = b"HWAL\x01";
const SUFFIX: &str = ".seg";
const TMP_SUFFIX: &str = ".seg.tmp";

#[derive(Debug, thiserror::Error)]
pub enum WalError {
    #[error("wal i/o: {0}")]
    Io(#[from] io::Error),
    #[error("wal segment {seq} is damaged: {reason}")]
    Damaged { seq: u64, reason: &'static str },
}

#[derive(Debug, Clone)]
pub struct Wal {
    dir: PathBuf,
}

impl Wal {
    /// Opens the log in `dir`, creating it if need be. Half-written temporary
    /// files from a crash are removed: nothing in them was acknowledged.
    pub fn open(dir: impl Into<PathBuf>) -> Result<Self, WalError> {
        let dir = dir.into();
        fs::create_dir_all(&dir)?;
        for entry in fs::read_dir(&dir)? {
            let path = entry?.path();
            if path
                .file_name()
                .and_then(|n| n.to_str())
                .is_some_and(|n| n.ends_with(TMP_SUFFIX))
            {
                fs::remove_file(&path)?;
            }
        }
        Ok(Self { dir })
    }

    fn path(&self, seq: u64) -> PathBuf {
        self.dir.join(format!("{seq:020}{SUFFIX}"))
    }

    /// The segments present, lowest first.
    pub fn segments(&self) -> Result<Vec<u64>, WalError> {
        let mut seqs = Vec::new();
        for entry in fs::read_dir(&self.dir)? {
            let name = entry?.file_name();
            let Some(name) = name.to_str() else { continue };
            if let Some(stem) = name.strip_suffix(SUFFIX)
                && let Ok(seq) = stem.parse::<u64>()
            {
                seqs.push(seq);
            }
        }
        seqs.sort_unstable();
        Ok(seqs)
    }

    /// Writes one segment and returns its size in bytes. When this returns, the
    /// records survive a crash.
    pub fn write(&self, seq: u64, records: &[Record]) -> Result<u64, WalError> {
        let buf = encode(records);
        let tmp = self.dir.join(format!("{seq:020}{TMP_SUFFIX}"));
        let mut file = File::create(&tmp)?;
        file.write_all(&buf)?;
        file.sync_all()?;
        drop(file);
        fs::rename(&tmp, self.path(seq))?;
        sync_dir(&self.dir)?;
        Ok(buf.len() as u64)
    }

    pub fn read(&self, seq: u64) -> Result<Vec<Record>, WalError> {
        let buf = fs::read(self.path(seq))?;
        decode(&buf).map_err(|reason| WalError::Damaged { seq, reason })
    }

    /// Sets a segment that cannot be read aside, so that the rest of the log can
    /// be replayed. The file is kept, renamed, for whoever looks into it.
    pub fn quarantine(&self, seq: u64) -> Result<PathBuf, WalError> {
        let to = self.dir.join(format!("{seq:020}{SUFFIX}.damaged"));
        fs::rename(self.path(seq), &to)?;
        sync_dir(&self.dir)?;
        Ok(to)
    }

    /// Removes every segment numbered `seq` or lower. Returns how many.
    pub fn remove_through(&self, seq: u64) -> Result<usize, WalError> {
        let mut removed = 0;
        for s in self.segments()? {
            if s > seq {
                break;
            }
            fs::remove_file(self.path(s))?;
            removed += 1;
        }
        if removed > 0 {
            sync_dir(&self.dir)?;
        }
        Ok(removed)
    }
}

fn sync_dir(dir: &Path) -> io::Result<()> {
    File::open(dir)?.sync_all()
}

fn put_bytes(buf: &mut Vec<u8>, b: &[u8]) {
    buf.extend_from_slice(&(b.len() as u32).to_le_bytes());
    buf.extend_from_slice(b);
}

/// The bytes of one segment holding `records`: a header, the records, and a
/// checksum over all of it.
pub fn encode(records: &[Record]) -> Vec<u8> {
    let size: usize = records.iter().map(|r| r.size() + 8).sum();
    let mut buf = Vec::with_capacity(size + 16);
    buf.extend_from_slice(MAGIC);
    buf.extend_from_slice(&(records.len() as u32).to_le_bytes());
    for r in records {
        put_bytes(&mut buf, r.dataset.as_bytes());
        put_bytes(&mut buf, r.source.as_bytes());
        buf.extend_from_slice(&r.received_at.to_le_bytes());
        buf.push(r.format.as_u8());
        put_bytes(&mut buf, &r.body);
    }
    let crc = crc32fast::hash(&buf);
    buf.extend_from_slice(&crc.to_le_bytes());
    buf
}

struct Reader<'a> {
    buf: &'a [u8],
    at: usize,
}

impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8], &'static str> {
        let end = self.at.checked_add(n).ok_or("length overflows")?;
        let out = self.buf.get(self.at..end).ok_or("cut short")?;
        self.at = end;
        Ok(out)
    }

    fn u32(&mut self) -> Result<u32, &'static str> {
        Ok(u32::from_le_bytes(self.take(4)?.try_into().unwrap()))
    }

    fn bytes(&mut self) -> Result<&'a [u8], &'static str> {
        let n = self.u32()? as usize;
        self.take(n)
    }

    fn string(&mut self) -> Result<String, &'static str> {
        String::from_utf8(self.bytes()?.to_vec()).map_err(|_| "name is not utf-8")
    }
}

/// Reads a segment's bytes back. Anything [`encode`] did not write is refused
/// with the reason, so a damaged segment is never read as a shorter one.
pub fn decode(buf: &[u8]) -> Result<Vec<Record>, &'static str> {
    if buf.len() < MAGIC.len() + 8 {
        return Err("too short");
    }
    let (body, crc) = buf.split_at(buf.len() - 4);
    if crc32fast::hash(body) != u32::from_le_bytes(crc.try_into().unwrap()) {
        return Err("checksum does not match");
    }
    let mut r = Reader { buf: body, at: 0 };
    if r.take(MAGIC.len())? != MAGIC {
        return Err("not a wal segment");
    }
    let count = r.u32()? as usize;
    // Each record is at least 21 bytes, so a count the body cannot hold is refused
    // before anything is allocated for it.
    if count > body.len() / 21 + 1 {
        return Err("count exceeds size");
    }
    let mut records = Vec::with_capacity(count);
    for _ in 0..count {
        let dataset = r.string()?;
        let source = r.string()?;
        let received_at = i64::from_le_bytes(r.take(8)?.try_into().unwrap());
        let format = Format::from_u8(r.take(1)?[0]).ok_or("unknown format")?;
        let body = Bytes::copy_from_slice(r.bytes()?);
        records.push(Record {
            dataset,
            source,
            received_at,
            format,
            body,
        });
    }
    if r.at != body.len() {
        return Err("bytes after the last record");
    }
    Ok(records)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rec(n: u32) -> Record {
        Record {
            dataset: "test".into(),
            source: format!("src-{n}"),
            received_at: 1_700_000_000_000_000 + n as i64,
            format: Format::Json,
            body: Bytes::from(format!("{{\"n\":{n}}}")),
        }
    }

    #[test]
    fn round_trip_and_order() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path()).unwrap();
        let a: Vec<_> = (0..3).map(rec).collect();
        let b: Vec<_> = (3..5).map(rec).collect();
        wal.write(2, &b).unwrap();
        wal.write(1, &a).unwrap();
        assert_eq!(wal.segments().unwrap(), vec![1, 2]);
        assert_eq!(wal.read(1).unwrap(), a);
        assert_eq!(wal.read(2).unwrap(), b);
    }

    #[test]
    fn empty_body_and_binary_body() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path()).unwrap();
        let mut r = rec(0);
        r.body = Bytes::from_static(&[0xff, 0x00, 0xfe]);
        let mut e = rec(1);
        e.body = Bytes::new();
        e.format = Format::Syslog;
        wal.write(1, &[r.clone(), e.clone()]).unwrap();
        assert_eq!(wal.read(1).unwrap(), vec![r, e]);
    }

    #[test]
    fn remove_through_keeps_later() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path()).unwrap();
        for seq in 1..=4 {
            wal.write(seq, &[rec(seq as u32)]).unwrap();
        }
        assert_eq!(wal.remove_through(2).unwrap(), 2);
        assert_eq!(wal.segments().unwrap(), vec![3, 4]);
        assert_eq!(wal.remove_through(2).unwrap(), 0);
    }

    #[test]
    fn damage_is_reported_not_skipped() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path()).unwrap();
        wal.write(1, &[rec(0), rec(1)]).unwrap();
        let path = wal.path(1);
        let mut bytes = fs::read(&path).unwrap();

        let mid = bytes.len() / 2;
        bytes[mid] ^= 0x01;
        fs::write(&path, &bytes).unwrap();
        assert!(matches!(wal.read(1), Err(WalError::Damaged { seq: 1, .. })));

        bytes.truncate(mid);
        fs::write(&path, &bytes).unwrap();
        assert!(matches!(wal.read(1), Err(WalError::Damaged { .. })));

        fs::write(&path, b"").unwrap();
        assert!(matches!(wal.read(1), Err(WalError::Damaged { .. })));
    }

    #[test]
    fn a_quarantined_segment_is_kept_but_no_longer_listed() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path()).unwrap();
        wal.write(1, &[rec(0)]).unwrap();
        wal.write(2, &[rec(1)]).unwrap();
        let moved = wal.quarantine(1).unwrap();
        assert!(moved.exists());
        let wal = Wal::open(dir.path()).unwrap();
        assert_eq!(wal.segments().unwrap(), vec![2]);
        assert!(moved.exists());
    }

    #[test]
    fn open_clears_half_written_files() {
        let dir = tempfile::tempdir().unwrap();
        let wal = Wal::open(dir.path()).unwrap();
        wal.write(7, &[rec(0)]).unwrap();
        fs::write(
            dir.path().join(format!("{:020}{TMP_SUFFIX}", 8)),
            b"partial",
        )
        .unwrap();
        let wal = Wal::open(dir.path()).unwrap();
        assert_eq!(wal.segments().unwrap(), vec![7]);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
    }
}
