//! Finding the files that could hold a word.
//!
//! A column's filter (`index`) answers for a column's whole value. Most of
//! what a log says is in no column: it is somewhere in the text of the
//! record. So beside every data file Helios keeps one more filter, of the
//! words in the record as it came, and `has_word(raw, 'mallory')` asks it
//! before the file is opened.
//!
//! A word is a run of letters and digits. A search is for a piece of text
//! that begins and ends where words do: `10.0.0.7`, `mallory`,
//! `sshd-session`, `failed password`. Such a piece is found in a record only
//! if each word in it is a whole word of the record, and each two of its
//! words joined by a single `.`, `-`, `_`, `:`, `@` or `/` are joined the
//! same way there. Those words and joined pairs are what the filter holds,
//! in lower case. The pairs are what makes an address findable: every file
//! has a `10` and a `7`, and few have `0.7` after `0.0` after `10.0`.
//!
//! The filter is a Puffin file (Iceberg's format for such things) with one
//! blob, a split-block bloom filter as Parquet defines it.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use arrow::array::{Array, AsArray, RecordBatch};
use arrow::datatypes::{DataType, TimeUnit, TimestampMicrosecondType};
use iceberg::puffin::{Blob, CompressionCodec, PuffinReader, PuffinWriter};
use iceberg::spec::DataFile;
use iceberg::table::Table;
use parquet::bloom_filter::Sbbf;

use crate::index::Skipped;
use crate::manifests::hour_of;
use crate::table::local_path;

/// The kind of blob a word filter is.
pub const BLOB: &str = "helios-word-filter-v1";
/// What a word filter's file name ends in.
pub const SUFFIX: &str = ".words.puffin";

/// One wrong "perhaps" in a hundred.
const FALSE_POSITIVES: f64 = 0.01;
/// A longer word than this is not kept, nor asked for.
const LONGEST: usize = 128;

fn is_word(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || byte >= 0x80
}

fn joins(byte: u8) -> bool {
    matches!(byte, b'.' | b'-' | b'_' | b':' | b'@' | b'/')
}

/// Gives `each` the words of `text` of two bytes or more and its joined
/// pairs, in lower case. `scratch` is space to build them in.
pub fn keys(text: &[u8], scratch: &mut Vec<u8>, mut each: impl FnMut(&[u8])) {
    // The word before, if it can be the first of a pair: where it is.
    let mut before: Option<(usize, usize)> = None;
    let mut at = 0;
    while at < text.len() {
        if !is_word(text[at]) {
            at += 1;
            continue;
        }
        let start = at;
        while at < text.len() && is_word(text[at]) {
            at += 1;
        }
        let kept = at - start <= LONGEST;
        if kept && at - start >= 2 {
            scratch.clear();
            scratch.extend(text[start..at].iter().map(u8::to_ascii_lowercase));
            each(scratch);
        }
        if let Some((from, to)) = before
            && kept
            && to + 1 == start
            && joins(text[to])
        {
            scratch.clear();
            scratch.extend(text[from..at].iter().map(u8::to_ascii_lowercase));
            each(scratch);
        }
        before = kept.then_some((start, at));
    }
}

/// Whether `text` holds `needle`, beginning and ending where words do:
/// where the needle begins with a letter or digit, what comes before it in
/// the text is not one, and likewise where it ends. Letters match in either
/// case. This is what `has_word` answers for one row.
pub fn has_word(text: &[u8], needle: &[u8]) -> bool {
    let n = needle.len();
    if n == 0 {
        return true;
    }
    if n > text.len() {
        return false;
    }
    let (first, last) = (needle[0], needle[n - 1]);
    (0..=text.len() - n).any(|i| {
        text[i].eq_ignore_ascii_case(&first)
            && text[i..i + n].eq_ignore_ascii_case(needle)
            && !(is_word(first) && i > 0 && is_word(text[i - 1]))
            && !(is_word(last) && i + n < text.len() && is_word(text[i + n]))
    })
}

/// The most distinct words and pairs a filter is given room for: 20 MB
/// while it is made. With more than this in one file the filter says
/// "perhaps" more often than one time in a hundred, and is never wrong the
/// other way.
const MOST: u64 = 16 << 20;

/// The words of some rows, to make a filter of.
pub struct Words {
    filter: Sbbf,
    scratch: Vec<u8>,
}

impl Words {
    /// For rows whose text comes to about `bytes`. A word or a pair takes
    /// two bytes of text at the least, so there are no more of them than
    /// half that; the filter is made with room for as many and cut down to
    /// what it was given when done.
    pub fn for_text_of(bytes: u64) -> Result<Self> {
        let room = (bytes / 2).clamp(1024, MOST);
        Ok(Self {
            filter: Sbbf::new_with_ndv_fpp(room, FALSE_POSITIVES)?,
            scratch: Vec::new(),
        })
    }

    pub fn add(&mut self, text: &[u8]) {
        let filter = &mut self.filter;
        keys(text, &mut self.scratch, |key| filter.insert(key));
    }

    /// The filter, as the bytes of a blob.
    pub fn filter(mut self) -> Result<Vec<u8>> {
        self.filter.fold_to_target_fpp(FALSE_POSITIVES);
        let mut bytes = Vec::new();
        self.filter.write(&mut bytes)?;
        Ok(bytes)
    }
}

/// A filter read back.
pub struct Filter(Sbbf);

impl Filter {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        Ok(Self(Sbbf::from_bytes(bytes)?))
    }

    /// False only if no row the filter was made of holds `needle`, in the
    /// sense of [`has_word`].
    pub fn could_hold(&self, needle: &[u8]) -> bool {
        let mut could = true;
        keys(needle, &mut Vec::new(), |key| could &= self.0.check(key));
        could
    }
}

/// The column of a table that holds each record as it came, which is the
/// one its word filters are made of.
pub fn column(table: &Table) -> Option<&'static str> {
    let schema = table.metadata().current_schema();
    ["raw", "raw_data"]
        .into_iter()
        .find(|name| schema.field_by_name(name).is_some())
}

/// Where the word filter of a data file is kept: under `index/` as the file
/// is under `data/`. None for a data file kept anywhere else.
pub fn beside(table: &Table, data_file: &str) -> Option<String> {
    let location = table.metadata().location().trim_end_matches('/');
    let rest = data_file.strip_prefix(location)?.strip_prefix("/data/")?;
    Some(format!("{location}/index/{rest}{SUFFIX}"))
}

/// The words of each hour of `batches`, as the filters to keep beside the
/// files they are about to be written to. Rows are divided as the table
/// divides them: by the hour of `time`.
pub fn by_hour(batches: &[RecordBatch], column: &str) -> Result<HashMap<Option<i32>, Vec<u8>>> {
    const HOUR: i64 = 3_600_000_000;
    let mut columns = Vec::new();
    for batch in batches {
        let time = batch.column_by_name("time").context("no column of time")?;
        if !matches!(
            time.data_type(),
            DataType::Timestamp(TimeUnit::Microsecond, _)
        ) {
            anyhow::bail!("time is held as {}", time.data_type());
        }
        let text = batch
            .column_by_name(column)
            .with_context(|| format!("no column {column}"))?
            .as_string_opt::<i32>()
            .with_context(|| format!("{column} is not text"))?;
        columns.push((time.as_primitive::<TimestampMicrosecondType>(), text));
    }
    let hour = |time: &arrow::array::TimestampMicrosecondArray, row: usize| {
        time.is_valid(row)
            .then(|| time.value(row).div_euclid(HOUR) as i32)
    };
    // How much text each hour has, so that each filter is given room in
    // proportion; then the text itself.
    let mut bytes: BTreeMap<Option<i32>, u64> = BTreeMap::new();
    for (time, text) in &columns {
        for row in (0..text.len()).filter(|row| text.is_valid(*row)) {
            *bytes.entry(hour(time, row)).or_default() += text.value(row).len() as u64;
        }
    }
    let mut words = BTreeMap::new();
    for (hour, bytes) in bytes {
        words.insert(hour, Words::for_text_of(bytes)?);
    }
    for (time, text) in &columns {
        for row in (0..text.len()).filter(|row| text.is_valid(*row)) {
            let words = words.get_mut(&hour(time, row)).expect("counted above");
            words.add(text.value(row).as_bytes());
        }
    }
    words
        .into_iter()
        .map(|(hour, words)| Ok((hour, words.filter()?)))
        .collect()
}

/// Writes the filter for each of `files` that has one, and returns where.
/// A file whose hour has no filter here holds no text, and gets none.
pub async fn write(
    table: &Table,
    files: &[DataFile],
    filters: &HashMap<Option<i32>, Vec<u8>>,
) -> Result<Vec<PathBuf>> {
    let mut written = Vec::new();
    for file in files {
        let (Some(filter), Some(path)) = (
            filters.get(&hour_of(file.partition())),
            beside(table, file.file_path()),
        ) else {
            continue;
        };
        let output = table.file_io().new_output(&path)?;
        let mut writer = PuffinWriter::new(&output, HashMap::new(), false).await?;
        let blob = Blob::builder()
            .r#type(BLOB.to_string())
            .fields(Vec::new())
            .snapshot_id(-1)
            .sequence_number(-1)
            .data(filter.clone())
            .properties(HashMap::from([(
                "data-file".to_string(),
                file.file_path().to_string(),
            )]))
            .build();
        writer.add(blob, CompressionCodec::None).await?;
        writer.close().await?;
        written.push(local_path(&path));
    }
    Ok(written)
}

/// The word filter kept beside a data file, if there is one that can be read.
pub async fn read(table: &Table, data_file: &str) -> Option<Filter> {
    let path = beside(table, data_file)?;
    let input = table.file_io().new_input(&path).ok()?;
    let reader = PuffinReader::new(input).await.ok()?;
    let metadata = reader.file_metadata().await.ok()?;
    let blob = metadata.blobs().iter().find(|b| b.blob_type() == BLOB)?;
    let blob = reader.blob(blob).await.ok()?;
    Filter::from_bytes(blob.data()).ok()
}

/// Whether the data file could hold a row with every one of `needles` in
/// its record. False only when its filter says so; a file with no filter,
/// or one that cannot be read, could hold anything.
pub async fn may_hold(
    table: &Table,
    data_file: &str,
    needles: &[String],
    counts: &Skipped,
) -> bool {
    counts.words_asked.fetch_add(1, Ordering::Relaxed);
    let could = match read(table, data_file).await {
        Some(filter) => needles.iter().all(|n| filter.could_hold(n.as_bytes())),
        None => true,
    };
    if !could {
        counts.words_skipped.fetch_add(1, Ordering::Relaxed);
    }
    could
}

#[cfg(test)]
mod tests {
    use super::*;

    fn keys_in(text: &str) -> Vec<String> {
        let mut found = Vec::new();
        keys(text.as_bytes(), &mut Vec::new(), |key| {
            found.push(String::from_utf8_lossy(key).into_owned())
        });
        found
    }

    #[test]
    fn the_words_of_a_line_and_the_pairs_a_single_mark_joins() {
        assert_eq!(
            keys_in("Failed password for Mallory from 10.0.0.7 port 4242"),
            [
                "failed", "password", "for", "mallory", "from", "10", "10.0", "0.0", "0.7", "port",
                "4242"
            ]
        );
        // One mark joins; two do not, nor does a mark that is not one of them.
        assert_eq!(
            keys_in("sshd-session[77]: a_b c--d e=f é.x"),
            ["sshd", "session", "sshd-session", "77", "a_b", "é", "é.x"]
        );
        assert_eq!(keys_in(""), Vec::<String>::new());
        assert_eq!(keys_in(" .-. "), Vec::<String>::new());
    }

    #[test]
    fn a_word_too_long_to_keep_is_in_no_pair_either() {
        let long = "x".repeat(LONGEST + 1);
        assert_eq!(keys_in(&format!("ab.{long}.cd ef")), ["ab", "cd", "ef"]);
        let longest = "x".repeat(LONGEST);
        assert_eq!(keys_in(&format!("ab.{longest}")).len(), 3);
    }

    #[test]
    fn a_needle_is_found_only_where_words_begin_and_end() {
        let line = b"Failed password for Mallory from 10.0.0.7 port 4242";
        // The beginning of an address is found, as the beginning of a
        // sentence is: what follows it is a mark, not more of a word.
        for found in [
            "mallory",
            "MALLORY",
            "10.0.0.7",
            "0.0.7",
            "10.0.0",
            "failed password",
            "for ",
            "",
        ] {
            assert!(has_word(line, found.as_bytes()), "{found}");
        }
        for missing in [
            "mallor",
            "allory",
            "0.0.0.7",
            "0.0.70",
            "424",
            "passwords",
            " mallory.",
        ] {
            assert!(!has_word(line, missing.as_bytes()), "{missing}");
        }
        // Marks at the needle's own ends ask nothing of what is beside them.
        assert!(has_word(b"a=b", b"="));
        assert!(has_word(b"x10.0.0.7", b".0.0.7"));
        assert!(!has_word(b"short", b"much longer"));
    }

    #[test]
    fn a_filter_is_as_large_as_what_it_was_given_not_as_the_room_it_had() {
        let size = |distinct: usize, room: u64| {
            let mut words = Words::for_text_of(room).unwrap();
            for n in 0..distinct {
                words.add(format!("word{n}").as_bytes());
            }
            words.filter().unwrap().len()
        };
        // About ten bits a word, whether it had room for a thousand times
        // as many or not.
        let (small, roomy) = (size(1000, 2048), size(1000, 64 << 20));
        assert!((1000..=4200).contains(&small), "{small} bytes");
        assert!(
            roomy <= 2 * small,
            "{roomy} bytes with room, {small} without"
        );
        // And what was put in is still found.
        let mut words = Words::for_text_of(64 << 20).unwrap();
        for n in 0..1000 {
            words.add(format!("word{n}").as_bytes());
        }
        let filter = Filter::from_bytes(&words.filter().unwrap()).unwrap();
        assert!((0..1000).all(|n| filter.could_hold(format!("word{n}").as_bytes())));
        let wrong = (0..1000)
            .filter(|n| filter.could_hold(format!("other{n}").as_bytes()))
            .count();
        assert!(
            wrong < 60,
            "{wrong} of 1000 words not there were said to be"
        );
    }

    /// A small generator of numbers, the same every run.
    struct Rng(u64);
    impl Rng {
        fn next(&mut self, below: usize) -> usize {
            self.0 = self
                .0
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            ((self.0 >> 33) as usize) % below
        }
    }

    #[test]
    fn whatever_a_row_holds_its_filter_says_it_could() {
        // Lines of made-up text, and needles cut from them at any two
        // places. Wherever the row holds the needle, the filter must not
        // say it cannot: that would lose a row. The other way round it may
        // be wrong, and is counted.
        const PIECES: &[&str] = &[
            "a", "ab", "Zed", "10", "0", "7", "x9", "é", ".", "-", "_", ":", "@", "/", " ", "=",
            "..", "[", "",
        ];
        let mut rng = Rng(7);
        let (mut held, mut ruled_out) = (0, 0);
        for _ in 0..4000 {
            let mut line = String::new();
            for _ in 0..rng.next(12) + 1 {
                line.push_str(PIECES[rng.next(PIECES.len())]);
            }
            let mut words = Words::for_text_of(line.len() as u64).unwrap();
            words.add(line.as_bytes());
            let filter = Filter::from_bytes(&words.filter().unwrap()).unwrap();
            let bytes = line.as_bytes();
            for _ in 0..8 {
                let from = rng.next(bytes.len() + 1);
                let to = from + rng.next(bytes.len() + 1 - from);
                let needle = &bytes[from..to];
                if has_word(bytes, needle) {
                    held += 1;
                    assert!(
                        filter.could_hold(needle),
                        "{line:?} holds {:?} and its filter says not",
                        String::from_utf8_lossy(needle)
                    );
                } else if !filter.could_hold(needle) {
                    ruled_out += 1;
                }
            }
        }
        assert!(
            held > 5000 && ruled_out > 100,
            "{held} held, {ruled_out} ruled out"
        );
    }
}
