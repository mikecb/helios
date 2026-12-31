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
//! blob: a split-block bloom filter. A block is eight words of 32 bits, and
//! a key sets one bit in each word of one block; XXH3 of the key says which
//! block (its upper half) and which bits (its lower half). There is a power
//! of two of blocks, so a search reads 32 bytes of the file for each key it
//! asks about and never the whole filter. The blob is the blocks and nothing
//! else, each word little-endian.

use std::collections::{BTreeMap, HashMap};
use std::path::PathBuf;
use std::sync::atomic::Ordering;

use anyhow::{Context, Result};
use arrow::array::{Array, AsArray, RecordBatch};
use arrow::datatypes::{DataType, TimeUnit, TimestampMicrosecondType};
use iceberg::puffin::{Blob, CompressionCodec, PuffinReader, PuffinWriter};
use iceberg::spec::DataFile;
use iceberg::table::Table;
use twox_hash::XxHash3_64;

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
    WORD[byte as usize]
}

/// Which bytes are part of a word: letters, digits, and every byte of a
/// character outside ASCII.
static WORD: [bool; 256] = {
    let mut word = [false; 256];
    let mut byte = 0;
    while byte < 256 {
        word[byte] = (byte as u8).is_ascii_alphanumeric() || byte >= 0x80;
        byte += 1;
    }
    word
};

fn joins(byte: u8) -> bool {
    matches!(byte, b'.' | b'-' | b'_' | b':' | b'@' | b'/')
}

/// Gives `each` the words of `text` of two bytes or more and its joined
/// pairs, in lower case. `scratch` is space to work in.
pub fn keys(text: &[u8], scratch: &mut Vec<u8>, mut each: impl FnMut(&[u8])) {
    // The whole text in lower case once, so that a key is a piece of it.
    scratch.clear();
    scratch.extend(text.iter().map(u8::to_ascii_lowercase));
    let text = &scratch[..];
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
            each(&text[start..at]);
        }
        if let Some((from, to)) = before
            && kept
            && to + 1 == start
            && joins(text[to])
        {
            each(&text[from..at]);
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
    let found_at = |i: usize| {
        text[i..i + n].eq_ignore_ascii_case(needle)
            && !(is_word(first) && i > 0 && is_word(text[i - 1]))
            && !(is_word(last) && i + n < text.len() && is_word(text[i + n]))
    };
    // Where the needle could begin: wherever its first byte is, in either
    // case.
    let begins = &text[..=text.len() - n];
    if first.is_ascii_alphabetic() {
        let (lower, upper) = (first.to_ascii_lowercase(), first.to_ascii_uppercase());
        memchr::memchr2_iter(lower, upper, begins).any(found_at)
    } else {
        memchr::memchr_iter(first, begins).any(found_at)
    }
}

/// A block of the filter.
type Block = [u32; 8];
/// The bytes of a block.
const BLOCK: usize = 32;
/// What the lower half of a key's hash is multiplied by to choose its bit in
/// each word of its block. The odd constants every split-block filter uses.
const SALT: Block = [
    0x47b6_137b,
    0x4497_4d91,
    0x8824_ad5b,
    0xa2b7_289d,
    0x7054_95c7,
    0x2df1_424b,
    0x9efc_4947,
    0x5c6b_fb31,
];

fn hash(key: &[u8]) -> u64 {
    XxHash3_64::oneshot(key)
}

/// Which of `blocks` a key is in. With half as many blocks it is in the
/// block of half the number, which is what lets a filter be folded.
fn block_of(hash: u64, blocks: usize) -> usize {
    (((hash >> 32) * blocks as u64) >> 32) as usize
}

/// The bits a key sets in its block.
fn bits_of(hash: u64) -> Block {
    let low = hash as u32;
    SALT.map(|salt| 1 << (low.wrapping_mul(salt) >> 27))
}

fn holds(block: &Block, bits: &Block) -> bool {
    block.iter().zip(bits).all(|(word, bit)| word & bit != 0)
}

/// How often a filter says "perhaps" of a key it was never given: for each
/// block, the chance that a bit chosen in each word is set.
fn false_positives(blocks: &[Block]) -> f64 {
    let sum: f64 = blocks
        .iter()
        .map(|block| {
            block
                .iter()
                .map(|word| f64::from(word.count_ones()) / 32.0)
                .product::<f64>()
        })
        .sum();
    sum / blocks.len() as f64
}

/// The same filter in half the room.
fn folded(blocks: &[Block]) -> Vec<Block> {
    blocks
        .as_chunks::<2>()
        .0
        .iter()
        .map(|[one, other]| std::array::from_fn(|word| one[word] | other[word]))
        .collect()
}

/// The hashes lately put in a filter, so that the words every record has
/// (`failed`, `password`, the names of a JSON record's fields) are not put
/// in again for every record. Two keys of one hash set the same bits, so
/// passing over a hash that is here leaves nothing out of the filter.
struct Seen(Box<[u64]>);

impl Seen {
    const SLOTS: usize = 1 << 14;
    /// What an empty place holds. A key that hashes to it is never passed
    /// over.
    const EMPTY: u64 = u64::MAX;

    fn new() -> Self {
        Self(vec![Self::EMPTY; Self::SLOTS].into_boxed_slice())
    }

    /// Whether the hash was the last one remembered in its place, and
    /// remembers it there if not.
    fn before(&mut self, hash: u64) -> bool {
        let slot = &mut self.0[hash as usize & (Self::SLOTS - 1)];
        if *slot == hash && hash != Self::EMPTY {
            return true;
        }
        *slot = hash;
        false
    }
}

/// The most distinct words and pairs a filter is given room for, which is
/// 64 MB while it is made. With more than this in one file the filter says
/// "perhaps" more often than one time in a hundred, and is never wrong the
/// other way.
const MOST: u64 = 32 << 20;
/// The bits of room for each word expected. Ten and a half would do.
const BITS_A_KEY: u64 = 12;
/// A distinct word or pair is expected for every so many bytes of text.
/// Lines of sshd have one in 50 and JSON with an id in every record one in
/// 48. Text with more than this gets a filter that says "perhaps" more
/// often, and is never wrong the other way.
const BYTES_A_KEY: u64 = 16;

/// The words of some rows, to make a filter of.
pub struct Words {
    blocks: Vec<Block>,
    seen: Seen,
    /// Hashes waiting to be put in. See [`put`].
    waiting: Vec<u64>,
    scratch: Vec<u8>,
}

/// How many hashes are put in a filter together.
const TOGETHER: usize = 64;

/// Puts the hashes waiting in the filter. A filter is larger than the
/// processor's cache and each key lands somewhere else in it, so a key put
/// in alone waits on memory. Put in together, their blocks are first all
/// asked for, which the processor does at once, and then all written.
fn put(blocks: &mut [Block], waiting: &mut Vec<u64>) {
    let count = blocks.len();
    let mut touched = 0;
    for hash in waiting.iter() {
        touched ^= blocks[block_of(*hash, count)][0];
    }
    std::hint::black_box(touched);
    for hash in waiting.drain(..) {
        let block = &mut blocks[block_of(hash, count)];
        for (word, bit) in block.iter_mut().zip(bits_of(hash)) {
            *word |= bit;
        }
    }
}

impl Words {
    /// For rows whose text comes to about `bytes`. The filter is made with
    /// room for the words of that much text and cut down to what it was
    /// given when done.
    pub fn for_text_of(bytes: u64) -> Self {
        let keys = (bytes / BYTES_A_KEY).clamp(1024, MOST);
        let blocks = (keys * BITS_A_KEY / (8 * BLOCK as u64)).next_power_of_two();
        Self {
            blocks: vec![[0; 8]; blocks as usize],
            seen: Seen::new(),
            waiting: Vec::with_capacity(TOGETHER),
            scratch: Vec::new(),
        }
    }

    pub fn add(&mut self, text: &[u8]) {
        let (blocks, seen, waiting) = (&mut self.blocks, &mut self.seen, &mut self.waiting);
        keys(text, &mut self.scratch, |key| {
            let hash = hash(key);
            if !seen.before(hash) {
                waiting.push(hash);
                if waiting.len() == TOGETHER {
                    put(blocks, waiting);
                }
            }
        });
    }

    /// The filter, as the bytes of a blob: folded for as long as it still
    /// says "perhaps" of no more than one key in a hundred it was not given.
    pub fn filter(mut self) -> Vec<u8> {
        put(&mut self.blocks, &mut self.waiting);
        let mut blocks = self.blocks;
        while blocks.len() > 1 {
            let smaller = folded(&blocks);
            if false_positives(&smaller) > FALSE_POSITIVES {
                break;
            }
            blocks = smaller;
        }
        blocks
            .iter()
            .flatten()
            .flat_map(|word| word.to_le_bytes())
            .collect()
    }
}

/// A filter read back.
pub struct Filter(Vec<Block>);

/// A block as it is in the file.
fn block(bytes: &[u8]) -> Block {
    std::array::from_fn(|word| {
        u32::from_le_bytes(
            bytes[4 * word..4 * word + 4]
                .try_into()
                .expect("four bytes"),
        )
    })
}

/// How many blocks a blob of so many bytes is, if it is a filter at all.
fn blocks_in(bytes: u64) -> Option<u64> {
    let blocks = bytes / BLOCK as u64;
    (bytes.is_multiple_of(BLOCK as u64) && blocks.is_power_of_two()).then_some(blocks)
}

impl Filter {
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        blocks_in(bytes.len() as u64).context("not a filter of words")?;
        let blocks = bytes.as_chunks::<BLOCK>().0;
        Ok(Self(blocks.iter().map(|bytes| block(bytes)).collect()))
    }

    /// False only if no row the filter was made of holds `needle`, in the
    /// sense of [`has_word`].
    pub fn could_hold(&self, needle: &[u8]) -> bool {
        hashes(&[needle])
            .into_iter()
            .all(|hash| holds(&self.0[block_of(hash, self.0.len())], &bits_of(hash)))
    }
}

/// What a filter is asked for a row to hold every one of `needles`: the
/// hash of each word and joined pair in them.
pub fn hashes<T: AsRef<[u8]>>(needles: &[T]) -> Vec<u64> {
    let mut found = Vec::new();
    for needle in needles {
        keys(needle.as_ref(), &mut Vec::new(), |key| {
            found.push(hash(key))
        });
    }
    found.sort_unstable();
    found.dedup();
    found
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
    let mut words: BTreeMap<_, _> = bytes
        .into_iter()
        .map(|(hour, bytes)| (hour, Words::for_text_of(bytes)))
        .collect();
    for (time, text) in &columns {
        for row in (0..text.len()).filter(|row| text.is_valid(*row)) {
            let words = words.get_mut(&hour(time, row)).expect("counted above");
            words.add(text.value(row).as_bytes());
        }
    }
    Ok(words
        .into_iter()
        .map(|(hour, words)| (hour, words.filter()))
        .collect())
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

/// Whether the data file could hold a row with every word that `hashes`
/// are of (see [`hashes`]) in its record. False only when its filter says
/// so; a file with no filter, or one that cannot be read, could hold
/// anything. Only the blocks asked about are read.
pub async fn may_hold(table: &Table, data_file: &str, hashes: &[u64], counts: &Skipped) -> bool {
    counts.words_asked.fetch_add(1, Ordering::Relaxed);
    let could = asked(table, data_file, hashes).await.unwrap_or(true);
    if !could {
        counts.words_skipped.fetch_add(1, Ordering::Relaxed);
    }
    could
}

/// What the file's filter says, or None if it has none that can be read.
async fn asked(table: &Table, data_file: &str, hashes: &[u64]) -> Option<bool> {
    let path = beside(table, data_file)?;
    let io = table.file_io();
    let reader = PuffinReader::new(io.new_input(&path).ok()?).await.ok()?;
    let metadata = reader.file_metadata().await.ok()?;
    let blob = metadata.blobs().iter().find(|b| b.blob_type() == BLOB)?;
    if blob.compression_codec() != CompressionCodec::None {
        return None;
    }
    let blocks = blocks_in(blob.length())?;
    let file = io.new_input(&path).ok()?.reader().await.ok()?;
    for hash in hashes {
        let at = blob.offset() + block_of(*hash, blocks as usize) as u64 * BLOCK as u64;
        let bytes = file.read(at..at + BLOCK as u64).await.ok()?;
        if bytes.len() != BLOCK {
            return None;
        }
        if !holds(&block(&bytes), &bits_of(*hash)) {
            return Some(false);
        }
    }
    Some(true)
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
    fn a_folded_filter_holds_what_it_held() {
        // Whatever number of blocks it is folded to, a key is found in the
        // block the smaller filter looks for it in.
        let mut blocks = vec![[0u32; 8]; 64];
        let keys: Vec<u64> = (0..200).map(|n| hash(format!("k{n}").as_bytes())).collect();
        for key in &keys {
            let block = &mut blocks[block_of(*key, 64)];
            for (word, bit) in block.iter_mut().zip(bits_of(*key)) {
                *word |= bit;
            }
        }
        while blocks.len() > 1 {
            blocks = folded(&blocks);
            for key in &keys {
                assert!(holds(&blocks[block_of(*key, blocks.len())], &bits_of(*key)));
            }
        }
        // A filter that is not a power of two of whole blocks is not one.
        assert!(Filter::from_bytes(&[0; 32]).is_ok());
        assert!(Filter::from_bytes(&[0; 64]).is_ok());
        for wrong in [0, 31, 33, 96] {
            assert!(
                Filter::from_bytes(&vec![0; wrong]).is_err(),
                "{wrong} bytes"
            );
        }
    }

    #[test]
    fn a_word_seen_before_is_passed_over_only_if_it_is_the_same_word() {
        let mut seen = Seen::new();
        let failed = hash(b"failed");
        assert!(!seen.before(failed));
        assert!(seen.before(failed));
        assert!(!seen.before(hash(b"failee")));
        // What an empty place holds is never taken for a hash seen before.
        assert!(!seen.before(Seen::EMPTY));
        assert!(!seen.before(Seen::EMPTY));
        // Many more words than there are places, each met twice over: one
        // is seen before only if it was in fact given before, and always
        // straight after it was given.
        let mut given = std::collections::HashSet::new();
        for round in 0..2 {
            for n in 0..(4 * Seen::SLOTS) {
                let word = hash(format!("w{n}").as_bytes());
                if seen.before(word) {
                    assert!(given.contains(&word), "w{n} in round {round}");
                }
                given.insert(word);
                assert!(seen.before(word));
            }
        }
    }

    #[test]
    fn a_filter_is_as_large_as_what_it_was_given_not_as_the_room_it_had() {
        let size = |distinct: usize, room: u64| {
            let mut words = Words::for_text_of(room);
            for n in 0..distinct {
                words.add(format!("word{n}").as_bytes());
            }
            words.filter().len()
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
        let mut words = Words::for_text_of(64 << 20);
        for n in 0..1000 {
            words.add(format!("word{n}").as_bytes());
        }
        let filter = Filter::from_bytes(&words.filter()).unwrap();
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
            let mut words = Words::for_text_of(line.len() as u64);
            words.add(line.as_bytes());
            let filter = Filter::from_bytes(&words.filter()).unwrap();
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
