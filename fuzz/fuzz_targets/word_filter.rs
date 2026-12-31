//! The filter of words kept beside a data file is trusted to say a file
//! holds nothing a search wants: where it is wrong, rows are lost and
//! nothing says so. Whatever the text and whatever is searched for, a
//! filter made of text that holds the needle says it could.
#![no_main]

use arbitrary::Arbitrary;
use helios_store::words::{Filter, Words, has_word};
use libfuzzer_sys::fuzz_target;

#[derive(Arbitrary, Debug)]
struct Input {
    /// The records of a file.
    texts: Vec<Vec<u8>>,
    /// A needle cut from one of them: which, from where, and how long.
    cut: (u8, u16, u16),
    /// And one that is whatever it is.
    needle: Vec<u8>,
}

fuzz_target!(|input: Input| {
    let bytes: usize = input.texts.iter().map(Vec::len).sum();
    let mut words = Words::for_text_of(bytes as u64);
    for text in &input.texts {
        words.add(text);
    }
    let filter = Filter::from_bytes(&words.filter()).expect("a filter reads back");

    let mut needles = vec![&input.needle[..]];
    if !input.texts.is_empty() {
        let text = &input.texts[input.cut.0 as usize % input.texts.len()];
        let from = input.cut.1 as usize % (text.len() + 1);
        let to = from + input.cut.2 as usize % (text.len() + 1 - from);
        needles.push(&text[from..to]);
    }
    for needle in needles {
        if input.texts.iter().any(|text| has_word(text, needle)) {
            assert!(
                filter.could_hold(needle),
                "a record holds {:?} and the filter says none does",
                String::from_utf8_lossy(needle)
            );
        }
    }
});
