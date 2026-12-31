//! A JSON Lines request body is split into records. Every record is a line of
//! the body, in order, and nothing but blank lines is left out.
#![no_main]

use bytes::Bytes;
use helios_ingest::http::split_lines;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let body = Bytes::copy_from_slice(data);
    let lines = split_lines(&body);

    // Worked out the slow and obvious way.
    let expected: Vec<&[u8]> = data
        .split(|b| *b == b'\n')
        .map(|line| line.strip_suffix(b"\r").unwrap_or(line))
        .filter(|line| !line.iter().all(u8::is_ascii_whitespace))
        .collect();
    assert_eq!(lines.len(), expected.len());
    for (line, want) in lines.iter().zip(&expected) {
        assert_eq!(&line[..], *want);
    }
});
