//! A log segment is read back from disk after a crash, when it may hold
//! anything. Whatever it holds, reading it either fails cleanly or returns
//! exactly the records whose encoding it is.
#![no_main]

use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    // As found: almost always refused at the checksum.
    check(data);
    // With a checksum that matches, so that the fuzzer reaches the decoder
    // behind it. Damage that happens to keep the checksum looks like this.
    let mut sealed = data.to_vec();
    sealed.extend_from_slice(&crc32fast::hash(data).to_le_bytes());
    check(&sealed);
});

fn check(segment: &[u8]) {
    if let Ok(records) = helios_wal::decode(segment) {
        // Nothing is read that was not written: no second encoding of the same
        // records, no bytes ignored.
        assert_eq!(helios_wal::encode(&records), segment);
    }
}
