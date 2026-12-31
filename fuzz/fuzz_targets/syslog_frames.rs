//! A TCP syslog connection is a stream of bytes from anyone. Splitting it into
//! messages never panics, never holds more than the limit, always makes
//! progress, and does not depend on how the network cut the stream up.
#![no_main]

use std::pin::Pin;
use std::task::{Context, Poll};

use bytes::Bytes;
use helios_ingest::syslog::{MAX_MESSAGE, read_message};
use libfuzzer_sys::fuzz_target;
use tokio::io::{AsyncRead, BufReader, ReadBuf};

/// Hands out its bytes a few at a time, as a network does.
struct Trickle<'a> {
    data: &'a [u8],
    sizes: &'a [u8],
    turn: usize,
}

impl AsyncRead for Trickle<'_> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        let size = self
            .sizes
            .get(self.turn % self.sizes.len().max(1))
            .copied()
            .unwrap_or(0) as usize
            + 1;
        self.turn += 1;
        let n = size.min(self.data.len()).min(buf.remaining());
        let (now, later) = self.data.split_at(n);
        buf.put_slice(now);
        self.data = later;
        Poll::Ready(Ok(()))
    }
}

/// The messages in a stream, and whether it ended in an error.
async fn frames<R: AsyncRead + Unpin>(
    reader: R,
    capacity: usize,
    input_len: usize,
) -> (Vec<Bytes>, bool) {
    let mut reader = BufReader::with_capacity(capacity, reader);
    let mut messages = Vec::new();
    loop {
        match read_message(&mut reader).await {
            Ok(Some(message)) => {
                assert!(message.len() <= MAX_MESSAGE);
                messages.push(message);
                // Every message but an empty line uses up input, and an empty
                // line uses up its newline, so this cannot go round for ever.
                assert!(messages.len() <= input_len + 1, "no progress");
            }
            Ok(None) => return (messages, false),
            Err(_) => return (messages, true),
        }
    }
}

fuzz_target!(|input: (&[u8], &[u8])| {
    let (sizes, data) = input;
    let runtime = tokio::runtime::Builder::new_current_thread()
        .build()
        .unwrap();
    runtime.block_on(async {
        let (whole, whole_failed) = frames(data, 64 * 1024, data.len()).await;
        let total: usize = whole.iter().map(Bytes::len).sum();
        assert!(total <= data.len(), "more came out than went in");

        let trickle = Trickle {
            data,
            sizes,
            turn: 0,
        };
        let (pieces, pieces_failed) = frames(trickle, 16, data.len()).await;
        assert_eq!(whole, pieces, "framing depended on how the stream was cut");
        assert_eq!(whole_failed, pieces_failed);
    });
});
