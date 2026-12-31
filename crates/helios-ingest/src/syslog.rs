//! Syslog over UDP and TCP. TLS is not built yet.

use std::net::SocketAddr;
use std::time::Duration;

use bytes::Bytes;
use helios_types::{Format, Record, now_micros};
use tokio::io::{AsyncBufReadExt, AsyncReadExt, BufReader};
use tokio::net::{TcpListener, TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};

use crate::pipeline::{Ingest, SubmitError};

/// The longest message taken over TCP. A sender that exceeds it is cut off,
/// since otherwise one connection could have Helios hold any amount.
pub const MAX_MESSAGE: usize = 256 * 1024;
/// Messages gathered before they are handed in together.
const BATCH: usize = 512;
const BATCH_WAIT: Duration = Duration::from_millis(20);

fn record(dataset: &str, peer: SocketAddr, body: Bytes) -> Record {
    Record {
        dataset: dataset.to_string(),
        source: peer.ip().to_string(),
        received_at: now_micros(),
        format: Format::Syslog,
        body,
    }
}

/// Receives one message per datagram until `stop` changes.
///
/// UDP has no way to tell a sender to wait, so when Helios is too busy to take
/// a batch it is dropped, and counted against its sources.
pub async fn serve_udp(
    socket: UdpSocket,
    dataset: String,
    ingest: Ingest,
    mut stop: watch::Receiver<bool>,
) {
    let mut buf = vec![0u8; 65_536];
    let mut batch: Vec<Record> = Vec::new();
    let mut tick = tokio::time::interval(BATCH_WAIT);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Delay);
    loop {
        tokio::select! {
            received = socket.recv_from(&mut buf) => {
                let Ok((len, peer)) = received else { continue };
                if len > 0 {
                    batch.push(record(&dataset, peer, Bytes::copy_from_slice(&buf[..len])));
                }
                if batch.len() < BATCH {
                    continue;
                }
            }
            _ = tick.tick() => {}
            _ = stop.changed() => break,
        }
        if !batch.is_empty() {
            hand_in_or_drop(&ingest, std::mem::take(&mut batch));
        }
    }
    if !batch.is_empty() {
        let _ = ingest.submit(batch).await;
    }
}

/// Hands a batch in without making the socket wait for the disk.
fn hand_in_or_drop(ingest: &Ingest, batch: Vec<Record>) {
    let ingest = ingest.clone();
    tokio::spawn(async move {
        let sources: Vec<String> = batch.iter().map(|r| r.source.clone()).collect();
        if let Err(e) = ingest.submit(batch).await
            && e != SubmitError::Closed
        {
            for source in &sources {
                ingest.stats().refused(source, 1);
            }
        }
    });
}

/// Accepts connections until `stop` changes. Each connection is read until it
/// closes.
pub async fn serve_tcp(
    listener: TcpListener,
    dataset: String,
    ingest: Ingest,
    mut stop: watch::Receiver<bool>,
) {
    loop {
        tokio::select! {
            accepted = listener.accept() => {
                let Ok((stream, peer)) = accepted else { continue };
                let (dataset, ingest, stop) = (dataset.clone(), ingest.clone(), stop.clone());
                tokio::spawn(async move {
                    if let Err(e) = connection(stream, peer, &dataset, &ingest, stop).await {
                        tracing::debug!(%peer, error = %e, "syslog connection ended");
                    }
                });
            }
            _ = stop.changed() => break,
        }
    }
}

async fn connection(
    stream: TcpStream,
    peer: SocketAddr,
    dataset: &str,
    ingest: &Ingest,
    mut stop: watch::Receiver<bool>,
) -> std::io::Result<()> {
    // Reading a message is not safe to abandon half way, so it runs on its own
    // and passes whole messages to the part that batches and may time out.
    let (tx, mut rx) = mpsc::channel::<Bytes>(BATCH);
    let mut reader = BufReader::with_capacity(64 * 1024, stream);
    let read = async move {
        while let Some(body) = read_message(&mut reader).await? {
            if tx.send(body).await.is_err() {
                break;
            }
        }
        Ok::<(), std::io::Error>(())
    };
    let hand_in_batches = async {
        loop {
            let first = tokio::select! {
                m = rx.recv() => m,
                _ = stop.changed() => None,
            };
            let Some(first) = first else { break };
            let mut batch = vec![first];
            while batch.len() < BATCH {
                match tokio::time::timeout(BATCH_WAIT, rx.recv()).await {
                    Ok(Some(body)) => batch.push(body),
                    Ok(None) | Err(_) => break,
                }
            }
            let records = batch
                .into_iter()
                .filter(|body| !body.is_empty())
                .map(|body| record(dataset, peer, body))
                .collect();
            if !hand_in(ingest, records).await {
                break;
            }
        }
    };
    tokio::pin!(read, hand_in_batches);
    tokio::select! {
        // Shutting down: stop reading. What was not yet handed in is lost to
        // Helios but was never acknowledged, and TCP syslog has no way to say so.
        _ = &mut hand_in_batches => Ok(()),
        // The stream ended or broke its framing: hand in what was read first.
        result = &mut read => {
            hand_in_batches.await;
            result
        }
    }
}

/// Hands a batch in, waiting out a busy spell or a failing disk. A TCP sender
/// can wait, so nothing is dropped: Helios stops reading from it meanwhile.
/// Returns false if Helios is shutting down.
async fn hand_in(ingest: &Ingest, batch: Vec<Record>) -> bool {
    if batch.is_empty() {
        return true;
    }
    loop {
        match ingest.submit(batch.clone()).await {
            Ok(()) => return true,
            Err(SubmitError::Closed) => return false,
            Err(SubmitError::Busy | SubmitError::Failed(_)) => {
                tokio::time::sleep(Duration::from_millis(100)).await;
            }
        }
    }
}

/// Reads one message. RFC 6587 allows two framings on one port: a length in
/// decimal, a space, then that many bytes; or messages ended by a newline. A
/// message starts with `<`, so a leading digit means a length. `None` at the
/// end of the stream.
pub async fn read_message<R>(reader: &mut BufReader<R>) -> std::io::Result<Option<Bytes>>
where
    R: tokio::io::AsyncRead + Unpin,
{
    let first = match reader.fill_buf().await?.first() {
        Some(b) => *b,
        None => return Ok(None),
    };
    if first.is_ascii_digit() {
        let mut len = 0usize;
        loop {
            let b = reader.read_u8().await?;
            match b {
                b'0'..=b'9' => len = len * 10 + (b - b'0') as usize,
                b' ' => break,
                _ => return Err(invalid("a length was not followed by a space")),
            }
            if len > MAX_MESSAGE {
                return Err(invalid("message too long"));
            }
        }
        let mut body = vec![0u8; len];
        reader.read_exact(&mut body).await?;
        return Ok(Some(Bytes::from(body)));
    }

    let mut line = Vec::new();
    let read = (&mut *reader)
        .take(MAX_MESSAGE as u64 + 1)
        .read_until(b'\n', &mut line)
        .await?;
    if read == 0 {
        return Ok(None);
    }
    if line.len() > MAX_MESSAGE {
        return Err(invalid("message too long"));
    }
    while matches!(line.last(), Some(b'\n' | b'\r')) {
        line.pop();
    }
    Ok(Some(Bytes::from(line)))
}

fn invalid(why: &'static str) -> std::io::Error {
    std::io::Error::new(std::io::ErrorKind::InvalidData, why)
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn all(input: &[u8]) -> Vec<String> {
        let mut reader = BufReader::new(input);
        let mut out = Vec::new();
        while let Some(m) = read_message(&mut reader).await.unwrap() {
            out.push(String::from_utf8_lossy(&m).into_owned());
        }
        out
    }

    #[tokio::test]
    async fn newline_framing() {
        assert_eq!(
            all(b"<13>one\n<13>two\r\n\n<13>three").await,
            ["<13>one", "<13>two", "", "<13>three"]
        );
    }

    #[tokio::test]
    async fn octet_counting_and_both_on_one_stream() {
        assert_eq!(
            all(b"7 <13>one11 <13>two\nx y<13>three\n").await,
            ["<13>one", "<13>two\nx y", "<13>three"]
        );
    }

    #[tokio::test]
    async fn too_long_is_an_error_not_an_allocation() {
        let mut reader = BufReader::new(&b"99999999999 x"[..]);
        assert!(read_message(&mut reader).await.is_err());
        let long = vec![b'<'; MAX_MESSAGE + 10];
        let mut reader = BufReader::new(&long[..]);
        assert!(read_message(&mut reader).await.is_err());
        let mut reader = BufReader::new(&b"12x"[..]);
        assert!(read_message(&mut reader).await.is_err());
    }
}
