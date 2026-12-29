use std::time::Duration;

use bytes::Bytes;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConfig, RootCertStore, SupportedProtocolVersion};
use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};
use tokio::time::{Instant, sleep, timeout};
use tokio_rustls::{TlsConnector, client};

use super::*;
use crate::wire::{write_all, write_all_vectored};

const STALL: Duration = Duration::from_secs(15);
const BOTH: [&SupportedProtocolVersion; 2] = [&TLS12, &TLS13];

fn configs(version: &'static SupportedProtocolVersion) -> (Arc<ServerConfig>, Arc<ClientConfig>) {
    let made = rcgen::generate_simple_self_signed(["localhost".to_owned()]).unwrap();
    let cert = made.cert.der().clone();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
    let provider = crate::tls::crypto_provider();
    let server = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let client = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    (Arc::new(server), Arc::new(client))
}

/// Our end and another implementation's, connected through a pipe that holds `room` bytes.
async fn pair(
    version: &'static SupportedProtocolVersion,
    room: usize,
) -> (TlsStream<DuplexStream>, client::TlsStream<DuplexStream>) {
    let (server, client) = configs(version);
    let (a, b) = tokio::io::duplex(room);
    let turns = Semaphore::new(1);
    let connector = TlsConnector::from(client);
    let name = ServerName::try_from("localhost").unwrap();
    let connected = std::cell::Cell::new(false);
    let accept = async {
        let mut ours = TlsStream::accept(a, server, &turns).await.unwrap();
        // As the server does, which goes on to read the request: that sends what is left of the
        // handshake.
        std::future::poll_fn(|cx| {
            if connected.get() {
                return Poll::Ready(());
            }
            let _ = ours.poll_send(cx);
            cx.waker().wake_by_ref();
            Poll::Pending
        })
        .await;
        ours
    };
    let connect = async {
        let theirs = connector.connect(name, b).await.unwrap();
        connected.set(true);
        theirs
    };
    let both = tokio::join!(accept, connect);
    assert_eq!(turns.available_permits(), 1);
    both
}

fn noise(len: usize) -> Vec<u8> {
    let mut x = 1u32;
    let next = || {
        x = x.wrapping_mul(1_664_525).wrapping_add(1_013_904_223);
        (x >> 24) as u8
    };
    std::iter::repeat_with(next).take(len).collect()
}

#[tokio::test]
async fn every_byte_arrives_in_order_through_any_pipe() {
    let data = noise(100_000);
    for version in BOTH {
        for room in [1, 37, 5_000, 1 << 20] {
            let (mut ours, mut theirs) = pair(version, room).await;
            // Below, at and above the size of a record, with empty ones in between.
            let mut bufs = Vec::new();
            let mut rest = Bytes::from(data.clone());
            for size in [0, 1, 1_672, 16_383, 16_384, 16_385, 40_000, 0]
                .iter()
                .cycle()
            {
                if rest.is_empty() {
                    break;
                }
                bufs.push(rest.split_to(rest.len().min(*size)));
            }
            let write = async {
                let mut sent = 0;
                write_all_vectored(&mut ours, &mut bufs, STALL, &mut sent)
                    .await
                    .unwrap();
                assert_eq!(sent, 100_000);
                write_all(&mut ours, &data, STALL).await.unwrap();
                ours.shutdown().await.unwrap();
            };
            let mut got = Vec::new();
            // Fails if the end comes without a proper close.
            let read = async { theirs.read_to_end(&mut got).await.unwrap() };
            tokio::join!(write, read);
            assert_eq!(got.len(), 200_000);
            assert!(got[..100_000] == data && got[100_000..] == data, "{room}");
        }
    }
}

#[tokio::test]
async fn reads_what_a_client_sends_and_its_end() {
    let data = noise(100_000);
    for version in BOTH {
        for (room, clean) in [(37, true), (5_000, false), (1 << 20, true)] {
            let (mut ours, mut theirs) = pair(version, room).await;
            let send = async {
                theirs.write_all(&data).await.unwrap();
                theirs.flush().await.unwrap();
                if clean {
                    theirs.shutdown().await.unwrap();
                } else {
                    // Just gone, as ffmpeg does.
                    drop(theirs);
                }
            };
            let mut got = Vec::new();
            let read = async {
                let mut buf = [0; 777];
                loop {
                    match ours.read(&mut buf).await.unwrap() {
                        0 => break,
                        n => got.extend_from_slice(&buf[..n]),
                    }
                }
                assert_eq!(ours.read(&mut buf).await.unwrap(), 0, "still the end");
            };
            tokio::join!(send, read);
            assert!(got == data);
        }
    }
}

/// A finished write has left our side: nothing waits for the next one.
#[tokio::test]
async fn a_small_write_arrives_without_another_one() {
    for version in BOTH {
        // The pipe is smaller than the record, so the write can't finish at once.
        let (mut ours, mut theirs) = pair(version, 10).await;
        let data = noise(3_000);
        let mut got = vec![0; 3_000];
        let (written, read) = tokio::join!(
            write_all(&mut ours, &data, STALL),
            timeout(Duration::from_secs(5), theirs.read_exact(&mut got))
        );
        written.unwrap();
        read.unwrap().unwrap();
        assert!(got == data);
        assert!(!ours.conn.wants_write());
    }
}

#[tokio::test(start_paused = true)]
async fn a_reader_that_stops_is_cut_in_the_usual_time() {
    let (mut ours, _theirs) = pair(&TLS13, 5_000).await;
    let start = Instant::now();
    let e = write_all(&mut ours, &noise(3_000), STALL).await;
    e.unwrap(); // fits into the pipe
    let e = write_all(&mut ours, &noise(3_000), STALL)
        .await
        .unwrap_err();
    assert_eq!(e.kind(), io::ErrorKind::TimedOut);
    assert_eq!(start.elapsed(), STALL);
}

/// One record takes this reader 160 s, with a limit of 15 s: fine, since it goes on reading.
#[tokio::test(start_paused = true)]
async fn a_slow_but_steady_reader_is_not_cut() {
    let (mut ours, theirs) = pair(&TLS13, 100).await;
    let (mut raw, _state) = theirs.into_inner();
    let reader = tokio::spawn(async move {
        let mut buf = [0; 1_000];
        let mut total = 0;
        loop {
            sleep(Duration::from_secs(10)).await;
            // What the pipe holds, 100 bytes at a time.
            for _ in 0..10 {
                match raw.read(&mut buf[..100]).await.unwrap() {
                    0 => return total,
                    n => total += n,
                }
                tokio::task::yield_now().await;
            }
        }
    });
    let start = Instant::now();
    write_all(&mut ours, &noise(16_000), STALL).await.unwrap();
    assert!(start.elapsed() > 4 * STALL, "{:?}", start.elapsed());
    drop(ours);
    assert!(reader.await.unwrap() > 16_000);
}

#[tokio::test]
async fn what_is_not_tls_ends_the_handshake() {
    let (server, _) = configs(&TLS13);
    let turns = Semaphore::new(1);
    for (sent, kind) in [
        (
            &b"GET / HTTP/1.1\r\nHost: x\r\n\r\n"[..],
            io::ErrorKind::InvalidData,
        ),
        (b"\x16\x03\x01", io::ErrorKind::UnexpectedEof),
        (b"", io::ErrorKind::UnexpectedEof),
    ] {
        let (a, mut b) = tokio::io::duplex(1_000);
        b.write_all(sent).await.unwrap();
        b.shutdown().await.unwrap();
        let e = TlsStream::accept(a, Arc::clone(&server), &turns)
            .await
            .unwrap_err();
        assert_eq!(e.kind(), kind, "{sent:?}: {e}");
        assert_eq!(turns.available_permits(), 1);
    }
}

/// Clients that connect and say nothing, or half of it, hold no place.
#[tokio::test]
async fn stalled_handshakes_do_not_hold_up_others() {
    let (server, client) = configs(&TLS13);
    let turns = Arc::new(Semaphore::new(1));
    let mut stalled = Vec::new();
    for i in 0..50 {
        let (a, mut b) = tokio::io::duplex(1_000);
        if i % 2 == 0 {
            b.write_all(b"\x16\x03\x01\x02\x00\x01").await.unwrap();
        }
        let (server, turns) = (Arc::clone(&server), Arc::clone(&turns));
        let task = tokio::spawn(async move { TlsStream::accept(a, server, &turns).await });
        stalled.push((b, task));
    }
    tokio::task::yield_now().await;
    let (a, b) = tokio::io::duplex(10_000);
    let name = ServerName::try_from("localhost").unwrap();
    let both = async {
        tokio::join!(
            TlsStream::accept(a, server, &turns),
            TlsConnector::from(client).connect(name, b)
        )
    };
    let (ours, theirs) = timeout(Duration::from_secs(5), both).await.unwrap();
    assert!(ours.is_ok() && theirs.is_ok());
    assert!(stalled.iter().all(|(_, task)| !task.is_finished()));
}

/// Whatever doesn't fit into the socket at the end of the handshake is sent by reading the request.
#[tokio::test]
async fn reading_finishes_the_handshake() {
    for version in BOTH {
        let (server, client) = configs(version);
        let (a, b) = tokio::io::duplex(10);
        let turns = Semaphore::new(1);
        let serve = async {
            let mut ours = TlsStream::accept(a, server, &turns).await.unwrap();
            let mut got = [0; 5];
            ours.read_exact(&mut got).await.unwrap();
            got
        };
        let ask = async {
            let name = ServerName::try_from("localhost").unwrap();
            let mut theirs = TlsConnector::from(client).connect(name, b).await.unwrap();
            theirs.write_all(b"hello").await.unwrap();
            theirs.flush().await.unwrap();
            theirs
        };
        let both = async { tokio::join!(serve, ask) };
        let (got, _theirs) = timeout(Duration::from_secs(5), both).await.unwrap();
        assert_eq!(&got, b"hello");
    }
}

/// Our end on `io`, after a handshake over a pipe, and the client's state to decrypt with.
pub(crate) async fn on<S>(
    version: &'static SupportedProtocolVersion,
    io: S,
) -> (TlsStream<S>, rustls::ClientConnection) {
    let (ours, theirs) = pair(version, 1 << 20).await;
    assert!(!ours.has_unsent());
    let (mut pipe, mut client) = theirs.into_inner();
    // Session tickets may have come after the client was done. They count as records.
    let mut late = [0; 4096];
    while let Ok(n) = timeout(Duration::from_millis(1), pipe.read(&mut late)).await {
        let mut late = &late[..n.unwrap()];
        while !late.is_empty() {
            client.read_tls(&mut late).unwrap();
            client.process_new_packets().unwrap();
        }
    }
    let ours = ours.try_map_io(|_| Ok::<_, ()>(io)).unwrap();
    (ours, client)
}

/// What the client makes of `bytes`, the next ones it receives.
pub(crate) fn decrypt(client: &mut rustls::ClientConnection, mut bytes: &[u8]) -> Vec<u8> {
    let mut plain = Vec::new();
    while !bytes.is_empty() {
        client.read_tls(&mut bytes).unwrap();
        client.process_new_packets().unwrap();
        let _ = client.reader().read_to_end(&mut plain);
    }
    plain
}

/// Takes `room` bytes in all, then none.
struct Room(std::cell::RefCell<(usize, Vec<u8>)>);

impl TryWrite for Room {
    fn try_send(&self, buf: &[u8]) -> io::Result<usize> {
        let mut s = self.0.borrow_mut();
        let n = buf.len().min(s.0);
        if n == 0 {
            return Err(io::ErrorKind::WouldBlock.into());
        }
        s.0 -= n;
        s.1.extend_from_slice(&buf[..n]);
        Ok(n)
    }
    fn try_send_vectored(&self, bufs: &[IoSlice<'_>]) -> io::Result<usize> {
        let all: Vec<u8> = bufs.iter().flat_map(|b| b.to_vec()).collect();
        self.try_send(&all)
    }
}

#[tokio::test]
async fn sending_without_waiting_keeps_one_record_at_most() {
    let data = noise(60_000);
    let bufs: Vec<Bytes> = [0, 1_672, 0, 30_000, 28_000, 328]
        .iter()
        .scan(0, |at, len| {
            *at += len;
            Some(Bytes::copy_from_slice(&data[*at - len..*at]))
        })
        .collect();
    for version in BOTH {
        for room in [0, 1, 1_000, 16_384, 20_000, 59_999, 1 << 20] {
            let io = Room((room, Vec::new()).into());
            let (mut ours, mut client) = on(version, io).await;
            let (sent, all) = ours.send_now(&bufs);
            let all = all.unwrap();
            assert_eq!(all, room == 1 << 20, "{room}");
            assert_eq!(all, !ours.conn.wants_write());
            assert!(!all || sent == data.len());
            assert!(sent <= room + MAX_RECORD, "{sent} for {room}");
            // Once there is room: what was taken, and nothing else.
            ours.io.0.borrow_mut().0 = usize::MAX;
            assert!(ours.send_now(&[]).1.unwrap());
            let got = decrypt(&mut client, &ours.io.0.borrow().1);
            assert!(got == data[..sent], "{room}");
        }
    }
}
