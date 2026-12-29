//! Source takeover over real sockets: with `takeover = true` an authenticated new
//! source replaces the connected one; listeners stay connected when the new stream can follow
//! on the same connection, and are closed (to reconnect) when it can't.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_ogg::page::{FLAG_BOS, Page, PageSplitter, build_page, lacing_for};
use cmx_server::{Mounts, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
/// `source:wrong-password-here`
const BAD_AUTH: &str = "Authorization: Basic c291cmNlOndyb25nLXBhc3N3b3JkLWhlcmU=\r\n";

const CONFIG: &str = r#"
[[listen]]
address = "127.0.0.1:0"

[[mount]]
path = "/dj"
source_password_env = "PW"
takeover = true
burst = "0s"

[[mount]]
path = "/live"
source_password_env = "PW"
"#;

async fn start() -> (SocketAddr, Arc<Mounts>, oneshot::Sender<()>) {
    let cfg = Config::parse(CONFIG).unwrap();
    let server = Server::bind_with_env(cfg, |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    })
    .await
    .unwrap();
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    let mounts = server.mounts();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    (addr, mounts, tx)
}

/// MPEG-1 Layer III 128 kbps 44.1 kHz frame number `i`, filled with `fill`.
fn mp3_frame(i: usize, fill: u8) -> Vec<u8> {
    let pad = i % 3 == 1;
    let mut f = vec![0xFF, 0xFB, 0x90 | if pad { 2 } else { 0 }, 0x00];
    f.resize(if pad { 418 } else { 417 }, fill);
    f
}

/// AAC-LC ADTS frame, 44.1 kHz stereo.
fn adts_frame(_i: usize, fill: u8) -> Vec<u8> {
    let len = 371;
    let mut f = vec![fill; len];
    f[0] = 0xFF;
    f[1] = 0xF1;
    f[2] = (1 << 6) | (4 << 2);
    f[3] = (2 << 6) | ((len >> 11) as u8 & 0x03);
    f[4] = (len >> 3) as u8;
    f[5] = ((len & 0x07) as u8) << 5 | 0x1F;
    f[6] = 0xFC;
    f
}

/// Opens a source on `mount` and returns the connection after the server's reply head.
async fn connect_source(addr: SocketAddr, mount: &str, auth: &str) -> (TcpStream, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("PUT {mount} HTTP/1.1\r\n{auth}\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut b))
            .await
            .expect("no reply")
            .unwrap();
        if n == 0 {
            break;
        }
        head.push(b[0]);
    }
    (s, String::from_utf8_lossy(&head).into_owned())
}

/// Sends `frame(i, fill)` two at a time every 20 ms until the server closes the connection.
/// Returns the connection's end: `true` if the server closed it.
fn stream_frames(mut s: TcpStream, fill: u8, frame: fn(usize, u8) -> Vec<u8>) -> JoinHandle<bool> {
    tokio::spawn(async move {
        for i in (0..).step_by(2) {
            let mut b = frame(i, fill);
            b.extend(frame(i + 1, fill));
            if s.write_all(&b).await.is_err() {
                return true;
            }
            // The server closing shows up as EOF on the read side.
            let mut probe = [0u8; 1];
            if let Ok(r) = tokio::time::timeout(Duration::from_millis(20), s.read(&mut probe)).await
            {
                return matches!(r, Ok(0) | Err(_));
            }
            if i > 2_000 {
                return false;
            }
        }
        false
    })
}

/// A listener on `mount`; returns its response head and the connection.
async fn listen(addr: SocketAddr, mount: &str) -> (String, TcpStream) {
    let mut l = TcpStream::connect(addr).await.unwrap();
    l.write_all(format!("GET {mount} HTTP/1.1\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        l.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    (String::from_utf8(head).unwrap(), l)
}

/// Reads until `done(bytes)` holds; panics after 5 s or on close.
async fn read_until(l: &mut TcpStream, done: impl Fn(&[u8]) -> bool) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !done(&got) {
            let n = l.read(&mut buf).await.unwrap();
            assert!(n > 0, "listener closed early after {} bytes", got.len());
            got.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("timed out");
    got
}

/// True if the server closes `l` within 5 s (whatever it sends before).
async fn closed(l: &mut TcpStream) -> bool {
    let mut sink = Vec::new();
    matches!(
        tokio::time::timeout(Duration::from_secs(5), l.read_to_end(&mut sink)).await,
        Ok(Ok(_)) | Ok(Err(_))
    )
}

/// Walks `bytes` as back-to-back MP3 frames (sizes from their padding bit) and returns the
/// fill byte of each; panics on a lost sync.
fn mp3_fills(bytes: &[u8]) -> Vec<u8> {
    let mut fills = Vec::new();
    let mut at = 0;
    while at + 4 <= bytes.len() {
        assert_eq!(&bytes[at..at + 2], &[0xFF, 0xFB], "lost sync at byte {at}");
        let len = if bytes[at + 2] & 2 != 0 { 418 } else { 417 };
        if at + len > bytes.len() {
            break;
        }
        fills.push(bytes[at + 4]);
        at += len;
    }
    fills
}

async fn wait_until(mounts: &Mounts, mount: &str, cond: impl Fn(&cmx_server::MountStats) -> bool) {
    for _ in 0..500 {
        if cond(&mounts.stats(mount).unwrap()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("condition not reached: {:?}", mounts.stats(mount));
}

async fn live_source(
    addr: SocketAddr,
    mounts: &Mounts,
    fill: u8,
    frame: fn(usize, u8) -> Vec<u8>,
) -> JoinHandle<bool> {
    let (s, head) = connect_source(addr, "/dj", AUTH).await;
    assert_eq!(head, "HTTP/1.0 200 OK\r\n\r\n");
    let task = stream_frames(s, fill, frame);
    wait_until(mounts, "/dj", |st| st.content_type.is_some()).await;
    task
}

#[tokio::test]
async fn mp3_takeover_keeps_listeners_on_the_same_connection() {
    let (addr, mounts, _stop) = start().await;
    let old = live_source(addr, &mounts, 0xAA, mp3_frame).await;
    let (head, mut l) = listen(addr, "/dj").await;
    assert!(head.contains("Content-Type: audio/mpeg\r\n"), "{head}");
    read_until(&mut l, |b| mp3_fills(b).len() >= 4).await;
    let clock_before = mounts.stats("/dj").unwrap().ring.media_time;

    let (new, head) = connect_source(addr, "/dj", AUTH).await;
    assert_eq!(head, "HTTP/1.0 200 OK\r\n\r\n", "new source accepted");
    let new = stream_frames(new, 0xBB, mp3_frame);
    assert!(
        old.await.unwrap(),
        "old source's connection closed by the server"
    );

    // Same listener connection: clean frames, A's then B's, never interleaved again.
    let bytes = read_until(&mut l, |b| {
        let f = mp3_fills(b);
        f.iter().rev().take(4).all(|&x| x == 0xBB) && f.len() > 8
    })
    .await;
    let fills = mp3_fills(&bytes);
    let first_b = fills.iter().position(|&x| x == 0xBB).unwrap();
    assert!(
        fills[first_b..].iter().all(|&x| x == 0xBB),
        "old source's audio after the switch: {fills:x?}"
    );
    let st = mounts.stats("/dj").unwrap();
    assert!(st.source_connected && st.listeners == 1, "{st:?}");
    assert!(st.ring.media_time > clock_before, "mount clock carries on");
    new.abort();
}

#[tokio::test]
async fn no_takeover_without_the_setting_or_the_password() {
    let (addr, mounts, _stop) = start().await;

    // takeover off: the second source is refused as before.
    let (s, _) = connect_source(addr, "/live", AUTH).await;
    let first = stream_frames(s, 0xAA, mp3_frame);
    wait_until(&mounts, "/live", |st| st.content_type.is_some()).await;
    let (mut second, head) = connect_source(addr, "/live", AUTH).await;
    assert!(head.starts_with("HTTP/1.0 403 Forbidden\r\n"), "{head}");
    let mut body = String::new();
    second.read_to_string(&mut body).await.unwrap();
    assert_eq!(body, "Mountpoint in use");
    assert!(!first.is_finished());

    // takeover on, wrong password: 401, and the connected source keeps the mount.
    let old = live_source(addr, &mounts, 0xAA, mp3_frame).await;
    let (_, mut l) = listen(addr, "/dj").await;
    let (_, head) = connect_source(addr, "/dj", BAD_AUTH).await;
    assert!(head.starts_with("HTTP/1.0 401 "), "{head}");
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert!(!old.is_finished(), "old source still connected");
    let bytes = read_until(&mut l, |b| mp3_fills(b).len() >= 8).await;
    assert!(mp3_fills(&bytes).iter().all(|&x| x == 0xAA));
    old.abort();
    first.abort();
}

#[tokio::test]
async fn codec_change_closes_listeners_so_they_reconnect() {
    let (addr, mounts, _stop) = start().await;
    let old = live_source(addr, &mounts, 0xAA, mp3_frame).await;
    let (_, mut l) = listen(addr, "/dj").await;
    read_until(&mut l, |b| !b.is_empty()).await;

    let (new, _) = connect_source(addr, "/dj", AUTH).await;
    let new = stream_frames(new, 0xBB, adts_frame);
    assert!(old.await.unwrap());
    assert!(closed(&mut l).await, "listener closed on MP3 → AAC");

    // A reconnecting listener gets the new codec.
    wait_until(&mounts, "/dj", |st| {
        st.content_type.as_deref() == Some("audio/aac")
    })
    .await;
    let (head, _l2) = listen(addr, "/dj").await;
    assert!(head.contains("Content-Type: audio/aac\r\n"), "{head}");
    new.abort();
}

#[tokio::test]
async fn new_source_that_never_goes_live_takes_the_mount_off_air() {
    let (addr, mounts, _stop) = start().await;
    let old = live_source(addr, &mounts, 0xAA, mp3_frame).await;
    let (_, mut l) = listen(addr, "/dj").await;
    read_until(&mut l, |b| !b.is_empty()).await;

    let (new, _) = connect_source(addr, "/dj", AUTH).await;
    assert!(old.await.unwrap());
    drop(new); // leaves before sending any audio
    assert!(closed(&mut l).await, "listener closed");
    wait_until(&mounts, "/dj", |st| {
        !st.source_connected && st.content_type.is_none()
    })
    .await;
}

/// An Ogg Opus chain with serial `serial`: OpusHead, OpusTags, then `audio` 20 ms pages.
fn ogg_chain(serial: u32, audio: u32) -> Vec<u8> {
    let mut head = b"OpusHead".to_vec();
    head.extend_from_slice(&[1, 2, 0x38, 0x01, 0x80, 0xBB, 0, 0, 0, 0, 0]);
    let tags = b"OpusTags\x04\x00\x00\x00test\x00\x00\x00\x00".to_vec();
    let mut s = build_page(FLAG_BOS, Some(0), serial, 0, &lacing_for(head.len()), &head);
    s.extend(build_page(
        0,
        Some(0),
        serial,
        1,
        &lacing_for(tags.len()),
        &tags,
    ));
    for i in 0..audio {
        let packet = vec![0xFC_u8; 100];
        s.extend(build_page(
            0,
            Some(u64::from(i + 1) * 960),
            serial,
            i + 2,
            &lacing_for(packet.len()),
            &packet,
        ));
    }
    s
}

/// Serial numbers of the pages in `bytes`, and whether each is a BOS page.
fn ogg_pages(bytes: &[u8]) -> Vec<(u32, bool)> {
    let mut s = PageSplitter::new();
    let mut out = Vec::new();
    s.feed(bytes, &mut out);
    assert_eq!(s.dropped(), Default::default(), "junk or bad CRCs");
    out.iter().map(|p| (p.serial(), p.is_bos())).collect()
}

#[tokio::test]
async fn ogg_takeover_sends_the_new_chain_headers_in_stream() {
    let (addr, mounts, _stop) = start().await;
    let (mut a, _) = connect_source(addr, "/dj", AUTH).await;
    a.write_all(&ogg_chain(1, 20)).await.unwrap();
    wait_until(&mounts, "/dj", |st| st.content_type.is_some()).await;
    let (head, mut l) = listen(addr, "/dj").await;
    assert!(head.contains("Content-Type: audio/ogg\r\n"), "{head}");
    read_until(&mut l, |b| ogg_pages(b).len() >= 2).await; // A's headers

    let (mut b, _) = connect_source(addr, "/dj", AUTH).await;
    assert!(closed(&mut a).await, "old source closed");
    b.write_all(&ogg_chain(2, 20)).await.unwrap();
    let bytes = read_until(&mut l, |bytes| {
        ogg_pages(bytes).iter().filter(|(s, _)| *s == 2).count() >= 5
    })
    .await;
    let pages = ogg_pages(&bytes);
    let first_b = pages.iter().position(|(s, _)| *s == 2).unwrap();
    assert_eq!(
        pages[first_b],
        (2, true),
        "B starts with its BOS page: {pages:?}"
    );
    assert!(pages[first_b..].iter().all(|(s, _)| *s == 2), "{pages:?}");
    // A had no time to end its stream: the server did (some players stop otherwise).
    let mut all: Vec<Page> = Vec::new();
    PageSplitter::new().feed(&bytes, &mut all);
    assert!(all[first_b - 1].is_eos());
    assert_eq!(all.iter().filter(|p| p.is_eos()).count(), 1);
}

/// The ring outlives its source. A listener joining a new source must not get the previous
/// one's audio in its burst, least of all another codec's under the new `Content-Type`.
#[tokio::test]
async fn the_burst_never_reaches_into_a_previous_source() {
    let (addr, mounts, _stop) = start().await;
    for (fill, frame, sync) in [
        (0x11u8, mp3_frame as fn(usize, u8) -> Vec<u8>, 0xFBu8),
        (0x22, mp3_frame, 0xFB),
        (0x33, adts_frame, 0xF1),
    ] {
        // `/live` has the default burst, far longer than what each source sends.
        let (mut src, head) = connect_source(addr, "/live", AUTH).await;
        assert!(head.starts_with("HTTP/1.0 200"), "{head}");
        let before = mounts.stats("/live").unwrap().ring.head;
        let data: Vec<u8> = (0..40).flat_map(|i| frame(i, fill)).collect();
        src.write_all(&data).await.unwrap();
        for _ in 0..200 {
            if mounts.stats("/live").unwrap().ring.head > before + 4 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (_, mut l) = listen(addr, "/live").await;
        let mut got = vec![0u8; 2_000];
        tokio::time::timeout(Duration::from_secs(5), l.read_exact(&mut got))
            .await
            .expect("no burst")
            .unwrap();
        assert_eq!(got[..2], [0xFF, sync], "fill {fill:#x}");
        // The frame payload (past the headers) is this source's.
        assert!(got[10..300].iter().all(|b| *b == fill), "fill {fill:#x}");
        drop(src);
        for _ in 0..200 {
            if !mounts.stats("/live").unwrap().source_connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}

/// Two Ogg codecs share a `Content-Type`, but few players switch decoder mid-response: the
/// listener is closed and reconnects.
#[tokio::test]
async fn an_ogg_codec_change_closes_the_listener() {
    let opus = |serial: u32| {
        let mut head = b"OpusHead".to_vec();
        head.extend_from_slice(&[1, 2, 0x38, 0x01, 0x80, 0xBB, 0, 0, 0, 0, 0]);
        let tags = b"OpusTags\x04\x00\x00\x00test\x00\x00\x00\x00".to_vec();
        let mut s = build_page(FLAG_BOS, Some(0), serial, 0, &lacing_for(head.len()), &head);
        s.extend(build_page(
            0,
            Some(0),
            serial,
            1,
            &lacing_for(tags.len()),
            &tags,
        ));
        for i in 0..50u32 {
            let g = Some(u64::from(i + 1) * 960);
            s.extend(build_page(
                0,
                g,
                serial,
                i + 2,
                &lacing_for(80),
                &[0xF8; 80],
            ));
        }
        s
    };
    let vorbis = || {
        let mut ident = b"\x01vorbis\x00\x00\x00\x00\x02".to_vec();
        ident.extend_from_slice(&48_000u32.to_le_bytes());
        ident.extend_from_slice(&[0; 13]);
        let comment = b"\x03vorbis\x00\x00\x00\x00\x00\x00\x00\x00\x01".to_vec();
        let setup = b"\x05vorbis-setup".to_vec();
        let mut s = build_page(FLAG_BOS, Some(0), 9, 0, &lacing_for(ident.len()), &ident);
        for (i, p) in [comment, setup].iter().enumerate() {
            s.extend(build_page(
                0,
                Some(0),
                9,
                1 + i as u32,
                &lacing_for(p.len()),
                p,
            ));
        }
        for i in 0..50u32 {
            let g = Some(u64::from(i + 1) * 960);
            s.extend(build_page(0, g, 9, i + 3, &lacing_for(80), &[1; 80]));
        }
        s
    };
    let (addr, mounts, _stop) = start().await;
    for (next, stays) in [(opus(2), true), (vorbis(), false)] {
        let (mut first, _) = connect_source(addr, "/dj", AUTH).await;
        first.write_all(&opus(1)).await.unwrap();
        for _ in 0..200 {
            if mounts.stats("/dj").unwrap().content_type.is_some() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        let (_, mut l) = listen(addr, "/dj").await;
        let (mut second, head) = connect_source(addr, "/dj", AUTH).await;
        assert!(head.starts_with("HTTP/1.0 200"), "{head}");
        second.write_all(&next).await.unwrap();
        if stays {
            read_until(&mut l, |b| {
                b.windows(8).filter(|w| w == b"OpusHead").count() >= 2
            })
            .await;
        } else {
            assert!(closed(&mut l).await, "another codec");
        }
        drop((first, second));
        for _ in 0..200 {
            if !mounts.stats("/dj").unwrap().source_connected {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
