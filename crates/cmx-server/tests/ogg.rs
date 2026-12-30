//! Ogg chains over real sockets: header pages for new listeners, chain changes for
//! connected listeners, and bursts that never reach back into a previous chain.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_ogg::page::{FLAG_BOS, PageSplitter, build_page, lacing_for};
use cmx_server::{Mounts, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";

async fn start() -> (SocketAddr, Arc<Mounts>, oneshot::Sender<()>) {
    let cfg = Config::parse(
        "[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/live\"\nsource_password_env = \"PW\"\nburst = \"2s\"\nmetadata_rate_limit = \"0s\"\n",
    )
    .unwrap();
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

/// An Ogg Opus chain with serial `serial`: OpusHead, OpusTags, then `audio` 20 ms pages.
fn chain(serial: u32, audio: u32) -> Vec<u8> {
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
fn pages(bytes: &[u8]) -> Vec<(u32, bool)> {
    let mut s = PageSplitter::new();
    let mut out = Vec::new();
    s.feed(bytes, &mut out);
    assert_eq!(
        s.dropped(),
        Default::default(),
        "listener stream has junk or bad CRCs"
    );
    out.iter().map(|p| (p.serial(), p.is_bos())).collect()
}

async fn listen(addr: SocketAddr) -> TcpStream {
    let mut l = TcpStream::connect(addr).await.unwrap();
    l.write_all(b"GET /live HTTP/1.1\r\n\r\n").await.unwrap();
    let mut head = Vec::new();
    while !head.windows(4).any(|w| w == b"\r\n\r\n") {
        let mut b = [0u8; 1];
        l.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    let head = String::from_utf8(head).unwrap();
    assert!(head.contains("Content-Type: audio/ogg\r\n"));
    assert!(head.contains("\r\nCastomatrix-Start-Time: "), "{head}");
    assert!(head.contains("\r\nCastomatrix-Session: "), "{head}");
    l
}

/// Reads whatever arrives within `wait`.
async fn drain(l: &mut TcpStream, wait: Duration) -> Vec<u8> {
    let mut got = Vec::new();
    let mut buf = vec![0u8; 64 * 1024];
    while let Ok(Ok(n)) = tokio::time::timeout(wait, l.read(&mut buf)).await {
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
    got
}

#[tokio::test]
async fn chain_changes_reach_connected_and_new_listeners_correctly() {
    let (addr, mounts, _stop) = start().await;
    let mut src = TcpStream::connect(addr).await.unwrap();
    src.write_all(
        format!("PUT /live HTTP/1.1\r\n{AUTH}Content-Type: audio/ogg\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut ok = [0u8; 19];
    src.read_exact(&mut ok).await.unwrap();

    // Chain A: 1.2 s of audio.
    src.write_all(&chain(1, 60)).await.unwrap();
    for _ in 0..200 {
        let st = mounts.stats("/live").unwrap();
        if st.content_type.is_some() && st.ring.media_time >= Duration::from_millis(1200) {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }

    // Listener 1 joins during chain A: chain A's headers first, then A's audio.
    let mut early = listen(addr).await;
    let first = pages(&drain(&mut early, Duration::from_millis(300)).await);
    assert_eq!(
        first[0],
        (1, true),
        "starts with chain A's BOS page: {first:?}"
    );
    assert_eq!(
        first.iter().filter(|(_, bos)| *bos).count(),
        1,
        "headers sent once"
    );

    // Chain B starts.
    src.write_all(&chain(2, 30)).await.unwrap();
    let after = pages(&drain(&mut early, Duration::from_millis(300)).await);
    // The source left A open: the server adds the page that ends it.
    assert_eq!(
        after[..2],
        [(1, false), (2, true)],
        "connected listener gets B's headers in-stream"
    );
    assert!(after[1..].iter().all(|(serial, _)| *serial == 2));

    // Listener 2 joins after the change: B's headers first, and none of A's audio, even though
    // a 2 s burst would reach back into chain A.
    let mut late = listen(addr).await;
    let late_pages = pages(&drain(&mut late, Duration::from_millis(300)).await);
    assert_eq!(late_pages[0], (2, true), "{late_pages:?}");
    assert!(
        late_pages.iter().all(|(serial, _)| *serial == 2),
        "no chain A pages for a listener that joined during chain B: {late_pages:?}"
    );
    assert!(late_pages.len() > 2, "got B's audio too");
}

/// `n` more 20 ms audio pages of chain `serial`, continuing after audio page `from`.
fn more_audio(serial: u32, from: u32, n: u32) -> Vec<u8> {
    let mut s = Vec::new();
    for i in from..from + n {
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

/// Every page of `bytes`, CRC-checked.
fn all_pages(bytes: &[u8]) -> Vec<cmx_ogg::page::Page> {
    let mut s = PageSplitter::new();
    let mut out = Vec::new();
    s.feed(bytes, &mut out);
    assert_eq!(s.dropped(), Default::default(), "junk or bad CRCs");
    out
}

/// The comments of an `OpusTags` packet.
fn opus_comments(packet: &[u8]) -> Vec<String> {
    let b = packet.strip_prefix(b"OpusTags").unwrap();
    let u32_at = |at: usize| u32::from_le_bytes(b[at..at + 4].try_into().unwrap()) as usize;
    let mut at = 4 + u32_at(0);
    let n = u32_at(at);
    at += 4;
    let mut out = Vec::new();
    for _ in 0..n {
        let len = u32_at(at);
        out.push(String::from_utf8(b[at + 4..at + 4 + len].to_vec()).unwrap());
        at += 4 + len;
    }
    out
}

#[tokio::test]
async fn a_title_change_starts_a_new_chain_with_the_title() {
    let (addr, mounts, _stop) = start().await;
    let mut src = TcpStream::connect(addr).await.unwrap();
    src.write_all(
        format!("PUT /live HTTP/1.1\r\n{AUTH}Content-Type: audio/ogg\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut ok = [0u8; 19];
    src.read_exact(&mut ok).await.unwrap();
    src.write_all(&chain(1, 20)).await.unwrap();
    for _ in 0..200 {
        if mounts.stats("/live").unwrap().content_type.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut early = listen(addr).await;
    drain(&mut early, Duration::from_millis(200)).await;

    let song = cmx_meta::Metadata::from_song("Ștefan - Crăciun fericit");
    mounts.update_metadata("/live", song).unwrap();
    // 11 pages: the first ends the old chain, 10 (two whole 100 ms chunks) go in the new one.
    src.write_all(&more_audio(1, 20, 11)).await.unwrap();

    let got = all_pages(&drain(&mut early, Duration::from_millis(300)).await);
    let eos = got
        .iter()
        .position(|p| p.is_eos())
        .expect("old chain ended");
    assert_eq!(got[eos].serial(), 1);
    assert_eq!(eos, 0, "the first new audio page ends the old chain");
    assert!(got[eos].packets_ending() > 0, "with its audio, not empty");
    let bos = &got[eos + 1];
    assert!(bos.is_bos() && bos.serial() != 1, "new chain right after");
    let tags = opus_comments(got[eos + 2].pieces()[0].0);
    assert_eq!(tags, ["TITLE=Crăciun fericit", "ARTIST=Ștefan"]);
    let audio = &got[eos + 3..];
    assert_eq!(audio.len(), 10);
    assert!(audio.iter().all(|p| p.serial() == bos.serial()));
    assert_eq!(audio[0].granule(), Some(312 + 960), "granules restart");

    // A listener joining now gets the new chain's headers (with the title) first.
    let mut late = listen(addr).await;
    let late_pages = all_pages(&drain(&mut late, Duration::from_millis(300)).await);
    assert!(late_pages[0].is_bos() && late_pages[0].serial() == bos.serial());
    assert_eq!(
        opus_comments(late_pages[1].pieces()[0].0)[0],
        "TITLE=Crăciun fericit"
    );
}

#[tokio::test]
async fn chaining_can_be_switched_off() {
    let cfg = Config::parse(
        "[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/live\"\nsource_password_env = \"PW\"\nogg_chain_on_metadata = false\n",
    )
    .unwrap();
    let server = Server::bind_with_env(cfg, |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    })
    .await
    .unwrap();
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    let mounts = server.mounts();
    let (_stop, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    let mut src = TcpStream::connect(addr).await.unwrap();
    src.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    src.read_exact(&mut ok).await.unwrap();
    src.write_all(&chain(1, 20)).await.unwrap();
    for _ in 0..200 {
        if mounts.stats("/live").unwrap().content_type.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut l = listen(addr).await;
    drain(&mut l, Duration::from_millis(200)).await;
    mounts
        .update_metadata("/live", cmx_meta::Metadata::from_song("x"))
        .unwrap();
    src.write_all(&more_audio(1, 20, 10)).await.unwrap();
    let got = all_pages(&drain(&mut l, Duration::from_millis(300)).await);
    assert_eq!(got.len(), 10);
    assert!(
        got.iter()
            .all(|p| p.serial() == 1 && !p.is_bos() && !p.is_eos())
    );
}

/// Pages without playback time (granule -1, or one that never advances) used to pile up
/// outside the ring's byte cap: no chunk was ever finished and memory grew without limit.
#[tokio::test]
async fn pages_without_playback_time_stay_bounded_and_are_relayed() {
    let (addr, mounts, _stop) = start().await;
    let mut src = TcpStream::connect(addr).await.unwrap();
    src.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    src.write_all(&chain(1, 1)).await.unwrap();
    let body = vec![0xF8u8; 60_000];
    let mut lacing = vec![255u8; body.len() / 255];
    lacing.push((body.len() % 255) as u8);
    for i in 0..400u32 {
        let granule = if i % 2 == 0 { None } else { Some(960) };
        src.write_all(&build_page(0, granule, 1, 3 + i, &lacing, &body))
            .await
            .unwrap();
    }
    // 24 MB sent: chunks are cut by size and the ring's own cap (12.5 MB here) holds.
    let mut ring = mounts.stats("/live").unwrap().ring;
    for _ in 0..200 {
        ring = mounts.stats("/live").unwrap().ring;
        if ring.head > 60 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    assert!(ring.head > 60, "chunks must keep coming: {ring:?}");
    drop(src);
    for _ in 0..200 {
        if !mounts.stats("/live").unwrap().source_connected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    let ring = mounts.stats("/live").unwrap().ring;
    assert!(ring.bytes <= 13_000_000, "{ring:?}");
}

/// An encoder that goes on mid-stream after a reconnect sends no header: nothing can be
/// relayed, so it must not hold the mount. It reconnects and starts over.
#[tokio::test]
async fn a_source_without_a_stream_header_is_dropped() {
    let (addr, mounts, _stop) = start().await;
    let mut src = TcpStream::connect(addr).await.unwrap();
    src.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    for i in 0..40 {
        // About 500 KB of valid pages, no BOS.
        if src.write_all(&more_audio(1, i * 100, 100)).await.is_err() {
            break;
        }
    }
    for _ in 0..200 {
        if !mounts.stats("/live").unwrap().source_connected {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("still holds the mount");
}

#[tokio::test]
async fn a_change_makes_a_chain_only_for_what_is_in_it() {
    let (addr, mounts, _stop) = start().await;
    let mut src = TcpStream::connect(addr).await.unwrap();
    src.write_all(
        format!("PUT /live HTTP/1.1\r\n{AUTH}Content-Type: audio/ogg\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut ok = [0u8; 19];
    src.read_exact(&mut ok).await.unwrap();
    src.write_all(&chain(1, 20)).await.unwrap();
    for _ in 0..200 {
        if mounts.stats("/live").unwrap().content_type.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut l = listen(addr).await;
    drain(&mut l, Duration::from_millis(200)).await;
    let song = cmx_meta::Metadata::from_song("Artist - Song");
    let mut from = 20;
    let mut comments_after = async |method: &str, body: &str| {
        if !method.is_empty() {
            let mut s = TcpStream::connect(addr).await.unwrap();
            let request = format!(
                "{method} /api/v1/mounts/live/metadata HTTP/1.1\r\n{AUTH}Content-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
                body.len()
            );
            s.write_all(request.as_bytes()).await.unwrap();
            let mut answer = String::new();
            s.read_to_string(&mut answer).await.unwrap();
            assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
        }
        src.write_all(&more_audio(1, from, 11)).await.unwrap();
        from += 11;
        let got = all_pages(&drain(&mut l, Duration::from_millis(300)).await);
        assert!(!got.is_empty());
        let bos = got.iter().position(|p| p.is_bos())?;
        Some(opus_comments(got[bos + 1].pieces()[0].0))
    };
    mounts.update_metadata("/live", song).unwrap();
    let first = comments_after("", "").await.expect("a chain");
    assert_eq!(first, ["TITLE=Song", "ARTIST=Artist"]);
    let cover = r#"{"artwork_url": "/c.jpg", "duration_ms": 1000}"#;
    assert_eq!(comments_after("PATCH", cover).await, None);
    let album = comments_after("PATCH", r#"{"album": "LP"}"#).await;
    assert_eq!(album.unwrap(), ["TITLE=Song", "ARTIST=Artist", "ALBUM=LP"]);
    let cleared = comments_after("DELETE", "").await.expect("a chain");
    assert!(cleared.is_empty(), "{cleared:?}");
}
