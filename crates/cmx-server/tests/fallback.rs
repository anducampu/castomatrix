//! Fallback mounts over real sockets: a listener plays the first live mount of its
//! chain (the mount it asked for, then its `fallback`s), moves on the same connection when that
//! changes, and is closed only when nothing in the chain is live or the format differs.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_meta::Metadata;
use cmx_ogg::page::{FLAG_BOS, FLAG_EOS, Page, PageSplitter, build_page, lacing_for};
use cmx_server::{Mounts, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";

const CONFIG: &str = r#"
[[listen]]
address = "127.0.0.1:0"

[defaults.mount]
burst = "0s"

[[mount]]
source_password_env = "PW"
path = "/live"
fallback = "/autodj"
metaint = 1000

[[mount]]
source_password_env = "PW"
path = "/autodj"

[[mount]]
source_password_env = "PW"
path = "/a"
fallback = "/b"

[[mount]]
source_password_env = "PW"
path = "/b"
fallback = "/c"

[[mount]]
source_password_env = "PW"
path = "/c"

[[mount]]
source_password_env = "PW"
path = "/sticky"
fallback = "/autodj"
fallback_override = false
"#;

struct Srv {
    addr: SocketAddr,
    mounts: Arc<Mounts>,
    _stop: oneshot::Sender<()>,
}

async fn start() -> Srv {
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
    Srv {
        addr,
        mounts,
        _stop: tx,
    }
}

/// MPEG-1 Layer III 128 kbps 44.1 kHz frame number `i`, filled with `fill`.
fn mp3_frame(i: usize, fill: u8) -> Vec<u8> {
    let pad = i % 3 == 1;
    let mut f = vec![0xFF, 0xFB, 0x90 | if pad { 2 } else { 0 }, 0x00];
    f.resize(if pad { 418 } else { 417 }, fill);
    f
}

/// One 20 ms Opus page of chain `serial`, number `i` after the two header pages.
fn opus_page(serial: u32, i: usize) -> Vec<u8> {
    let packet = vec![0xFC_u8; 100];
    let i = u32::try_from(i).unwrap();
    build_page(
        0,
        Some(u64::from(i + 1) * 960),
        serial,
        i + 2,
        &lacing_for(packet.len()),
        &packet,
    )
}

/// OpusHead + OpusTags pages of chain `serial`.
fn opus_headers(serial: u32) -> Vec<u8> {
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
    s
}

/// A live source on `mount`: sends `preamble`, then `unit(i)` two at a time every 20 ms
/// until aborted (dropping the connection, like an encoder that stops).
async fn source(
    srv: &Srv,
    mount: &str,
    preamble: Vec<u8>,
    unit: impl Fn(usize) -> Vec<u8> + Send + 'static,
) -> JoinHandle<()> {
    let mut s = TcpStream::connect(srv.addr).await.unwrap();
    s.write_all(format!("PUT {mount} HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    s.read_exact(&mut ok).await.unwrap();
    assert_eq!(&ok, b"HTTP/1.0 200 OK\r\n\r\n");
    let task = tokio::spawn(async move {
        s.write_all(&preamble).await.unwrap();
        for i in (0..100_000).step_by(2) {
            let mut b = unit(i);
            b.extend(unit(i + 1));
            if s.write_all(&b).await.is_err() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    });
    wait_until(&srv.mounts, mount, |st| st.content_type.is_some()).await;
    task
}

async fn mp3_source(srv: &Srv, mount: &str, fill: u8) -> JoinHandle<()> {
    source(srv, mount, Vec::new(), move |i| mp3_frame(i, fill)).await
}

async fn opus_source(srv: &Srv, mount: &str, serial: u32) -> JoinHandle<()> {
    source(srv, mount, opus_headers(serial), move |i| {
        opus_page(serial, i)
    })
    .await
}

/// Stops a source and waits until its mount is off air.
async fn stop(srv: &Srv, mount: &str, task: JoinHandle<()>) {
    task.abort();
    wait_until(&srv.mounts, mount, |st| !st.source_connected).await;
}

async fn wait_until(mounts: &Mounts, mount: &str, cond: impl Fn(&cmx_server::MountStats) -> bool) {
    for _ in 0..500 {
        if cond(&mounts.stats(mount).unwrap()) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!(
        "condition not reached on {mount}: {:?}",
        mounts.stats(mount)
    );
}

/// A listener on `mount`; returns its response head and the connection.
async fn listen(addr: SocketAddr, mount: &str, icy: bool) -> (String, TcpStream) {
    let mut l = TcpStream::connect(addr).await.unwrap();
    let extra = if icy { "Icy-MetaData: 1\r\n" } else { "" };
    l.write_all(format!("GET {mount} HTTP/1.1\r\n{extra}\r\n").as_bytes())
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

/// Reads more into `got` until `done(got)` holds; panics after 5 s or on close.
async fn read_until(l: &mut TcpStream, got: &mut Vec<u8>, done: impl Fn(&[u8]) -> bool) {
    let mut buf = vec![0u8; 64 * 1024];
    tokio::time::timeout(Duration::from_secs(5), async {
        while !done(got) {
            let n = l.read(&mut buf).await.unwrap();
            assert!(n > 0, "listener closed early after {} bytes", got.len());
            got.extend_from_slice(&buf[..n]);
        }
    })
    .await
    .expect("timed out");
}

/// Reads whatever arrives during `wait`.
async fn drain(l: &mut TcpStream, got: &mut Vec<u8>, wait: Duration) {
    let deadline = tokio::time::Instant::now() + wait;
    let mut buf = vec![0u8; 64 * 1024];
    while let Ok(Ok(n)) = tokio::time::timeout_at(deadline, l.read(&mut buf)).await {
        if n == 0 {
            break;
        }
        got.extend_from_slice(&buf[..n]);
    }
}

/// True if the server closes `l` within 5 s.
async fn closed(l: &mut TcpStream) -> bool {
    let mut sink = Vec::new();
    tokio::time::timeout(Duration::from_secs(5), l.read_to_end(&mut sink))
        .await
        .is_ok()
}

/// Walks `bytes` as back-to-back MP3 frames and returns each frame's fill byte; panics on a
/// lost sync (a switch that cut a frame, or stray bytes).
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

/// The distinct runs of fill bytes, in order: `[AA, BB, AA]` for A, then B, then A again.
fn runs(fills: &[u8]) -> Vec<u8> {
    let mut r: Vec<u8> = Vec::new();
    for &f in fills {
        if r.last() != Some(&f) {
            r.push(f);
        }
    }
    r
}

/// The last `n` frames all carry `fill`.
fn ends_with_fill(fill: u8, n: usize) -> impl Fn(&[u8]) -> bool {
    move |b| {
        let f = mp3_fills(b);
        f.len() >= n && f.iter().rev().take(n).all(|&x| x == fill)
    }
}

/// Serial numbers of the pages in `bytes`, and whether each is a BOS page.
fn ogg_pages(bytes: &[u8]) -> Vec<(u32, bool)> {
    let mut s = PageSplitter::new();
    let mut out = Vec::new();
    s.feed(bytes, &mut out);
    assert_eq!(s.dropped(), Default::default(), "junk or bad CRCs");
    out.iter().map(|p| (p.serial(), p.is_bos())).collect()
}

/// Every chain in `bytes` but the last ends with an EOS page that holds audio (Firefox needs that), and only its last page does.
fn assert_chains_are_closed(bytes: &[u8]) {
    let mut pages: Vec<Page> = Vec::new();
    PageSplitter::new().feed(bytes, &mut pages);
    for pair in pages.windows(2) {
        let (page, next) = (&pair[0], &pair[1]);
        let last = page.serial() != next.serial();
        assert_eq!(
            page.is_eos(),
            last,
            "page {} of {}",
            page.sequence(),
            page.serial()
        );
        assert!(
            !last || page.packets_ending() > 0,
            "no audio on the EOS page"
        );
    }
}

#[tokio::test]
async fn the_encoders_last_audio_is_sent_before_the_fallback() {
    let srv = start().await;
    let autodj = opus_source(&srv, "/autodj", 2).await;
    let (mp3_dj, mut lives) = (mp3_source(&srv, "/c", 0xCC).await, Vec::new());

    let units = |ogg: bool, from: usize| -> Vec<u8> {
        let unit = |i| {
            if ogg {
                opus_page(1, i)
            } else {
                mp3_frame(i, 0xBB)
            }
        };
        (from..from + 20).flat_map(unit).collect()
    };
    for (mount, start) in [("/live", opus_headers(1)), ("/b", Vec::new())] {
        let mut s = TcpStream::connect(srv.addr).await.unwrap();
        s.write_all(format!("PUT {mount} HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
            .await
            .unwrap();
        s.read_exact(&mut [0u8; 19]).await.unwrap();
        s.write_all(&start).await.unwrap();
        s.write_all(&units(!start.is_empty(), 0)).await.unwrap();
        wait_until(&srv.mounts, mount, |st| st.content_type.is_some()).await;
        lives.push(s);
    }
    let (_, mut ogg) = listen(srv.addr, "/live", false).await;
    let (_, mut mp3) = listen(srv.addr, "/b", false).await;
    let (mut got_ogg, mut got_mp3) = (Vec::new(), Vec::new());
    lives[0].write_all(&units(true, 20)).await.unwrap();
    lives[1].write_all(&units(false, 20)).await.unwrap();
    read_until(&mut ogg, &mut got_ogg, |b| ogg_pages(b).len() > 2).await;
    read_until(&mut mp3, &mut got_mp3, ends_with_fill(0xBB, 2)).await;

    // One write each, and gone: less than a chunk, so it is pushed when the source ends.
    let packet = [0xFC_u8; 77];
    let last = build_page(FLAG_EOS, Some(41 * 960), 1, 42, &lacing_for(77), &packet);
    lives[0].write_all(&last).await.unwrap();
    lives[1].write_all(&mp3_frame(40, 0xBD)).await.unwrap();
    drop(lives);
    read_until(&mut ogg, &mut got_ogg, |b| {
        ogg_pages(b).ends_with(&[(2, false); 3])
    })
    .await;
    read_until(&mut mp3, &mut got_mp3, ends_with_fill(0xCC, 4)).await;

    let at = got_ogg.windows(last.len()).position(|w| w == last);
    let at = at.expect("the encoder's own last page");
    assert_eq!(&got_ogg[at + last.len()..][..4], b"OggS");
    assert_chains_are_closed(&got_ogg);
    assert_eq!(runs(&mp3_fills(&got_mp3)), [0xBB, 0xBD, 0xCC]);
    autodj.abort();
    mp3_dj.abort();
}

#[tokio::test]
async fn listeners_move_to_the_fallback_and_back_on_one_connection() {
    let srv = start().await;
    let autodj = mp3_source(&srv, "/autodj", 0xBB).await;
    let live = mp3_source(&srv, "/live", 0xAA).await;
    let (head, mut l) = listen(srv.addr, "/live", false).await;
    assert!(head.contains("Content-Type: audio/mpeg\r\n"), "{head}");
    let mut got = Vec::new();
    read_until(&mut l, &mut got, ends_with_fill(0xAA, 4)).await;

    stop(&srv, "/live", live).await;
    read_until(&mut l, &mut got, ends_with_fill(0xBB, 4)).await;
    assert_eq!(
        srv.mounts.stats("/live").unwrap().listeners,
        1,
        "still counted on /live"
    );

    let live = mp3_source(&srv, "/live", 0xCC).await;
    read_until(&mut l, &mut got, ends_with_fill(0xCC, 4)).await;
    assert_eq!(
        runs(&mp3_fills(&got)),
        [0xAA, 0xBB, 0xCC],
        "clean frames, in order"
    );
    live.abort();
    autodj.abort();
}

#[tokio::test]
async fn a_listener_joining_an_off_air_mount_gets_its_live_fallback() {
    let srv = start().await;
    let autodj = mp3_source(&srv, "/autodj", 0xBB).await;
    let (head, mut l) = listen(srv.addr, "/live", false).await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    let mut got = Vec::new();
    read_until(&mut l, &mut got, ends_with_fill(0xBB, 4)).await;
    // ...and moves to /live when it comes on air (fallback_override defaults to on).
    let live = mp3_source(&srv, "/live", 0xAA).await;
    read_until(&mut l, &mut got, ends_with_fill(0xAA, 4)).await;
    assert_eq!(runs(&mp3_fills(&got)), [0xBB, 0xAA]);
    live.abort();
    autodj.abort();
}

#[tokio::test]
async fn chains_move_up_to_the_first_live_mount() {
    let srv = start().await;
    let c = mp3_source(&srv, "/c", 0xCC).await;
    let (_, mut l) = listen(srv.addr, "/a", false).await;
    let mut got = Vec::new();
    read_until(&mut l, &mut got, ends_with_fill(0xCC, 4)).await;
    let b = mp3_source(&srv, "/b", 0xBB).await;
    read_until(&mut l, &mut got, ends_with_fill(0xBB, 4)).await;
    let a = mp3_source(&srv, "/a", 0xAA).await;
    read_until(&mut l, &mut got, ends_with_fill(0xAA, 4)).await;
    // /a and /b drop: down to /c.
    stop(&srv, "/a", a).await;
    stop(&srv, "/b", b).await;
    read_until(&mut l, &mut got, ends_with_fill(0xCC, 4)).await;
    let r = runs(&mp3_fills(&got));
    assert_eq!(r.first(), Some(&0xCC));
    assert_eq!(&r[r.len() - 1..], [0xCC]);
    assert!(r.windows(3).any(|w| w == [0xCC, 0xBB, 0xAA]), "{r:x?}");
    // Nothing live in the chain: closed (never left silent).
    stop(&srv, "/c", c).await;
    assert!(closed(&mut l).await);
}

#[tokio::test]
async fn without_fallback_override_listeners_stay_on_the_fallback() {
    let srv = start().await;
    let autodj = mp3_source(&srv, "/autodj", 0xBB).await;
    let sticky = mp3_source(&srv, "/sticky", 0xAA).await;
    let (_, mut l) = listen(srv.addr, "/sticky", false).await;
    let mut got = Vec::new();
    read_until(&mut l, &mut got, ends_with_fill(0xAA, 4)).await;
    stop(&srv, "/sticky", sticky).await;
    read_until(&mut l, &mut got, ends_with_fill(0xBB, 4)).await;

    let sticky = mp3_source(&srv, "/sticky", 0xCC).await;
    drain(&mut l, &mut got, Duration::from_millis(400)).await;
    assert_eq!(
        runs(&mp3_fills(&got)),
        [0xAA, 0xBB],
        "stays on the fallback"
    );
    // A new listener gets /sticky itself.
    let (_, mut l2) = listen(srv.addr, "/sticky", false).await;
    let mut got2 = Vec::new();
    read_until(&mut l2, &mut got2, ends_with_fill(0xCC, 4)).await;
    // When the fallback drops, it does go back to /sticky.
    stop(&srv, "/autodj", autodj).await;
    read_until(&mut l, &mut got, ends_with_fill(0xCC, 4)).await;
    sticky.abort();
}

#[tokio::test]
async fn ogg_listeners_get_each_mounts_headers_on_every_switch() {
    let srv = start().await;
    let autodj = opus_source(&srv, "/autodj", 2).await;
    let live = opus_source(&srv, "/live", 1).await;
    let (head, mut l) = listen(srv.addr, "/live", false).await;
    assert!(head.contains("Content-Type: audio/ogg\r\n"), "{head}");
    let mut got = Vec::new();
    let has = |serial: u32, n: usize| {
        move |b: &[u8]| ogg_pages(b).iter().filter(|(s, _)| *s == serial).count() >= n
    };
    read_until(&mut l, &mut got, has(1, 4)).await;
    stop(&srv, "/live", live).await;
    read_until(&mut l, &mut got, has(2, 4)).await;
    let live = opus_source(&srv, "/live", 3).await;
    read_until(&mut l, &mut got, has(3, 4)).await;

    // Each chain starts with its BOS page; no page of a chain after the next one began.
    let pages = ogg_pages(&got);
    let mut order: Vec<u32> = Vec::new();
    for (serial, bos) in &pages {
        if order.last() != Some(serial) {
            assert!(bos, "chain {serial} starts without its headers: {pages:?}");
            order.push(*serial);
        }
    }
    assert_eq!(order, [1, 2, 3]);
    // /live was cut off in the middle; /autodj goes on without this listener.
    assert_chains_are_closed(&got);
    live.abort();
    autodj.abort();
}

/// Firefox stops for good at a serial it has had before, as when the DJ's connection drops twice.
#[tokio::test]
async fn coming_back_to_a_fallback_finds_a_new_serial() {
    let srv = start().await;
    let autodj = opus_source(&srv, "/autodj", 2).await;
    let mut live = opus_source(&srv, "/live", 100).await;
    let (_, mut l) = listen(srv.addr, "/live", false).await;
    let (_, mut other) = listen(srv.addr, "/live", false).await;
    let (_, mut direct) = listen(srv.addr, "/autodj", false).await;
    let mut got = Vec::new();
    let chains = |b: &[u8]| -> Vec<u32> {
        let pages = ogg_pages(b);
        pages.iter().filter(|p| p.1).map(|p| p.0).collect()
    };
    // Some audio after the `n`th chain's headers.
    let on_chain = |n: usize| {
        move |b: &[u8]| chains(b).len() == n && ogg_pages(b).iter().rev().take(3).all(|p| !p.1)
    };
    read_until(&mut l, &mut got, on_chain(1)).await;
    for round in 1..=3 {
        stop(&srv, "/live", live).await;
        read_until(&mut l, &mut got, on_chain(2 * round)).await;
        live = opus_source(&srv, "/live", 100 + u32::try_from(round).unwrap()).await;
        read_until(&mut l, &mut got, on_chain(2 * round + 1)).await;
        drain(&mut l, &mut got, Duration::from_millis(100)).await;
    }
    assert_chains_are_closed(&got);
    let mut serials = chains(&got);
    assert_eq!(serials.len(), 7);
    serials.sort_unstable();
    serials.dedup();
    assert_eq!(serials.len(), 7, "every one new");

    // One new chain for each return to /live, however many listeners moved.
    let (mut theirs, mut its_own) = (Vec::new(), Vec::new());
    drain(&mut other, &mut theirs, Duration::from_millis(100)).await;
    drain(&mut direct, &mut its_own, Duration::from_millis(100)).await;
    assert_eq!(chains(&theirs), chains(&got));
    assert_eq!(chains(&its_own).len(), 1 + 3);
    assert_chains_are_closed(&its_own);
    live.abort();
    autodj.abort();
}

#[tokio::test]
async fn a_fallback_in_another_format_closes_the_listener() {
    let srv = start().await;
    let autodj = opus_source(&srv, "/autodj", 2).await;
    let live = mp3_source(&srv, "/live", 0xAA).await;
    let (_, mut l) = listen(srv.addr, "/live", false).await;
    let mut got = Vec::new();
    read_until(&mut l, &mut got, ends_with_fill(0xAA, 2)).await;
    stop(&srv, "/live", live).await;
    assert!(closed(&mut l).await, "MP3 listener not fed Ogg");
    // Its reconnect lands on the fallback, with the right Content-Type.
    let (head, _l) = listen(srv.addr, "/live", false).await;
    assert!(head.contains("Content-Type: audio/ogg\r\n"), "{head}");
    autodj.abort();
}

/// Splits an ICY stream with `metaint` into audio and blocks (as text, empty for `0x00`),
/// checking each block sits exactly every `metaint` audio bytes.
fn deinterleave(stream: &[u8], metaint: usize) -> (Vec<u8>, Vec<String>) {
    let (mut audio, mut blocks) = (Vec::new(), Vec::new());
    let mut rest = stream;
    loop {
        let take = metaint.min(rest.len());
        audio.extend_from_slice(&rest[..take]);
        rest = &rest[take..];
        if rest.is_empty() {
            return (audio, blocks);
        }
        let len = 1 + usize::from(rest[0]) * 16;
        if rest.len() < len {
            return (audio, blocks);
        }
        let text = String::from_utf8_lossy(&rest[1..len]);
        blocks.push(text.trim_end_matches('\0').to_owned());
        rest = &rest[len..];
    }
}

#[tokio::test]
async fn icy_framing_and_titles_follow_the_switch() {
    let srv = start().await;
    srv.mounts
        .update_metadata("/live", Metadata::from_song("Live - Show"));
    srv.mounts
        .update_metadata("/autodj", Metadata::from_song("Auto - DJ"));
    let autodj = mp3_source(&srv, "/autodj", 0xBB).await;
    let live = mp3_source(&srv, "/live", 0xAA).await;
    let (head, mut l) = listen(srv.addr, "/live", true).await;
    assert!(head.contains("icy-metaint:1000\r\n"), "{head}");
    let mut got = Vec::new();
    let audio_ends_with =
        |fill: u8| move |b: &[u8]| ends_with_fill(fill, 4)(&deinterleave(b, 1000).0);
    read_until(&mut l, &mut got, audio_ends_with(0xAA)).await;
    stop(&srv, "/live", live).await;
    read_until(&mut l, &mut got, audio_ends_with(0xBB)).await;
    let live = mp3_source(&srv, "/live", 0xCC).await;
    read_until(&mut l, &mut got, audio_ends_with(0xCC)).await;

    let (audio, blocks) = deinterleave(&got, 1000);
    assert_eq!(
        runs(&mp3_fills(&audio)),
        [0xAA, 0xBB, 0xCC],
        "clean audio around the blocks"
    );
    let titles: Vec<&str> = blocks
        .iter()
        .map(String::as_str)
        .filter(|b| !b.is_empty())
        .collect();
    assert_eq!(
        titles,
        [
            "StreamTitle='Live - Show';",
            "StreamTitle='Auto - DJ';",
            // The first live session's title ended with it; the new one has none yet.
            "StreamTitle='';"
        ],
        "each switch sends the new mount's title once"
    );
    live.abort();
    autodj.abort();
}
