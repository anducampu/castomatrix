//! ICY in-band metadata over real sockets: `icy-metaint`, blocks at exact byte
//! offsets, the first block carrying the current title, `0x00` blocks until it changes, MP3 and
//! AAC only, and the source's `ice-*` headers reaching listeners.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_codec::adts::AdtsSplitter;
use cmx_codec::mp3::Mp3Splitter;
use cmx_core::config::{Config, ListenAddress};
use cmx_meta::Metadata;
use cmx_ogg::page::{FLAG_BOS, build_page, lacing_for};
use cmx_server::{Mounts, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";
const METAINT: usize = 1000;

async fn start() -> (SocketAddr, Arc<Mounts>, oneshot::Sender<()>) {
    // `source_password_env` is per mount (it can't go in [defaults.mount]).
    let cfg = Config::parse(&format!(
        r#"
[server]
name = "Station"
[defaults.mount]
metaint = {METAINT}
[[listen]]
address = "127.0.0.1:0"
[[mount]]
path = "/mp3"
source_password_env = "PW"
[[mount]]
path = "/aac"
source_password_env = "PW"
[[mount]]
path = "/ogg"
source_password_env = "PW"
[[mount]]
path = "/ice"
source_password_env = "PW"
icy_genre = "Config Genre"
[[mount]]
path = "/legacy"
source_password_env = "PW"
icy_latin1 = true
"#
    ))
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

fn mp3_frame(i: usize) -> Vec<u8> {
    let pad = i % 3 == 1;
    let mut f = vec![0xFF, 0xFB, 0x90 | if pad { 2 } else { 0 }, 0x00];
    f.resize(if pad { 418 } else { 417 }, (i % 200) as u8 + 1);
    f
}

fn adts_frame(i: usize) -> Vec<u8> {
    let len = 371;
    let mut f = vec![0u8; len];
    f[0] = 0xFF;
    f[1] = 0xF1;
    f[2] = (1 << 6) | (4 << 2);
    f[3] = (2 << 6) | ((len >> 11) as u8 & 0x03);
    f[4] = (len >> 3) as u8;
    f[5] = ((len & 0x07) as u8) << 5 | 0x1F;
    f[6] = 0xFC;
    for (j, b) in f.iter_mut().enumerate().skip(7) {
        *b = ((i + j) % 200) as u8 + 1;
    }
    f
}

/// A source on `mount` sending `frame(i)` two at a time every ~50 ms, after `preload`.
async fn source(
    addr: SocketAddr,
    mount: &str,
    extra_headers: &str,
    preload: Vec<u8>,
    frame: fn(usize) -> Vec<u8>,
) -> (oneshot::Sender<()>, JoinHandle<()>) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("PUT {mount} HTTP/1.1\r\n{AUTH}{extra_headers}\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    s.read_exact(&mut ok).await.unwrap();
    s.write_all(&preload).await.unwrap();
    let (tx, mut rx) = oneshot::channel::<()>();
    let task = tokio::spawn(async move {
        let mut i = 0;
        let mut tick = tokio::time::interval(Duration::from_millis(50));
        loop {
            tokio::select! {
                _ = &mut rx => break,
                _ = tick.tick() => {
                    let mut two = frame(i);
                    two.extend(frame(i + 1));
                    i += 2;
                    if s.write_all(&two).await.is_err() { break; }
                }
            }
        }
    });
    (tx, task)
}

async fn wait_live(mounts: &Mounts, mount: &str) {
    for _ in 0..300 {
        let st = mounts.stats(mount).unwrap();
        if st.content_type.is_some() && st.ring.head > 0 {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("{mount} not live");
}

async fn listen(addr: SocketAddr, mount: &str, icy: bool) -> (String, Vec<u8>, TcpStream) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let icy = if icy { "Icy-MetaData: 1\r\n" } else { "" };
    s.write_all(format!("GET {mount} HTTP/1.1\r\n{icy}\r\n").as_bytes())
        .await
        .unwrap();
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            let head = String::from_utf8(buf[..i + 4].to_vec()).unwrap();
            return (head, buf[i + 4..].to_vec(), s);
        }
        let n = tokio::time::timeout(Duration::from_secs(5), s.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(n > 0);
        buf.extend_from_slice(&chunk[..n]);
    }
}

async fn read_more(s: &mut TcpStream, mut have: Vec<u8>, n: usize) -> Vec<u8> {
    let mut chunk = vec![0u8; 16 * 1024];
    while have.len() < n {
        let k = tokio::time::timeout(Duration::from_secs(5), s.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(k > 0);
        have.extend_from_slice(&chunk[..k]);
    }
    have
}

/// Splits an ICY stream into audio and blocks; panics if a block isn't where it must be.
fn deinterleave(stream: &[u8]) -> (Vec<u8>, Vec<Vec<u8>>) {
    let mut audio = Vec::new();
    let mut blocks = Vec::new();
    let mut rest = stream;
    loop {
        let take = METAINT.min(rest.len());
        audio.extend_from_slice(&rest[..take]);
        rest = &rest[take..];
        if rest.is_empty() {
            return (audio, blocks);
        }
        let len = 1 + usize::from(rest[0]) * 16;
        if rest.len() < len {
            return (audio, blocks); // partial block at the end of what we read
        }
        blocks.push(rest[..len].to_vec());
        rest = &rest[len..];
    }
}

fn text(block: &[u8]) -> String {
    String::from_utf8_lossy(&block[1..])
        .trim_end_matches('\0')
        .to_owned()
}

#[tokio::test]
async fn blocks_at_exact_offsets_title_first_then_zero_then_new_title() {
    let (addr, mounts, _stop) = start().await;
    let (_s, _t) = source(
        addr,
        "/mp3",
        "",
        (0..20).flat_map(mp3_frame).collect(),
        mp3_frame,
    )
    .await;
    wait_live(&mounts, "/mp3").await;
    mounts
        .update_metadata("/mp3", Metadata::from_song("Guns N' Roses - Don't Cry"))
        .unwrap();

    let (head, rest, mut s) = listen(addr, "/mp3", true).await;
    assert!(
        head.contains(&format!("icy-metaint:{METAINT}\r\n")),
        "{head}"
    );
    let first = read_more(&mut s, rest, 6 * (METAINT + 1) + 64).await;
    let (audio, blocks) = deinterleave(&first);
    // Observed Icecast bytes: apostrophes unescaped inside the quotes.
    assert_eq!(text(&blocks[0]), "StreamTitle='Guns N' Roses - Don't Cry';");
    assert!(
        blocks[1..].iter().all(|b| b == &[0u8]),
        "zero blocks until it changes"
    );
    // Between the blocks it is clean MP3.
    let mut splitter = Mp3Splitter::new();
    let mut frames = Vec::new();
    splitter.feed(&audio, &mut frames);
    assert_eq!(
        splitter.dropped().junk,
        0,
        "audio corrupted by misplaced blocks"
    );

    mounts
        .update_metadata("/mp3", Metadata::from_song("New - Song"))
        .unwrap();
    let target = first.len() + 30 * (METAINT + 1);
    let more = read_more(&mut s, first, target).await;
    let (_, blocks) = deinterleave(&more);
    let titles: Vec<String> = blocks
        .iter()
        .filter(|b| b.len() > 1)
        .map(|b| text(b))
        .collect();
    assert_eq!(
        titles,
        [
            "StreamTitle='Guns N' Roses - Don't Cry';",
            "StreamTitle='New - Song';"
        ],
        "each title exactly once"
    );
}

#[tokio::test]
async fn no_title_yet_gives_empty_blocks() {
    let (addr, mounts, _stop) = start().await;
    let (_s, _t) = source(
        addr,
        "/mp3",
        "",
        (0..20).flat_map(mp3_frame).collect(),
        mp3_frame,
    )
    .await;
    wait_live(&mounts, "/mp3").await;
    let (_, rest, mut s) = listen(addr, "/mp3", true).await;
    let data = read_more(&mut s, rest, 4 * (METAINT + 1)).await;
    let (_, blocks) = deinterleave(&data);
    assert!(
        !blocks.is_empty() && blocks.iter().all(|b| b == &[0u8]),
        "{blocks:?}"
    );
}

#[tokio::test]
async fn aac_gets_icy_too() {
    let (addr, mounts, _stop) = start().await;
    let (_s, _t) = source(
        addr,
        "/aac",
        "Content-Type: audio/aac\r\n",
        (0..20).flat_map(adts_frame).collect(),
        adts_frame,
    )
    .await;
    wait_live(&mounts, "/aac").await;
    mounts
        .update_metadata("/aac", Metadata::from_song("AAC - Title"))
        .unwrap();
    let (head, rest, mut s) = listen(addr, "/aac", true).await;
    assert!(head.contains("Content-Type: audio/aac\r\n") && head.contains("icy-metaint:1000\r\n"));
    let data = read_more(&mut s, rest, 4 * (METAINT + 1) + 64).await;
    let (audio, blocks) = deinterleave(&data);
    assert_eq!(text(&blocks[0]), "StreamTitle='AAC - Title';");
    let mut splitter = AdtsSplitter::new();
    let mut frames = Vec::new();
    splitter.feed(&audio, &mut frames);
    assert_eq!(splitter.dropped().junk, 0);
}

#[tokio::test]
async fn ogg_never_gets_icy() {
    let (addr, mounts, _stop) = start().await;
    let mut head = b"OpusHead".to_vec();
    head.extend_from_slice(&[1, 2, 0x38, 0x01, 0x80, 0xBB, 0, 0, 0, 0, 0]);
    let tags = b"OpusTags\x04\x00\x00\x00test\x00\x00\x00\x00".to_vec();
    let mut pre = build_page(FLAG_BOS, Some(0), 1, 0, &lacing_for(head.len()), &head);
    pre.extend(build_page(0, Some(0), 1, 1, &lacing_for(tags.len()), &tags));
    fn page(i: usize) -> Vec<u8> {
        let i = u32::try_from(i).unwrap();
        build_page(
            0,
            Some(u64::from(i + 1) * 960),
            1,
            i + 2,
            &lacing_for(100),
            &[0xFC; 100],
        )
    }
    let (_s, _t) = source(addr, "/ogg", "Content-Type: audio/ogg\r\n", pre, page).await;
    wait_live(&mounts, "/ogg").await;
    mounts
        .update_metadata("/ogg", Metadata::from_song("Ogg - Title"))
        .unwrap();
    let (head, rest, mut s) = listen(addr, "/ogg", true).await;
    assert!(
        !head.contains("icy-metaint"),
        "ICY would corrupt Ogg pages: {head}"
    );
    let data = read_more(&mut s, rest, 3000).await;
    assert!(data.starts_with(b"OggS"));
    assert!(!data.windows(11).any(|w| w == b"StreamTitle"));
}

#[tokio::test]
async fn ice_headers_reach_listeners_with_config_overrides() {
    let (addr, mounts, _stop) = start().await;
    let headers = "ice-name: Source Name\r\nice-genre: Source Genre\r\nice-description: From the encoder\r\n\
                   ice-url: https://radio.example.com\r\nice-public: 1\r\nice-audio-info: ice-samplerate=44100;ice-bitrate=192;ice-channels=2\r\n";
    let (_s, _t) = source(
        addr,
        "/ice",
        headers,
        (0..20).flat_map(mp3_frame).collect(),
        mp3_frame,
    )
    .await;
    wait_live(&mounts, "/ice").await;
    let (head, _, _) = listen(addr, "/ice", false).await;
    for line in [
        "icy-description:From the encoder\r\n",
        "icy-genre:Config Genre\r\n", // mount config wins over the source
        "icy-name:Source Name\r\n",   // source wins over server.name
        "icy-pub:1\r\n",
        "icy-url:https://radio.example.com\r\n",
        "icy-br:192\r\n", // announced by the source (frames say 128)
    ] {
        assert!(head.contains(line), "missing {line:?} in\n{head}");
    }
}

#[tokio::test]
async fn latin1_mounts_send_transliterated_latin1_bytes() {
    let (addr, mounts, _stop) = start().await;
    let (_s, _t) = source(
        addr,
        "/legacy",
        "",
        (0..20).flat_map(mp3_frame).collect(),
        mp3_frame,
    )
    .await;
    wait_live(&mounts, "/legacy").await;
    mounts
        .update_metadata(
            "/legacy",
            Metadata::from_song("Ștefan Bănică – Crăciun fericit în Brașov"),
        )
        .unwrap();
    let (_, rest, mut s) = listen(addr, "/legacy", true).await;
    let got = read_more(&mut s, rest, 2 * (METAINT + 1) + 128).await;
    let (_, blocks) = deinterleave(&got);
    let raw: Vec<u8> = blocks[0][1..]
        .iter()
        .copied()
        .take_while(|&b| b != 0)
        .collect();
    // ș→s, ă→a, –→-; î is Latin-1 (0xEE) and stays one byte.
    assert_eq!(
        raw,
        b"StreamTitle='Stefan Banica - Craciun fericit \xeen Brasov';"
    );
    // The JSON channels keep the original UTF-8.
    assert_eq!(
        mounts.current_title("/legacy").as_deref(),
        Some("Ștefan Bănică – Crăciun fericit în Brașov")
    );
}
