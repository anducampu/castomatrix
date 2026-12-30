//! Titles from inside the source stream over real sockets: Ogg comments on the
//! source's own chains, ID3v2 in MP3 (leading and between frames), native FLAC files joined
//! end to end, API/updinfo priority, and the `inband_metadata` switch.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_meta::{Metadata, Origin};
use cmx_ogg::page::{FLAG_BOS, build_page, lacing_for};
use cmx_server::{Mounts, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";

async fn start(extra: &str) -> (SocketAddr, Arc<Mounts>, oneshot::Sender<()>) {
    let cfg = Config::parse(&format!(
        "[defaults.mount]\nmetadata_rate_limit = \"0s\"\n[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/live\"\nsource_password_env = \"PW\"\n{extra}\n"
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

async fn source(addr: SocketAddr) -> TcpStream {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(format!("PUT /live HTTP/1.1\r\n{AUTH}\r\n").as_bytes())
        .await
        .unwrap();
    let mut ok = [0u8; 19];
    s.read_exact(&mut ok).await.unwrap();
    s
}

fn comment_body(entries: &[&str]) -> Vec<u8> {
    let mut b = Vec::new();
    b.extend_from_slice(&4u32.to_le_bytes());
    b.extend_from_slice(b"test");
    b.extend_from_slice(&(entries.len() as u32).to_le_bytes());
    for e in entries {
        b.extend_from_slice(&(e.len() as u32).to_le_bytes());
        b.extend_from_slice(e.as_bytes());
    }
    b
}

/// An Ogg Opus chain with `serial`, its OpusTags carrying `entries`, and 10 audio pages.
fn opus_chain(serial: u32, entries: &[&str]) -> Vec<u8> {
    let mut head = b"OpusHead".to_vec();
    head.extend_from_slice(&[1, 2, 0x38, 0x01, 0x80, 0xBB, 0, 0, 0, 0, 0]);
    let mut tags = b"OpusTags".to_vec();
    tags.extend(comment_body(entries));
    let mut s = build_page(FLAG_BOS, Some(0), serial, 0, &lacing_for(head.len()), &head);
    s.extend(build_page(
        0,
        Some(0),
        serial,
        1,
        &lacing_for(tags.len()),
        &tags,
    ));
    for i in 0..10u32 {
        s.extend(build_page(
            0,
            Some(u64::from(i + 1) * 960),
            serial,
            i + 2,
            &lacing_for(100),
            &[0xFC; 100],
        ));
    }
    s
}

fn mp3(n: usize) -> Vec<u8> {
    (0..n)
        .flat_map(|_| {
            let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
            f.resize(417, 0x55);
            f
        })
        .collect()
}

/// An ID3v2.3 tag with TIT2/TPE1 (Latin-1) and some picture bytes after them.
fn id3(title: &str, artist: &str) -> Vec<u8> {
    let mut body = Vec::new();
    for (id, text) in [(b"TIT2", title), (b"TPE1", artist)] {
        let mut data = vec![0u8];
        data.extend(text.chars().map(|c| u8::try_from(u32::from(c)).unwrap()));
        body.extend_from_slice(id);
        body.extend_from_slice(&(data.len() as u32).to_be_bytes());
        body.extend_from_slice(&[0, 0]);
        body.extend(data);
    }
    body.extend_from_slice(b"APIC");
    body.extend_from_slice(&3000u32.to_be_bytes());
    body.extend_from_slice(&[0, 0]);
    body.extend(std::iter::repeat_n(0xFFu8, 3000));
    let n = body.len();
    let mut t = b"ID3\x03\x00\x00".to_vec();
    t.extend_from_slice(&[
        (n >> 21) as u8 & 0x7F,
        (n >> 14) as u8 & 0x7F,
        (n >> 7) as u8 & 0x7F,
        n as u8 & 0x7F,
    ]);
    t.extend(body);
    t
}

/// CRC-8 (polynomial 0x07) and CRC-16 (0x8005), MSB first, initial 0: FLAC frame checks.
fn flac_crc(data: &[u8], width: u32, poly: u32) -> u32 {
    let top = 1u32 << (width - 1);
    let mask = (1u32 << width) - 1;
    let mut c = 0u32;
    for &b in data {
        c ^= u32::from(b) << (width - 8);
        for _ in 0..8 {
            c = if c & top != 0 {
                (c << 1) ^ poly
            } else {
                c << 1
            } & mask;
        }
    }
    c
}

/// A native FLAC file: `fLaC`, STREAMINFO (44.1 kHz stereo 16-bit), a VORBIS_COMMENT block with
/// `entries`, then `frames` frames of 4096 samples with valid CRCs.
fn flac_file(entries: &[&str], frames: u8) -> Vec<u8> {
    let mut f = b"fLaC\x00\x00\x00\x22".to_vec();
    let mut si = [0u8; 34];
    si[10..14].copy_from_slice(&[0x0A, 0xC4, 0x42, 0xF0]);
    f.extend_from_slice(&si);
    let comment = comment_body(entries);
    f.push(0x84);
    f.extend_from_slice(&(comment.len() as u32).to_be_bytes()[1..]);
    f.extend(comment);
    for n in 0..frames {
        let mut fr = vec![0xFF, 0xF8, (12 << 4) | 9, (1 << 4) | (4 << 1), n];
        fr.push(flac_crc(&fr, 8, 0x07) as u8);
        fr.extend((0..500).map(|i| ((i * 31) as u8).wrapping_add(n) & 0x7F));
        let crc = flac_crc(&fr, 16, 0x8005) as u16;
        fr.extend_from_slice(&crc.to_be_bytes());
        f.extend(fr);
    }
    f
}

/// Waits for the current title to become `want`.
async fn title_becomes(mounts: &Mounts, want: &str) {
    for _ in 0..300 {
        if mounts.current_title("/live").as_deref() == Some(want) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("title is {:?}, not {want:?}", mounts.current_title("/live"));
}

fn origins(mounts: &Mounts) -> Vec<(String, Origin)> {
    mounts
        .metadata_history("/live")
        .unwrap()
        .into_iter()
        .map(|m| (m.display_title(), m.origin))
        .collect()
}

#[tokio::test]
async fn ogg_comments_on_source_chains() {
    let (addr, mounts, _stop) = start("").await;
    let mut src = source(addr).await;
    src.write_all(&opus_chain(
        1,
        &["ENCODER=x", "TITLE=Crăciun", "ARTIST=Ștefan"],
    ))
    .await
    .unwrap();
    title_becomes(&mounts, "Ștefan - Crăciun").await;
    // The source chains again with a new title; then once more with the same one (ignored).
    src.write_all(&opus_chain(2, &["TITLE=Next"]))
        .await
        .unwrap();
    title_becomes(&mounts, "Next").await;
    src.write_all(&opus_chain(3, &["title=Next"]))
        .await
        .unwrap();
    src.write_all(&opus_chain(4, &["ENCODER=only"]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        origins(&mounts),
        [
            ("Ștefan - Crăciun".to_owned(), Origin::Inband),
            ("Next".to_owned(), Origin::Inband)
        ]
    );
}

#[tokio::test]
async fn id3_tags_in_mp3_leading_and_between_frames() {
    let (addr, mounts, _stop) = start("").await;
    let mut src = source(addr).await;
    let mut stream = id3("Café", "Leading");
    stream.extend(mp3(20));
    src.write_all(&stream).await.unwrap();
    title_becomes(&mounts, "Leading - Café").await;
    let mut more = id3("Second", "Between");
    more.extend(mp3(20));
    src.write_all(&more).await.unwrap();
    title_becomes(&mounts, "Between - Second").await;
    assert!(origins(&mounts).iter().all(|(_, o)| *o == Origin::Inband));
}

#[tokio::test]
async fn native_flac_files_joined_end_to_end_title_each_file() {
    let (addr, mounts, _stop) = start("").await;
    let mut src = source(addr).await;
    src.write_all(&flac_file(&["TITLE=Eins", "ARTIST=Ștefan"], 6))
        .await
        .unwrap();
    title_becomes(&mounts, "Ștefan - Eins").await;
    // The next file, with its own stream header: its title, no junk.
    src.write_all(&flac_file(&["TITLE=Zwei ăîșț"], 6))
        .await
        .unwrap();
    title_becomes(&mounts, "Zwei ăîșț").await;
    assert!(origins(&mounts).iter().all(|(_, o)| *o == Origin::Inband));
}

#[tokio::test]
async fn api_and_updinfo_titles_win_for_the_session() {
    let (addr, mounts, _stop) = start("").await;
    let mut src = source(addr).await;
    src.write_all(&opus_chain(1, &["TITLE=From the stream"]))
        .await
        .unwrap();
    title_becomes(&mounts, "From the stream").await;
    mounts
        .update_metadata("/live", Metadata::from_song("Operator - Title"))
        .unwrap();
    src.write_all(&opus_chain(2, &["TITLE=Ignored now"]))
        .await
        .unwrap();
    tokio::time::sleep(Duration::from_millis(300)).await;
    assert_eq!(
        mounts.current_title("/live").as_deref(),
        Some("Operator - Title")
    );

    // A new source session starts fresh.
    drop(src);
    for _ in 0..300 {
        if !mounts.stats("/live").unwrap().source_connected {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    let mut src = source(addr).await;
    src.write_all(&opus_chain(5, &["TITLE=New session"]))
        .await
        .unwrap();
    title_becomes(&mounts, "New session").await;
}

#[tokio::test]
async fn inband_metadata_can_be_switched_off() {
    let (addr, mounts, _stop) = start("inband_metadata = false").await;
    let mut src = source(addr).await;
    let mut stream = id3("x", "y");
    stream.extend(mp3(20));
    src.write_all(&stream).await.unwrap();
    for _ in 0..300 {
        if mounts.stats("/live").unwrap().content_type.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(mounts.current_title("/live"), None);
}

/// `PATCH` or `DELETE` on the title of `/live`.
async fn change(addr: SocketAddr, method: &str, body: &str) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    let request = format!(
        "{method} /api/v1/mounts/live/metadata HTTP/1.1\r\n{AUTH}Content-Type: application/merge-patch+json\r\nContent-Length: {}\r\n\r\n{body}",
        body.len()
    );
    s.write_all(request.as_bytes()).await.unwrap();
    let mut answer = String::new();
    s.read_to_string(&mut answer).await.unwrap();
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

#[tokio::test]
async fn changing_or_clearing_a_title_does_not_silence_the_stream() {
    let (addr, mounts, _stop) = start("").await;
    let mut src = source(addr).await;
    let mut send = async |title: &str| {
        let mut part = id3(title, "Band");
        part.extend(mp3(20));
        src.write_all(&part).await.unwrap();
    };
    send("One").await;
    title_becomes(&mounts, "Band - One").await;
    change(addr, "PATCH", r#"{"title": "One (live)"}"#).await;
    title_becomes(&mounts, "Band - One (live)").await;
    // The same tag again is no news.
    send("One").await;
    tokio::time::sleep(Duration::from_millis(200)).await;
    title_becomes(&mounts, "Band - One (live)").await;
    send("Two").await;
    title_becomes(&mounts, "Band - Two").await;
    change(addr, "DELETE", "").await;
    assert_eq!(mounts.current_title("/live").unwrap_or_default(), "");
    send("Three").await;
    title_becomes(&mounts, "Band - Three").await;
}
