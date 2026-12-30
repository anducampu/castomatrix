//! End to end with real ffmpeg: ffmpeg publishes MP3 over `PUT` and legacy
//! `SOURCE`, AAC (ADTS), and Opus, Vorbis and FLAC in Ogg over `PUT`; our client checks the
//! listener bytes are clean frames of that codec, and a second ffmpeg decodes the listener
//! stream without a single error. Native FLAC too. Ogg and FLAC listeners join seconds into
//! the stream, so they only decode if the server prepended the stream header.
//!
//! Titles with a real client: an ffmpeg listener reads the ICY title of an MP3 and an
//! AAC mount and decodes through title changes without an error (a metadata block at the wrong
//! offset would corrupt its decode), and decodes Opus, Vorbis and FLAC in Ogg across the new chain
//! each title change starts.
//!
//! Skipped when ffmpeg isn't installed, unless `CMX_REQUIRE_FFMPEG` is set (CI sets it, so a
//! missing ffmpeg fails there instead of silently skipping).

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::process::Stdio;
use std::sync::Arc;
use std::time::Duration;

use cmx_codec::adts::AdtsSplitter;
use cmx_codec::flac::{FlacEvent, FlacSplitter};
use cmx_codec::mp3::Mp3Splitter;
use cmx_core::config::{Config, ListenAddress};
use cmx_ogg::{OggCodec, OggEvent, OggSplitter};
use cmx_server::{Mounts, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::process::{Child, Command};
use tokio::sync::oneshot;

const PASSWORD: &str = "a-long-source-password";

/// True if the test should run; panics if ffmpeg is required but missing.
fn have_ffmpeg() -> bool {
    let found = std::process::Command::new("ffmpeg")
        .arg("-version")
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .status()
        .is_ok_and(|s| s.success());
    if !found {
        assert!(
            std::env::var_os("CMX_REQUIRE_FFMPEG").is_none(),
            "CMX_REQUIRE_FFMPEG is set but ffmpeg was not found"
        );
        eprintln!("skipping: ffmpeg not found");
    }
    found
}

async fn start() -> (SocketAddr, Arc<Mounts>, oneshot::Sender<()>) {
    let cfg = Config::parse(
        "[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/live\"\nsource_password_env = \"PW\"\n\
         [[mount]]\npath = \"/other\"\nsource_password_env = \"PW\"\n[server]\nadmin_password_env = \"PW\"\n",
    )
    .unwrap();
    let server = Server::bind_with_env(cfg, |v| (v == "PW").then(|| PASSWORD.to_owned()))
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

#[derive(Clone, Copy, PartialEq)]
enum Kind {
    Mp3,
    Mp3Legacy,
    Aac,
    Opus,
    Vorbis,
    OggFlac,
    Flac,
}

impl Kind {
    fn ogg(self) -> Option<OggCodec> {
        match self {
            Self::Opus => Some(OggCodec::Opus),
            Self::Vorbis => Some(OggCodec::Vorbis),
            Self::OggFlac => Some(OggCodec::Flac),
            _ => None,
        }
    }

    /// Streams with a codec header: listeners join late to prove it is prepended.
    fn has_header(self) -> bool {
        self.ogg().is_some() || self == Self::Flac
    }
}

/// ffmpeg publishing a tone in real time (8 s, or 15 s for Ogg).
fn publish(addr: SocketAddr, kind: Kind) -> Child {
    publish_for(addr, kind, if kind.has_header() { 15 } else { 8 })
}

/// ffmpeg publishing a tone in real time for `secs` seconds.
fn publish_for(addr: SocketAddr, kind: Kind, secs: u32) -> Child {
    publish_tone(addr, kind, secs, "/live", 440)
}

fn publish_tone(addr: SocketAddr, kind: Kind, secs: u32, mount: &str, hz: u32) -> Child {
    // One string per codec, split on spaces, so formatting can't scatter the arguments.
    let codec = match kind {
        Kind::Mp3 | Kind::Mp3Legacy => "-c:a libmp3lame -b:a 128k -content_type audio/mpeg -f mp3",
        Kind::Aac => "-c:a aac -b:a 96k -content_type audio/aac -f adts",
        Kind::Opus => "-c:a libopus -b:a 64k -content_type audio/ogg -f ogg",
        Kind::Vorbis => "-c:a libvorbis -b:a 96k -content_type audio/ogg -f ogg",
        Kind::OggFlac => "-c:a flac -content_type audio/ogg -f ogg",
        Kind::Flac => "-c:a flac -content_type audio/flac -f flac",
    };
    let legacy = if kind == Kind::Mp3Legacy { "1" } else { "0" };
    Command::new("ffmpeg")
        .args(["-hide_banner", "-loglevel", "error", "-nostdin", "-re"])
        .args([
            "-f",
            "lavfi",
            "-i",
            &format!("sine=frequency={hz}:sample_rate=44100"),
            "-t",
            // Ogg tests join 3 s in and pages are ~1 s long: give them a longer stream.
            &secs.to_string(),
        ])
        .args(codec.split(' '))
        .args(["-legacy_icecast", legacy])
        .arg(format!("icecast://source:{PASSWORD}@{addr}{mount}"))
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .expect("spawn ffmpeg")
}

async fn wait_live(mounts: &Mounts) {
    for _ in 0..500 {
        let st = mounts.stats("/live").unwrap();
        if st.content_type.is_some() && st.ring.media_time >= Duration::from_millis(500) {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("ffmpeg never went live: {:?}", mounts.stats("/live"));
}

/// Reads `n` body bytes from a listener connection.
async fn listen_bytes(addr: SocketAddr, n: usize) -> (String, Vec<u8>) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /live HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    let head_end = loop {
        if let Some(i) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
            break i + 4;
        }
        let k = tokio::time::timeout_at(deadline, s.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(k > 0);
        buf.extend_from_slice(&chunk[..k]);
    };
    while buf.len() < head_end + n {
        let k = tokio::time::timeout_at(deadline, s.read(&mut chunk))
            .await
            .unwrap()
            .unwrap();
        assert!(k > 0, "stream ended early");
        buf.extend_from_slice(&chunk[..k]);
    }
    let head = String::from_utf8(buf[..head_end].to_vec()).unwrap();
    (head, buf[head_end..head_end + n].to_vec())
}

/// A second ffmpeg decodes 2 s of the listener stream; any decode error fails the test.
async fn decode_with_ffmpeg(addr: SocketAddr) {
    let out = tokio::time::timeout(
        Duration::from_secs(20),
        Command::new("ffmpeg")
            .args(["-hide_banner", "-nostdin", "-v", "error"])
            .args([
                "-i",
                &format!("http://{addr}/live"),
                "-t",
                "2",
                "-f",
                "null",
                "-",
            ])
            .kill_on_drop(true)
            .output(),
    )
    .await
    .expect("decoder hung")
    .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(out.status.success(), "decoder failed: {stderr}");
    assert!(
        stderr.trim().is_empty(),
        "decoder reported errors: {stderr}"
    );
}

/// The listener bytes must be clean frames of the published codec.
fn check_frames(kind: Kind, head: &str, bytes: &[u8]) {
    if let Some(expected) = kind.ogg() {
        assert!(head.contains("Content-Type: audio/ogg\r\n"), "{head}");
        assert!(bytes.starts_with(b"OggS"), "starts with a page");
        let mut splitter = OggSplitter::new();
        let mut events = Vec::new();
        splitter
            .feed(bytes, &mut events)
            .expect("valid Ogg for listeners");
        assert_eq!(splitter.dropped(), Default::default(), "junk or bad CRCs");
        let Some(OggEvent::Header { codec, .. }) = events.first() else {
            panic!(
                "a mid-stream listener must get the header pages first: {:?}",
                events.first()
            );
        };
        assert_eq!(*codec, expected);
        let audio = events
            .iter()
            .filter(|e| matches!(e, OggEvent::Audio { .. }))
            .count();
        assert!(audio >= 1, "{audio} audio pages");
        // ffmpeg sends about 1 s on a page, which VLC can't play through a new chain. The first page after the header has no
        // position before it to count from, as the listener came in mid-stream.
        let long = events.iter().skip(2).find(
            |e| matches!(e, OggEvent::Audio { duration, .. } if *duration > Duration::from_millis(250)),
        );
        assert!(long.is_none(), "a long page: {long:?}");
        return;
    }
    if kind == Kind::Flac {
        assert!(head.contains("Content-Type: audio/flac\r\n"), "{head}");
        assert!(
            bytes.starts_with(b"fLaC"),
            "a mid-stream listener must get the stream header"
        );
        let mut splitter = FlacSplitter::new();
        let mut events = Vec::new();
        splitter
            .feed(bytes, &mut events)
            .expect("valid FLAC for listeners");
        assert_eq!(splitter.junk(), 0, "junk in the listener stream");
        assert!(matches!(
            events.first(),
            Some(FlacEvent::Header {
                sample_rate: 44_100,
                ..
            })
        ));
        let audio = events
            .iter()
            .filter(|e| matches!(e, FlacEvent::Audio(_)))
            .count();
        assert!(audio >= 3, "{audio} frames");
        return;
    }
    assert_eq!(bytes[0], 0xFF, "starts on a frame boundary");
    match kind {
        Kind::Aac => {
            assert!(head.contains("Content-Type: audio/aac\r\n"), "{head}");
            let mut splitter = AdtsSplitter::new();
            let mut frames = Vec::new();
            splitter.feed(bytes, &mut frames);
            assert_eq!(
                splitter.dropped(),
                cmx_codec::Dropped::default(),
                "junk in the stream"
            );
            assert!(frames.len() > 80, "{} frames", frames.len());
            assert!(
                frames
                    .iter()
                    .all(|f| f.header.sample_rate == 44_100 && f.header.profile == 1),
                "AAC-LC at 44.1 kHz"
            );
        }
        Kind::Opus | Kind::Vorbis | Kind::OggFlac | Kind::Flac => unreachable!("handled above"),
        Kind::Mp3 | Kind::Mp3Legacy => {
            assert!(head.contains("Content-Type: audio/mpeg\r\n"), "{head}");
            let mut splitter = Mp3Splitter::new();
            let mut frames = Vec::new();
            splitter.feed(bytes, &mut frames);
            let d = splitter.dropped();
            assert_eq!(d.junk, 0, "junk in the listener stream");
            assert_eq!(d.tags, 0, "tags must not reach listeners");
            assert_eq!(d.non_audio, 0, "Xing/Info must not reach listeners");
            assert!(frames.len() > 60, "{} frames", frames.len());
            assert!(
                frames
                    .iter()
                    .all(|f| f.header.bitrate_kbps == 128 && f.header.sample_rate == 44_100)
            );
        }
    }
}

async fn run(kind: Kind) {
    if !have_ffmpeg() {
        return;
    }
    let (addr, mounts, _stop) = start().await;
    let mut source = publish(addr, kind);
    wait_live(&mounts).await;
    if kind.has_header() {
        // Join well after the start, so the original header is long gone from the burst.
        tokio::time::sleep(Duration::from_secs(3)).await;
    }

    let want = match kind {
        Kind::Flac => 120_000,
        k if k.has_header() => 15_000,
        _ => 30_000,
    };
    let (head, bytes) = listen_bytes(addr, want).await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    check_frames(kind, &head, &bytes);

    decode_with_ffmpeg(addr).await;

    let _ = source.start_kill();
    let status = source.wait().await.unwrap();
    let mut err = String::new();
    if let Some(mut e) = source.stderr.take() {
        let _ = e.read_to_string(&mut err).await;
    }
    // Killed by us (no exit code) or finished cleanly; ffmpeg must not have reported errors.
    assert!(
        status.code().is_none_or(|c| c == 0),
        "publisher: {status} {err}"
    );
}

#[tokio::test]
async fn ffmpeg_put_to_listener() {
    run(Kind::Mp3).await;
}

#[tokio::test]
async fn ffmpeg_legacy_source_to_listener() {
    run(Kind::Mp3Legacy).await;
}

#[tokio::test]
async fn ffmpeg_aac_put_to_listener() {
    run(Kind::Aac).await;
}

#[tokio::test]
async fn ffmpeg_ogg_opus_mid_stream_join() {
    run(Kind::Opus).await;
}

#[tokio::test]
async fn ffmpeg_ogg_vorbis_mid_stream_join() {
    run(Kind::Vorbis).await;
}

#[tokio::test]
async fn ffmpeg_ogg_flac_mid_stream_join() {
    run(Kind::OggFlac).await;
}

#[tokio::test]
async fn ffmpeg_native_flac_mid_stream_join() {
    run(Kind::Flac).await;
}

/// Sets the mount's title with `updinfo`, as encoders do.
async fn updinfo(addr: SocketAddr, song: &str) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    // base64("source:a-long-source-password")
    let req = format!(
        "GET /admin/metadata?mode=updinfo&mount=/live&song={} HTTP/1.1\r\nHost: test\r\n\
         Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\nConnection: close\r\n\r\n",
        song.replace(' ', "%20")
    );
    s.write_all(req.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    s.read_to_end(&mut answer).await.unwrap();
    let answer = String::from_utf8_lossy(&answer);
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
}

/// What an ffmpeg listener saw in `secs` seconds of the mount: its log (verbose), decode errors
/// and samples decoded, as ffmpeg reports them at the end.
async fn ffmpeg_listen(addr: SocketAddr, icy: bool, secs: u32) -> (String, u64, u64) {
    let mut cmd = Command::new("ffmpeg");
    cmd.args(["-hide_banner", "-nostdin", "-v", "verbose"]);
    if icy {
        cmd.args(["-icy", "1"]);
    }
    let out = tokio::time::timeout(
        Duration::from_secs(u64::from(secs) + 15),
        cmd.args([
            "-i",
            &format!("http://{addr}/live"),
            "-t",
            &secs.to_string(),
        ])
        .args(["-f", "null", "-"])
        .kill_on_drop(true)
        .output(),
    )
    .await
    .expect("ffmpeg listener hung")
    .unwrap();
    let log = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(out.status.success(), "ffmpeg listener failed: {log}");
    // "[in#0/mp3 @ …] Input stream #0:0 (audio): … frames decoded; 0 decode errors (264960 samples);"
    let line = log
        .lines()
        .find(|l| l.contains("Input stream #0:0") && l.contains("decode errors"))
        .unwrap_or_else(|| panic!("no decoder summary in: {log}"));
    let number_before = |marker: &str| -> u64 {
        let end = line.find(marker).unwrap();
        let start = line[..end]
            .trim_end()
            .rfind([' ', '('])
            .map_or(0, |i| i + 1);
        line[start..end].trim().parse().unwrap()
    };
    (
        log.clone(),
        number_before(" decode errors"),
        number_before(" samples)"),
    )
}

/// Two title changes during six seconds of listening decode cleanly. With `title_shown`, the
/// title set before the listener connects is also the one ffmpeg reports. Not for AAC: ffmpeg's
/// ADTS probe reads a few KB, less than one `icy-metaint` interval, before it prints the
/// metadata (observed, ffmpeg 6.1); where the blocks sit is checked byte by byte in `icy.rs`.
async fn icy_titles(kind: Kind, rate: u64, title_shown: bool) {
    if !have_ffmpeg() {
        return;
    }
    let (addr, mounts, _stop) = start().await;
    let _source = publish_for(addr, kind, 12);
    wait_live(&mounts).await;
    updinfo(addr, "First Title").await;
    let changes = tokio::spawn(async move {
        for title in ["Second Title", "Third Title"] {
            tokio::time::sleep(Duration::from_secs(2)).await;
            updinfo(addr, title).await;
        }
    });
    let (log, errors, samples) = ffmpeg_listen(addr, true, 6).await;
    changes.await.unwrap();
    assert!(
        !title_shown
            || log
                .lines()
                .any(|l| l.trim_start().starts_with("StreamTitle") && l.ends_with(": First Title")),
        "no StreamTitle in: {log}"
    );
    assert!(log.contains("icy-metadata    : 1"), "{log}");
    assert_eq!(errors, 0, "{log}");
    // Six seconds requested; at least 5.5 decoded, so the stream didn't break off at a block.
    assert!(samples >= rate * 11 / 2, "{samples} samples: {log}");
}

#[tokio::test]
async fn ffmpeg_listener_reads_mp3_icy_titles() {
    icy_titles(Kind::Mp3, 44_100, true).await;
}

#[tokio::test]
async fn ffmpeg_listener_reads_aac_icy_titles() {
    icy_titles(Kind::Aac, 44_100, false).await;
}

/// Ogg pages that begin a logical stream (BOS flag), counted in `bytes`.
fn bos_pages(bytes: &[u8]) -> usize {
    bytes
        .windows(6)
        .filter(|w| &w[..4] == b"OggS" && w[4] == 0 && w[5] & 0x02 != 0)
        .count()
}

/// A title change starts a new Ogg chain: a raw listener sees two chains, and an ffmpeg
/// listener decodes across the boundary without an error or a stop.
async fn ogg_chain(kind: Kind) {
    if !have_ffmpeg() {
        return;
    }
    let (addr, mounts, _stop) = start().await;
    let _source = publish_for(addr, kind, 15);
    wait_live(&mounts).await;
    let raw = tokio::spawn(async move { listen_bytes_for(addr, Duration::from_secs(7)).await });
    let change = tokio::spawn(async move {
        tokio::time::sleep(Duration::from_secs(3)).await;
        updinfo(addr, "Chain Two").await;
    });
    let (log, errors, samples) = ffmpeg_listen(addr, false, 8).await;
    change.await.unwrap();
    let bytes = raw.await.unwrap();
    assert!(
        bos_pages(&bytes) >= 2,
        "no new chain in the stream ({} BOS pages)",
        bos_pages(&bytes)
    );
    assert_eq!(errors, 0, "{log}");
    let rate = if kind == Kind::Opus { 48_000 } else { 44_100 };
    assert!(samples >= rate * 15 / 2, "{samples} samples: {log}");
}

/// Body bytes a listener receives during `d`.
async fn listen_bytes_for(addr: SocketAddr, d: Duration) -> Vec<u8> {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(b"GET /live HTTP/1.1\r\nHost: test\r\n\r\n")
        .await
        .unwrap();
    let mut buf = Vec::new();
    let mut chunk = vec![0u8; 16 * 1024];
    let end = tokio::time::Instant::now() + d;
    while let Ok(r) = tokio::time::timeout_at(end, s.read(&mut chunk)).await {
        let k = r.unwrap();
        if k == 0 {
            break;
        }
        buf.extend_from_slice(&chunk[..k]);
    }
    buf
}

#[tokio::test]
async fn ffmpeg_decodes_opus_across_a_title_chain() {
    ogg_chain(Kind::Opus).await;
}

#[tokio::test]
async fn ffmpeg_decodes_vorbis_across_a_title_chain() {
    ogg_chain(Kind::Vorbis).await;
}

#[tokio::test]
async fn ffmpeg_decodes_ogg_flac_across_a_title_chain() {
    ogg_chain(Kind::OggFlac).await;
}

/// Every codec through two servers, the second relaying from the first: what comes out decodes, and
/// a title set on the first arrives on the second.
#[tokio::test]
async fn ffmpeg_decodes_what_a_relay_pulls() {
    if !have_ffmpeg() {
        return;
    }
    let one = |kind: Kind| async move {
        let (origin, first, _stop1) = start().await;
        let mut encoder = publish_for(origin, kind, 20);
        wait_live(&first).await;
        let cfg = Config::parse(&format!(
            "[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/live\"\n\
             [mount.relay]\nurl = \"http://{origin}/live\"\n"
        ))
        .unwrap();
        let server = Server::bind_with_env(cfg, |_| None).await.unwrap();
        let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
            panic!("tcp expected");
        };
        let second = server.mounts();
        let (_stop2, rx) = oneshot::channel::<()>();
        tokio::spawn(server.run(async move {
            let _ = rx.await;
        }));
        wait_live(&second).await;
        let title = async {
            tokio::time::sleep(Duration::from_secs(1)).await;
            updinfo(origin, "Artist - Relayed").await;
            // Native FLAC has no way to carry a new title.
            if kind == Kind::Flac {
                return;
            }
            let arrived = async {
                while second.current_title("/live").as_deref() != Some("Artist - Relayed") {
                    tokio::time::sleep(Duration::from_millis(20)).await;
                }
            };
            tokio::time::timeout(Duration::from_secs(8), arrived)
                .await
                .expect("the title");
        };
        // Clean before the title, and no decode error across it.
        decode_with_ffmpeg(addr).await;
        let ((log, errors, _), ()) = tokio::join!(ffmpeg_listen(addr, false, 5), title);
        assert_eq!(errors, 0, "{log}");
        let _ = encoder.kill().await;
    };
    tokio::join!(
        one(Kind::Mp3),
        one(Kind::Aac),
        one(Kind::Opus),
        one(Kind::Vorbis),
        one(Kind::OggFlac),
        one(Kind::Flac),
    );
}

/// The tone that is heard in each tenth of a second, from how often it crosses zero.
fn tones(pcm: &[u8]) -> Vec<u32> {
    let samples: Vec<i16> = pcm
        .chunks_exact(2)
        .map(|b| i16::from_le_bytes([b[0], b[1]]))
        .collect();
    samples
        .chunks_exact(4410)
        .map(|part| {
            let ups = part.windows(2).filter(|w| w[0] < 0 && w[1] >= 0).count();
            u32::try_from(ups).unwrap() * 10
        })
        .collect()
}

/// A listener that is moved to another mount goes on decoding: first one tone, then the other,
/// with at most a short part in between that is neither.
async fn moved(kind: Kind) {
    if !have_ffmpeg() {
        return;
    }
    let (addr, mounts, _stop) = start().await;
    let _a = publish_tone(addr, kind, 20, "/live", 440);
    let _b = publish_tone(addr, kind, 20, "/other", 1000);
    let wait = async {
        while !["/live", "/other"]
            .iter()
            .all(|m| mounts.stats(m).is_some_and(|s| s.content_type.is_some()))
        {
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(10), wait)
        .await
        .unwrap();
    let listener = Command::new("ffmpeg")
        .args(["-hide_banner", "-loglevel", "error", "-nostdin", "-xerror"])
        .args(["-i", &format!("http://{addr}/live"), "-t", "8"])
        .args(["-ac", "1", "-ar", "44100", "-f", "s16le", "-"])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .unwrap();
    let ask = async {
        tokio::time::sleep(Duration::from_secs(3)).await;
        let mut s = TcpStream::connect(addr).await.unwrap();
        // admin:a-long-source-password
        let request = "GET /admin/moveclients?mount=/live&destination=/other HTTP/1.0\r\n\
                       Authorization: Basic YWRtaW46YS1sb25nLXNvdXJjZS1wYXNzd29yZA==\r\n\r\n";
        s.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).await.unwrap();
        assert!(answer.contains("/live to /other: 1<"), "{answer}");
    };
    let done = tokio::time::timeout(Duration::from_secs(30), listener.wait_with_output());
    let ((), out) = tokio::join!(ask, done);
    let out = out.unwrap().unwrap();
    let errors = String::from_utf8_lossy(&out.stderr);
    // ffmpeg gives the first frame of every new chain of Ogg FLAC the time of the one before, also
    // when only the title changed (observed, 2026-12-31), and says so. Nothing is lost.
    let mut errors = errors.lines().filter(|l| {
        let known = kind == Kind::OggFlac && l.contains("non monotonically increasing dts");
        !known && !l.trim().is_empty()
    });
    assert!(out.status.success());
    assert_eq!(errors.next(), None);
    let tones = tones(&out.stdout);
    let is = |hz: u32, t: &u32| t.abs_diff(hz) <= 20;
    let first = tones.iter().filter(|t| is(440, t)).count();
    let then = tones.iter().rev().take_while(|t| is(1000, t)).count();
    assert!(first >= 10 && then >= 10, "{tones:?}");
    assert!(tones.len() - first - then <= 4, "{tones:?}");
}

#[tokio::test]
async fn ffmpeg_decodes_mp3_when_moved() {
    moved(Kind::Mp3).await;
}

#[tokio::test]
async fn ffmpeg_decodes_aac_when_moved() {
    moved(Kind::Aac).await;
}

#[tokio::test]
async fn ffmpeg_decodes_opus_when_moved() {
    moved(Kind::Opus).await;
}

#[tokio::test]
async fn ffmpeg_decodes_vorbis_when_moved() {
    moved(Kind::Vorbis).await;
}

#[tokio::test]
async fn ffmpeg_decodes_ogg_flac_when_moved() {
    moved(Kind::OggFlac).await;
}
