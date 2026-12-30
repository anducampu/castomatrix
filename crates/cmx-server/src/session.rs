//! A source session: reads a stream into a mount. The stream comes from an encoder
//! ([`crate::source`]) or from another server ([`crate::pull`]).
//!
//! The body (chunked, `Content-Length`, or raw until close) goes through codec detection
//! (from the bytes, not the headers), then the codec's frame splitter, then the chunker into
//! the mount's ring. The mount goes live, with a `Content-Type` for its codec, as soon as the
//! codec is known.

use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::{Bytes, BytesMut};
use cmx_codec::chunker::Chunker;
use cmx_codec::detect::{Detection, Detector};
use cmx_codec::flac::{FlacError, FlacEvent, FlacSplitter};
use cmx_codec::{AudioFrame, Codec, Splitter};
use cmx_core::ring::RingWriter;
use cmx_icy::chunked::{ChunkedDecoder, Progress};
use cmx_icy::deinterleave::{Deinterleaver, Part};
use cmx_icy::request::BodyFraming;
use cmx_icy::response::{self, ResponseHead};
use cmx_ogg::{OggCodec, OggError, OggEvent, OggSplitter, Rechainer};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt};
use tokio::sync::watch;
use tokio::time::timeout;

use crate::conn::Ctx;
use crate::mounts::{
    Kicked, LiveInfo, MetaState, MetadataUpdate, MountRuntime, SourceInfo, SourceSlot, StreamHeader,
};

/// A source that loses sync for this many bytes is no longer sending its codec; dropped.
const MAX_JUNK: u64 = 64 * 1024;
/// An Ogg source whose pages can't be relayed (no BOS page first, or none after an EOS) is
/// dropped after this many bytes: it would hold the mount and send nothing. Encoders then
/// reconnect and send their headers.
const MAX_IGNORED: u64 = 256 * 1024;
/// Opaque (unknown-format) relaying pushes a chunk at least this often, or at this size.
const OPAQUE_MAX_CHUNK: usize = 256 * 1024;
/// Bytes read from the socket per read call.
const READ_SIZE: usize = 16 * 1024;
/// Time allowed for writing a handshake reply.
pub(crate) const WRITE_TIMEOUT: Duration = Duration::from_secs(5);

/// Why a source session ended, for the log.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum End {
    Closed,
    BodyComplete,
    IdleTimeout,
    NoAudio,
    UnknownFormat,
    Unsupported,
    OggHeaderTooLarge,
    BadFlacHeader,
    LostSync,
    NoOggHeader,
    BadChunking,
    ReadError,
    WriteError,
    TakenOver,
    /// A reload removed the mount.
    MountRemoved,
    TokenRevoked,
    ByOperator,
}

impl End {
    /// For the audit log.
    pub(crate) fn code(self) -> &'static str {
        match self {
            Self::Closed => "closed",
            Self::BodyComplete => "complete",
            Self::IdleTimeout => "idle",
            Self::NoAudio => "no_audio",
            Self::UnknownFormat | Self::Unsupported => "unsupported_format",
            Self::OggHeaderTooLarge
            | Self::BadFlacHeader
            | Self::LostSync
            | Self::NoOggHeader
            | Self::BadChunking => "bad_stream",
            Self::ReadError | Self::WriteError => "connection_error",
            Self::TakenOver => "replaced",
            Self::MountRemoved => "mount_removed",
            Self::TokenRevoked => "token_revoked",
            Self::ByOperator => "ended",
        }
    }

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Closed => "source closed the connection",
            Self::BodyComplete => "request body complete",
            Self::IdleTimeout => "source idle timeout",
            Self::NoAudio => "the source sends, but no audio (source_no_audio_timeout)",
            Self::UnknownFormat => {
                "no known audio format in the stream (allow_unknown_format is off)"
            }
            Self::Unsupported => "codec not supported (Ogg must carry Opus, Vorbis or FLAC)",
            Self::OggHeaderTooLarge => "Ogg header packets larger than 1 MiB",
            Self::BadFlacHeader => "invalid or oversized FLAC stream header",
            Self::LostSync => "stream lost sync for too long",
            Self::NoOggHeader => "Ogg pages without a stream header (no BOS page)",
            Self::BadChunking => "malformed chunked body",
            Self::ReadError => "read error",
            Self::WriteError => "could not send the handshake reply",
            Self::TakenOver => "replaced by a new source (takeover)",
            Self::MountRemoved => "the mount was removed by a config reload",
            Self::TokenRevoked => "its access token was revoked",
            Self::ByOperator => "ended by an operator",
        }
    }
}

/// How the body is read.
enum Body {
    Raw { remaining: Option<u64> },
    Chunked(ChunkedDecoder),
}

/// Ogg chain starts (and FLAC stream headers inside the stream) are logged at INFO this often
/// at most.
const CHAIN_LOG_EVERY: Duration = Duration::from_secs(1);

/// The last Ogg pages a session passed on, to end a stream that its source left open.
#[derive(Default)]
enum OggTail {
    #[default]
    Nothing,
    Headers(Bytes),
    Audio(Bytes),
}

impl OggTail {
    /// The page that ends the stream, if that is still to be done. Asked for once.
    fn closing(&mut self) -> Option<Bytes> {
        match std::mem::take(self) {
            Self::Nothing => None,
            Self::Headers(pages) => cmx_ogg::closing_page(&pages, false),
            Self::Audio(page) => cmx_ogg::closing_page(&page, true),
        }
    }
}

/// Where a session is in reading its stream.
enum Framing {
    /// Looking at the first bytes to find the codec.
    Detecting(Detector),
    /// Splitting frames of a known codec.
    Audio(Splitter),
    /// Splitting Ogg pages, capturing each chain's header pages, and starting a new chain on
    /// each title change (`ogg_chain_on_metadata`).
    Ogg(OggSplitter, Vec<OggEvent>, Rechainer, Vec<OggEvent>),
    /// Splitting native FLAC frames after capturing the `fLaC` stream header.
    Flac(FlacSplitter, Vec<FlacEvent>),
    /// Relaying an unknown format as-is (`allow_unknown_format`): chunks are cut by arrival
    /// time, so the ring still knows durations, but there is no frame alignment.
    Opaque { buf: BytesMut, since: Instant },
}

/// What a session's framing dropped from the source's bytes, for the end-of-session log line.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub(crate) struct SessionDropped {
    /// Bytes skipped while resyncing (every codec).
    pub(crate) junk: u64,
    /// ID3 and similar tags kept out of the audio (MP3, AAC).
    pub(crate) tags: u64,
    /// Ogg pages that failed their CRC check.
    pub(crate) bad_pages: u64,
}

impl Framing {
    /// Bytes (and Ogg pages) this framing dropped so far.
    fn dropped(&self) -> SessionDropped {
        match self {
            Self::Audio(s) => {
                let d = s.dropped();
                SessionDropped {
                    junk: d.junk,
                    tags: d.tags,
                    bad_pages: 0,
                }
            }
            Self::Ogg(s, ..) => {
                let d = s.dropped();
                SessionDropped {
                    junk: d.junk,
                    tags: 0,
                    bad_pages: d.bad_crc,
                }
            }
            Self::Flac(s, _) => SessionDropped {
                junk: s.junk(),
                ..SessionDropped::default()
            },
            Self::Detecting(_) | Self::Opaque { .. } => SessionDropped::default(),
        }
    }
}

/// One source session: how its body is read, and what was found in it so far.
pub(crate) struct Session {
    path: Arc<str>,
    body: Body,
    /// Takes ICY titles out of the stream of a relay.
    icy: Option<IcyTitles>,
    framing: Framing,
    chunker: Chunker,
    chunk_duration: Duration,
    allow_unknown: bool,
    content_type_hint: Option<String>,
    /// `ice-*` headers of this source.
    source_info: SourceInfo,
    /// MP3/AAC: go live at the first frame (when the MP3 bitrate is known).
    live_pending: bool,
    frames: Vec<AudioFrame>,
    payload: BytesMut,
    bytes_in: u64,
    frames_in: u64,
    audio: Duration,
    codec: Option<Codec>,
    /// The mount's metadata, watched to chain Ogg streams on a title change; `None` when
    /// `ogg_chain_on_metadata` is off.
    meta: Option<watch::Receiver<Option<Arc<MetaState>>>>,
    /// Titles from inside the stream; `None` when `inband_metadata` is off.
    inband: Option<Inband>,
    /// The title in the header of the source's running Ogg chain, as comments.
    own_comments: Vec<(String, String)>,
    last_chain_log: Option<Instant>,
    ogg_tail: OggTail,
    /// Where the running Ogg chain's audio starts in the ring.
    chain_start: Option<u64>,
}

/// The ICY blocks of a relay's connection.
struct IcyTitles {
    split: Deinterleaver,
    parts: Vec<Part>,
    /// No block has been read yet.
    first: bool,
}

impl IcyTitles {
    /// The title in a block. The first block after connecting is often empty, and the real title
    /// in the second (observed, Icecast 2.4.4): it is no news. Later ones clear the title.
    fn title(&mut self, block: &[u8]) -> Option<cmx_meta::Metadata> {
        let first = std::mem::take(&mut self.first);
        let title = cmx_icy::metadata::parse_block(block).title?;
        if title.is_empty() && first {
            return None;
        }
        Some(cmx_meta::Metadata {
            origin: cmx_meta::Origin::Inband,
            ..cmx_meta::Metadata::from_song(&title)
        })
    }
}

/// A session in numbers, for the log.
pub(crate) struct Summary {
    pub(crate) codec: String,
    pub(crate) bytes: u64,
    pub(crate) frames: u64,
    pub(crate) audio_ms: u64,
    pub(crate) dropped: SessionDropped,
}

/// In-band title state for one source session.
struct Inband {
    mount: Arc<MountRuntime>,
    /// Titles the metadata API or `updinfo` had set when the session started. Once there are
    /// more they win (spec "Where metadata comes from": API, then updinfo, then in-band).
    explicit_before: u64,
}

/// Applies a title found in the stream, unless an explicit one was set this session or it
/// repeats the current title.
fn apply_inband(inband: &Option<Inband>, path: &str, found: Option<cmx_meta::Metadata>) {
    let (Some(ib), Some(m)) = (inband, found) else {
        return;
    };
    if ib.mount.explicit_updates() != ib.explicit_before {
        tracing::debug!(mount = %path, "in-band title ignored: the API or updinfo set one");
        return;
    }
    let same = match ib.mount.metadata() {
        // A tag sent again doesn't undo what the API changed about its title.
        Some(c) if c.edited.is_some() => c.edited == Some(m.names()),
        Some(c) => c.metadata.display_title() == m.display_title() && c.metadata.album == m.album,
        None => m.display_title().is_empty(),
    };
    if same {
        return;
    }
    let title = m.display_title();
    match ib.mount.update_metadata(m) {
        MetadataUpdate::Applied(seq) => {
            tracing::info!(mount = %path, seq, %title, "metadata from the stream (in-band)");
        }
        MetadataUpdate::Deferred => {
            tracing::debug!(mount = %path, %title, "in-band title held by the rate limit");
        }
    }
}

/// Comments for a new Ogg chain from the mount's metadata (spec: TITLE, ARTIST, ALBUM; tags
/// too). A source with only one string gets it as TITLE.
fn chain_comments(m: &cmx_meta::Metadata) -> Vec<(String, String)> {
    let mut c = Vec::new();
    match (&m.title, &m.artist) {
        (None, None) => {
            let t = m.display_title();
            if !t.is_empty() {
                c.push(("TITLE".to_owned(), t));
            }
        }
        (t, a) => {
            if let Some(t) = t {
                c.push(("TITLE".to_owned(), t.clone()));
            }
            if let Some(a) = a {
                c.push(("ARTIST".to_owned(), a.clone()));
            }
        }
    }
    if let Some(al) = &m.album {
        c.push(("ALBUM".to_owned(), al.clone()));
    }
    for (k, v) in &m.tags {
        c.push((k.to_ascii_uppercase(), v.clone()));
    }
    c
}

impl Session {
    /// A session about to read its body, framed as `body`. `headers` say what the source announces
    /// about itself. Titles set after `explicit_before` ([`MountRuntime::explicit_updates`]) belong
    /// to this session: they go into an Ogg stream, and win over the stream's own.
    pub(crate) fn new(
        mount: &Arc<MountRuntime>,
        headers: &Headers,
        body: BodyFraming,
        explicit_before: u64,
    ) -> Self {
        let config = mount.config();
        let settings = &config.settings;
        let meta = settings.ogg_chain_on_metadata.then(|| {
            // Titles already set before this source don't make a chain: only changes do.
            let mut rx = mount.metadata_updates();
            rx.borrow_and_update();
            if mount.explicit_updates() != explicit_before {
                rx.mark_changed();
            }
            rx
        });
        Self {
            path: Arc::clone(&mount.path),
            body: match body {
                BodyFraming::Chunked => Body::Chunked(ChunkedDecoder::new()),
                BodyFraming::Length(n) => Body::Raw { remaining: Some(n) },
                BodyFraming::UntilClose => Body::Raw { remaining: None },
                BodyFraming::None => Body::Raw { remaining: Some(0) },
            },
            icy: None,
            framing: Framing::Detecting(Detector::new()),
            chunker: Chunker::new(settings.chunk_duration.as_std()),
            chunk_duration: settings.chunk_duration.as_std(),
            allow_unknown: settings.allow_unknown_format,
            content_type_hint: headers
                .iter()
                .find(|(n, _)| n == "content-type")
                .and_then(|(_, v)| std::str::from_utf8(v).ok())
                .and_then(clean_content_type),
            source_info: source_info(headers),
            live_pending: false,
            frames: Vec::new(),
            payload: BytesMut::new(),
            bytes_in: 0,
            frames_in: 0,
            audio: Duration::ZERO,
            codec: None,
            inband: settings.inband_metadata.then(|| Inband {
                mount: Arc::clone(mount),
                explicit_before,
            }),
            meta,
            own_comments: Vec::new(),
            last_chain_log: None,
            ogg_tail: OggTail::Nothing,
            chain_start: None,
        }
    }

    /// A session about to read what another server answered with `head`: ICY blocks after every
    /// `metaint` bytes, if there are any.
    pub(crate) fn of_relay(
        mount: &Arc<MountRuntime>,
        head: &ResponseHead,
        metaint: Option<usize>,
        explicit_before: u64,
    ) -> Self {
        let body = match head.body {
            response::BodyFraming::Length(n) => BodyFraming::Length(n),
            response::BodyFraming::Chunked => BodyFraming::Chunked,
            response::BodyFraming::UntilClose => BodyFraming::UntilClose,
        };
        let mut session = Self::new(mount, &head.headers, body, explicit_before);
        // That the other server lists its stream in directories says nothing about this one.
        session.source_info.public = false;
        session.icy = metaint.map(|n| IcyTitles {
            split: Deinterleaver::new(n),
            parts: Vec::new(),
            first: true,
        });
        session
    }

    /// Reads the body from `stream` into the mount until it ends. `pending` holds what has
    /// arrived of it already; `first_reply` is written once there is anything.
    pub(crate) async fn run<S>(
        &mut self,
        stream: &mut S,
        pending: &mut BytesMut,
        mut first_reply: Option<&'static [u8]>,
        slot: &SourceSlot,
        writer: &RingWriter,
        ctx: &Ctx,
    ) -> End
    where
        S: AsyncRead + AsyncWrite + Unpin,
    {
        // How much audio there was, and since when.
        let mut heard = (self.heard(), Instant::now());
        loop {
            if !pending.is_empty() {
                if let Some(reply) = first_reply.take()
                    && !write(stream, reply).await
                {
                    return End::WriteError;
                }
                if let Some(end) = self.take(pending, slot, writer) {
                    return end;
                }
                if self.heard() != heard.0 {
                    heard = (self.heard(), Instant::now());
                } else {
                    // Only looked at when something arrives: silence is the idle timeout's.
                    let limits = &ctx.cfg().limits;
                    let most = limits
                        .source_no_audio_timeout
                        .max(limits.source_idle_timeout);
                    if heard.1.elapsed() >= most.as_std() {
                        return End::NoAudio;
                    }
                }
            } else if matches!(self.body, Body::Raw { remaining: Some(0) }) {
                return End::BodyComplete;
            }

            pending.reserve(READ_SIZE);
            // Read each time: a reload may have changed it.
            let idle = ctx.cfg().limits.source_idle_timeout.as_std();
            let read = tokio::select! {
                // Both cancel-safe: a kick is kept until awaited, `read_buf` loses nothing.
                biased;
                why = slot.kicked() => {
                    return match why {
                        Kicked::MountRemoved => End::MountRemoved,
                        Kicked::TakenOver => End::TakenOver,
                        Kicked::TokenRevoked => End::TokenRevoked,
                        Kicked::ByOperator => End::ByOperator,
                    };
                }
                read = timeout(idle, stream.read_buf(pending)) => read,
            };
            match read {
                Err(_) => return End::IdleTimeout,
                Ok(Ok(0)) => return End::Closed,
                Ok(Ok(_)) => slot.heard(),
                // Encoders often end with a reset rather than a clean close (ffmpeg does, for
                // example, when it never reads the final `200 OK`): that is a normal disconnect.
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::ConnectionReset => {
                    return End::Closed;
                }
                Ok(Err(e)) => {
                    tracing::debug!(mount = %self.path, error = %e, "source read error");
                    return End::ReadError;
                }
            }
        }
    }

    /// Takes the body bytes out of `pending`. Returns why the session must end, if it must.
    fn take(
        &mut self,
        pending: &mut BytesMut,
        slot: &SourceSlot,
        writer: &RingWriter,
    ) -> Option<End> {
        self.bytes_in += pending.len() as u64;
        slot.received(pending.len() as u64);
        let done = match &mut self.body {
            Body::Raw { remaining } => {
                let take = match remaining {
                    Some(r) => {
                        let n = usize::try_from(*r).map_or(pending.len(), |r| r.min(pending.len()));
                        *r -= n as u64;
                        n
                    }
                    None => pending.len(),
                };
                self.payload.extend_from_slice(&pending[..take]);
                *remaining == Some(0)
            }
            Body::Chunked(decoder) => match decoder.decode(pending, &mut self.payload) {
                Ok(Progress::NeedMore) => false,
                Ok(Progress::Done { .. }) => true,
                Err(e) => {
                    tracing::debug!(mount = %self.path, error = %e, "chunked body error");
                    return Some(End::BadChunking);
                }
            },
        };
        pending.clear();
        self.process(slot, writer)
            .or_else(|| done.then_some(End::BodyComplete))
    }

    /// What the log says about the session at its end.
    pub(crate) fn summary(&self) -> Summary {
        Summary {
            codec: self.codec.map_or("none".to_owned(), |c| c.to_string()),
            bytes: self.bytes_in,
            frames: self.frames_in,
            audio_ms: self.audio.as_millis() as u64,
            dropped: self.framing.dropped(),
        }
    }

    /// Grows with every bit of audio; with every byte of a format we don't know.
    fn heard(&self) -> u64 {
        match self.framing {
            Framing::Opaque { .. } => self.bytes_in,
            _ => self.frames_in,
        }
    }

    /// Runs the decoded payload through detection, framing and chunking, pushing finished
    /// chunks. Returns why the session must end, if it must.
    fn process(&mut self, slot: &SourceSlot, writer: &RingWriter) -> Option<End> {
        let payload = self.payload.split().freeze();
        let path = Arc::clone(&self.path);
        let Some(icy) = &mut self.icy else {
            return self.consume(payload, slot, writer, &path);
        };
        let mut parts = std::mem::take(&mut icy.parts);
        icy.split.feed(payload, &mut parts);
        let mut end = None;
        for part in parts.drain(..) {
            match part {
                Part::Audio(audio) => {
                    end = self.consume(audio, slot, writer, &path);
                    if end.is_some() {
                        break;
                    }
                }
                // After the audio before it.
                Part::Block(block) => {
                    let title = self.icy.as_mut().and_then(|i| i.title(&block));
                    apply_inband(&self.inband, &path, title);
                }
            }
        }
        if let Some(icy) = &mut self.icy {
            icy.parts = parts;
        }
        end
    }

    fn consume(
        &mut self,
        payload: Bytes,
        slot: &SourceSlot,
        writer: &RingWriter,
        path: &str,
    ) -> Option<End> {
        match &mut self.framing {
            Framing::Detecting(detector) => match detector.feed(&payload) {
                Detection::NeedMore => None,
                Detection::Found { codec, replay } => {
                    for tag in detector.take_tags() {
                        apply_inband(&self.inband, path, cmx_meta::inband::from_id3v2(&tag));
                    }
                    let hint = self.content_type_hint.as_deref();
                    if let Some(h) = hint
                        && !hint_matches(h, codec)
                    {
                        tracing::info!(mount = %path, content_type = h, detected = %codec,
                                "source Content-Type does not match the stream; using the detected codec");
                    }
                    if codec == Codec::Ogg || codec == Codec::Flac {
                        tracing::info!(mount = %path, codec = %codec, "codec detected");
                        self.codec = Some(codec);
                        // Live only once the stream header is complete.
                        self.framing = if codec == Codec::Ogg {
                            Framing::Ogg(
                                OggSplitter::new(),
                                Vec::new(),
                                Rechainer::new(),
                                Vec::new(),
                            )
                        } else {
                            Framing::Flac(FlacSplitter::new(), Vec::new())
                        };
                        return self.consume(replay, slot, writer, path);
                    }
                    let Some(splitter) = Splitter::for_codec(codec) else {
                        if self.allow_unknown {
                            return self.go_opaque(replay, slot, writer);
                        }
                        return Some(End::Unsupported);
                    };
                    tracing::info!(mount = %path, codec = %codec, "codec detected");
                    self.codec = Some(codec);
                    self.framing = Framing::Audio(splitter);
                    self.live_pending = true;
                    self.consume(replay, slot, writer, path)
                }
                Detection::Unknown { replay } => {
                    if self.allow_unknown {
                        tracing::info!(mount = %path, "unknown format; relaying it as-is");
                        self.go_opaque(replay, slot, writer)
                    } else {
                        Some(End::UnknownFormat)
                    }
                }
            },
            Framing::Audio(splitter) => {
                splitter.feed(&payload, &mut self.frames);
                for tag in splitter.take_tags() {
                    apply_inband(&self.inband, path, cmx_meta::inband::from_id3v2(&tag));
                }
                if self.live_pending && !self.frames.is_empty() {
                    self.live_pending = false;
                    let mut source = self.source_info.clone();
                    if source.bitrate.is_none() {
                        source.bitrate = splitter.bitrate_kbps();
                    }
                    let codec = self.codec.unwrap_or(Codec::Mp3);
                    slot.set_live(LiveInfo {
                        content_type: listener_content_type(
                            codec,
                            self.content_type_hint.as_deref(),
                        ),
                        header: None,
                        icy: true,
                        source,
                        subtype: None,
                        first_seq: writer.next_seq(),
                    });
                }
                for frame in self.frames.drain(..) {
                    self.frames_in += 1;
                    self.audio = self.audio.saturating_add(frame.duration);
                    if let Some((chunk, duration)) = self.chunker.push(&frame.data, frame.duration)
                    {
                        writer.push(chunk, duration);
                    }
                }
                (splitter.junk_run() > MAX_JUNK).then_some(End::LostSync)
            }
            Framing::Ogg(splitter, events, rechainer, chained) => {
                if let Err(e) = splitter.feed(&payload, events) {
                    return Some(match e {
                        OggError::HeaderTooLarge => End::OggHeaderTooLarge,
                        OggError::UnsupportedCodec | OggError::BadHeader => End::Unsupported,
                    });
                }
                if let Some(meta) = &mut self.meta
                    && meta.has_changed().unwrap_or(false)
                {
                    let state = meta.borrow_and_update().clone();
                    // In-stream comments never trigger a chain (they came from one), and
                    // the server's own clearing happens between sessions.
                    if let Some(s) = state.filter(|s| {
                        !matches!(
                            s.metadata.origin,
                            cmx_meta::Origin::Inband | cmx_meta::Origin::Server
                        )
                    }) {
                        let comments = chain_comments(&s.metadata);
                        // A change that isn't in the comments (cover, duration) needs no chain.
                        if !rechainer.has_own_comments() || comments != self.own_comments {
                            rechainer.retitle(comments);
                        }
                    }
                }
                // `meta`: only where the server may start chains of its own.
                if self.meta.is_some() && self.chain_start.is_some_and(|s| slot.chain_was_left(s)) {
                    rechainer.renew();
                }
                let made = rechainer.chains_made();
                for event in events.drain(..) {
                    // A chain the source made itself: its comments may carry a title.
                    if let OggEvent::Header { codec, pages, .. } = &event {
                        let found = cmx_ogg::header_comments(*codec, pages)
                            .and_then(|b| cmx_meta::inband::from_vorbis_comment(&b));
                        self.own_comments = found.as_ref().map(chain_comments).unwrap_or_default();
                        apply_inband(&self.inband, path, found);
                    }
                    rechainer.process(event, chained);
                }
                if rechainer.chains_made() != made {
                    tracing::debug!(mount = %path, chains = rechainer.chains_made(), "new Ogg chain (a title, or listeners who may come back)");
                }
                for event in chained.drain(..) {
                    match event {
                        OggEvent::Header {
                            codec,
                            sample_rate,
                            pages,
                        } => {
                            // A source can start chains as fast as it can send.
                            if self
                                .last_chain_log
                                .is_none_or(|t| t.elapsed() >= CHAIN_LOG_EVERY)
                            {
                                self.last_chain_log = Some(Instant::now());
                                tracing::info!(mount = %path, ?codec, sample_rate, header_bytes = pages.len(), "Ogg chain started");
                            } else {
                                tracing::debug!(mount = %path, ?codec, sample_rate, header_bytes = pages.len(), "Ogg chain started");
                            }
                            let content_type = listener_content_type(
                                Codec::Ogg,
                                self.content_type_hint.as_deref(),
                            );
                            // One the source left open: a player may stop at the next.
                            if let Some(end) = self.ogg_tail.closing() {
                                // Pushed out with what is before it by `push_header`.
                                if let Some((chunk, d)) = self.chunker.push(&end, Duration::ZERO) {
                                    writer.push(chunk, d);
                                }
                            }
                            self.ogg_tail = OggTail::Headers(pages.clone());
                            let start = push_header(
                                &mut self.chunker,
                                writer,
                                slot,
                                pages,
                                content_type,
                                self.source_info.clone(),
                                Some(match codec {
                                    OggCodec::Opus => "Opus",
                                    OggCodec::Vorbis => "Vorbis",
                                    OggCodec::Flac => "FLAC",
                                }),
                            );
                            self.chain_start = Some(start);
                        }
                        OggEvent::Audio { page, duration } => {
                            self.frames_in += 1;
                            self.audio = self.audio.saturating_add(duration);
                            if let Some((chunk, d)) = self.chunker.push(&page, duration) {
                                writer.push(chunk, d);
                            }
                            self.ogg_tail = OggTail::Audio(page);
                        }
                    }
                }
                if splitter.ignored_run() > MAX_IGNORED {
                    return Some(End::NoOggHeader);
                }
                (splitter.junk_run() > MAX_JUNK).then_some(End::LostSync)
            }
            Framing::Flac(splitter, events) => {
                if let Err(e) = splitter.feed(&payload, events) {
                    return Some(match e {
                        FlacError::BadHeader | FlacError::HeaderTooLarge => End::BadFlacHeader,
                    });
                }
                for event in events.drain(..) {
                    match event {
                        FlacEvent::Header { bytes, sample_rate } => {
                            let found = cmx_codec::flac::vorbis_comment(&bytes)
                                .and_then(cmx_meta::inband::from_vorbis_comment);
                            apply_inband(&self.inband, path, found);
                            tracing::info!(mount = %path, sample_rate, header_bytes = bytes.len(), "FLAC stream header captured");
                            let content_type = Codec::Flac.content_type().to_owned();
                            push_header(
                                &mut self.chunker,
                                writer,
                                slot,
                                bytes,
                                content_type,
                                self.source_info.clone(),
                                None,
                            );
                        }
                        FlacEvent::Audio(frame) => {
                            self.frames_in += 1;
                            self.audio = self.audio.saturating_add(frame.duration);
                            if let Some((chunk, d)) = self.chunker.push(&frame.data, frame.duration)
                            {
                                writer.push(chunk, d);
                            }
                        }
                        // Files joined end to end: the next file's header carries its title.
                        // Listeners keep the first header (a second can't go mid-stream), so
                        // the title reaches them only over the JSON channels.
                        FlacEvent::Tags(bytes) => {
                            let found = cmx_codec::flac::vorbis_comment(&bytes)
                                .and_then(cmx_meta::inband::from_vorbis_comment);
                            apply_inband(&self.inband, path, found);
                            // A source can send headers as fast as it can send.
                            if self
                                .last_chain_log
                                .is_none_or(|t| t.elapsed() >= CHAIN_LOG_EVERY)
                            {
                                self.last_chain_log = Some(Instant::now());
                                tracing::info!(mount = %path, header_bytes = bytes.len(), "FLAC stream header inside the stream (titles only)");
                            } else {
                                tracing::debug!(mount = %path, header_bytes = bytes.len(), "FLAC stream header inside the stream (titles only)");
                            }
                        }
                    }
                }
                (splitter.junk_run() > MAX_JUNK).then_some(End::LostSync)
            }
            Framing::Opaque { buf, since } => {
                buf.extend_from_slice(&payload);
                let elapsed = since.elapsed();
                // Never an empty chunk: a read can hold only chunked-encoding framing.
                if !buf.is_empty()
                    && (elapsed >= self.chunk_duration || buf.len() >= OPAQUE_MAX_CHUNK)
                {
                    writer.push(buf.split().freeze(), elapsed);
                    self.audio = self.audio.saturating_add(elapsed);
                    *since = Instant::now();
                }
                None
            }
        }
    }

    fn go_opaque(&mut self, replay: Bytes, slot: &SourceSlot, writer: &RingWriter) -> Option<End> {
        let content_type = opaque_content_type(self.content_type_hint.as_deref());
        slot.set_live(LiveInfo {
            content_type,
            header: None,
            icy: false,
            source: self.source_info.clone(),
            subtype: None,
            first_seq: writer.next_seq(),
        });
        self.framing = Framing::Opaque {
            buf: BytesMut::new(),
            since: Instant::now(),
        };
        // The bytes seen during detection arrived over time; count them as one chunk now.
        self.consume(replay, slot, writer, "")
    }

    /// Pushes whatever is buffered at the end of the session.
    pub(crate) fn finish(&mut self, writer: &RingWriter) {
        match &mut self.framing {
            Framing::Flac(splitter, events) => {
                // The last frame has no successor to end it: take it if its CRC-16 matches.
                splitter.finish(events);
                for event in events.drain(..) {
                    if let FlacEvent::Audio(frame) = event
                        && let Some((chunk, d)) = self.chunker.push(&frame.data, frame.duration)
                    {
                        writer.push(chunk, d);
                    }
                }
                if let Some((chunk, duration)) = self.chunker.flush() {
                    writer.push(chunk, duration);
                }
            }
            Framing::Audio(_) | Framing::Ogg(..) => {
                if let Some(end) = self.ogg_tail.closing()
                    && let Some((chunk, d)) = self.chunker.push(&end, Duration::ZERO)
                {
                    writer.push(chunk, d);
                }
                if let Some((chunk, duration)) = self.chunker.flush() {
                    writer.push(chunk, duration);
                }
            }
            Framing::Opaque { buf, since } if !buf.is_empty() => {
                writer.push(buf.split().freeze(), since.elapsed());
            }
            _ => {}
        }
    }
}

/// Starts a new stream header (an Ogg chain's header pages, or a FLAC stream header): audio
/// before it stays in its own chunk, the header gets a zero-duration chunk of its own, and the
/// mount goes (or stays) live announcing it, so new listeners get it before any audio. Returns
/// where the audio after it starts in the ring.
fn push_header(
    chunker: &mut Chunker,
    writer: &RingWriter,
    slot: &SourceSlot,
    bytes: Bytes,
    content_type: String,
    source: SourceInfo,
    subtype: Option<&'static str>,
) -> u64 {
    if let Some((chunk, duration)) = chunker.flush() {
        writer.push(chunk, duration);
    }
    // Published before the header chunk is pushed (which wakes readers): a reader that skips
    // forward over it must already see the new `audio_start`, or it would not know it missed
    // this chain's headers.
    let seq = writer.next_seq();
    slot.set_live(LiveInfo {
        content_type,
        header: Some(StreamHeader {
            bytes: bytes.clone(),
            audio_start: seq + 1,
        }),
        // ICY bytes would corrupt Ogg pages and FLAC frames (observed: Icecast never sends
        // icy-metaint on Ogg).
        icy: false,
        source,
        subtype,
        first_seq: seq + 1,
    });
    let pushed = writer.push(bytes, Duration::ZERO);
    debug_assert_eq!(pushed, seq, "single writer: the predicted seq");
    seq + 1
}

/// Request or response headers: names lowercased, values as sent.
type Headers = [(String, Vec<u8>)];

/// Longest `ice-*` text value kept.
const MAX_ICE_TEXT: usize = 256;

/// A source header as text: UTF-8 if valid, otherwise read as Latin-1 (many encoders send
/// Latin-1), with control characters removed, trimmed and capped. `None` if empty.
fn ice_text(headers: &Headers, names: &[&str]) -> Option<String> {
    let raw = names
        .iter()
        .find_map(|n| headers.iter().find(|(h, _)| h == n))?
        .1
        .as_slice();
    let text = match std::str::from_utf8(raw) {
        Ok(s) => s.to_owned(),
        Err(_) => raw.iter().map(|&b| char::from(b)).collect(),
    };
    let clean: String = text
        .chars()
        .filter(|c| !cmx_meta::is_unwanted(*c))
        .collect();
    let clean: String = clean.trim().chars().take(MAX_ICE_TEXT).collect();
    let clean = clean.trim_end().to_owned();
    (!clean.is_empty()).then_some(clean)
}

/// Reads what the source announced about itself. `ice-*` is the Icecast source convention;
/// `icy-*` is accepted too (some SHOUTcast-style encoders send those).
fn source_info(headers: &Headers) -> SourceInfo {
    let bitrate = ice_text(headers, &["ice-bitrate", "icy-br"])
        .and_then(|v| v.parse::<u32>().ok())
        .or_else(|| {
            // `ice-audio-info: ice-samplerate=44100;ice-bitrate=128;ice-channels=2`
            // (libshout writes the keys with or without the `ice-` prefix).
            let info = ice_text(headers, &["ice-audio-info"])?;
            info.split(';').find_map(|kv| {
                let (k, v) = kv.split_once('=')?;
                matches!(k.trim(), "bitrate" | "ice-bitrate")
                    .then(|| v.trim().parse::<u32>().ok())
                    .flatten()
            })
        })
        .filter(|&b| (1..=100_000).contains(&b));
    SourceInfo {
        name: ice_text(headers, &["ice-name", "icy-name"]),
        genre: ice_text(headers, &["ice-genre", "icy-genre"]),
        description: ice_text(headers, &["ice-description", "icy-description"]),
        url: ice_text(headers, &["ice-url", "icy-url"]).filter(|u| {
            (u.starts_with("http://") || u.starts_with("https://")) && !u.contains(' ')
        }),
        public: ice_text(headers, &["ice-public", "icy-pub"]).is_some_and(|v| v == "1"),
        bitrate,
        agent: ice_text(headers, &["user-agent"]),
    }
}

/// The source's `Content-Type`, if it is a plain `type/subtype` token (parameters dropped,
/// lowercased). Anything else is ignored, so it can never inject a header.
fn clean_content_type(value: &str) -> Option<String> {
    let mime = value.split(';').next()?.trim().to_ascii_lowercase();
    let (kind, sub) = mime.split_once('/')?;
    let token = |t: &str| {
        !t.is_empty()
            && t.len() <= 64
            && t.bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"!#$&^_.+-".contains(&b))
    };
    (token(kind) && token(sub)).then_some(mime)
}

/// `Content-Type` for an opaque (unknown-format) stream. The source's type is kept only if it
/// is a media type; anything else (`text/html`, `image/svg+xml`, `application/javascript`…)
/// becomes `application/octet-stream`, so a source can't make the server deliver a web page
/// or script from the station's origin (stored XSS).
fn opaque_content_type(hint: Option<&str>) -> String {
    match hint {
        Some(h) if h.starts_with("audio/") || h.starts_with("video/") || h == "application/ogg" => {
            h.to_owned()
        }
        _ => "application/octet-stream".to_owned(),
    }
}

/// True if a source's `Content-Type` is a usual one for `codec`.
fn hint_matches(hint: &str, codec: Codec) -> bool {
    match codec {
        Codec::Mp3 => matches!(hint, "audio/mpeg" | "audio/mp3" | "audio/mpeg3"),
        Codec::Aac => matches!(hint, "audio/aac" | "audio/aacp" | "audio/x-aac"),
        Codec::Ogg => matches!(
            hint,
            "audio/ogg" | "application/ogg" | "audio/opus" | "audio/vorbis"
        ),
        Codec::Flac => matches!(hint, "audio/flac" | "audio/x-flac"),
    }
}

/// `Content-Type` for listeners: the codec's, except that an AAC source's `audio/aacp` (used
/// for HE-AAC by some players) is kept.
fn listener_content_type(codec: Codec, hint: Option<&str>) -> String {
    match (codec, hint) {
        (Codec::Aac, Some("audio/aacp")) => "audio/aacp".to_owned(),
        _ => codec.content_type().to_owned(),
    }
}

/// Writes `bytes` within [`WRITE_TIMEOUT`]. False if it can't.
pub(crate) async fn write<S: AsyncWrite + Unpin>(stream: &mut S, bytes: &[u8]) -> bool {
    let written = timeout(WRITE_TIMEOUT, async {
        stream.write_all(bytes).await?;
        stream.flush().await
    });
    matches!(written.await, Ok(Ok(())))
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The end-of-session log line counts what every framing dropped, not only MP3/AAC's.
    #[test]
    fn dropped_bytes_are_counted_for_every_codec() {
        // Native FLAC: a stream header (STREAMINFO only, 44.1 kHz), then junk.
        let mut flac = b"fLaC\x80\x00\x00\x22".to_vec();
        let mut si = [0u8; 34];
        si[10..14].copy_from_slice(&[0x0A, 0xC4, 0x42, 0xF0]);
        flac.extend_from_slice(&si);
        flac.extend_from_slice(&[b'x'; 50]);
        let mut s = FlacSplitter::new();
        let mut events = Vec::new();
        s.feed(&flac, &mut events).unwrap();
        let d = Framing::Flac(s, events).dropped();
        assert!(d.junk > 0 && d.tags == 0 && d.bad_pages == 0, "{d:?}");
        // Ogg: bytes before the first page.
        let mut s = OggSplitter::new();
        let mut events = Vec::new();
        let _ = s.feed(&[b'x'; 100], &mut events);
        let d = Framing::Ogg(s, events, Rechainer::new(), Vec::new()).dropped();
        assert!(d.junk > 0, "{d:?}");
    }

    /// A chain's header is announced at the seq it then gets in the ring, with pending audio
    /// flushed first, so `audio_start - 1` is the header chunk.
    #[test]
    fn a_chain_header_sits_just_before_its_audio() {
        let cfg = cmx_core::config::Config::parse(
            "[[listen]]\naddress = \"127.0.0.1:8080\"\n[[mount]]\npath = \"/a\"\n",
        )
        .unwrap();
        let mounts = crate::mounts::Mounts::new(&cfg, &|_| None, || 0);
        let m = mounts.get("/a").unwrap();
        let slot = m.take_source_slot().unwrap();
        let writer = slot.writer().unwrap();
        let mut chunker = Chunker::new(Duration::from_millis(100));
        writer.push(Bytes::from_static(b"old chain"), Duration::from_millis(100));
        let _ = chunker.push(b"pending", Duration::from_millis(10));
        for header in [&b"OggS chain 1"[..], b"OggS chain 2"] {
            push_header(
                &mut chunker,
                writer,
                &slot,
                Bytes::copy_from_slice(header),
                "audio/ogg".into(),
                SourceInfo::default(),
                Some("Opus"),
            );
            let info = m.live_info().unwrap();
            let h = info.header.as_ref().unwrap();
            assert_eq!(&h.bytes[..], header);
            assert_eq!(
                writer.next_seq(),
                h.audio_start,
                "nothing after the header yet"
            );
            let mut r = m.ring().reader_at(h.audio_start - 1);
            let mut out = Vec::new();
            r.try_batch(&mut out, 8);
            assert_eq!(out, [Bytes::copy_from_slice(header)], "the header chunk");
            writer.push(Bytes::from_static(b"audio"), Duration::from_millis(20));
        }
    }

    #[test]
    fn content_type_hints_are_sanitised() {
        assert_eq!(
            clean_content_type("Audio/MPEG; charset=x").as_deref(),
            Some("audio/mpeg")
        );
        assert_eq!(
            clean_content_type("audio/x-test").as_deref(),
            Some("audio/x-test")
        );
        for bad in [
            "",
            "audio",
            "audio/",
            "/mpeg",
            "audio/mp eg",
            "audio/a\r\nX: y",
            "a/b/c",
        ] {
            assert_eq!(clean_content_type(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn opaque_streams_only_keep_media_types() {
        assert_eq!(opaque_content_type(Some("audio/x-test")), "audio/x-test");
        assert_eq!(opaque_content_type(Some("video/mp2t")), "video/mp2t");
        assert_eq!(
            opaque_content_type(Some("application/ogg")),
            "application/ogg"
        );
        for unsafe_type in [
            "text/html",
            "image/svg+xml",
            "application/javascript",
            "application/xhtml+xml",
            "text/plain",
        ] {
            assert_eq!(
                opaque_content_type(Some(unsafe_type)),
                "application/octet-stream",
                "{unsafe_type}"
            );
        }
        assert_eq!(opaque_content_type(None), "application/octet-stream");
    }

    fn headers(headers: &[(&str, &[u8])]) -> Vec<(String, Vec<u8>)> {
        headers
            .iter()
            .map(|(n, v)| ((*n).to_owned(), v.to_vec()))
            .collect()
    }

    #[test]
    fn source_info_from_ice_headers() {
        let info = source_info(&headers(&[
            ("ice-name", b"  My Station  "),
            ("ice-genre", b"Jazz\x07"),
            ("ice-description", b"caf\xe9"), // Latin-1
            ("ice-url", b"https://radio.example.com"),
            ("ice-public", b"1"),
            (
                "ice-audio-info",
                b"ice-samplerate=44100;ice-bitrate=128;ice-channels=2",
            ),
        ]));
        assert_eq!(info.name.as_deref(), Some("My Station"));
        assert_eq!(
            info.genre.as_deref(),
            Some("Jazz"),
            "control characters removed"
        );
        assert_eq!(
            info.description.as_deref(),
            Some("caf\u{e9}"),
            "Latin-1 decoded"
        );
        assert_eq!(info.url.as_deref(), Some("https://radio.example.com"));
        assert!(info.public);
        assert_eq!(info.bitrate, Some(128));
    }

    #[test]
    fn source_info_rejects_bad_values() {
        let info = source_info(&headers(&[
            ("ice-name", b"   "),
            ("ice-url", b"javascript:alert(1)"),
            ("ice-public", b"yes"),
            ("ice-bitrate", b"lots"),
            ("ice-audio-info", b"bitrate=999999999"),
        ]));
        assert_eq!(info, SourceInfo::default());
        let long = "x".repeat(1000);
        let info = source_info(&headers(&[
            ("icy-name", long.as_bytes()),
            ("ice-bitrate", b"96"),
        ]));
        assert_eq!(info.name.map(|n| n.chars().count()), Some(MAX_ICE_TEXT));
        assert_eq!(info.bitrate, Some(96));
    }

    #[test]
    fn listener_content_types() {
        assert_eq!(
            listener_content_type(Codec::Mp3, Some("audio/x-wrong")),
            "audio/mpeg"
        );
        assert_eq!(listener_content_type(Codec::Aac, None), "audio/aac");
        assert_eq!(
            listener_content_type(Codec::Aac, Some("audio/aacp")),
            "audio/aacp"
        );
        assert!(hint_matches("audio/aac", Codec::Aac));
        assert!(!hint_matches("audio/mpeg", Codec::Aac));
    }
}
