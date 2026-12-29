//! Log output setup (spec "Operations and observability" → logs).
//!
//! Logs go to stderr so stdout stays clean for command output (`check-config`,
//! `--print-effective`). Text is for people, JSON (one object per line, event fields at the
//! top level) is for journald, Loki, Elasticsearch and similar tools.
//!
//! Logging must never hold up or break the server: lines go through a bounded queue to a
//! writer thread. If the reader of stderr stalls (a paused pager, a stuck journal) lines are
//! dropped and counted; if stderr is gone or full they are lost.

use std::io::{self, IsTerminal, Write};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::{Receiver, SyncSender, sync_channel};
use std::time::{Duration, Instant};

use clap::ValueEnum;
use tracing::Subscriber;
use tracing_subscriber::EnvFilter;
use tracing_subscriber::fmt::MakeWriter;

/// Log line format, chosen with `--log-format`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub enum LogFormat {
    /// Human-readable lines.
    Text,
    /// One JSON object per line.
    Json,
}

/// Level filter used when `RUST_LOG` is unset or invalid.
pub const DEFAULT_FILTER: &str = "info";

/// Parses a `RUST_LOG`-style filter. On an invalid value, returns the default filter and the
/// parse error, so the caller can warn once logging is up.
pub fn parse_filter(spec: Option<&str>) -> (EnvFilter, Option<String>) {
    match spec.map(str::trim).filter(|s| !s.is_empty()) {
        None => (EnvFilter::new(DEFAULT_FILTER), None),
        Some(spec) => match EnvFilter::try_new(spec) {
            Ok(filter) => (filter, None),
            Err(e) => (EnvFilter::new(DEFAULT_FILTER), Some(e.to_string())),
        },
    }
}

/// Builds the subscriber for `format`, writing to `writer`.
pub fn subscriber<W>(
    format: LogFormat,
    filter: EnvFilter,
    writer: W,
    ansi: bool,
) -> Box<dyn Subscriber + Send + Sync>
where
    W: for<'a> MakeWriter<'a> + Send + Sync + 'static,
{
    // `log_internal_errors` would report a failed write with `eprintln!`, which panics when
    // stderr itself is what failed, in whatever task was logging.
    let builder = tracing_subscriber::fmt()
        .with_env_filter(filter)
        .log_internal_errors(false)
        .with_writer(writer);
    match format {
        LogFormat::Text => Box::new(builder.with_ansi(ansi).finish()),
        LogFormat::Json => Box::new(
            builder
                .json()
                .flatten_event(true)
                .with_current_span(false)
                .with_span_list(false)
                .finish(),
        ),
    }
}

/// Lines waiting for the writer thread; more are dropped.
const QUEUE_LINES: usize = 4096;
/// How long the end of the process waits for queued lines to be written.
const FLUSH_WAIT: Duration = Duration::from_secs(1);

enum Message {
    Line(Vec<u8>),
    /// Everything queued before this has been written.
    Flush(SyncSender<()>),
}

/// The queue's input side. Never blocks.
#[derive(Clone)]
pub struct LogQueue {
    tx: SyncSender<Message>,
    dropped: Arc<AtomicU64>,
}

impl Write for LogQueue {
    /// Takes one whole line (the formatter writes each event at once).
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.tx.try_send(Message::Line(buf.to_vec())).is_err() {
            self.dropped.fetch_add(1, Ordering::Relaxed);
        }
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

impl<'a> MakeWriter<'a> for LogQueue {
    type Writer = LogQueue;
    fn make_writer(&'a self) -> Self::Writer {
        self.clone()
    }
}

/// Writes queued lines when dropped (for a short time at most): keep it until the end of `main`.
pub struct FlushGuard(SyncSender<Message>);

impl Drop for FlushGuard {
    fn drop(&mut self) {
        let end = Instant::now() + FLUSH_WAIT;
        let (done, written) = sync_channel(1);
        let mut flush = Message::Flush(done);
        while let Err(e) = self.0.try_send(flush) {
            let std::sync::mpsc::TrySendError::Full(back) = e else {
                return;
            };
            if Instant::now() >= end {
                return;
            }
            flush = back;
            std::thread::sleep(Duration::from_millis(10));
        }
        let _ = written.recv_timeout(end.saturating_duration_since(Instant::now()));
    }
}

/// Starts a writer thread for `out` with a queue of `lines`.
fn queue(
    format: LogFormat,
    lines: usize,
    out: impl Write + Send + 'static,
) -> io::Result<(LogQueue, FlushGuard)> {
    let (tx, rx) = sync_channel(lines);
    let dropped = Arc::new(AtomicU64::new(0));
    let counter = Arc::clone(&dropped);
    std::thread::Builder::new()
        .name("log".to_owned())
        .spawn(move || write_lines(format, &rx, &counter, out))?;
    let guard = FlushGuard(tx.clone());
    Ok((LogQueue { tx, dropped }, guard))
}

/// The writer thread. Write errors lose the line: there is nowhere to report them.
fn write_lines(
    format: LogFormat,
    rx: &Receiver<Message>,
    dropped: &AtomicU64,
    mut out: impl Write,
) {
    while let Ok(message) = rx.recv() {
        match message {
            Message::Line(line) => {
                let _ = out.write_all(&line);
                let lost = dropped.swap(0, Ordering::Relaxed);
                if lost > 0 {
                    let text = "log lines dropped: the log output is too slow";
                    let note = match format {
                        LogFormat::Text => format!(" WARN castomatrix: {text} lines={lost}\n"),
                        LogFormat::Json => format!(
                            "{{\"level\":\"WARN\",\"message\":\"{text}\",\"lines\":{lost},\"target\":\"castomatrix\"}}\n"
                        ),
                    };
                    let _ = out.write_all(note.as_bytes());
                }
            }
            Message::Flush(done) => {
                let _ = out.flush();
                let _ = done.try_send(());
            }
        }
    }
}

/// Installs the global subscriber: stderr, filter from `RUST_LOG`, colours only on a terminal.
/// Keep the guard until the process ends.
pub fn init(format: LogFormat) -> Option<FlushGuard> {
    let rust_log = std::env::var("RUST_LOG").ok();
    let (filter, error) = parse_filter(rust_log.as_deref());
    let ansi = io::stderr().is_terminal();
    // No thread: no logs, but the server can run.
    let (writer, guard) = queue(format, QUEUE_LINES, io::stderr()).ok()?;
    // Fails only if something installed a subscriber first; keep that one.
    tracing::subscriber::set_global_default(subscriber(format, filter, writer, ansi)).ok()?;
    if let Some(error) = error {
        tracing::warn!(%error, default = DEFAULT_FILTER, "invalid RUST_LOG, using the default");
    }
    Some(guard)
}

#[cfg(test)]
mod tests {
    use std::io;
    use std::sync::{Arc, Mutex};

    use super::*;

    /// A writer that collects log output in memory.
    #[derive(Clone, Default)]
    struct Buffer(Arc<Mutex<Vec<u8>>>);

    impl io::Write for Buffer {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(buf);
            Ok(buf.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    impl<'a> MakeWriter<'a> for Buffer {
        type Writer = Buffer;
        fn make_writer(&'a self) -> Self::Writer {
            self.clone()
        }
    }

    fn capture(format: LogFormat, filter: &str, emit: impl FnOnce()) -> String {
        let buf = Buffer::default();
        let (filter, _) = parse_filter(Some(filter));
        let sub = subscriber(format, filter, buf.clone(), false);
        tracing::subscriber::with_default(sub, emit);
        String::from_utf8(buf.0.lock().unwrap().clone()).unwrap()
    }

    /// Blocks every write until the test lets go.
    struct Stalled(Arc<Mutex<()>>, Buffer);

    impl io::Write for Stalled {
        fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
            let _go = self.0.lock().unwrap();
            self.1.write(buf)
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_stalled_output_never_blocks_and_drops_are_counted() {
        let gate = Arc::new(Mutex::new(()));
        let buf = Buffer::default();
        let held = gate.lock().unwrap();
        let (mut q, guard) =
            queue(LogFormat::Text, 8, Stalled(Arc::clone(&gate), buf.clone())).unwrap();
        for i in 0..100 {
            q.write_all(format!("line {i}\n").as_bytes()).unwrap();
        }
        drop(held);
        drop(guard);
        let out = String::from_utf8(buf.0.lock().unwrap().clone()).unwrap();
        assert!(out.starts_with("line 0\n"), "{out}");
        let kept = out.matches("line ").count();
        assert!(kept < 20, "{out}");
        assert!(out.contains(&format!("lines={}", 100 - kept)), "{out}");
    }

    #[test]
    fn the_guard_gives_up_on_a_stalled_output() {
        let gate = Arc::new(Mutex::new(()));
        let _held = gate.lock().unwrap();
        let out = Stalled(Arc::clone(&gate), Buffer::default());
        let (mut q, guard) = queue(LogFormat::Text, 2, out).unwrap();
        for _ in 0..10 {
            q.write_all(b"x\n").unwrap();
        }
        let start = Instant::now();
        drop(guard);
        assert!(start.elapsed() < FLUSH_WAIT * 3);
    }

    #[test]
    fn json_lines_have_fields_at_top_level() {
        let out = capture(LogFormat::Json, "info", || {
            tracing::info!(mount = "/live", listeners = 3, "listener joined");
        });
        let line = out.lines().next().unwrap();
        assert!(line.starts_with('{') && line.ends_with('}'), "{line}");
        assert!(line.contains(r#""mount":"/live""#), "{line}");
        assert!(line.contains(r#""listeners":3"#), "{line}");
        assert!(line.contains(r#""message":"listener joined""#), "{line}");
        assert!(line.contains(r#""level":"INFO""#), "{line}");
        assert!(
            !line.contains(r#""fields""#),
            "fields must be flattened: {line}"
        );
    }

    #[test]
    fn text_without_ansi_has_no_escape_codes() {
        let out = capture(LogFormat::Text, "info", || {
            tracing::warn!(mount = "/live", "source dropped");
        });
        assert!(
            out.contains("source dropped") && out.contains("mount=\"/live\""),
            "{out}"
        );
        assert!(!out.contains('\u{1b}'), "unexpected ANSI codes: {out:?}");
    }

    #[test]
    fn filter_hides_lower_levels() {
        let out = capture(LogFormat::Text, "warn", || {
            tracing::info!("hidden");
            tracing::warn!("shown");
        });
        assert!(!out.contains("hidden") && out.contains("shown"), "{out}");
    }

    #[test]
    fn missing_or_blank_filter_uses_default_without_error() {
        assert!(parse_filter(None).1.is_none());
        assert!(parse_filter(Some("  ")).1.is_none());
        assert_eq!(parse_filter(None).0.to_string(), DEFAULT_FILTER);
    }

    #[test]
    fn invalid_filter_falls_back_and_reports() {
        let (filter, error) = parse_filter(Some("cmx_core=notalevel"));
        assert_eq!(filter.to_string(), DEFAULT_FILTER);
        assert!(error.is_some());
    }
}
