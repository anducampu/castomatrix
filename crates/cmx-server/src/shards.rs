//! Listener shards: each is an OS thread with its own single-threaded
//! runtime, and a listener stays on one shard for its whole life, so its state never moves
//! between cores. Accepting connections, requests, sources, SSE and the API stay on the
//! runtime the server was started on (the *control* runtime).
//!
//! There a listener also gets its response head and the start of its burst; then
//! [`Shards::hand_off`] gives it to the shard with the fewest listeners. The queue to a shard is unbounded but holds at most
//! `limits.max_connections` entries: each carries its connection's permit.

use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use tokio::net::{TcpStream, UnixStream};
use tokio::sync::{mpsc, oneshot, watch};

use crate::listen::{Playing, Seated, play};
use crate::metrics::Lane;
use crate::relays::Relays;
use crate::tls::stream::TlsStream;

/// What a connection holds while it is open (its place under the limits, the open count);
/// dropped when it ends.
pub(crate) type Hold = Box<dyn std::any::Any + Send>;

/// A socket off any runtime, on its way to a shard.
#[derive(Debug)]
enum Parked {
    Tcp(std::net::TcpStream),
    Unix(std::os::unix::net::UnixStream),
    Tls(TlsStream<std::net::TcpStream>),
}

/// A socket type that can leave one runtime for another.
pub(crate) trait Park {
    fn park(self) -> io::Result<ParkedSocket>;
}

/// See [`Park`].
#[derive(Debug)]
pub(crate) struct ParkedSocket(Parked);

impl Park for TcpStream {
    fn park(self) -> io::Result<ParkedSocket> {
        self.into_std().map(|s| ParkedSocket(Parked::Tcp(s)))
    }
}

impl Park for UnixStream {
    fn park(self) -> io::Result<ParkedSocket> {
        self.into_std().map(|s| ParkedSocket(Parked::Unix(s)))
    }
}

impl Park for TlsStream<TcpStream> {
    fn park(self) -> io::Result<ParkedSocket> {
        self.try_map_io(TcpStream::into_std)
            .map(|s| ParkedSocket(Parked::Tls(s)))
    }
}

enum Job {
    Listen {
        listener: Box<Playing<ParkedSocket>>,
        hold: Hold,
        load: Load,
    },
    /// Answered by the shard's thread, to show that it still runs.
    Ping(oneshot::Sender<()>),
}

/// One listener's share of a shard's load, given back when dropped.
struct Load(Arc<AtomicUsize>);

impl Load {
    fn take(count: &Arc<AtomicUsize>) -> Self {
        count.fetch_add(1, Ordering::AcqRel);
        Self(Arc::clone(count))
    }
}

impl Drop for Load {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::AcqRel);
    }
}

struct Shard {
    jobs: mpsc::UnboundedSender<Job>,
    /// Listeners on this shard, queued ones included.
    listeners: Arc<AtomicUsize>,
    /// Completes when the thread is done and its connections are closed.
    done: watch::Receiver<bool>,
}

/// Every shard of a server. Dropping it ends them and closes their listeners.
pub(crate) struct Shards {
    shards: Vec<Shard>,
    stop: watch::Sender<bool>,
}

impl Shards {
    /// Starts `count` shards (at least one).
    pub(crate) async fn start(count: usize) -> io::Result<Self> {
        let stop = watch::Sender::new(false);
        let mut shards = Vec::new();
        for i in 0..count.max(1) {
            let (jobs, rx) = mpsc::unbounded_channel();
            let (ready_tx, ready) = oneshot::channel();
            let (done_tx, done) = watch::channel(false);
            let stopped = stop.subscribe();
            std::thread::Builder::new()
                .name(format!("cmx-shard-{i}"))
                .spawn(move || run(rx, Lane::of_shard(i), stopped, ready_tx, done_tx))?;
            // The thread reports whether its runtime started (or is gone: it panicked).
            ready.await.map_err(io::Error::other)??;
            shards.push(Shard {
                jobs,
                listeners: Arc::default(),
                done,
            });
        }
        Ok(Self { shards, stop })
    }

    /// Moves `listener` to the shard with the fewest listeners. `hold` is dropped when its
    /// connection ends.
    pub(crate) fn hand_off<S: Park>(&self, listener: Playing<S>, hold: Hold) {
        let peer = listener.stay.peer;
        let listener = match listener.try_map_stream(Park::park) {
            Ok(l) => l,
            Err(e) => {
                tracing::debug!(%peer, error = %e, "could not move a listener to its shard");
                return;
            }
        };
        let Some(shard) = self
            .shards
            .iter()
            .min_by_key(|s| s.listeners.load(Ordering::Acquire))
        else {
            return;
        };
        let load = Load::take(&shard.listeners);
        // A shard that is gone (shutdown) drops the job, which closes the connection.
        let _ = shard.jobs.send(Job::Listen {
            listener: Box::new(listener),
            hold,
            load,
        });
    }

    /// Completes once every shard has answered; never if one is stuck or gone.
    pub(crate) async fn ping(&self) {
        for s in &self.shards {
            let (tx, rx) = oneshot::channel();
            let _ = s.jobs.send(Job::Ping(tx));
            if rx.await.is_err() {
                std::future::pending::<()>().await;
            }
        }
    }

    /// Closes every listener and waits for the threads to finish.
    pub(crate) async fn stop(&self) {
        self.stop.send_replace(true);
        for s in &self.shards {
            // An error means the thread is gone, which is as good.
            let _ = s.done.clone().wait_for(|d| *d).await;
        }
    }

    /// Listeners per shard.
    #[cfg(test)]
    fn loads(&self) -> Vec<usize> {
        self.shards
            .iter()
            .map(|s| s.listeners.load(Ordering::Acquire))
            .collect()
    }
}

/// A shard's thread.
fn run(
    mut jobs: mpsc::UnboundedReceiver<Job>,
    lane: Lane,
    mut stop: watch::Receiver<bool>,
    ready: oneshot::Sender<io::Result<()>>,
    done: watch::Sender<bool>,
) {
    let runtime = match tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
    {
        Ok(rt) => rt,
        Err(e) => {
            let _ = ready.send(Err(e));
            return;
        }
    };
    let _ = ready.send(Ok(()));
    let relays = Arc::new(Relays::new(lane));
    runtime.block_on(async {
        loop {
            let job = tokio::select! {
                biased;
                // Also when the server was dropped without `stop`.
                _ = stop.wait_for(|s| *s) => break,
                job = jobs.recv() => job,
            };
            match job {
                Some(Job::Listen {
                    listener,
                    hold,
                    load,
                }) => serve(*listener, hold, load, &relays),
                Some(Job::Ping(reply)) => {
                    let _ = reply.send(());
                }
                None => break,
            }
        }
    });
    // Ends every group and listener task: sockets close, and their places are given back.
    drop(runtime);
    drop(jobs);
    done.send_replace(true);
}

/// Starts a listener's task on the current shard.
fn serve(listener: Playing<ParkedSocket>, hold: Hold, load: Load, relays: &Arc<Relays>) {
    let peer = listener.stay.peer;
    let relays = Arc::clone(relays);
    let held = (hold, load);
    // Registered with this shard's reactor. The kinds are separate tasks, so that each is
    // only as big as it needs to be.
    let started = match listener.stream.0 {
        Parked::Tcp(_) => listener
            .try_map_stream(|s| match s.0 {
                Parked::Tcp(s) => TcpStream::from_std(s),
                _ => Err(io::ErrorKind::InvalidInput.into()),
            })
            .map(|listener| {
                tokio::spawn(play(
                    Box::new(Seated {
                        listener,
                        _held: held,
                    }),
                    relays,
                ))
            }),
        Parked::Unix(_) => listener
            .try_map_stream(|s| match s.0 {
                Parked::Unix(s) => UnixStream::from_std(s),
                _ => Err(io::ErrorKind::InvalidInput.into()),
            })
            .map(|listener| {
                tokio::spawn(play(
                    Box::new(Seated {
                        listener,
                        _held: held,
                    }),
                    relays,
                ))
            }),
        Parked::Tls(_) => listener
            .try_map_stream(|s| match s.0 {
                Parked::Tls(s) => s.try_map_io(TcpStream::from_std),
                _ => Err(io::ErrorKind::InvalidInput.into()),
            })
            .map(|listener| {
                tokio::spawn(play(
                    Box::new(Seated {
                        listener,
                        _held: held,
                    }),
                    relays,
                ))
            }),
    };
    if let Err(e) = started {
        tracing::debug!(%peer, error = %e, "could not take over a listener's socket");
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use std::time::Duration;

    use tokio::io::AsyncReadExt;
    use tokio::time::timeout;

    use super::*;
    use crate::conn::{Ctx, Listener, Peer};

    const WAIT: Duration = Duration::from_secs(5);

    /// A server's context with one live mount, `/a`, whose slot the caller keeps.
    async fn live() -> (Arc<Ctx>, crate::mounts::SourceSlot) {
        live_with("").await
    }

    /// The same with more config after the mount's path.
    pub(crate) async fn live_with(more: &str) -> (Arc<Ctx>, crate::mounts::SourceSlot) {
        let cfg = cmx_core::config::Config::parse(&format!(
            "[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/a\"\n{more}"
        ))
        .unwrap();
        let ctx = Arc::clone(&crate::Server::bind(cfg).await.unwrap().ctx);
        let slot = ctx.mounts.get("/a").unwrap().take_source_slot().unwrap();
        slot.set_live(crate::mounts::LiveInfo {
            content_type: "audio/mpeg".into(),
            header: None,
            icy: true,
            source: crate::mounts::SourceInfo::default(),
            subtype: None,
            first_seq: 0,
        });
        (ctx, slot)
    }

    async fn listener<S>(stream: S, ctx: &Arc<Ctx>) -> Playing<S>
    where
        S: tokio::io::AsyncRead + crate::wire::Wire + crate::sockopt::Tune,
    {
        listener_on("/a", false, stream, ctx).await
    }

    pub(crate) async fn listener_on<S>(
        path: &str,
        icy: bool,
        stream: S,
        ctx: &Arc<Ctx>,
    ) -> Playing<S>
    where
        S: tokio::io::AsyncRead + crate::wire::Wire + crate::sockopt::Tune,
    {
        let icy = if icy { "Icy-MetaData: 1\r\n" } else { "" };
        let raw = format!("GET {path} HTTP/1.1\r\nHost: x\r\n{icy}\r\n");
        let raw = raw.as_bytes();
        let (head, _) = cmx_icy::request::parse_head(raw, &cmx_icy::request::HeadLimits::default())
            .unwrap()
            .unwrap();
        crate::listen::begin(Listener {
            stream,
            peer: Peer::Unix,
            head,
            mount: crate::admission::Admitted::for_test(ctx.mounts.get(path).unwrap()),
            hsts: None,
            https: false,
            instead: None,
            ctx: Arc::clone(ctx),
        })
        .await
        .unwrap()
    }

    fn seat<S>(listener: Playing<S>) -> Box<Seated<S, ()>> {
        Box::new(Seated {
            listener,
            _held: (),
        })
    }

    /// Reads until `want` shows up.
    async fn read_until(c: &mut (impl tokio::io::AsyncRead + Unpin), want: &[u8]) {
        let mut got = Vec::new();
        while !got.windows(want.len()).any(|w| w == want) {
            let n = timeout(WAIT, c.read_buf(&mut got)).await.unwrap().unwrap();
            assert!(n > 0, "closed after {:?}", String::from_utf8_lossy(&got));
        }
    }

    #[tokio::test]
    async fn listeners_spread_evenly_play_and_close_on_stop() {
        let (ctx, slot) = live().await;
        let shards = Shards::start(3).await.unwrap();
        let held = Arc::new(());
        let mut clients = Vec::new();
        for _ in 0..7 {
            let (client, server) = UnixStream::pair().unwrap();
            shards.hand_off(listener(server, &ctx).await, Box::new(Arc::clone(&held)));
            clients.push(client);
        }
        let mut loads = shards.loads();
        loads.sort_unstable();
        assert_eq!(loads, [2, 2, 3]);
        for c in &mut clients {
            read_until(c, b"\r\n\r\n").await;
        }
        // Pushed on this runtime, heard on every shard.
        slot.writer().unwrap().push(
            bytes::Bytes::from_static(b"audio!"),
            Duration::from_millis(100),
        );
        for c in &mut clients {
            read_until(c, b"audio!").await;
        }
        // One leaves: its place is free again, and the next listener takes it.
        drop(clients.pop());
        slot.writer().unwrap().push(
            bytes::Bytes::from_static(b"more"),
            Duration::from_millis(100),
        );
        timeout(WAIT, async {
            while shards.loads().iter().sum::<usize>() != 6 {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        })
        .await
        .unwrap();
        timeout(WAIT, shards.ping()).await.unwrap();

        timeout(WAIT, shards.stop()).await.unwrap();
        assert_eq!(shards.loads(), [0, 0, 0]);
        assert_eq!(
            Arc::strong_count(&held),
            1,
            "every connection's hold is gone"
        );
        assert_eq!(ctx.mounts.get("/a").unwrap().listeners(), 0);
        for c in &mut clients {
            let mut rest = Vec::new();
            // The end of the stream, or a reset: closed either way.
            let _ = timeout(WAIT, c.read_to_end(&mut rest)).await.unwrap();
        }
        // After the end: closed at once, nothing leaks.
        let (mut client, server) = UnixStream::pair().unwrap();
        shards.hand_off(listener(server, &ctx).await, Box::new(Arc::clone(&held)));
        let _ = timeout(WAIT, client.read_to_end(&mut Vec::new()))
            .await
            .unwrap();
        assert_eq!(Arc::strong_count(&held), 1);
        assert!(
            timeout(Duration::from_millis(50), shards.ping())
                .await
                .is_err(),
            "a shard that is gone does not answer"
        );
    }

    #[tokio::test]
    async fn tcp_sockets_move_too_and_dropping_the_shards_closes_them() {
        let (ctx, _slot) = live().await;
        let shards = Shards::start(1).await.unwrap();
        let l = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let mut client = TcpStream::connect(l.local_addr().unwrap()).await.unwrap();
        let (server, _) = l.accept().await.unwrap();
        shards.hand_off(listener(server, &ctx).await, Box::new(()));
        read_until(&mut client, b"\r\n\r\n").await;
        drop(shards);
        let _ = timeout(WAIT, client.read_to_end(&mut Vec::new()))
            .await
            .unwrap();
    }

    /// Every listener has this state; the future too while it is not in its group.
    #[tokio::test]
    async fn a_listener_future_stays_small() {
        let (ctx, _slot) = live().await;
        let (_client, server) = UnixStream::pair().unwrap();
        let l = listener(server, &ctx).await;
        let l = seat(l);
        let state = std::mem::size_of_val(&*l);
        let task = std::mem::size_of_val(&play(l, Arc::default()));
        assert!(
            state + task <= 800,
            "state {state} bytes, play's future {task} bytes"
        );
    }

    #[tokio::test]
    async fn a_mount_has_one_relay_per_shard_while_it_has_listeners() {
        let (ctx, slot) = live().await;
        let relays = Arc::new(Relays::default());
        let mut tasks = Vec::new();
        let mut clients = Vec::new();
        for _ in 0..3 {
            let (client, server) = UnixStream::pair().unwrap();
            let l = listener(server, &ctx).await;
            tasks.push(tokio::spawn(play(seat(l), Arc::clone(&relays))));
            clients.push(client);
        }
        slot.writer().unwrap().push(
            bytes::Bytes::from_static(b"one"),
            Duration::from_millis(100),
        );
        for c in &mut clients {
            read_until(c, b"one").await;
        }
        // In step, so the group has them and their tasks are over.
        for t in tasks {
            timeout(WAIT, t).await.unwrap().unwrap();
        }
        let mount = ctx.mounts.get("/a").unwrap();
        assert!(relays.get(&mount).group.is_running());
        for left in (0..3).rev() {
            assert_eq!(relays.len(), 1, "a listener still plays");
            drop(clients.pop());
            // Its closed connection shows at the next write.
            slot.writer().unwrap().push(
                bytes::Bytes::from_static(b"more"),
                Duration::from_millis(100),
            );
            timeout(WAIT, async {
                while mount.listeners() != left {
                    tokio::time::sleep(Duration::from_millis(5)).await;
                }
            })
            .await
            .unwrap();
        }
        tokio::task::yield_now().await;
        assert_eq!(
            relays.len(),
            0,
            "the last one took the group and the relay with it"
        );
        // The next listener starts it again, from what the mount has.
        let (mut client, server) = UnixStream::pair().unwrap();
        let l = listener(server, &ctx).await;
        let task = tokio::spawn(play(seat(l), Arc::clone(&relays)));
        slot.writer().unwrap().push(
            bytes::Bytes::from_static(b"two"),
            Duration::from_millis(100),
        );
        read_until(&mut client, b"two").await;
        assert_eq!(relays.len(), 1);
        task.abort();
    }

    /// An overloaded shard: its thread gets no time while a new Ogg chain starts and more than
    /// the whole buffer goes by. Its listeners skip, and still get the new chain's header.
    #[tokio::test]
    async fn a_header_the_relay_skipped_over_is_sent() {
        let (ctx, slot) = live().await;
        let chain = |header: &'static [u8], audio_start| crate::mounts::LiveInfo {
            content_type: "application/ogg".into(),
            header: Some(crate::mounts::StreamHeader {
                bytes: bytes::Bytes::from_static(header),
                audio_start,
            }),
            icy: false,
            source: crate::mounts::SourceInfo::default(),
            subtype: None,
            first_seq: 0,
        };
        let tick = Duration::from_millis(100);
        slot.set_live(chain(b"OggS-first", 0));
        let (mut client, server) = UnixStream::pair().unwrap();
        let l = listener(server, &ctx).await;
        let task = tokio::spawn(play(seat(l), Arc::default()));
        slot.writer()
            .unwrap()
            .push(bytes::Bytes::from_static(b"audio-1"), tick);
        read_until(&mut client, b"audio-1").await;

        // No await from here to the last push: neither the relay nor the listener runs.
        let header = b"OggS-second";
        let w = slot.writer().unwrap();
        let at = w.push(bytes::Bytes::from_static(header), Duration::ZERO);
        slot.set_live(chain(header, at + 1));
        for _ in 0..1000 {
            w.push(bytes::Bytes::from_static(b"skipped"), tick);
        }
        read_until(&mut client, header).await;
        w.push(bytes::Bytes::from_static(b"audio-2"), tick);
        read_until(&mut client, b"audio-2").await;
        task.abort();
    }

    /// A listener can come to its task from elsewhere, in the middle of a batch.
    #[tokio::test]
    async fn what_was_left_unwritten_goes_out_first() {
        let (ctx, slot) = live().await;
        let (mut client, server) = UnixStream::pair().unwrap();
        let rest = [&b"rest-1,"[..], b"", b"rest-2,"].map(bytes::Bytes::from_static);
        let l = listener(server, &ctx).await.coming_with(rest.into(), 0);
        let relays = Arc::new(Relays::default());
        let task = tokio::spawn(play(seat(l), relays));
        slot.writer().unwrap().push(
            bytes::Bytes::from_static(b"audio"),
            Duration::from_millis(100),
        );
        read_until(&mut client, b"\r\n\r\nrest-1,rest-2,audio").await;
        let mount = ctx.mounts.get("/a").unwrap();
        assert_eq!(
            mount.metrics().egress_bytes(),
            19,
            "what was left is counted too"
        );
        task.abort();
    }

    /// The skips it had count on: one more and it is cut.
    #[tokio::test]
    async fn skips_counted_elsewhere_still_count() {
        let (ctx, slot) = live().await;
        let max = ctx
            .mounts
            .get("/a")
            .unwrap()
            .config()
            .settings
            .max_lag_skips;
        for (skips, cut) in [(max, true), (0, false)] {
            let (mut client, server) = UnixStream::pair().unwrap();
            let l = listener(server, &ctx).await.coming_with(Vec::new(), skips);
            let relays = Arc::new(Relays::default());
            // More than the whole buffer goes by before its task runs.
            for _ in 0..1000 {
                slot.writer().unwrap().push(
                    bytes::Bytes::from_static(b"skipped"),
                    Duration::from_millis(100),
                );
            }
            let task = tokio::spawn(play(seat(l), relays));
            if cut {
                timeout(WAIT, task).await.unwrap().unwrap();
            } else {
                read_until(&mut client, b"\r\n\r\n").await;
                tokio::time::sleep(Duration::from_millis(50)).await;
                assert_eq!(ctx.mounts.get("/a").unwrap().listeners(), 1, "plays on");
                task.abort();
            }
        }
    }
}
