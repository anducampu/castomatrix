//! Every Linux-specific socket call lives here (spec "Platform", "Data path").
//!
//! - Listening sockets: `SO_REUSEADDR`, a deep backlog, and `IPV6_V6ONLY` for IPv6 so
//!   `0.0.0.0:p` and `[::]:p` can be bound side by side (matching the config's clash rule).
//! - Listener connections: a small fixed `SO_SNDBUF` and `TCP_NOTSENT_LOWAT` so audio waits in
//!   the shared ring, not in a per-listener kernel queue that auto-tunes up to megabytes;
//!   `TCP_NODELAY` (chunks are already batched); `TCP_USER_TIMEOUT` so vanished peers are
//!   dropped by the kernel in seconds, not after ~15 minutes of retransmits.

use std::io;
use std::net::SocketAddr;
use std::time::Duration;

use socket2::{Domain, Protocol, SockAddr, SockRef, Socket, Type};
use tokio::net::{TcpStream, UnixStream};

/// Pending-connection queue for listening sockets (the kernel caps it at `somaxconn`).
const BACKLOG: i32 = 4096;

/// Creates a non-blocking listening TCP socket for `addr`.
pub(crate) fn bind_tcp(addr: SocketAddr) -> io::Result<std::net::TcpListener> {
    let socket = Socket::new(Domain::for_address(addr), Type::STREAM, Some(Protocol::TCP))?;
    socket.set_reuse_address(true)?;
    if addr.is_ipv6() {
        socket.set_only_v6(true)?;
    }
    socket.set_nonblocking(true)?;
    socket.bind(&addr.into())?;
    socket.listen(BACKLOG)?;
    Ok(socket.into())
}

/// True if nothing listens on the Unix socket file at `path` any more (the kernel refuses the
/// connection). False if something does, also when its backlog is full. Any other error (no
/// permission, say) proves nothing and is returned. Never blocks.
pub(crate) fn unix_socket_is_stale(path: &std::path::Path) -> io::Result<bool> {
    let socket = Socket::new(Domain::UNIX, Type::STREAM, None)?;
    socket.set_nonblocking(true)?;
    match socket.connect(&SockAddr::unix(path)?) {
        Ok(()) => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::WouldBlock => Ok(false),
        Err(e) if e.kind() == io::ErrorKind::ConnectionRefused => Ok(true),
        Err(e) => Err(e),
    }
}

/// Socket settings for a listener connection.
#[derive(Debug, Clone, Copy)]
pub(crate) struct ListenerTuning {
    pub(crate) send_buffer: usize,
    pub(crate) notsent_lowat: u32,
    pub(crate) user_timeout: Duration,
}

/// Applies listener socket settings; a no-op for socket types without them.
pub(crate) trait Tune {
    /// Applies `t`. Failures are logged, never fatal: a listener still works with kernel
    /// defaults.
    fn tune_listener(&self, t: &ListenerTuning);
}

impl Tune for TcpStream {
    fn tune_listener(&self, t: &ListenerTuning) {
        let s = SockRef::from(self);
        let results = [
            ("SO_SNDBUF", s.set_send_buffer_size(t.send_buffer)),
            (
                "TCP_NOTSENT_LOWAT",
                s.set_tcp_notsent_lowat(t.notsent_lowat),
            ),
            ("TCP_NODELAY", s.set_tcp_nodelay(true)),
            (
                "TCP_USER_TIMEOUT",
                s.set_tcp_user_timeout(Some(t.user_timeout)),
            ),
        ];
        for (option, result) in results {
            if let Err(e) = result {
                tracing::debug!(option, error = %e, "could not set listener socket option");
            }
        }
    }
}

impl Tune for UnixStream {
    fn tune_listener(&self, _: &ListenerTuning) {}
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_a_refused_unix_socket_is_stale() {
        use std::os::unix::fs::PermissionsExt;
        let path = std::env::temp_dir().join(format!("cmx-stale-{}.sock", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let live = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
        live.bind(&SockAddr::unix(&path).unwrap()).unwrap();
        live.listen(0).unwrap();
        assert!(!unix_socket_is_stale(&path).unwrap());
        // A full backlog must neither block nor look stale.
        let mut held = Vec::new();
        for _ in 0..8 {
            let s = Socket::new(Domain::UNIX, Type::STREAM, None).unwrap();
            s.set_nonblocking(true).unwrap();
            let _ = s.connect(&SockAddr::unix(&path).unwrap());
            held.push(s);
        }
        assert!(!unix_socket_is_stale(&path).unwrap());
        // No permission to connect says nothing about it (root may connect anyway).
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o000)).unwrap();
        assert!(unix_socket_is_stale(&path).map_or(true, |stale| !stale));
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
        drop((held, live));
        assert!(unix_socket_is_stale(&path).unwrap());
        std::fs::remove_file(&path).unwrap();
    }

    #[tokio::test]
    async fn listener_options_are_applied() {
        let l =
            tokio::net::TcpListener::from_std(bind_tcp("127.0.0.1:0".parse().unwrap()).unwrap())
                .unwrap();
        let addr = l.local_addr().unwrap();
        let _client = TcpStream::connect(addr).await.unwrap();
        let (server, _) = l.accept().await.unwrap();
        server.tune_listener(&ListenerTuning {
            send_buffer: 64 * 1024,
            notsent_lowat: 16 * 1024,
            user_timeout: Duration::from_secs(20),
        });
        let s = SockRef::from(&server);
        let sndbuf = s.send_buffer_size().unwrap();
        // Linux doubles the requested value (for bookkeeping), capped by net.core.wmem_max.
        assert!(
            (64 * 1024..=128 * 1024).contains(&sndbuf),
            "SO_SNDBUF {sndbuf}"
        );
        assert_eq!(s.tcp_notsent_lowat().unwrap(), 16 * 1024);
        assert!(s.tcp_nodelay().unwrap());
        assert_eq!(s.tcp_user_timeout().unwrap(), Some(Duration::from_secs(20)));
    }

    #[test]
    fn ipv4_and_ipv6_wildcards_bind_the_same_port() {
        let v4 = bind_tcp("0.0.0.0:0".parse().unwrap()).unwrap();
        let port = v4.local_addr().unwrap().port();
        match bind_tcp(SocketAddr::from(([0u16; 8], port))) {
            Ok(v6) => assert_eq!(v6.local_addr().unwrap().port(), port),
            // Hosts with IPv6 disabled can't test this.
            Err(e) if e.kind() == io::ErrorKind::AddrNotAvailable
                || e.raw_os_error() == Some(97) /* EAFNOSUPPORT */ => {}
            Err(e) => panic!("IPv6 wildcard must be v6-only: {e}"),
        }
    }

    #[test]
    fn rebinding_right_after_close_works() {
        let first = bind_tcp("127.0.0.1:0".parse().unwrap()).unwrap();
        let addr = first.local_addr().unwrap();
        drop(first);
        bind_tcp(addr).expect("SO_REUSEADDR lets a restart bind again at once");
    }
}
