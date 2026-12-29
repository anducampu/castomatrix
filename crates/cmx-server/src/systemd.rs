//! systemd integration (spec "Platform"): readiness and watchdog notifications,
//! socket activation, and an open-file limit check. All of it is a no-op outside systemd.
//!
//! - `sd_notify`: datagrams to `$NOTIFY_SOCKET` (a path, or `@name` for the abstract
//!   namespace), from the protocol as documented in sd_notify(3) and systemd.service(5).
//! - Watchdog: `WATCHDOG=1` at half of `$WATCHDOG_USEC` (if `$WATCHDOG_PID` is unset or ours).
//! - Socket activation: sockets passed as `LISTEN_FDS`, adopted through the `listenfd` crate
//!   (taking ownership of an inherited fd needs `unsafe`, which our crates forbid) and matched
//!   to `[[listen]]` blocks by their bound address.

use std::io;
use std::net::SocketAddr;
use std::os::unix::net::{SocketAddr as UnixAddr, UnixDatagram};
use std::path::{Path, PathBuf};
use std::time::Duration;

/// Sends `sd_notify` messages to systemd.
#[derive(Debug)]
pub(crate) struct Notifier {
    sock: UnixDatagram,
    addr: UnixAddr,
}

impl Notifier {
    /// From `$NOTIFY_SOCKET`; `None` when not started by systemd with notify access.
    pub(crate) fn from_env() -> Option<Self> {
        let value = std::env::var_os("NOTIFY_SOCKET")?;
        Self::new(value.to_str()?).ok()
    }

    /// For the notify socket `target`: a path, or `@name` for an abstract socket.
    pub(crate) fn new(target: &str) -> io::Result<Self> {
        let addr = match target.strip_prefix('@') {
            Some(name) => {
                use std::os::linux::net::SocketAddrExt;
                UnixAddr::from_abstract_name(name.as_bytes())?
            }
            None => UnixAddr::from_pathname(target)?,
        };
        Ok(Self {
            sock: UnixDatagram::unbound()?,
            addr,
        })
    }

    /// Sends `msg` (newline-separated `KEY=value` lines). Failures are logged, never fatal.
    pub(crate) fn notify(&self, msg: &str) {
        if let Err(e) = self.sock.send_to_addr(msg.as_bytes(), &self.addr) {
            tracing::warn!(error = %e, "sd_notify failed");
        }
    }
}

/// The watchdog ping interval: half of `usec` (systemd's advice), if the watchdog is ours.
pub(crate) fn watchdog_interval(usec: Option<&str>, pid: Option<&str>) -> Option<Duration> {
    if let Some(pid) = pid
        && pid.trim().parse::<u32>().ok()? != std::process::id()
    {
        return None;
    }
    let usec: u64 = usec?.trim().parse().ok().filter(|&u| u > 0)?;
    // At least 1 µs: an interval of zero panics.
    Some(Duration::from_micros((usec / 2).max(1)))
}

/// [`watchdog_interval`] from the environment.
pub(crate) fn watchdog_from_env() -> Option<Duration> {
    let get = |k| std::env::var(k).ok();
    watchdog_interval(
        get("WATCHDOG_USEC").as_deref(),
        get("WATCHDOG_PID").as_deref(),
    )
}

/// A socket systemd passed in.
#[derive(Debug)]
pub(crate) enum Inherited {
    Tcp(std::net::TcpListener, SocketAddr),
    Unix(std::os::unix::net::UnixListener, PathBuf),
}

/// The listening sockets passed by systemd socket activation (`LISTEN_FDS`), if any. Sockets
/// of another kind (datagram, unnamed) are closed with a warning.
pub(crate) fn inherited() -> Vec<Inherited> {
    let mut fds = listenfd::ListenFd::from_env();
    let mut out = Vec::new();
    for i in 0..fds.len() {
        if let Ok(Some(l)) = fds.take_tcp_listener(i) {
            match l.local_addr() {
                Ok(a) => out.push(Inherited::Tcp(l, a)),
                Err(e) => {
                    tracing::warn!(fd = i + 3, error = %e, "inherited TCP socket has no address; closed")
                }
            }
            continue;
        }
        if let Ok(Some(l)) = fds.take_unix_listener(i) {
            match l
                .local_addr()
                .ok()
                .and_then(|a| a.as_pathname().map(Path::to_path_buf))
            {
                Some(p) => out.push(Inherited::Unix(l, p)),
                None => tracing::warn!(fd = i + 3, "inherited Unix socket has no path; closed"),
            }
            continue;
        }
        tracing::warn!(
            fd = i + 3,
            "inherited fd is not a listening TCP or Unix stream socket; ignored"
        );
    }
    out
}

/// Takes the inherited socket bound to `address`, if there is one.
pub(crate) fn take_matching(
    inherited: &mut Vec<Inherited>,
    address: &cmx_core::config::ListenAddress,
) -> Option<Inherited> {
    use cmx_core::config::ListenAddress;
    let i = inherited.iter().position(|s| match (s, address) {
        (Inherited::Tcp(_, a), ListenAddress::Tcp(want)) => a == want,
        (Inherited::Unix(_, p), ListenAddress::Unix(want)) => p == want,
        _ => false,
    })?;
    Some(inherited.swap_remove(i))
}

/// The soft `RLIMIT_NOFILE`, from `/proc/self/limits` (`None`: unlimited or unreadable).
pub(crate) fn open_files_limit() -> Option<u64> {
    parse_open_files(&std::fs::read_to_string("/proc/self/limits").ok()?)
}

fn parse_open_files(limits: &str) -> Option<u64> {
    let line = limits.lines().find(|l| l.starts_with("Max open files"))?;
    line["Max open files".len()..]
        .split_whitespace()
        .next()?
        .parse()
        .ok()
}

/// File descriptors needed besides `limits.max_connections` (reserved connections, sockets,
/// logs, the Cloudflare file…).
pub(crate) const FD_MARGIN: u64 = 96;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn notify_messages_reach_the_socket() {
        let dir = std::env::temp_dir().join(format!("cmx-notify-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("notify.sock");
        let _ = std::fs::remove_file(&path);
        let server = UnixDatagram::bind(&path).unwrap();
        let n = Notifier::new(path.to_str().unwrap()).unwrap();
        n.notify("READY=1\nSTATUS=serving");
        let mut buf = [0u8; 64];
        let len = server.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"READY=1\nSTATUS=serving");
        std::fs::remove_file(&path).unwrap();

        // Abstract namespace (`@name`).
        let name = format!("cmx-notify-test-{}", std::process::id());
        use std::os::linux::net::SocketAddrExt;
        let server =
            UnixDatagram::bind_addr(&UnixAddr::from_abstract_name(name.as_bytes()).unwrap())
                .unwrap();
        Notifier::new(&format!("@{name}"))
            .unwrap()
            .notify("WATCHDOG=1");
        let len = server.recv(&mut buf).unwrap();
        assert_eq!(&buf[..len], b"WATCHDOG=1");
    }

    #[test]
    fn watchdog_interval_is_half_and_only_for_us() {
        let me = std::process::id().to_string();
        assert_eq!(
            watchdog_interval(Some("30000000"), None),
            Some(Duration::from_secs(15))
        );
        assert_eq!(
            watchdog_interval(Some("30000000"), Some(&me)),
            Some(Duration::from_secs(15))
        );
        assert_eq!(
            watchdog_interval(Some("30000000"), Some("1")),
            None,
            "another process's"
        );
        assert_eq!(watchdog_interval(Some("0"), None), None);
        assert_eq!(watchdog_interval(Some("x"), None), None);
        assert_eq!(watchdog_interval(None, None), None);
    }

    #[test]
    fn open_files_from_proc_limits() {
        let text = "Limit                     Soft Limit           Hard Limit           Units     \n\
                    Max processes             63379                63379                processes \n\
                    Max open files            1024                 524288               files     \n";
        assert_eq!(parse_open_files(text), Some(1024));
        assert_eq!(
            parse_open_files("Max open files  unlimited  unlimited  files\n"),
            None
        );
        assert_eq!(parse_open_files(""), None);
        assert!(
            open_files_limit().is_some_and(|n| n > 0),
            "this process has a limit"
        );
    }

    #[test]
    fn inherited_sockets_match_by_address() {
        use cmx_core::config::ListenAddress;
        let a = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let a_addr = a.local_addr().unwrap();
        let b = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let b_addr = b.local_addr().unwrap();
        let mut list = vec![Inherited::Tcp(a, a_addr), Inherited::Tcp(b, b_addr)];
        assert!(matches!(
            take_matching(&mut list, &ListenAddress::Tcp(b_addr)),
            Some(Inherited::Tcp(_, x)) if x == b_addr
        ));
        assert!(
            take_matching(&mut list, &ListenAddress::Tcp(b_addr)).is_none(),
            "taken once"
        );
        assert!(take_matching(&mut list, &ListenAddress::Unix("/run/x.sock".into())).is_none());
        assert_eq!(list.len(), 1);
    }
}
