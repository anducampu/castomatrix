//! Shared by several test files.

use std::sync::atomic::{AtomicU16, Ordering};

/// A port for a test that has to know it before it is bound, or bind it twice. Never the same
/// one again in this process, and below the range that the kernel takes ports from
/// (32768 up), for connections and for port 0: one of those could be taken again at any moment.
pub fn free_port() -> u16 {
    const FIRST: u16 = 20_000;
    const COUNT: u16 = 12_000;
    static NEXT: AtomicU16 = AtomicU16::new(0);
    // Elsewhere in another process.
    let start = (std::process::id() % 120) as u16 * 100;
    loop {
        let n = NEXT.fetch_add(1, Ordering::Relaxed);
        assert!(n < COUNT, "no free port");
        let port = FIRST + (start + n) % COUNT;
        if std::net::TcpListener::bind(("0.0.0.0", port)).is_ok() {
            return port;
        }
    }
}
