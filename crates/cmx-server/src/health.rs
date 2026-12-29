//! `GET`/`HEAD /healthz` and `/readyz` (spec "Observability": health), answered on every
//! listener for load balancers and orchestrators.
//!
//! - `/healthz` (liveness): `200 ok` whenever the process can answer at all. No locks, no work.
//! - `/readyz` (readiness): `200 ready` while serving; `503` before every accept loop runs and
//!   from the moment shutdown begins, so a balancer stops sending traffic before sockets close.
//!   It never depends on a source being live: a server with no source still answers listeners.
//!
//! - `/readyz` is `503` too while there is a state file that can't be used: access tokens don't work.
//!
//! Capacity, drain, certificate and origin checks arrive with later milestones (v0.2, v0.4).

use std::sync::atomic::{AtomicU8, Ordering};

use cmx_icy::request::{Method, RequestHead};

use crate::response;

const STARTING: u8 = 0;
const READY: u8 = 1;
const STOPPING: u8 = 2;

/// Server lifecycle as `/readyz` reports it.
#[derive(Debug, Default)]
pub(crate) struct Readiness(AtomicU8);

impl Readiness {
    /// Every accept loop is running.
    pub(crate) fn set_ready(&self) {
        // Never back from stopping to ready.
        let _ = self
            .0
            .compare_exchange(STARTING, READY, Ordering::AcqRel, Ordering::Acquire);
    }

    /// Shutdown has begun.
    pub(crate) fn set_stopping(&self) {
        self.0.store(STOPPING, Ordering::Release);
    }

    /// Serving, neither starting nor stopping.
    pub(crate) fn is_ready(&self) -> bool {
        self.get() == READY
    }

    fn get(&self) -> u8 {
        self.0.load(Ordering::Acquire)
    }
}

/// Answers `/healthz` (`ready == false`) or `/readyz` (`ready == true`).
/// `state_unusable`: access tokens can't be checked.
pub(crate) fn answer(
    head: &RequestHead,
    ready: bool,
    state: &Readiness,
    state_unusable: bool,
) -> Vec<u8> {
    let head_only = head.method == Method::Head;
    let (status, reason, body) = if !ready {
        (200, "OK", "ok\n")
    } else {
        match state.get() {
            READY if state_unusable => {
                (503, "Service Unavailable", "the state file can't be used\n")
            }
            READY => (200, "OK", "ready\n"),
            STARTING => (503, "Service Unavailable", "starting\n"),
            _ => (503, "Service Unavailable", "shutting down\n"),
        }
    };
    response::simple(head.version, status, reason, &[], body, head_only)
}

#[cfg(test)]
mod tests {
    use super::*;
    use cmx_icy::request::{HeadLimits, parse_head};

    fn req(method: &str, path: &str) -> RequestHead {
        let raw = format!("{method} {path} HTTP/1.1\r\nHost: x\r\n\r\n");
        parse_head(raw.as_bytes(), &HeadLimits::default())
            .unwrap()
            .unwrap()
            .0
    }

    fn text(r: Vec<u8>) -> String {
        String::from_utf8(r).unwrap()
    }

    #[test]
    fn healthz_is_always_ok() {
        let s = Readiness::default();
        for step in [
            |_: &Readiness| {},
            Readiness::set_ready,
            Readiness::set_stopping,
        ] {
            step(&s);
            let r = text(answer(&req("GET", "/healthz"), false, &s, false));
            assert!(r.starts_with("HTTP/1.1 200 OK\r\n"), "{r}");
            assert!(r.ends_with("\r\n\r\nok\n"), "{r}");
        }
    }

    #[test]
    fn readyz_follows_the_lifecycle() {
        let s = Readiness::default();
        let get = |s: &Readiness| text(answer(&req("GET", "/readyz"), true, s, false));
        let r = get(&s);
        assert!(r.starts_with("HTTP/1.1 503 Service Unavailable\r\n"), "{r}");
        assert!(r.ends_with("\r\n\r\nstarting\n"), "{r}");
        s.set_ready();
        let r = get(&s);
        assert!(r.starts_with("HTTP/1.1 200 OK\r\n"), "{r}");
        assert!(r.contains("\r\nCache-Control: no-store\r\n"), "{r}");
        assert!(r.ends_with("\r\n\r\nready\n"), "{r}");
        s.set_stopping();
        s.set_ready(); // too late: stays stopping
        let r = get(&s);
        assert!(r.starts_with("HTTP/1.1 503 "), "{r}");
        assert!(r.ends_with("\r\n\r\nshutting down\n"), "{r}");
    }

    #[test]
    fn head_has_no_body() {
        let s = Readiness::default();
        s.set_ready();
        let r = text(answer(&req("HEAD", "/readyz"), true, &s, false));
        assert!(r.contains("\r\nContent-Length: 6\r\n"), "{r}");
        assert!(r.ends_with("\r\n\r\n"), "{r}");
    }
}
