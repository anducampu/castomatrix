//! The real client behind a trusted reverse proxy (spec "Deploying behind Cloudflare and
//! reverse proxies"): forwarding headers are believed only from trusted peers, so they can't be
//! spoofed. Per-IP limits, the auth lockout and logs then use the real client IP.
//!
//! - From a Cloudflare peer (the `"cloudflare"` preset): `CF-Connecting-IP`.
//! - Otherwise `X-Forwarded-For`, read right to left: trusted hops are skipped and the first
//!   untrusted address is the client. Entries further left were written by the client and are
//!   never looked at, so junk there can't change the result.
//! - A missing or malformed value: the proxy itself is the client.
//!
//! On a listener with `proxy_protocol`, a layer-4 load balancer names the client before the first
//! byte of the request ([`read_header`]). That client counts like a TCP peer from then on: its
//! forwarding headers are believed only if it is a trusted proxy too.

use std::net::{IpAddr, SocketAddr};

use cmx_core::config::{Cidr, ListenConfig, ProxyProtocol, TrustedProxy};
use cmx_icy::proxy::{Client, Header, Progress, ProxyError, Version, parse};
use cmx_icy::request::RequestHead;
use tokio::io::{AsyncRead, AsyncReadExt};

use crate::conn::Peer;

/// Most `X-Forwarded-For` hops looked at.
const MAX_HOPS: usize = 32;

/// One listener's trusted proxies.
#[derive(Debug, Default)]
pub(crate) struct Trust {
    nets: Vec<Cidr>,
    cloudflare: Vec<Cidr>,
    unix: bool,
    /// `require_trusted_proxy`: refuse other peers. Also with `proxy_protocol`, whose header is
    /// believed without further proof.
    pub(crate) require: bool,
    /// The PROXY protocol header every connection starts with.
    pub(crate) header: Option<Version>,
    /// When a bad one was last logged.
    warned: std::sync::Mutex<Option<std::time::Instant>>,
}

/// A balancer that sends no or another header is logged this often per listener, not for each of
/// its connections.
const WARN_EVERY: std::time::Duration = std::time::Duration::from_secs(10);

impl Trust {
    /// For `listen`, with the server's default list and the loaded Cloudflare ranges.
    pub(crate) fn new(listen: &ListenConfig, server: &[TrustedProxy], cloudflare: &[Cidr]) -> Self {
        let mut t = Self {
            require: listen.require_trusted_proxy || listen.proxy_protocol != ProxyProtocol::Off,
            header: match listen.proxy_protocol {
                ProxyProtocol::Off => None,
                ProxyProtocol::V1 => Some(Version::V1),
                ProxyProtocol::V2 => Some(Version::V2),
            },
            ..Self::default()
        };
        for entry in listen.trusted(server) {
            match entry {
                TrustedProxy::Net(c) => t.nets.push(*c),
                TrustedProxy::Cloudflare => t.cloudflare.extend_from_slice(cloudflare),
                TrustedProxy::Unix => t.unix = true,
            }
        }
        t
    }

    #[cfg(fuzzing)]
    pub(crate) fn for_fuzzing(nets: &[Cidr], cloudflare: &[Cidr]) -> Self {
        Self {
            nets: nets.to_vec(),
            cloudflare: cloudflare.to_vec(),
            ..Self::default()
        }
    }

    fn is_cloudflare(&self, ip: IpAddr) -> bool {
        self.cloudflare.iter().any(|c| c.contains(ip))
    }

    /// True if `ip` is a trusted proxy.
    pub(crate) fn trusts(&self, ip: IpAddr) -> bool {
        self.nets.iter().any(|c| c.contains(ip)) || self.is_cloudflare(ip)
    }

    /// True if `peer` (the connection's own peer) is a trusted proxy, so its forwarding
    /// headers count.
    pub(crate) fn trusts_peer(&self, peer: Peer) -> bool {
        match peer {
            Peer::Tcp(addr) => self.trusts(addr.ip()),
            Peer::Unix => self.unix,
            // Named by a PROXY protocol header: a proxy behind the load balancer.
            Peer::Forwarded { client, .. } => self.trusts(client),
        }
    }

    /// True if a bad PROXY protocol header should be logged now.
    pub(crate) fn warn_now(&self) -> bool {
        let mut last = self
            .warned
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let now = last.is_none_or(|t| t.elapsed() >= WARN_EVERY);
        if now {
            *last = Some(std::time::Instant::now());
        }
        now
    }

    /// The client a request comes from: `peer` itself unless it is a trusted proxy that
    /// names the client.
    pub(crate) fn resolve(&self, peer: Peer, head: &RequestHead) -> Peer {
        let (via, from_cloudflare) = match peer {
            Peer::Tcp(addr) if self.trusts(addr.ip()) => {
                (Some(addr), self.is_cloudflare(addr.ip()))
            }
            Peer::Unix if self.unix => (None, false),
            Peer::Forwarded { client, via } if self.trusts(client) => {
                (via, self.is_cloudflare(client))
            }
            _ => return peer,
        };
        let forwarded = |client| Peer::Forwarded { client, via };
        if from_cloudflare && let Some(ip) = head.header_str("cf-connecting-ip").and_then(parse_hop)
        {
            return forwarded(ip);
        }
        // Every X-Forwarded-For header, in order, as one list. Split as bytes: junk from the
        // client in one hop must not hide the hops its proxy added.
        let hops: Vec<&[u8]> = head
            .headers
            .iter()
            .filter(|(n, _)| n == "x-forwarded-for")
            .flat_map(|(_, v)| v.split(|b| *b == b','))
            .collect();
        let mut client = None;
        for hop in hops.iter().rev().take(MAX_HOPS) {
            let Some(ip) = std::str::from_utf8(hop).ok().and_then(parse_hop) else {
                break; // malformed where a trusted proxy should have written: don't guess
            };
            client = Some(ip);
            if !self.trusts(ip) {
                break;
            }
        }
        client.map_or(peer, forwarded)
    }
}

/// Why no PROXY protocol header was read.
#[derive(Debug, thiserror::Error)]
pub(crate) enum HeaderError {
    /// Closed or reset without sending anything, as a plain TCP health check does. Nothing is wrong.
    #[error("closed at once")]
    Nothing,
    #[error("connection closed within the PROXY protocol header")]
    Closed,
    #[error(transparent)]
    Io(std::io::Error),
    #[error(transparent)]
    Bad(#[from] ProxyError),
}

/// Reads the PROXY protocol header, and nothing after it.
pub(crate) async fn read_header<S: AsyncRead + Unpin>(
    stream: &mut S,
    version: Version,
) -> Result<Header, HeaderError> {
    let mut buf = Vec::new();
    loop {
        let missing = match parse(version, &buf)? {
            Progress::Done(header) => return Ok(header),
            Progress::Need(n) => n,
        };
        // `parse` never lets the header grow past a few KB.
        let had = buf.len();
        buf.resize(had + missing, 0);
        let n = match stream.read(&mut buf[had..]).await {
            Ok(0) | Err(_) if had == 0 => return Err(HeaderError::Nothing),
            Ok(0) => return Err(HeaderError::Closed),
            Ok(n) => n,
            Err(e) => return Err(HeaderError::Io(e)),
        };
        buf.truncate(had + n);
    }
}

/// The connection's peer after its PROXY protocol header.
pub(crate) fn named(peer: Peer, header: &Header) -> Peer {
    let via = match peer {
        Peer::Tcp(addr) => Some(addr),
        Peer::Unix => None,
        Peer::Forwarded { via, .. } => via,
    };
    match header.client {
        Client::Addr(client) => Peer::Forwarded { client, via },
        Client::Unknown | Client::Local => peer,
    }
}

/// An address as proxies write it: `203.0.113.7`, `203.0.113.7:4711`, `2001:db8::1`,
/// `[2001:db8::1]` or `[2001:db8::1]:4711`. IPv4-mapped IPv6 becomes IPv4.
fn parse_hop(hop: &str) -> Option<IpAddr> {
    let hop = hop.trim();
    let ip = if let Some(rest) = hop.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        if !(after.is_empty() || after.strip_prefix(':').is_some_and(valid_port)) {
            return None;
        }
        inner.parse().ok()?
    } else if let Ok(ip) = hop.parse::<IpAddr>() {
        ip
    } else {
        let addr: SocketAddr = hop.parse().ok()?;
        addr.ip()
    };
    Some(match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        v4 => v4,
    })
}

fn valid_port(p: &str) -> bool {
    !p.is_empty() && p.len() <= 5 && p.parse::<u16>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use cmx_icy::request::{HeadLimits, parse_head};

    fn trust(list: &[&str], cloudflare: &[&str]) -> Trust {
        let entries: Vec<String> = list.iter().map(|s| format!("\"{s}\"")).collect();
        let cfg = cmx_core::config::Config::parse(&format!(
            "[server]\ncloudflare_ips_file = \"/dev/null\"\n[[listen]]\naddress = \"0.0.0.0:8080\"\ntrusted_proxies = [{}]\n",
            entries.join(",")
        ))
        .unwrap();
        let cf: Vec<Cidr> = cloudflare.iter().map(|c| c.parse().unwrap()).collect();
        Trust::new(&cfg.listen[0], &[], &cf)
    }

    fn head(headers: &str) -> RequestHead {
        let raw = format!("GET /live HTTP/1.1\r\n{headers}\r\n");
        parse_head(raw.as_bytes(), &HeadLimits::default())
            .unwrap()
            .unwrap()
            .0
    }

    fn client(t: &Trust, peer: &str, headers: &str) -> String {
        match t.resolve(Peer::Tcp(peer.parse().unwrap()), &head(headers)) {
            Peer::Forwarded { client, .. } => client.to_string(),
            Peer::Tcp(a) => format!("direct {}", a.ip()),
            Peer::Unix => "unix".into(),
        }
    }

    #[test]
    fn hops() {
        for (hop, want) in [
            ("203.0.113.7", Some("203.0.113.7")),
            (" 203.0.113.7:4711 ", Some("203.0.113.7")),
            ("2001:db8::1", Some("2001:db8::1")),
            ("[2001:db8::1]", Some("2001:db8::1")),
            ("[2001:db8::1]:443", Some("2001:db8::1")),
            ("::ffff:198.51.100.2", Some("198.51.100.2")),
            ("unknown", None),
            ("", None),
            ("[2001:db8::1]x", None),
            ("[2001:db8::1]:99999", None),
            ("203.0.113.7:", None),
            ("evil.example", None),
        ] {
            assert_eq!(
                parse_hop(hop).map(|i| i.to_string()).as_deref(),
                want,
                "{hop:?}"
            );
        }
    }

    #[test]
    fn only_trusted_peers_are_believed() {
        let t = trust(&["10.0.0.0/8"], &[]);
        let xff = "X-Forwarded-For: 203.0.113.7\r\n";
        assert_eq!(client(&t, "10.1.2.3:5000", xff), "203.0.113.7");
        assert_eq!(
            client(&t, "192.0.2.9:5000", xff),
            "direct 192.0.2.9",
            "spoof ignored"
        );
        assert_eq!(
            client(&t, "10.1.2.3:5000", ""),
            "direct 10.1.2.3",
            "no header"
        );
    }

    #[test]
    fn x_forwarded_for_is_read_right_to_left() {
        let t = trust(&["10.0.0.0/8"], &[]);
        // client-supplied junk, the real client, then our own proxy chain.
        let h = "X-Forwarded-For: 1.1.1.1, garbage, 203.0.113.7, 10.0.0.5\r\n";
        assert_eq!(client(&t, "10.1.2.3:5000", h), "203.0.113.7");
        // Two headers are one list.
        let h = "X-Forwarded-For: 198.51.100.1\r\nX-Forwarded-For: 203.0.113.8\r\n";
        assert_eq!(client(&t, "10.1.2.3:5000", h), "203.0.113.8");
        // Every hop trusted: the leftmost is the client.
        let h = "X-Forwarded-For: 10.9.9.9, 10.0.0.5\r\n";
        assert_eq!(client(&t, "10.1.2.3:5000", h), "10.9.9.9");
        // Malformed where our proxy writes: fall back to the proxy.
        let h = "X-Forwarded-For: 203.0.113.7, nonsense\r\n";
        assert_eq!(client(&t, "10.1.2.3:5000", h), "direct 10.1.2.3");
        // A malformed hop behind a trusted one: the trusted one is as far as we can tell.
        let h = "X-Forwarded-For: nonsense, 10.0.0.5\r\n";
        assert_eq!(client(&t, "10.1.2.3:5000", h), "10.0.0.5");
        // Very long chains: only the last hops are looked at.
        let long = format!(
            "X-Forwarded-For: 203.0.113.9{}\r\n",
            ", 10.0.0.1".repeat(100)
        );
        assert_eq!(client(&t, "10.1.2.3:5000", &long), "10.0.0.1");
    }

    /// A client's non-UTF-8 junk used to drop the whole header line, with the hop the proxy
    /// added: failures were then charged to the proxy, locking out whoever shares its address.
    #[test]
    fn non_utf8_junk_does_not_hide_the_proxys_hop() {
        let t = trust(&["10.0.0.0/8"], &[]);
        let resolve = |value: &[u8]| {
            let mut raw = b"GET / HTTP/1.1\r\nX-Forwarded-For: ".to_vec();
            raw.extend_from_slice(value);
            raw.extend_from_slice(b"\r\n\r\n");
            let (h, _) = parse_head(&raw, &HeadLimits::default()).unwrap().unwrap();
            t.resolve(Peer::Tcp("10.1.2.3:5000".parse().unwrap()), &h)
        };
        let client = |p: Peer| match p {
            Peer::Forwarded { client, .. } => Some(client.to_string()),
            _ => None,
        };
        assert_eq!(
            client(resolve(b"\xff, 203.0.113.7")).as_deref(),
            Some("203.0.113.7")
        );
        assert_eq!(
            client(resolve(b"\xff")),
            None,
            "nothing usable: the proxy itself"
        );
        assert_eq!(
            client(resolve(b"203.0.113.7, \xff")),
            None,
            "malformed: don't guess"
        );
    }

    #[test]
    fn cf_connecting_ip_only_from_cloudflare() {
        let t = trust(&["10.0.0.0/8", "cloudflare"], &["173.245.48.0/20"]);
        let h = "CF-Connecting-IP: 203.0.113.7\r\nX-Forwarded-For: 198.51.100.1\r\n";
        assert_eq!(client(&t, "173.245.48.10:443", h), "203.0.113.7");
        // A local proxy might pass a client's own CF-Connecting-IP through: not believed.
        assert_eq!(client(&t, "10.1.2.3:5000", h), "198.51.100.1");
        // Bad CF header from Cloudflare: X-Forwarded-For instead.
        let h = "CF-Connecting-IP: x\r\nX-Forwarded-For: 198.51.100.1\r\n";
        assert_eq!(client(&t, "173.245.48.10:443", h), "198.51.100.1");
    }

    /// The request Cloudflare forwarded to the origin and that day's published ranges
    /// (observed 2026-11-20, `tests/fixtures/observed/cloudflare/`).
    #[test]
    fn observed_cloudflare_request() {
        let dir = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../tests/fixtures/observed/cloudflare");
        let ranges = cmx_core::config::read_cidr_file(&dir.join("cloudflare-ips.txt")).unwrap();
        let cfg = cmx_core::config::Config::parse(
            "[server]\ncloudflare_ips_file = \"/dev/null\"\n[[listen]]\naddress = \"0.0.0.0:80\"\ntrusted_proxies = [\"cloudflare\"]\n",
        )
        .unwrap();
        let t = Trust::new(&cfg.listen[0], &[], &ranges);
        let text =
            std::fs::read_to_string(dir.join("origin-request-get-listener-icy1.txt")).unwrap();
        let raw = text.replace('\n', "\r\n") + "\r\n";
        let (h, _) = parse_head(raw.as_bytes(), &HeadLimits::default())
            .unwrap()
            .unwrap();

        // The edge that sent it (172.71.0.0/16 is in 172.64.0.0/13).
        let edge: SocketAddr = "172.71.247.90:12980".parse().unwrap();
        match t.resolve(Peer::Tcp(edge), &h) {
            Peer::Forwarded { client, via } => {
                assert_eq!(client.to_string(), "203.0.113.7");
                assert_eq!(via, Some(edge));
            }
            other => panic!("not resolved: {other:?}"),
        }
        // CF-Connecting-IP alone is enough (the fixture's X-Forwarded-For holds the same address).
        let no_xff: String = raw
            .split_inclusive("\r\n")
            .filter(|l| !l.to_ascii_lowercase().starts_with("x-forwarded-for:"))
            .collect();
        let (h2, _) = parse_head(no_xff.as_bytes(), &HeadLimits::default())
            .unwrap()
            .unwrap();
        assert!(matches!(
            t.resolve(Peer::Tcp(edge), &h2),
            Peer::Forwarded { client, .. } if client.to_string() == "203.0.113.7"
        ));
        assert!(t.trusts_peer(Peer::Tcp(edge)), "X-Forwarded-Proto believed");
        assert_eq!(h.header_str("x-forwarded-proto"), Some("https"));
        // The same headers sent straight to the origin are not believed.
        let direct: SocketAddr = "192.0.2.10:5000".parse().unwrap();
        assert!(matches!(t.resolve(Peer::Tcp(direct), &h), Peer::Tcp(_)));
        assert!(!t.trusts_peer(Peer::Tcp(direct)));
    }

    #[test]
    fn unix_peers_when_trusted() {
        let cfg = cmx_core::config::Config::parse(
            "[[listen]]\naddress = \"unix:/run/a.sock\"\ntrusted_proxies = [\"unix\"]\n[[listen]]\naddress = \"unix:/run/b.sock\"\n",
        )
        .unwrap();
        let yes = Trust::new(&cfg.listen[0], &[], &[]);
        let no = Trust::new(&cfg.listen[1], &[], &[]);
        let h = head("X-Forwarded-For: 203.0.113.7\r\n");
        assert!(matches!(
            yes.resolve(Peer::Unix, &h),
            Peer::Forwarded { via: None, .. }
        ));
        assert!(matches!(no.resolve(Peer::Unix, &h), Peer::Unix));
    }
}
