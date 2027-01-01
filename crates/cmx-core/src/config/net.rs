//! Network listener config: `[[listen]]` blocks (spec "Network listeners, HTTP and HTTPS").

use std::fmt;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::PathBuf;
use std::str::FromStr;

use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Why a network value in the config was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum NetError {
    #[error(
        "{0:?} is not a listen address (use e.g. \"0.0.0.0:8080\", \"[::]:8080\" or \"unix:/run/castomatrix/http.sock\")"
    )]
    /// Neither `ip:port` nor `unix:/path`.
    Address(String),
    /// A `unix:` path that is not absolute.
    #[error("{0:?}: a unix socket path must be absolute")]
    RelativeUnixPath(String),
    /// Not an address or `address/prefix`.
    #[error("{0:?} is not a CIDR (use e.g. \"10.0.0.0/8\", \"2001:db8::/32\" or a single address)")]
    Cidr(String),
    /// Host bits set after the prefix (`10.1.2.3/8`), likely a typo.
    #[error("{text:?} has bits set after the prefix; did you mean \"{suggestion}\"?")]
    CidrHostBits {
        /// What was written.
        text: String,
        /// The network it probably meant.
        suggestion: String,
    },
}

/// Where a listener accepts connections.
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub enum ListenAddress {
    /// A TCP socket.
    Tcp(SocketAddr),
    /// A Unix domain socket, for a local reverse proxy or playout software.
    Unix(PathBuf),
}

impl FromStr for ListenAddress {
    type Err = NetError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let trimmed = text.trim();
        if let Some(path) = trimmed.strip_prefix("unix:") {
            let path = PathBuf::from(path);
            if !path.is_absolute() {
                return Err(NetError::RelativeUnixPath(text.to_owned()));
            }
            return Ok(Self::Unix(path));
        }
        trimmed
            .parse()
            .map(Self::Tcp)
            .map_err(|_| NetError::Address(text.to_owned()))
    }
}

impl fmt::Display for ListenAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Tcp(addr) => write!(f, "{addr}"),
            Self::Unix(path) => write!(f, "unix:{}", path.display()),
        }
    }
}

/// What a listener serves. A listener can have several roles.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Audio and metadata for listeners, status page.
    Listeners,
    /// Source connections (`PUT`, `SOURCE`) and source-authenticated metadata updates.
    Sources,
    /// Admin endpoints (`/admin/*`).
    Admin,
    /// The REST API (`/api/v1`).
    Api,
    /// Prometheus `/metrics`.
    Metrics,
}

impl Role {
    /// Every role.
    pub const ALL: [Role; 5] = [
        Role::Listeners,
        Role::Sources,
        Role::Admin,
        Role::Api,
        Role::Metrics,
    ];

    /// Roles a listener gets when it doesn't list any: everything except `metrics`, which
    /// is opt-in so stats are not public by accident.
    pub fn defaults() -> Vec<Role> {
        vec![Role::Listeners, Role::Sources, Role::Admin, Role::Api]
    }
}

impl fmt::Display for Role {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Role::Listeners => "listeners",
            Role::Sources => "sources",
            Role::Admin => "admin",
            Role::Api => "api",
            Role::Metrics => "metrics",
        })
    }
}

/// PROXY protocol header expected at the start of every connection of a listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProxyProtocol {
    /// None.
    #[default]
    Off,
    /// Version 1 (text).
    V1,
    /// Version 2 (binary).
    V2,
}

/// TLS mode of a listener.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Tls {
    /// Plain HTTP.
    #[default]
    Off,
    /// TLS only.
    On,
    /// Plain HTTP and TLS on the same port, chosen by the first byte.
    Auto,
}

/// An IP network such as `10.0.0.0/8`. A bare address means a single host.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Cidr {
    addr: IpAddr,
    prefix: u8,
}

impl Cidr {
    /// True for a network of every address (`0.0.0.0/0`, `::/0`).
    pub fn is_everything(&self) -> bool {
        self.prefix == 0
    }

    /// True if `ip` is inside this network. An IPv4 address seen as IPv4-mapped IPv6
    /// (`::ffff:a.b.c.d`, as on dual-stack sockets) matches IPv4 networks.
    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = match ip {
            IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
            v4 => v4,
        };
        match (self.addr, ip) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => {
                mask32(u32::from(ip), self.prefix) == u32::from(net)
            }
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                mask128(u128::from(ip), self.prefix) == u128::from(net)
            }
            _ => false,
        }
    }
}

/// Keeps the first `prefix` bits of `v` (`prefix` ≤ 32).
fn mask32(v: u32, prefix: u8) -> u32 {
    if prefix == 0 {
        0
    } else {
        v & (u32::MAX << (32 - u32::from(prefix)))
    }
}

/// Keeps the first `prefix` bits of `v` (`prefix` ≤ 128).
fn mask128(v: u128, prefix: u8) -> u128 {
    if prefix == 0 {
        0
    } else {
        v & (u128::MAX << (128 - u32::from(prefix)))
    }
}

impl Cidr {
    /// True if `other` is part of this network.
    pub fn covers(&self, other: &Self) -> bool {
        self.addr.is_ipv4() == other.addr.is_ipv4()
            && self.prefix <= other.prefix
            && self.contains(other.addr)
    }
}

impl FromStr for Cidr {
    type Err = NetError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let bad = || NetError::Cidr(text.to_owned());
        let trimmed = text.trim();
        let (addr, prefix) = match trimmed.split_once('/') {
            Some((a, p)) => (a, Some(p)),
            None => (trimmed, None),
        };
        let addr: IpAddr = addr.parse().map_err(|_| bad())?;
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let prefix = match prefix {
            None => max,
            Some(p) if !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit()) => {
                p.parse::<u8>().ok().filter(|&p| p <= max).ok_or_else(bad)?
            }
            Some(_) => return Err(bad()),
        };
        let network = match addr {
            IpAddr::V4(v4) => IpAddr::V4(mask32(u32::from(v4), prefix).into()),
            IpAddr::V6(v6) => IpAddr::V6(mask128(u128::from(v6), prefix).into()),
        };
        // An IPv4 network written as IPv6 is that network: addresses are compared as IPv4 then.
        if let IpAddr::V6(v6) = network
            && let (Some(v4), Some(prefix)) = (v6.to_ipv4_mapped(), prefix.checked_sub(96))
            && network == addr
        {
            return Ok(Self {
                addr: IpAddr::V4(v4),
                prefix,
            });
        }
        if network != addr {
            return Err(NetError::CidrHostBits {
                text: text.to_owned(),
                suggestion: format!("{network}/{prefix}"),
            });
        }
        Ok(Self { addr, prefix })
    }
}

impl fmt::Display for Cidr {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}/{}", self.addr, self.prefix)
    }
}

/// Implements string-based serde for a type with `FromStr` + `Display`.
macro_rules! serde_via_str {
    ($ty:ty, $expecting:literal) => {
        impl Serialize for $ty {
            fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
                s.collect_str(self)
            }
        }
        impl<'de> Deserialize<'de> for $ty {
            fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
                struct V;
                impl serde::de::Visitor<'_> for V {
                    type Value = $ty;
                    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                        f.write_str($expecting)
                    }
                    fn visit_str<E: serde::de::Error>(self, v: &str) -> Result<$ty, E> {
                        v.parse().map_err(E::custom)
                    }
                }
                d.deserialize_str(V)
            }
        }
    };
}

/// A `trusted_proxies` entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum TrustedProxy {
    /// Peers in this network.
    Net(Cidr),
    /// Cloudflare's published ranges, read from `[server] cloudflare_ips_file`. Only these
    /// peers' `CF-Connecting-IP` is believed.
    Cloudflare,
    /// Every peer of this Unix socket (a local reverse proxy). Unix listeners only.
    Unix,
}

impl FromStr for TrustedProxy {
    type Err = NetError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        match text.trim() {
            "cloudflare" => Ok(Self::Cloudflare),
            "unix" => Ok(Self::Unix),
            other => other.parse().map(Self::Net),
        }
    }
}

impl fmt::Display for TrustedProxy {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Net(c) => c.fmt(f),
            Self::Cloudflare => f.write_str("cloudflare"),
            Self::Unix => f.write_str("unix"),
        }
    }
}

/// Many networks, as sorted ranges: looking an address up takes a few steps however many there are.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Networks {
    v4: Vec<(u32, u32)>,
    v6: Vec<(u128, u128)>,
}

impl Networks {
    /// True if one of the networks has this address.
    pub fn contains(&self, ip: IpAddr) -> bool {
        match ip.to_canonical() {
            IpAddr::V4(a) => within(&self.v4, a.into()),
            IpAddr::V6(a) => within(&self.v6, a.into()),
        }
    }
}

impl FromIterator<Cidr> for Networks {
    fn from_iter<I: IntoIterator<Item = Cidr>>(nets: I) -> Self {
        let mut all = Self::default();
        for net in nets {
            match net.addr {
                IpAddr::V4(a) => {
                    let first = u32::from(a);
                    all.v4.push((first, first | !mask32(u32::MAX, net.prefix)));
                }
                IpAddr::V6(a) => {
                    let first = u128::from(a);
                    all.v6
                        .push((first, first | !mask128(u128::MAX, net.prefix)));
                }
            }
        }
        join(&mut all.v4);
        join(&mut all.v6);
        all
    }
}

fn within<T: Ord + Copy>(ranges: &[(T, T)], ip: T) -> bool {
    let after = ranges.partition_point(|(first, _)| *first <= ip);
    after > 0 && ranges[after - 1].1 >= ip
}

/// Sorts ranges and joins those that overlap.
fn join<T: Ord + Copy>(ranges: &mut Vec<(T, T)>) {
    ranges.sort_unstable();
    ranges.dedup_by(|next, last| {
        let joined = next.0 <= last.1;
        if joined {
            last.1 = last.1.max(next.1);
        }
        joined
    });
    ranges.shrink_to_fit();
}

/// Reads a CIDR list file (the Cloudflare preset). An empty list is an error: trusting nobody by
/// accident is confusing.
pub fn read_cidr_file(path: &std::path::Path) -> Result<Vec<Cidr>, String> {
    let out = read_networks(path)?;
    if out.is_empty() {
        return Err(format!("{}: no CIDRs in the file", path.display()));
    }
    Ok(out)
}

/// Reads a list of networks: one per line, blank lines and `#` comments ignored.
pub fn read_networks(path: &std::path::Path) -> Result<Vec<Cidr>, String> {
    let text = std::fs::read_to_string(path).map_err(|e| format!("{}: {e}", path.display()))?;
    let mut out = Vec::new();
    for (i, line) in text.lines().enumerate() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() {
            continue;
        }
        out.push(
            line.parse()
                .map_err(|e| format!("{}:{}: {e}", path.display(), i + 1))?,
        );
    }
    Ok(out)
}

serde_via_str!(ListenAddress, "a listen address string");
serde_via_str!(Cidr, "a CIDR string");
serde_via_str!(TrustedProxy, "a CIDR, \"cloudflare\" or \"unix\"");

/// One `[[listen]]` block.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ListenConfig {
    /// TCP address or `unix:` socket path.
    pub address: ListenAddress,
    /// What this listener serves. Default: everything except `metrics`.
    #[serde(default = "Role::defaults")]
    pub roles: Vec<Role>,
    /// TLS mode; `on` and `auto` need a certificate in `[tls]`.
    #[serde(default)]
    pub tls: Tls,
    /// Only answer requests for these host names (`Host` header). Empty: any host.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub hostnames: Vec<String>,
    /// Only accept connections from these networks. Empty: anyone. TCP only.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub allow_cidrs: Vec<Cidr>,
    /// Peers whose forwarding headers (`X-Forwarded-For`, `CF-Connecting-IP`) are believed:
    /// CIDRs and `"cloudflare"` on TCP listeners, `"unix"` on Unix ones. Unset: the
    /// `[server] trusted_proxies` list (TCP listeners). Empty: none, the peer is the client.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trusted_proxies: Option<Vec<TrustedProxy>>,
    /// Refuse connections from peers that aren't trusted proxies, so the origin can't be
    /// reached around the proxy. TCP only.
    #[serde(default)]
    pub require_trusted_proxy: bool,
    /// Every connection starts with a PROXY protocol header, from a layer-4 load balancer
    /// listed in the trusted proxies; others are closed. `allow_cidrs` then checks the client it
    /// names.
    #[serde(default)]
    pub proxy_protocol: ProxyProtocol,
}

impl ListenConfig {
    /// The trusted proxies in effect: this listener's own list, else (TCP only) the server's.
    pub fn trusted<'a>(&'a self, server: &'a [TrustedProxy]) -> &'a [TrustedProxy] {
        match (&self.trusted_proxies, &self.address) {
            (Some(own), _) => own,
            (None, ListenAddress::Tcp(_)) => server,
            (None, ListenAddress::Unix(_)) => &[],
        }
    }

    /// True if this listener serves `role`.
    pub fn has(&self, role: Role) -> bool {
        self.roles.contains(&role)
    }
}

/// Checks a `Host`-header name: letters, digits, `-` and `.`, optionally a leading `*.`
/// wildcard label. Returns the lowercased name.
pub(crate) fn normalize_hostname(name: &str) -> Option<String> {
    let lower = name.trim().to_ascii_lowercase();
    let rest = lower.strip_prefix("*.").unwrap_or(&lower);
    let ok = !rest.is_empty()
        && rest.len() <= 253
        && rest.split('.').all(|label| {
            !label.is_empty()
                && label.len() <= 63
                && !label.starts_with('-')
                && !label.ends_with('-')
                && label
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b == b'-')
        });
    ok.then_some(lower)
}

impl ListenConfig {
    /// True if this listener answers a request whose `Host` header is `host` (spec "Network
    /// listeners": `hostnames`). With no `hostnames`, any request. Otherwise the host (port and
    /// a trailing dot removed, case ignored) must equal an entry, or end in a `*.` entry's
    /// suffix: `*.example.com` matches `a.example.com` and `a.b.example.com`, not
    /// `example.com`. A request without `Host` is not answered.
    pub fn answers_host(&self, host: Option<&str>) -> bool {
        if self.hostnames.is_empty() {
            return true;
        }
        let Some(host) = host.map(str::trim) else {
            return false;
        };
        let name = match host.strip_prefix('[') {
            Some(rest) => rest.split(']').next().unwrap_or(""),
            None => match host.rsplit_once(':') {
                Some((h, port)) if !port.is_empty() && port.bytes().all(|b| b.is_ascii_digit()) => {
                    h
                }
                _ => host,
            },
        };
        let name = name.strip_suffix('.').unwrap_or(name).to_ascii_lowercase();
        self.hostnames.iter().any(|h| match h.strip_prefix("*.") {
            Some(suffix) => name
                .strip_suffix(suffix)
                .and_then(|left| left.strip_suffix('.'))
                .is_some_and(|label| !label.is_empty()),
            None => *h == name,
        })
    }
}

/// True if two TCP binds would collide on Linux: same port and either the same IP, or one is
/// the wildcard of the same family. (An IPv6 wildcard also covers IPv4 unless the socket is
/// v6-only; Castomatrix will bind IPv6 wildcards v6-only, so families are kept apart.)
pub(crate) fn tcp_binds_clash(a: SocketAddr, b: SocketAddr) -> bool {
    a.port() == b.port()
        && a.is_ipv4() == b.is_ipv4()
        && (a.ip() == b.ip() || a.ip().is_unspecified() || b.ip().is_unspecified())
}

/// True for an address on the internet, not in a private network or on this machine.
pub fn is_public(address: IpAddr) -> bool {
    let v4 = |a: Ipv4Addr| {
        let [first, second, third, _] = a.octets();
        !(a.is_private()
            || a.is_loopback()
            || a.is_link_local()
            || a.is_multicast()
            || first == 0
            || first >= 240
            || (first == 100 && second & 0xC0 == 64) // carrier-grade NAT
            || (first == 192 && second == 0 && third == 0)
            || (first == 198 && second & 0xFE == 18))
    };
    let embedded = |high: u16, low: u16| {
        let ([a, b], [c, d]) = (high.to_be_bytes(), low.to_be_bytes());
        v4(Ipv4Addr::new(a, b, c, d))
    };
    match address {
        IpAddr::V4(a) => v4(a),
        IpAddr::V6(a) => match a.segments() {
            // An IPv4 address inside: mapped or compatible, NAT64, 6to4.
            [0, 0, 0, 0, 0, 0 | 0xFFFF, h, l] if a != Ipv6Addr::LOCALHOST => embedded(h, l),
            [0x64, 0xFF9B, 0, 0, 0, 0, h, l] | [0x2002, h, l, ..] => embedded(h, l),
            // Only this block is in use on the internet.
            [first, ..] => first & 0xE000 == 0x2000,
        },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cidr(s: &str) -> Cidr {
        s.parse().unwrap()
    }
    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    #[test]
    fn parses_listen_addresses() {
        assert_eq!(
            "0.0.0.0:8080".parse::<ListenAddress>().unwrap(),
            ListenAddress::Tcp("0.0.0.0:8080".parse().unwrap())
        );
        assert_eq!(
            " [::]:443 ".parse::<ListenAddress>().unwrap().to_string(),
            "[::]:443"
        );
        assert_eq!(
            "unix:/run/cmx/http.sock".parse::<ListenAddress>().unwrap(),
            ListenAddress::Unix("/run/cmx/http.sock".into())
        );
        for bad in [
            "8080",
            "localhost:8080",
            "0.0.0.0",
            "unix:",
            "",
            "tcp://0.0.0.0:80",
        ] {
            assert!(bad.parse::<ListenAddress>().is_err(), "{bad:?}");
        }
        assert!(matches!(
            "unix:run/cmx.sock".parse::<ListenAddress>(),
            Err(NetError::RelativeUnixPath(_))
        ));
    }

    #[test]
    fn parses_cidrs() {
        assert_eq!(cidr("10.0.0.0/8").to_string(), "10.0.0.0/8");
        assert_eq!(cidr("192.0.2.7").to_string(), "192.0.2.7/32");
        assert_eq!(cidr("2001:db8::/32").to_string(), "2001:db8::/32");
        assert_eq!(cidr("::1").to_string(), "::1/128");
        assert_eq!(cidr("0.0.0.0/0").to_string(), "0.0.0.0/0");
        for bad in [
            "",
            "10.0.0.0/",
            "10.0.0.0/33",
            "10.0.0.0/-1",
            "10.0.0.0/8/8",
            "2001:db8::/129",
            "nope/8",
            "10.0.0.0/ 8",
        ] {
            assert!(
                matches!(bad.parse::<Cidr>(), Err(NetError::Cidr(_))),
                "{bad:?}"
            );
        }
    }

    #[test]
    fn cidr_with_host_bits_suggests_the_network() {
        let err = "10.1.2.3/8".parse::<Cidr>().unwrap_err().to_string();
        assert!(err.contains("did you mean \"10.0.0.0/8\""), "{err}");
        let err = "2001:db8::1/32".parse::<Cidr>().unwrap_err().to_string();
        assert!(err.contains("\"2001:db8::/32\""), "{err}");
    }

    #[test]
    fn cidr_contains() {
        let net = cidr("10.0.0.0/8");
        assert!(net.contains(ip("10.255.1.2")));
        assert!(!net.contains(ip("11.0.0.1")));
        assert!(net.contains(ip("::ffff:10.1.2.3")), "IPv4-mapped IPv6");
        assert!(!net.contains(ip("2001:db8::1")));
        assert!(cidr("0.0.0.0/0").contains(ip("203.0.113.9")));
        assert!(cidr("::/0").contains(ip("2001:db8::1")));
        assert!(cidr("2001:db8::/32").contains(ip("2001:db8:ffff::1")));
        assert!(!cidr("2001:db8::/32").contains(ip("2001:db9::1")));
        assert!(cidr("192.0.2.7").contains(ip("192.0.2.7")));
        assert!(!cidr("192.0.2.7").contains(ip("192.0.2.8")));
    }

    #[test]
    fn answers_only_its_hostnames() {
        let any = crate::config::Config::parse("[[listen]]\naddress = \"0.0.0.0:8080\"\n").unwrap();
        assert!(any.listen[0].answers_host(None));
        assert!(any.listen[0].answers_host(Some("whatever.test")));

        let cfg = crate::config::Config::parse(
            "[[listen]]\naddress = \"0.0.0.0:8080\"\nhostnames = [\"Stream.Example.com\", \"*.cdn.example.net\"]\n",
        )
        .unwrap();
        let l = &cfg.listen[0];
        for yes in [
            "stream.example.com",
            "STREAM.example.com:8080",
            "stream.example.com.",
            " stream.example.com ",
            "a.cdn.example.net",
            "a.b.cdn.example.net:443",
        ] {
            assert!(l.answers_host(Some(yes)), "{yes:?}");
        }
        for no in [
            "",
            "example.com",
            "evil.test",
            "stream.example.com.evil.test",
            "xstream.example.com",
            "cdn.example.net",
            ".cdn.example.net",
            "acdn.example.net",
            "stream.example.com:http",
            "[2001:db8::1]:8080",
            "203.0.113.7",
        ] {
            assert!(!l.answers_host(Some(no)), "{no:?}");
        }
        assert!(!l.answers_host(None), "no Host header");
    }

    #[test]
    fn hostnames_are_checked_and_lowercased() {
        assert_eq!(
            normalize_hostname("Stream.Example.COM").as_deref(),
            Some("stream.example.com")
        );
        assert_eq!(
            normalize_hostname("*.example.com").as_deref(),
            Some("*.example.com")
        );
        assert_eq!(
            normalize_hostname("localhost").as_deref(),
            Some("localhost")
        );
        for bad in [
            "",
            "*.",
            "a..b",
            "-a.com",
            "a-.com",
            "a b.com",
            "a.com:8080",
            "*.*.com",
            "http://a.com",
        ] {
            assert!(normalize_hostname(bad).is_none(), "{bad:?}");
        }
    }

    #[test]
    fn detects_clashing_binds() {
        let a = |s: &str| s.parse::<SocketAddr>().unwrap();
        assert!(tcp_binds_clash(a("0.0.0.0:8080"), a("127.0.0.1:8080")));
        assert!(tcp_binds_clash(a("10.0.0.1:80"), a("10.0.0.1:80")));
        assert!(tcp_binds_clash(a("[::]:80"), a("[::1]:80")));
        assert!(!tcp_binds_clash(a("10.0.0.1:80"), a("10.0.0.2:80")));
        assert!(!tcp_binds_clash(a("0.0.0.0:80"), a("0.0.0.0:81")));
        assert!(
            !tcp_binds_clash(a("0.0.0.0:80"), a("[::]:80")),
            "v6-only binds"
        );
    }

    #[test]
    fn networks_find_the_same_as_each_network() {
        let texts = [
            "10.0.0.0/8",
            "10.1.0.0/16",
            "10.255.255.255",
            "11.0.0.0/32",
            "192.0.2.0/25",
            "192.0.2.128/25",
            "::ffff:198.51.100.0/120",
            "255.255.255.255",
            "2001:db8::/32",
            "2001:db8:1::/48",
            "ffff::/16",
            "::1",
        ];
        let nets: Vec<Cidr> = texts.iter().map(|t| t.parse().unwrap()).collect();
        let all: Networks = nets.iter().copied().collect();
        for ip in [
            "0.0.0.0",
            "9.255.255.255",
            "10.0.0.0",
            "10.1.2.3",
            "10.255.255.255",
            "11.0.0.0",
            "11.0.0.1",
            "192.0.1.255",
            "192.0.2.127",
            "192.0.2.128",
            "192.0.3.0",
            "::ffff:192.0.2.9",
            "198.51.100.7",
            "255.255.255.254",
            "255.255.255.255",
            "::",
            "::1",
            "::2",
            "2001:db7:ffff::",
            "2001:db8:1::5",
            "2001:db9::",
            "ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff",
        ] {
            let ip: IpAddr = ip.parse().unwrap();
            let slow = nets.iter().any(|n| n.contains(ip));
            assert_eq!(all.contains(ip), slow, "{ip}");
        }
        let everybody: Networks = ["0.0.0.0/0", "::/0"]
            .map(|n| n.parse().unwrap())
            .into_iter()
            .collect();
        assert!(
            everybody.contains(IpAddr::from([255; 4]))
                && everybody.contains(IpAddr::from([255; 16]))
        );
        assert!(!Networks::default().contains(IpAddr::from([0; 4])));
        let net = |t: &str| t.parse::<Cidr>().unwrap();
        assert_eq!(
            net("::ffff:198.51.100.0/120").to_string(),
            "198.51.100.0/24"
        );
        assert!(net("10.0.0.0/8").covers(&net("10.1.0.0/16")));
        assert!(!net("10.1.0.0/16").covers(&net("10.0.0.0/8")));
        assert!(!net("::/0").covers(&net("10.0.0.0/8")));
    }

    #[test]
    fn public_addresses() {
        for a in [
            "1.1.1.1",
            "172.32.0.1",
            "100.128.0.1",
            "2606:4700::1",
            "::ffff:8.8.8.8",
            "64:ff9b::808:808",
        ] {
            assert!(is_public(a.parse().unwrap()), "{a}");
        }
        for a in [
            "127.0.0.1",
            "10.1.2.3",
            "172.16.0.1",
            "192.168.1.1",
            "169.254.169.254",
            "0.0.0.0",
            "100.64.0.1",
            "224.0.0.1",
            "255.255.255.255",
            "192.0.0.1",
            "198.19.0.1",
            "::",
            "::1",
            "fe80::1",
            "fd00:ec2::254",
            "ff02::1",
            "::ffff:127.0.0.1",
            "::ffff:10.0.0.1",
            "64:ff9b::a9fe:a9fe",
            "2002:7f00:1::",
        ] {
            assert!(!is_public(a.parse().unwrap()), "{a}");
        }
    }
}
