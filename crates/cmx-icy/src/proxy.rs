//! PROXY protocol, versions 1 and 2: the header a layer-4 load balancer sends before the client's
//! bytes, naming the client. Written from the public specification
//! (<https://www.haproxy.org/download/3.0/doc/proxy-protocol.txt>).
//!
//! No I/O: [`parse`] says how many bytes it still needs, and never asks for one that could lie
//! behind the header, so whatever follows (HTTP, a TLS handshake) is left alone.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use thiserror::Error;

/// Which header a listener expects. The specification forbids guessing.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Version {
    /// One line of text.
    V1,
    /// Binary.
    V2,
}

/// Whom the connection is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Client {
    /// This client, connected to the balancer.
    Addr(IpAddr),
    /// A client the balancer has no TCP/IP address for.
    Unknown,
    /// Nobody: the balancer connected by itself, e.g. for a health check (v2 only).
    Local,
}

/// A complete header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    pub client: Client,
    /// The client is connected to the balancer over TLS (v2 only).
    pub tls: bool,
}

/// What [`parse`] found.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Progress {
    /// Read exactly this many more bytes (at least 1), then parse again.
    Need(usize),
    /// The bytes are the whole header.
    Done(Header),
}

/// Why the bytes are not an acceptable header.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Error)]
pub enum ProxyError {
    #[error("no PROXY protocol v1 header")]
    NotV1,
    #[error("no PROXY protocol v2 header")]
    NotV2,
    #[error("PROXY protocol header too long")]
    TooLong,
    #[error("malformed PROXY protocol header")]
    Malformed,
    #[error("wrong checksum in the PROXY protocol header")]
    Checksum,
}

/// Longest v1 header, line end included.
const V1_MAX: usize = 107;
/// Shortest one: `PROXY UNKNOWN` and the line end.
const V1_MIN: usize = 15;
const V1_START: &[u8] = b"PROXY ";
const V2_SIGNATURE: &[u8; 12] = b"\r\n\r\n\0\r\nQUIT\n";
/// Signature, version and command, family, length.
const V2_FIXED: usize = 16;
/// Longest v2 header accepted. The format allows 64 KiB; real ones have a few hundred bytes.
const V2_MAX: usize = 4096;
/// Additional fields: a checksum of the header, and the client's TLS connection.
const FIELD_CRC32C: u8 = 0x03;
const FIELD_SSL: u8 = 0x20;
/// In the TLS field's first byte: the client connected over TLS.
const CLIENT_SSL: u8 = 0x01;

/// Parses `buf`, everything read from the connection so far.
pub fn parse(version: Version, buf: &[u8]) -> Result<Progress, ProxyError> {
    match version {
        Version::V1 => parse_v1(buf),
        Version::V2 => parse_v2(buf),
    }
}

/// True if `buf` begins with `start`, as far as it goes.
fn begins(buf: &[u8], start: &[u8]) -> bool {
    buf.iter().zip(start).all(|(a, b)| a == b)
}

fn parse_v1(buf: &[u8]) -> Result<Progress, ProxyError> {
    if !begins(buf, V1_START) {
        return Err(ProxyError::NotV1);
    }
    if buf.len() < V1_MIN {
        return Ok(Progress::Need(V1_MIN - buf.len()));
    }
    let Some(end) = buf.iter().position(|&b| b == b'\n') else {
        // The end is only known when it is there: from here on, byte by byte.
        return if buf.len() < V1_MAX {
            Ok(Progress::Need(1))
        } else {
            Err(ProxyError::TooLong)
        };
    };
    // Nothing is asked for beyond the line end, so there is nothing.
    if end + 1 != buf.len() {
        return Err(ProxyError::Malformed);
    }
    let line = buf
        .strip_suffix(b"\r\n")
        .and_then(|l| std::str::from_utf8(l).ok())
        .ok_or(ProxyError::Malformed)?;
    let mut words = line.split(' ').skip(1);
    let family = words.next();
    let client = if family == Some("UNKNOWN") {
        Client::Unknown // whatever follows is to be ignored
    } else {
        let mut next = || words.next().ok_or(ProxyError::Malformed);
        let (src, dst, src_port, dst_port) = (next()?, next()?, next()?, next()?);
        let ip = |text: &str| -> Option<IpAddr> {
            match family {
                Some("TCP4") => text.parse().ok().map(IpAddr::V4),
                Some("TCP6") => text.parse().ok().map(IpAddr::V6),
                _ => None,
            }
        };
        let (Some(src), Some(_)) = (ip(src), ip(dst)) else {
            return Err(ProxyError::Malformed);
        };
        if !(is_port(src_port) && is_port(dst_port)) || words.next().is_some() {
            return Err(ProxyError::Malformed);
        }
        Client::Addr(unmapped(src))
    };
    Ok(Progress::Done(Header { client, tls: false }))
}

fn is_port(text: &str) -> bool {
    text.bytes().all(|b| b.is_ascii_digit())
        && (text == "0" || !text.starts_with('0'))
        && text.parse::<u16>().is_ok()
}

/// An IPv4 client of a balancer that listens on IPv6 is that IPv4 address.
fn unmapped(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6.to_ipv4_mapped().map_or(ip, IpAddr::V4),
        IpAddr::V4(_) => ip,
    }
}

fn parse_v2(buf: &[u8]) -> Result<Progress, ProxyError> {
    if !begins(buf, V2_SIGNATURE) {
        return Err(ProxyError::NotV2);
    }
    let Some(&[command, family, len_hi, len_lo]) = buf
        .get(V2_SIGNATURE.len()..V2_FIXED)
        .and_then(|b| b.first_chunk::<4>())
    else {
        return Ok(Progress::Need(V2_FIXED - buf.len()));
    };
    let local = match command {
        0x20 => true,
        0x21 => false,
        _ => return Err(ProxyError::Malformed),
    };
    // Address family and transport, and the size of the address block that goes with it.
    let addresses = match family {
        0x00 => 0,
        0x11 | 0x12 => 12,
        0x21 | 0x22 => 36,
        0x31 | 0x32 => 216,
        _ => return Err(ProxyError::Malformed),
    };
    let total = V2_FIXED + usize::from(u16::from_be_bytes([len_hi, len_lo]));
    if total > V2_MAX {
        return Err(ProxyError::TooLong);
    }
    if buf.len() < total {
        return Ok(Progress::Need(total - buf.len()));
    }
    let body = &buf[V2_FIXED..];
    if buf.len() > total {
        return Err(ProxyError::Malformed);
    }
    // A LOCAL header's addresses mean nothing and may be missing.
    let Some((block, fields)) = body.split_at_checked(addresses) else {
        return if local {
            Ok(Progress::Done(Header {
                client: Client::Local,
                tls: false,
            }))
        } else {
            Err(ProxyError::Malformed)
        };
    };
    let tls = read_fields(buf, fields)?;
    let client = match (local, family) {
        (true, _) => Client::Local,
        (false, 0x11) => block
            .first_chunk::<4>()
            .map_or(Client::Unknown, |a| Client::Addr(Ipv4Addr::from(*a).into())),
        (false, 0x21) => block.first_chunk::<16>().map_or(Client::Unknown, |a| {
            Client::Addr(unmapped(Ipv6Addr::from(*a).into()))
        }),
        // UDP, Unix sockets, unspecified.
        (false, _) => Client::Unknown,
    };
    Ok(Progress::Done(Header { client, tls }))
}

/// Walks the additional fields at the end of `header`: checks the checksum if there is one, and
/// returns whether the client used TLS.
fn read_fields(header: &[u8], mut fields: &[u8]) -> Result<bool, ProxyError> {
    let mut tls = false;
    while let Some((&[kind, len_hi, len_lo], rest)) = fields.split_first_chunk::<3>() {
        let len = usize::from(u16::from_be_bytes([len_hi, len_lo]));
        let (value, after) = rest.split_at_checked(len).ok_or(ProxyError::Malformed)?;
        match kind {
            FIELD_CRC32C => {
                let want = value
                    .try_into()
                    .map(u32::from_be_bytes)
                    .map_err(|_| ProxyError::Malformed)?;
                // Computed with the checksum's own bytes taken as zero.
                let at = header.len() - rest.len();
                let sum = crc32c(!0, &header[..at]);
                let sum = crc32c(sum, &[0; 4]);
                if !crc32c(sum, &header[at + 4..]) != want {
                    return Err(ProxyError::Checksum);
                }
            }
            FIELD_SSL => {
                // The flags are followed by the result of checking a client certificate.
                if value.len() < 5 {
                    return Err(ProxyError::Malformed);
                }
                tls = value[0] & CLIENT_SSL != 0;
            }
            _ => {}
        }
        fields = after;
    }
    if fields.is_empty() {
        Ok(tls)
    } else {
        Err(ProxyError::Malformed)
    }
}

/// CRC-32C (Castagnoli), without the final inversion so that it can be continued.
fn crc32c(start: u32, bytes: &[u8]) -> u32 {
    bytes.iter().fold(start, |crc, &b| {
        (0..8).fold(crc ^ u32::from(b), |c, _| {
            (c >> 1) ^ (0x82F6_3B78 & (c & 1).wrapping_neg())
        })
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Feeds `bytes` as a reader would; `Ok(None)` if they end before the header does.
    fn feed(version: Version, bytes: &[u8]) -> Result<Option<(Header, usize)>, ProxyError> {
        let mut have = 0;
        loop {
            match parse(version, &bytes[..have])? {
                Progress::Done(h) => return Ok(Some((h, have))),
                Progress::Need(n) => {
                    assert!(n > 0);
                    if have + n > bytes.len() {
                        return Ok(None);
                    }
                    have += n;
                }
            }
        }
    }

    fn v2(command: u8, family: u8, body: &[u8]) -> Vec<u8> {
        let mut h = V2_SIGNATURE.to_vec();
        h.extend([command, family]);
        h.extend(u16::try_from(body.len()).unwrap().to_be_bytes());
        h.extend(body);
        h
    }

    fn field(kind: u8, value: &[u8]) -> Vec<u8> {
        let mut f = vec![kind];
        f.extend(u16::try_from(value.len()).unwrap().to_be_bytes());
        f.extend(value);
        f
    }

    const V4: [u8; 12] = [203, 0, 113, 7, 192, 0, 2, 1, 0x30, 0x39, 0x1F, 0x90];

    fn v6(src: &str) -> Vec<u8> {
        let mut b = src.parse::<Ipv6Addr>().unwrap().octets().to_vec();
        b.extend("2001:db8::ffff".parse::<Ipv6Addr>().unwrap().octets());
        b.extend([0x30, 0x39, 0x1F, 0x90]);
        b
    }

    /// `V4` with `fields` and a checksum between them.
    fn with_checksum(before: &[u8], after: &[u8]) -> Vec<u8> {
        let body = [&V4, before, &field(FIELD_CRC32C, &[0; 4]), after].concat();
        let mut h = v2(0x21, 0x11, &body);
        let sum = !crc32c(!0, &h);
        let at = V2_FIXED + V4.len() + before.len() + 3;
        h[at..at + 4].copy_from_slice(&sum.to_be_bytes());
        h
    }

    fn addr(ip: &str) -> Client {
        Client::Addr(ip.parse().unwrap())
    }

    /// Every header here is valid, with what it says.
    fn valid() -> Vec<(Version, Vec<u8>, Client, bool)> {
        let one = |s: &str, c| (Version::V1, s.as_bytes().to_vec(), c, false);
        let two = |h: Vec<u8>, c, tls| (Version::V2, h, c, tls);
        let longest = "PROXY UNKNOWN ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff ffff:ffff:ffff:ffff:ffff:ffff:ffff:ffff 65535 65535\r\n";
        assert_eq!(longest.len(), V1_MAX);
        let ssl = |flags: u8| field(FIELD_SSL, &[flags, 0, 0, 0, 0]);
        vec![
            one(
                "PROXY TCP4 203.0.113.7 192.0.2.1 12345 8080\r\n",
                addr("203.0.113.7"),
            ),
            one("PROXY TCP4 1.1.1.1 2.2.2.2 0 1\r\n", addr("1.1.1.1")),
            one(
                "PROXY TCP6 2001:db8::7 2001:db8::1 12345 8080\r\n",
                addr("2001:db8::7"),
            ),
            one(
                "PROXY TCP6 ::ffff:203.0.113.7 ::1 1 2\r\n",
                addr("203.0.113.7"),
            ),
            one("PROXY UNKNOWN\r\n", Client::Unknown),
            one("PROXY UNKNOWN whatever  it says\r\n", Client::Unknown),
            one(longest, Client::Unknown),
            two(v2(0x21, 0x11, &V4), addr("203.0.113.7"), false),
            two(
                v2(0x21, 0x21, &v6("2001:db8::7")),
                addr("2001:db8::7"),
                false,
            ),
            two(
                v2(0x21, 0x21, &v6("::ffff:203.0.113.7")),
                addr("203.0.113.7"),
                false,
            ),
            // Skipped: UDP, a Unix socket, unspecified.
            two(v2(0x21, 0x12, &V4), Client::Unknown, false),
            two(v2(0x21, 0x31, &[b'x'; 216]), Client::Unknown, false),
            two(v2(0x21, 0x00, &[]), Client::Unknown, false),
            // LOCAL, with and without addresses.
            two(v2(0x20, 0x00, &[]), Client::Local, false),
            two(v2(0x20, 0x11, &V4), Client::Local, false),
            two(v2(0x20, 0x11, &[]), Client::Local, false),
            // Fields: unknown ones, TLS, no TLS, a checksum in the middle.
            two(
                v2(
                    0x21,
                    0x11,
                    &[&V4[..], &field(0x02, b"radio.example")].concat(),
                ),
                addr("203.0.113.7"),
                false,
            ),
            two(
                v2(0x21, 0x11, &[&V4[..], &field(0x04, b""), &ssl(1)].concat()),
                addr("203.0.113.7"),
                true,
            ),
            two(
                v2(0x21, 0x11, &[&V4[..], &ssl(0)].concat()),
                addr("203.0.113.7"),
                false,
            ),
            two(
                with_checksum(&field(0x02, b"a"), &ssl(7)),
                addr("203.0.113.7"),
                true,
            ),
            two(with_checksum(&[], &[]), addr("203.0.113.7"), false),
        ]
    }

    #[test]
    fn valid_headers_and_not_a_byte_more() {
        for (version, header, client, tls) in valid() {
            let shown = String::from_utf8_lossy(&header).into_owned();
            let want = Ok(Some((Header { client, tls }, header.len())));
            assert_eq!(feed(version, &header), want, "{shown:?}");
            // The request right behind it is not touched.
            for next in [&b"GET /live HTTP/1.1\r\n\r\n"[..], b"\x16\x03\x01", b"\n"] {
                let sent = [&header[..], next].concat();
                assert_eq!(feed(version, &sent), want, "{shown:?}");
            }
        }
    }

    #[test]
    fn cut_off_at_every_byte() {
        for (version, header, ..) in valid() {
            for end in 0..header.len() {
                assert_eq!(feed(version, &header[..end]), Ok(None), "{end}");
                // Also when it arrives in other portions than asked for.
                assert!(
                    matches!(parse(version, &header[..end]), Ok(Progress::Need(_))),
                    "{end} of {header:?}"
                );
            }
        }
    }

    #[test]
    fn bad_v1() {
        use ProxyError::{Malformed, NotV1, TooLong};
        let long = format!("PROXY UNKNOWN {}", "x".repeat(200));
        for (text, want) in [
            ("GET / HTTP/1.1\r\n\r\n", NotV1),
            ("proxy TCP4 1.1.1.1 2.2.2.2 1 2\r\n", NotV1),
            ("PROXY\r\nTCP4 1.1.1.1", NotV1),
            (long.as_str(), TooLong),
            ("PROXY TCP4 1.1.1.1 2.2.2.2 1 2\n", Malformed),
            ("PROXY TCP4 1.1.1.1 2.2.2.2 1\r\n", Malformed),
            ("PROXY TCP4 1.1.1.1 2.2.2.2 1 2 3\r\n", Malformed),
            ("PROXY TCP4  1.1.1.1 2.2.2.2 1 2\r\n", Malformed),
            ("PROXY TCP4 1.1.1.1 2.2.2.2 1 65536\r\n", Malformed),
            ("PROXY TCP4 1.1.1.1 2.2.2.2 01 2\r\n", Malformed),
            ("PROXY TCP4 1.1.1.1 2.2.2.2 +1 2\r\n", Malformed),
            ("PROXY TCP4 1.1.1.1 2.2.2.2  2\r\n", Malformed),
            ("PROXY TCP4 ::1 ::1 1 2\r\n", Malformed),
            ("PROXY TCP6 1.1.1.1 2.2.2.2 1 2\r\n", Malformed),
            ("PROXY TCP4 1.1.1.1 example 1 2\r\n", Malformed),
            ("PROXY UDP4 1.1.1.1 2.2.2.2 1 2\r\n", Malformed),
            ("PROXY UNKNOWNX\r\n", Malformed),
        ] {
            assert_eq!(feed(Version::V1, text.as_bytes()), Err(want), "{text:?}");
        }
        let junk = b"PROXY TCP4 \xff.1.1.1 2.2.2.2 1 2\r\n";
        assert_eq!(feed(Version::V1, junk), Err(Malformed));
        let (_, v2_header, ..) = valid().pop().unwrap();
        assert_eq!(feed(Version::V1, &v2_header), Err(NotV1));
    }

    #[test]
    fn bad_v2() {
        use ProxyError::{Checksum, Malformed, NotV2, TooLong};
        let mut wrong_sum = with_checksum(&[], &field(0x02, b"abc"));
        *wrong_sum.last_mut().unwrap() ^= 1;
        let fields = |f: &[u8]| v2(0x21, 0x11, &[&V4[..], f].concat());
        for (header, want) in [
            (b"GET / HTTP/1.1\r\n\r\n".to_vec(), NotV2),
            (b"PROXY TCP4 1.1.1.1 2.2.2.2 1 2\r\n".to_vec(), NotV2),
            (v2(0x11, 0x11, &V4), Malformed), // version 1 in a v2 header
            (v2(0x22, 0x11, &V4), Malformed), // no such command
            (v2(0x21, 0x41, &V4), Malformed), // no such family
            (v2(0x21, 0x13, &V4), Malformed), // no such transport
            (v2(0x21, 0x11, &V4[..11]), Malformed),
            (v2(0x21, 0x21, &V4), Malformed),
            (v2(0x21, 0x11, &[0; V2_MAX]), TooLong),
            (fields(&[0x02]), Malformed),
            (fields(&[0x02, 0, 5, 1]), Malformed),
            (fields(&field(FIELD_CRC32C, &[0; 3])), Malformed),
            (fields(&field(FIELD_SSL, &[1])), Malformed),
            (fields(&field(FIELD_CRC32C, &[0; 4])), Checksum),
            (wrong_sum, Checksum),
        ] {
            assert_eq!(feed(Version::V2, &header), Err(want), "{header:?}");
        }
    }

    #[test]
    fn crc32c_check_value() {
        assert_eq!(!crc32c(!0, b"123456789"), 0xE306_9283);
    }

    /// Random bytes, and valid headers with random damage: any answer, but no panic, and never a
    /// request for more than a header can have.
    #[test]
    fn random_input_never_panics() {
        let mut x = 0x9E37_79B9_7F4A_7C15_u64;
        let mut random = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        let valid = valid();
        for round in 0..100_000 {
            let (_, header, ..) = &valid[usize::try_from(random() % valid.len() as u64).unwrap()];
            let mut bytes = header.clone();
            for _ in 0..=random() % 4 {
                let at = usize::try_from(random() % bytes.len() as u64).unwrap();
                bytes[at] = random().to_le_bytes()[0];
            }
            if round % 4 == 0 {
                bytes.fill_with(|| random().to_le_bytes()[0]);
            }
            for version in [Version::V1, Version::V2] {
                if let Ok(Progress::Need(n)) = parse(version, &bytes) {
                    assert!(n + bytes.len() <= V2_MAX);
                }
                let _ = feed(version, &bytes);
            }
        }
    }
}
