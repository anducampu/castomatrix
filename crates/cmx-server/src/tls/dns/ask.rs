//! Asking name servers.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::time::Duration;

use cmx_dns::{Data, Message, Name, RecordType, query};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio::time::timeout;

use super::DnsError;

/// For one answer over UDP, which can get lost, and how often it is asked.
const UDP_WAIT: Duration = Duration::from_secs(2);
const TRIES: usize = 3;
/// For a whole question over TCP.
const TCP_WAIT: Duration = Duration::from_secs(10);
/// Largest answer over UDP: without EDNS no server sends more than 512.
const UDP_SIZE: usize = 4096;
/// The longest chain of names that is followed.
const MAX_ALIASES: usize = 8;
/// The most addresses of name servers that are asked.
const MAX_SERVERS: usize = 16;

/// A number that nobody can guess.
pub(super) fn id() -> u16 {
    let mut bytes = [0; 2];
    // Without randomness TLS doesn't work either.
    let _ = crate::tls::crypto_provider().secure_random.fill(&mut bytes);
    u16::from_be_bytes(bytes)
}

/// Asks `server` once. An answer that doesn't belong to the question is not looked at.
pub(super) async fn ask(
    server: SocketAddr,
    name: &Name,
    kind: RecordType,
    recursive: bool,
) -> Result<Message, DnsError> {
    let unreachable = |source| DnsError::Unreachable { server, source };
    let id = id();
    let question = query(id, name, kind, recursive);
    let any: IpAddr = match server {
        SocketAddr::V4(_) => Ipv4Addr::UNSPECIFIED.into(),
        SocketAddr::V6(_) => Ipv6Addr::UNSPECIFIED.into(),
    };
    // Its port is random, and only packets from `server` arrive.
    let socket = UdpSocket::bind((any, 0)).await.map_err(unreachable)?;
    socket.connect(server).await.map_err(unreachable)?;
    socket.send(&question).await.map_err(unreachable)?;
    let mut buf = vec![0; UDP_SIZE];
    let answer = async {
        loop {
            let n = socket.recv(&mut buf).await.map_err(unreachable)?;
            match Message::parse(&buf[..n]) {
                Ok(m) if m.answers(id, name, kind) => return Ok(Some(m)),
                // Cut off so that it can't be read.
                Err(_) if n >= 12 && buf[..2] == id.to_be_bytes() && buf[2] & 0x82 == 0x82 => {
                    return Ok(None);
                }
                _ => {}
            }
        }
    };
    let answer = timeout(UDP_WAIT, answer);
    match answer.await {
        Ok(Ok(Some(m))) if !m.truncated => Ok(m),
        Ok(Err(e)) => Err(e),
        Err(_) => Err(DnsError::Silent(server)),
        Ok(Ok(_)) => {
            let bytes = over_tcp(server, &question).await?;
            let m = Message::parse(&bytes).map_err(|_| DnsError::Nonsense(server))?;
            let fits = m.answers(id, name, kind) && !m.truncated;
            fits.then_some(m).ok_or(DnsError::Nonsense(server))
        }
    }
}

/// Sends a message and reads the answer.
pub(super) async fn over_tcp(server: SocketAddr, message: &[u8]) -> Result<Vec<u8>, DnsError> {
    let talk = async {
        let mut s = TcpStream::connect(server).await?;
        let length = u16::try_from(message.len()).map_err(std::io::Error::other)?;
        // In one piece: some servers want that.
        let framed = [&length.to_be_bytes()[..], message].concat();
        s.write_all(&framed).await?;
        let mut answer = vec![0; usize::from(s.read_u16().await?)];
        s.read_exact(&mut answer).await?;
        Ok(answer)
    };
    match timeout(TCP_WAIT, talk).await {
        Ok(Ok(answer)) => Ok(answer),
        Ok(Err(source)) => Err(DnsError::Unreachable { server, source }),
        Err(_) => Err(DnsError::Silent(server)),
    }
}

/// Answers questions about the whole internet, by asking others.
pub(super) struct Resolver {
    servers: Vec<SocketAddr>,
    /// The port of name servers. Another one in tests.
    port: u16,
}

impl Resolver {
    /// `configured`, or those of this system.
    pub(super) async fn new(configured: Option<SocketAddr>, port: u16) -> Self {
        let servers = match configured {
            Some(one) => vec![one],
            None => {
                let read = || std::fs::read_to_string("/etc/resolv.conf");
                let text = tokio::task::spawn_blocking(read).await;
                system_servers(&text.ok().and_then(Result::ok).unwrap_or_default())
            }
        };
        Self { servers, port }
    }

    async fn ask(&self, name: &Name, kind: RecordType) -> Result<Message, DnsError> {
        let mut last = DnsError::NoResolver;
        for _ in 0..TRIES {
            for server in &self.servers {
                match ask(*server, name, kind, true).await {
                    // 3: there is no such name, which is an answer.
                    Ok(m) if matches!(m.code, 0 | 3) => return Ok(m),
                    Ok(m) => {
                        last = DnsError::Refused {
                            server: *server,
                            code: m.code.into(),
                        }
                    }
                    Err(e) => last = e,
                }
            }
        }
        Err(last)
    }

    /// Where `name` leads if it is an alias (`CNAME`), else `name`.
    pub(super) async fn follow(&self, name: &Name) -> Result<Name, DnsError> {
        let mut at = name.clone();
        for _ in 0..=MAX_ALIASES {
            let m = self.ask(&at, RecordType::Cname).await?;
            let next = m.answers.into_iter().find_map(|r| match r.data {
                Data::Cname(to) if r.name == at => Some(to),
                _ => None,
            });
            match next {
                Some(to) => at = to,
                None => return Ok(at),
            }
        }
        Err(DnsError::Loop(name.clone()))
    }

    /// The zone that `name` is in, which needn't exist itself.
    pub(super) async fn zone_of(&self, name: &Name) -> Result<Name, DnsError> {
        let mut at = Some(name.clone());
        while let Some(here) = at {
            let m = self.ask(&here, RecordType::Soa).await?;
            let mut all = m.answers.into_iter().chain(m.authority);
            let zone = all.find(|r| r.data == Data::Soa && here.is_in(&r.name));
            match zone {
                // The root: not even the last part of the name exists.
                Some(r) if r.name.as_wire() == [0] => break,
                Some(r) => return Ok(r.name),
                None => {}
            }
            // Some resolvers don't say whose answer it is.
            at = here.parent();
        }
        Err(DnsError::NoZone(name.clone()))
    }

    /// The addresses of the zone's own name servers.
    pub(super) async fn servers_of(&self, zone: &Name) -> Result<Vec<SocketAddr>, DnsError> {
        let mut out = Vec::new();
        for r in self.ask(zone, RecordType::Ns).await?.answers {
            let Data::Ns(host) = r.data else { continue };
            for kind in [RecordType::A, RecordType::Aaaa] {
                // One that has no address is left out.
                let found = self.ask(&host, kind).await.map(|m| m.answers);
                out.extend(found.into_iter().flatten().filter_map(|r| match r.data {
                    Data::Address(ip) => Some(SocketAddr::new(ip, self.port)),
                    _ => None,
                }));
            }
        }
        out.sort_unstable();
        out.dedup();
        out.truncate(MAX_SERVERS);
        Ok(out)
    }
}

/// The `nameserver` lines of `/etc/resolv.conf`; without any it is this machine.
fn system_servers(text: &str) -> Vec<SocketAddr> {
    let mut out: Vec<_> = text
        .lines()
        .filter_map(|l| {
            let mut words = l.split_whitespace();
            let address = words
                .next()
                .filter(|w| *w == "nameserver")
                .and(words.next())?;
            address.parse::<IpAddr>().ok()
        })
        .map(|ip| SocketAddr::new(ip, 53))
        .collect();
    if out.is_empty() {
        out.push(SocketAddr::from((Ipv4Addr::LOCALHOST, 53)));
    }
    out.truncate(3);
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_systems_resolvers() {
        let text = "# nameserver 9.9.9.9\nsearch lan\nnameserver 127.0.0.53\noptions edns0\n\
                    nameserver\t2001:db8::1 # x\nnameserver nonsense\n";
        let expected = ["127.0.0.53:53", "[2001:db8::1]:53"].map(|a| a.parse().unwrap());
        assert_eq!(system_servers(text), expected);
        assert_eq!(system_servers(""), ["127.0.0.1:53".parse().unwrap()]);
    }

    /// Answers one question by UDP with what `change` makes of it, then by TCP.
    async fn server(change: impl Fn(&mut Vec<u8>) + Send + 'static) -> SocketAddr {
        let tcp = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = tcp.local_addr().unwrap();
        let udp = UdpSocket::bind(address).await.unwrap();
        tokio::spawn(async move {
            let mut buf = [0; 512];
            let (n, from) = udp.recv_from(&mut buf).await.unwrap();
            let mut answer = buf[..n].to_vec();
            answer[2] |= 0x80;
            // Somebody who guesses, and is wrong.
            let mut wrong = answer.clone();
            wrong[0] ^= 1;
            udp.send_to(&wrong, from).await.unwrap();
            change(&mut answer);
            udp.send_to(&answer, from).await.unwrap();
            let (mut s, _) = tcp.accept().await.unwrap();
            let mut question = vec![0; usize::from(s.read_u16().await.unwrap())];
            s.read_exact(&mut question).await.unwrap();
            question[2] |= 0x80;
            question[3] = 3;
            s.write_u16(u16::try_from(question.len()).unwrap())
                .await
                .unwrap();
            s.write_all(&question).await.unwrap();
        });
        address
    }

    #[tokio::test]
    async fn an_answer_that_was_cut_off_is_asked_for_by_tcp() {
        let name = Name::parse("a.test").unwrap();
        let to = server(|_| {}).await;
        let m = ask(to, &name, RecordType::Txt, false).await.unwrap();
        assert_eq!(m.code, 0);
        // Marked as cut off, whole and in the middle of a record.
        let marked = server(|a| a[2] |= 2).await;
        let torn = server(|a| {
            a[2] |= 2;
            a[7] = 1;
            a.push(0xc0);
        })
        .await;
        for to in [marked, torn] {
            let m = ask(to, &name, RecordType::Txt, false).await.unwrap();
            assert_eq!(m.code, 3, "the answer by TCP");
        }
    }
}
