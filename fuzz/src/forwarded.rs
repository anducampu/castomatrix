//! Forwarding headers: whatever a client writes into them, it can't choose whom it is counted as.

use std::net::{IpAddr, SocketAddr};

use cmx_core::config::Cidr;
use cmx_icy::request::{HeadLimits, parse_head};
use cmx_server::fuzzing::client;

pub fn run(data: &[u8]) {
    let mut request = b"GET / HTTP/1.1\r\n".to_vec();
    request.extend_from_slice(data);
    request.extend_from_slice(b"\r\n\r\n");
    let Ok(Some((mut head, _))) = parse_head(&request, &HeadLimits::default()) else {
        return;
    };
    let nets: [Cidr; 1] = ["10.0.0.0/8".parse().expect("valid")];
    let cloudflare: [Cidr; 1] = ["172.64.0.0/13".parse().expect("valid")];
    let resolve = |peer: &str, head: &_| {
        let peer: SocketAddr = peer.parse().expect("valid");
        client(peer, &nets, &cloudflare, head)
    };
    let real: IpAddr = "203.0.113.7".parse().expect("valid");

    // Not a proxy of ours: not believed at all.
    assert_eq!(resolve("203.0.113.7:9", &head), real);
    resolve("10.0.0.1:9", &head);
    resolve("172.64.0.1:9", &head);
    // Our proxy adds the address it sees, in a header of its own or to the last one.
    let mut own = head.clone();
    own.headers
        .push(("x-forwarded-for".to_owned(), b"203.0.113.7".to_vec()));
    assert_eq!(resolve("10.0.0.1:9", &own), real);
    if let Some((_, last)) = head
        .headers
        .iter_mut()
        .rfind(|(n, _)| n == "x-forwarded-for")
    {
        last.extend_from_slice(b", 203.0.113.7");
        assert_eq!(resolve("10.0.0.1:9", &head), real);
    }
}
