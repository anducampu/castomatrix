//! TLS records: a stranger's bytes in place of a handshake, and a real client whose records arrive
//! cut anywhere, damaged, or with others among them.

use std::collections::VecDeque;
use std::future::Future;
use std::io::{self, Write};
use std::pin::{Pin, pin};
use std::sync::{Arc, Mutex, OnceLock};
use std::task::{Context, Poll, Waker};

use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::version::{TLS12, TLS13};
use rustls::{ClientConfig, ClientConnection, RootCertStore, ServerConfig};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The server's socket. Everything is polled by hand, so nobody has to be woken.
#[derive(Clone, Default)]
struct Socket(Arc<Mutex<Wire>>);

#[derive(Default)]
struct Wire {
    to_server: VecDeque<u8>,
    to_client: Vec<u8>,
    closed: bool,
}

impl Socket {
    fn with<T>(&self, f: impl FnOnce(&mut Wire) -> T) -> T {
        f(&mut self.0.lock().expect("one thread"))
    }
}

impl AsyncRead for Socket {
    fn poll_read(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        out: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        self.with(|w| {
            if w.to_server.is_empty() && !w.closed {
                return Poll::Pending;
            }
            let n = out.remaining().min(w.to_server.len());
            let bytes: Vec<u8> = w.to_server.drain(..n).collect();
            out.put_slice(&bytes);
            Poll::Ready(Ok(()))
        })
    }
}

impl AsyncWrite for Socket {
    fn poll_write(
        self: Pin<&mut Self>,
        _: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        self.with(|w| w.to_client.extend_from_slice(buf));
        Poll::Ready(Ok(buf.len()))
    }
    fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
    fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

/// The server, and a client for TLS 1.2 and one for 1.3.
fn configs() -> &'static (Arc<ServerConfig>, [Arc<ClientConfig>; 2]) {
    static CONFIGS: OnceLock<(Arc<ServerConfig>, [Arc<ClientConfig>; 2])> = OnceLock::new();
    CONFIGS.get_or_init(|| {
        let made = rcgen::generate_simple_self_signed(["localhost".to_owned()]).expect("made");
        let cert = made.cert.der().clone();
        let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
        let provider = cmx_server::tls::crypto_provider();
        let server = ServerConfig::builder_with_provider(Arc::clone(&provider))
            .with_protocol_versions(&[&TLS12, &TLS13])
            .expect("both supported")
            .with_no_client_auth()
            .with_single_cert(vec![cert.clone()], key)
            .expect("a pair");
        let mut roots = RootCertStore::empty();
        roots.add(cert).expect("a certificate");
        let client = |version| {
            let mut c = ClientConfig::builder_with_provider(Arc::clone(&provider))
                .with_protocol_versions(&[version])
                .expect("supported")
                .with_root_certificates(roots.clone())
                .with_no_client_auth();
            c.resumption = rustls::client::Resumption::disabled();
            Arc::new(c)
        };
        (Arc::new(server), [client(&TLS12), client(&TLS13)])
    })
}

/// Everything the server reads until the end, an error, or having to wait.
fn read_all(stream: &mut (impl AsyncRead + Unpin), cx: &mut Context<'_>, got: &mut Vec<u8>) {
    let mut space = [0; 1000];
    loop {
        let mut out = ReadBuf::new(&mut space);
        match Pin::new(&mut *stream).poll_read(cx, &mut out) {
            Poll::Ready(Ok(())) if !out.filled().is_empty() => got.extend_from_slice(out.filled()),
            _ => return,
        }
    }
}

fn stranger(data: &[u8]) {
    let socket = Socket::default();
    let mut cx = Context::from_waker(Waker::noop());
    let mut accept = pin!(cmx_server::fuzzing::accept_tls(
        socket.clone(),
        Arc::clone(&configs().0)
    ));
    for piece in crate::pieces(data) {
        socket.with(|w| w.to_server.extend(piece));
        if let Poll::Ready(done) = accept.as_mut().poll(&mut cx) {
            assert!(done.is_err(), "a handshake without knowing the secret");
            return;
        }
    }
    socket.with(|w| w.closed = true);
    assert!(
        matches!(accept.poll(&mut cx), Poll::Ready(Err(_))),
        "waits for a closed socket"
    );
}

fn client(data: &[u8]) {
    let mut numbers = crate::Numbers::of(data);
    let (server, clients) = configs();
    let name = ServerName::try_from("localhost").expect("a name");
    let config = Arc::clone(&clients[numbers.below(2)]);
    let mut client = ClientConnection::new(config, name).expect("a client");
    let socket = Socket::default();
    let mut cx = Context::from_waker(Waker::noop());

    let mut accept = Box::pin(cmx_server::fuzzing::accept_tls(
        socket.clone(),
        Arc::clone(server),
    ));
    let mut stream = None;
    for _ in 0..10 {
        let mut sent = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut sent).expect("memory");
        }
        for piece in crate::pieces(&sent) {
            socket.with(|w| w.to_server.extend(piece));
            if stream.is_none()
                && let Poll::Ready(done) = accept.as_mut().poll(&mut cx)
            {
                stream = Some(done.expect("a proper client"));
            }
        }
        let answer = socket.with(|w| std::mem::take(&mut w.to_client));
        let mut answer = answer.as_slice();
        while !answer.is_empty() {
            client.read_tls(&mut answer).expect("memory");
            client.process_new_packets().expect("a proper server");
        }
        if stream.is_some() && !client.is_handshaking() && !client.wants_write() {
            break;
        }
    }
    let mut stream = stream.expect("connected");

    // The input as one or more records, then what the network, or an attacker on it, does to them.
    let mut sent = Vec::new();
    for piece in crate::pieces(data) {
        client.writer().write_all(piece).expect("room");
        while client.wants_write() {
            client.write_tls(&mut sent).expect("memory");
        }
    }
    client.send_close_notify();
    client.write_tls(&mut sent).expect("memory");
    let damage = numbers.below(4);
    let at = numbers.below(sent.len());
    match damage {
        0 => {}
        1 => sent[at] ^= 1 << numbers.below(8),
        2 => sent.truncate(at),
        _ => {
            sent.splice(at..at, data.iter().copied());
        }
    }

    let mut got = Vec::new();
    for piece in crate::pieces(&sent) {
        socket.with(|w| w.to_server.extend(piece));
        read_all(&mut stream, &mut cx, &mut got);
    }
    socket.with(|w| w.closed = true);
    read_all(&mut stream, &mut cx, &mut got);
    assert!(data.starts_with(&got), "read what was not sent");
    if damage == 0 {
        assert_eq!(got.len(), data.len(), "lost what was sent");
    }
}

pub fn run(data: &[u8]) {
    stranger(data);
    client(data);
}
