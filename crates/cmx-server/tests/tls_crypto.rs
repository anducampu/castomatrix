//! The cryptography works on the platform the tests run on: whole TLS connections in memory.
//! CI runs this on x86_64 (glibc and musl) and on aarch64 under qemu.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used)]

use std::sync::Arc;

use cmx_server::tls::crypto_provider;
use rustls::pki_types::{PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::version::{TLS12, TLS13};
use rustls::{
    ClientConfig, ClientConnection, ProtocolVersion, RootCertStore, ServerConfig, ServerConnection,
    SupportedProtocolVersion,
};
use std::io::{Read, Write};

/// Connects a client and a server and sends `payload` from the server, as a listener gets it.
fn connect_and_send(
    version: &'static SupportedProtocolVersion,
    payload: &[u8],
) -> (Option<ProtocolVersion>, Vec<u8>) {
    let made = rcgen::generate_simple_self_signed(vec!["radio.example.com".into()]).unwrap();
    let cert = made.cert.der().clone();
    let key = PrivateKeyDer::from(PrivatePkcs8KeyDer::from(made.signing_key.serialize_der()));
    let server = ServerConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_no_client_auth()
        .with_single_cert(vec![cert.clone()], key)
        .unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(cert).unwrap();
    let client = ClientConfig::builder_with_provider(crypto_provider())
        .with_protocol_versions(&[version])
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
    let name = ServerName::try_from("radio.example.com").unwrap();
    let mut client = ClientConnection::new(Arc::new(client), name).unwrap();
    let mut server = ServerConnection::new(Arc::new(server)).unwrap();

    let mut wire = Vec::new();
    let mut got = Vec::new();
    let mut unsent = payload;
    for _ in 0..1000 {
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        let mut from_client = wire.as_slice();
        while !from_client.is_empty() {
            server.read_tls(&mut from_client).unwrap();
            server.process_new_packets().unwrap();
        }
        wire.clear();
        if !server.is_handshaking() {
            let n = server.writer().write(unsent).unwrap();
            unsent = &unsent[n..];
        }
        while server.wants_write() {
            server.write_tls(&mut wire).unwrap();
        }
        let mut from_server = wire.as_slice();
        while !from_server.is_empty() {
            client.read_tls(&mut from_server).unwrap();
            let state = client.process_new_packets().unwrap();
            let mut plain = vec![0; state.plaintext_bytes_to_read()];
            client.reader().read_exact(&mut plain).unwrap();
            got.extend_from_slice(&plain);
        }
        wire.clear();
        if got.len() == payload.len() {
            break;
        }
    }
    (client.protocol_version(), got)
}

#[test]
fn tls_1_3_and_1_2_carry_data() {
    let payload: Vec<u8> = (0..200_000u32).map(|i| i.to_le_bytes()[0]).collect();
    for (version, expected) in [
        (&TLS13, ProtocolVersion::TLSv1_3),
        (&TLS12, ProtocolVersion::TLSv1_2),
    ] {
        let (used, got) = connect_and_send(version, &payload);
        assert_eq!(used, Some(expected));
        assert!(got == payload, "{expected:?}: data changed on the way");
    }
}
