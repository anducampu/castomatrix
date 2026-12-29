//! What the default log says about uses of the REST API: who did what, but no listener's address
//! or player, and no token.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::io::Write;
use std::sync::{Arc, Mutex};

use cmx_core::config::{Config, ListenAddress};
use cmx_server::Server;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

#[tokio::test]
async fn the_log_says_who_asked_and_nothing_about_listeners() {
    let capture = Capture::default();
    let writer = capture.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::INFO)
        .with_writer(move || writer.clone())
        .with_ansi(false)
        .init();
    let dir = std::env::temp_dir().join(format!("cmx-api-log-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    let tokens = cmx_auth::Tokens::load(cmx_auth::Store::open(&dir).unwrap()).unwrap();
    let new = cmx_auth::NewToken {
        name: "Control room".into(),
        role: cmx_auth::Role::Operator,
        mounts: vec![],
        expires: None,
        priority: None,
    };
    let (token, secret) = tokens.create(new, 1).unwrap();
    drop(tokens);
    let config = format!(
        "[server]\nstate_dir = {dir:?}\n[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/live\"\nsource_password_env = \"PW\"\n"
    );
    let env = |v: &str| (v == "PW").then(|| "a-long-source-password".into());
    let server = Server::bind_with_env(Config::parse(&config).unwrap(), env)
        .await
        .unwrap();
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    tokio::spawn(server.run(std::future::pending()));

    let mut source = TcpStream::connect(addr).await.unwrap();
    source
        .write_all(b"SOURCE /live HTTP/1.0\r\nAuthorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\nContent-Type: audio/mpeg\r\n\r\n")
        .await
        .unwrap();
    let mut buf = [0; 512];
    assert!(source.read(&mut buf).await.unwrap() > 0);
    let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
    frame.resize(417, 0x55);
    source.write_all(&frame.repeat(20)).await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let s = TcpSocket::new_v4().unwrap();
    s.bind("127.0.0.77:0".parse().unwrap()).unwrap();
    let mut listener = s.connect(addr).await.unwrap();
    listener
        .write_all(
            b"GET /live?session=session-1 HTTP/1.1\r\nHost: x\r\nUser-Agent: VeryOwnPlayer\r\n\r\n",
        )
        .await
        .unwrap();
    assert!(listener.read(&mut buf).await.unwrap() > 0);

    let ask = async |request: &str| {
        let mut s = TcpStream::connect(addr).await.unwrap();
        let request = format!(
            "{request} HTTP/1.1\r\nHost: localhost\r\nAuthorization: Bearer {}\r\n\r\n",
            secret.reveal()
        );
        s.write_all(request.as_bytes()).await.unwrap();
        let mut answer = String::new();
        s.read_to_string(&mut answer).await.unwrap();
        answer
    };
    let list = ask("GET /api/v1/mounts/live/listeners").await;
    assert!(
        list.contains("127.0.0.77") && list.contains("VeryOwnPlayer"),
        "{list}"
    );
    assert!(
        ask("DELETE /api/v1/listeners/session-1")
            .await
            .contains(" 200 ")
    );
    assert!(
        ask("DELETE /api/v1/mounts/live/source")
            .await
            .contains(" 200 ")
    );
    assert!(ask("GET /api/v1/tokens").await.contains(" 403 "));
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;

    let log = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    for said in [
        "list of listeners shown",
        "listener disconnected",
        "source ended",
    ] {
        let line = log.lines().find(|l| l.contains(said)).expect(said);
        assert!(line.contains(&token.id), "{line}");
    }
    for never in ["127.0.0.77", "VeryOwnPlayer", secret.reveal()] {
        assert!(!log.contains(never), "{never} in the log:\n{log}");
    }
    let _ = std::fs::remove_dir_all(&dir);
}
