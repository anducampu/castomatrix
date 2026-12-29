//! The HTML status page at `/` over real sockets: mounts and titles, escaping of
//! hostile text, the CSP nonce, `HEAD`, and `listeners` sockets only.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use cmx_core::config::{Config, ListenAddress};
use cmx_meta::Metadata;
use cmx_server::{Mounts, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::oneshot;

/// `source:a-long-source-password`
const AUTH: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";

struct Srv {
    public: SocketAddr,
    ingest: SocketAddr,
    mounts: Arc<Mounts>,
    _stop: oneshot::Sender<()>,
    _src: Option<TcpStream>,
}

async fn start() -> Srv {
    let cfg = Config::parse(
        r#"
[server]
name = "Radio <b>Test</b> & Co"
[defaults.mount]
metadata_rate_limit = "0s"
[[listen]]
address = "127.0.0.1:0"
roles = ["listeners"]
[[listen]]
address = "127.0.0.2:0"
roles = ["sources"]
[[mount]]
path = "/live"
source_password_env = "PW"
icy_description = "Morning show"
[[mount]]
path = "/autodj"
icy_name = "Auto DJ"
"#,
    )
    .unwrap();
    let server = Server::bind_with_env(cfg, |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    })
    .await
    .unwrap();
    let tcp = |i: usize| match server.local_addresses()[i] {
        ListenAddress::Tcp(a) => a,
        ListenAddress::Unix(_) => panic!("tcp expected"),
    };
    let (public, ingest) = (tcp(0), tcp(1));
    let mounts = server.mounts();
    let (tx, rx) = oneshot::channel::<()>();
    tokio::spawn(server.run(async move {
        let _ = rx.await;
    }));
    Srv {
        public,
        ingest,
        mounts,
        _stop: tx,
        _src: None,
    }
}

/// A live MP3 source on /live whose `ice-url` is hostile.
async fn go_live(srv: &mut Srv) {
    let mut s = TcpStream::connect(srv.ingest).await.unwrap();
    s.write_all(
        format!("PUT /live HTTP/1.1\r\n{AUTH}ice-name: Live <i>Show</i>\r\nice-url: javascript:alert(1)\r\nice-genre: Jazz\r\n\r\n").as_bytes(),
    )
    .await
    .unwrap();
    let mut ok = [0u8; 19];
    s.read_exact(&mut ok).await.unwrap();
    let mut frames = Vec::new();
    for _ in 0..20 {
        let mut f = vec![0xFF, 0xFB, 0x90, 0x00];
        f.resize(417, 0x55);
        frames.extend(f);
    }
    s.write_all(&frames).await.unwrap();
    for _ in 0..200 {
        if srv.mounts.stats("/live").unwrap().content_type.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    srv._src = Some(s);
}

async fn get(addr: SocketAddr, req: &str) -> (String, String) {
    let mut s = TcpStream::connect(addr).await.unwrap();
    s.write_all(req.as_bytes()).await.unwrap();
    let mut out = String::new();
    tokio::time::timeout(Duration::from_secs(5), s.read_to_string(&mut out))
        .await
        .unwrap()
        .unwrap();
    let (h, b) = out.split_once("\r\n\r\n").unwrap();
    (h.to_owned(), b.to_owned())
}

fn header<'a>(head: &'a str, name: &str) -> Option<&'a str> {
    head.lines().find_map(|l| {
        let (k, v) = l.split_once(": ")?;
        k.eq_ignore_ascii_case(name).then_some(v)
    })
}

#[tokio::test]
async fn mounts_titles_and_escaping() {
    let mut srv = start().await;
    go_live(&mut srv).await;
    srv.mounts
        .update_metadata(
            "/live",
            Metadata::from_song(r#"</p><script>alert("x")</script> - Ștefan & "Co""#),
        )
        .unwrap();
    let (head, body) = get(srv.public, "GET / HTTP/1.1\r\nHost: x\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 200 OK\r\n"), "{head}");
    assert_eq!(
        header(&head, "content-type"),
        Some("text/html; charset=utf-8")
    );
    assert_eq!(
        header(&head, "content-length")
            .unwrap()
            .parse::<usize>()
            .unwrap(),
        body.len()
    );
    // Station name and mounts.
    assert!(
        body.contains("<title>Radio &lt;b&gt;Test&lt;/b&gt; &amp; Co</title>"),
        "{body}"
    );
    assert!(body.contains("data-mount=\"/live\" data-live"), "{body}");
    assert!(
        body.contains("data-mount=\"/autodj\">"),
        "off air: no data-live"
    );
    assert!(
        body.contains("<h2>Live &lt;i&gt;Show&lt;/i&gt;</h2>"),
        "source name escaped"
    );
    assert!(body.contains("<h2>Auto DJ</h2>") && body.contains("Off air"));
    assert!(body.contains("Morning show") && body.contains("MP3") && body.contains("Jazz"));
    assert!(body.contains("<a href=\"/live\">Listen</a>"));
    // The hostile title only as text; the hostile ice-url never becomes a link.
    assert!(body.contains("&lt;/p&gt;&lt;script&gt;alert(&quot;x&quot;)&lt;/script&gt; - Ștefan &amp; &quot;Co&quot;"), "{body}");
    assert_eq!(body.matches("<script").count(), 1, "only our own script");
    // One short request for every mount: a stream each would use up the browser's connections.
    assert!(
        !body.contains("EventSource") && body.contains("/status-json.xsl"),
        "{body}"
    );
    assert!(!body.contains("javascript:"), "{body}");
}

#[tokio::test]
async fn csp_nonce_matches_and_changes() {
    let srv = start().await;
    let mut nonces = Vec::new();
    for _ in 0..2 {
        let (head, body) = get(srv.public, "GET / HTTP/1.1\r\n\r\n").await;
        let csp = header(&head, "content-security-policy").unwrap();
        assert!(csp.starts_with("default-src 'none'; "), "{csp}");
        for d in [
            "base-uri 'none'",
            "form-action 'none'",
            "frame-ancestors 'none'",
            "connect-src 'self'",
        ] {
            assert!(csp.contains(d), "{d} in {csp}");
        }
        let nonce = csp
            .split("'nonce-")
            .nth(1)
            .unwrap()
            .split('\'')
            .next()
            .unwrap()
            .to_owned();
        assert!(body.contains(&format!("<script nonce=\"{nonce}\">")));
        assert!(body.contains(&format!("<style nonce=\"{nonce}\">")));
        assert!(!csp.contains("unsafe-inline"));
        assert_eq!(header(&head, "x-content-type-options"), Some("nosniff"));
        assert_eq!(header(&head, "referrer-policy"), Some("no-referrer"));
        nonces.push(nonce);
    }
    assert_ne!(nonces[0], nonces[1], "a fresh nonce per response");
}

#[tokio::test]
async fn head_and_routing() {
    let srv = start().await;
    let (head, body) = get(srv.public, "HEAD / HTTP/1.0\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.0 200 OK\r\n"), "{head}");
    assert!(
        header(&head, "content-length")
            .unwrap()
            .parse::<usize>()
            .unwrap()
            > 500
    );
    assert!(body.is_empty());
    let (head, _) = get(srv.ingest, "GET / HTTP/1.1\r\n\r\n").await;
    assert!(head.starts_with("HTTP/1.1 404 "), "{head}");
}
