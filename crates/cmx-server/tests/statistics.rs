//! Hours listened, as they are in the file after real listeners came and went.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use cmx_auth::stats::{FILE, Hour, Stats, Totals};
use cmx_core::config::{Config, ListenAddress};
use cmx_server::{ReloadRequest, Server};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::{mpsc, oneshot};
use tokio::task::JoinHandle;
use tokio::time::sleep;

/// `source:a-long-source-password`
const SOURCE: &str = "Authorization: Basic c291cmNlOmEtbG9uZy1zb3VyY2UtcGFzc3dvcmQ=\r\n";

struct Dir(PathBuf);

impl Dir {
    fn new(test: &str) -> Self {
        let dir = std::env::temp_dir().join(format!("cmx-stats-{test}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir(&dir).unwrap();
        Self(dir)
    }
}

impl Drop for Dir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

struct Srv {
    addr: SocketAddr,
    reload: mpsc::Sender<ReloadRequest>,
    stop: oneshot::Sender<()>,
    done: JoinHandle<()>,
}

fn config(dir: &Path, more: &str) -> Config {
    let text = format!(
        r#"
[server]
state_dir = {dir:?}
{more}
[[listen]]
address = "127.0.0.1:0"
roles = ["listeners", "sources", "metrics"]
[[mount]]
path = "/live"
source_password_env = "PW"
"#
    );
    Config::parse(&text).unwrap()
}

async fn start(dir: &Path, more: &str) -> Srv {
    let server = Server::bind_with_env(config(dir, more), |v| {
        (v == "PW").then(|| "a-long-source-password".into())
    });
    let server = server.await.unwrap();
    let ListenAddress::Tcp(addr) = server.local_addresses()[0] else {
        panic!("tcp expected");
    };
    let (stop, rx) = oneshot::channel::<()>();
    let (reload, reloads) = mpsc::channel(1);
    let run = server.run_with_reload(
        async move {
            let _ = rx.await;
        },
        reloads,
    );
    Srv {
        addr,
        reload,
        stop,
        done: tokio::spawn(run),
    }
}

impl Srv {
    async fn source(&self) -> TcpStream {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        let head = format!("SOURCE /live HTTP/1.0\r\n{SOURCE}Content-Type: audio/mpeg\r\n\r\n");
        s.write_all(head.as_bytes()).await.unwrap();
        let n = s.read(&mut [0; 512]).await.unwrap();
        assert!(n > 0);
        sound(&mut s).await;
        sleep(Duration::from_millis(100)).await;
        s
    }

    /// The answer to a request, as far as it came within `time`.
    async fn get(&self, path: &str, time: Duration) -> Vec<u8> {
        let mut s = TcpStream::connect(self.addr).await.unwrap();
        let head = format!("GET {path} HTTP/1.1\r\nHost: x\r\nConnection: close\r\n\r\n");
        s.write_all(head.as_bytes()).await.unwrap();
        let (mut out, end) = (Vec::new(), Instant::now() + time);
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match tokio::time::timeout(left, s.read_buf(&mut out)).await {
                Ok(Ok(n)) if n > 0 => {}
                _ => return out,
            }
        }
    }

    async fn metric(&self, name: &str) -> f64 {
        let text = self.get("/metrics", Duration::from_secs(5)).await;
        let text = String::from_utf8(text).unwrap();
        let line = text.lines().find_map(|l| l.strip_prefix(name)).unwrap();
        line.trim().parse().unwrap()
    }

    async fn reload(&self, config: Config) {
        let (reply, answer) = oneshot::channel();
        let request = ReloadRequest { config, reply };
        self.reload.send(request).await.unwrap();
        answer.await.unwrap().unwrap();
    }

    async fn stop(self) {
        self.stop.send(()).unwrap();
        self.done.await.unwrap();
    }
}

async fn sound(s: &mut TcpStream) {
    let mut frame = vec![0xFF, 0xFB, 0x90, 0x00];
    frame.resize(417, 0x55);
    s.write_all(&frame.repeat(20)).await.unwrap();
}

/// All hours together: a test may run while an hour ends.
fn all(dir: &Path) -> Totals {
    let mut sum = Totals::default();
    let each = |h: Hour| {
        assert_eq!((&*h.mount, h.start % 3600), ("/live", 0));
        sum.add(&h.totals);
    };
    let stats = Stats::open(dir).unwrap();
    stats.hours(0, u64::MAX, each).unwrap();
    sum
}

#[tokio::test]
async fn a_restart_goes_on_adding() {
    let dir = Dir::new("restart");
    for round in 1..=2u64 {
        let srv = start(&dir.0, "").await;
        let _source = srv.source().await;
        let time = Duration::from_millis(800);
        let (a, b) = tokio::join!(srv.get("/live", time), srv.get("/live", time));
        let body = |answer: &[u8]| {
            let end = answer.windows(4).position(|w| w == b"\r\n\r\n").unwrap();
            answer.len() - end - 4
        };
        let got = (body(&a) + body(&b)) as u64;
        assert!(got > 0);
        let listened = srv
            .metric("castomatrix_listened_seconds_total{mount=\"/live\"}")
            .await;
        assert!((1.5..4.0).contains(&listened), "{listened}");
        // This one is still there when the server stops.
        let (addr, stayed) = (srv.addr, Instant::now());
        let mut last = TcpStream::connect(addr).await.unwrap();
        last.write_all(b"GET /live HTTP/1.0\r\n\r\n").await.unwrap();
        last.read_exact(&mut [0; 200]).await.unwrap();
        sleep(Duration::from_millis(300)).await;
        srv.stop().await;
        let most = 2 * 800 + stayed.elapsed().as_millis() as u64 + 2000;

        let sum = all(&dir.0);
        assert_eq!((sum.starts, sum.short), (3 * round, 3 * round));
        // The third may have come before the others were known to be gone.
        assert!((2..=3).contains(&sum.peak), "{sum:?}");
        assert!(
            (1800 * round..most * round).contains(&sum.ms),
            "{sum:?} in round {round}"
        );
        assert!(sum.bytes >= got * 3 / 2 * round, "{sum:?}, {got} each time");
    }
}

#[tokio::test]
async fn a_damaged_file_stops_nothing_and_a_reload_tries_again() {
    let dir = Dir::new("damaged");
    let file = dir.0.join(FILE);
    std::fs::write(&file, "This is not a database.").unwrap();
    std::fs::set_permissions(&file, std::os::unix::fs::PermissionsExt::from_mode(0o600)).unwrap();
    let srv = start(&dir.0, "").await;
    let _source = srv.source().await;
    let ready = srv.get("/readyz", Duration::from_secs(5)).await;
    assert!(ready.starts_with(b"HTTP/1.1 200"));
    let sound = srv.get("/live", Duration::from_millis(300)).await;
    assert!(sound.len() > 1000);
    assert_eq!(
        std::fs::read(&file).unwrap(),
        b"This is not a database.",
        "left as it was"
    );
    std::fs::remove_file(&file).unwrap();
    srv.reload(config(&dir.0, "")).await;
    srv.stop().await;
    assert_eq!(all(&dir.0).starts, 1, "from before the reload");
}

#[tokio::test]
async fn nothing_is_kept_if_it_is_off() {
    let dir = Dir::new("off");
    let srv = start(&dir.0, "[statistics]\nenabled = false").await;
    let _source = srv.source().await;
    srv.get("/live", Duration::from_millis(200)).await;
    srv.stop().await;
    assert!(all(&dir.0).is_empty());
}
