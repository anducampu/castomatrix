//! The server keeps working whatever happens to its log output: full, gone, or not read.

// Test-only crate: helpers may panic (clippy's allow-unwrap-in-tests covers only #[test] fns).
#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::fs::OpenOptions;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Server {
    child: Child,
    addr: SocketAddr,
    config: PathBuf,
}

impl Server {
    fn start(name: &str, stderr: Stdio) -> Self {
        let addr = TcpListener::bind("127.0.0.1:0")
            .unwrap()
            .local_addr()
            .unwrap();
        let config =
            std::env::temp_dir().join(format!("cmx-log-{name}-{}.toml", std::process::id()));
        std::fs::write(
            &config,
            format!(
                "[[listen]]\naddress = \"{addr}\"\n[[mount]]\npath = \"/live\"\nsource_password_env = \"CMX_TEST_PW\"\n"
            ),
        )
        .unwrap();
        let child = Command::new(env!("CARGO_BIN_EXE_castomatrix"))
            .args(["run", "--config"])
            .arg(&config)
            .env("CMX_TEST_PW", "a-long-source-password")
            .env("RUST_LOG", "trace")
            .stdin(Stdio::null())
            .stderr(stderr)
            .spawn()
            .unwrap();
        let s = Self {
            child,
            addr,
            config,
        };
        let end = Instant::now() + Duration::from_secs(10);
        while s.request("GET /healthz").is_none() {
            assert!(Instant::now() < end, "server did not start");
            std::thread::sleep(Duration::from_millis(50));
        }
        s
    }

    /// The status line of the answer to `line`.
    fn request(&self, line: &str) -> Option<String> {
        let mut s = TcpStream::connect_timeout(&self.addr, Duration::from_secs(5)).ok()?;
        s.set_read_timeout(Some(Duration::from_secs(5))).ok()?;
        s.write_all(format!("{line} HTTP/1.1\r\nHost: x\r\n\r\n").as_bytes())
            .ok()?;
        let mut buf = [0u8; 64];
        let n = s.read(&mut buf).ok().filter(|n| *n > 0)?;
        let text = String::from_utf8_lossy(&buf[..n]).into_owned();
        text.lines().next().map(str::to_owned)
    }

    fn check(&self) {
        for _ in 0..5 {
            let put = self.request("PUT /live").expect("answer to PUT");
            assert!(put.contains(" 401 "), "{put}");
            let health = self.request("GET /healthz").expect("answer to GET");
            assert!(health.contains(" 200 "), "{health}");
        }
    }

    fn kill(&self, signal: &str) {
        let pid = self.child.id().to_string();
        let ok = Command::new("kill").args([signal, &pid]).status().unwrap();
        assert!(ok.success());
    }

    /// Asks the server to stop; it must exit cleanly.
    fn stop(mut self) {
        self.kill("-TERM");
        let end = Instant::now() + Duration::from_secs(10);
        while Instant::now() < end {
            if let Some(status) = self.child.try_wait().unwrap() {
                assert!(status.success(), "{status}");
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        panic!("SIGTERM ignored");
    }
}

impl Drop for Server {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_file(&self.config);
    }
}

#[test]
fn a_full_log_output_changes_nothing() {
    let full = OpenOptions::new().write(true).open("/dev/full").unwrap();
    let s = Server::start("full", Stdio::from(full));
    s.check();
    s.kill("-HUP");
    s.check();
    s.stop();
}

#[test]
fn a_closed_log_pipe_changes_nothing() {
    let mut s = Server::start("closed", Stdio::piped());
    drop(s.child.stderr.take());
    s.check();
    s.kill("-HUP");
    s.check();
    s.stop();
}

/// Nobody reads the pipe: it fills up (64 KiB), and the server must not wait for it.
#[test]
fn an_unread_log_pipe_never_blocks_the_server() {
    let s = Server::start("unread", Stdio::piped());
    for _ in 0..1500 {
        assert!(s.request("PUT /live").is_some(), "no answer");
    }
    s.check();
    s.stop();
}
