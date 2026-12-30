//! `cmx-loadgen` — opens many listener connections to a stream and reports whether each one
//! keeps up (`scripts/bench-listeners.sh`). Works against any Icecast-style
//! server, so the same tool can measure the reference Icecast.
//!
//! Every listener reads continuously. After all are connected and a warm-up has passed, bytes
//! are counted over a fixed window; a listener that received less than 90% of the expected
//! bitrate in that window counts as "slow". It also reports what listeners feel: the time from
//! connecting to the first audio byte and to `--burst-bytes`, and each listener's longest gap
//! between two reads in the window.
//!
//! `--stall N` makes N of the listeners stop and go: each has a small receive buffer and, over and
//! over, reads for 2 s and then not at all for 6 s, so that the server finds its socket full.
//! They are reported apart from the others, which should not notice them. In soak mode they count
//! as steady listeners: run them in a process of their own to see them apart.
//!
//! With `--soak SECS` it runs for that long instead (soak test): steady listeners
//! reconnect whenever they are dropped, `--churn` listeners connect for a random 2–30 s and
//! come back (`--abrupt` percent of them by resetting the connection), and a CSV line is printed every `--report` seconds (and at the end). Besides the
//! count of steady listeners below 90% of `--kbps`, each line has the lowest rate any steady
//! listener got, so the result can be judged without knowing `--kbps`. The settings go to
//! stderr, to be kept with the CSV.

#![forbid(unsafe_code)]

mod conn;

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use anyhow::{Result, bail};
use clap::Parser;
use tokio::time::Instant;

use conn::{Conn, Tls};

/// It reads for this long, then stops for [`STALL_STOP`].
const STALL_GO: Duration = Duration::from_secs(2);
/// At 128 kbit/s the server's writes then wait for about 4 s of these 6 (traced): the socket
/// buffers of both sides hold about 2 s. Shorter than its ring (10 s), so that no audio is lost.
const STALL_STOP: Duration = Duration::from_secs(6);

#[derive(Parser, Debug)]
#[command(about = "Open many listener connections and check they all keep up")]
struct Args {
    /// Stream URL, e.g. http://127.0.0.1:8080/live or https:// with `--ca`. With `--mounts`, `{}` in
    /// it is replaced by the mount's number.
    #[arg(long)]
    url: String,
    /// The certificate to trust, a PEM file (for `https://`).
    #[arg(long)]
    ca: Option<PathBuf>,
    /// Number of listeners.
    #[arg(long, default_value_t = 1000)]
    listeners: usize,
    /// New connections per second while ramping up.
    #[arg(long, default_value_t = 500)]
    ramp: u32,
    /// Wait this many seconds after the ramp before measuring.
    #[arg(long, default_value_t = 3)]
    warmup: u64,
    /// Measurement window in seconds.
    #[arg(long, default_value_t = 20)]
    window: u64,
    /// Stream bitrate in kbit/s, for the "slow listener" threshold.
    #[arg(long, default_value_t = 128)]
    kbps: u64,
    /// Soak mode: run this many seconds (steady listeners reconnect when dropped).
    #[arg(long)]
    soak: Option<u64>,
    /// Soak mode: extra listeners that each stay 2–30 s, leave and come back.
    #[arg(long, default_value_t = 0)]
    churn: usize,
    /// Soak mode: seconds between CSV report lines.
    #[arg(long, default_value_t = 60)]
    report: u64,
    /// Ask for ICY metadata (`Icy-MetaData: 1`).
    #[arg(long)]
    icy: bool,
    /// Each listener is another client of a proxy (`X-Forwarded-For`): the server needs this machine in
    /// its `trusted_proxies`.
    #[arg(long)]
    many_clients: bool,
    /// Report how long this many bytes took to arrive (0: don't), e.g. the size of the burst.
    #[arg(long, default_value_t = 0)]
    burst_bytes: u64,
    /// This many of the listeners keep stopping and starting to read.
    #[arg(long, default_value_t = 0)]
    stall: usize,
    /// Spread the listeners over this many mounts, numbered from 0 (not in soak mode).
    #[arg(long, default_value_t = 1)]
    mounts: usize,
    /// Soak mode: this percentage of churning listeners leaves with a connection reset.
    #[arg(long, default_value_t = 0)]
    abrupt: u8,
}

/// How many connections were opened, for [`Target::many`].
static OPENED: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);

struct Target {
    addr: String,
    host: String,
    path: String,
    icy: bool,
    /// Each connection is for another client: `X-Forwarded-For`, as a proxy sends it.
    many: bool,
    /// For `https://`.
    tls: Option<Tls>,
}

fn parse_url(url: &str, ca: Option<&Path>) -> Result<Target> {
    let (rest, port) = if let Some(rest) = url.strip_prefix("http://") {
        (rest, 80)
    } else if let Some(rest) = url.strip_prefix("https://") {
        (rest, 443)
    } else {
        bail!("the URL must start with http:// or https://");
    };
    let (authority, path) = match rest.find('/') {
        Some(i) => (&rest[..i], &rest[i..]),
        None => (rest, "/"),
    };
    if authority.is_empty() {
        bail!("URL has no host");
    }
    let (host, addr) = match authority.rsplit_once(':') {
        Some((host, _)) => (host, authority.to_owned()),
        None => (authority, format!("{authority}:{port}")),
    };
    let tls = match (port, ca) {
        (80, _) => None,
        (_, Some(ca)) => Some(Tls::new(ca, host)?),
        (_, None) => bail!("https:// needs --ca"),
    };
    Ok(Target {
        addr,
        host: authority.to_owned(),
        path: path.to_owned(),
        icy: false,
        many: false,
        tls,
    })
}

#[derive(Default)]
struct Totals {
    connected: AtomicU64,
    failed_connect: AtomicU64,
    bad_status: AtomicU64,
    closed_early: AtomicU64,
    bytes_in_window: AtomicU64,
}

/// What one listener measured.
#[derive(Debug, Clone, Copy)]
struct Felt {
    /// Bytes received in the window.
    bytes: u64,
    /// From starting to connect to the first audio byte.
    first_audio: Option<Duration>,
    /// From starting to connect to `--burst-bytes` of audio.
    burst: Option<Duration>,
    /// Longest time without data in the window, its edges included.
    gap: Duration,
}

/// Follows one listener's reads.
#[derive(Debug)]
struct Meter {
    started: Instant,
    window_start: Instant,
    burst_bytes: u64,
    total: u64,
    last: Instant,
    felt: Felt,
}

impl Meter {
    fn new(started: Instant, window_start: Instant, burst_bytes: u64) -> Self {
        Self {
            started,
            window_start,
            burst_bytes,
            total: 0,
            last: window_start,
            felt: Felt {
                bytes: 0,
                first_audio: None,
                burst: None,
                gap: Duration::ZERO,
            },
        }
    }

    /// `n` audio bytes arrived at `now`.
    fn read(&mut self, n: usize, now: Instant) {
        if n == 0 {
            return;
        }
        self.total += n as u64;
        let since = now - self.started;
        self.felt.first_audio.get_or_insert(since);
        if self.burst_bytes > 0 && self.total >= self.burst_bytes {
            self.felt.burst.get_or_insert(since);
        }
        if now >= self.window_start {
            self.felt.bytes += n as u64;
            self.felt.gap = self.felt.gap.max(now - self.last);
            self.last = now;
        }
    }

    fn end(mut self, now: Instant) -> Felt {
        self.felt.gap = self.felt.gap.max(now.saturating_duration_since(self.last));
        self.felt
    }
}

/// The value at percentile `p` of sorted `v`; `None` if empty.
fn percentile<T: Copy>(v: &[T], p: usize) -> Option<T> {
    v.get((v.len().checked_sub(1)?) * p / 100).copied()
}

/// `name_ms_p50=… p95 p99 max` of `v`, or nothing if empty.
fn print_times(name: &str, mut v: Vec<Duration>) {
    v.sort_unstable();
    let ms = |p| percentile(&v, p).map(|d| d.as_secs_f64() * 1000.0);
    if let (Some(a), Some(b), Some(c), Some(d)) = (ms(50), ms(95), ms(99), ms(100)) {
        println!(
            "{name}_ms_p50={a:.1} {name}_ms_p95={b:.1} {name}_ms_p99={c:.1} {name}_ms_max={d:.1}"
        );
    }
}

/// When a stalling listener stops reading next.
#[derive(Debug, Clone, Copy)]
struct Stall {
    next: Instant,
}

impl Stall {
    /// Number `i` of `n` stalling listeners: their stops are spread evenly over a cycle.
    fn new(start: Instant, i: usize, n: usize) -> Self {
        let phase = (STALL_GO + STALL_STOP).mul_f64(i as f64 / n.max(1) as f64);
        Self {
            next: start + phase,
        }
    }

    /// Until when to stop reading, if it is time to.
    fn stops(&mut self, now: Instant) -> Option<Instant> {
        while now >= self.next + STALL_STOP {
            self.next += STALL_GO + STALL_STOP;
        }
        (now >= self.next).then(|| self.next + STALL_STOP)
    }
}

/// True for `stall` of `listeners` numbers, spread evenly.
fn is_stalling(i: usize, stall: usize, listeners: usize) -> bool {
    let before = |i: usize| i * stall.min(listeners) / listeners.max(1);
    before(i + 1) > before(i)
}

/// One listener. Returns what it measured, or `None` if the connection failed or ended early.
async fn listener(
    target: Arc<Target>,
    totals: Arc<Totals>,
    window_start: Instant,
    window_end: Instant,
    burst_bytes: u64,
    mut stall: Option<Stall>,
) -> Option<Felt> {
    let mut meter = Meter::new(Instant::now(), window_start, burst_bytes);
    let Ok(mut s) = Conn::open(&target.addr, target.tls.as_ref(), stall.is_some()).await else {
        totals.failed_connect.fetch_add(1, Ordering::Relaxed);
        return None;
    };
    let req = request(&target);
    if s.send(req.as_bytes()).await.is_err() {
        totals.failed_connect.fetch_add(1, Ordering::Relaxed);
        return None;
    }
    let mut buf = vec![0u8; 16 * 1024];
    let mut head = Vec::new();
    // Response head.
    let body_start = loop {
        let Ok(n) = s.read(&mut buf).await else {
            totals.bad_status.fetch_add(1, Ordering::Relaxed);
            return None;
        };
        if n == 0 {
            totals.bad_status.fetch_add(1, Ordering::Relaxed);
            return None;
        }
        head.extend_from_slice(&buf[..n]);
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            if !(head.starts_with(b"HTTP/1.1 200") || head.starts_with(b"HTTP/1.0 200")) {
                totals.bad_status.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            break head.len() - (i + 4);
        }
    };
    totals.connected.fetch_add(1, Ordering::Relaxed);
    meter.read(body_start, Instant::now());
    loop {
        if let Some(until) = stall.as_mut().and_then(|s| s.stops(Instant::now())) {
            tokio::time::sleep_until(until.min(window_end)).await;
        }
        let read = tokio::time::timeout_at(window_end, s.read(&mut buf)).await;
        match read {
            Err(_) => break, // window over
            Ok(Ok(0)) | Ok(Err(_)) => {
                totals.closed_early.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            Ok(Ok(n)) => meter.read(n, Instant::now()),
        }
    }
    let felt = meter.end(window_end);
    totals
        .bytes_in_window
        .fetch_add(felt.bytes, Ordering::Relaxed);
    Some(felt)
}

fn request(target: &Target) -> String {
    let client = if target.many {
        let n = OPENED.fetch_add(1, Ordering::Relaxed);
        let ip = std::net::Ipv4Addr::from(0x0A00_0000 + n % 0x00FF_FFFF);
        format!("X-Forwarded-For: {ip}\r\n")
    } else {
        String::new()
    };
    format!(
        "GET {} HTTP/1.1\r\nHost: {}\r\nUser-Agent: cmx-loadgen\r\n{client}{}\r\n",
        target.path,
        target.host,
        if target.icy {
            "Icy-MetaData: 1\r\n"
        } else {
            ""
        }
    )
}

/// Opens a listener connection and reads past the response head. `None`: no `200`.
async fn open(target: &Target, buf: &mut [u8], small_buffer: bool) -> Option<(Conn, u64)> {
    let mut s = Conn::open(&target.addr, target.tls.as_ref(), small_buffer)
        .await
        .ok()?;
    s.send(request(target).as_bytes()).await.ok()?;
    let mut head = Vec::new();
    loop {
        let n = tokio::time::timeout(Duration::from_secs(10), s.read(buf))
            .await
            .ok()?
            .ok()?;
        if n == 0 {
            return None;
        }
        head.extend_from_slice(&buf[..n]);
        if let Some(i) = head.windows(4).position(|w| w == b"\r\n\r\n") {
            let ok = head.starts_with(b"HTTP/1.1 200") || head.starts_with(b"HTTP/1.0 200");
            return ok.then(|| (s, (head.len() - (i + 4)) as u64));
        }
        if head.len() > 16 * 1024 {
            return None;
        }
    }
}

/// Soak counters, reset by each report (except `steady_up`).
#[derive(Default)]
struct Soak {
    steady_up: AtomicU64,
    reconnects: AtomicU64,
    churn_cycles: AtomicU64,
    failed: AtomicU64,
    bytes: AtomicU64,
}

/// A steady listener: reads until dropped, then reconnects (after 1 s). Its own byte count
/// lets the reporter spot slow listeners. With `stall` it stops and goes.
async fn steady(
    target: Arc<Target>,
    soak: Arc<Soak>,
    mine: Arc<AtomicU64>,
    end: Instant,
    mut stall: Option<Stall>,
) {
    let mut buf = vec![0u8; 16 * 1024];
    let mut first = true;
    while Instant::now() < end {
        if !first {
            soak.reconnects.fetch_add(1, Ordering::Relaxed);
            tokio::time::sleep(Duration::from_secs(1)).await;
        }
        first = false;
        let Some((mut s, _)) = open(&target, &mut buf, stall.is_some()).await else {
            soak.failed.fetch_add(1, Ordering::Relaxed);
            continue;
        };
        soak.steady_up.fetch_add(1, Ordering::Relaxed);
        loop {
            if let Some(until) = stall.as_mut().and_then(|st| st.stops(Instant::now())) {
                tokio::time::sleep_until(until.min(end)).await;
            }
            match tokio::time::timeout_at(end, s.read(&mut buf)).await {
                Ok(Ok(n)) if n > 0 => {
                    soak.bytes.fetch_add(n as u64, Ordering::Relaxed);
                    mine.fetch_add(n as u64, Ordering::Relaxed);
                }
                _ => break,
            }
        }
        soak.steady_up.fetch_sub(1, Ordering::Relaxed);
    }
}

/// A churning listener: connects, stays a pseudo-random 2–30 s, leaves, comes back.
async fn churner(target: Arc<Target>, soak: Arc<Soak>, seed: u64, abrupt: u8, end: Instant) {
    let mut buf = vec![0u8; 16 * 1024];
    let mut x = seed | 1;
    while Instant::now() < end {
        // xorshift64: enough spread for connection lifetimes, no dependency.
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        let stay = Duration::from_millis(2000 + x % 28_000);
        match open(&target, &mut buf, false).await {
            Some((mut s, _)) => {
                let leave = (Instant::now() + stay).min(end);
                while let Ok(Ok(n)) = tokio::time::timeout_at(leave, s.read(&mut buf)).await {
                    if n == 0 {
                        break;
                    }
                    soak.bytes.fetch_add(n as u64, Ordering::Relaxed);
                }
                // Unrelated bits to the ones that picked the stay.
                if (x >> 40) % 100 < u64::from(abrupt) {
                    s.close_with_reset();
                }
                soak.churn_cycles.fetch_add(1, Ordering::Relaxed);
            }
            None => {
                soak.failed.fetch_add(1, Ordering::Relaxed);
            }
        }
        tokio::time::sleep(Duration::from_millis(500)).await;
    }
}

/// When the report after the one due at `due` is due: every `every`, the last one exactly at
/// `end`. `None` after that.
fn next_report(due: Instant, every: Duration, end: Instant) -> Option<Instant> {
    (due < end).then(|| (due + every).min(end))
}

/// Average rate in kbit/s.
fn kbps(bytes: u64, secs: f64) -> f64 {
    if secs > 0.0 {
        bytes as f64 * 8.0 / 1000.0 / secs
    } else {
        0.0
    }
}

/// How many steady listeners got less than 90% of `expected` kbit/s, and the lowest rate.
fn steady_summary(rates: &[f64], expected: u64) -> (usize, f64) {
    let threshold = expected as f64 * 0.9;
    let slow = rates.iter().filter(|&&r| r < threshold).count();
    let min = rates.iter().copied().reduce(f64::min).unwrap_or(0.0);
    (slow, min)
}

async fn run_soak(args: &Args, target: Arc<Target>, secs: u64) {
    let start = Instant::now();
    let end = start + Duration::from_secs(secs);
    // Listeners outlive the last report, so it does not count them while they leave.
    let leave = end + Duration::from_secs(1);
    eprintln!(
        "soak: url={} secs={secs} listeners={} churn={} abrupt={}% kbps={} icy={} report={}s ramp={}/s stall={}",
        args.url,
        args.listeners,
        args.churn,
        args.abrupt,
        args.kbps,
        args.icy,
        args.report,
        args.ramp,
        args.stall
    );
    let soak = Arc::new(Soak::default());
    let gap = Duration::from_secs_f64(1.0 / f64::from(args.ramp.max(1)));
    let mut tick = tokio::time::interval(gap);
    let mut tasks = Vec::new();
    let mut counters = Vec::with_capacity(args.listeners);
    let mut stalling = 0;
    for i in 0..args.listeners {
        tick.tick().await;
        let stall = is_stalling(i, args.stall, args.listeners).then(|| {
            stalling += 1;
            Stall::new(start, stalling - 1, args.stall)
        });
        let mine = Arc::new(AtomicU64::new(0));
        counters.push(Arc::clone(&mine));
        tasks.push(tokio::spawn(steady(
            Arc::clone(&target),
            Arc::clone(&soak),
            mine,
            leave,
            stall,
        )));
    }
    for i in 0..args.churn {
        tick.tick().await;
        let seed =
            start.elapsed().as_nanos() as u64 ^ (i as u64).wrapping_mul(0x9E37_79B9_7F4A_7C15);
        tasks.push(tokio::spawn(churner(
            Arc::clone(&target),
            Arc::clone(&soak),
            seed,
            args.abrupt,
            leave,
        )));
    }
    println!("elapsed_s,steady_up,reconnects,churn_cycles,failed,mbps,slow_steady,min_steady_kbps");
    let every = Duration::from_secs(args.report.max(1));
    let mut due = start;
    let mut last = start;
    while let Some(next) = next_report(due, every, end) {
        due = next;
        tokio::time::sleep_until(due).await;
        let now = Instant::now();
        // The real interval: the last one may be short, and a long ramp delays the first.
        let secs = (now - last).as_secs_f64();
        last = now;
        let rates: Vec<f64> = counters
            .iter()
            .map(|c| kbps(c.swap(0, Ordering::Relaxed), secs))
            .collect();
        let (slow, min) = steady_summary(&rates, args.kbps);
        let bytes = soak.bytes.swap(0, Ordering::Relaxed);
        println!(
            "{},{},{},{},{},{:.2},{},{:.1}",
            start.elapsed().as_secs(),
            soak.steady_up.load(Ordering::Relaxed),
            soak.reconnects.swap(0, Ordering::Relaxed),
            soak.churn_cycles.swap(0, Ordering::Relaxed),
            soak.failed.swap(0, Ordering::Relaxed),
            kbps(bytes, secs) / 1000.0,
            slow,
            min
        );
    }
    for t in tasks {
        let _ = t.await;
    }
}

#[tokio::main]
async fn main() -> Result<()> {
    let args = Args::parse();
    let targets = (0..args.mounts.max(1))
        .map(|i| {
            let mut target =
                parse_url(&args.url.replace("{}", &i.to_string()), args.ca.as_deref())?;
            target.icy = args.icy;
            target.many = args.many_clients;
            Ok(Arc::new(target))
        })
        .collect::<Result<Vec<_>>>()?;
    if let Some(secs) = args.soak {
        run_soak(&args, Arc::clone(&targets[0]), secs).await;
        return Ok(());
    }
    let totals = Arc::new(Totals::default());
    let stalled = Arc::new(Totals::default());

    let ramp = Duration::from_secs_f64(args.listeners as f64 / f64::from(args.ramp.max(1)));
    let start = Instant::now();
    let window_start = start + ramp + Duration::from_secs(args.warmup);
    let window_end = window_start + Duration::from_secs(args.window);
    println!(
        "ramp={:.1}s warmup={}s window={}s listeners={}",
        ramp.as_secs_f64(),
        args.warmup,
        args.window,
        args.listeners
    );

    let mut tasks = Vec::with_capacity(args.listeners);
    let gap = Duration::from_secs_f64(1.0 / f64::from(args.ramp.max(1)));
    let mut tick = tokio::time::interval(gap);
    let mut stalling = Vec::new();
    for i in 0..args.listeners {
        tick.tick().await;
        let stall = is_stalling(i, args.stall, args.listeners)
            .then(|| Stall::new(start, stalling.len(), args.stall));
        let task = tokio::spawn(listener(
            Arc::clone(&targets[i % targets.len()]),
            Arc::clone(if stall.is_some() { &stalled } else { &totals }),
            window_start,
            window_end,
            args.burst_bytes,
            stall,
        ));
        if stall.is_some() {
            stalling.push(task);
        } else {
            tasks.push(task);
        }
    }
    let mut rates: Vec<u64> = Vec::with_capacity(tasks.len());
    let (mut first, mut burst, mut gaps) = (Vec::new(), Vec::new(), Vec::new());
    for t in tasks {
        if let Ok(Some(felt)) = t.await {
            rates.push(felt.bytes * 8 / args.window.max(1) / 1000); // kbit/s
            first.extend(felt.first_audio);
            burst.extend(felt.burst);
            gaps.push(felt.gap);
        }
    }
    rates.sort_unstable();
    let threshold = args.kbps * 9 / 10;
    let slow = rates.iter().filter(|&&r| r < threshold).count();
    let pct = |p: usize| percentile(&rates, p).unwrap_or(0);

    let t = &totals;
    println!("connected={}", t.connected.load(Ordering::Relaxed));
    println!(
        "failed_connect={}",
        t.failed_connect.load(Ordering::Relaxed)
    );
    println!("bad_status={}", t.bad_status.load(Ordering::Relaxed));
    println!("closed_early={}", t.closed_early.load(Ordering::Relaxed));
    println!("measured={}", rates.len());
    println!("slow_below_90pct={slow}");
    println!(
        "kbps_min={} kbps_p1={} kbps_median={} kbps_max={}",
        pct(0),
        pct(1),
        pct(50),
        pct(100)
    );
    print_times("first_audio", first);
    print_times("burst", burst);
    print_times("longest_gap", gaps);
    println!(
        "total_mbps={:.1}",
        t.bytes_in_window.load(Ordering::Relaxed) as f64 * 8.0 / args.window.max(1) as f64 / 1e6
    );
    if args.stall > 0 {
        let mut rates = Vec::new();
        for t in stalling {
            if let Ok(Some(felt)) = t.await {
                rates.push(felt.bytes * 8 / args.window.max(1) / 1000);
            }
        }
        rates.sort_unstable();
        println!(
            "stalling_connected={} stalling_closed_early={} stalling_kbps_min={} stalling_kbps_median={}",
            stalled.connected.load(Ordering::Relaxed),
            stalled.closed_early.load(Ordering::Relaxed),
            percentile(&rates, 0).unwrap_or(0),
            percentile(&rates, 50).unwrap_or(0),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    #[test]
    fn reports_end_exactly_at_the_end() {
        let start = Instant::now();
        let end = start + Duration::from_secs(150);
        let mut due = start;
        let mut at = Vec::new();
        while let Some(next) = next_report(due, Duration::from_secs(60), end) {
            due = next;
            at.push((due - start).as_secs());
        }
        assert_eq!(at, [60, 120, 150]);
        assert_eq!(next_report(end, Duration::from_secs(60), end), None);
    }

    #[test]
    fn rates_use_the_real_interval() {
        assert_eq!(kbps(16_000, 1.0), 128.0);
        assert_eq!(kbps(16_000, 2.0), 64.0);
        assert_eq!(kbps(16_000, 0.0), 0.0);
    }

    #[test]
    fn summary_counts_slow_listeners_and_the_lowest_rate() {
        assert_eq!(steady_summary(&[128.0, 115.3, 100.0], 128), (1, 100.0));
        assert_eq!(steady_summary(&[], 128), (0, 0.0));
    }

    #[test]
    fn the_meter_sees_first_audio_burst_and_gaps() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut m = Meter::new(t, t + ms(1000), 300);
        m.read(0, t + ms(10));
        m.read(200, t + ms(50));
        m.read(200, t + ms(80));
        // Before the window: no gap, no bytes.
        m.read(100, t + ms(900));
        m.read(100, t + ms(1100)); // 100 ms after the window began
        m.read(100, t + ms(1400));
        m.read(100, t + ms(1450));
        let f = m.end(t + ms(2000));
        assert_eq!(f.first_audio, Some(ms(50)));
        assert_eq!(f.burst, Some(ms(80)));
        assert_eq!(f.bytes, 300);
        assert_eq!(f.gap, ms(550), "silence up to the end counts");
        // Nothing at all: the whole window is a gap.
        let f = Meter::new(t, t + ms(1000), 0).end(t + ms(3000));
        assert_eq!((f.gap, f.first_audio, f.burst), (ms(2000), None, None));
    }

    #[test]
    fn stalling_listeners_are_spread_evenly() {
        let picked = |stall, n| (0..n).filter(|&i| is_stalling(i, stall, n)).count();
        for (stall, n) in [(0, 10), (1, 10), (3, 10), (10, 10), (500, 5000), (7, 5000)] {
            assert_eq!(picked(stall, n), stall, "{stall} of {n}");
        }
        assert_eq!(picked(20, 10), 10);
        assert!((0..5000).all(|i| is_stalling(i, 500, 5000) == (i % 10 == 9)));
    }

    #[test]
    fn a_stalling_listener_stops_and_goes() {
        let t = Instant::now();
        let ms = Duration::from_millis;
        let mut s = Stall::new(t, 1, 8); // stops at 1 s, 9 s, 17 s, for 6 s
        assert_eq!(s.stops(t), None);
        assert_eq!(s.stops(t + ms(1000)), Some(t + ms(7000)));
        assert_eq!(s.stops(t + ms(6999)), Some(t + ms(7000)));
        assert_eq!(s.stops(t + ms(7000)), None);
        assert_eq!(s.stops(t + ms(8999)), None);
        assert_eq!(s.stops(t + ms(18_000)), Some(t + ms(23_000)));
    }

    #[test]
    fn percentiles() {
        let v: Vec<u32> = (1..=100).collect();
        assert_eq!(percentile(&v, 0), Some(1));
        assert_eq!(percentile(&v, 50), Some(50));
        assert_eq!(percentile(&v, 100), Some(100));
        assert_eq!(percentile::<u32>(&[], 50), None);
    }

    /// A stalling soak listener stays connected, and leaves the server's socket full meanwhile.
    #[tokio::test]
    async fn a_soak_listener_can_stall() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        let blocked = Arc::new(AtomicU64::new(0));
        let seen = Arc::clone(&blocked);
        tokio::spawn(async move {
            let (mut s, _) = server.accept().await.unwrap();
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
            let wait = Duration::from_millis(500);
            loop {
                match tokio::time::timeout(wait, s.write_all(&[0; 65_536])).await {
                    Ok(Ok(())) => {}
                    Ok(Err(_)) => break,
                    Err(_) => {
                        seen.fetch_add(1, Ordering::Relaxed);
                    }
                }
            }
        });
        let target = Arc::new(parse_url(&format!("http://{addr}/live"), None).unwrap());
        let soak = Arc::new(Soak::default());
        let now = Instant::now();
        // Stops half a second in, until the end.
        let stall = Stall {
            next: now + Duration::from_millis(500),
        };
        let end = now + Duration::from_secs(2);
        let mine = Arc::new(AtomicU64::new(0));
        steady(
            target,
            Arc::clone(&soak),
            Arc::clone(&mine),
            end,
            Some(stall),
        )
        .await;
        assert!(mine.load(Ordering::Relaxed) > 0);
        assert!(blocked.load(Ordering::Relaxed) > 0, "never stopped reading");
        assert_eq!(soak.reconnects.load(Ordering::Relaxed), 0);
        assert_eq!(soak.failed.load(Ordering::Relaxed), 0);
    }

    /// The last line of a soak used to be read while the listeners were leaving.
    #[tokio::test]
    async fn listeners_are_still_up_at_the_last_report() {
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut s, _)) = server.accept().await {
                tokio::spawn(async move {
                    let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n").await;
                    while s.write_all(&[0; 1600]).await.is_ok() {
                        tokio::time::sleep(Duration::from_millis(100)).await;
                    }
                });
            }
        });
        let target = Arc::new(parse_url(&format!("http://{addr}/live"), None).unwrap());
        let soak = Arc::new(Soak::default());
        let end = Instant::now() + Duration::from_millis(500);
        let leave = end + Duration::from_secs(1);
        let mine = Arc::new(AtomicU64::new(0));
        let task = tokio::spawn(steady(
            target,
            Arc::clone(&soak),
            Arc::clone(&mine),
            leave,
            None,
        ));
        tokio::time::sleep_until(end).await;
        assert_eq!(soak.steady_up.load(Ordering::Relaxed), 1);
        assert!(mine.load(Ordering::Relaxed) > 0);
        task.await.unwrap();
        assert_eq!(soak.steady_up.load(Ordering::Relaxed), 0);
        assert_eq!(soak.reconnects.load(Ordering::Relaxed), 0);
    }

    #[tokio::test]
    async fn a_soak_listener_speaks_tls() {
        let made = rcgen::generate_simple_self_signed(vec!["127.0.0.1".to_owned()]).unwrap();
        let ca = std::env::temp_dir().join(format!("cmx-loadgen-{}.pem", std::process::id()));
        std::fs::write(&ca, made.cert.pem()).unwrap();
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let key = rustls::pki_types::PrivatePkcs8KeyDer::from(made.signing_key.serialize_der());
        let config = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![made.cert.der().clone()], key.into())
            .unwrap();
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(config));
        let server = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = server.local_addr().unwrap();
        tokio::spawn(async move {
            let (s, _) = server.accept().await.unwrap();
            let mut s = acceptor.accept(s).await.unwrap();
            let _ = s.read(&mut [0; 1024]).await;
            let _ = s.write_all(b"HTTP/1.1 200 OK\r\n\r\n12345").await;
            let _ = s.flush().await;
            tokio::time::sleep(Duration::from_secs(5)).await;
        });
        let url = format!("https://{addr}/live");
        assert!(parse_url(&url, None).is_err(), "nothing to trust");
        let target = parse_url(&url, Some(&ca)).unwrap();
        std::fs::remove_file(&ca).unwrap();
        let mut buf = [0; 1024];
        let (mut s, mut got) = open(&target, &mut buf, false).await.unwrap();
        while got < 5 {
            got += s.read(&mut buf).await.unwrap() as u64;
        }
        assert_eq!(got, 5);
    }
}
