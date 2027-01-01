//! Asking a backend that was written for Icecast's URL authentication.
//!
//! Observed over the network with Icecast 2.4.4 and 2.5.0 (`tests/fixtures/observed/*/url-auth.txt`):
//! a form for `listener_add`, whose answer counts by one header whatever its status is, and one for
//! `listener_remove` when the listener has gone. The fields and their order are 2.4.4's.
//!
//! Such backends count listeners, so each one they let in is told to them again when it goes, once: in
//! [`Removal`]'s `Drop`, so that no way out can forget it.

use std::fmt::Write as _;
use std::sync::atomic::{AtomicU32, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, PoisonError};
use std::time::Duration;

use cmx_core::config::CallbackConfig;
use cmx_icy::response::ResponseHead;
use tokio::sync::{Notify, Semaphore, mpsc};
use tokio::time::{Instant, sleep, timeout};

use super::{Allowed, Credential, LOG_EVERY, Question, Trouble, Turns};
use crate::conn::Peer;
use crate::http_client::{Authorities, Client, Failure};

/// Messages that wait, for one mount. More are dropped.
const QUEUE: usize = 10_000;
/// Messages sent at once.
const SENDING: usize = 8;
/// The waits before each attempt.
const ATTEMPTS: [Duration; 3] = [
    Duration::ZERO,
    Duration::from_secs(1),
    Duration::from_secs(5),
];
/// How much longer an answer is waited for after the listener was told to try again: a late "yes" has been
/// counted there, and needs its remove.
const LATE: Duration = Duration::from_secs(5);

/// A number for each question, which the admin endpoints show too: small, since backends keep it in
/// columns for small numbers.
fn next_client() -> u32 {
    static NEXT: AtomicU32 = AtomicU32::new(1);
    NEXT.fetch_add(1, Ordering::Relaxed)
}

/// Everything but letters and digits is escaped, in lower case (observed).
fn escape(out: &mut String, name: &str, value: &str) {
    if !out.is_empty() {
        out.push('&');
    }
    out.push_str(name);
    out.push('=');
    for b in value.bytes() {
        if b.is_ascii_alphanumeric() {
            out.push(char::from(b));
        } else {
            let _ = write!(out, "%{b:02x}");
        }
    }
}

/// What is the same in both messages about a listener. Never printed: it has the login.
struct Form {
    /// Before and after the place of `duration`.
    parts: [Box<str>; 2],
    /// A whole header.
    authorization: Box<str>,
}

impl Form {
    fn new(q: &Question, mount: &str, peer: Peer, client: u32) -> Self {
        let (user, password) = match &q.credential {
            Some(Credential::Basic { user, password }) => (user.as_str(), password.as_str()),
            _ => ("", ""),
        };
        let mut target = mount.to_owned();
        if let Some(query) = &q.query {
            target += "?";
            target += query;
        }
        let mut first = String::new();
        for (name, value) in [
            ("server", q.host.as_str()),
            ("port", &q.port.to_string()),
            ("client", &client.to_string()),
            ("mount", &target),
            ("user", user),
            ("pass", password),
        ] {
            escape(&mut first, name, value);
        }
        let mut last = String::new();
        let ip = peer.address().map(|a| a.to_string());
        escape(&mut last, "ip", ip.as_deref().unwrap_or_default());
        escape(
            &mut last,
            "agent",
            q.user_agent.as_deref().unwrap_or_default(),
        );
        // Also without a login: then it is an empty one (observed).
        let login = cmx_icy::auth::basic(user, password);
        Self {
            parts: [first.into(), last.into()],
            authorization: format!("Authorization: {login}\r\n").into(),
        }
    }

    fn headers(&self) -> String {
        let form = "Content-Type: application/x-www-form-urlencoded\r\n";
        format!("{}{form}", self.authorization)
    }

    fn add(&self) -> String {
        let [first, last] = &self.parts;
        format!("action=listener_add&{first}&{last}")
    }

    fn remove(&self, seconds: u64) -> String {
        let [first, last] = &self.parts;
        format!("action=listener_remove&{first}&duration={seconds}&{last}")
    }
}

/// Messages on their way, of all mounts, also those that a reload has removed.
#[derive(Default)]
pub(super) struct Pending {
    count: AtomicUsize,
    none: Notify,
}

impl Pending {
    fn done(&self) {
        if self.count.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.none.notify_waiters();
        }
    }

    /// Waits until there are none.
    pub(super) async fn settled(&self) {
        loop {
            let none = self.none.notified();
            if self.count.load(Ordering::Acquire) == 0 {
                return;
            }
            none.await;
        }
    }
}

/// What became of the messages about listeners who left, for `/metrics`.
#[derive(Default)]
pub(crate) struct Removed {
    pub(crate) sent: AtomicU64,
    /// Not taken by the backend, or too many were waiting.
    pub(crate) lost: AtomicU64,
}

/// Tells a backend who left.
struct Removes {
    mount: Box<str>,
    client: Client,
    limit: Duration,
    pending: Arc<Pending>,
    removed: Arc<Removed>,
    logged: Mutex<Option<Instant>>,
}

impl Removes {
    async fn tell(&self, form: &Form, seconds: u64) {
        let (headers, body) = (form.headers(), form.remove(seconds));
        let mut error = String::new();
        for wait in ATTEMPTS {
            sleep(wait).await;
            let answer = self.client.post_alone(&headers, body.as_bytes());
            error = match timeout(self.limit, answer).await {
                Ok(Ok(head)) if head.status < 500 => {
                    self.removed.sent.fetch_add(1, Ordering::Relaxed);
                    return;
                }
                Ok(Ok(head)) => format!("status {}", head.status),
                Ok(Err(e)) => e.to_string(),
                Err(_) => Failure::Timeout.to_string(),
            };
        }
        self.lost(&error);
    }

    fn lost(&self, error: &str) {
        let lost = self.removed.lost.fetch_add(1, Ordering::Relaxed) + 1;
        let now = Instant::now();
        let mut logged = self.logged.lock().unwrap_or_else(PoisonError::into_inner);
        if logged.is_none_or(|t| now - t >= LOG_EVERY) {
            *logged = Some(now);
            tracing::warn!(
                mount = %self.mount, error, lost,
                "the callback could not be told that a listener left; its count may be too high"
            );
        }
    }
}

/// The queue to a [`Removes`], which works until the last of these is gone.
#[derive(Clone)]
struct Queue {
    removes: Arc<Removes>,
    sender: mpsc::Sender<(Form, u64)>,
}

impl Queue {
    fn new(removes: Removes) -> Self {
        let (sender, mut gone) = mpsc::channel::<(Form, u64)>(QUEUE);
        let removes = Arc::new(removes);
        let worker = Arc::clone(&removes);
        tokio::spawn(async move {
            let places = Arc::new(Semaphore::new(SENDING));
            while let Some((form, seconds)) = gone.recv().await {
                let place = Arc::clone(&places).acquire_owned().await;
                let removes = Arc::clone(&worker);
                tokio::spawn(async move {
                    removes.tell(&form, seconds).await;
                    removes.pending.done();
                    drop(place);
                });
            }
        });
        Self { removes, sender }
    }

    fn push(&self, form: Form, seconds: u64) {
        self.removes.pending.count.fetch_add(1, Ordering::AcqRel);
        if self.sender.try_send((form, seconds)).is_err() {
            self.removes.pending.done();
            self.removes.lost("too many are waiting");
        }
    }
}

/// A listener whom the backend let in. Dropped, it tells the backend that they left.
pub(super) struct Removal {
    /// What the backend calls them.
    pub(super) client: u32,
    since: Instant,
    /// With `remove_url`.
    message: Option<(Queue, Form)>,
}

impl std::fmt::Debug for Removal {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Removal({})", self.client)
    }
}

impl PartialEq for Removal {
    fn eq(&self, other: &Self) -> bool {
        self.client == other.client
    }
}

impl Eq for Removal {}

impl Drop for Removal {
    fn drop(&mut self) {
        if let Some((queue, form)) = self.message.take() {
            queue.push(form, self.since.elapsed().as_secs());
        }
    }
}

/// The header that lets somebody in, and the one with the time they may stay.
struct Headers {
    /// In lower case.
    allow: String,
    value: String,
    limit: String,
}

impl Headers {
    fn new(settings: &CallbackConfig) -> Self {
        let (allow, value) = settings.allow_header();
        Self {
            allow: allow.to_ascii_lowercase(),
            value: value.to_owned(),
            limit: settings.time_limit_header().to_ascii_lowercase(),
        }
    }

    /// `Ok(None)`: a no. Else the time they may stay, if it is limited.
    fn read(&self, head: &ResponseHead) -> Result<Option<Option<Duration>>, Trouble> {
        // Whatever the status is (observed: also with a 403).
        if head.header_str(&self.allow) != Some(&self.value) {
            return match head.status {
                502..=504 => Err(Trouble::Unavailable(head.status)),
                // Icecast takes these as a no. Nobody said that about this listener.
                300..=399 | 500.. => Err(Trouble::Answer(format!("status {}", head.status))),
                _ => Ok(None),
            };
        }
        let limit = match head.header_str(&self.limit).unwrap_or_default() {
            "" => None,
            text => match text.parse::<i64>() {
                // No limit (observed).
                Ok(..0) => None,
                // It ends at once (observed).
                Ok(0) => Some(Duration::from_secs(1)),
                Ok(n) => cmx_auth::listener::session_time(&n.into()),
                Err(_) => {
                    let why = format!("\"{}\" is no number of seconds", self.limit);
                    return Err(Trouble::Answer(why));
                }
            },
        };
        Ok(Some(limit))
    }
}

/// How one mount's backend is asked.
pub(super) struct Icecast {
    client: Arc<Client>,
    headers: Arc<Headers>,
    queue: Option<Queue>,
    pub(super) removed: Arc<Removed>,
}

impl Icecast {
    pub(super) fn new(
        mount: &str,
        settings: &CallbackConfig,
        authorities: &Arc<Authorities>,
        pending: &Arc<Pending>,
    ) -> Self {
        let client = |url: &_| Client::new(Clone::clone(url), Arc::clone(authorities));
        let removed = Arc::<Removed>::default();
        let removes = settings.remove_url.as_ref().map(|url| Removes {
            mount: mount.into(),
            client: client(url),
            limit: settings.timeout.as_std(),
            pending: Arc::clone(pending),
            removed: Arc::clone(&removed),
            logged: Mutex::default(),
        });
        Self {
            client: Arc::new(client(&settings.url)),
            headers: Arc::new(Headers::new(settings)),
            queue: removes.map(Queue::new),
            removed,
        }
    }

    /// Asks about a listener. `None`: a no. Gives the `turns` back unless the question is still on its way.
    pub(super) async fn ask(
        &self,
        q: &Question,
        mount: &str,
        peer: Peer,
        limit: Duration,
        turns: Turns,
    ) -> (Result<Option<Allowed>, Trouble>, Option<Turns>) {
        let number = next_client();
        let form = Form::new(q, mount, peer, number);
        let sub = match &q.credential {
            Some(Credential::Basic { user, .. }) => {
                super::usable_sub(user).then(|| user.as_str().into())
            }
            _ => None,
        };
        let (client, headers) = (Arc::clone(&self.client), Arc::clone(&self.headers));
        let queue = self.queue.clone();
        // On its own, so that it goes on if nobody waits any more.
        let answer = tokio::spawn(async move {
            let answer = async {
                let (lines, body) = (form.headers(), form.add());
                let head = client.post_alone(&lines, body.as_bytes());
                let head = match timeout(limit + LATE, head).await {
                    Ok(head) => head.map_err(Trouble::Failure)?,
                    Err(_) => return Err(Trouble::Failure(Failure::Timeout)),
                };
                Ok(headers.read(&head)?.map(|session_ttl| Allowed {
                    sub,
                    mounts: Vec::new(),
                    session_ttl,
                    max_streams: None,
                    tier: None,
                    removal: Some(Removal {
                        client: number,
                        since: Instant::now(),
                        message: queue.map(|q| (q, form)),
                    }),
                }))
            };
            (answer.await, turns)
        });
        match timeout(limit, answer).await {
            Ok(Ok((answer, turns))) => (answer, Some(turns)),
            Ok(Err(_)) => (Err(Trouble::Answer("asking failed".into())), None),
            Err(_) => (Err(Trouble::Failure(Failure::Timeout)), None),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cmx_core::config::Config;
    use cmx_icy::request::HeadLimits;
    use cmx_icy::response::parse_head;

    fn question(login: bool, query: Option<&str>) -> Question {
        Question {
            channel: super::super::Channel::Audio,
            credential: login.then(|| Credential::Basic {
                user: "ana".into(),
                password: "p&w=1".into(),
            }),
            query: query.map(Into::into),
            user_agent: Some("Obs/1".into()),
            session: None,
            host: "localhost".into(),
            port: 8015,
        }
    }

    /// The bytes that Icecast 2.4.4 sent for the same listeners.
    #[test]
    fn the_form_is_icecasts() {
        let observed =
            include_str!("../../../../tests/fixtures/observed/icecast-2.4.4/url-auth.txt");
        let peer = Peer::Tcp("127.0.0.1:4000".parse().unwrap());
        for (client, stayed, q) in [
            (3, 2, question(false, None)),
            (4, 2, question(true, None)),
            (5, 2, question(false, Some("token=a%26b&x=1"))),
        ] {
            let form = Form::new(&q, "/u.mp3", peer, client);
            for body in [form.add(), form.remove(stayed)] {
                let line = observed.lines().find(|l| l.ends_with(&format!("| {body}")));
                let line = line.unwrap_or_else(|| panic!("not observed: {body}"));
                assert!(line.contains(form.authorization.trim_end()), "{line}");
            }
        }
    }

    #[test]
    fn the_header_decides() {
        let settings = "[[listen]]\naddress = \"127.0.0.1:0\"\n[[mount]]\npath = \"/a\"\naccess = \"private\"\nauth = [\"callback\"]\n\
             [mount.callback]\nurl = \"http://127.0.0.1/\"\nformat = \"icecast\"\nallow_header = \"X-Ok: yes\"";
        let config = Config::parse(settings).unwrap();
        let headers = Headers::new(config.mounts[0].asks().unwrap());
        let read = |status: u16, lines: &str| {
            let text = format!("HTTP/1.1 {status} x\r\n{lines}\r\n");
            let head = parse_head(text.as_bytes(), &HeadLimits::default());
            headers.read(&head.unwrap().unwrap().0)
        };
        let limit = |text: &str| {
            let lines = format!("x-ok: yes\r\nIcecast-Auth-Timelimit: {text}\r\n");
            read(200, &lines).map(|l| l.expect("let in")).map_err(drop)
        };
        for status in [200, 403, 500] {
            assert!(matches!(read(status, "x-OK:  yes\r\n"), Ok(Some(None))));
        }
        for (status, lines) in [
            (200, ""),
            (200, "x-ok: yes1\r\n"),
            (200, "x-ok: YES\r\n"),
            (401, ""),
            (404, ""),
        ] {
            assert!(matches!(read(status, lines), Ok(None)), "{status} {lines}");
        }
        assert!(matches!(read(502, ""), Err(Trouble::Unavailable(502))));
        for status in [302, 500, 505] {
            assert!(
                matches!(read(status, ""), Err(Trouble::Answer(_))),
                "{status}"
            );
        }
        let seconds = |n| Ok(Some(Duration::from_secs(n)));
        assert_eq!((limit("3"), limit("0")), (seconds(3), seconds(1)));
        assert_eq!((limit(""), limit("-5")), (Ok(None), Ok(None)));
        assert_eq!(
            (limit("abc"), limit("99999999999999999999")),
            (Err(()), Err(()))
        );
    }
}
