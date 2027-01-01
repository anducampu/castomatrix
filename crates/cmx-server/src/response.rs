//! Small, complete responses for errors and stubs.

use cmx_icy::request::Version;

/// `Server` header value (Icecast sends its own name and version; observed, 2.4.4).
pub(crate) const SERVER: &str = concat!("Castomatrix/", env!("CARGO_PKG_VERSION"));

const DAYS: [&str; 7] = ["Thu", "Fri", "Sat", "Sun", "Mon", "Tue", "Wed"];
const MONTHS: [&str; 12] = [
    "Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec",
];

/// A UTC time split up: weekday (0 = Thursday), year, month 1–12, day, hour, minute, second.
struct Utc {
    weekday: usize,
    year: u64,
    month: u64,
    day: u64,
    hour: u64,
    minute: u64,
    second: u64,
}

impl Utc {
    fn of(t: std::time::SystemTime) -> Self {
        let secs = t
            .duration_since(std::time::UNIX_EPOCH)
            .map_or(0, |d| d.as_secs());
        let days = secs / 86_400;
        let rem = secs % 86_400;
        let (year, month, day) = civil_from_days(days);
        Self {
            weekday: (days % 7) as usize,
            year,
            month,
            day,
            hour: rem / 3600,
            minute: rem / 60 % 60,
            second: rem % 60,
        }
    }

    /// `Sun, 06 Nov 1994 08:49:37` (the shared start of IMF-fixdate and RFC 2822).
    fn day_and_time(&self) -> String {
        format!(
            "{}, {:02} {} {} {:02}:{:02}:{:02}",
            DAYS[self.weekday],
            self.day,
            MONTHS[(self.month - 1) as usize],
            self.year,
            self.hour,
            self.minute,
            self.second
        )
    }
}

/// An IMF-fixdate (`Sun, 06 Nov 1994 08:49:37 GMT`, RFC 9110 §5.6.7) for the `Date` header.
pub(crate) fn http_date(t: std::time::SystemTime) -> String {
    format!("{} GMT", Utc::of(t).day_and_time())
}

/// An RFC 2822 date in UTC (`Sun, 06 Nov 1994 08:49:37 +0000`), the form of status JSON's
/// `server_start` and `stream_start` (observed, Icecast 2.4.4, which uses local time).
pub(crate) fn rfc2822_date(t: std::time::SystemTime) -> String {
    format!("{} +0000", Utc::of(t).day_and_time())
}

/// An ISO 8601 date in UTC with the offset written as in status JSON's `*_iso8601` keys
/// (`1994-11-06T08:49:37+0000`; observed, Icecast 2.4.4).
pub(crate) fn iso8601_date(t: std::time::SystemTime) -> String {
    let u = Utc::of(t);
    format!(
        "{}-{:02}-{:02}T{:02}:{:02}:{:02}+0000",
        u.year, u.month, u.day, u.hour, u.minute, u.second
    )
}

/// An RFC 3339 date in UTC (`1994-11-06T08:49:37Z`), the form of metadata format v1 `at`.
pub(crate) fn rfc3339_date(t: std::time::SystemTime) -> String {
    let u = Utc::of(t);
    format!(
        "{}-{:02}-{:02}T{:02}:{:02}:{:02}Z",
        u.year, u.month, u.day, u.hour, u.minute, u.second
    )
}

/// Days since 1970-01-01 to a proleptic Gregorian (year, month 1–12, day 1–31), using the
/// public-domain "days from civil" inverse by Howard Hinnant.
fn civil_from_days(days: u64) -> (u64, u64, u64) {
    let z = days + 719_468;
    let era = z / 146_097;
    let doe = z % 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    let year = yoe + era * 400 + u64::from(month <= 2);
    (year, month, day)
}

/// The `200` head for a listener (spec "Delivery outputs"). The header set and order follow
/// observed Icecast 2.4.4 (`tests/fixtures/observed/icecast-2.4.4/get-live.mp3-icy0.headers`),
/// including `icy-*` with no space after the colon; the status line follows the request's
/// version instead of Icecast's fixed `HTTP/1.0`. Values were validated at config load
/// (no control characters), so they can't inject headers.
pub(crate) fn listener_head(
    version: Version,
    content_type: &str,
    icy: &IcyHeaders<'_>,
    date: &str,
    extra: &[(&str, &str)],
) -> String {
    let mut h = format!(
        "{} 200 OK\r\nServer: {SERVER}\r\nConnection: close\r\nDate: {date}\r\n\
         Content-Type: {content_type}\r\nCache-Control: no-cache, no-store\r\n\
         Expires: Mon, 26 Jul 1997 05:00:00 GMT\r\nPragma: no-cache\r\n\
         X-Content-Type-Options: nosniff\r\n",
        version.as_str()
    );
    let mut icy_line = |name: &str, value: &str| {
        h.push_str(name);
        h.push(':');
        h.push_str(value);
        h.push_str("\r\n");
    };
    if let Some(v) = icy.description {
        icy_line("icy-description", v);
    }
    if let Some(v) = icy.genre {
        icy_line("icy-genre", v);
    }
    if let Some(v) = icy.name {
        icy_line("icy-name", v);
    }
    icy_line("icy-pub", if icy.public { "1" } else { "0" });
    if let Some(v) = icy.url {
        icy_line("icy-url", v);
    }
    if let Some(br) = icy.bitrate {
        icy_line("icy-br", &br.to_string());
    }
    icy_line("icy-metadata", "1");
    if let Some(n) = icy.metaint {
        icy_line("icy-metaint", &n.to_string());
    }
    for (name, value) in extra {
        h.push_str(name);
        h.push_str(": ");
        h.push_str(value);
        h.push_str("\r\n");
    }
    h.push_str("\r\n");
    h
}

/// The `icy-*` values for one listener response.
pub(crate) struct IcyHeaders<'a> {
    pub(crate) name: Option<&'a str>,
    pub(crate) genre: Option<&'a str>,
    pub(crate) description: Option<&'a str>,
    pub(crate) url: Option<&'a str>,
    pub(crate) public: bool,
    pub(crate) bitrate: Option<u32>,
    /// Set when the listener asked for `Icy-MetaData: 1` and the codec allows it.
    pub(crate) metaint: Option<usize>,
}

/// A complete response with `content_type` that closes the connection.
pub(crate) fn with_type(
    version: Version,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
) -> Vec<u8> {
    let mut out = head(
        version,
        status,
        reason,
        content_type,
        extra_headers,
        body.len(),
    );
    out.push_str(body);
    out.into_bytes()
}

/// `200` with a body that is no text.
pub(crate) fn with_bytes(version: Version, content_type: &str, body: &[u8]) -> Vec<u8> {
    let mut out = head(version, 200, "OK", content_type, &[], body.len()).into_bytes();
    out.extend_from_slice(body);
    out
}

fn head(
    version: Version,
    status: u16,
    reason: &str,
    content_type: &str,
    extra_headers: &[(&str, &str)],
    length: usize,
) -> String {
    let mut out = format!(
        "{} {status} {reason}\r\nServer: {SERVER}\r\nContent-Type: {content_type}\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\
         X-Content-Type-Options: nosniff\r\n",
        version.as_str(),
        length
    );
    for (name, value) in extra_headers {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    out
}

/// `204`, which has no body.
pub(crate) fn no_content(version: Version, extra_headers: &[(&str, &str)]) -> Vec<u8> {
    let mut out = format!(
        "{} 204 No Content\r\nServer: {SERVER}\r\nConnection: close\r\n",
        version.as_str()
    );
    for (name, value) in extra_headers {
        out.push_str(&format!("{name}: {value}\r\n"));
    }
    out.push_str("\r\n");
    out.into_bytes()
}

/// `answer` as `HEAD` gets it: the headers, `Content-Length` too, without the body.
pub(crate) fn head_of(mut answer: Vec<u8>) -> Vec<u8> {
    if let Some(end) = answer.windows(4).position(|w| w == b"\r\n\r\n") {
        answer.truncate(end + 4);
    }
    answer
}

/// A plain-text response that closes the connection. `head_only` leaves the body out (for
/// `HEAD`) while keeping `Content-Length`.
pub(crate) fn simple(
    version: Version,
    status: u16,
    reason: &str,
    extra_headers: &[(&str, &str)],
    body: &str,
    head_only: bool,
) -> Vec<u8> {
    let mut out = format!(
        "{} {status} {reason}\r\nServer: {SERVER}\r\nContent-Type: text/plain; charset=utf-8\r\n\
         Content-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\
         X-Content-Type-Options: nosniff\r\n",
        version.as_str(),
        body.len()
    );
    for (name, value) in extra_headers {
        out.push_str(name);
        out.push_str(": ");
        out.push_str(value);
        out.push_str("\r\n");
    }
    out.push_str("\r\n");
    if !head_only {
        out.push_str(body);
    }
    out.into_bytes()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn http_dates() {
        use std::time::{Duration, UNIX_EPOCH};
        let at = |s: u64| http_date(UNIX_EPOCH + Duration::from_secs(s));
        assert_eq!(at(0), "Thu, 01 Jan 1970 00:00:00 GMT");
        assert_eq!(at(784_111_777), "Sun, 06 Nov 1994 08:49:37 GMT"); // RFC 9110 example
        assert_eq!(at(1_000_000_000), "Sun, 09 Sep 2001 01:46:40 GMT");
        let t = UNIX_EPOCH + Duration::from_secs(784_111_777);
        assert_eq!(rfc2822_date(t), "Sun, 06 Nov 1994 08:49:37 +0000");
        assert_eq!(iso8601_date(t), "1994-11-06T08:49:37+0000");
        assert_eq!(rfc3339_date(t), "1994-11-06T08:49:37Z");
        assert_eq!(at(1_709_208_000), "Thu, 29 Feb 2024 12:00:00 GMT"); // leap day
        assert_eq!(at(1_794_960_000), "Wed, 18 Nov 2026 00:00:00 GMT");
    }

    #[test]
    fn listener_head_matches_observed_icecast_layout() {
        let icy = IcyHeaders {
            name: Some("Obs MP3"),
            genre: Some("Test"),
            description: Some("observe"),
            url: Some("http://example.invalid"),
            public: false,
            bitrate: None,
            metaint: None,
        };
        let h = listener_head(
            Version::Http10,
            "audio/mpeg",
            &icy,
            "Wed, 18 Nov 2026 01:22:27 GMT",
            &[],
        );
        let expected_tail = "Content-Type: audio/mpeg\r\nCache-Control: no-cache, no-store\r\n\
            Expires: Mon, 26 Jul 1997 05:00:00 GMT\r\nPragma: no-cache\r\n\
            X-Content-Type-Options: nosniff\r\nicy-description:observe\r\nicy-genre:Test\r\nicy-name:Obs MP3\r\nicy-pub:0\r\n\
            icy-url:http://example.invalid\r\nicy-metadata:1\r\n\r\n";
        assert!(h.starts_with("HTTP/1.0 200 OK\r\n"), "{h}");
        assert!(h.contains("\r\nConnection: close\r\nDate: Wed, 18 Nov 2026 01:22:27 GMT\r\n"));
        assert!(h.ends_with(expected_tail), "{h}");
        let minimal = listener_head(
            Version::Http11,
            "audio/mpeg",
            &IcyHeaders {
                name: Some("S"),
                genre: None,
                description: None,
                url: None,
                public: true,
                bitrate: Some(128),
                metaint: Some(16000),
            },
            "d",
            &[("Castomatrix-Session", "abc")],
        );
        assert!(minimal.starts_with("HTTP/1.1 200 OK\r\n"));
        assert!(
            minimal
                .ends_with("Pragma: no-cache\r\nX-Content-Type-Options: nosniff\r\nicy-name:S\r\nicy-pub:1\r\nicy-br:128\r\nicy-metadata:1\r\nicy-metaint:16000\r\nCastomatrix-Session: abc\r\n\r\n")
        );
    }

    #[test]
    fn simple_response_shape() {
        let r = String::from_utf8(simple(
            Version::Http10,
            405,
            "Method Not Allowed",
            &[("Allow", "GET, HEAD")],
            "no\n",
            false,
        ))
        .unwrap();
        assert!(r.starts_with("HTTP/1.0 405 Method Not Allowed\r\n"), "{r}");
        assert!(r.contains("\r\nContent-Length: 3\r\n"));
        assert!(r.contains("\r\nAllow: GET, HEAD\r\n"));
        assert!(r.ends_with("\r\n\r\nno\n"));
        let head =
            String::from_utf8(simple(Version::Http11, 404, "Not Found", &[], "x", true)).unwrap();
        assert!(head.ends_with(
            "Content-Length: 1\r\nCache-Control: no-store\r\nConnection: close\r\nX-Content-Type-Options: nosniff\r\n\r\n"
        ));
    }
}
