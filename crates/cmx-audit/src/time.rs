//! Times as the log has them: RFC 3339 in UTC, with milliseconds.

use std::fmt;
use std::time::{SystemTime, UNIX_EPOCH};

/// A day in milliseconds.
pub const DAY_MS: u64 = 86_400_000;
/// 9999-12-31T23:59:59.999Z: years have four digits.
const LAST_MS: u64 = 253_402_300_799_999;

/// Milliseconds since 1970 now.
pub fn now() -> u64 {
    let since = SystemTime::now().duration_since(UNIX_EPOCH);
    since.map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(LAST_MS))
}

/// A day, in UTC.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Day(u64);

impl Day {
    /// The day of a time in milliseconds since 1970.
    pub fn of(ms: u64) -> Self {
        Self(ms.min(LAST_MS) / DAY_MS)
    }

    /// Whole days from `earlier` to this one; 0 if it is not earlier.
    pub fn since(self, earlier: Self) -> u64 {
        self.0.saturating_sub(earlier.0)
    }

    /// Reads `2027-01-04`, and nothing else.
    pub fn parse(text: &str) -> Option<Self> {
        let b = text.as_bytes();
        if b.len() != 10 || b[4] != b'-' || b[7] != b'-' {
            return None;
        }
        let (y, m, d) = (number(&b[..4])?, number(&b[5..7])?, number(&b[8..])?);
        if y < 1970 || !(1..=12).contains(&m) || !(1..=31).contains(&d) {
            return None;
        }
        // Howard Hinnant's "days from civil" (public domain).
        let y = y - u64::from(m <= 2);
        let yoe = y % 400;
        let doy = (153 * (if m > 2 { m - 3 } else { m + 9 }) + 2) / 5 + d - 1;
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
        let day = Self(y / 400 * 146_097 + doe - 719_468);
        // 30 February would be a day in March.
        (day.to_string() == text).then_some(day)
    }
}

impl fmt::Display for Day {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        // Its inverse, "civil from days".
        let z = self.0 + 719_468;
        let doe = z % 146_097;
        let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
        let mp = (5 * doy + 2) / 153;
        let day = doy - (153 * mp + 2) / 5 + 1;
        let month = if mp < 10 { mp + 3 } else { mp - 9 };
        let year = yoe + z / 146_097 * 400 + u64::from(month <= 2);
        write!(f, "{year:04}-{month:02}-{day:02}")
    }
}

fn number(digits: &[u8]) -> Option<u64> {
    if digits.is_empty() || !digits.iter().all(u8::is_ascii_digit) {
        return None;
    }
    std::str::from_utf8(digits).ok()?.parse().ok()
}

/// `2027-01-04T19:58:02.123Z`
pub fn format(ms: u64) -> String {
    let ms = ms.min(LAST_MS);
    let (s, day) = (ms % DAY_MS / 1000, Day::of(ms));
    format!(
        "{day}T{:02}:{:02}:{:02}.{:03}Z",
        s / 3600,
        s / 60 % 60,
        s % 60,
        ms % 1000
    )
}

/// Reads a time in UTC, with or without a fraction (`2027-01-04T19:58:02Z`), or a day, which
/// means its start.
pub fn parse(text: &str) -> Option<u64> {
    let (day, time) = match text.split_once('T') {
        None => return Some(Day::parse(text)?.0 * DAY_MS),
        Some((day, time)) => (Day::parse(day)?, time.strip_suffix('Z')?),
    };
    let (time, fraction) = time.split_once('.').unwrap_or((time, "0"));
    let b = time.as_bytes();
    if b.len() != 8 || b[2] != b':' || b[5] != b':' {
        return None;
    }
    let (h, m, s) = (number(&b[..2])?, number(&b[3..5])?, number(&b[6..])?);
    // 60: a leap second.
    if h > 23 || m > 59 || s > 60 || fraction.len() > 9 {
        return None;
    }
    number(fraction.as_bytes())?;
    let ms = number(format!("{fraction:0<3}").get(..3)?.as_bytes())?;
    Some(day.0 * DAY_MS + (h * 3600 + m * 60 + s) * 1000 + ms)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn times_and_days_there_and_back() {
        for (text, ms) in [
            ("1970-01-01T00:00:00.000Z", 0),
            ("2000-02-29T23:59:59.999Z", 951_868_799_999),
            ("2027-01-04T19:58:02.120Z", 1_799_092_682_120),
            ("9999-12-31T23:59:59.999Z", LAST_MS),
        ] {
            assert_eq!(format(ms), text);
            assert_eq!(parse(text), Some(ms));
        }
        assert_eq!(format(u64::MAX), format(LAST_MS));
        for n in (0..2_932_896).step_by(17) {
            let day = Day(n);
            assert_eq!(Day::parse(&day.to_string()), Some(day));
        }
        assert_eq!(parse("2027-01-04"), parse("2027-01-04T00:00:00Z"));
        assert_eq!(
            parse("2027-01-04T19:58:02.12Z"),
            parse("2027-01-04T19:58:02.120999Z")
        );
    }

    #[test]
    fn what_is_no_time() {
        for bad in [
            "",
            "T",
            "2027",
            "2027-1-4",
            "2027-02-30",
            "2026-02-29",
            "2027-13-01",
            "2027-00-01",
            "2027-01-00",
            "1969-12-31",
            "+027-01-04",
            "2027-01-04T",
            "2027-01-04TZ",
            "2027-01-04T19:58:02",
            "2027-01-04T19:58Z",
            "2027-01-04T24:00:00Z",
            "2027-01-04T19:60:00Z",
            "2027-01-04T19:58:02.Z",
            "2027-01-04T19:58:02.+1Z",
            "2027-01-04T19:58:02.1234567890Z",
            "2027-01-04T19:58:02+00:00",
            "2027-01-04T1é:58:0Z",
            "２027-01-04",
        ] {
            assert_eq!(parse(bad), None, "{bad}");
        }
    }
}
