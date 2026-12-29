//! Human-readable durations (`"500ms"`, `"2s"`) and sizes (`"64KiB"`) for the config file
//! (spec "Configuration model").
//!
//! Both parse from strings, print back in the shortest exact form, and round-trip through
//! TOML. Only whole numbers are accepted, so a value always means exactly one thing.

use std::fmt;
use std::str::FromStr;

use serde::de::{self, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use thiserror::Error;

/// Why a duration or size string was rejected.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UnitError {
    /// Not a number with a duration unit.
    #[error("{0:?} is not a duration (use e.g. \"500ms\", \"5s\", \"2m\" or \"1h\")")]
    Duration(String),
    /// Not a number of bytes, with or without a size unit.
    #[error("{0:?} is not a size (use e.g. \"4096\", \"64KiB\", \"1MiB\" or \"500KB\")")]
    Size(String),
    /// Out of range.
    #[error("{0:?} is too large")]
    Overflow(String),
}

/// Splits `"64KiB"` into `(64, "KiB")`. The number must be a non-empty run of ASCII digits.
fn split_number(text: &str) -> Option<(u64, &str)> {
    let digits = text.bytes().take_while(u8::is_ascii_digit).count();
    if digits == 0 {
        return None;
    }
    let (num, unit) = text.split_at(digits);
    // Digits only, so the only possible failure is overflow; report it as None here and let
    // the caller distinguish via `checked_*`.
    num.parse().ok().map(|n| (n, unit.trim_start()))
}

/// A config duration with millisecond precision.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct Duration(std::time::Duration);

impl Duration {
    /// Builds a duration from milliseconds.
    pub const fn from_millis(ms: u64) -> Self {
        Self(std::time::Duration::from_millis(ms))
    }

    /// Builds a duration from seconds.
    pub const fn from_secs(secs: u64) -> Self {
        Self(std::time::Duration::from_secs(secs))
    }

    /// The value as a standard library duration.
    pub const fn as_std(self) -> std::time::Duration {
        self.0
    }

    /// The value in whole milliseconds.
    pub fn as_millis(self) -> u64 {
        u64::try_from(self.0.as_millis()).unwrap_or(u64::MAX)
    }

    /// True for `"0s"`.
    pub fn is_zero(self) -> bool {
        self.0.is_zero()
    }
}

impl FromStr for Duration {
    type Err = UnitError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let trimmed = text.trim();
        let bad = || UnitError::Duration(text.to_owned());
        let (n, unit) = split_number(trimmed).ok_or_else(|| {
            if trimmed.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                UnitError::Overflow(text.to_owned())
            } else {
                bad()
            }
        })?;
        let ms_per_unit: u64 = match unit {
            "ms" => 1,
            "s" => 1_000,
            "m" => 60_000,
            "h" => 3_600_000,
            "d" => 86_400_000,
            _ => return Err(bad()),
        };
        n.checked_mul(ms_per_unit)
            .map(Self::from_millis)
            .ok_or_else(|| UnitError::Overflow(text.to_owned()))
    }
}

impl fmt::Display for Duration {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let ms = self.as_millis();
        for (unit, size) in [("h", 3_600_000), ("m", 60_000), ("s", 1_000)] {
            if ms != 0 && ms.is_multiple_of(size) {
                return write!(f, "{}{unit}", ms / size);
            }
        }
        if ms == 0 {
            write!(f, "0s")
        } else {
            write!(f, "{ms}ms")
        }
    }
}

impl Serialize for Duration {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for Duration {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = Duration;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a duration string such as \"500ms\" or \"5s\"")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<Duration, E> {
                v.parse().map_err(E::custom)
            }
            // A bare number is ambiguous (seconds? milliseconds?), so it is refused with a hint.
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<Duration, E> {
                Err(E::custom(format!(
                    "{v} has no unit; write \"{v}s\" or \"{v}ms\""
                )))
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Duration, E> {
                Err(E::custom(format!(
                    "{v} has no unit; write \"{v}s\" or \"{v}ms\""
                )))
            }
        }
        d.deserialize_any(V)
    }
}

/// A config size in bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Default)]
pub struct ByteSize(u64);

impl ByteSize {
    /// Builds a size from bytes.
    pub const fn from_bytes(bytes: u64) -> Self {
        Self(bytes)
    }

    /// The value in bytes.
    pub const fn as_bytes(self) -> u64 {
        self.0
    }
}

impl FromStr for ByteSize {
    type Err = UnitError;

    fn from_str(text: &str) -> Result<Self, Self::Err> {
        let trimmed = text.trim();
        let bad = || UnitError::Size(text.to_owned());
        let (n, unit) = split_number(trimmed).ok_or_else(|| {
            if trimmed.bytes().next().is_some_and(|b| b.is_ascii_digit()) {
                UnitError::Overflow(text.to_owned())
            } else {
                bad()
            }
        })?;
        let multiplier: u64 = match unit {
            "" | "B" => 1,
            "KB" => 1_000,
            "MB" => 1_000_000,
            "GB" => 1_000_000_000,
            "KiB" => 1 << 10,
            "MiB" => 1 << 20,
            "GiB" => 1 << 30,
            _ => return Err(bad()),
        };
        n.checked_mul(multiplier)
            .map(Self)
            .ok_or_else(|| UnitError::Overflow(text.to_owned()))
    }
}

impl fmt::Display for ByteSize {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let b = self.0;
        for (unit, size) in [("GiB", 1u64 << 30), ("MiB", 1 << 20), ("KiB", 1 << 10)] {
            if b != 0 && b.is_multiple_of(size) {
                return write!(f, "{}{unit}", b / size);
            }
        }
        write!(f, "{b}")
    }
}

impl Serialize for ByteSize {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_str(self)
    }
}

impl<'de> Deserialize<'de> for ByteSize {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct V;
        impl Visitor<'_> for V {
            type Value = ByteSize;
            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a size such as 4096, \"64KiB\" or \"1MiB\"")
            }
            fn visit_str<E: de::Error>(self, v: &str) -> Result<ByteSize, E> {
                v.parse().map_err(E::custom)
            }
            // A bare number is unambiguous for sizes: it is bytes.
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<ByteSize, E> {
                Ok(ByteSize(v))
            }
            fn visit_i64<E: de::Error>(self, v: i64) -> Result<ByteSize, E> {
                u64::try_from(v)
                    .map(ByteSize)
                    .map_err(|_| E::custom(format!("size {v} must not be negative")))
            }
        }
        d.deserialize_any(V)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn dur(s: &str) -> Result<Duration, UnitError> {
        s.parse()
    }
    fn size(s: &str) -> Result<ByteSize, UnitError> {
        s.parse()
    }

    #[test]
    fn parses_durations() {
        assert_eq!(dur("500ms").unwrap(), Duration::from_millis(500));
        assert_eq!(dur("5s").unwrap(), Duration::from_secs(5));
        assert_eq!(dur(" 2m ").unwrap(), Duration::from_secs(120));
        assert_eq!(dur("1h").unwrap(), Duration::from_secs(3600));
        assert_eq!(dur("0s").unwrap(), Duration::default());
        assert_eq!(dur("10 s").unwrap(), Duration::from_secs(10));
    }

    #[test]
    fn rejects_bad_durations() {
        for s in [
            "", " ", "s", "5", "5x", "5 sec", "-5s", "1.5s", "5S", "5ms5", "five s", "5sms",
        ] {
            assert!(
                matches!(dur(s), Err(UnitError::Duration(_))),
                "{s:?} -> {:?}",
                dur(s)
            );
        }
    }

    #[test]
    fn duration_overflow_is_reported() {
        assert!(matches!(
            dur("99999999999999999999s"),
            Err(UnitError::Overflow(_))
        ));
        assert!(matches!(
            dur("18446744073709551615h"),
            Err(UnitError::Overflow(_))
        ));
    }

    #[test]
    fn durations_print_shortest_exact_form() {
        for (ms, text) in [
            (0, "0s"),
            (250, "250ms"),
            (1_500, "1500ms"),
            (2_000, "2s"),
            (90_000, "90s"),
            (120_000, "2m"),
            (7_200_000, "2h"),
        ] {
            let d = Duration::from_millis(ms);
            assert_eq!(d.to_string(), text);
            assert_eq!(dur(text).unwrap(), d, "round trip {text}");
        }
    }

    #[test]
    fn parses_sizes() {
        assert_eq!(size("4096").unwrap().as_bytes(), 4096);
        assert_eq!(size("4096B").unwrap().as_bytes(), 4096);
        assert_eq!(size("64KiB").unwrap().as_bytes(), 65_536);
        assert_eq!(size("1MiB").unwrap().as_bytes(), 1 << 20);
        assert_eq!(size("2GiB").unwrap().as_bytes(), 2 << 30);
        assert_eq!(size("500KB").unwrap().as_bytes(), 500_000);
        assert_eq!(size("1 MB").unwrap().as_bytes(), 1_000_000);
    }

    #[test]
    fn rejects_bad_sizes() {
        for s in [
            "", "KiB", "64kib", "64K", "-1", "1.5MiB", "64 KiB x", "lots",
        ] {
            assert!(matches!(size(s), Err(UnitError::Size(_))), "{s:?}");
        }
        assert!(matches!(
            size("17179869184GiB"),
            Err(UnitError::Overflow(_))
        ));
    }

    #[test]
    fn sizes_print_binary_units_when_exact() {
        for (b, text) in [
            (0, "0"),
            (1000, "1000"),
            (65_536, "64KiB"),
            (1 << 20, "1MiB"),
            (3 << 30, "3GiB"),
        ] {
            let s = ByteSize::from_bytes(b);
            assert_eq!(s.to_string(), text);
            assert_eq!(size(text).unwrap(), s, "round trip {text}");
        }
    }

    #[derive(Debug, Deserialize, Serialize, PartialEq)]
    struct T {
        d: Duration,
        s: ByteSize,
    }

    #[test]
    fn toml_round_trip() {
        let t: T = toml::from_str("d = \"2s\"\ns = 65536").unwrap();
        assert_eq!(
            t,
            T {
                d: Duration::from_secs(2),
                s: ByteSize::from_bytes(65_536)
            }
        );
        let text = toml::to_string(&t).unwrap();
        assert_eq!(text, "d = \"2s\"\ns = \"64KiB\"\n");
        assert_eq!(toml::from_str::<T>(&text).unwrap(), t);
    }

    #[test]
    fn toml_errors_name_the_problem() {
        let err = toml::from_str::<T>("d = 5\ns = 1").unwrap_err().to_string();
        assert!(err.contains("write \"5s\" or \"5ms\""), "{err}");
        let err = toml::from_str::<T>("d = \"5 sec\"\ns = 1")
            .unwrap_err()
            .to_string();
        assert!(err.contains("is not a duration"), "{err}");
        let err = toml::from_str::<T>("d = \"1s\"\ns = -1")
            .unwrap_err()
            .to_string();
        assert!(err.contains("must not be negative"), "{err}");
    }
}
