//! Whose turn it is on a mount: which source may replace which (docs/SPEC.md "Source takeover").

use std::fmt;
use std::sync::Arc;
use std::time::Duration;

use cmx_auth::{DEFAULT_PRIORITY, Token};
use cmx_core::config::Takeover;

/// A source that has sent nothing for this long has probably lost its connection: the same token
/// may then publish again. Encoders send several times a second.
pub(crate) const SILENT: Duration = Duration::from_secs(3);

/// Who holds a mount or wants to.
#[derive(Debug, Clone)]
pub(crate) enum Holder {
    /// The mount's relay. Every encoder may replace it.
    Relay,
    /// A source with the mount's password, which doesn't say who it is.
    Password,
    /// A source with this access token.
    Token(Arc<Token>),
}

impl Holder {
    /// A source that logged in with this token, or with the password.
    pub(crate) fn source(token: Option<Arc<Token>>) -> Self {
        token.map_or(Self::Password, Self::Token)
    }

    /// The token's ID, if it has one.
    pub(crate) fn token(&self) -> Option<&str> {
        match self {
            Self::Token(t) => Some(&t.id),
            Self::Relay | Self::Password => None,
        }
    }

    /// Read when it is needed: it can change while the source is on air.
    pub(crate) fn priority(&self) -> u8 {
        match self {
            Self::Relay => 0,
            Self::Password => DEFAULT_PRIORITY,
            Self::Token(t) => t.priority(),
        }
    }

    /// Whether this source may replace `on_air`, which last sent something `silent` ago.
    pub(crate) fn may_replace(&self, on_air: &Self, silent: Duration, setting: Takeover) -> bool {
        if matches!(on_air, Self::Relay) {
            return true;
        }
        let same = self.token().is_some() && self.token() == on_air.token();
        if same && silent >= SILENT {
            return true;
        }
        match setting {
            Takeover::Never => false,
            Takeover::SameOrHigher => self.priority() >= on_air.priority(),
            Takeover::Higher => self.outranks(on_air),
        }
    }

    /// Whether its priority is higher.
    pub(crate) fn outranks(&self, other: &Self) -> bool {
        self.priority() > other.priority()
    }
}

/// For the log: who it is and its priority.
impl fmt::Display for Holder {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Relay => f.write_str("relay"),
            Self::Password => write!(f, "password ({DEFAULT_PRIORITY})"),
            Self::Token(t) => write!(f, "{} ({})", t.id, t.priority()),
        }
    }
}

#[cfg(test)]
pub(crate) mod tests {
    use cmx_auth::{NewToken, Role};

    use super::*;

    /// A source with a new token of this priority.
    pub(crate) fn dj(priority: u8) -> Holder {
        let new = NewToken {
            name: "DJ".into(),
            role: Role::Source,
            mounts: vec!["/a".into()],
            expires: None,
            priority: Some(priority),
        };
        Holder::source(Some(Arc::new(Token::create(new, 1).unwrap().0)))
    }

    #[test]
    fn who_may_replace_whom() {
        use Takeover::{Higher, Never, SameOrHigher};
        let now = Duration::ZERO;
        let long = Duration::from_secs(60);
        let may = |new: &Holder, old: &Holder, silent| {
            [Never, SameOrHigher, Higher].map(|t| new.may_replace(old, silent, t))
        };
        let (low, mid, other_mid, high) = (dj(10), dj(50), dj(50), dj(90));
        let password = Holder::Password;

        for (new, old, expected) in [
            (&low, &mid, [false, false, false]),
            (&mid, &other_mid, [false, true, false]),
            (&high, &mid, [false, true, true]),
            (&low, &password, [false, false, false]),
            (&mid, &password, [false, true, false]),
            (&high, &password, [false, true, true]),
            (&password, &low, [false, true, true]),
            (&password, &mid, [false, true, false]),
            (&password, &high, [false, false, false]),
            (&password, &password, [false, true, false]),
        ] {
            // Another source's silence changes nothing: the idle timeout is for that.
            assert_eq!(may(new, old, now), expected, "{new} for {old}");
            assert_eq!(may(new, old, long), expected, "{new} for {old}");
        }
        for new in [&low, &password, &high] {
            assert_eq!(may(new, &Holder::Relay, now), [true; 3]);
        }
        // Its own lost connection.
        assert_eq!(may(&low, &low, now), [false, true, false]);
        assert_eq!(may(&low, &low, SILENT), [true; 3]);
    }

    #[test]
    fn a_changed_priority_counts_at_once() {
        let dir = std::env::temp_dir().join(format!("cmx-turn-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let tokens = cmx_auth::Tokens::load(cmx_auth::Store::open(&dir).unwrap()).unwrap();
        let new = NewToken {
            name: "DJ".into(),
            role: Role::Source,
            mounts: vec!["/a".into()],
            expires: None,
            priority: None,
        };
        let (token, _) = tokens.create(new, 1).unwrap();
        let id = token.id.clone();
        let on_air = Holder::source(Some(token));
        let new = dj(60);
        assert!(new.may_replace(&on_air, Duration::ZERO, Takeover::Higher));
        tokens.set_priority(&id, 70).unwrap();
        assert!(!new.may_replace(&on_air, Duration::ZERO, Takeover::Higher));
        assert_eq!(on_air.to_string(), format!("{id} (70)"));
        let _ = std::fs::remove_dir_all(&dir);
    }
}
