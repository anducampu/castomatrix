//! Listen keys: what a player sends, and the place in a list that a website sends back.

use cmx_auth::listen_key::{self, PREFIX};
use cmx_auth::token::{ID_LEN, SECRET_LEN};
use cmx_auth::{Position, Presented};

pub fn run(data: &[u8]) {
    if let Some(shown) = listen_key::parse(data) {
        // The ID goes into the log as it is.
        assert!(data.starts_with(PREFIX.as_bytes()));
        assert_eq!(data.len(), PREFIX.len() + ID_LEN + 1 + SECRET_LEN);
        assert_eq!(shown.id().len(), ID_LEN);
        assert!(data.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_'));
        let secret = std::str::from_utf8(&data[data.len() - SECRET_LEN..]).expect("ASCII");
        assert!(!format!("{shown:?}").contains(secret), "printed");
        // Never taken for an access token.
        assert!(Presented::parse(data).is_none());
    }
    if let Ok(text) = std::str::from_utf8(data)
        && let Ok(at) = text.parse::<Position>()
    {
        assert_eq!(at.to_string().parse(), Ok(at));
    }
}
