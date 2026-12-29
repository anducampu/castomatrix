//! Access tokens: what a client sends in place of a password.

use cmx_auth::Presented;
use cmx_auth::token::{ID_LEN, PREFIX, SECRET_LEN};

pub fn run(data: &[u8]) {
    let Some(shown) = Presented::parse(data) else {
        return;
    };
    // The ID goes into the log as it is.
    assert!(data.starts_with(PREFIX.as_bytes()));
    assert_eq!(data.len(), PREFIX.len() + ID_LEN + 1 + SECRET_LEN);
    assert!(data.iter().all(|b| b.is_ascii_alphanumeric() || *b == b'_'));
    assert_eq!(shown.id().len(), ID_LEN);
    let printed = format!("{shown:?}");
    let secret = std::str::from_utf8(&data[data.len() - SECRET_LEN..]).expect("ASCII");
    assert!(!printed.contains(secret), "the secret was printed");
}
