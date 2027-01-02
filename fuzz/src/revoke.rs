//! The body of `POST /sessions/revoke`, and the IDs in it.

use cmx_api::answers::Revoke;
use cmx_auth::revoked::{Revoked, Whom};

pub fn run(data: &[u8]) {
    let Ok(asked) = serde_json::from_slice::<Revoke>(data) else {
        return;
    };
    let revoked = Revoked::default();
    for id in [asked.sub, asked.jti].into_iter().flatten() {
        let whom = Whom::Sub(id.as_str().into());
        assert_eq!(
            whom.is_valid(),
            (1..=128).contains(&id.len()) && !id.chars().any(char::is_control)
        );
        assert!(!revoked.ends(&id, "/a", revoked.mark()));
    }
}
