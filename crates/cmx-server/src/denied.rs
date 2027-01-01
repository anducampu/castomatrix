//! Listeners who are refused and hear another mount instead (`on_denied`, `on_too_many`): a radio can't show
//! an error, but it can play "your subscription has ended".
//!
//! - They hear it as if they had asked for it, with its settings and its limits.
//! - If it can't be played, they get the answer that they would have got without it.
//! - Programs can tell by a header: a relay with a wrong password must not pass the message on.

use std::sync::Arc;
use std::sync::atomic::Ordering;

use crate::admission::Admitted;
use crate::conn::{Ctx, Peer};
use crate::mounts::MountRuntime;

/// In the answer, with the reason.
pub(crate) const HEADER: &str = "Castomatrix-Denied";

/// What was wrong, as far as anybody may know.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Why {
    Login,
    TooMany,
}

impl Why {
    pub(crate) const ALL: [Self; 2] = [Self::Login, Self::TooMany];

    pub(crate) fn as_str(self) -> &'static str {
        match self {
            Self::Login => "login",
            Self::TooMany => "too_many",
        }
    }
}

/// Why somebody is on a mount that they didn't ask for.
#[derive(Debug)]
pub(crate) struct Instead {
    asked_for: Arc<MountRuntime>,
    why: Why,
    refusal: Vec<u8>,
}

impl Instead {
    pub(crate) fn why(&self) -> Why {
        self.why
    }

    /// What they get if this mount can't be played.
    pub(crate) fn refusal(self) -> Vec<u8> {
        self.refusal
    }

    pub(crate) fn played(&self) {
        let played = &self.asked_for.metrics().denied_played[self.why as usize];
        played.fetch_add(1, Ordering::Relaxed);
    }
}

/// What a listener hears whom `mount` refuses, or else the `refusal`. Whether it is on air and has room is
/// seen when it starts.
pub(crate) fn other(
    ctx: &Ctx,
    mount: &Arc<MountRuntime>,
    why: Why,
    refusal: Vec<u8>,
    (peer, https): (Peer, bool),
) -> Result<(Admitted, Instead), Vec<u8>> {
    let config = mount.config();
    let to = match why {
        Why::Login => config.denied_mount(),
        Why::TooMany => config.too_many_mount(),
    };
    let to = to.and_then(|to| ctx.mounts.get(to)).filter(|to| {
        let config = to.config();
        // Private: a reload is going on.
        !config.is_private()
            && crate::transport::admits(&config.settings, peer.address())
            && crate::transport::carries(&config, https)
    });
    let Some(to) = to else {
        return Err(refusal);
    };
    tracing::debug!(mount = %mount.path, to = %to.path, %peer, why = why.as_str(), "refused listener hears another mount");
    let asked_for = Arc::clone(mount);
    Ok((
        Admitted::public(to),
        Instead {
            asked_for,
            why,
            refusal,
        },
    ))
}
