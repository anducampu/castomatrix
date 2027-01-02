//! `POST /webhooks/{name}/test`

use cmx_api::answers::WebhookTested;
use cmx_icy::request::RequestHead;

use super::{error, ok};
use crate::conn::Ctx;

/// Sends the webhook an event, past everything that waits, and says what came of it.
pub(super) async fn test(head: &RequestHead, name: &str, ctx: &Ctx) -> Vec<u8> {
    if !ctx.cfg().webhooks.iter().any(|w| w.name == name) {
        let detail = "no webhook has this name";
        return error(head, 404, "Not Found", "unknown_webhook", detail);
    }
    let Some(tested) = ctx.mounts.webhooks().test(name).await else {
        let detail = "the webhook is off: the environment variable with its secret is not set";
        return error(head, 409, "Conflict", "webhook_off", detail);
    };
    ok(
        head,
        &WebhookTested {
            webhook: name,
            delivered: tested.error.is_none(),
            status: tested.status,
            error: tested.error,
            ms: u64::try_from(tested.took.as_millis()).unwrap_or(u64::MAX),
        },
    )
}
