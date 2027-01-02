//! Ending the streams of a user or of a signed token: what of it is remembered, and where.

use std::sync::Arc;

use cmx_core::config::listener_tokens::MountPattern;

use super::{ChangeError, Tokens};
use crate::revoked::{MAX_REVOKED, Revocation, Revoked, Whom};
use crate::store::StoreError;
use crate::token::{Role, Token};

impl Tokens {
    /// Users and signed tokens that were revoked.
    pub fn revoked(&self) -> &Arc<Revoked> {
        &self.revoked
    }

    /// Revokes a user or a signed token, on the mounts of `by`, who asks for it (`None`: the machine itself,
    /// and for an admin: everywhere). It holds from now on, whatever the disk says: what it says comes with it.
    /// Waits for the disk.
    pub fn revoke_signed(
        &self,
        by: Option<&Token>,
        whom: Whom,
        now: u64,
    ) -> Result<(Arc<Revocation>, Result<(), StoreError>), ChangeError> {
        let _one = self.turn(by, now)?;
        if !whom.is_valid() {
            return Err(ChangeError::BadId);
        }
        if let Some(share) = self.share(by, now, MAX_REVOKED)
            && !self.revoked.has_room(&whom, &share.own, share.most, now)
        {
            return Err(ChangeError::RevokedShare(share.most));
        }
        let mounts = revokes_on(by);
        let (new, gone) = self
            .revoked
            .add(whom, mounts, now)
            .map_err(|_| ChangeError::TooManyRevoked)?;
        // The old ones first: one of them may have the name of the new one.
        let saved = self
            .store
            .put_revocations(std::slice::from_ref(&new), &gone);
        if saved.is_ok() {
            new.set_saved();
        }
        Ok((new, saved))
    }

    /// Writes those that could not be written. What they replaced stays in the file until it is too old: it
    /// says nothing that they don't.
    pub(super) fn save_revoked(&self) -> Result<(), StoreError> {
        let left = self.revoked.unsaved();
        if left.is_empty() {
            return Ok(());
        }
        self.store.put_revocations(&left, &[])?;
        for r in &left {
            r.set_saved();
        }
        Ok(())
    }
}

/// The mounts on which `by` revokes; `None`: all.
pub fn revokes_on(by: Option<&Token>) -> Option<Vec<MountPattern>> {
    let own = |t: &Token| t.mounts.iter().filter_map(|m| m.parse().ok()).collect();
    by.filter(|t| t.role != Role::Admin).map(own)
}
