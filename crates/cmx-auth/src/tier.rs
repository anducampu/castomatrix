//! Tiers (`[[tier]]`): a platform says "gold", the config says which mounts that is.

use std::collections::HashMap;
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};

use cmx_core::config::TierConfig;
use cmx_core::config::listener_tokens::MountPattern;

#[derive(Debug)]
struct Tier {
    mounts: Vec<MountPattern>,
    /// How many clients came with it. The same after a reload.
    clients: Arc<AtomicUsize>,
}

/// Every tier of the config.
#[derive(Debug, Default)]
pub struct Tiers(HashMap<Box<str>, Tier>);

impl Tiers {
    /// From the config. A tier of `old` with the same name keeps its clients.
    pub fn load(config: &[TierConfig], old: Option<&Self>) -> Self {
        let tier = |t: &TierConfig| {
            let old = old.and_then(|o| o.0.get(t.name.as_str()));
            let clients = old.map(|o| Arc::clone(&o.clients)).unwrap_or_default();
            let mounts = t.mounts.clone();
            (t.name.as_str().into(), Tier { mounts, clients })
        };
        Self(config.iter().map(tier).collect())
    }

    /// Whether there is one of this name.
    pub fn knows(&self, name: &str) -> bool {
        self.0.contains_key(name)
    }

    /// Whether the tier opens `mount`. One that isn't there opens nothing.
    pub fn opens(&self, name: &str, mount: &str) -> bool {
        let tier = self.0.get(name);
        tier.is_some_and(|t| t.mounts.iter().any(|m| m.contains(mount)))
    }

    /// How many clients came with it.
    pub fn clients(&self, name: &str) -> usize {
        self.0
            .get(name)
            .map_or(0, |t| t.clients.load(Ordering::Relaxed))
    }

    /// One more client with it.
    pub fn join(&self, name: &str) -> InTier {
        InTier {
            name: name.into(),
            client: self.0.get(name).map(|t| Client::new(&t.clients)),
        }
    }
}

/// A client who came with a tier, counted for as long as it is there.
#[derive(Debug, Clone)]
pub struct InTier {
    name: Box<str>,
    client: Option<Client>,
}

impl InTier {
    /// The tier's name.
    pub fn name(&self) -> &str {
        &self.name
    }

    /// Whether there was such a tier when it came.
    pub fn is_known(&self) -> bool {
        self.client.is_some()
    }
}

/// Counted for as long as it is there.
#[derive(Debug)]
pub(crate) struct Client(Arc<AtomicUsize>);

impl Client {
    pub(crate) fn new(clients: &Arc<AtomicUsize>) -> Self {
        clients.fetch_add(1, Ordering::Relaxed);
        Self(Arc::clone(clients))
    }
}

impl Clone for Client {
    fn clone(&self) -> Self {
        Self::new(&self.0)
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::Relaxed);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn config(name: &str, mounts: &[&str]) -> TierConfig {
        TierConfig {
            name: name.into(),
            mounts: mounts.iter().map(|m| m.parse().unwrap()).collect(),
        }
    }

    #[test]
    fn a_tier_opens_its_mounts_and_counts_its_clients() {
        let first = Tiers::load(&[config("gold", &["/a/*"]), config("free", &["/f"])], None);
        assert!(first.opens("gold", "/a/x") && !first.opens("gold", "/f"));
        assert!(!first.opens("silver", "/a/x") && !first.knows("silver"));
        let ana = first.join("gold");
        let twice = ana.clone();
        assert!(ana.is_known() && !first.join("silver").is_known());
        assert_eq!((first.clients("gold"), first.clients("free")), (2, 0));

        let next = Tiers::load(&[config("gold", &["/b"])], Some(&first));
        assert!(next.opens("gold", "/b") && !next.opens("gold", "/a/x"));
        assert_eq!((next.clients("gold"), next.clients("free")), (2, 0));
        drop((ana, twice));
        assert_eq!(next.clients("gold"), 0);
    }
}
