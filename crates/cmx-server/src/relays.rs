//! A shard's relays: for each mount with listeners on the shard, one
//! task follows the mount's ring and passes it on to the shard's listeners as a local copy.
//! So a chunk costs the source's thread one wake-up per shard, not one per listener.

use std::collections::HashMap;
use std::sync::{Arc, Mutex, MutexGuard, PoisonError, Weak};

use bytes::Bytes;
use cmx_core::ring::RingHandle;

use crate::listen::group::Group;
use crate::metrics::Lane;
use crate::mounts::MountRuntime;

/// Most batch buffers a shard keeps for the next listener to write.
const SPARE_BUFFERS: usize = 16;

/// The relays of one shard. Its locks are only ever taken on that shard's thread.
#[derive(Debug, Default)]
pub(crate) struct Relays {
    /// Where the shard's listeners count.
    pub(crate) lane: Lane,
    /// By the mount's address: a path can belong to a new mount after a reload while listeners
    /// still finish on the old one. A live entry keeps its mount alive, so no other mount can
    /// have that address.
    by_mount: Mutex<HashMap<usize, Weak<Relay>>>,
    /// Empty batch buffers. A listener has one only while it writes, which is nearly always
    /// over before the next one starts, so a few serve the whole shard.
    spare: Mutex<Vec<Vec<Bytes>>>,
}

/// One mount's local ring; the last listener to drop it ends the relay task.
#[derive(Debug)]
pub(crate) struct Relay {
    /// The shard's copy of the mount's ring, with the same sequence numbers.
    pub(crate) ring: RingHandle,
    pub(crate) mount: Arc<MountRuntime>,
    /// The listeners that are in step with it.
    pub(crate) group: Group,
    pub(crate) relays: Arc<Relays>,
    task: tokio::task::AbortHandle,
}

impl Relays {
    pub(crate) fn new(lane: Lane) -> Self {
        Self {
            lane,
            by_mount: Mutex::default(),
            spare: Mutex::default(),
        }
    }

    fn lock(&self) -> MutexGuard<'_, HashMap<usize, Weak<Relay>>> {
        self.by_mount.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn spare(&self) -> MutexGuard<'_, Vec<Vec<Bytes>>> {
        self.spare.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// An empty buffer for a batch; give it back with [`Relays::put_buffer`].
    pub(crate) fn buffer(&self) -> Vec<Bytes> {
        self.spare().pop().unwrap_or_default()
    }

    /// Takes back a buffer and lets go of the audio in it.
    pub(crate) fn put_buffer(&self, mut buffer: Vec<Bytes>) {
        buffer.clear();
        let mut spare = self.spare();
        if buffer.capacity() > 0 && spare.len() < SPARE_BUFFERS {
            spare.push(buffer);
        }
    }

    /// The relay of `mount`, started if this is its first listener here, holding everything the
    /// mount's ring holds now.
    pub(crate) fn get(self: &Arc<Self>, mount: &Arc<MountRuntime>) -> Arc<Relay> {
        let mut map = self.lock();
        let key = Arc::as_ptr(mount) as usize;
        if let Some(relay) = map.get(&key).and_then(Weak::upgrade) {
            drop(map);
            relay.ring.refresh();
            return relay;
        }
        let (mirror, ring) = mount.ring().mirror();
        let relay = Arc::new(Relay {
            ring,
            mount: Arc::clone(mount),
            group: Group::default(),
            task: tokio::spawn(mirror.run()).abort_handle(),
            relays: Arc::clone(self),
        });
        map.insert(key, Arc::downgrade(&relay));
        relay
    }

    /// Mounts relayed now.
    #[cfg(test)]
    pub(crate) fn len(&self) -> usize {
        self.lock().len()
    }
}

impl Drop for Relay {
    fn drop(&mut self) {
        self.task.abort();
        self.relays
            .lock()
            .remove(&(Arc::as_ptr(&self.mount) as usize));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn buffers_come_back_empty_and_only_a_few_are_kept() {
        let relays = Relays::default();
        let audio = Bytes::from(vec![1u8; 100]);
        let mut taken: Vec<_> = (0..SPARE_BUFFERS + 5).map(|_| relays.buffer()).collect();
        for b in &mut taken {
            b.push(audio.clone());
        }
        for b in taken {
            relays.put_buffer(b);
        }
        assert!(audio.is_unique(), "a spare buffer keeps no audio");
        assert_eq!(relays.spare().len(), SPARE_BUFFERS);
        let again = relays.buffer();
        assert!(again.is_empty() && again.capacity() > 0);
        assert_eq!(relays.spare().len(), SPARE_BUFFERS - 1);
        // One that never held anything is not worth keeping.
        relays.put_buffer(Vec::new());
        assert_eq!(relays.spare().len(), SPARE_BUFFERS - 1);
    }
}
