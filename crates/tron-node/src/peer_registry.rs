//! Live peer registry shared between the SyncDriver instances and the
//! `ResilienceService` scheduler.
//!
//! Each SyncDriver registers a [`PeerSnapshot`] on handshake-success
//! and unregisters on task exit. The resilience service ticks against
//! the registry's snapshot to decide eviction candidates. Mirrors
//! java-tron's `TronNetDelegate.getActivePeer()` view.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use crate::resilience::PeerSnapshot;

/// Shared live-peer registry. Cheap to clone (Arc'd internally) so the
/// SyncDriver, the resilience service, and any future observers can
/// all hold a handle.
#[derive(Clone, Debug, Default)]
pub struct PeerRegistry {
    inner: Arc<Mutex<HashMap<String, PeerSnapshot>>>,
    /// When the node last received or applied a block from anyone, unix
    /// ms. Node-wide on purpose: the isolation rule asks whether the
    /// chain is moving, and that must not depend on which connections
    /// happen to be registered at the moment of the check.
    block_clock_ms: Arc<AtomicU64>,
    /// Peers a driver is dialing or connected to right now. One driver
    /// per peer: a second connection to the same peer adds nothing, and
    /// its end would drop the registry entry of the first.
    claims: Arc<Mutex<HashSet<String>>>,
}

impl PeerRegistry {
    pub fn new() -> Self {
        Self::default()
    }

    /// Reserve `peer_key` for the calling driver before it dials. `false`
    /// means another driver already holds this peer; the caller picks a
    /// different one. Pair every `true` with [`release`](Self::release).
    pub fn try_claim(&self, peer_key: &str) -> bool {
        match self.claims.lock() {
            Ok(mut g) => g.insert(peer_key.to_string()),
            Err(_) => true,
        }
    }

    /// End of the claiming driver's pass: free the peer for others and
    /// drop its snapshot.
    pub fn release(&self, peer_key: &str) {
        if let Ok(mut g) = self.claims.lock() {
            g.remove(peer_key);
        }
        self.unregister(peer_key);
    }

    /// Record that a block arrived or was applied at `now_ms`.
    pub fn note_block(&self, now_ms: u64) {
        self.block_clock_ms.fetch_max(now_ms, Ordering::Relaxed);
    }

    /// The blocks this node produces itself move the clock too, each at
    /// `now_ms()` when its notice comes; returns once `blocks` is closed.
    /// java-tron sets `latestSaveBlockTime` in `updateDynamicProperties` for
    /// every block it applies, its own included, so a producer nobody sends
    /// blocks to is not isolated. Without this a producer whose only peers
    /// follow it saw its chain still and cut a follower every minute; the
    /// transactions on their way over that connection were lost.
    pub async fn follow_produced_blocks<T: Clone>(
        &self,
        mut blocks: tokio::sync::broadcast::Receiver<T>,
        now_ms: impl Fn() -> u64,
    ) {
        use tokio::sync::broadcast::error::RecvError;
        loop {
            match blocks.recv().await {
                // A lagged receiver still knows blocks were made.
                Ok(_) | Err(RecvError::Lagged(_)) => self.note_block(now_ms()),
                Err(RecvError::Closed) => return,
            }
        }
    }

    /// Latest [`note_block`](Self::note_block) time; 0 before the first.
    pub fn last_block_ms(&self) -> u64 {
        self.block_clock_ms.load(Ordering::Relaxed)
    }

    /// Insert / replace the snapshot for `peer_key`. Called by the
    /// SyncDriver at handshake completion.
    pub fn register(&self, peer_key: &str, snapshot: PeerSnapshot) {
        if let Ok(mut g) = self.inner.lock() {
            g.insert(peer_key.to_string(), snapshot);
        }
    }

    /// Drop the entry for `peer_key`. Called by the SyncDriver on task
    /// exit (after PeerFailure / CapReached / shutdown).
    pub fn unregister(&self, peer_key: &str) {
        if let Ok(mut g) = self.inner.lock() {
            g.remove(peer_key);
        }
    }

    /// In-place mutation under the lock. Used to refresh fields like
    /// `last_interactive_ms` and `block_recv_ms` without rebuilding
    /// the whole snapshot.
    pub fn touch(&self, peer_key: &str, f: impl FnOnce(&mut PeerSnapshot)) {
        if let Ok(mut g) = self.inner.lock() {
            if let Some(s) = g.get_mut(peer_key) {
                f(s);
            }
        }
    }

    /// Materialise the registry as a list of snapshots — the shape
    /// `ResilienceService::run` expects from its `peers_fn`.
    pub fn snapshot(&self) -> Vec<PeerSnapshot> {
        self.inner
            .lock()
            .map(|g| g.values().cloned().collect())
            .unwrap_or_default()
    }

    /// Active-peer count.
    pub fn len(&self) -> usize {
        self.inner.lock().map(|g| g.len()).unwrap_or(0)
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample(key: &str) -> PeerSnapshot {
        PeerSnapshot {
            key: key.into(),
            is_active_dialer: true,
            is_trust_peer: false,
            need_sync_from_peer: false,
            need_sync_from_us: false,
            last_interactive_ms: 1_000,
            block_recv_ms: 0,
        }
    }

    #[test]
    fn register_then_snapshot_returns_entry() {
        let r = PeerRegistry::new();
        r.register("a", sample("a"));
        let snap = r.snapshot();
        assert_eq!(snap.len(), 1);
        assert_eq!(snap[0].key, "a");
    }

    #[test]
    fn unregister_removes_entry() {
        let r = PeerRegistry::new();
        r.register("a", sample("a"));
        r.register("b", sample("b"));
        r.unregister("a");
        let mut keys: Vec<String> = r.snapshot().into_iter().map(|p| p.key).collect();
        keys.sort();
        assert_eq!(keys, vec!["b".to_string()]);
    }

    #[test]
    fn touch_updates_fields_in_place() {
        let r = PeerRegistry::new();
        r.register("a", sample("a"));
        r.touch("a", |s| s.last_interactive_ms = 9_999);
        let snap = r.snapshot();
        assert_eq!(snap[0].last_interactive_ms, 9_999);
    }

    #[test]
    fn touch_on_missing_peer_is_noop() {
        let r = PeerRegistry::new();
        r.touch("ghost", |s| s.last_interactive_ms = 9_999);
        assert!(r.is_empty());
    }

    /// Two drivers picking the same peer: the second is turned away, so
    /// its exit cannot remove the entry of the connection that is alive.
    #[test]
    fn one_driver_per_peer() {
        let r = PeerRegistry::new();
        let other = r.clone();
        assert!(r.try_claim("a"));
        r.register("a", sample("a"));
        assert!(!other.try_claim("a"));
        assert!(other.try_claim("b"));
        other.release("b");
        assert_eq!(r.len(), 1, "the live connection keeps its entry");
        r.release("a");
        assert!(r.is_empty());
        assert!(other.try_claim("a"), "free again after release");
    }

    #[test]
    fn block_clock_is_shared_and_never_goes_back() {
        let r1 = PeerRegistry::new();
        let r2 = r1.clone();
        assert_eq!(r1.last_block_ms(), 0);
        r1.note_block(5_000);
        r2.note_block(4_000);
        assert_eq!(r2.last_block_ms(), 5_000);
        // No peer needs to be registered for the clock to advance.
        assert!(r1.is_empty());
    }

    /// A producer whose peers only follow it: its own blocks keep the
    /// clock moving, so the isolation rule does not cut its followers.
    #[tokio::test]
    async fn own_produced_blocks_move_the_clock() {
        use crate::resilience::{ResilienceConfig, ResiliencePolicy};
        let r = PeerRegistry::new();
        r.register("follower", sample("follower"));
        let (tx, rx) = tokio::sync::broadcast::channel::<u64>(1);
        let times = std::sync::Mutex::new(vec![100_000u64, 160_000].into_iter());
        let follow = {
            let r = r.clone();
            tokio::spawn(async move { r.follow_produced_blocks(rx, || times.lock().unwrap().next().unwrap_or(0)).await })
        };
        // Three notices into a channel of one: the receiver lags, and still
        // notes that blocks were made.
        tx.send(1).unwrap();
        tx.send(2).unwrap();
        tx.send(3).unwrap();
        drop(tx);
        follow.await.unwrap();
        assert_eq!(r.last_block_ms(), 160_000);
        let config = ResilienceConfig {
            max_connections: 30,
            min_connections: 8,
            min_active_connections: 1,
            inactive_threshold: std::time::Duration::from_secs(600),
            block_not_change_threshold: std::time::Duration::from_secs(60),
            retention_percent: 0.8,
            min_broadcast_peer_size: 3,
        };
        let peers = r.snapshot();
        let policy = |now_ms| ResiliencePolicy {
            config: &config,
            peers: &peers,
            now_ms,
            open_full_tcp_disconnect: false,
            node_block_recv_ms: r.last_block_ms(),
        };
        assert!(policy(163_000).evaluate().is_empty(), "a producing node keeps its follower");
        assert!(!policy(230_000).evaluate().is_empty(), "a node whose production stopped still breaks out");
    }

    #[test]
    fn clone_shares_state() {
        let r1 = PeerRegistry::new();
        let r2 = r1.clone();
        r1.register("a", sample("a"));
        assert_eq!(r2.len(), 1);
    }
}
