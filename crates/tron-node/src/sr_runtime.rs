//! Super-Representative (SR) block-production runtime.
//!
//! Mirrors java-tron's `DposTask` — every block-interval tick, check
//! if the node owns the current slot per DPoS, and if so produce +
//! sign + apply + broadcast a block.
//!
//! ## Loop
//!
//! Every 500ms (roughly twice per block interval to keep latency
//! low at the cost of a few wasted polls):
//!
//! 1. Read head info (number, hash, timestamp, genesis timestamp).
//! 2. Compute `slot_from_head(now, head_time, genesis_time, …)` — how
//!    many full slots have elapsed since the head (java `getSlot`,
//!    including the maintenance skip when the head crossed a
//!    maintenance boundary). If zero, sleep until the next slot.
//! 3. Compute `abs_slot = ab_slot(head_time) + slots_since` —
//!    the absolute slot number for the block we'd produce.
//! 4. Load the active witness list. Compute
//!    `scheduled_witness(abs_slot, active_witnesses)`. If it's not
//!    our witness address, this slot belongs to someone else; sleep.
//! 5. Otherwise drain up to `max_txs_per_block` from the mempool,
//!    call [`tron_consensus::produce_block`], apply locally via
//!    [`tron_executor::execute_block_with_undo`], persist to
//!    BlockStore + BlockIndexStore + KhaosDb, and broadcast the
//!    encoded bytes through the `produced_blocks` channel so the
//!    per-peer sync drivers can forward to their peers.
//!
//! ## Concurrency model
//!
//! The runtime shares the durable chain stores (StateBackends,
//! BlockUndoStore, BlockStore, BlockIndexStore) with the per-peer
//! SyncDriver tasks, but keeps its OWN in-memory `KhaosDb` fork tree
//! — the sync-driver fleet shares one tree and a single-applier apply
//! lock among themselves; the SR runtime participates in neither.
//! Each side's own KhaosDb dedup means it's safe for either to apply a
//! block first: if a peer happens to gossip our own produced block
//! back via a different path, that driver's `accept_block` returns
//! `AlreadyKnown` (or `SideFork`) and skips re-execution. There's a
//! thin window where the SR runtime and a peer-driver race on
//! `apply_block` for the same number, but the state writes are
//! idempotent (same block, same outcome) and each side's KhaosDb head
//! re-election leaves only one head-pointer writer, the other a
//! no-op. Serialising this SR-vs-sync apply is a separate, pre-existing
//! concern the fleet apply lock does not cover (witness mode only).

use std::sync::Arc;
use std::time::Duration;

use prost::Message as _;
use tokio::sync::broadcast;
use tracing::{debug, info, warn};
use tron_chainbase::{
    BlockIndexStore, BlockStore, BlockUndoStore, DynamicPropertiesStore, KvBackend,
    WitnessScheduleStore,
};
use tron_consensus::{
    ab_slot, scheduled_witness, slot_from_head, slot_time_ms, KhaosDb, MAINTENANCE_SKIP_SLOTS,
};
use tron_crypto::address::Address;
use tron_executor::{execute_block_with_undo_and_config, StateBackends};

use crate::config::WitnessConfig;

/// Reasonable upper bound on the `produced_blocks` channel buffer.
/// A producer mints at most one block per BLOCK_PRODUCED_INTERVAL_MS
/// (3s on mainnet); buffering 32 lets per-peer drivers tolerate a
/// few minutes of head-of-line stall without dropping outbound
/// frames.
const BROADCAST_CHANNEL_CAPACITY: usize = 32;

/// Block version field, java-tron's `Parameter.BLOCK_VERSION`; we match so
/// produced blocks look indistinguishable on the wire.
const BLOCK_VERSION: i32 = tron_chainbase::BLOCK_VERSION;

/// Loaded + decrypted SR witness identity, ready to sign blocks.
pub struct SrIdentity {
    pub witness_address: Address,
    pub witness_priv_key: [u8; 32],
}

impl std::fmt::Debug for SrIdentity {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Never expose the private key in debug output — log only
        // the witness address.
        f.debug_struct("SrIdentity")
            .field("witness_address", &self.witness_address)
            .field("witness_priv_key", &"<redacted>")
            .finish()
    }
}

impl SrIdentity {
    pub(crate) fn from_runtime_config(
        config: &crate::NodeConfig,
        witness: &WitnessConfig,
    ) -> Result<Self, SrRuntimeError> {
        #[cfg(feature = "private-network")]
        if config.private_network.is_some() {
            return crate::private_network::witness_identities(config)
                .map_err(|e| SrRuntimeError::Config(e.to_string()))?
                .into_iter().next().ok_or_else(|| SrRuntimeError::Config("private keyring empty".into()));
        }
        Self::from_node_config(&config.local_witness, witness)
    }
    /// Resolve a witness identity from both config trees, mirroring
    /// java-tron's `WitnessInitializer.init` precedence:
    ///
    /// 1. `localwitness` private-key list (`LocalWitnessConfig.private_keys`)
    ///    — first entry wins.
    /// 2. `localwitnesskeystore` paths (`LocalWitnessConfig.keystores`)
    ///    — first entry wins, decrypted via the existing
    ///    `tron_wallet::Keystore` path. The password env var is read
    ///    from `WitnessConfig.keystore_password_env` when set.
    /// 3. The typed `WitnessConfig` (our existing tree).
    ///
    /// Returns an error when none of the three are populated, or when
    /// the chosen source fails to resolve.
    pub fn from_node_config(
        local: &crate::config::LocalWitnessConfig,
        witness: &WitnessConfig,
    ) -> Result<Self, SrRuntimeError> {
        use crate::config::LocalWitnessSource;
        match local.source() {
            LocalWitnessSource::PrivateKeys(keys) => {
                let hex = keys.first().ok_or_else(|| {
                    SrRuntimeError::Config("localwitness list is empty".into())
                })?;
                let priv_key = parse_priv_hex(hex)?;
                let witness_address = tron_wallet::address_from_private(&priv_key)
                    .map_err(|e| SrRuntimeError::Config(format!("derive address: {e}")))?;
                Ok(Self {
                    witness_address,
                    witness_priv_key: priv_key,
                })
            }
            LocalWitnessSource::Keystores(paths) => {
                let path = paths.first().ok_or_else(|| {
                    SrRuntimeError::Config("localwitnesskeystore list is empty".into())
                })?;
                let pw_env = witness.keystore_password_env.as_ref().ok_or_else(|| {
                    SrRuntimeError::Config(
                        "witness.keystore_password_env required when \
                         localwitnesskeystore is set"
                            .into(),
                    )
                })?;
                let password = std::env::var(pw_env).map_err(|_| {
                    SrRuntimeError::Config(format!("env var '{pw_env}' not set"))
                })?;
                let ks = tron_wallet::Keystore::load_from_file(std::path::Path::new(path))
                    .map_err(|e| SrRuntimeError::Config(format!("load keystore: {e}")))?;
                let priv_key = ks
                    .decrypt(&password)
                    .map_err(|e| SrRuntimeError::Config(format!("decrypt keystore: {e}")))?;
                let witness_address = tron_wallet::address_from_private(&priv_key)
                    .map_err(|e| SrRuntimeError::Config(format!("derive address: {e}")))?;
                Ok(Self {
                    witness_address,
                    witness_priv_key: priv_key,
                })
            }
            LocalWitnessSource::None => Self::from_config(witness),
        }
    }

    /// Resolve a [`WitnessConfig`] into a usable identity. The
    /// resolution order matches the config doc-string: `keystore`
    /// first (most secure), then `key_env`, then `key_hex` (NOT
    /// recommended). Returns an error if none of the three are set,
    /// or if the chosen source is malformed.
    pub fn from_config(cfg: &WitnessConfig) -> Result<Self, SrRuntimeError> {
        let priv_key = if let Some(keystore_path) = &cfg.keystore {
            let pw_env = cfg.keystore_password_env.as_ref().ok_or_else(|| {
                SrRuntimeError::Config(
                    "witness.keystore_password_env required when witness.keystore is set".into(),
                )
            })?;
            let password = std::env::var(pw_env).map_err(|_| {
                SrRuntimeError::Config(format!("env var '{pw_env}' not set"))
            })?;
            let ks = tron_wallet::Keystore::load_from_file(keystore_path)
                .map_err(|e| SrRuntimeError::Config(format!("load keystore: {e}")))?;
            ks.decrypt(&password)
                .map_err(|e| SrRuntimeError::Config(format!("decrypt keystore: {e}")))?
        } else if let Some(env_name) = &cfg.key_env {
            let hex = std::env::var(env_name).map_err(|_| {
                SrRuntimeError::Config(format!("env var '{env_name}' not set"))
            })?;
            parse_priv_hex(&hex)?
        } else if let Some(hex) = &cfg.key_hex {
            parse_priv_hex(hex)?
        } else {
            return Err(SrRuntimeError::Config(
                "witness config must specify one of: keystore, key_env, key_hex".into(),
            ));
        };
        let witness_address = tron_wallet::address_from_private(&priv_key)
            .map_err(|e| SrRuntimeError::Config(format!("derive address: {e}")))?;
        Ok(Self {
            witness_address,
            witness_priv_key: priv_key,
        })
    }
}

fn parse_priv_hex(s: &str) -> Result<[u8; 32], SrRuntimeError> {
    let s = s.trim().strip_prefix("0x").unwrap_or(s.trim());
    let v = hex::decode(s)
        .map_err(|e| SrRuntimeError::Config(format!("witness key hex decode: {e}")))?;
    if v.len() != 32 {
        return Err(SrRuntimeError::Config(format!(
            "witness key must be 32 bytes, got {}",
            v.len()
        )));
    }
    let mut out = [0u8; 32];
    out.copy_from_slice(&v);
    Ok(out)
}

/// Information about a newly-produced block. Emitted on the
/// `produced_blocks` broadcast channel; per-peer drivers subscribe
/// and forward as a `MessageType::Block` frame.
#[derive(Clone)]
pub struct ProducedBlockNotice {
    pub block_id: tron_types::BlockId,
    pub block_num: i64,
    /// Pre-encoded protobuf bytes — peer drivers just stuff this
    /// directly into a `Frame { ty: Block, payload }`.
    pub encoded: Vec<u8>,
}

/// The SR block-production loop. Constructed once at startup and
/// spawned as a tokio task.
pub struct SrRuntime {
    /// Witness-HA election gate (java `BlockHandleImpl.getState()` →
    /// `BACKUP_IS_NOT_MASTER`). `None` = no backup group configured →
    /// always produce.
    backup: Option<crate::backup::BackupHandle>,
    state: StateBackends,
    blocks_backend: Arc<dyn KvBackend>,
    witness_schedule_backend: Arc<dyn KvBackend>,
    khaos: Arc<KhaosDb>,
    undo_store: BlockUndoStore,
    mempool: Arc<tron_mempool::TxMempool>,
    identity: SrIdentity,
    #[cfg(feature = "private-network")]
    private_identities: Vec<SrIdentity>,
    #[cfg(feature = "private-network")]
    private_leadership: Option<Arc<crate::sync::SyncLeadership>>,
    /// Outbound channel — per-peer drivers subscribe and forward.
    produced_tx: broadcast::Sender<ProducedBlockNotice>,
    max_txs_per_block: usize,
    metrics: Option<Arc<tron_rpc::Metrics>>,
    /// `vm.*` executor knobs (saveInternalTx / vmTrace etc.). Threaded
    /// through to `execute_block_with_undo_and_config` so SR-produced
    /// blocks record traces the same way peer-applied blocks do.
    exec_config: tron_executor::ExecConfig,
    /// Optional shared snapshot coordinator. When attached, SR's
    /// `try_produce` applies its own produced block through
    /// `SnapshotStack::apply_block`, sharing the layer stack and
    /// horizon with any SyncDrivers using the same coordinator. The
    /// coordinator's internal mutex serialises SR's apply against
    /// every peer-driver apply, eliminating the multi-producer race
    /// window. When `None`, SR falls back to the legacy
    /// `BlockUndoStore`-driven apply path.
    snapshot_stack: Option<crate::storage::SnapshotStack>,
    /// Optional cross-store checkpoint manifest. Only used on the
    /// fallback BlockUndoStore path (when no snapshot stack is
    /// attached); the snapshot-stack path provides cross-store
    /// atomicity via its own checkpoint flow.
    checkpoint: Option<tron_chainbase::CheckPointV2>,
    /// Optional WebSocket pubsub broker. When set, every produced
    /// block fires a `newHeads` notification to subscribers.
    pubsub: Option<Arc<tron_rpc::PubSubBroker>>,
    /// Optional address-history index hook — SR-produced blocks
    /// persist their transaction-info + wake the follower, same as
    /// sync-applied blocks (see `crate::index_hook`).
    index_hook: Option<Arc<crate::index_hook::IndexHook>>,
}

impl SrRuntime {
    /// Private-only keyring: one scheduler, one mempool and one serial writer.
    /// Real scheduled witness selection and DPoS solidification remain unchanged.
    #[cfg(feature = "private-network")]
    pub(crate) fn with_private_identities(mut self, identities: Vec<SrIdentity>) -> Self {
        self.private_identities = identities;
        self
    }
    #[cfg(feature = "private-network")]
    pub(crate) fn with_private_apply_lock(
        mut self,
        leadership: Arc<crate::sync::SyncLeadership>,
    ) -> Self {
        self.private_leadership = Some(leadership);
        self
    }

    /// Attach the witness-HA election handle — production is skipped
    /// while this node isn't the backup-group MASTER.
    pub fn with_backup(mut self, backup: crate::backup::BackupHandle) -> Self {
        self.backup = Some(backup);
        self
    }

    /// Construct a fresh runtime. The returned `produced_tx` is the
    /// channel that per-peer drivers must subscribe to; clones are
    /// cheap (tokio broadcast handles are `Arc`-backed internally).
    pub fn new(
        state: StateBackends,
        blocks_backend: Arc<dyn KvBackend>,
        witness_schedule_backend: Arc<dyn KvBackend>,
        khaos: Arc<KhaosDb>,
        undo_store: BlockUndoStore,
        mempool: Arc<tron_mempool::TxMempool>,
        identity: SrIdentity,
        max_txs_per_block: usize,
    ) -> Self {
        let (produced_tx, _) = broadcast::channel(BROADCAST_CHANNEL_CAPACITY);
        Self {
            state,
            blocks_backend,
            witness_schedule_backend,
            khaos,
            undo_store,
            mempool,
            identity,
            #[cfg(feature = "private-network")]
            private_identities: Vec::new(),
            #[cfg(feature = "private-network")]
            private_leadership: None,
            produced_tx,
            max_txs_per_block,
            metrics: None,
            exec_config: tron_executor::ExecConfig::default(),
            snapshot_stack: None,
            checkpoint: None,
            pubsub: None,
            index_hook: None,
            backup: None,
        }
    }

    /// Attach a cross-store [`tron_chainbase::CheckPointV2`]. Only
    /// takes effect on the BlockUndoStore path (no snapshot stack).
    pub fn with_checkpoint(mut self, cp: tron_chainbase::CheckPointV2) -> Self {
        self.checkpoint = Some(cp);
        self
    }

    /// Attach a WebSocket pubsub broker so produced blocks publish
    /// `newHeads` notifications.
    pub fn with_pubsub(mut self, broker: Arc<tron_rpc::PubSubBroker>) -> Self {
        self.pubsub = Some(broker);
        self
    }

    /// Attach the address-history index hook (see `crate::index_hook`).
    pub fn with_index_hook(mut self, hook: Arc<crate::index_hook::IndexHook>) -> Self {
        self.index_hook = Some(hook);
        self
    }

    /// Attach a Prometheus metrics sink. When set, produced-block
    /// events bump a counter (operators expect this for SR
    /// monitoring).
    pub fn with_metrics(mut self, metrics: Arc<tron_rpc::Metrics>) -> Self {
        self.metrics = Some(metrics);
        self
    }

    /// Override the executor [`tron_executor::ExecConfig`]. The runtime
    /// threads parsed `vm.*` knobs in here so SR-produced blocks record
    /// per-frame traces according to operator config (default off).
    pub fn with_exec_config(mut self, config: tron_executor::ExecConfig) -> Self {
        self.exec_config = config;
        self
    }

    /// Attach the shared [`crate::storage::SnapshotStack`] so SR's
    /// own block apply participates in the coordinator's layer
    /// stack (instead of writing directly to root). Required for
    /// SR + multi-peer reorg parity.
    pub fn with_snapshot_stack(mut self, stack: crate::storage::SnapshotStack) -> Self {
        self.snapshot_stack = Some(stack);
        self
    }

    /// Get a fresh subscriber for the produced-blocks channel. Each
    /// per-peer driver task calls this once at startup and `recv`s
    /// in its select loop.
    pub fn subscribe(&self) -> broadcast::Receiver<ProducedBlockNotice> {
        self.produced_tx.subscribe()
    }

    /// Get the broadcast sender so the runtime can be moved into a
    /// task while the per-peer drivers still subscribe. Returns a
    /// clone — `Sender::subscribe()` works on the clone.
    pub fn subscribe_handle(&self) -> broadcast::Sender<ProducedBlockNotice> {
        self.produced_tx.clone()
    }

    /// Run one production attempt synchronously without spinning up
    /// the ticker loop. Intended for integration tests. Production
    /// code should `spawn` [`run`] instead, which drives this from a
    /// 500ms tokio interval.
    ///
    /// [`run`]: SrRuntime::run
    pub fn try_produce_for_test(
        &self,
        last_produced_slot: i64,
    ) -> Result<Option<ProducedBlockNotice>, SrRuntimeError> {
        let result = self.try_produce(last_produced_slot)?;
        if let Some(notice) = &result {
            // Also push through the broadcast channel so test
            // subscribers see the same flow production would.
            let _ = self.produced_tx.send(notice.clone());
        }
        Ok(result)
    }

    /// One attempt as if begun at the monotonic instant `started` with the
    /// wall clock as it is now: an attempt that waited (for the writer
    /// fence, say) from `started` on. For tests of the selection share.
    pub fn try_produce_started_for_test(
        &self,
        last_produced_slot: i64,
        started: std::time::Instant,
    ) -> Result<Option<ProducedBlockNotice>, SrRuntimeError> {
        let waited = started.elapsed().as_millis() as i64;
        self.try_produce_from(last_produced_slot, current_time_ms() - waited, started)
    }

    /// Test-only handle to the mempool.
    pub fn mempool_handle_for_test(&self) -> Arc<tron_mempool::TxMempool> {
        self.mempool.clone()
    }

    /// Run the production loop until `shutdown` fires. Polls every
    /// 500ms. Designed to be spawned as `tokio::spawn(runtime.run(rx))`.
    pub async fn run(self, mut shutdown: broadcast::Receiver<()>) {
        info!(
            witness = %tron_crypto::base58check::encode_address(&self.identity.witness_address),
            "SR runtime started"
        );
        // Track the last absolute slot we produced for; prevents
        // emitting two blocks for the same slot if the poll catches
        // the boundary twice in one slot.
        let mut last_produced_slot: i64 = i64::MIN;
        let mut ticker = tokio::time::interval(Duration::from_millis(500));
        loop {
            tokio::select! {
                _ = shutdown.recv() => {
                    info!("SR runtime shutting down");
                    break;
                }
                _ = ticker.tick() => {
                    match self.try_produce(last_produced_slot) {
                        Ok(Some(notice)) => {
                            last_produced_slot = notice.block_num;
                            // Best-effort broadcast — `send` errors only if
                            // there are no live receivers, which happens
                            // before any peer driver attaches. We log at
                            // debug to avoid noise during boot.
                            if let Err(e) = self.produced_tx.send(notice.clone()) {
                                debug!(error = %e, "no subscribers for produced-blocks channel");
                            }
                            info!(
                                block_num = notice.block_num,
                                hash = %hex::encode(&notice.block_id.as_bytes()[..8]),
                                "produced block"
                            );
                            if let Some(m) = &self.metrics {
                                m.inc_blocks_applied();
                                m.inc_sr_blocks_produced();
                                m.set_head_block_number(notice.block_num);
                            }
                        }
                        Ok(None) => {
                            // Not our slot, or no head yet. Continue.
                        }
                        Err(e) => {
                            warn!(error = %e, "SR runtime produce attempt failed");
                            if let Some(m) = &self.metrics {
                                m.inc_sr_produce_failures();
                            }
                        }
                    }
                }
            }
        }
    }

    /// One production attempt. Returns `Ok(Some(notice))` when a
    /// block was produced; `Ok(None)` when this isn't our slot (or
    /// we can't determine ownership yet); `Err(_)` on a true
    /// failure (apply failed, mempool drain failed, etc.).
    fn try_produce(
        &self,
        last_produced_slot: i64,
    ) -> Result<Option<ProducedBlockNotice>, SrRuntimeError> {
        // The wall clock and the monotonic one read together, before any
        // wait: the producer's share of the slot is counted from here.
        let started = std::time::Instant::now();
        self.try_produce_from(last_produced_slot, current_time_ms(), started)
    }

    // Deterministic time injection for consensus tests. Production always
    // passes the actual clock above and never advances virtual timestamps.
    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn try_produce_at(
        &self,
        last_produced_slot: i64,
        now_ms: i64,
    ) -> Result<Option<ProducedBlockNotice>, SrRuntimeError> {
        self.try_produce_from(last_produced_slot, now_ms, std::time::Instant::now())
    }

    /// One attempt at the wall time `now_ms`, read at the monotonic instant
    /// `started` — both before the writer fence is waited for, so the time
    /// spent waiting and preparing comes out of the share for selection,
    /// not on top of it.
    pub(crate) fn try_produce_from(
        &self,
        last_produced_slot: i64,
        now_ms: i64,
        started: std::time::Instant,
    ) -> Result<Option<ProducedBlockNotice>, SrRuntimeError> {
        // Private production and ordinary peer drivers mutate one ledger.
        // Share their writer fence across head selection, Khaos update,
        // execution, finality and the committed index hook.
        #[cfg(feature = "private-network")]
        let private_leadership = self.private_leadership.clone();
        #[cfg(feature = "private-network")]
        let _private_apply_guard = private_leadership.as_ref().map(|l| l.lock_apply());

        // Witness HA: only the backup-group MASTER may produce (java
        // checks BackupManager status before every attempt).
        if let Some(backup) = &self.backup {
            if !backup.is_master() {
                return Ok(None);
            }
        }

        let dp = DynamicPropertiesStore::new(self.state.dyn_props.clone());

        // Need a head and a genesis time to compute slots.
        let Some(head_num) = dp.latest_block_header_number() else {
            return Ok(None);
        };
        let Some(head_hash_bytes) = dp
            .latest_block_header_hash()
            .map_err(|e| SrRuntimeError::Storage(format!("read head hash: {e}")))?
        else {
            return Ok(None);
        };
        let head_id = tron_types::BlockId::from_raw(head_hash_bytes);
        let Some(head_time) = dp.latest_block_header_timestamp() else {
            return Ok(None);
        };
        let genesis_time = dp.genesis_block_timestamp().unwrap_or(0);
        #[cfg(feature = "private-network")]
        if !self.private_identities.is_empty() && self.khaos.head().is_none() {
            // On restart the producer can run before any peer driver seeds the
            // shared tree. Load the same bounded canonical ancestry window,
            // rather than starting an isolated tree at the next new block.
            let backend = self.state.block_index.as_ref()
                .ok_or_else(|| SrRuntimeError::Storage("private producer block index missing".into()))?;
            let index = BlockIndexStore::new(backend.clone());
            let blocks = BlockStore::new(self.blocks_backend.clone());
            let lowest = index.lowest()?.unwrap_or(head_num);
            let start = head_num.saturating_sub(256).max(lowest);
            let mut chain = Vec::new();
            let mut previous = None;
            for number in start..=head_num {
                let id = index.get(number)?;
                let block = blocks.get(&id)?;
                let raw = block.block_header.as_ref().and_then(|h| h.raw_data.as_ref())
                    .ok_or_else(|| SrRuntimeError::Storage("private ancestry header missing".into()))?;
                let actual = tron_types::block_id_from_block(&block)
                    .map_err(|e| SrRuntimeError::Storage(format!("private ancestry identity: {e:?}")))?;
                if actual != id || raw.number != number
                    || previous.is_some_and(|p: tron_types::BlockId| raw.parent_hash.as_slice() != p.as_bytes()) {
                    return Err(SrRuntimeError::Storage("private canonical ancestry is inconsistent".into()));
                }
                previous = Some(id);
                chain.push(block);
            }
            // A read/hash/link error above leaves the shared tree untouched,
            // so the next attempt can retry the complete canonical window.
            if let Some((first, rest)) = chain.split_first() {
                self.khaos.start(first.clone())
                    .map_err(|e| SrRuntimeError::Storage(format!("seed private fork tree: {e:?}")))?;
                for block in rest {
                    self.khaos.push(block.clone())
                        .map_err(|e| SrRuntimeError::Storage(format!("seed private ancestry: {e:?}")))?;
                }
            }
        }
        // java `consensusDelegate.lastHeadBlockIsMaintenance()` =
        // `getStateFlag() == 1`. When the head block crossed a maintenance
        // boundary `DposSlot.getTime` adds `MAINTENANCE_SKIP_SLOTS`, so both
        // the relative slot (`getSlot`) and the produced block time
        // (`getTime(slot)`) must account for it — without the skip a
        // producer fires for the wrong slot/witness right after maintenance.
        let head_was_maintenance = dp.state_flag() == 1;

        // Compute the relative slot since the head (java `getSlot`).
        let slots_since = slot_from_head(
            now_ms,
            head_time,
            genesis_time,
            head_was_maintenance,
            MAINTENANCE_SKIP_SLOTS,
        );
        if slots_since < 1 {
            // Haven't crossed into the next slot yet.
            return Ok(None);
        }
        // java `getScheduledWitness(slot)` indexes
        // `active[(getAbSlot(headTime) + slot) % size]`; `target_slot` is
        // that `currentSlot`. The maintenance skip is already folded into
        // `slots_since`, so it must NOT be added again here.
        let head_abs_slot = ab_slot(head_time, genesis_time);
        let target_slot = head_abs_slot + slots_since;
        if target_slot <= last_produced_slot {
            // Already produced for this slot this poll-cycle.
            return Ok(None);
        }

        // Load the active witness list.
        let schedule = WitnessScheduleStore::new(self.witness_schedule_backend.clone());
        let active = schedule
            .load_active()
            .map_err(|e| SrRuntimeError::Storage(format!("load active witnesses: {e}")))?
            .unwrap_or_default();
        if active.is_empty() {
            // No active witnesses loaded yet — chain is pre-genesis
            // maintenance or schedule isn't populated. Skip.
            return Ok(None);
        }

        // Whose slot is it?
        let scheduled = scheduled_witness(target_slot, &active);
        #[cfg(feature = "private-network")]
        let identity = if self.private_identities.is_empty() {
            &self.identity
        } else {
            let Some(identity) = self.private_identities.iter().find(|i| i.witness_address == scheduled) else {
                return Ok(None);
            };
            identity
        };
        #[cfg(not(feature = "private-network"))]
        let identity = &self.identity;
        if scheduled != identity.witness_address { return Ok(None); }

        // The block's timestamp is java's `dposSlot.getTime(slot)`: the
        // head timestamp aligned DOWN to the 3s grid, plus
        // `(slots_since + maintenance_skip) * interval`. We use the slot
        // time (not `now_ms`) so produced timestamps land exactly on the
        // schedule grid, and route through `slot_time_ms` so the
        // maintenance skip + head alignment match java byte-for-byte —
        // the prior `head_time + slots_since * interval` dropped both.
        let block_time = slot_time_ms(
            slots_since,
            head_time,
            genesis_time,
            head_was_maintenance,
            MAINTENANCE_SKIP_SLOTS,
        );

        // The candidates in the order they came (then by id), each tried in
        // its turn on the state the block's accepted prefix leaves
        // (`tron_executor::select_transactions`): a candidate the block would
        // fail is let go, not packed — every peer would refuse the block
        // otherwise. The byte cap is java's: `Manager.generateBlock` keeps a
        // running serialized size against `ChainConstant.BLOCK_SIZE`, seeded
        // with the header-only block, skipping what would overflow it, and
        // every java peer drops a block message larger than `BLOCK_SIZE +
        // 1000`. The count cap is ours. Half the slot is the producer's to
        // look (java `blockProducedTimeOut` 50 %): what it did not reach
        // stays in the pool.
        let mut pending: Vec<tron_mempool::PendingTx> =
            self.mempool.pending_ids().iter().filter_map(|id| self.mempool.get(id)).collect();
        pending.sort_by(|a, b| (a.received_at_ms, a.tx_id).cmp(&(b.received_at_ms, b.tx_id)));
        let candidates: Vec<tron_proto::Transaction> = pending.iter().map(|p| p.tx.clone()).collect();
        let empty_block_size = tron_consensus::producer::assemble_block(
            &head_id,
            head_num + 1,
            block_time,
            &identity.witness_address,
            Vec::new(),
            BLOCK_VERSION,
        )
        .map(|b| b.encoded_len())
        .unwrap_or(0);
        // The share ends 1.5 s after the slot began, counted from the clock
        // pair taken before the fence; once past, no candidate is begun.
        let deadline = selection_deadline(block_time, now_ms, started);
        let limits = tron_executor::SelectionLimits {
            max_transactions: self.max_txs_per_block,
            empty_block_size,
            deadline: Some(deadline),
        };
        let draft = tron_executor::BlockDraft {
            parent: head_id,
            number: head_num + 1,
            timestamp_ms: block_time,
            witness_address: identity.witness_address.as_bytes().to_vec(),
            version: BLOCK_VERSION,
        };
        let selection = tron_executor::select_transactions(
            &self.state,
            &draft,
            &candidates,
            limits,
            &self.exec_config,
            &|tx| producer_gate(tx, head_num, self.state.block_index.as_ref()),
        )
        .map_err(|e| SrRuntimeError::Produce(format!("selection: {e}")))?;
        // The parent the trial was made on is still the head: the fence
        // above covers private production; elsewhere a peer's block applied
        // meanwhile makes this attempt void, the pool untouched.
        let head_now = dp
            .latest_block_header_hash()
            .map_err(|e| SrRuntimeError::Storage(format!("read head hash: {e}")))?;
        if head_now.as_ref().map(|h| h.as_slice()) != Some(head_id.as_bytes().as_slice()) {
            return Err(SrRuntimeError::Produce("the head moved during selection".into()));
        }
        debug!(
            kept = selection.kept.len(),
            dropped = selection.dropped.len(),
            left = selection.left.len(),
            elapsed_ms = selection.elapsed.as_millis() as u64,
            "block selection"
        );
        let txs: Vec<tron_proto::Transaction> = selection.kept.iter().map(|&i| candidates[i].clone()).collect();
        // Pool ids — the pool keys by the WIRE tx id (original raw_data
        // bytes), which for a tx that carried unknown fields differs from a
        // re-hash of the decoded tx assembled into the block.
        let included_ids: Vec<[u8; 32]> = selection.kept.iter().map(|&i| pending[i].tx_id).collect();
        let dropped_ids: Vec<[u8; 32]> = selection.dropped.iter().map(|(i, _)| pending[*i].tx_id).collect();
        // `account_state_root` when `ALLOW_ACCOUNT_STATE_ROOT` is on: the
        // root of exactly the selected block, from the same trial.
        let account_state_root = selection.account_state_root;

        // Produce + sign (with state root if computed).
        let (block, block_id) = tron_consensus::producer::produce_block_with_state_root(
            &head_id,
            head_num + 1,
            block_time,
            &identity.witness_address,
            &identity.witness_priv_key,
            txs,
            BLOCK_VERSION,
            account_state_root,
        )
        .map_err(|e| SrRuntimeError::Produce(format!("{e:?}")))?;

        // Push into KhaosDb first so dedup works against any peer
        // gossip that comes back.
        if let Err(e) = self.khaos.push(block.clone()) {
            // BadNumber / Malformed are not recoverable; Unlinked means
            // the KhaosDb hasn't been seeded yet (first block of the
            // session). The KhaosDb seeder lives in SyncDriver; if
            // we're producing without any peers, start it manually.
            match e {
                tron_consensus::KhaosPushError::Unlinked => {
                    #[cfg(feature = "private-network")]
                    if !self.private_identities.is_empty() {
                        return Err(SrRuntimeError::Storage(
                            "private fork tree is missing the executed parent; refusing unlinked production".into()));
                    }
                    // Try to seed.
                    if self.khaos.head().is_none() {
                        let _ = self.khaos.start(block.clone());
                    }
                }
                other => return Err(SrRuntimeError::Produce(format!("khaos.push: {other:?}"))),
            }
        }

        // Persist to BlockStore + BlockIndex.
        BlockStore::new(self.blocks_backend.clone()).put(&block_id, &block)?;
        if let Some(bi_be) = &self.state.block_index {
            BlockIndexStore::new(bi_be.clone()).put(&block_id)?;
        }
        // Durable before the state commit, which is fsynced per block: a power
        // loss must never leave the head pointer on a block the store lost.
        self.blocks_backend
            .sync_wal()
            .and_then(|()| self.state.block_index.as_ref().map_or(Ok(()), |bi| bi.sync_wal()))
            .map_err(|e| SrRuntimeError::Storage(format!("block store fsync: {e}")))?;

        // Apply state. When the snapshot coordinator is attached,
        // SR's produced block goes through the same layer stack as
        // peer-applied blocks — the coordinator's internal mutex
        // serialises SR's apply against every per-peer SyncDriver
        // apply, eliminating the multi-producer race window. The
        // legacy path (no coordinator) keeps the `BlockUndoStore`
        // undo-log for reorg support.
        let block_num = head_num + 1;
        // Serially, as the trial that selected it ran and as the sync
        // driver applies a block at the tip: Block-STM pays only while
        // catching up, and a block whose transactions share a key (many
        // payments to one receiver) re-executes them over and over — 1000
        // such transfers took 6.3 s in parallel against 30 ms serially,
        // more than the 3 s slot. The two paths are byte-identical.
        let exec_config = tron_executor::ExecConfig { parallel_exec: false, ..self.exec_config };
        let exec_report = match &self.snapshot_stack {
            Some(stack) => {
                let state = &self.state;
                let exec_config = &exec_config;
                let block_ref = &block;
                stack
                    .apply_block(block_num, || {
                        tron_executor::execute_block_with_config(
                            state, block_ref, Some(head_id), exec_config,
                        )
                        .map_err(|e| format!("{e:?}"))
                    })
                    .map_err(SrRuntimeError::Execute)?
            }
            None => match &self.checkpoint {
                Some(cp) => tron_executor::execute_block_with_undo_checkpoint_and_config(
                    &self.state,
                    &block,
                    Some(head_id),
                    &self.undo_store,
                    cp,
                    &exec_config,
                    None,
                )
                .map_err(|e| SrRuntimeError::Execute(format!("{e:?}")))?,
                None => execute_block_with_undo_and_config(
                    &self.state,
                    &block,
                    Some(head_id),
                    &self.undo_store,
                    &exec_config,
                    None,
                )
                .map_err(|e| SrRuntimeError::Execute(format!("{e:?}")))?,
            },
        };

        // The ordinary follower owns DPoS pointer advancement in SyncDriver.
        // A standalone private producer has no follower applying its own blocks,
        // so advance from the same persisted witness evidence before indexing.
        #[cfg(feature = "private-network")]
        if !self.private_identities.is_empty() {
            let active = tron_chainbase::WitnessScheduleStore::new(
                self.witness_schedule_backend.clone()).load_active()?.unwrap_or_default();
            let witnesses = tron_chainbase::WitnessStore::new(self.state.witnesses.clone());
            let latest = active.iter().map(|address| {
                witnesses.get(address).map(|w| w.map(|w| w.latest_block_num).unwrap_or(0))
            }).collect::<Result<Vec<_>, _>>()?;
            if let Some(solid) = tron_consensus::solid_block_from_witnesses(&latest) {
                let dp = DynamicPropertiesStore::new(self.state.dyn_props.clone());
                if solid > dp.latest_solidified_block_num().unwrap_or(0) {
                    dp.save_latest_solidified_block_num(solid);
                    self.state.dyn_props.sync_wal()?;
                    if let Some(metrics) = &self.metrics {
                        metrics.set_solidified_block_number(solid);
                    }
                }
            }
        }

        // The block is applied: now what the trial decided holds. The txs it
        // took leave the pool marked as included, by the pool ids they were
        // taken under; those it let go leave it unmarked, free to come again
        // once their conditions hold. Those it did not reach stay.
        for id in &included_ids {
            self.mempool.remove(id);
        }
        for id in &dropped_ids {
            self.mempool.discard_pending(id);
        }
        if exec_report.tx_results.len() != selection.results.len()
            || exec_report
                .tx_results
                .iter()
                .zip(&selection.results)
                .any(|(applied, tried)| applied.outcome != tried.outcome || applied.receipt.result != tried.receipt.result)
        {
            warn!(block_num, "the applied block's results differ from its trial run");
        }

        // Publish the newly-produced block to WebSocket
        // subscribers — both `newHeads` and per-log `logs`.
        if let Some(broker) = &self.pubsub {
            broker.publish_head(tron_rpc::pubsub::head_event_from_block(
                &block,
                block_id.as_bytes(),
            ));
            let block_hash = *block_id.as_bytes();
            for tx_result in &exec_report.tx_results {
                for (log_index, vm_log) in tx_result.vm_logs.iter().enumerate() {
                    broker.publish_log(tron_rpc::pubsub::log_event_from_vm_log(
                        vm_log,
                        block_num,
                        &block_hash,
                        &tx_result.tx_id,
                        log_index,
                    ));
                }
            }
        }

        // Persist the produced block's transaction-info + wake the
        // index follower (no-op when the index is disabled).
        if let Some(hook) = &self.index_hook {
            hook.on_block_applied(&block, &block_id, &exec_report);
        }

        // Encode for broadcast.
        let encoded = tron_consensus::encode_for_broadcast(&block);
        Ok(Some(ProducedBlockNotice {
            block_id,
            block_num: head_num + 1,
            encoded,
        }))
    }
}

/// The share of a slot the producer has to try candidates: half of it, as
/// java's default `blockProducedTimeOut` (50 % of the 3 s interval).
const SELECTION_SHARE_MS: i64 = 1_500;

/// The instant no candidate is begun after: the slot's start plus the
/// share, on the monotonic clock, from the wall time `now_ms` read at
/// `started`. Already past when the attempt began after the share.
fn selection_deadline(block_time: i64, now_ms: i64, started: std::time::Instant) -> std::time::Instant {
    let left = (block_time + SELECTION_SHARE_MS - now_ms).clamp(0, SELECTION_SHARE_MS);
    started + Duration::from_millis(left as u64)
}

/// The producer's own gates of a candidate, which the executor does not
/// make (java `Manager.processTransaction` / `validateTapos` at
/// generateBlock): exactly one contract, and a TAPOS reference to a block
/// of this chain as of the parent. Without a block index there is no
/// history to check against (tests). Public for the chain in memory
/// (components/memnode), which makes its blocks by the same rules.
pub fn producer_gate(
    tx: &tron_proto::Transaction,
    parent_number: i64,
    block_index: Option<&Arc<dyn KvBackend>>,
) -> tron_executor::Gate {
    use tron_executor::Gate;
    let Some(raw) = tx.raw_data.as_ref() else {
        return Gate::Refuse("transaction has no raw_data".into());
    };
    if raw.contract.len() != 1 {
        return Gate::Refuse(format!("contract size should be exactly 1, actual: {}", raw.contract.len()));
    }
    if let Some(index) = block_index {
        match crate::ref_block::validate_ref_block(raw, parent_number, index) {
            Ok(()) => {}
            Err(e @ crate::ref_block::RefBlockError::Store(_)) => return Gate::Fault(format!("ref_block: {e}")),
            Err(e) => return Gate::Refuse(format!("ref_block: {e}")),
        }
    }
    Gate::Pass
}

fn current_time_ms() -> i64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

#[derive(Debug, thiserror::Error)]
pub enum SrRuntimeError {
    #[error("config: {0}")]
    Config(String),
    #[error("storage: {0}")]
    Storage(String),
    #[error("produce: {0}")]
    Produce(String),
    #[error("execute: {0}")]
    Execute(String),
}

impl From<tron_chainbase::StoreError> for SrRuntimeError {
    fn from(e: tron_chainbase::StoreError) -> Self {
        Self::Storage(e.to_string())
    }
}

impl From<tron_chainbase::KvError> for SrRuntimeError {
    fn from(e: tron_chainbase::KvError) -> Self {
        Self::Storage(e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_priv_hex_accepts_0x_prefix_and_bare() {
        assert!(parse_priv_hex(
            "0x1234567890123456789012345678901234567890123456789012345678901234"
        )
        .is_ok());
        assert!(parse_priv_hex(
            "1234567890123456789012345678901234567890123456789012345678901234"
        )
        .is_ok());
    }

    #[test]
    fn parse_priv_hex_rejects_wrong_length() {
        assert!(parse_priv_hex("0xdeadbeef").is_err());
    }

    #[test]
    fn parse_priv_hex_trims_whitespace() {
        // Useful when reading from a file with a trailing newline.
        let s = "  0x1234567890123456789012345678901234567890123456789012345678901234\n";
        assert!(parse_priv_hex(s).is_ok());
    }

    #[test]
    fn from_config_errors_when_no_source_given() {
        let cfg = WitnessConfig::default();
        let err = SrIdentity::from_config(&cfg).unwrap_err();
        match err {
            SrRuntimeError::Config(msg) => {
                assert!(msg.contains("witness config must specify"));
            }
            other => panic!("expected Config error, got {other:?}"),
        }
    }

    #[test]
    fn from_config_with_inline_hex_derives_correct_address() {
        let cfg = WitnessConfig {
            key_hex: Some(
                "1234567890123456789012345678901234567890123456789012345678901234".into(),
            ),
            ..Default::default()
        };
        let identity = SrIdentity::from_config(&cfg).expect("identity");
        // This is the canonical ALICE keypair used elsewhere in the
        // test suite — the derived address is 412e988a... (TRON form).
        assert_eq!(
            tron_crypto::base58check::encode_address(&identity.witness_address),
            "TEDapYSVvAZ3aYH7w8N9tMEEFKaNKUD5Bp"
        );
    }

    // ────────────────────────────────────────────────────────────
    // LocalWitnessConfig integration (java-tron parity for
    // `localwitness` / `localwitnesskeystore` top-level keys).
    // ────────────────────────────────────────────────────────────

    #[test]
    fn from_node_config_falls_back_to_witness_when_local_is_empty() {
        let local = crate::config::LocalWitnessConfig::default();
        let cfg = WitnessConfig {
            key_hex: Some(
                "1234567890123456789012345678901234567890123456789012345678901234".into(),
            ),
            ..Default::default()
        };
        let identity = SrIdentity::from_node_config(&local, &cfg).expect("identity");
        assert_eq!(
            tron_crypto::base58check::encode_address(&identity.witness_address),
            "TEDapYSVvAZ3aYH7w8N9tMEEFKaNKUD5Bp"
        );
    }

    #[test]
    fn from_node_config_prefers_localwitness_private_keys_over_witness_config() {
        // `localwitness` takes precedence over the WitnessConfig tree.
        // The derived address from the local key (0x1234…234) must
        // appear, NOT the address derived from a different key in
        // WitnessConfig.
        let local = crate::config::LocalWitnessConfig {
            private_keys: vec![
                "1234567890123456789012345678901234567890123456789012345678901234".into(),
            ],
            ..Default::default()
        };
        // Different key in WitnessConfig — must be ignored.
        let cfg = WitnessConfig {
            key_hex: Some(
                "abababababababababababababababababababababababababababababababab".into(),
            ),
            ..Default::default()
        };
        let identity = SrIdentity::from_node_config(&local, &cfg).expect("identity");
        assert_eq!(
            tron_crypto::base58check::encode_address(&identity.witness_address),
            "TEDapYSVvAZ3aYH7w8N9tMEEFKaNKUD5Bp",
            "must derive from localwitness, not WitnessConfig"
        );
    }

    #[test]
    fn from_node_config_rejects_malformed_local_private_key() {
        let local = crate::config::LocalWitnessConfig {
            private_keys: vec!["not-a-hex".into()],
            ..Default::default()
        };
        let cfg = WitnessConfig::default();
        let err = SrIdentity::from_node_config(&local, &cfg).unwrap_err();
        assert!(matches!(err, SrRuntimeError::Config(_)));
    }

    #[test]
    fn from_node_config_with_neither_source_errors_with_witness_required_msg() {
        let local = crate::config::LocalWitnessConfig::default();
        let cfg = WitnessConfig::default();
        let err = SrIdentity::from_node_config(&local, &cfg).unwrap_err();
        match err {
            SrRuntimeError::Config(msg) => {
                assert!(msg.contains("witness config must specify"));
            }
            other => panic!("expected Config error, got {other:?}"),
        }
    }

    #[test]
    fn from_node_config_keystore_path_requires_password_env() {
        // localwitnesskeystore set but `keystore_password_env` is not
        // → clear configuration error before we try to load the file.
        let local = crate::config::LocalWitnessConfig {
            keystores: vec!["/tmp/no-such-keystore.json".into()],
            ..Default::default()
        };
        let cfg = WitnessConfig::default();
        let err = SrIdentity::from_node_config(&local, &cfg).unwrap_err();
        match err {
            SrRuntimeError::Config(msg) => {
                assert!(
                    msg.contains("keystore_password_env"),
                    "should surface missing-password-env error; got: {msg}"
                );
            }
            other => panic!("expected Config error, got {other:?}"),
        }
    }
}
