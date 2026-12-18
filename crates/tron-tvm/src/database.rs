//! Adapter that exposes TRON's state stores as a revm
//! [`Database`](revm::Database) + [`DatabaseCommit`](revm::DatabaseCommit).
//!
//! The cross-format conversions live here so the rest of the interpreter
//! plumbing in [`crate::evm`] doesn't have to think about them:
//!
//! | EVM concept           | TRON concept                                |
//! |-----------------------|---------------------------------------------|
//! | 20-byte `Address`     | 21-byte address (`0x41` prefix + 20 bytes)  |
//! | `U256` `balance` (wei)| `i64` `balance` (sun)                       |
//! | `nonce: u64`          | (no nonce per-account; we always report 0)  |
//! | `code` + `code_hash`  | `Account.code` (raw) + `Account.code_hash`  |
//! |                       | with the bytecode mirrored in `CodeStore`   |
//! | storage slot lookup   | `StorageRowStore::compose_key` (v2 layout)  |
//! | `BLOCKHASH(n)`        | (returns zero for now — Phase 2 follow-up)  |
//!
//! ### Why no nonce
//!
//! TRON transactions are replay-protected by `ref_block_hash` +
//! `ref_block_bytes` + `expiration`, not by a per-account nonce.
//! revm carries a nonce on `AccountInfo`, but for execution purposes
//! it only matters for `CREATE` address derivation. Since TRON's
//! `CreateSmartContract` provides the contract address explicitly
//! (`new_contract.contract_address`), we don't need a real nonce. We
//! always report `nonce = 0` on read and let revm bump it as it likes
//! during execution; the bumped value gets discarded on commit.
//!
//! ### Why v2 storage layout
//!
//! Pre-`ALLOW_TVM_VOTE` contracts (v1) hash the slot before composing
//! the key. Post-vote contracts (v2) compose it directly. For Phase 2,
//! we apply v2 unconditionally — v1 contract storage parity is a
//! follow-up (java-tron reads `ContractCapsule.version` and switches).

use std::cell::RefCell;
use std::collections::HashMap;
use std::sync::Arc;

use revm::context_interface::{TronStorageLoadReport, TronStorageReadKind};
use revm::primitives::{Address as EvmAddress, AddressMap, StorageKey, StorageValue, B256, U256};
use revm::state::{Account, AccountInfo, Bytecode};
use revm::{Database, DatabaseCommit, DatabaseRef};
use tron_chainbase::{
    AccountStore, BlockIndexStore, CodeStore, ContractStore, StorageRowStore, WitnessStore,
};
use tron_crypto::address::{Address as TronAddress, ADDRESS_LENGTH};
use tron_crypto::hash::keccak256;

/// Reader/writer wrapping the stores revm needs to see.
///
/// `block_index` is optional because `BLOCKHASH(n)` is rarely used; many
/// callers (e.g. unit tests) can leave it unset and accept the zero
/// fallback. When set, `BLOCKHASH(n)` returns the real block id for `n`
/// within the EVM's 256-block lookback window.
pub struct TronDatabase {
    pub accounts: Arc<AccountStore>,
    pub code: Arc<CodeStore>,
    pub storage: Arc<StorageRowStore>,
    pub block_index: Option<Arc<BlockIndexStore>>,
    /// Optional ContractStore handle. When attached, storage key
    /// composition reads each contract's `version` field and switches
    /// between v1 (`compose_key_v1`, slot pre-hashed) and v2
    /// (`compose_key`, slot raw). When absent, defaults to v2 — the
    /// safe choice for modern contracts.
    pub contracts: Option<Arc<ContractStore>>,
    // ---- Stores the state-mutating opcode bridges need ----
    //
    // Each opcode (FREEZE / UNFREEZE / VOTEWITNESS / ...) calls the
    // matching actuator primitive, which takes typed-store
    // references. Optional so read-only setups (eth_call,
    // debug_traceCall, unit tests that don't exercise mutations)
    // can omit them — the opcode-bridge methods then fall back to
    // returning 0 (matches the upstream Host default).
    pub dyn_props: Option<Arc<tron_chainbase::DynamicPropertiesStore>>,
    pub votes: Option<Arc<tron_chainbase::VotesStore>>,
    /// Witness registry, consulted by the VOTEWITNESS bridge to reject
    /// votes for addresses that are not SR candidates (java-tron's
    /// `VoteWitnessProcessor.execute` → `repo.getWitness(addr) == null`).
    /// Optional like the other staking stores; when absent the bridge
    /// returns 0 (matches the upstream Host default).
    pub witnesses: Option<Arc<WitnessStore>>,
    pub delegated_resources: Option<Arc<tron_chainbase::DelegatedResourceStore>>,
    /// `DelegatedResourceAccountIndex` — the bidirectional `(from, to)`
    /// delegation index that the DELEGATERESOURCE / UNDELEGATERESOURCE bridges
    /// write (java `DelegateResourceProcessor`/`UnDelegateResourceProcessor`).
    /// RPC-only: never read into any balance/usage/energy/consensus path. When
    /// attached at the executor it is session-wrapped, so the index writes roll
    /// back with a reverted VM frame for free. Optional like the other staking
    /// stores; when `None` the bridges skip the index write entirely.
    pub delegated_resource_account_index:
        Option<Arc<tron_chainbase::DelegatedResourceAccountIndexStore>>,
    pub delegation: Option<Arc<tron_chainbase::DelegationStore>>,
    /// `reward-vi` store backing the `ALLOW_OLD_REWARD_OPT` legacy-reward
    /// fast path inside `withdraw_reward` (VOTEWITNESS / WITHDRAWREWARD /
    /// UNFREEZE bridges settle rewards first). Optional like the other
    /// staking stores; `None` only matters for voters whose reward window
    /// predates the new reward algorithm.
    pub reward_vi: Option<Arc<tron_chainbase::RewardViStore>>,
    /// ABI store -- only consulted by the SELFDESTRUCT commit path
    /// (java-tron `TransactionTrace.deleteContract` removes the
    /// account, code, contract AND abi rows for destroyed contracts).
    pub abi: Option<Arc<tron_chainbase::AbiStore>>,
    /// Multi-delta sibling of `last_balance_delta`: the suicide bridge
    /// can move several balances at once (allowance fold, frozen
    /// transfer, expired-unfreeze credit). Drained by
    /// `tron_take_balance_deltas` after each bridge call.
    pub pending_balance_deltas: Vec<(EvmAddress, i64)>,
    /// Side-channel: each state-mutating `tron_*` bridge sets this
    /// to `(target_addr, signed_delta)` describing the EVM-side
    /// balance change that should be journaled. `Host for Context`
    /// drains it via `tron_take_last_balance_delta` immediately
    /// after the bridge returns and applies the delta via
    /// `journaled_state.balance_incr/decr`. Without this channel the
    /// chainbase commit would clobber the staking-side fields with
    /// a stale account.
    pub last_balance_delta: Option<(EvmAddress, i64)>,
    /// Per-`TronDatabase` (i.e. per-tx) memo of each contract's immutable
    /// `version` field (`true` ⇒ v1 storage layout). Avoids re-reading and
    /// decoding the same contract row on every storage slot a call touches.
    /// `true`/`false` are cached only for contracts that exist; a missing
    /// row is left uncached so a contract created earlier in the same tx is
    /// still observed.
    /// Memoized per contract: `(is_v1_storage_layout, addr_hash)`. `addr_hash`
    /// is java's storage-key prefix source — `sha3(address)` normally, or
    /// `sha3(address ++ trxHash)` for CREATE2 contracts (see
    /// [`StorageRowStore::addr_hash`]). Both inputs (`version`, `trxHash`) are
    /// immutable post-deploy, so caching avoids re-reading the contract row for
    /// every slot of a storage-heavy call.
    version_cache: RefCell<HashMap<TronAddress, (bool, [u8; 32])>>,
    /// Root transaction id (`sha256(raw_data)`) of the tx executing on this
    /// `TronDatabase`. Feeds nested-CREATE address derivation
    /// (`0x41 || sha3omit12(rootTxId || nonce_be8)`). Zero on read-only setups
    /// that never deploy (eth_call), where it is unused.
    pub(crate) root_tx_id: [u8; 32],
    /// Timestamp (ms) of the block this transaction executes in — java's
    /// `Program.getTimestamp()` is this value in seconds. `None` on setups
    /// that never run a state-changing opcode bridge.
    pub(crate) block_timestamp_ms: Option<i64>,
    /// java-tron's per-tx internal-transaction nonce counter
    /// (`Program.nonce`). Starts at 0; the frame layer post-increments it on
    /// every nested CALL (non-precompile) / CREATE / CREATE2 (and, via the
    /// opcode bridges, SELFDESTRUCT + staking ops). A nested CREATE's address
    /// uses the value BEFORE its own bump. One `TronDatabase` per tx ⇒ one
    /// counter per tx.
    pub(crate) create_nonce: u64,
    /// Per-VM-frame rollback log for the staking / SELFDESTRUCT opcode bridges,
    /// shared with the [`crate::trc10::Trc10Inspector`]. Each staking/suicide
    /// write records a reversing entry here BEFORE mutating its store; the
    /// inspector unwinds a frame's subtree on revert. `None` on read-only setups
    /// (eth_call / unit tests) — those have no frame boundaries to unwind, and
    /// the bridges then write through with no journal (matching the historical
    /// store-direct behaviour). See [`crate::staking_journal`].
    pub(crate) staking_journal: Option<crate::staking_journal::SharedStakingJournal>,
    /// Nested CREATE/CREATE2 deploys recorded by the frame layer, keyed by the
    /// EVM contract address → (creator EVM address, is_create2). `commit`
    /// drains this to write each survivor's `SmartContract` row +
    /// `CreatedByContract` / `AccountType::Contract` account fields (java-tron
    /// `Program.createContractImpl`). A create that reverts never reaches
    /// commit, so its entry — though still present here — is simply ignored
    /// (commit only acts on addresses that show up in the committed change set).
    pub(crate) pending_created_contracts: HashMap<EvmAddress, (EvmAddress, bool)>,
    /// The recorded deploys whose address already held an account when the
    /// create began — in the store, or made by a value transfer earlier in the
    /// same transaction. java `createContractImpl` keeps such an account and
    /// only retypes it; every other deploy gets a fresh
    /// `createAccount(addr, "CreatedByContract", Contract)`.
    pub(crate) created_onto_existing: std::collections::HashSet<EvmAddress>,
    /// The journal's TRX balance for the account a staking / voting / reward
    /// bridge is about to run for, handed over just before the call. Used
    /// where java records the in-flight account (the reward settle's account
    /// snapshot).
    pub(crate) in_flight_balance: Option<(EvmAddress, i64)>,
    /// Top-level `CreateSmartContract` deploy address + the version its init
    /// frame executes as. java-tron forces a brand-new CREATE to version 1
    /// (`VMActuator.java:325,415`) under `ALLOW_TVM_COMPATIBLE_EVM`; because
    /// the deploy's `SmartContract` row is not written until commit, a plain
    /// [`tron_contract_version`](crate::TronDatabase) lookup would otherwise
    /// see 0 during the init-code run and (wrongly) forward all gas on a
    /// nested CALL/CREATE. `execute_create` sets this so the deploy frame
    /// retains the 1/64 exactly as java does. `None` for trigger txs.
    pub(crate) top_level_deploy_version: Option<(EvmAddress, i32)>,
    /// `ForkController.pass(VERSION_4_8_2_2)`: the Stake-2.0 deterministic
    /// OutOfTime rules the staking bridges enforce.
    pub(crate) fork_4_8_2_2: bool,
    /// `ALLOW_OPTIMIZE_TVM_STORAGE`: storage rows live under 48-byte keys,
    /// loads consult the new key first, commits migrate legacy rows.
    pub(crate) optimize_tvm_storage: bool,
    /// Proposal 102: reject aliased legacy reads and leave read-only rows unmigrated.
    pub(crate) legacy_read_protection: bool,
    /// `(address, slot, old_key_taken)` the journal set before a cache-miss
    /// load under the optimized scheme (java `Storage.oldKeyTaken`).
    pub(crate) storage_load_hint: RefCell<Option<(EvmAddress, StorageKey, bool)>>,
    /// What the last optimized load decided, for the journal to record.
    pub(crate) storage_load_report: RefCell<Option<TronStorageLoadReport>>,
    /// The transaction's final read kinds (java `Storage.readKinds`), handed
    /// over before `commit` so legacy rows that were read get migrated.
    pub(crate) commit_read_kinds: HashMap<(EvmAddress, StorageKey), TronStorageReadKind>,
    /// The slots the transaction wrote (java's always-dirty `put`).
    pub(crate) commit_written: std::collections::HashSet<(EvmAddress, StorageKey)>,
}

impl TronDatabase {
    pub fn new(
        accounts: Arc<AccountStore>,
        code: Arc<CodeStore>,
        storage: Arc<StorageRowStore>,
    ) -> Self {
        Self {
            accounts,
            code,
            storage,
            block_index: None,
            contracts: None,
            dyn_props: None,
            votes: None,
            witnesses: None,
            delegated_resources: None,
            delegated_resource_account_index: None,
            delegation: None,
            reward_vi: None,
            abi: None,
            pending_balance_deltas: Vec::new(),
            last_balance_delta: None,
            version_cache: RefCell::new(HashMap::new()),
            root_tx_id: [0u8; 32],
            block_timestamp_ms: None,
            create_nonce: 0,
            staking_journal: None,
            pending_created_contracts: HashMap::new(),
            created_onto_existing: std::collections::HashSet::new(),
            in_flight_balance: None,
            top_level_deploy_version: None,
            fork_4_8_2_2: false,
            optimize_tvm_storage: false,
            legacy_read_protection: false,
            storage_load_hint: RefCell::new(None),
            storage_load_report: RefCell::new(None),
            commit_read_kinds: HashMap::new(),
            commit_written: std::collections::HashSet::new(),
        }
    }

    /// Set the stat-based fork and proposal-99 flags this database applies
    /// (`ForkController.pass(VERSION_4_8_2_2)`, `ALLOW_OPTIMIZE_TVM_STORAGE`).
    pub fn with_fork_flags(mut self, fork_4_8_2_2: bool, optimize_tvm_storage: bool) -> Self {
        self.fork_4_8_2_2 = fork_4_8_2_2;
        self.optimize_tvm_storage = optimize_tvm_storage;
        self
    }

    /// java Storage.legacyReadProtection (proposal 102), separate from proposal 99.
    pub fn with_legacy_read_protection(mut self, enabled: bool) -> Self {
        self.legacy_read_protection = enabled;
        self
    }

    /// Mark the top-level `CreateSmartContract` deploy address so its init
    /// frame executes as `version` for the EIP-150 1/64 / GASPRICE gates
    /// (java forces a new CREATE to version 1 under `ALLOW_TVM_COMPATIBLE_EVM`).
    pub fn with_top_level_deploy_version(mut self, address: EvmAddress, version: i32) -> Self {
        self.top_level_deploy_version = Some((address, version));
        self
    }

    /// Attach the shared per-frame staking/suicide rollback journal (the same
    /// handle the [`crate::trc10::Trc10Inspector`] holds). When set, the
    /// staking/suicide bridges snapshot each affected row / weight delta into
    /// it before writing, so a reverted VM frame can discard them.
    pub fn with_staking_journal(
        mut self,
        journal: crate::staking_journal::SharedStakingJournal,
    ) -> Self {
        self.staking_journal = Some(journal);
        self
    }

    /// Set the root transaction id used for nested-CREATE address derivation.
    /// Must be the same `sha256(raw_data)` tx id the executor computes for the
    /// transaction whose VM call this `TronDatabase` backs.
    pub fn with_root_tx_id(mut self, tx_id: [u8; 32]) -> Self {
        self.root_tx_id = tx_id;
        self
    }

    /// Set the timestamp of the block being executed (see the field).
    pub fn with_block_timestamp_ms(mut self, timestamp_ms: i64) -> Self {
        self.block_timestamp_ms = Some(timestamp_ms);
        self
    }

    /// The journal balance handed over for `address` before the running
    /// bridge call, if it was (see `in_flight_balance`).
    pub(crate) fn in_flight_balance_of(&self, address: &EvmAddress) -> Option<i64> {
        self.in_flight_balance
            .filter(|(noted, _)| noted == address)
            .map(|(_, balance)| balance)
    }

    /// java `getTimestamp().longValue() * 1000`: the executing block's
    /// timestamp cut to whole seconds, as the reward withdrawal of the
    /// WITHDRAWREWARD opcode and of SELFDESTRUCT stamps it into
    /// `latest_withdraw_time`. It is the block being applied, not the stored
    /// head, which is still the previous block while a block executes. Falls
    /// back to `head_ms` when no block was given.
    pub(crate) fn program_timestamp_ms(&self, head_ms: i64) -> i64 {
        (self.block_timestamp_ms.unwrap_or(head_ms) / 1000) * 1000
    }

    /// Advance the per-tx internal-transaction nonce counter by one — call once
    /// per java-tron `Program.increaseNonce`. Used by the staking / SELFDESTRUCT
    /// opcode bridges, which each create one (or, when they auto-withdraw an
    /// expired unfreeze, two) internal transactions java assigns nonces to. The
    /// frame layer bumps for nested CALL/CREATE separately. Only the cumulative
    /// count matters (a later nested CREATE's address reads it); ordering within
    /// a single opcode is irrelevant since no CREATE interleaves.
    pub(crate) fn note_internal_tx_nonce(&mut self) {
        self.create_nonce += 1;
    }

    /// Attach the ABI store (SELFDESTRUCT contract-row cleanup).
    pub fn with_abi(mut self, abi: Arc<tron_chainbase::AbiStore>) -> Self {
        self.abi = Some(abi);
        self
    }

    /// Attach the `reward-vi` store (legacy-reward `ALLOW_OLD_REWARD_OPT`
    /// fast path inside reward settlement).
    pub fn with_reward_vi(mut self, reward_vi: Arc<tron_chainbase::RewardViStore>) -> Self {
        self.reward_vi = Some(reward_vi);
        self
    }

    /// Attach a [`BlockIndexStore`] so `BLOCKHASH(n)` returns real hashes.
    pub fn with_block_index(mut self, block_index: Arc<BlockIndexStore>) -> Self {
        self.block_index = Some(block_index);
        self
    }

    /// Attach a [`ContractStore`] so storage-key composition uses the
    /// right layout for v1 vs v2 contracts.
    pub fn with_contracts(mut self, contracts: Arc<ContractStore>) -> Self {
        self.contracts = Some(contracts);
        self
    }

    /// Attach the stores the state-mutating Stake 1.0/2.0 opcode
    /// bridges need (FREEZE / UNFREEZE / VOTEWITNESS /
    /// WITHDRAWREWARD / FREEZEBALANCEV2 / UNFREEZEBALANCEV2 /
    /// CANCELALLUNFREEZEV2 / WITHDRAWEXPIREUNFREEZE /
    /// DELEGATERESOURCE / UNDELEGATERESOURCE). Without these, every
    /// state-mutating opcode pushes 0 (matches the upstream Host
    /// default).
    pub fn with_staking_stores(
        mut self,
        dyn_props: Arc<tron_chainbase::DynamicPropertiesStore>,
        votes: Option<Arc<tron_chainbase::VotesStore>>,
        delegated_resources: Arc<tron_chainbase::DelegatedResourceStore>,
        delegation: Arc<tron_chainbase::DelegationStore>,
    ) -> Self {
        self.dyn_props = Some(dyn_props);
        self.votes = votes;
        self.delegated_resources = Some(delegated_resources);
        self.delegation = Some(delegation);
        self
    }

    /// Attach the `DelegatedResourceAccountIndex` store so the
    /// DELEGATERESOURCE / UNDELEGATERESOURCE opcode bridges keep the
    /// bidirectional RPC index in sync with java-tron. When absent, the
    /// bridges skip the index write (matching read-only / unit-test setups).
    pub fn with_delegated_resource_index(
        mut self,
        index: Arc<tron_chainbase::DelegatedResourceAccountIndexStore>,
    ) -> Self {
        self.delegated_resource_account_index = Some(index);
        self
    }

    /// Attach the witness registry so the VOTEWITNESS bridge can reject
    /// votes for non-SR-candidate addresses (java-tron's
    /// `VoteWitnessProcessor.execute` witness-existence check).
    pub fn with_witnesses(mut self, witnesses: Arc<WitnessStore>) -> Self {
        self.witnesses = Some(witnesses);
        self
    }

    /// Compose a storage-row key for the given contract address + slot,
    /// matching java-tron's `Storage`/`RepositoryImpl.getStorage` exactly:
    /// the 16-byte key prefix is `sha3(address)` normally but
    /// `sha3(address ++ trxHash)` for a CREATE2-deployed contract (one whose
    /// `SmartContract.trxHash` is set), and the slot is hashed first only for
    /// v1 (`version == 1`, pre-`ALLOW_TVM_VOTE`) contracts. Missing the trxHash
    /// prefix points every CREATE2 contract's storage (e.g. all DEX pairs) at
    /// the wrong key, so reads come back zero — invisible on self-synced state
    /// (we wrote AND read at the wrong prefix) but fatal against a real
    /// java-tron snapshot.
    pub(crate) fn compose_storage_key(&self, addr: &TronAddress, slot: &[u8; 32]) -> [u8; 32] {
        let (is_v1, ah) = self.storage_key_parts(addr);
        StorageRowStore::compose_key_with_addr_hash(&ah, slot, is_v1)
    }

    /// `(is_v1_layout, addr_hash)` for `addr` — the two inputs every row key
    /// of the contract derives from.
    fn storage_key_parts(&self, addr: &TronAddress) -> (bool, [u8; 32]) {
        // A contract CREATE2-deployed earlier in THIS tx isn't in the
        // ContractStore until commit, but java's in-memory deposit already
        // addresses its storage with the trxHash (= this tx's root id) prefix.
        let evm = tron_to_evm_address(addr);
        if let Some((_creator, is_create2)) = self.pending_created_contracts.get(&evm) {
            let trx_hash: &[u8] = if *is_create2 { &self.root_tx_id } else { &[] };
            // Nested creates are version 0 → v2 (raw slot).
            return (false, StorageRowStore::addr_hash(addr, trx_hash));
        }
        if let Some(contracts) = &self.contracts {
            let cached = self.version_cache.borrow().get(addr).copied();
            return match cached {
                Some(v) => v,
                None => match contracts.get(addr) {
                    Ok(Some(c)) => {
                        let v1 = c.version == 1;
                        let ah = StorageRowStore::addr_hash(addr, &c.trx_hash);
                        self.version_cache.borrow_mut().insert(*addr, (v1, ah));
                        (v1, ah)
                    }
                    // Not found / read error → plain prefix + v2, and don't
                    // cache (a contract created later in this tx must still be
                    // observed once its row lands).
                    _ => (false, StorageRowStore::addr_hash(addr, &[])),
                },
            };
        }
        // No ContractStore attached (read-only / test setups): plain v2.
        (false, StorageRowStore::addr_hash(addr, &[]))
    }

    /// java `Storage.getOptimized` for a journal cache miss under
    /// `ALLOW_OPTIMIZE_TVM_STORAGE`: the 48-byte row wins (a stored zero reads
    /// as empty and pins the slot there), a legacy key another slot already
    /// claimed reads as empty without being cached, otherwise the legacy row
    /// is read and marked for migration. The decision is left in
    /// `storage_load_report` for the journal.
    fn storage_optimized(
        &self,
        address: EvmAddress,
        index: StorageKey,
    ) -> Result<StorageValue, <Self as DatabaseRef>::Error> {
        let tron_addr = evm_to_tron_address(&address);
        let slot: [u8; 32] = index.to_be_bytes();
        let (is_v1, ah) = self.storage_key_parts(&tron_addr);
        let old_key_taken = self
            .storage_load_hint
            .borrow_mut()
            .take()
            .filter(|(a, k, _)| *a == address && *k == index)
            .map(|(_, _, taken)| taken)
            .unwrap_or(false);
        let mut report = TronStorageLoadReport {
            address,
            key: index,
            kind: None,
            own_old_key: false,
            uncached: false,
            out_of_time: false,
        };
        let new_key = StorageRowStore::new_row_key(&ah, &slot);
        let value = if let Some(raw) = self.storage.get_raw(&new_key)? {
            report.kind = Some(TronStorageReadKind::New);
            if raw.iter().all(|b| *b == 0) {
                StorageValue::ZERO
            } else {
                report.own_old_key = true;
                storage_word(&raw)
            }
        } else if old_key_taken {
            if self.legacy_read_protection {
                let old = StorageRowStore::compose_key_with_addr_hash(&ah, &slot, is_v1);
                report.out_of_time = self.storage.get(&old)?.is_some();
            }
            report.uncached = true;
            StorageValue::ZERO
        } else if let Some(raw) = self
            .storage
            .get(&StorageRowStore::compose_key_with_addr_hash(&ah, &slot, is_v1))?
        {
            report.kind = Some(TronStorageReadKind::Old);
            report.own_old_key = true;
            storage_word(&raw)
        } else {
            report.kind = Some(TronStorageReadKind::Empty);
            StorageValue::ZERO
        };
        *self.storage_load_report.borrow_mut() = Some(report);
        Ok(value)
    }
}

#[derive(Debug, thiserror::Error)]
pub enum TronDbError {
    #[error("chainbase store: {0}")]
    Store(#[from] tron_chainbase::StoreError),
}

impl revm::database_interface::DBErrorMarker for TronDbError {}

// =============================================================================
// Address conversion
// =============================================================================

/// 20-byte EVM address → 21-byte TRON address (prepends 0x41).
pub fn evm_to_tron_address(addr: &EvmAddress) -> TronAddress {
    let mut buf = [0u8; ADDRESS_LENGTH];
    buf[0] = 0x41;
    buf[1..].copy_from_slice(addr.as_slice());
    TronAddress::from_raw(buf)
}

/// 21-byte TRON address → 20-byte EVM address (strips 0x41 prefix).
pub fn tron_to_evm_address(addr: &TronAddress) -> EvmAddress {
    EvmAddress::from_slice(&addr.as_bytes()[1..])
}

// =============================================================================
// DatabaseRef (reads, &self) — and Database via blanket impl
// =============================================================================

impl DatabaseRef for TronDatabase {
    type Error = TronDbError;

    fn basic_ref(&self, address: EvmAddress) -> Result<Option<AccountInfo>, Self::Error> {
        let tron_addr = evm_to_tron_address(&address);
        let Some(account) = self.accounts.get(&tron_addr)? else {
            return Ok(None);
        };

        // TRON balance is in sun (i64); revm uses U256. The i64 → U256 cast
        // is lossless because i64 is always non-negative for valid accounts.
        let balance = U256::from(account.balance.max(0) as u64);

        // java-tron stores contract RUNTIME code in the `code` store keyed by
        // the contract ADDRESS (`RepositoryImpl.getCode`/`saveCode`), NOT by
        // code_hash. Load it by address and return it inline so revm uses it
        // directly — this is what lets java snapshot contracts execute, since
        // their `Account.code_hash` is frequently empty (the VM would otherwise
        // resolve KECCAK_EMPTY → no code → empty execution).
        let code_bytes = self.code.get(tron_addr.as_bytes())?.unwrap_or_default();
        let (code, code_hash) = if code_bytes.is_empty() {
            // No address-keyed code. Fall back to the account's code_hash so
            // revm's `code_by_hash` can still resolve code this node wrote
            // under the legacy hash key (pre-address-keying deploys); empty
            // hash ⇒ a plain account.
            let h = if account.code_hash.len() == 32 {
                B256::from_slice(&account.code_hash)
            } else {
                revm::primitives::KECCAK_EMPTY
            };
            (None, h)
        } else {
            let h = code_hash(&code_bytes);
            (Some(Bytecode::new_legacy(code_bytes.into())), h)
        };

        Ok(Some(AccountInfo {
            balance,
            nonce: 0,
            code_hash,
            code,
            account_id: None,
        }))
    }

    fn code_by_hash_ref(&self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        if code_hash == revm::primitives::KECCAK_EMPTY {
            return Ok(Bytecode::default());
        }
        let bytes = self.code.get(code_hash.as_slice())?.unwrap_or_default();
        Ok(Bytecode::new_legacy(bytes.into()))
    }

    fn storage_ref(
        &self,
        address: EvmAddress,
        index: StorageKey,
    ) -> Result<StorageValue, Self::Error> {
        if self.optimize_tvm_storage {
            return self.storage_optimized(address, index);
        }
        let tron_addr = evm_to_tron_address(&address);
        let key_bytes: [u8; 32] = index.to_be_bytes();
        let composite = self.compose_storage_key(&tron_addr, &key_bytes);
        let raw = self.storage.get(&composite)?.unwrap_or_default();
        if raw.is_empty() {
            return Ok(StorageValue::ZERO);
        }
        Ok(storage_word(&raw))
    }

    fn block_hash_ref(&self, number: u64) -> Result<B256, Self::Error> {
        // EVM `BLOCKHASH(n)` semantics: returns 0 for n >= current
        // block, n < current - 256, or when no index is attached.
        let Some(index) = &self.block_index else {
            return Ok(B256::ZERO);
        };
        let signed: i64 = match number.try_into() {
            Ok(n) => n,
            Err(_) => return Ok(B256::ZERO),
        };
        // Just read whatever's stored — the caller (revm interpreter)
        // already enforces the 256-block window. If the store has no
        // entry, return zero rather than propagating NotFound.
        match index.get(signed) {
            Ok(id) => Ok(B256::from_slice(id.as_bytes())),
            Err(_) => Ok(B256::ZERO),
        }
    }
}

impl Database for TronDatabase {
    type Error = TronDbError;

    fn basic(&mut self, address: EvmAddress) -> Result<Option<AccountInfo>, Self::Error> {
        self.basic_ref(address)
    }
    fn code_by_hash(&mut self, code_hash: B256) -> Result<Bytecode, Self::Error> {
        self.code_by_hash_ref(code_hash)
    }
    fn storage(
        &mut self,
        address: EvmAddress,
        index: StorageKey,
    ) -> Result<StorageValue, Self::Error> {
        self.storage_ref(address, index)
    }
    fn block_hash(&mut self, number: u64) -> Result<B256, Self::Error> {
        self.block_hash_ref(number)
    }
}

// =============================================================================
// DatabaseCommit (writes)
// =============================================================================

impl DatabaseCommit for TronDatabase {
    fn commit(&mut self, changes: AddressMap<Account>) {
        for (address, account) in changes {
            let tron_addr = evm_to_tron_address(&address);

            // Self-destructed accounts disappear from the AccountStore;
            // their storage rows are intentionally left in place (matches
            // java-tron's behavior — historical state isn't garbage-
            // collected on selfdestruct). That includes the rows this very
            // transaction wrote before the contract destroyed itself: java
            // commits its storage cache (`commitStorageCache`) regardless and
            // only removes the account, code, contract and abi afterwards.
            if account.is_selfdestructed() {
                self.commit_storage(&address, &tron_addr, &account.storage);
                // java-tron `TransactionTrace.deleteContract`: a destroyed
                // contract loses its account, code, SmartContract AND abi
                // rows (storage rows stay -- never GC'd, see above). Without
                // this, a CREATE2 redeploy at the same address would
                // resurrect the old code.
                self.accounts
                    .delete(&tron_addr)
                    .expect("db error in DatabaseCommit::commit deleting selfdestructed account");
                self.code
                    .delete(tron_addr.as_bytes())
                    .expect("db error in DatabaseCommit::commit deleting selfdestructed code");
                if let Some(contracts) = &self.contracts {
                    contracts
                        .delete(&tron_addr)
                        .expect("db error in DatabaseCommit::commit deleting selfdestructed contract");
                }
                if let Some(abi) = &self.abi {
                    abi.delete(&tron_addr)
                        .expect("db error in DatabaseCommit::commit deleting selfdestructed abi");
                }
                continue;
            }

            // Skip accounts that revm loaded but never touched; nothing
            // changed for them — except that under `ALLOW_OPTIMIZE_TVM_STORAGE`
            // a slot merely read from its legacy row is migrated (java
            // `Storage.commitOptimized` runs for every touched `Storage`).
            if !account.is_touched() {
                if self.optimize_tvm_storage {
                    self.commit_storage_optimized(&address, &tron_addr, &account.storage);
                }
                continue;
            }

            // Read existing account (if any) so we preserve TRON-only
            // fields (votes, frozen, asset map, …) across the EVM commit.
            let existing = self.accounts.get(&tron_addr).ok().flatten();
            // Whether the VM is creating this account from nothing — used below
            // to mirror java's `createNormalAccount`, which attaches the
            // default owner+active[id=2] permission to a freshly-created
            // *normal* (non-contract) account when multisig is enabled.
            let is_new_account = existing.is_none();
            let stored_account = existing.clone();
            let mut tron_account = existing.unwrap_or_else(|| tron_proto::Account {
                address: tron_addr.as_bytes().to_vec(),
                ..Default::default()
            });
            // java createNormalAccount/createAccount stamps a freshly-created
            // account with the head-block timestamp (= N-1 during block apply,
            // as getLatestBlockHeaderTimestamp returns until the head advances
            // after the tx loop), matching the standalone TransferActuator.
            // Only on creation — never overwrite an existing account's value.
            //
            // A contract account is the exception: java builds it with
            // `createAccount(addr, name, Contract)` — type, name and address
            // only, no create_time (`AccountCapsule(address, accountName,
            // accountType)`).
            //
            // A recorded create counts only while the journal still marks the
            // account created: a create that reverted leaves its record behind,
            // and the address may afterwards receive value as a plain account.
            let created_contract = self
                .pending_created_contracts
                .get(&address)
                .copied()
                .filter(|_| account.is_created());
            // The deploy landed on an account that was already there (java
            // `createContractImpl`: `getAccount(newAddress) != null`). With no
            // store row that account is the one a value transfer earlier in
            // this transaction created — a normal account, stamped and given
            // its default permissions like any other.
            let onto_existing =
                created_contract.is_some() && self.created_onto_existing.contains(&address);
            if is_new_account && (created_contract.is_none() || onto_existing) {
                tron_account.create_time = self
                    .dyn_props
                    .as_ref()
                    .and_then(|d| d.latest_block_header_timestamp())
                    .unwrap_or(0);
                if onto_existing {
                    if let Some(dyn_props) = &self.dyn_props {
                        tron_chainbase::apply_default_account_permissions(&mut tron_account, dyn_props);
                    }
                }
            }

            // TRON fork: if a nested CREATE/CREATE2 deployed this address (and
            // it survived to commit), mark the account `CreatedByContract` /
            // `AccountType::Contract` — java-tron `Program.createContractImpl`
            // → `deposit.createAccount(addr, "CreatedByContract", Contract)`.
            // type=Contract is consensus-relevant (TransferActuator rejects
            // plain TRX transfers to Contract-type accounts).
            if created_contract.is_some() {
                // A row that is already the in-flight contract account (staked
                // or settled in its own constructor — see `tron_host`) is the
                // account java created fresh for this deploy.
                let in_flight_contract = tron_account.r#type
                    == tron_proto::AccountType::Contract as i32
                    && tron_account.account_name == b"CreatedByContract";
                if !onto_existing {
                    // java built this account with `createAccount(addr,
                    // "CreatedByContract", Contract)` when the create began.
                    // A row a store-direct path wrote for it since (a TRC-10
                    // transfer to the contract under construction) was made
                    // without knowing that, as a normal account: take the
                    // normal-account stamp off again.
                    tron_account.account_name = b"CreatedByContract".to_vec();
                    if !is_new_account && !in_flight_contract {
                        tron_account.create_time = 0;
                        tron_account.owner_permission = None;
                        tron_account.witness_permission = None;
                        tron_account.active_permission.clear();
                    }
                } else if !in_flight_contract {
                    // Deploy onto an address that already had an account (e.g.
                    // a pre-funded CREATE2 address): java keeps the account,
                    // name included, and only does
                    // `updateAccountType(Contract)` + `clearDelegatedResource()`.
                    tron_account.acquired_delegated_frozen_balance_for_bandwidth = 0;
                    tron_account.acquired_delegated_frozen_v2_balance_for_bandwidth = 0;
                    let resource = tron_account.account_resource.get_or_insert_with(Default::default);
                    resource.acquired_delegated_frozen_balance_for_energy = 0;
                    resource.acquired_delegated_frozen_v2_balance_for_energy = 0;
                }
                tron_account.r#type = tron_proto::AccountType::Contract as i32;
            }

            // Balance round-trip: revm balance is U256 in sun. We saturate
            // at i64::MAX which is ~9.2 × 10^18 sun ≈ 9.2 × 10^12 TRX,
            // far above any plausible single-account holding.
            let balance_u128 = account.info.balance.try_into().unwrap_or(u128::MAX);
            tron_account.balance = balance_u128.min(i64::MAX as u128) as i64;

            // Write code if this account has new code attached (CREATE).
            // Use `original_byte_slice` — revm pads bytecode with a
            // trailing STOP for jumpdest-analysis safety, but we want
            // to store the original (un-padded) bytes so the code-hash
            // round-trip matches java-tron and the CodeStore contents
            // are bit-identical.
            // `deployed_code_hash` captures keccak256(runtime_code) for a
            // nested CREATE so the `SmartContract` row written below can carry
            // it (java `saveCode` sets `code_hash = Hash.sha3(code)` under
            // ALLOW_TVM_CONSTANTINOPLE, ON on mainnet).
            let mut deployed_code_hash: Option<Vec<u8>> = None;
            let mut has_new_code = false;
            if let Some(code) = &account.info.code {
                let raw = code.original_byte_slice();
                if !raw.is_empty() {
                    deployed_code_hash = Some(keccak256(raw).to_vec());
                    // Key the runtime code by ADDRESS, matching java-tron's
                    // `RepositoryImpl.saveCode(address, ...)` so a later
                    // `getCode(address)` (and our address-keyed `basic_ref`)
                    // resolves it. (Was keyed by code_hash, which diverged
                    // from java and made snapshot contracts unreadable.)
                    self.code
                        .put(tron_addr.as_bytes(), raw)
                        .expect("db error in DatabaseCommit::commit writing code");
                    // The account row itself carries neither the code nor its
                    // hash: java keeps code in the code store and the hash on
                    // the `SmartContract` row (`RepositoryImpl.saveCode`).
                    has_new_code = true;
                }
            }

            // java parity: a CALL that merely TOUCHES a previously non-existent
            // address WITHOUT any endowment must not create an account. java
            // gates `createAccountIfNotExist` on `endowment > 0`
            // (`Program.callToAddress`, Program.java) for both TRX-value CALLs and
            // TRC-10 `CALLTOKEN`s; a zero-value CALL reaches the callee without
            // ever calling `createNormalAccount`. revm, however, touches the
            // target of every CALL (`transfer_loaded` marks it touched even at
            // zero value), so a zero-value CALL to a fresh address would
            // otherwise persist a phantom account that java never created.
            //
            // The phantom is a cross-tx energy divergence: java charges the 25000
            // `NEW_ACCT_CALL` surcharge on a later value-CALL when the target row
            // is ABSENT (`EnergyCost.isDeadAccount` == `getAccount == null`, not
            // EIP-161 emptiness). A phantom would make us skip that charge.
            //
            // java does NOT implement EIP-161 touched-empty deletion: once an
            // account exists (created via any endowment), it is persisted
            // unconditionally (`RepositoryImpl.commitAccountCache` writes every
            // CREATE/DIRTY row, no empty-account pruning). So the skip must be
            // tight — it fires ONLY for a genuine zero-endowment touch. An account
            // that received TRC-10 assets via `CALLTOKEN` (TRX balance 0 but a
            // non-empty asset map) was created by java's
            // `addTokenBalance -> createAccount` and MUST persist; an
            // asset-optimized account keeps its assets in the separate
            // account-asset store, so import them before judging emptiness.
            // Value-funded accounts (balance > 0), created contracts, and any
            // account with changed storage are persisted; existing accounts are
            // never affected (`is_new_account` is false for them).
            // Env-gated diagnostic (TRON_TRACE_ACCT=<21-byte-tron-addr-hex>): log
            // the commit-time state of the traced address (is_new, balance, inline
            // asset map, whether the empty-account skip below would prune it) so a
            // missing-receiver / pruned-credit divergence can be confirmed at the
            // commit decision. Off by default; a cheap `env::var` check otherwise.
            if let Ok(want) = std::env::var("TRON_TRACE_ACCT") {
                let want = want.trim().trim_start_matches("0x").to_ascii_lowercase();
                let hx = tron_addr
                    .as_bytes()
                    .iter()
                    .map(|b| format!("{b:02x}"))
                    .collect::<String>();
                if !want.is_empty() && hx == want {
                    let txid = self
                        .root_tx_id
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>();
                    eprintln!(
                        "ACCTTRACE COMMIT addr={hx} tx={} is_new={} balance={} code_empty={} \
                         asset_v2={:?} asset_optimized={} touched_storage={}",
                        &txid[..16.min(txid.len())],
                        is_new_account,
                        tron_account.balance,
                        !has_new_code,
                        tron_account.asset_v2,
                        tron_account.asset_optimized,
                        account
                            .storage
                            .values()
                            .any(|s| s.present_value != s.original_value),
                    );
                }
            }

            if is_new_account
                && created_contract.is_none()
                && tron_account.balance == 0
                && !has_new_code
                && {
                    let mut probe = tron_account.clone();
                    tron_chainbase::import_all_asset(&mut probe);
                    probe.asset_v2.values().all(|&v| v == 0)
                        && probe.asset.values().all(|&v| v == 0)
                }
                && !account
                    .storage
                    .values()
                    .any(|s| s.present_value != s.original_value)
            {
                continue;
            }

            // java's `RepositoryImpl.createNormalAccount` attaches the default
            // owner+active[id=2] permission (when ALLOW_MULTI_SIGN is on) to a
            // freshly-created *normal* account — i.e. a plain EOA the VM
            // brought into existence by transferring value to it. Deployed
            // contracts (in `pending_created_contracts`, or anything that now
            // carries code) get no default permission, matching java.
            if is_new_account && created_contract.is_none() && !has_new_code {
                if let Some(dyn_props) = &self.dyn_props {
                    tron_chainbase::apply_default_account_permissions(&mut tron_account, dyn_props);
                }
            }

            // java's `RepositoryImpl.commitAccountCache` stores only accounts
            // the transaction created or changed; one it merely called keeps
            // its row. Storing it again is not neutral: a store rewrites the
            // row in the asset-optimized form, which an account untouched
            // since before that form existed does not have.
            if stored_account.as_ref() != Some(&tron_account) {
                self.accounts
                    .put(&tron_addr, &tron_account)
                    .expect("db error in DatabaseCommit::commit writing account");
            }

            // TRON fork: write the `SmartContract` row for a surviving nested
            // deploy. java-tron `createContractImpl` builds
            // `SmartContract{ contractAddress, consumeUserResourcePercent=100,
            // originAddress=creator, trxHash=rootTxId iff CREATE2, version=1 }`
            // (no ABI/name/bytecode/originEnergyLimit — those stay default; the
            // ABI lives in `AbiStore`, which a nested deploy never populates).
            // `code_hash` is set to keccak256(runtime_code): java `saveCode`
            // (Program.java nested-CREATE -> RepositoryImpl.saveCode) eagerly
            // fills it under ALLOW_TVM_CONSTANTINOPLE (ON on mainnet). No VM
            // impact (EXTCODEHASH recomputes from code bytes) — state-byte +
            // `getcontract` RPC fidelity. Needs the `ContractStore`; read-only
            // setups omit it.
            if let (Some((creator, is_create2)), Some(contracts)) =
                (created_contract, &self.contracts)
            {
                let creator_tron = evm_to_tron_address(&creator);
                let smart_contract = tron_proto::SmartContract {
                    origin_address: creator_tron.as_bytes().to_vec(),
                    contract_address: tron_addr.as_bytes().to_vec(),
                    consume_user_resource_percent: 100,
                    code_hash: deployed_code_hash.clone().unwrap_or_default(),
                    trx_hash: if is_create2 {
                        self.root_tx_id.to_vec()
                    } else {
                        Vec::new()
                    },
                    // version stays 0: java-tron only sets it (to
                    // `getContractVersion`) when ALLOW_TVM_COMPATIBLE_EVM is
                    // active, which is currently OFF on mainnet (verified:
                    // getAllowTvmCompatibleEvm == 0, and live contracts read
                    // back version 0). version 0 also selects the v2 (raw-slot)
                    // storage layout in `compose_storage_key`, which is correct
                    // for every post-ALLOW_TVM_VOTE contract — writing 1 here
                    // would wrongly switch the contract to the v1 pre-hashed
                    // slot layout and corrupt all its storage access.
                    ..Default::default()
                };
                contracts
                    .put(&tron_addr, &smart_contract)
                    .expect("db error in DatabaseCommit::commit writing contract row");
                // java `RepositoryImpl.commitContractCache`: every contract
                // written to the root also gets an ABI row unless one exists
                // (`if (!abiStore.has(key)) abiStore.put(key, new
                // AbiCapsule(contractCapsule))`). A nested deploy has no ABI,
                // so the row is empty — but it is there.
                if let Some(abi) = &self.abi {
                    if !abi
                        .contains(&tron_addr)
                        .expect("db error in DatabaseCommit::commit reading contract abi")
                    {
                        abi.put_raw(&tron_addr, &[])
                            .expect("db error in DatabaseCommit::commit writing contract abi");
                    }
                }
            }

            // Apply storage diffs.
            // Env-gated diagnostic (TRON_SSTORE_TRACE=<evm-addr-hex>): log every committed
            // storage write to a target contract (slot, old→new, root tx) so a silent
            // storage-VALUE divergence vs java can be pinned to the exact tx + op.
            let sstore_trace: Option<[u8; 20]> =
                std::env::var("TRON_SSTORE_TRACE").ok().and_then(|h| {
                    let h = h.trim_start_matches("0x");
                    if h.len() != 40 {
                        return None;
                    }
                    let mut out = [0u8; 20];
                    for i in 0..20 {
                        out[i] = u8::from_str_radix(&h[i * 2..i * 2 + 2], 16).ok()?;
                    }
                    Some(out)
                });
            let hx = |b: &[u8]| -> String { b.iter().map(|x| format!("{x:02x}")).collect() };
            if sstore_trace == Some(address.into_array()) {
                for (slot_key, slot) in &account.storage {
                    if slot.present_value == slot.original_value {
                        continue;
                    }
                    let tx = hx(&self.root_tx_id);
                    eprintln!(
                        "SSTRACE tx={} slot={} old={} new={}",
                        &tx[..16.min(tx.len())],
                        hx(&slot_key.to_be_bytes::<32>()),
                        hx(&slot.original_value.to_be_bytes::<32>()),
                        hx(&slot.present_value.to_be_bytes::<32>()),
                    );
                }
            }
            self.commit_storage(&address, &tron_addr, &account.storage);
        }
    }
}

impl TronDatabase {
    /// The transaction's storage writes for one contract, in the row form the
    /// chain is in (java `Storage.commit` / `commitOptimized`).
    fn commit_storage(
        &self,
        address: &EvmAddress,
        tron_addr: &TronAddress,
        storage: &revm::state::EvmStorage,
    ) {
        if self.optimize_tvm_storage {
            self.commit_storage_optimized(address, tron_addr, storage);
            return;
        }
        for (slot_key, slot) in storage {
            if slot.present_value == slot.original_value {
                continue;
            }
            let slot_bytes: [u8; 32] = slot_key.to_be_bytes();
            let composite = self.compose_storage_key(tron_addr, &slot_bytes);
            let value_bytes: [u8; 32] = slot.present_value.to_be_bytes();
            // java `Storage.commit()`
            // (org.tron.core.vm.program.Storage): a dirty row whose
            // committed value is zero (`new DataWord(row.getValue())
            // .isZero()`) is DELETED, not persisted as a 32-byte-zero row;
            // only a non-zero value is `put`. `U256::is_zero` matches
            // `DataWord.isZero` (all 32 bytes zero). VM reads/refunds are
            // unaffected (an absent row reads back ZERO either way) — this
            // is pure persisted-byte parity.
            if slot.present_value.is_zero() {
                self.storage
                    .delete(&composite)
                    .expect("db error in DatabaseCommit::commit deleting zeroed storage slot");
            } else {
                self.storage
                    .put(&composite, &value_bytes)
                    .expect("db error in DatabaseCommit::commit writing storage slot");
            }
        }
    }
}

// =============================================================================
// Helpers
// =============================================================================

/// Compute the keccak-256 code hash for a piece of bytecode. The result is
/// what gets written to `Account.code_hash` and what
/// [`TronDatabase::code_by_hash`] keys against.
pub fn code_hash(code: &[u8]) -> B256 {
    if code.is_empty() {
        revm::primitives::KECCAK_EMPTY
    } else {
        B256::from(keccak256(code))
    }
}

/// Storage values are stored as 32 big-endian bytes; shorter or longer rows
/// are right-aligned into a word.
fn storage_word(raw: &[u8]) -> StorageValue {
    let mut padded = [0u8; 32];
    let n = raw.len().min(32);
    padded[32 - n..].copy_from_slice(&raw[raw.len() - n..]);
    U256::from_be_bytes(padded)
}

impl TronDatabase {
    /// java `Storage.commitOptimized`: every written slot (java's `put` marks
    /// the row dirty whatever the value) lands under its 48-byte key, zero
    /// included, and drops its legacy row unless the slot was first served by
    /// the 48-byte row or found empty; every slot read from a legacy row is
    /// migrated the same way.
    fn commit_storage_optimized(
        &self,
        address: &EvmAddress,
        tron_addr: &TronAddress,
        storage: &revm::state::EvmStorage,
    ) {
        let (is_v1, ah) = self.storage_key_parts(tron_addr);
        for (slot_key, slot) in storage {
            let dirty = slot.present_value != slot.original_value
                || self.commit_written.contains(&(*address, *slot_key));
            let kind = self.commit_read_kinds.get(&(*address, *slot_key)).copied();
            let migrate = !self.legacy_read_protection
                && !dirty
                && kind == Some(TronStorageReadKind::Old);
            if !dirty && !migrate {
                continue;
            }
            let slot_bytes: [u8; 32] = slot_key.to_be_bytes();
            let value_bytes: [u8; 32] = slot.present_value.to_be_bytes();
            self.storage
                .put_raw(&StorageRowStore::new_row_key(&ah, &slot_bytes), &value_bytes)
                .expect("db error in DatabaseCommit::commit writing optimized storage slot");
            if kind.is_none() || kind == Some(TronStorageReadKind::Old) {
                self.storage
                    .delete(&StorageRowStore::compose_key_with_addr_hash(&ah, &slot_bytes, is_v1))
                    .expect("db error in DatabaseCommit::commit deleting legacy storage slot");
            }
        }
    }
}
