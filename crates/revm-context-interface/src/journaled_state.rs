//! Journaled state trait [`JournalTr`] and related types.

pub mod account;
pub mod entry;

use crate::{
    context::{SStoreResult, SelfDestructResult},
    host::LoadError,
    journaled_state::account::JournaledAccountTr,
    tron_ext::{TronOldKeyClaim, TronStorageReadKind},
    ErasedError,
};
use core::ops::{Deref, DerefMut};
use database_interface::Database;
use primitives::{
    hardfork::SpecId, Address, AddressMap, AddressSet, Bytes, HashSet, Log, StorageKey,
    StorageValue, B256, U256,
};
use state::{Account, AccountInfo, Bytecode};
use std::{borrow::Cow, vec::Vec};
/// Trait that contains database and journal of all changes that were made to the state.
pub trait JournalTr {
    /// Database type that is used in the journal.
    type Database: Database;
    /// State type that is returned by the journal after finalization.
    type State;
    /// Journal account allows modification of account with all needed changes.
    type JournaledAccount<'a>: JournaledAccountTr
    where
        Self: 'a;

    /// Creates new Journaled state.
    ///
    /// Dont forget to set spec_id.
    fn new(database: Self::Database) -> Self;

    /// Returns a mutable reference to the database.
    fn db_mut(&mut self) -> &mut Self::Database {
        self.db_and_state_mut().0
    }

    /// Returns an immutable reference to the database.
    fn db(&self) -> &Self::Database {
        self.db_and_state().0
    }

    /// Return the mutable current Journaled state.
    fn evm_state_mut(&mut self) -> &mut Self::State {
        self.db_and_state_mut().1
    }

    /// Return the current Journaled state.
    fn evm_state(&self) -> &Self::State {
        self.db_and_state().1
    }

    /// Returns immutable reference to the database and state.
    fn db_and_state(&self) -> (&Self::Database, &Self::State);

    /// Returns mutable reference to the database and state.
    fn db_and_state_mut(&mut self) -> (&mut Self::Database, &mut Self::State);

    /// Returns the storage value from Journal state.
    ///
    /// Loads the storage from database if not found in Journal state.
    fn sload(
        &mut self,
        address: Address,
        key: StorageKey,
    ) -> Result<StateLoad<StorageValue>, <Self::Database as Database>::Error> {
        // unwrapping is safe as we only can get DBError
        self.sload_skip_cold_load(address, key, false)
            .map_err(JournalLoadError::unwrap_db_error)
    }

    /// Loads the storage value from Journal state.
    fn sload_skip_cold_load(
        &mut self,
        _address: Address,
        _key: StorageKey,
        _skip_cold_load: bool,
    ) -> Result<StateLoad<StorageValue>, JournalLoadError<<Self::Database as Database>::Error>>;

    /// Stores the storage value in Journal state.
    fn sstore(
        &mut self,
        address: Address,
        key: StorageKey,
        value: StorageValue,
    ) -> Result<StateLoad<SStoreResult>, <Self::Database as Database>::Error> {
        // unwrapping is safe as we only can get DBError
        self.sstore_skip_cold_load(address, key, value, false)
            .map_err(JournalLoadError::unwrap_db_error)
    }

    /// Stores the storage value in Journal state.
    fn sstore_skip_cold_load(
        &mut self,
        _address: Address,
        _key: StorageKey,
        _value: StorageValue,
        _skip_cold_load: bool,
    ) -> Result<StateLoad<SStoreResult>, JournalLoadError<<Self::Database as Database>::Error>>;

    /// Loads transient storage value.
    fn tload(&mut self, address: Address, key: StorageKey) -> StorageValue;

    /// Stores transient storage value.
    fn tstore(&mut self, address: Address, key: StorageKey, value: StorageValue);

    /// Logs the log in Journal state.
    fn log(&mut self, log: Log);

    /// Take logs from journal.
    fn take_logs(&mut self) -> Vec<Log>;

    /// Returns the logs from journal.
    fn logs(&self) -> &[Log];

    /// Marks the account for selfdestruction and transfers all the balance to the target.
    fn selfdestruct(
        &mut self,
        address: Address,
        target: Address,
        skip_cold_load: bool,
    ) -> Result<StateLoad<SelfDestructResult>, JournalLoadError<<Self::Database as Database>::Error>>;

    /// Sets access list inside journal.
    fn warm_access_list(&mut self, access_list: AddressMap<HashSet<StorageKey>>);

    /// Warms the coinbase account.
    fn warm_coinbase_account(&mut self, address: Address);

    /// Warms the precompiles.
    fn warm_precompiles(&mut self, addresses: &AddressSet);

    /// Returns the addresses of the precompiles.
    fn precompile_addresses(&self) -> &AddressSet;

    /// Sets the spec id.
    fn set_spec_id(&mut self, spec_id: SpecId);

    /// TRON fork: effective SELFDESTRUCT-restriction gate (proposal #94
    /// override when set, else the spec-derived EIP-6780 rule).
    fn tron_selfdestruct_restriction_effective(&self) -> bool {
        false
    }

    /// TRON fork: must a precompile's return data be written to memory in
    /// FULL, at the raw return offset, ignoring the caller's return size?
    ///
    /// java-tron's `Program.callToPrecompiledAddress` picks its memory-write
    /// overload on `ALLOW_TVM_SELFDESTRUCT_RESTRICTION` (proposal #94,
    /// `Program.java:1771-1775`). Before #94 it calls `memorySave(int addr,
    /// byte[] value)`, i.e. `memory.write(addr, value, value.length, false)` —
    /// the length is the precompile output's own length and `outDataSize` is
    /// never consulted, so the write both ignores the return window and
    /// extends memory for free (`Memory.extend` has no energy accounting).
    /// From #94 it calls `memorySave(int addr, int allocSize, byte[] value)`,
    /// which truncates to `min(outDataSize, value.length)`.
    ///
    /// Applies to precompile returns ONLY: the regular-call path
    /// (`Program.callToAddress:1185-1191`) uses `memorySaveLimited` in both
    /// eras, which is the truncating, non-extending write.
    ///
    /// Default `false` — every non-TRON host keeps the truncating write.
    fn tron_precompile_full_output_write(&self) -> bool {
        false
    }

    /// TRON fork: should SELFDESTRUCT charge the dead-beneficiary `NEW_ACCT_CALL`
    /// (25000) energy top-up? java adds it only from `ALLOW_ENERGY_ADJUSTMENT`
    /// (#81); pre-#81 there is no top-up. Default `true` preserves upstream
    /// (always-charge) behavior for journals that don't carry the override.
    fn tron_allow_energy_adjustment_effective(&self) -> bool {
        true
    }

    /// TRON fork: the full 256-bit value the `CHAINID` opcode must push when set
    /// (the genesis block id, full 32 bytes pre-#60/#71, truncated after). `None`
    /// → fall back to the `CfgEnv` chain id. See `tron_chain_id_word` cfg field.
    fn tron_chain_id_word(&self) -> Option<U256> {
        None
    }

    /// TRON fork: was `address` created in the current transaction?
    fn tron_account_created_locally(&self, _address: Address) -> bool {
        false
    }

    /// TRON fork: was `address` created by a CREATE/CREATE2 anywhere in this
    /// transaction and has that creation NOT been reverted? Unlike
    /// [`Self::tron_account_created_locally`] (frame-scoped, java
    /// `Repository.isNewContract`) this is the transaction-scoped flag, which
    /// stays set after a successful child frame returns and is cleared when the
    /// creating checkpoint reverts. It models java's in-flight `Repository`
    /// holding the `SmartContract` row from `deposit.createContract` — written
    /// before the init code runs and published to the parent only by
    /// `deposit.commit()` on success. Read by ISCONTRACT.
    fn tron_account_created_in_tx(&self, _address: Address) -> bool {
        false
    }

    /// TRON fork: record that the ROOT frame raised a `TransferException`
    /// (transfer/endowment/self-transfer validation failure). Set by the
    /// executor at the root-return boundary, not by the opcode handler:
    /// `RuntimeImpl.setResultCode` reads the exception off the root
    /// `ProgramResult` alone, so a nested `TransferException` — which
    /// `Program.callToAddress` contains to its own frame — must not colour the
    /// receipt. Read by the executor to surface `contractResult
    /// TRANSFER_FAILED`. Default no-op for journals that don't carry the flag.
    fn tron_mark_transfer_failed(&mut self) {}

    /// TRON fork: did a value-transfer operation raise a `TransferException`
    /// during this transaction? See [`Self::tron_mark_transfer_failed`].
    fn tron_transfer_failed(&self) -> bool {
        false
    }

    /// TRON fork: record that an operation raised a plain
    /// `BytecodeExecutionException` — java's non-`TransferException` failure
    /// flavour, which `VMActuator` follows with `spendAllEnergy()` and
    /// `RuntimeImpl.setResultCode` maps to `contractResult UNKNOWN`. Set by an
    /// opcode handler before it returns a spend-all halt result; read by the
    /// executor to relabel the halt. Default no-op for journals that don't
    /// TRON fork: set the journal's SELFDESTRUCT overrides (restriction
    /// gate + burn-account redirect + the #81 energy-adjustment top-up gate).
    /// Default no-op for journals that don't carry the TRON cfg.
    fn set_tron_selfdestruct_overrides(
        &mut self,
        _restriction: Option<bool>,
        _blackhole: Option<Address>,
        _energy_adjustment: Option<bool>,
    ) {
    }

    /// TRON fork: name the address a top-level `CreateSmartContract` is
    /// deploying, so that [`Self::tron_account_created_locally`] and the
    /// SELFDESTRUCT destroy rule treat it as created in this transaction
    /// (java `Repository.putNewContract`). Default no-op.
    fn set_tron_top_level_deploy(&mut self, _address: Option<Address>) {}

    /// TRON fork: set the full 256-bit `CHAINID` value (see
    /// [`Self::tron_chain_id_word`]). Default no-op.
    fn set_tron_chain_id_word(&mut self, _word: Option<U256>) {}

    /// TRON fork: enable pre-`ENERGY_LIMIT_HARD_FORK` shared-`Storage`
    /// semantics, where a reverting frame's writes to an address a live
    /// ancestor already touched survive the revert (java
    /// `RepositoryImpl.getStorage` aliases the parent's object instead of deep
    /// copying it). Default no-op for journals that don't carry the TRON cfg.
    fn set_tron_shared_storage_across_frames(&mut self, _enabled: bool) {}

    /// TRON fork: `ForkController.pass(VERSION_4_8_2_2)`, the storage alias
    /// check (`pass(VERSION_4_8_2_3)`) and `ALLOW_OPTIMIZE_TVM_STORAGE`.
    fn set_tron_fork_flags(
        &mut self,
        _fork_4_8_2_2: bool,
        _storage_alias_check: bool,
        _optimize_tvm_storage: bool,
    ) {
    }

    /// TRON fork: is `ForkController.pass(VERSION_4_8_2_2)` in effect?
    fn tron_fork_4_8_2_2(&self) -> bool {
        false
    }

    /// TRON fork: is java `Storage.checkAlias` in effect (VERSION_4_8_2_3)?
    fn tron_storage_alias_check(&self) -> bool {
        false
    }

    /// TRON fork: is `ALLOW_OPTIMIZE_TVM_STORAGE` active?
    fn tron_optimize_tvm_storage(&self) -> bool {
        false
    }

    /// TRON fork: java `Repository.markSelfDestruct` — frame-scoped, merged
    /// into the parent on commit, dropped on revert.
    fn tron_mark_selfdestructed(&mut self, _address: Address) {}

    /// TRON fork: java `Repository.isSelfDestructed`.
    fn tron_is_selfdestructed(&self, _address: Address) -> bool {
        false
    }

    /// TRON fork: java `Storage.oldRowKeyOwners.putIfAbsent(oldKey, slot)`.
    fn tron_claim_old_row_key(
        &mut self,
        _old_key: B256,
        _address: Address,
        _key: StorageKey,
    ) -> TronOldKeyClaim {
        TronOldKeyClaim::Claimed
    }

    /// TRON fork: java `Storage.oldKeyTaken`.
    fn tron_old_row_key_taken(&self, _old_key: B256, _address: Address, _key: StorageKey) -> bool {
        false
    }

    /// TRON fork: java `Storage.readKinds.get(slot)`.
    fn tron_storage_read_kind(
        &self,
        _address: Address,
        _key: StorageKey,
    ) -> Option<TronStorageReadKind> {
        None
    }

    /// TRON fork: java `Storage.readKinds.put(slot, kind)` for a first load.
    fn tron_set_storage_read_kind(
        &mut self,
        _address: Address,
        _key: StorageKey,
        _kind: TronStorageReadKind,
    ) {
    }

    /// TRON fork: the transaction's final read kinds, for the storage commit.
    fn tron_take_storage_read_kinds(&mut self) -> Vec<((Address, StorageKey), TronStorageReadKind)> {
        Vec::new()
    }

    /// TRON fork: java `Storage.put` marks the row dirty whatever the value;
    /// record the slot so the optimized commit writes it even unchanged.
    fn tron_mark_storage_written(&mut self, _address: Address, _key: StorageKey) {}

    /// TRON fork: every slot a live frame wrote this transaction.
    fn tron_take_storage_written(&mut self) -> Vec<(Address, StorageKey)> {
        Vec::new()
    }

    /// TRON fork: is `(address, key)` held in the journal's slot cache?
    fn tron_storage_slot_cached(&self, _address: Address, _key: StorageKey) -> bool {
        false
    }

    /// TRON fork: forget a slot the database loaded but java would not have
    /// cached (`Storage.getOptimized` → `oldKeyTaken`).
    fn tron_storage_evict_slot(&mut self, _address: Address, _key: StorageKey) {}

    /// TRON fork: a storage access raised java's deterministic
    /// `OutOfTimeException`; the opcode polls and halts with it.
    fn tron_set_pending_out_of_time(&mut self) {}

    /// TRON fork: clear and return the pending `OutOfTimeException` flag.
    fn tron_take_pending_out_of_time(&mut self) -> bool {
        false
    }

    /// Sets EIP-7708 configuration flags.
    ///
    /// - `disabled`: Whether EIP-7708 (ETH transfers emit logs) is completely disabled.
    /// - `delayed_burn_disabled`: Whether delayed burn logging is disabled. When enabled,
    ///   revm tracks all self-destructed addresses and emits logs for accounts that still
    ///   have remaining balance at the end of the transaction. This can be disabled for
    ///   performance reasons as it requires storing and iterating over all self-destructed
    ///   accounts. When disabled, the logging can be done outside of revm when applying
    ///   accounts to database state.
    fn set_eip7708_config(&mut self, disabled: bool, delayed_burn_disabled: bool);

    /// Touches the account.
    fn touch_account(&mut self, address: Address);

    /// Transfers the balance from one account to another.
    fn transfer(
        &mut self,
        from: Address,
        to: Address,
        balance: U256,
    ) -> Result<Option<TransferError>, <Self::Database as Database>::Error>;

    /// Transfers the balance from one account to another. Assume form and to are loaded.
    fn transfer_loaded(
        &mut self,
        from: Address,
        to: Address,
        balance: U256,
    ) -> Option<TransferError>;

    /// Increments the balance of the account.
    #[deprecated]
    fn caller_accounting_journal_entry(
        &mut self,
        address: Address,
        old_balance: U256,
        bump_nonce: bool,
    );

    /// Increments the balance of the account.
    fn balance_incr(
        &mut self,
        address: Address,
        balance: U256,
    ) -> Result<(), <Self::Database as Database>::Error>;

    /// Decrements the balance of the account, returning `Ok(false)`
    /// if the account had insufficient funds (no mutation happens in
    /// that case). Used by the TRON-fork state-mutating opcode
    /// bridges (`FREEZE` / `FREEZEBALANCEV2`) to reflect the
    /// on-stake balance debit in revm's journaled view.
    fn balance_decr(
        &mut self,
        address: Address,
        balance: U256,
    ) -> Result<bool, <Self::Database as Database>::Error>;

    /// Increments the nonce of the account.
    #[deprecated]
    fn nonce_bump_journal_entry(&mut self, address: Address);

    /// Loads the account.
    fn load_account(
        &mut self,
        address: Address,
    ) -> Result<StateLoad<&Account>, <Self::Database as Database>::Error>;

    /// Loads the account code, use `load_account_with_code` instead.
    #[inline]
    #[deprecated(note = "Use `load_account_with_code` instead")]
    fn load_account_code(
        &mut self,
        address: Address,
    ) -> Result<StateLoad<&Account>, <Self::Database as Database>::Error> {
        self.load_account_with_code(address)
    }

    /// Loads the account with code.
    fn load_account_with_code(
        &mut self,
        address: Address,
    ) -> Result<StateLoad<&Account>, <Self::Database as Database>::Error>;

    /// Loads the account delegated.
    fn load_account_delegated(
        &mut self,
        address: Address,
    ) -> Result<StateLoad<AccountLoad>, <Self::Database as Database>::Error>;

    /// Loads the journaled account.
    #[inline]
    fn load_account_mut(
        &mut self,
        address: Address,
    ) -> Result<StateLoad<Self::JournaledAccount<'_>>, <Self::Database as Database>::Error> {
        self.load_account_mut_skip_cold_load(address, false)
            .map_err(JournalLoadError::unwrap_db_error)
    }

    /// Loads the journaled account.
    fn load_account_mut_skip_cold_load(
        &mut self,
        address: Address,
        skip_cold_load: bool,
    ) -> Result<
        StateLoad<Self::JournaledAccount<'_>>,
        JournalLoadError<<Self::Database as Database>::Error>,
    >;

    /// Loads the journaled account.
    #[inline]
    fn load_account_with_code_mut(
        &mut self,
        address: Address,
    ) -> Result<StateLoad<Self::JournaledAccount<'_>>, <Self::Database as Database>::Error> {
        self.load_account_mut_optional_code(address, true)
    }

    /// Loads the journaled account.
    fn load_account_mut_optional_code(
        &mut self,
        address: Address,
        load_code: bool,
    ) -> Result<StateLoad<Self::JournaledAccount<'_>>, <Self::Database as Database>::Error>;

    /// Sets bytecode with hash. Assume that account is warm.
    fn set_code_with_hash(&mut self, address: Address, code: Bytecode, hash: B256);

    /// Sets bytecode and calculates hash.
    ///
    /// Assume account is warm.
    #[inline]
    fn set_code(&mut self, address: Address, code: Bytecode) {
        let hash = code.hash_slow();
        self.set_code_with_hash(address, code, hash);
    }

    /// Returns account code bytes and if address is cold loaded.
    #[inline]
    fn code(
        &mut self,
        address: Address,
    ) -> Result<StateLoad<Bytes>, <Self::Database as Database>::Error> {
        let a = self.load_account_with_code(address)?;
        // SAFETY: Safe to unwrap as load_code will insert code if it is empty.
        let code = a.info.code.as_ref().unwrap().original_bytes();

        Ok(StateLoad::new(code, a.is_cold))
    }

    /// Gets code hash of account.
    fn code_hash(
        &mut self,
        address: Address,
    ) -> Result<StateLoad<B256>, <Self::Database as Database>::Error> {
        let acc = self.load_account_with_code(address)?;
        if acc.is_empty() {
            return Ok(StateLoad::new(B256::ZERO, acc.is_cold));
        }
        let hash = acc.info.code_hash;
        Ok(StateLoad::new(hash, acc.is_cold))
    }

    /// Called at the end of the transaction to clean all residue data from journal.
    fn clear(&mut self) {
        let _ = self.finalize();
    }

    /// Creates a checkpoint of the current state. State can be revert to this point
    /// if needed.
    fn checkpoint(&mut self) -> JournalCheckpoint;

    /// Commits the changes made since the last checkpoint.
    fn checkpoint_commit(&mut self);

    /// Reverts the changes made since the last checkpoint.
    fn checkpoint_revert(&mut self, checkpoint: JournalCheckpoint);

    /// Creates a checkpoint of the account creation.
    fn create_account_checkpoint(
        &mut self,
        caller: Address,
        address: Address,
        balance: U256,
        spec_id: SpecId,
    ) -> Result<JournalCheckpoint, TransferError>;

    /// Returns the depth of the journal.
    fn depth(&self) -> usize;

    /// Commit current transaction journal and returns transaction logs.
    fn commit_tx(&mut self);

    /// Discard current transaction journal by removing journal entries and logs and incrementing the transaction id.
    ///
    /// This function is useful to discard intermediate state that is interrupted by error and it will not revert
    /// any already committed changes and it is safe to call it multiple times.
    fn discard_tx(&mut self);

    /// Clear current journal resetting it to initial state and return changes state.
    fn finalize(&mut self) -> Self::State;

    /// Loads the account info from Journal state.
    fn load_account_info_skip_cold_load(
        &mut self,
        _address: Address,
        _load_code: bool,
        _skip_cold_load: bool,
    ) -> Result<AccountInfoLoad<'_>, JournalLoadError<<Self::Database as Database>::Error>>;
}

/// Error that can happen when loading account info.
#[derive(Copy, Clone, Debug, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum JournalLoadError<E> {
    /// Database error.
    DBError(E),
    /// Cold load skipped.
    ColdLoadSkipped,
}

/// Journal error on loading of storage or account with Boxed Database error.
pub type JournalLoadErasedError = JournalLoadError<ErasedError>;

impl<E> JournalLoadError<E> {
    /// Returns true if the error is a database error.
    #[inline]
    pub const fn is_db_error(&self) -> bool {
        matches!(self, JournalLoadError::DBError(_))
    }

    /// Returns true if the error is a cold load skipped.
    #[inline]
    pub const fn is_cold_load_skipped(&self) -> bool {
        matches!(self, JournalLoadError::ColdLoadSkipped)
    }

    /// Takes the error if it is a database error.
    #[inline]
    pub fn take_db_error(self) -> Option<E> {
        if let JournalLoadError::DBError(e) = self {
            Some(e)
        } else {
            None
        }
    }

    /// Unwraps the error if it is a database error.
    #[inline]
    pub fn unwrap_db_error(self) -> E {
        if let JournalLoadError::DBError(e) = self {
            e
        } else {
            panic!("Expected DBError");
        }
    }

    /// Converts the error to a load error.
    #[inline]
    pub fn into_parts(self) -> (LoadError, Option<E>) {
        match self {
            JournalLoadError::DBError(e) => (LoadError::DBError, Some(e)),
            JournalLoadError::ColdLoadSkipped => (LoadError::ColdLoadSkipped, None),
        }
    }

    /// Maps the database error to a new error.
    #[inline]
    pub fn map<B, F>(self, f: F) -> JournalLoadError<B>
    where
        F: FnOnce(E) -> B,
    {
        match self {
            JournalLoadError::DBError(e) => JournalLoadError::DBError(f(e)),
            JournalLoadError::ColdLoadSkipped => JournalLoadError::ColdLoadSkipped,
        }
    }
}

impl<E> From<E> for JournalLoadError<E> {
    fn from(e: E) -> Self {
        JournalLoadError::DBError(e)
    }
}

impl<E> From<JournalLoadError<E>> for LoadError {
    fn from(e: JournalLoadError<E>) -> Self {
        match e {
            JournalLoadError::DBError(_) => LoadError::DBError,
            JournalLoadError::ColdLoadSkipped => LoadError::ColdLoadSkipped,
        }
    }
}

/// Transfer and creation result
#[derive(Copy, Clone, Debug, PartialEq, Eq)]
pub enum TransferError {
    /// Caller does not have enough funds
    OutOfFunds,
    /// Overflow in target account
    OverflowPayment,
    /// Create collision.
    CreateCollision,
}

/// SubRoutine checkpoint that will help us to go back from this
#[derive(Debug, Default, Copy, Clone, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct JournalCheckpoint {
    /// Checkpoint to where on revert we will go back to.
    pub log_i: usize,
    /// Checkpoint to where on revert we will go back to and revert other journal entries.
    pub journal_i: usize,
    /// Checkpoint for self-destructed addresses tracking (EIP-7708).
    pub selfdestructed_i: usize,
    /// TRON fork: length of the `markSelfDestruct` log at the checkpoint.
    pub tron_selfdestructed_i: usize,
    /// TRON fork: length of the storage read-kind log at the checkpoint.
    pub tron_read_kind_i: usize,
    /// TRON fork: length of the legacy-row-key owner log at the checkpoint.
    pub tron_owner_i: usize,
    /// TRON fork: length of the written-slot log at the checkpoint.
    pub tron_written_i: usize,
}

/// State load information that contains the data and if the account or storage is cold loaded
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct StateLoad<T> {
    /// Returned data
    pub data: T,
    /// Is account is cold loaded
    pub is_cold: bool,
}

impl<T> Deref for StateLoad<T> {
    type Target = T;

    fn deref(&self) -> &Self::Target {
        &self.data
    }
}

impl<T> DerefMut for StateLoad<T> {
    fn deref_mut(&mut self) -> &mut Self::Target {
        &mut self.data
    }
}

impl<T> StateLoad<T> {
    /// Returns a new [`StateLoad`] with the given data and cold load status.
    #[inline]
    pub const fn new(data: T, is_cold: bool) -> Self {
        Self { data, is_cold }
    }

    /// Maps the data of the [`StateLoad`] to a new value.
    ///
    /// Useful for transforming the data of the [`StateLoad`] without changing the cold load status.
    #[inline]
    pub fn map<B, F>(self, f: F) -> StateLoad<B>
    where
        F: FnOnce(T) -> B,
    {
        StateLoad::new(f(self.data), self.is_cold)
    }
}

/// Result of the account load from Journal state
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AccountLoad {
    /// Does account have delegate code and delegated account is cold loaded
    pub is_delegate_account_cold: Option<bool>,
    /// Is account empty, if `true` account is not created
    pub is_empty: bool,
}

/// Result of the account load from Journal state
#[derive(Clone, Debug, Default, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AccountInfoLoad<'a> {
    /// Account info
    pub account: Cow<'a, AccountInfo>,
    /// Is account cold loaded
    pub is_cold: bool,
    /// Is account empty, if `true` account is not created
    pub is_empty: bool,
}

impl<'a> AccountInfoLoad<'a> {
    /// Creates new [`AccountInfoLoad`] with the given account info, cold load status and empty status.
    #[inline]
    pub const fn new(account: &'a AccountInfo, is_cold: bool, is_empty: bool) -> Self {
        Self {
            account: Cow::Borrowed(account),
            is_cold,
            is_empty,
        }
    }

    /// Maps the account info of the [`AccountInfoLoad`] to a new [`StateLoad`].
    ///
    /// Useful for transforming the account info of the [`AccountInfoLoad`] and preserving the cold load status.
    #[inline]
    pub fn into_state_load<F, O>(self, f: F) -> StateLoad<O>
    where
        F: FnOnce(Cow<'a, AccountInfo>) -> O,
    {
        StateLoad::new(f(self.account), self.is_cold)
    }
}

impl<'a> Deref for AccountInfoLoad<'a> {
    type Target = AccountInfo;

    fn deref(&self) -> &Self::Target {
        &self.account
    }
}
