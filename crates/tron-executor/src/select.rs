//! Which of the pool's candidates go into a block a producer makes: each
//! tried in its turn on the state the block's accepted prefix leaves, as the
//! block will be applied — a sequential trial run on an isolated overlay.
//!
//! Two spends may each pass on the parent and together exceed the balance;
//! a change of permissions acts on the very next candidate. A check at the
//! pool's door cannot see either: only the result on the state after the
//! accepted prefix can, so the producer takes that.
//!
//! The trial is the block's own path — [`crate::block_prologue`], the
//! serial [`crate::execute_one_tx`] of each candidate, [`crate::block_epilogue`]
//! — over a block session that is never committed: nothing of it is
//! written, no receipt, undo, index or event is made, and a candidate let go
//! leaves nothing behind for the next (its own transaction session is
//! reverted, as when a block is applied). Every base store is read through a
//! watch: a store that failed during the trial, even where the executor
//! takes a failed read for absence, makes the trial an error and decides
//! nothing about the candidates; so does a write that would reach a base
//! store.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use tron_actuator::ActuatorError;
use tron_chainbase::{KvBackend, KvError, WriteOp};
use tron_proto::transaction::contract::ContractType;
use tron_proto::transaction::result::ContractResult;
use tron_proto::{Block, Transaction};
use tron_types::BlockId;

use crate::{
    block_epilogue, block_prologue, compute_state_root, execute_one_tx, recover_all_signers,
    BlockExecError, BlockFrame, BlockSession, ExecConfig, StateBackends, TxOutcome, TxResult,
    STRICT_SIGNATURE_LENGTHS,
};

/// The block being made, without its transactions: what its header will
/// say. `parent` is the head it is made on.
#[derive(Clone, Debug)]
pub struct BlockDraft {
    pub parent: BlockId,
    pub number: i64,
    pub timestamp_ms: i64,
    pub witness_address: Vec<u8>,
    pub version: i32,
}

impl BlockDraft {
    /// The block unsigned, as `tron_consensus::producer::assemble_block`
    /// lays it out (the all-zero trie root of a block without transactions,
    /// as java's), with the witness address as the draft gives it — a
    /// producer's 21 bytes, or none for a chain no witness makes.
    fn block(&self, transactions: Vec<Transaction>) -> Block {
        let tx_trie_root =
            tron_types::calc_tx_trie_root(&transactions).map(|h| h.to_vec()).unwrap_or_else(|| vec![0u8; 32]);
        Block {
            block_header: Some(tron_proto::BlockHeader {
                raw_data: Some(tron_proto::block_header::Raw {
                    timestamp: self.timestamp_ms,
                    tx_trie_root,
                    parent_hash: self.parent.as_bytes().to_vec(),
                    number: self.number,
                    witness_address: self.witness_address.clone(),
                    version: self.version,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            transactions,
        }
    }
}

/// How much one block may take, and until when the producer may look.
#[derive(Clone, Copy, Debug)]
pub struct SelectionLimits {
    /// At most this many transactions in the block.
    pub max_transactions: usize,
    /// The serialized size of the block with no transactions (java seeds its
    /// running size with it); each candidate is packed by
    /// `tron_consensus::tx_pack_size` against `BLOCK_SIZE`.
    pub empty_block_size: usize,
    /// No candidate is begun after this instant; the rest stay in the queue.
    pub deadline: Option<Instant>,
}

/// What the producer's own gates say of a candidate before it is tried: the
/// node's checks of a transaction against the chain it is to be included
/// in (TAPOS against the parent, one contract), which the executor does not
/// make itself.
#[derive(Clone, Debug, PartialEq)]
pub enum Gate {
    Pass,
    /// Not for this block: let go, with why.
    Refuse(String),
    /// The gate could not tell (a store failed): the trial is an error.
    Fault(String),
}

/// Why a candidate was let go.
#[derive(Clone, Debug, PartialEq)]
pub enum Dropped {
    /// A gate of the producer refused it.
    Gate(String),
    /// java 4.8.3 strict ECDSA validation: a signature of a length outside
    /// 65..=68, which would make every peer refuse the whole block.
    SignatureLength(usize),
    /// It failed on the state after the accepted prefix and would not be
    /// charged: a validation failure (Invalid, Expired, InvalidFeeLimit,
    /// TooBig, …) or an execution that reverted everything.
    Outcome(TxOutcome),
}

/// What became of each candidate, by its index in the list it was given.
#[derive(Clone, Debug, Default)]
pub struct Selection {
    /// Taken, in block order: succeeded, or a paid VM failure (revert,
    /// transfer failed, halt) whose charges stay with the block.
    pub kept: Vec<usize>,
    /// Let go: not in the block, and not to stay in the pool.
    pub dropped: Vec<(usize, Dropped)>,
    /// Not looked at or not fitting: the deadline or the count came first,
    /// or the bytes did not fit. They stay in the pool for a later block.
    pub left: Vec<usize>,
    /// The block's `account_state_root` when `ALLOW_ACCOUNT_STATE_ROOT` is on:
    /// the root of exactly this block, from the same trial after its
    /// epilogue. `None` when the flag is off.
    pub account_state_root: Option<[u8; 32]>,
    /// The trial's own results of the kept transactions, in block order.
    pub results: Vec<TxResult>,
    /// How long the whole trial took, the epilogue and root included.
    pub elapsed: Duration,
}

/// The trial failed and decided nothing: no candidate is to be let go or
/// marked for it; the block is not made from it.
#[derive(Debug, thiserror::Error)]
pub enum SelectError {
    #[error("a store failed during the trial: {0}")]
    Store(String),
    #[error("the trial wrote to a base store: {0}")]
    Wrote(String),
    #[error("block step: {0}")]
    Block(#[from] BlockExecError),
}

/// A paid failure of the VM: the transaction stays in the block with what it
/// was charged (java packs a reverted call). Its session was committed with
/// the charges, and its receipt names the contract result. A VM failure
/// that reverted everything (an energy shortfall, a timeout) leaves the
/// receipt at DEFAULT and is not one.
fn paid_vm_failure(result: &TxResult) -> bool {
    let vm = matches!(
        result.contract_type,
        Some(ContractType::TriggerSmartContract | ContractType::CreateSmartContract)
    );
    let recorded = result.receipt.result;
    vm && matches!(result.outcome, TxOutcome::ExecutionFailed(_))
        && recorded != ContractResult::Default as i32
        && recorded != ContractResult::Success as i32
}

/// A failure of the store, not of the transaction, as the executor types it.
fn storage_failure(outcome: &TxOutcome) -> Option<&str> {
    match outcome {
        TxOutcome::Invalid(ActuatorError::Storage(e)) | TxOutcome::ExecutionFailed(ActuatorError::Storage(e)) => {
            Some(e)
        }
        _ => None,
    }
}

/// Tries `candidates` in their order for the block `draft` describes, on
/// `state` as it stands at `draft.parent`, and tells which go in. `state`
/// is left exactly as it was. `gate` is asked of each candidate first.
pub fn select_transactions(
    state: &StateBackends,
    draft: &BlockDraft,
    candidates: &[Transaction],
    limits: SelectionLimits,
    config: &ExecConfig,
    gate: &dyn Fn(&Transaction) -> Gate,
) -> Result<Selection, SelectError> {
    let started = Instant::now();
    let watch = Watch::default();
    let watched = watch.over(state);
    let session = BlockSession::wrap(&watched);
    let trial = session.as_state_backends();

    // The block's header as it will be, without its transactions.
    let header_only = draft.block(Vec::new());
    let raw = header_only.block_header.as_ref().and_then(|h| h.raw_data.as_ref()).ok_or(BlockExecError::NoHeader)?;
    let frame: BlockFrame = block_prologue(&trial, raw)?;
    watch.check()?;
    let strict_signatures = tron_chainbase::DynamicPropertiesStore::new(trial.dyn_props.clone())
        .get_long(b"ALLOW_STRICT_ECDSA_VALIDATION")
        == Some(1);

    let mut selection = Selection::default();
    let mut size = limits.empty_block_size;
    let mut kept_transactions = Vec::new();
    for (index, tx) in candidates.iter().enumerate() {
        let out_of_time = limits.deadline.is_some_and(|deadline| Instant::now() >= deadline);
        if out_of_time || selection.kept.len() >= limits.max_transactions {
            selection.left.extend(index..candidates.len());
            break;
        }
        let pack = tron_consensus::tx_pack_size(prost::Message::encoded_len(tx));
        if !tron_consensus::tx_fits_in_block(size, pack) {
            selection.left.push(index);
            continue;
        }
        match gate(tx) {
            Gate::Pass => {}
            Gate::Refuse(why) => {
                selection.dropped.push((index, Dropped::Gate(why)));
                continue;
            }
            Gate::Fault(why) => return Err(SelectError::Store(why)),
        }
        if strict_signatures {
            if let Some(len) = tx.signature.iter().map(Vec::len).find(|len| !STRICT_SIGNATURE_LENGTHS.contains(len)) {
                selection.dropped.push((index, Dropped::SignatureLength(len)));
                continue;
            }
        }
        let signers = recover_all_signers(tx).map_err(|e| e.to_string());
        let result = execute_one_tx(
            &trial,
            tx,
            config,
            frame.number,
            frame.timestamp_ms,
            frame.beneficiary,
            frame.now_slot,
            frame.head_block_time_ms,
            &signers,
            None,
        );
        watch.check()?;
        if let Some(e) = storage_failure(&result.outcome) {
            return Err(SelectError::Store(e.to_owned()));
        }
        if result.outcome.is_success() || paid_vm_failure(&result) {
            size += pack;
            selection.kept.push(index);
            kept_transactions.push(tx.clone());
            selection.results.push(result);
        } else {
            selection.dropped.push((index, Dropped::Outcome(result.outcome)));
        }
    }

    // The block's own steps after its transactions, on the same trial: the
    // state the block leaves, and its root.
    let block: Block = draft.block(kept_transactions);
    let block_id = tron_types::block_id_from_block(&block).map_err(|_| BlockExecError::NoHeader)?;
    block_epilogue(&trial, &block, block_id, selection.results.clone(), config)?;
    let root_on = tron_chainbase::DynamicPropertiesStore::new(trial.dyn_props.clone())
        .get_long(b"ALLOW_ACCOUNT_STATE_ROOT")
        .unwrap_or(0)
        == 1;
    if root_on {
        selection.account_state_root = Some(compute_state_root(&trial).map_err(BlockExecError::Kv)?);
    }
    watch.check()?;
    // The trial's session is dropped, never committed.
    drop(trial);
    drop(session);
    selection.elapsed = started.elapsed();
    Ok(selection)
}

/// Every base store of the trial, read through one watch.
#[derive(Default)]
struct Watch {
    failed: Arc<std::sync::Mutex<Option<String>>>,
    wrote: Arc<AtomicBool>,
}
impl Watch {
    fn wrap(&self, store: &Arc<dyn KvBackend>) -> Arc<dyn KvBackend> {
        Arc::new(Watched { inner: store.clone(), failed: self.failed.clone(), wrote: self.wrote.clone() })
    }
    fn over(&self, state: &StateBackends) -> StateBackends {
        let w = |b: &Arc<dyn KvBackend>| self.wrap(b);
        let o = |b: &Option<Arc<dyn KvBackend>>| b.as_ref().map(|b| self.wrap(b));
        StateBackends {
            accounts: w(&state.accounts),
            witnesses: w(&state.witnesses),
            votes: w(&state.votes),
            delegation: w(&state.delegation),
            delegated_resources: w(&state.delegated_resources),
            delegated_resource_account_index: o(&state.delegated_resource_account_index),
            dyn_props: w(&state.dyn_props),
            proposals: w(&state.proposals),
            name_index: w(&state.name_index),
            id_index: w(&state.id_index),
            asset_v1: w(&state.asset_v1),
            asset_v2: w(&state.asset_v2),
            contracts: w(&state.contracts),
            abi: w(&state.abi),
            exchange_v1: w(&state.exchange_v1),
            exchange_v2: w(&state.exchange_v2),
            market_orders: w(&state.market_orders),
            market_account: w(&state.market_account),
            nullifiers: w(&state.nullifiers),
            merkle_trees: o(&state.merkle_trees),
            code: o(&state.code),
            storage_row: o(&state.storage_row),
            contract_state: o(&state.contract_state),
            block_index: o(&state.block_index),
            witness_schedule: o(&state.witness_schedule),
            reward_vi: o(&state.reward_vi),
            account_asset: o(&state.account_asset),
        }
    }
    fn check(&self) -> Result<(), SelectError> {
        if self.wrote.load(Ordering::SeqCst) {
            return Err(SelectError::Wrote("a base store was written during the trial".into()));
        }
        match self.failed.lock().unwrap_or_else(|e| e.into_inner()).clone() {
            Some(e) => Err(SelectError::Store(e)),
            None => Ok(()),
        }
    }
}

/// A base store as the trial sees it: reads pass through and any failure is
/// kept; a write never reaches it.
struct Watched {
    inner: Arc<dyn KvBackend>,
    failed: Arc<std::sync::Mutex<Option<String>>>,
    wrote: Arc<AtomicBool>,
}
impl Watched {
    fn seen<T>(&self, result: Result<T, KvError>) -> Result<T, KvError> {
        if let Err(e) = &result {
            self.failed.lock().unwrap_or_else(|p| p.into_inner()).get_or_insert_with(|| e.to_string());
        }
        result
    }
    fn refuse(&self) -> Result<(), KvError> {
        self.wrote.store(true, Ordering::SeqCst);
        Err(KvError::Backend("the trial of a block never writes a base store".into()))
    }
}
impl KvBackend for Watched {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        self.seen(self.inner.get(key))
    }
    fn multi_get(&self, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>, KvError> {
        self.seen(self.inner.multi_get(keys))
    }
    fn contains(&self, key: &[u8]) -> Result<bool, KvError> {
        self.seen(self.inner.contains(key))
    }
    fn put(&self, _key: &[u8], _value: &[u8]) -> Result<(), KvError> {
        self.refuse()
    }
    fn delete(&self, _key: &[u8]) -> Result<(), KvError> {
        self.refuse()
    }
    fn write_batch(&self, _ops: &[WriteOp]) -> Result<(), KvError> {
        self.refuse()
    }
    fn write_batch_sync(&self, _ops: &[WriteOp]) -> Result<(), KvError> {
        self.refuse()
    }
    fn sync_wal(&self) -> Result<(), KvError> {
        Ok(())
    }
    fn checkpoint(&self) -> Result<(), KvError> {
        self.refuse()
    }
    fn checkpoint_to(&self, _destination: &std::path::Path) -> Result<(), KvError> {
        self.refuse()
    }
    fn scan_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        self.seen(self.inner.scan_all())
    }
    fn scan_from(&self, start: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        self.seen(self.inner.scan_from(start, limit))
    }
    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        self.seen(self.inner.scan_prefix(prefix))
    }
    fn scan_back_from(&self, before: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        self.seen(self.inner.scan_back_from(before, limit))
    }
}
