//! The firehose writer — appends one durable log entry per applied
//! block for external sinks (P3).
//!
//! Entries are **store-derivable by construction**: an `APPLY` entry
//! is a function of `(block, TransactionRet, native-balance capture)`, which the
//! node persists — so any gap between the log and the chain (crash
//! tail, node ran with the firehose off) is repaired by re-deriving
//! the missing entries from `BlockStore` + `TransactionRetStore`. Legacy or missing
//! balance capture is explicitly incomplete, never an empty complete write-set.
//! Chain unwinds (reorgs, or the log being *ahead* of consensus after
//! a power loss) become explicit `UNWIND` entries; consumers must
//! handle them anyway, so crash recovery and reorgs share one
//! protocol. This is why the log needs **no** CheckPointV2 cursor
//! binding: it can neither lose blocks (store repair) nor claim a
//! block that didn't commit (startup unwind), and external consumers
//! get exactly-once semantics by persisting their cursor
//! transactionally with their own writes (see `docs/apis-indexing-firehose.md`).

use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex};

use prost::Message as _;
use tron_chainbase::{
    BlockIndexStore, BlockStore, DynamicPropertiesStore, KvBackend, StoreError,
    TransactionRetStore, UndoStoreId,
};
use tron_grpc::firehose_proto as fh;
use tron_index::{FirehoseLogWriter, FirehoseTailHandle, IndexError};
use tron_proto::{Block, TransactionRet};
use tron_types::BlockId;

/// Blocks between WAL fsyncs while catching up; recent (near-tip)
/// blocks fsync every entry — at one block per ~3s that is cheap, and
/// it minimizes the repair window for live consumers.
const SYNC_EVERY: u32 = 16;
const RECENT_MS: i64 = 5 * 60 * 1000;
/// Max store-derived gap-repair heights processed in a single
/// `on_block_applied` call. A gap larger than this is repaired
/// incrementally across successive applies so a huge gap (firehose
/// re-enabled after a long off period, or a snapshot swap to a much
/// higher head) can't re-derive hundreds of thousands of heights
/// synchronously under the writer lock and stall block apply. The chain
/// advances one block per apply while a repair pass closes this many, so
/// the window converges.
const GAP_REPAIR_MAX: i64 = 512;

/// Adjacent to the height's receipt, in the same WAL/durability barrier.
/// History pruning removes both rows under the same ACK-gated floor.
pub(crate) fn balance_key(height: i64) -> Vec<u8> {
    let mut key = height.to_be_bytes().to_vec();
    key.push(b'B');
    key
}

/// Derive only native liquid balances from the FINAL committed account writes.
/// Capture collapses intra-block rewrites, including reverted VM frames.
pub(crate) fn capture_balances(
    block_id: &BlockId,
    deltas: Option<&[tron_executor::CapturedDelta]>,
) -> Result<fh::BlockApplied, IndexError> {
    let mut event = fh::BlockApplied {
        block_id: block_id.as_bytes().to_vec(),
        ..Default::default()
    };
    let Some(deltas) = deltas else {
        return Ok(event);
    };
    let mut rows = std::collections::BTreeMap::new();
    for d in deltas.iter().filter(|d| d.store == UndoStoreId::Accounts) {
        if d.key.len() != 21 || d.key[0] != 0x41 {
            return Err(IndexError::Corrupt("invalid TRX account key".into()));
        }
        let balance = |bytes: Option<&[u8]>| -> Result<i64, IndexError> {
            let Some(bytes) = bytes else { return Ok(0) };
            let account = tron_proto::Account::decode(bytes)
                .map_err(|e| IndexError::Corrupt(format!("TRX account decode: {e}")))?;
            // Account.balance is signed int64 on the canonical chain. Historical
            // negative accounts exist; capture the raw value without clamping.
            if account.address != d.key {
                return Err(IndexError::Corrupt("invalid TRX account image".into()));
            }
            Ok(account.balance)
        };
        let before = balance(d.before.as_deref())?;
        let after = balance(d.after.as_deref())?;
        if rows.insert(d.key.clone(), (before, after)).is_some() {
            return Err(IndexError::Corrupt("duplicate captured TRX account".into()));
        }
    }
    event.trx_balance_changes = rows
        .into_iter()
        .filter(|(_, (before, after))| before != after)
        .map(
            |(address, (balance_before, balance_after))| fh::TrxBalanceChange {
                address,
                balance_before,
                balance_after,
            },
        )
        .collect();
    event.trx_balances_complete = true;
    Ok(event)
}

#[derive(Debug, Default)]
pub struct FirehoseCounters {
    pub entries: AtomicU64,
    pub unwinds: AtomicU64,
    pub gap_repaired_blocks: AtomicU64,
}

pub struct FirehoseWriter {
    inner: Mutex<Inner>,
    blocks: Arc<dyn KvBackend>,
    block_index: Arc<dyn KvBackend>,
    txret: Arc<dyn KvBackend>,
    dyn_props: Arc<dyn KvBackend>,
    counters: Arc<FirehoseCounters>,
}

struct Inner {
    log: FirehoseLogWriter,
    /// Height of the newest entry (`-1` = empty log).
    head_height: i64,
    blocks_since_sync: u32,
    /// Height → block id of the entries the log holds ABOVE the chain head it
    /// was opened against, when both are the same chain (the state was put
    /// back to an earlier block of it, e.g. from a snapshot). A block applied
    /// again with the id recorded here is already in the log and is not
    /// appended a second time. Empty in ordinary operation.
    ahead: std::collections::BTreeMap<i64, Vec<u8>>,
}

/// What a consumer that has read the whole log holds from `floor` upward:
/// height → block id, after every `UNWIND` and re-`APPLY` in the log has taken
/// effect. Reads whole segments from the newest back to the one that reaches
/// `floor`.
fn logged_chain_from(
    reader: &tron_index::FirehoseLogReader,
    floor: i64,
) -> Result<std::collections::BTreeMap<i64, Vec<u8>>, IndexError> {
    // Per segment, newest first: (height, Some(id)) for an APPLY,
    // (to_height, None) for an UNWIND.
    let mut newest_first: Vec<Vec<(i64, Option<Vec<u8>>)>> = Vec::new();
    for first_seq in reader.segment_starts()?.into_iter().rev() {
        let mut events = Vec::new();
        let mut reaches_floor = false;
        let mut bad = None;
        reader.scan_segment(first_seq, |_, payload| match fh::Entry::decode(payload) {
            Ok(entry) => match entry.event {
                Some(fh::entry::Event::Apply(a)) => {
                    reaches_floor |= a.height <= floor;
                    events.push((a.height, Some(a.block_id)));
                }
                Some(fh::entry::Event::Unwind(u)) => events.push((u.to_height, None)),
                None => {}
            },
            Err(e) => bad = Some(e.to_string()),
        })?;
        if let Some(e) = bad {
            return Err(IndexError::Corrupt(format!("firehose entry undecodable: {e}")));
        }
        newest_first.push(events);
        if reaches_floor {
            break;
        }
    }
    let mut chain = std::collections::BTreeMap::new();
    for (height, id) in newest_first.into_iter().rev().flatten() {
        match id {
            Some(id) => {
                chain.split_off(&height);
                chain.insert(height, id);
            }
            None => {
                chain.split_off(&(height + 1));
            }
        }
    }
    chain.retain(|height, _| *height >= floor);
    Ok(chain)
}

impl FirehoseWriter {
    /// Open the log under `dir` and reconcile it against consensus:
    /// a log *ahead* of the recovered chain head gets an immediate
    /// `UNWIND` so consumers can never hold blocks the chain lost.
    pub fn open(
        dir: impl Into<std::path::PathBuf>,
        retain_bytes: u64,
        blocks: Arc<dyn KvBackend>,
        block_index: Arc<dyn KvBackend>,
        txret: Arc<dyn KvBackend>,
        dyn_props: Arc<dyn KvBackend>,
    ) -> Result<Self, IndexError> {
        let mut log = FirehoseLogWriter::open(dir, retain_bytes)?;
        // The log head's height AND (for an Apply) the block_id it recorded —
        // the id is needed to detect an abandoned-branch head that height
        // alone cannot see (see the reconciliation below).
        let (mut head_height, head_block_id) = match log.reader().head()? {
            Some((_, payload)) => match fh::Entry::decode(payload.as_slice()) {
                Ok(e) => match e.event {
                    Some(fh::entry::Event::Apply(a)) => (a.height, Some(a.block_id)),
                    Some(fh::entry::Event::Unwind(u)) => (u.to_height, None),
                    None => (-1, None),
                },
                Err(e) => {
                    return Err(IndexError::Corrupt(format!(
                        "firehose head entry undecodable: {e}"
                    )))
                }
            },
            None => (-1, None),
        };
        let consensus_head_opt =
            DynamicPropertiesStore::new(dyn_props.clone()).latest_block_header_number();
        let consensus_head = consensus_head_opt.unwrap_or(0);
        let counters = Arc::new(FirehoseCounters::default());

        // Reconcile the log against the recovered consensus chain. Two
        // independent conditions force an UNWIND; a height comparison alone
        // catches only the first:
        //   (1) the log is AHEAD of the recovered head — power loss rolled the
        //       chain back below what the log already emitted. Unwinding to
        //       the recovered head alone is not enough: the same crash may
        //       also have truncated a reorg's UNWIND + re-APPLY entries, so
        //       the log's record AT the recovered head height can itself be
        //       on an abandoned branch (and nothing later would retract it —
        //       the next apply extends the head, so neither the reorg path
        //       nor gap repair fires). Unwind to the solidified height, which
        //       is at or below any fork point; the dropped canonical blocks
        //       re-derive from the stores on the next apply.
        //   (2) the log head sits at (or below) the consensus head but on an
        //       ABANDONED branch: a tip reorg replaced block N, the executor
        //       committed N′ durably, but a crash landed before the log's
        //       UNWIND + APPLY(N′) were fsynced, so the torn tail was truncated
        //       and the log head is still old-branch APPLY(N). Heights match
        //       (both N), so (1) never fires and consumers would keep the
        //       orphaned block forever. Compare the recorded block_id to the
        //       canonical id at that height; on a mismatch, unwind to the last
        //       provably-common height — the solidified/irreversible head is at
        //       or below the true fork point — and let the canonical branch
        //       re-derive above it (via the store-derived gap repair on the
        //       next apply). If solidified can't be read, drop just the
        //       orphaned head block (correct for the dominant 1-block tip fork).
        //
        // Neither applies when the log is ahead of a chain head it AGREES
        // with: the block id it recorded at the head's height is the canonical
        // one. Block ids chain, so everything the log holds up to there is the
        // canonical chain, and what it holds above is this chain's own future
        // as it was before the state was put back (a snapshot of an earlier
        // block restored under the same log). Consumers already have those
        // blocks; they stay, and each is checked against the block the node
        // applies at that height again (`on_block_applied`). An entry that
        // turns out different is unwound then, as any reorg is.
        let mut ahead = std::collections::BTreeMap::new();
        if head_height > consensus_head && consensus_head_opt.is_some() {
            let canonical = BlockIndexStore::new(block_index.clone())
                .get(consensus_head)
                .ok()
                .map(|id| id.as_bytes().to_vec());
            // The entry at the head's own height stays in the map: start-up
            // recovery hands the head block to the log once more.
            let logged = logged_chain_from(&log.reader(), consensus_head)?;
            if canonical.is_some() && logged.get(&consensus_head) == canonical.as_ref() {
                tracing::info!(
                    log_head = head_height,
                    consensus_head,
                    "firehose: the log is ahead of the chain head and agrees with it; \
                     keeping it, blocks applied again are checked against it"
                );
                ahead = logged;
            }
        }
        let reconcile_to = if !ahead.is_empty() {
            None
        } else if head_height > consensus_head {
            // Guard against a firehose directory that does not belong to this
            // data directory. A legitimate power-loss rollback leaves the log
            // ahead by at most the fsync window plus a reorg (tens of blocks).
            // No consensus head at all (a wiped/fresh state store), or an
            // implausibly large gap, instead means the firehose dir survived a
            // wiped/replaced data dir. UNWIND(consensus_head) here would tell
            // every consumer to DELETE all derived data (WHERE height >
            // consensus_head, i.e. > 0), so refuse to open and let the operator
            // remove the stale firehose dir intentionally.
            const MAX_PLAUSIBLE_ROLLBACK: i64 = 10_000;
            if consensus_head_opt.is_none() || head_height - consensus_head > MAX_PLAUSIBLE_ROLLBACK
            {
                return Err(IndexError::Corrupt(format!(
                    "firehose log head {head_height} is implausibly far ahead of the \
                     consensus head {consensus_head} — the firehose directory does not \
                     match this data directory (wiped or replaced?). Refusing to \
                     auto-UNWIND, which would wipe all consumer state; remove the stale \
                     firehose directory to reset it."
                )));
            }
            // Provably-common ground, not just the recovered head: the height
            // comparison cannot tell whether the log's entry at consensus_head
            // survived the fork. Without a readable solidified mark, fall back
            // to the recovered head itself.
            let solidified =
                DynamicPropertiesStore::new(dyn_props.clone()).latest_solidified_block_num();
            Some(
                solidified
                    .map(|s| s.min(consensus_head))
                    .unwrap_or(consensus_head),
            )
        } else if head_height >= 0 {
            let canonical = BlockIndexStore::new(block_index.clone())
                .get(head_height)
                .ok()
                .map(|id| id.as_bytes().to_vec());
            match (&head_block_id, canonical) {
                (Some(logged), Some(canon)) if *logged != canon => {
                    let solidified = DynamicPropertiesStore::new(dyn_props.clone())
                        .latest_solidified_block_num();
                    Some(
                        solidified
                            .map(|s| s.min(head_height - 1))
                            .unwrap_or(head_height - 1),
                    )
                }
                _ => None,
            }
        } else {
            None
        };

        if let Some(to) = reconcile_to {
            tracing::warn!(
                log_head = head_height,
                consensus_head,
                unwind_to = to,
                "firehose: reconciling log to consensus — emitting UNWIND (chain rolled back, \
                 or a reorg's entries were lost to a crash before fsync)"
            );
            let seq = log.next_seq();
            let entry = fh::Entry {
                seq,
                event: Some(fh::entry::Event::Unwind(fh::Unwind { to_height: to })),
            };
            log.append(&entry.encode_to_vec())?;
            log.sync()?;
            counters.unwinds.fetch_add(1, Ordering::Relaxed);
            head_height = to;
        }
        tracing::info!(head_height, consensus_head, "firehose: log open");
        Ok(Self {
            inner: Mutex::new(Inner {
                log,
                head_height,
                blocks_since_sync: 0,
                ahead,
            }),
            blocks,
            block_index,
            txret,
            dyn_props,
            counters,
        })
    }

    /// Maintenance control only; the apply hook and its durability cadence are unchanged.
    pub fn manage_history(&self, control: Arc<tron_index::HistoryControl>) {
        self.inner
            .lock()
            .expect("firehose poisoned")
            .log
            .manage_history(control);
    }

    /// The block id the log holds at `height` above the chain head, when the
    /// log was kept ahead of a head it agrees with (see `open`).
    pub fn logged_ahead(&self, height: i64) -> Option<Vec<u8>> {
        self.inner
            .lock()
            .expect("firehose poisoned")
            .ahead
            .get(&height)
            .cloned()
    }

    pub fn prune_history_segment(&self, floor: i64) -> Result<bool, String> {
        let tail = self.tail_handle();
        let control = tail
            .history_control()
            .ok_or("history retention is not managed")?;
        if floor > control.floor() {
            return Err("unpublished history floor".into());
        }
        let mut decode_error = None;
        let cutoff = tail
            .reader()
            .oldest_closed_end_if(tail.durable_seq(), |payload| {
                match fh::Entry::decode(payload) {
                    Ok(e) => match e.event {
                        Some(fh::entry::Event::Apply(a)) => a.height < floor,
                        Some(fh::entry::Event::Unwind(u)) => u.to_height < floor,
                        None => false,
                    },
                    Err(e) => {
                        decode_error = Some(e.to_string());
                        false
                    }
                }
            })
            .map_err(|e| e.to_string())?;
        if let Some(e) = decode_error {
            return Err(e);
        }
        match cutoff {
            Some(seq) => self
                .inner
                .lock()
                .expect("firehose poisoned")
                .log
                .prune_oldest_before(seq)
                .map_err(|e| e.to_string()),
            None => Ok(false),
        }
    }

    pub fn counters(&self) -> Arc<FirehoseCounters> {
        self.counters.clone()
    }

    pub fn tail_handle(&self) -> FirehoseTailHandle {
        self.inner
            .lock()
            .expect("firehose poisoned")
            .log
            .tail_handle()
    }

    /// Append entries for one applied block: an `UNWIND` first when
    /// this is a reorg re-apply, store-derived repair entries first
    /// when the log missed blocks. Never fails the apply (caller logs
    /// errors).
    pub fn on_block_applied(
        &self,
        block: &Block,
        block_id: &BlockId,
        ret: &TransactionRet,
    ) -> Result<(), IndexError> {
        let mut inner = self.inner.lock().expect("firehose poisoned");
        let h = block_id.num() as i64;
        let solidified = DynamicPropertiesStore::new(self.dyn_props.clone())
            .latest_solidified_block_num()
            .unwrap_or(0);

        if inner.head_height >= 0 {
            if h <= inner.head_height
                && inner.ahead.get(&h).map(Vec::as_slice) == Some(&block_id.as_bytes()[..])
            {
                // The log already holds exactly this block (see `open`).
                return Ok(());
            }
            if h > inner.head_height {
                inner.ahead.clear();
            }
            if h <= inner.head_height {
                // What the log held from here up is no longer this chain.
                inner.ahead.split_off(&h);
                // Reorg re-apply: consumers drop everything above the
                // common ancestor, then re-consume.
                self.append(
                    &mut inner,
                    fh::entry::Event::Unwind(fh::Unwind { to_height: h - 1 }),
                )?;
                // The in-memory head must track the log after EVERY
                // successful append: if a later append in this call fails,
                // the next apply has to see the log's true head so it
                // gap-repairs the missing heights — a stale (higher) head
                // would emit a second unwind instead and permanently skip
                // the height whose APPLY was lost.
                inner.head_height = h - 1;
                self.counters.unwinds.fetch_add(1, Ordering::Relaxed);
                tracing::info!(to_height = h - 1, "firehose: reorg unwind appended");
            } else if h > inner.head_height + 1 {
                // The log missed blocks (firehose was off / crash tail
                // truncated): re-derive them from the stores — but only up to
                // GAP_REPAIR_MAX heights per apply so a huge gap can't stall
                // block apply under the writer lock. A gap wider than the cap
                // is closed incrementally: repair a bounded prefix now, DON'T
                // append APPLY(h) (that would leave a hole), and let later
                // applies continue from where this one stopped. Block h itself
                // re-derives from the stores when the window reaches it.
                let from = inner.head_height + 1;
                let repair_end = h.min(from + GAP_REPAIR_MAX);
                for g in from..repair_end {
                    match self.derive_from_stores(g, solidified)? {
                        Some(apply) => {
                            if self.append_apply(&mut inner, apply)? {
                                inner.head_height = g;
                                self.counters
                                    .gap_repaired_blocks
                                    .fetch_add(1, Ordering::Relaxed);
                            }
                        }
                        None => {
                            // Canonical block below head missing from the
                            // stores — store-level inconsistency. Surface
                            // loudly; the height jump is the consumer's
                            // fault signal.
                            tracing::error!(
                                height = g,
                                "firehose: cannot repair gap (canonical block missing); \
                                 consumers will observe a height jump"
                            );
                        }
                    }
                }
                if repair_end < h {
                    // Gap exceeds the per-apply cap. Record progress, persist
                    // it, and return without appending APPLY(h).
                    inner.head_height = repair_end - 1;
                    inner.log.sync()?;
                    inner.blocks_since_sync = 0;
                    tracing::warn!(
                        from,
                        repaired_to = repair_end - 1,
                        target = h,
                        "firehose: repairing large gap incrementally (will continue on next apply)"
                    );
                    return Ok(());
                }
                tracing::warn!(from, to = h - 1, "firehose: repaired log gap from stores");
            }
        }

        let mut apply = build_apply(h, block, Some(ret), solidified);
        self.attach_balances(&mut apply)?;
        if self.append_apply(&mut inner, apply)? {
            self.counters.entries.fetch_add(1, Ordering::Relaxed);
        }
        // Advance the head even when the entry was skipped for size: the
        // height is permanently unrepresentable, and leaving the head behind
        // would make every later apply re-derive and re-skip it.
        inner.head_height = h;

        // Durability: every entry near the tip, batched during
        // catch-up. Lost (un-fsynced) tails self-repair from the
        // stores on the next append.
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as i64)
            .unwrap_or(0);
        let block_ts = block
            .block_header
            .as_ref()
            .and_then(|hd| hd.raw_data.as_ref())
            .map(|r| r.timestamp)
            .unwrap_or(0);
        inner.blocks_since_sync += 1;
        if now_ms.saturating_sub(block_ts) < RECENT_MS || inner.blocks_since_sync >= SYNC_EVERY {
            inner.log.sync()?;
            inner.blocks_since_sync = 0;
        }
        Ok(())
    }

    /// Persist before the receipt WAL sync, even if log append/gap repair fails.
    pub(crate) fn persist_balances(
        &self,
        block_id: &BlockId,
        deltas: Option<&[tron_executor::CapturedDelta]>,
    ) -> Result<(), IndexError> {
        let event = capture_balances(block_id, deltas);
        // Always overwrite a former fork's row, including unavailable capture.
        let stored = event
            .as_ref()
            .cloned()
            .unwrap_or_else(|_| fh::BlockApplied {
                block_id: block_id.as_bytes().to_vec(),
                ..Default::default()
            });
        self.txret
            .put(&balance_key(block_id.num() as i64), &stored.encode_to_vec())?;
        event.map(|_| ())
    }

    fn attach_balances(&self, apply: &mut fh::BlockApplied) -> Result<(), IndexError> {
        if let Some(bytes) = self.txret.get(&balance_key(apply.height))? {
            let stored = fh::BlockApplied::decode(bytes.as_slice())
                .map_err(|e| IndexError::Corrupt(format!("TRX sidecar decode: {e}")))?;
            if stored.block_id == apply.block_id {
                apply.trx_balance_changes = stored.trx_balance_changes;
                apply.trx_balances_complete = stored.trx_balances_complete;
            }
        }
        Ok(())
    }

    /// Append a complete authenticated solid block using this node's own
    /// sequence. Recovery can repeat the final append without duplication.
    pub(crate) fn align_assisted_head(&self,height:i64)->Result<(),IndexError>{
        let mut inner=self.inner.lock().expect("firehose poisoned");
        // The log is ahead on this same chain (see `open`): nothing to align.
        if let Some(logged) = inner.ahead.get(&height) {
            let canonical = BlockIndexStore::new(self.block_index.clone()).get(height).ok();
            if canonical.map(|id| id.as_bytes().to_vec()).as_ref() == Some(logged) {
                return Ok(());
            }
        }
        if inner.head_height>height {
            inner.ahead.split_off(&(height + 1));
            self.append(&mut inner,fh::entry::Event::Unwind(fh::Unwind{to_height:height}))?;
            inner.head_height=height;
            self.counters.unwinds.fetch_add(1,Ordering::Relaxed);
        }
        let solid=DynamicPropertiesStore::new(self.dyn_props.clone()).latest_solidified_block_num().unwrap_or(0);
        while inner.head_height<height && inner.head_height>=0 {
            let next=inner.head_height+1;
            let apply=self.derive_from_stores(next,solid)?.ok_or_else(||IndexError::Corrupt("missing canonical Firehose repair block".into()))?;
            if apply.txinfo_missing || !apply.trx_balances_complete || !self.append_apply(&mut inner,apply)? {
                return Err(IndexError::Corrupt("incomplete canonical Firehose repair".into()));
            }
            inner.head_height=next;
        }
        inner.log.sync()?;
        inner.blocks_since_sync=0;
        Ok(())
    }

    pub(crate) fn import_apply(&self, apply: fh::BlockApplied) -> Result<(), IndexError> {
        if apply.txinfo_missing || !apply.trx_balances_complete {
            return Err(IndexError::Corrupt("incomplete imported Firehose block".into()));
        }
        let mut inner = self.inner.lock().expect("firehose poisoned");
        // The log is ahead on this same chain and already holds this block.
        if inner.ahead.get(&apply.height) == Some(&apply.block_id) {
            return Ok(());
        }
        while inner.head_height >= 0 && inner.head_height+1 < apply.height {
            let next=inner.head_height+1;
            let repaired=self.derive_from_stores(next,apply.solidified_height)?
                .ok_or_else(||IndexError::Corrupt("missing canonical import repair".into()))?;
            if repaired.txinfo_missing || !repaired.trx_balances_complete || !self.append_apply(&mut inner,repaired)? {
                return Err(IndexError::Corrupt("incomplete canonical import repair".into()));
            }
            inner.head_height=next;
        }
        if inner.head_height == apply.height {
            let head = inner.log.tail_handle().reader().head()?;
            if let Some((_, bytes)) = head {
                let entry = fh::Entry::decode(bytes.as_slice())
                    .map_err(|e| IndexError::Corrupt(e.to_string()))?;
                let equal=match entry.event {
                    Some(fh::entry::Event::Apply(mut old))=>{
                        let mut expected=apply.clone();old.solidified_height=0;expected.solidified_height=0;old==expected
                    },_=>false
                };
                if equal {
                    inner.log.sync()?;
                    return Ok(());
                }
            }
            return Err(IndexError::Corrupt("conflicting imported Firehose block".into()));
        }
        if inner.head_height >= 0 && inner.head_height + 1 != apply.height {
            return Err(IndexError::Corrupt("import would leave a Firehose history gap".into()));
        }
        let height = apply.height;
        if !self.append_apply(&mut inner, apply)? {
            return Err(IndexError::Corrupt("imported Firehose block exceeds frame limit".into()));
        }
        inner.log.sync()?;
        inner.head_height = height;
        inner.blocks_since_sync = 0;
        self.counters.entries.fetch_add(1, Ordering::Relaxed);
        Ok(())
    }

    fn append(&self, inner: &mut Inner, event: fh::entry::Event) -> Result<u64, IndexError> {
        let seq = inner.log.next_seq();
        let entry = fh::Entry {
            seq,
            event: Some(event),
        };
        inner.log.append(&entry.encode_to_vec())
    }

    /// Append one APPLY entry unless it exceeds the log's frame cap.
    /// An oversize entry is *permanently* unappendable — the reader
    /// treats such a frame as torn, so the log writer refuses it, and
    /// retrying (live or via gap repair) can never succeed. Skip the
    /// height with a loud error instead, exactly like a canonical
    /// block missing from the stores: consumers observe the documented
    /// height jump. Returns whether the entry was appended.
    fn append_apply(&self, inner: &mut Inner, apply: fh::BlockApplied) -> Result<bool, IndexError> {
        let height = apply.height;
        let seq = inner.log.next_seq();
        let entry = fh::Entry {
            seq,
            event: Some(fh::entry::Event::Apply(apply)),
        };
        let payload = entry.encode_to_vec();
        if payload.len() > tron_index::FIREHOSE_MAX_FRAME_PAYLOAD {
            tracing::error!(
                height,
                bytes = payload.len(),
                "firehose: entry exceeds the frame cap and can never be appended; \
                 skipping the height (consumers will observe a height jump)"
            );
            return Ok(false);
        }
        inner.log.append(&payload)?;
        Ok(true)
    }

    /// Re-derive one canonical block's APPLY event from the stores —
    /// the same `(block, txinfo)` inputs the live path uses, so
    /// repaired entries are byte-equivalent to what would have been
    /// written live (modulo the solidified watermark, which is "as of
    /// now").
    fn derive_from_stores(
        &self,
        height: i64,
        solidified: i64,
    ) -> Result<Option<fh::BlockApplied>, IndexError> {
        let id = match BlockIndexStore::new(self.block_index.clone()).get(height) {
            Ok(id) => id,
            Err(StoreError::NotFound) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let block = match BlockStore::new(self.blocks.clone()).get(&id) {
            Ok(b) => b,
            Err(StoreError::NotFound) => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        let ret = TransactionRetStore::new(self.txret.clone()).get(height)?;
        let mut apply = build_apply(height, &block, ret.as_ref(), solidified);
        self.attach_balances(&mut apply)?;
        Ok(Some(apply))
    }
}

/// Build a `BlockApplied` event from committed inputs. Pure —
/// unit-tested directly; identical for the live and repair paths.
pub fn build_apply(
    height: i64,
    block: &Block,
    ret: Option<&TransactionRet>,
    solidified: i64,
) -> fh::BlockApplied {
    let raw = block
        .block_header
        .as_ref()
        .and_then(|h| h.raw_data.as_ref());
    let block_id = tron_types::block_id_from_block(block)
        .map(|id| id.as_bytes().to_vec())
        .unwrap_or_default();

    // transaction-info matched through the SAME rulebook the index
    // extractor uses (32-byte id match, positional fallback only for
    // id-less infos) — a private fork here had already drifted and
    // would have made firehose entries disagree with index rows over
    // identical blocks.
    let matcher = tron_index::TxInfoMatcher::new(ret);

    let mut txinfo_missing = ret.is_none() && !block.transactions.is_empty();

    let txs = block
        .transactions
        .iter()
        .enumerate()
        .filter_map(|(i, tx)| {
            let raw_tx = tx.raw_data.as_ref()?;
            // Authoritative tx id: the stored info's wire-derived id when
            // present (same rule as the index extractor), else the
            // re-encode hash — identical for canonical txs.
            let tx_id = matcher
                .positional_id(i)
                .unwrap_or_else(|| tron_crypto::hash::sha256(&raw_tx.encode_to_vec()));
            let facts = tron_index::tx_facts(tx, &tx_id);
            let info = matcher.for_tx(&tx_id, i);
            txinfo_missing |= info.is_none();
            let success = tron_index::transaction_succeeded(tx, info);
            Some(fh::Tx {
                txid: tx_id.to_vec(),
                contract_type: facts.as_ref().map(|f| f.contract_type).unwrap_or(0),
                success,
                from: facts.as_ref().map(|f| f.from.clone()).unwrap_or_default(),
                to: facts
                    .as_ref()
                    .and_then(|f| f.to.clone())
                    .unwrap_or_default(),
                amount: facts.as_ref().map(|f| f.amount).unwrap_or(0),
                asset: facts
                    .as_ref()
                    .and_then(|f| f.asset.clone())
                    .unwrap_or_default(),
                vm_contract: info.map(|i| i.contract_address.clone()).unwrap_or_default(),
                logs: info
                    .map(|i| {
                        i.log
                            .iter()
                            .map(|l| fh::Log {
                                address: l.address.clone(),
                                topics: l.topics.clone(),
                                data: l.data.clone(),
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                internal_txs: info
                    .map(|i| {
                        i.internal_transactions
                            .iter()
                            .map(|itx| fh::InternalTx {
                                caller: itx.caller_address.clone(),
                                transfer_to: itx.transfer_to_address.clone(),
                                call_value: itx
                                    .call_value_info
                                    .iter()
                                    .find(|cv| cv.token_id.is_empty())
                                    .map(|cv| cv.call_value)
                                    .unwrap_or(0),
                                // java's `InternalTransaction` writes "0"
                                // as the no-token sentinel for a plain
                                // (TRX-only) call leg; real TRC10 ids are
                                // positive. Skip both the empty and the
                                // "0" entries so a non-token call never
                                // emits a phantom token leg downstream.
                                token_id: itx
                                    .call_value_info
                                    .iter()
                                    .find(|cv| !cv.token_id.is_empty() && cv.token_id != "0")
                                    .map(|cv| cv.token_id.clone())
                                    .unwrap_or_default(),
                                rejected: itx.rejected,
                            })
                            .collect()
                    })
                    .unwrap_or_default(),
                fee: info.map(|i| i.fee).unwrap_or(0),
            })
        })
        .collect();

    fh::BlockApplied {
        height,
        block_id,
        parent_id: raw.map(|r| r.parent_hash.clone()).unwrap_or_default(),
        timestamp_ms: raw.map(|r| r.timestamp).unwrap_or(0),
        witness: raw.map(|r| r.witness_address.clone()).unwrap_or_default(),
        solidified_height: solidified,
        txinfo_missing,
        // Every transaction had its transaction-info, so every fee is known.
        tx_fees_complete: !txinfo_missing,
        txs,
        ..Default::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tron_chainbase::MemBackend;

    fn account_delta(
        n: u8,
        before: Option<i64>,
        after: Option<i64>,
    ) -> tron_executor::CapturedDelta {
        let key = [vec![0x41], vec![n; 20]].concat();
        let image = |balance| {
            tron_proto::Account {
                address: key.clone(),
                balance,
                ..Default::default()
            }
            .encode_to_vec()
        };
        tron_executor::CapturedDelta {
            store: UndoStoreId::Accounts,
            key: key.clone(),
            before: before.map(image),
            after: after.map(image),
        }
    }

    #[test]
    fn native_balances_preserve_signed_canonical_accounts() {
        let id = BlockId::from_hash_and_num(&[1; 32], 1);
        let canonical_negative = -9_222_875_799_431_851_942i64;
        let captured = capture_balances(&id, Some(&[
            account_delta(1, Some(canonical_negative), Some(canonical_negative)),
            account_delta(2, Some(i64::MIN), Some(i64::MAX)),
            account_delta(3, Some(7), Some(-1)),
        ])).unwrap();
        assert!(captured.trx_balances_complete);
        let rows = captured.trx_balance_changes;
        assert_eq!(rows.len(), 2, "unchanged negative accounts are omitted");
        assert_eq!((rows[0].balance_before, rows[0].balance_after), (i64::MIN, i64::MAX));
        assert_eq!((rows[1].balance_before, rows[1].balance_after), (7, -1));
    }

    #[test]
    fn native_balances_are_final_native_only_sorted_and_complete() {
        let id = BlockId::from_hash_and_num(&[1; 32], 1);
        let mut other = account_delta(9, Some(30), Some(40));
        other.store = UndoStoreId::DynProps;
        let deltas = vec![
            account_delta(3, Some(8), None),
            account_delta(1, None, Some(7)),
            account_delta(2, Some(5), Some(5)),
            other,
        ];
        let captured = capture_balances(&id, Some(&deltas)).unwrap();
        assert!(captured.trx_balances_complete);
        assert_eq!(
            captured
                .trx_balance_changes
                .iter()
                .map(|c| (c.address[1], c.balance_before, c.balance_after))
                .collect::<Vec<_>>(),
            vec![(1, 0, 7), (3, 8, 0)]
        );
        assert!(
            capture_balances(&id, Some(&[]))
                .unwrap()
                .trx_balances_complete
        );
        assert!(!capture_balances(&id, None).unwrap().trx_balances_complete);
        let mut wrong_image = account_delta(1, Some(7), Some(8));
        wrong_image.key[1] = 2;
        assert!(capture_balances(&id, Some(&[wrong_image])).is_err());
        assert!(capture_balances(&id, Some(&[deltas[0].clone(), deltas[0].clone()])).is_err());
    }

    #[test]
    fn native_balance_sidecar_repairs_gaps_and_never_crosses_forks() {
        let rig = Rig::new("native-repair");
        let w = rig.open();
        rig.apply(&w, 1);
        let (block, id, ret) = rig.make_block(2, 0);
        rig.persist(&block, &id, &ret);
        w.persist_balances(&id, Some(&[account_delta(1, Some(7), Some(15))]))
            .unwrap();
        drop(w); // Capture persisted, log append lost.
        let w = rig.open();
        rig.apply(&w, 3);
        let entries = rig.entries();
        let apply = match &entries[1].event {
            Some(fh::entry::Event::Apply(a)) => a,
            _ => panic!(),
        };
        assert!(apply.trx_balances_complete);
        assert_eq!(apply.trx_balance_changes[0].balance_after, 15);
        let (fork, fork_id, fork_ret) = rig.make_block(2, 1);
        rig.persist(&fork, &fork_id, &fork_ret);
        let repaired = w.derive_from_stores(2, 1).unwrap().unwrap();
        assert!(
            !repaired.trx_balances_complete,
            "old fork sidecar must not match"
        );
        w.persist_balances(&fork_id, Some(&[])).unwrap();
        let repaired = w.derive_from_stores(2, 1).unwrap().unwrap();
        assert!(repaired.trx_balances_complete);
        assert!(repaired.trx_balance_changes.is_empty());
        w.persist_balances(&fork_id, None).unwrap();
        assert!(
            !w.derive_from_stores(2, 1)
                .unwrap()
                .unwrap()
                .trx_balances_complete
        );
        std::fs::remove_dir_all(rig.dir).unwrap();
    }

    #[test]
    fn receipt_status_without_block_ret_and_partial_receipt_gap() {
        let rig = Rig::new("receipt-status");
        let (mut block, _, mut ret) = rig.make_block(1, 0);
        block.transactions[0].ret.clear();
        ret.transactioninfo[0].receipt = Some(tron_proto::ResourceReceipt {
            result: tron_proto::transaction::result::ContractResult::Success as i32,
            ..Default::default()
        });
        let event = build_apply(1, &block, Some(&ret), 1);
        assert!(event.txs[0].success);
        assert!(!event.txinfo_missing);
        ret.transactioninfo[0].receipt.as_mut().unwrap().result =
            tron_proto::transaction::result::ContractResult::Revert as i32;
        // A reverted transaction still reports what it cost its sender.
        ret.transactioninfo[0].fee = 345_000;
        let reverted = build_apply(1, &block, Some(&ret), 1);
        assert!(!reverted.txs[0].success);
        assert_eq!(reverted.txs[0].fee, 345_000);
        assert!(reverted.tx_fees_complete);
        // A present TransactionRet container is insufficient: every tx needs
        // its own info or the consumer must stop rather than miss events.
        let mut second = block.transactions[0].clone();
        second.raw_data.as_mut().unwrap().data.push(99);
        block.transactions.push(second);
        let partial = build_apply(1, &block, Some(&ret), 1);
        assert!(partial.txinfo_missing);
        assert!(!partial.tx_fees_complete, "an unknown fee is not a zero fee");
        std::fs::remove_dir_all(rig.dir).unwrap();
    }

    fn mem() -> Arc<dyn KvBackend> {
        Arc::new(MemBackend::new())
    }

    fn tmp_dir(tag: &str) -> std::path::PathBuf {
        let d = std::env::temp_dir().join(format!(
            "tron-fh-writer-{tag}-{}",
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    /// Test rig mirroring what the hook + stores provide: applying a
    /// block writes it to the consensus stores (canonical) and bumps
    /// the head, exactly what `accept_block` guarantees before the
    /// hook fires.
    struct Rig {
        blocks: Arc<dyn KvBackend>,
        block_index: Arc<dyn KvBackend>,
        txret: Arc<dyn KvBackend>,
        dyn_props: Arc<dyn KvBackend>,
        dir: std::path::PathBuf,
    }

    impl Rig {
        fn new(tag: &str) -> Self {
            Self {
                blocks: mem(),
                block_index: mem(),
                txret: mem(),
                dyn_props: mem(),
                dir: tmp_dir(tag),
            }
        }

        fn open(&self) -> FirehoseWriter {
            FirehoseWriter::open(
                &self.dir,
                u64::MAX,
                self.blocks.clone(),
                self.block_index.clone(),
                self.txret.clone(),
                self.dyn_props.clone(),
            )
            .unwrap()
        }

        fn make_block(&self, height: i64, fork: u8) -> (Block, BlockId, TransactionRet) {
            let c = tron_proto::TransferContract {
                owner_address: vec![0x41; 21],
                to_address: vec![0x42; 21],
                amount: height * 10,
            };
            let tx = tron_proto::Transaction {
                raw_data: Some(tron_proto::transaction::Raw {
                    contract: vec![tron_proto::transaction::Contract {
                        r#type: tron_proto::transaction::contract::ContractType::TransferContract
                            as i32,
                        parameter: Some(prost_types::Any {
                            type_url: String::new(),
                            value: c.encode_to_vec(),
                        }),
                        ..Default::default()
                    }],
                    data: vec![height as u8, fork],
                    ..Default::default()
                }),
                ret: vec![tron_proto::transaction::Result {
                    contract_ret: tron_proto::transaction::result::ContractResult::Success as i32,
                    ..Default::default()
                }],
                ..Default::default()
            };
            let tx_id = tron_crypto::hash::sha256(&tx.raw_data.as_ref().unwrap().encode_to_vec());
            let block = Block {
                transactions: vec![tx],
                block_header: Some(tron_proto::BlockHeader {
                    raw_data: Some(tron_proto::block_header::Raw {
                        number: height,
                        timestamp: 1_700_000_000_000 + height * 3000,
                        witness_address: vec![fork; 21],
                        ..Default::default()
                    }),
                    ..Default::default()
                }),
            };
            let id = tron_types::block_id_from_block(&block).unwrap();
            let ret = TransactionRet {
                block_number: height,
                block_time_stamp: 1_700_000_000_000 + height * 3000,
                transactioninfo: vec![tron_proto::TransactionInfo {
                    id: tx_id.to_vec(),
                    block_number: height,
                    ..Default::default()
                }],
            };
            (block, id, ret)
        }

        /// Persist a block to the stores + advance the head — what the
        /// node has already done by the time the hook fires.
        fn persist(&self, block: &Block, id: &BlockId, ret: &TransactionRet) {
            BlockStore::new(self.blocks.clone()).put(id, block).unwrap();
            BlockIndexStore::new(self.block_index.clone())
                .put(id)
                .unwrap();
            TransactionRetStore::new(self.txret.clone())
                .put(id.num() as i64, ret)
                .unwrap();
            let dp = DynamicPropertiesStore::new(self.dyn_props.clone());
            if dp.latest_block_header_number().unwrap_or(0) < id.num() as i64 {
                dp.save_latest_block_header_number(id.num() as i64);
            }
        }

        fn apply(&self, w: &FirehoseWriter, height: i64) {
            let (block, id, ret) = self.make_block(height, 0);
            self.persist(&block, &id, &ret);
            w.on_block_applied(&block, &id, &ret).unwrap();
        }

        fn entries(&self) -> Vec<fh::Entry> {
            tron_index::FirehoseLogReader::new(self.dir.clone())
                .read_from(1, 1000)
                .unwrap()
                .into_iter()
                .map(|(_, p)| fh::Entry::decode(p.as_slice()).unwrap())
                .collect()
        }

        /// A block whose firehose entry exceeds the log's frame cap —
        /// permanently unappendable by design. The entry carries decoded
        /// facts, so the oversize payload must come from the txinfo's VM
        /// logs (which `build_apply` copies into the entry verbatim).
        fn make_oversize_block(&self, height: i64, fork: u8) -> (Block, BlockId, TransactionRet) {
            let (block, id, mut ret) = self.make_block(height, fork);
            ret.transactioninfo[0].log = vec![tron_proto::transaction_info::Log {
                address: vec![0xee; 20],
                topics: vec![],
                data: vec![0u8; tron_index::FIREHOSE_MAX_FRAME_PAYLOAD + 1024],
            }];
            (block, id, ret)
        }
    }

    fn heights(entries: &[fh::Entry]) -> Vec<(char, i64)> {
        entries
            .iter()
            .map(|e| match &e.event {
                Some(fh::entry::Event::Apply(a)) => ('A', a.height),
                Some(fh::entry::Event::Unwind(u)) => ('U', u.to_height),
                None => ('?', 0),
            })
            .collect()
    }

    #[test]
    fn applies_carry_decoded_tx_facts() {
        let rig = Rig::new("facts");
        let w = rig.open();
        rig.apply(&w, 1);
        rig.apply(&w, 2);
        let entries = rig.entries();
        assert_eq!(heights(&entries), vec![('A', 1), ('A', 2)]);
        let Some(fh::entry::Event::Apply(a)) = &entries[1].event else {
            panic!()
        };
        assert_eq!(a.txs.len(), 1);
        let tx = &a.txs[0];
        assert!(tx.success);
        assert_eq!(tx.from, vec![0x41; 21]);
        assert_eq!(tx.to, vec![0x42; 21]);
        assert_eq!(tx.amount, 20);
        assert_eq!(entries[0].seq, 1);
        assert_eq!(entries[1].seq, 2);
    }

    #[test]
    fn reorg_reapply_emits_unwind_then_apply() {
        let rig = Rig::new("reorg");
        let w = rig.open();
        for h in 1..=3 {
            rig.apply(&w, h);
        }
        // Reorg: height 2 re-applies on a new branch.
        let (block, id, ret) = rig.make_block(2, 1);
        rig.persist(&block, &id, &ret);
        w.on_block_applied(&block, &id, &ret).unwrap();
        rig.apply(&w, 3);
        assert_eq!(
            heights(&rig.entries()),
            vec![('A', 1), ('A', 2), ('A', 3), ('U', 1), ('A', 2), ('A', 3)]
        );
        assert_eq!(w.counters().unwinds.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn missed_blocks_are_repaired_from_the_stores() {
        let rig = Rig::new("gap");
        {
            let w = rig.open();
            rig.apply(&w, 1);
        } // firehose "off"

        // Blocks 2-3 happen without the writer (persisted to stores only).
        for h in 2..=3 {
            let (block, id, ret) = rig.make_block(h, 0);
            rig.persist(&block, &id, &ret);
        }

        // Reopen; block 4 applies → 2..3 derive from the stores first.
        let w = rig.open();
        rig.apply(&w, 4);
        let entries = rig.entries();
        assert_eq!(
            heights(&entries),
            vec![('A', 1), ('A', 2), ('A', 3), ('A', 4)]
        );
        // Repaired entries carry the same decoded facts as live ones.
        let Some(fh::entry::Event::Apply(a)) = &entries[1].event else {
            panic!()
        };
        assert_eq!(a.txs[0].amount, 20);
        assert!(!a.txinfo_missing);
        assert_eq!(w.counters().gap_repaired_blocks.load(Ordering::Relaxed), 2);
    }

    /// A power loss left a zero-filled region after the last fsynced entry.
    /// It frames as length/CRC-valid empty entries, and the old open took
    /// such a head for an EMPTY log: no reconciliation, no gap repair — the
    /// next apply landed as an orphan far above the last logged height. The
    /// head must be the last real entry, so the lost heights re-derive.
    #[test]
    fn zero_filled_tail_is_not_an_empty_log() {
        let rig = Rig::new("zerotail");
        {
            let w = rig.open();
            rig.apply(&w, 1);
            rig.apply(&w, 2);
        }
        let seg = std::fs::read_dir(&rig.dir).unwrap().next().unwrap().unwrap().path();
        let mut bytes = std::fs::read(&seg).unwrap();
        bytes.extend_from_slice(&[0u8; 341 * 8]);
        std::fs::write(&seg, bytes).unwrap();
        // Blocks 3-4 were applied by the chain but their entries were lost.
        for h in 3..=4 {
            let (block, id, ret) = rig.make_block(h, 0);
            rig.persist(&block, &id, &ret);
        }

        let w = rig.open();
        rig.apply(&w, 5);
        let entries = rig.entries();
        assert_eq!(
            heights(&entries),
            vec![('A', 1), ('A', 2), ('A', 3), ('A', 4), ('A', 5)]
        );
        assert_eq!(
            entries.iter().map(|e| e.seq).collect::<Vec<_>>(),
            vec![1, 2, 3, 4, 5],
            "the zero-fill consumed no seqs"
        );
    }

    /// When the APPLY following a reorg's UNWIND cannot be appended, the
    /// in-memory head must already reflect the unwind: a stale (higher)
    /// head would classify the NEXT apply as another reorg and emit a
    /// second UNWIND — permanently and silently skipping the lost height,
    /// with the second unwind even re-anchoring the consumers' height-
    /// continuity check so nothing downstream flags the hole. With the
    /// head tracked per append, the unappendable height is skipped once
    /// (an explicit height jump) and the stream continues cleanly.
    #[test]
    fn failed_apply_after_unwind_never_emits_a_second_unwind() {
        let rig = Rig::new("unwind-then-fail");
        let w = rig.open();
        for h in 1..=3 {
            rig.apply(&w, h);
        }
        // Reorg re-apply at height 2 with an entry past the frame cap:
        // the UNWIND appends, the APPLY cannot.
        let (block, id, ret) = rig.make_oversize_block(2, 1);
        rig.persist(&block, &id, &ret);
        w.on_block_applied(&block, &id, &ret).unwrap();
        // The chain continues on the new branch.
        let (b3, id3, ret3) = rig.make_block(3, 1);
        rig.persist(&b3, &id3, &ret3);
        w.on_block_applied(&b3, &id3, &ret3).unwrap();
        assert_eq!(
            heights(&rig.entries()),
            vec![('A', 1), ('A', 2), ('A', 3), ('U', 1), ('A', 3)],
            "height 2 is skipped as a visible jump, not buried under a second unwind"
        );
        assert_eq!(w.counters().unwinds.load(Ordering::Relaxed), 1);
    }

    /// Gap repair must skip a canonical block whose entry exceeds the
    /// frame cap (it can never be appended — retrying would wedge the
    /// repair window forever) and keep repairing the heights above it.
    #[test]
    fn unappendable_block_is_skipped_during_gap_repair() {
        let rig = Rig::new("gap-oversize");
        {
            let w = rig.open();
            rig.apply(&w, 1);
        } // firehose "off"

        // Heights 2 (oversize) and 3 (ordinary) land in the stores only.
        let (b2, id2, ret2) = rig.make_oversize_block(2, 0);
        rig.persist(&b2, &id2, &ret2);
        let (b3, id3, ret3) = rig.make_block(3, 0);
        rig.persist(&b3, &id3, &ret3);

        let w = rig.open();
        rig.apply(&w, 4);
        assert_eq!(
            heights(&rig.entries()),
            vec![('A', 1), ('A', 3), ('A', 4)],
            "the unappendable height is a jump; repair continues past it"
        );
        assert_eq!(w.counters().gap_repaired_blocks.load(Ordering::Relaxed), 1);
    }

    /// java's `InternalTransaction` records a plain (TRX-only) call leg
    /// with the no-token sentinel `tokenId == "0"`; only a positive id
    /// is a real TRC10 move. `build_apply` must not surface that "0" as
    /// a token leg, or external consumers would see a phantom token on
    /// every ordinary contract call.
    #[test]
    fn internal_tx_zero_token_sentinel_is_not_emitted() {
        let owner = vec![0x41; 21];
        let to = vec![0x42; 21];
        let raw = tron_proto::transaction::Raw {
            contract: vec![tron_proto::transaction::Contract {
                r#type: tron_proto::transaction::contract::ContractType::TriggerSmartContract
                    as i32,
                parameter: Some(prost_types::Any {
                    type_url: String::new(),
                    value: tron_proto::TriggerSmartContract {
                        owner_address: owner.clone(),
                        contract_address: to.clone(),
                        ..Default::default()
                    }
                    .encode_to_vec(),
                }),
                ..Default::default()
            }],
            ..Default::default()
        };
        let tx = tron_proto::Transaction {
            raw_data: Some(raw),
            ret: vec![tron_proto::transaction::Result {
                contract_ret: tron_proto::transaction::result::ContractResult::Success as i32,
                ..Default::default()
            }],
            ..Default::default()
        };
        let tx_id = tron_crypto::hash::sha256(&tx.raw_data.as_ref().unwrap().encode_to_vec());
        let block = Block {
            transactions: vec![tx],
            block_header: Some(tron_proto::BlockHeader {
                raw_data: Some(tron_proto::block_header::Raw {
                    number: 100,
                    ..Default::default()
                }),
                ..Default::default()
            }),
        };
        // Two internal transactions: one a plain TRX-only call (the "0"
        // sentinel), one a real TRC10 move (positive id).
        let ret = TransactionRet {
            block_number: 100,
            block_time_stamp: 0,
            transactioninfo: vec![tron_proto::TransactionInfo {
                id: tx_id.to_vec(),
                block_number: 100,
                internal_transactions: vec![
                    tron_proto::InternalTransaction {
                        caller_address: owner.clone(),
                        transfer_to_address: to.clone(),
                        call_value_info: vec![
                            tron_proto::internal_transaction::CallValueInfo {
                                call_value: 7,
                                token_id: String::new(),
                            },
                            tron_proto::internal_transaction::CallValueInfo {
                                call_value: 0,
                                token_id: "0".to_string(),
                            },
                        ],
                        ..Default::default()
                    },
                    tron_proto::InternalTransaction {
                        caller_address: owner.clone(),
                        transfer_to_address: to.clone(),
                        call_value_info: vec![tron_proto::internal_transaction::CallValueInfo {
                            call_value: 5,
                            token_id: "1000001".to_string(),
                        }],
                        ..Default::default()
                    },
                ],
                ..Default::default()
            }],
        };

        let a = build_apply(100, &block, Some(&ret), 0);
        let itxs = &a.txs[0].internal_txs;
        assert_eq!(itxs.len(), 2);
        // Plain call leg: TRX value carried, no phantom token id.
        assert_eq!(itxs[0].call_value, 7);
        assert_eq!(
            itxs[0].token_id, "",
            "the \"0\" sentinel must not surface as a token"
        );
        // Real TRC10 move: positive id preserved.
        assert_eq!(itxs[1].token_id, "1000001");
    }

    /// The state was put back to an earlier block of the same chain (a
    /// snapshot restored under the log, or a power loss): the log is ahead of
    /// the chain head and records, at that head's height, the canonical block.
    /// Consumers already hold what is above; nothing is unwound, and blocks
    /// applied again with the recorded ids are not appended a second time.
    #[test]
    fn log_ahead_of_an_agreeing_chain_head_is_kept() {
        let rig = Rig::new("ahead");
        {
            let w = rig.open();
            for h in 1..=5 {
                rig.apply(&w, h);
            }
        }
        DynamicPropertiesStore::new(rig.dyn_props.clone()).save_latest_block_header_number(3);
        let w = rig.open();
        assert_eq!(rig.entries().len(), 5, "no unwind at open");
        // Start-up recovery repeats the head block, as an imported block or
        // as an alignment to the head; the log already holds it.
        let (_, head_id, _) = rig.make_block(3, 0);
        w.import_apply(fh::BlockApplied {
            height: 3,
            block_id: head_id.as_bytes().to_vec(),
            trx_balances_complete: true,
            ..Default::default()
        })
        .unwrap();
        w.align_assisted_head(3).unwrap();
        w.on_block_applied(&rig.make_block(3, 0).0, &head_id, &rig.make_block(3, 0).2)
            .unwrap();
        assert_eq!(rig.entries().len(), 5, "the head block again adds nothing");
        rig.apply(&w, 4);
        rig.apply(&w, 5);
        assert_eq!(rig.entries().len(), 5, "the same blocks again add nothing");
        assert_eq!(w.counters().unwinds.load(Ordering::Relaxed), 0);
        rig.apply(&w, 6);
        assert_eq!(
            heights(&rig.entries()),
            vec![('A', 1), ('A', 2), ('A', 3), ('A', 4), ('A', 5), ('A', 6)]
        );
    }

    /// As above across a restart in the middle, and far beyond the distance
    /// at which a log that does NOT agree with the chain is refused.
    #[test]
    fn log_far_ahead_of_an_agreeing_chain_head_is_kept_across_restarts() {
        let rig = Rig::new("far-ahead");
        const TOP: i64 = 10_040;
        {
            let w = rig.open();
            for h in 1..=TOP {
                rig.apply(&w, h);
            }
        }
        let dp = DynamicPropertiesStore::new(rig.dyn_props.clone());
        dp.save_latest_block_header_number(10);
        {
            let w = rig.open();
            for h in 11..=20 {
                rig.apply(&w, h);
            }
        }
        // `persist` keeps the highest head it has seen; put it where the
        // re-execution stopped.
        dp.save_latest_block_header_number(20);
        let w = rig.open();
        for h in 21..=TOP + 1 {
            rig.apply(&w, h);
        }
        assert_eq!(w.counters().unwinds.load(Ordering::Relaxed), 0);
        let reader = tron_index::FirehoseLogReader::new(rig.dir.clone());
        let all = reader.read_from(1, usize::MAX).unwrap();
        assert_eq!(all.len() as i64, TOP + 1, "one entry per height, none twice");
    }

    /// A block applied again that is NOT the one the kept log recorded makes
    /// the log unwind there, like any reorg.
    #[test]
    fn a_different_block_under_a_kept_log_unwinds_it() {
        let rig = Rig::new("ahead-fork");
        {
            let w = rig.open();
            for h in 1..=6 {
                rig.apply(&w, h);
            }
        }
        DynamicPropertiesStore::new(rig.dyn_props.clone()).save_latest_block_header_number(3);
        let w = rig.open();
        rig.apply(&w, 4);
        let (b5, id5, ret5) = rig.make_block(5, 1);
        rig.persist(&b5, &id5, &ret5);
        w.on_block_applied(&b5, &id5, &ret5).unwrap();
        // 6 on the new branch is an ordinary append: nothing of the old log
        // is trusted above the unwind.
        let (b6, id6, ret6) = rig.make_block(6, 1);
        rig.persist(&b6, &id6, &ret6);
        w.on_block_applied(&b6, &id6, &ret6).unwrap();
        let entries = rig.entries();
        assert_eq!(
            heights(&entries),
            vec![
                ('A', 1),
                ('A', 2),
                ('A', 3),
                ('A', 4),
                ('A', 5),
                ('A', 6),
                ('U', 4),
                ('A', 5),
                ('A', 6)
            ]
        );
        let Some(fh::entry::Event::Apply(a)) = &entries[7].event else { panic!() };
        assert_eq!(a.block_id, id5.as_bytes().to_vec());
    }

    /// A log AHEAD of the recovered consensus head must unwind to the
    /// solidified height, not merely to the recovered head: the crash that
    /// rolled the chain back may also have truncated a reorg's UNWIND +
    /// re-APPLY entries, leaving the log's record AT the recovered head
    /// height on the abandoned branch. An `UNWIND(consensus_head)` would
    /// keep that orphaned block forever — the next apply extends the head,
    /// so neither the reorg path nor gap repair ever retracts it. Unwinding
    /// to solidified (at or below any fork point) drops it, and the
    /// canonical branch re-derives from the stores on the next apply.
    #[test]
    fn open_unwinds_ahead_log_to_the_solidified_height() {
        let rig = Rig::new("ahead-solid");
        {
            let w = rig.open();
            for h in 1..=5 {
                rig.apply(&w, h);
            }
        }
        let dp = DynamicPropertiesStore::new(rig.dyn_props.clone());
        dp.save_latest_solidified_block_num(3);
        // The lost reorg + rollback: height 4's canonical id becomes B′ and
        // the recovered consensus head is 4, while the log head is still the
        // old-branch APPLY(5).
        let (b4b, id4b, ret4b) = rig.make_block(4, 1);
        rig.persist(&b4b, &id4b, &ret4b);
        dp.save_latest_block_header_number(4);

        let w = rig.open();
        assert_eq!(
            heights(&rig.entries()).last().copied(),
            Some(('U', 3)),
            "ahead log unwinds to the solidified height, not the recovered head"
        );

        // The next apply gap-repairs the canonical branch above the unwind:
        // height 4 re-derives as B′ before height 5 appends.
        let (b5b, id5b, ret5b) = rig.make_block(5, 1);
        rig.persist(&b5b, &id5b, &ret5b);
        w.on_block_applied(&b5b, &id5b, &ret5b).unwrap();
        let entries = rig.entries();
        assert_eq!(
            heights(&entries),
            vec![
                ('A', 1),
                ('A', 2),
                ('A', 3),
                ('A', 4),
                ('A', 5),
                ('U', 3),
                ('A', 4),
                ('A', 5)
            ]
        );
        let Some(fh::entry::Event::Apply(a)) = &entries[6].event else {
            panic!()
        };
        assert_eq!(
            a.block_id,
            id4b.as_bytes().to_vec(),
            "height 4 repairs to the canonical branch"
        );
    }

    /// A log head at `APPLY(N, B)` whose canonical id at height N is a
    /// DIFFERENT id B′ marks an abandoned branch: a tip reorg replaced
    /// block N and the executor committed B′ durably, but a crash landed
    /// before the log's UNWIND + APPLY(B′) were fsynced, so the torn tail
    /// was truncated and the log head is still the old-branch APPLY(N).
    /// Heights are equal, so a height-only reconciliation sees a no-op and
    /// would strand consumers on the orphaned block forever. Comparing the
    /// recorded block id to the canonical id catches it; open() must UNWIND
    /// to the last provably-common (solidified) height. When the ids match
    /// (no reorg) there is nothing to reconcile and open() stays a no-op.
    #[test]
    fn open_unwinds_equal_height_log_head_on_abandoned_branch() {
        // Divergent branch: the canonical id at the head height is
        // swapped out from under a log head that still records the old id.
        let rig = Rig::new("branch-swap");
        {
            let w = rig.open();
            for h in 1..=5 {
                rig.apply(&w, h);
            }
        }
        // The solidified/irreversible head is at or below the true fork
        // point — the last height provably common to both branches.
        DynamicPropertiesStore::new(rig.dyn_props.clone()).save_latest_solidified_block_num(3);
        // The lost reorg: height 5's canonical id becomes B′, but the
        // consensus head stays at 5, so heights still match.
        let (b5b, id5b, ret5b) = rig.make_block(5, 1);
        let (_, id5a, _) = rig.make_block(5, 0);
        assert_ne!(
            id5a.as_bytes(),
            id5b.as_bytes(),
            "the two branches' height-5 ids must differ for the swap to be meaningful"
        );
        rig.persist(&b5b, &id5b, &ret5b);

        let w = rig.open();
        // UNWIND to the solidified height (3), NOT the N-1 fallback (4) and
        // NOT a no-op: this proves reconciliation used the solidified
        // last-common height, not merely the equal-height comparison.
        assert_eq!(
            heights(&rig.entries()).last().copied(),
            Some(('U', 3)),
            "abandoned-branch head unwinds to the solidified last-common height"
        );
        assert_eq!(w.counters().unwinds.load(Ordering::Relaxed), 1);
        drop(w);

        // Control: identical shape, but the canonical id at the head
        // height still equals what the log recorded (no reorg happened).
        let rig2 = Rig::new("branch-match");
        {
            let w = rig2.open();
            for h in 1..=5 {
                rig2.apply(&w, h);
            }
        }
        DynamicPropertiesStore::new(rig2.dyn_props.clone()).save_latest_solidified_block_num(3);
        let before = rig2.entries().len();
        let w2 = rig2.open();
        assert_eq!(
            rig2.entries().len(),
            before,
            "matching ids at equal heights: no reconciliation entry appended"
        );
        assert_eq!(w2.counters().unwinds.load(Ordering::Relaxed), 0);
    }

    /// A non-empty log whose head is above the recovered consensus head,
    /// combined with NO consensus head at all, means the firehose
    /// directory survived a wiped or replaced data directory. Auto-emitting
    /// `UNWIND(0)` would tell every consumer to delete all derived data, so
    /// open() must refuse rather than silently reconcile to nothing.
    #[test]
    fn open_refuses_a_log_head_above_an_absent_consensus_head() {
        let rig = Rig::new("mismatch-dir");
        {
            let w = rig.open();
            for h in 1..=5 {
                rig.apply(&w, h);
            }
        }
        // Reopen against a fresh/empty state store: no latest block header
        // number, so the consensus head reads as absent.
        let empty_dyn_props = mem();
        let res = FirehoseWriter::open(
            &rig.dir,
            u64::MAX,
            rig.blocks.clone(),
            rig.block_index.clone(),
            rig.txret.clone(),
            empty_dyn_props,
        );
        assert!(
            matches!(res, Err(IndexError::Corrupt(_))),
            "a log head above an absent consensus head must refuse to open, not auto-UNWIND"
        );
    }
}
