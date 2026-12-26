//! Pluggable transaction mempool interface.
//!
//! `eth_sendRawTransaction` and `broadcastTransaction` accept incoming
//! transactions over JSON-RPC. The RPC crate doesn't own a P2P stack
//! or a full mempool implementation — that lives in `tron-net` /
//! `tron-executor`. We expose a trait so the application wiring layer
//! can plug in whichever backend it wants:
//!
//! * A real `tron-net`-backed mempool that broadcasts to peers.
//! * An in-process `InMemoryMempool` for tests and dev nodes.
//! * A `RejectingMempool` (the default when no implementation is
//!   attached) that returns `unsupported` to every submit.

use std::sync::{Arc, Mutex};

/// One pending transaction as surfaced through the trait. Carries
/// just enough for `txpool_content` / `txpool_inspect` to decode and
/// summarise (the protobuf bytes + the canonical `tx_id` +
/// arrival-order timestamp). Decoding stays on the RPC side so the
/// mempool trait can stay TRON-agnostic.
#[derive(Debug, Clone)]
pub struct MempoolEntry {
    pub tx_id: [u8; 32],
    pub raw_bytes: Vec<u8>,
    /// Wall-clock ms when the mempool first accepted this tx. Used
    /// by `txpool_inspect` to sort the per-sender lists oldest-first.
    pub received_at_ms: i64,
}

/// Why a transaction was refused before it was taken in, by the codes of
/// java-tron's `Return.response_code`: what a wallet and an operator decide
/// by. The contract of this node's RPC, typed where the refusal is made —
/// never read out of a message's text.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RefusalCode {
    /// No signature, one that recovers no key, or signers the owner's
    /// permission does not let act (`SIGERROR`).
    Signature,
    /// Already held, or included a moment ago (`DUP_TRANSACTION_ERROR`):
    /// the same transaction is on its way, nothing of this sending is new.
    Duplicate,
    /// Its reference block is not one of this chain (`TAPOS_ERROR`).
    Tapos,
    /// Expired, or expiring too far ahead (`TRANSACTION_EXPIRATION_ERROR`).
    Expiration,
    /// Larger than a transaction may be (`TOO_BIG_TRANSACTION_ERROR`).
    TooBig,
    /// The pool is full for now (`SERVER_BUSY`): the same may be sent again.
    Busy,
    /// The contract's own checks refuse it in the state of the head
    /// (`CONTRACT_VALIDATE_ERROR`): a balance, an owner, a parameter.
    ContractValidate,
    /// Anything else (`OTHER_ERROR`).
    Other,
}
impl RefusalCode {
    /// The name java-tron gives the code over HTTP.
    pub fn java_name(self) -> &'static str {
        match self {
            Self::Signature => "SIGERROR",
            Self::Duplicate => "DUP_TRANSACTION_ERROR",
            Self::Tapos => "TAPOS_ERROR",
            Self::Expiration => "TRANSACTION_EXPIRATION_ERROR",
            Self::TooBig => "TOO_BIG_TRANSACTION_ERROR",
            Self::Busy => "SERVER_BUSY",
            Self::ContractValidate => "CONTRACT_VALIDATE_ERROR",
            Self::Other => "OTHER_ERROR",
        }
    }
    /// Its number in `Return.response_code` (api.proto), for gRPC.
    pub fn java_number(self) -> i32 {
        match self {
            Self::Signature => 1,
            Self::ContractValidate => 2,
            Self::Duplicate => 5,
            Self::Tapos => 6,
            Self::TooBig => 7,
            Self::Expiration => 8,
            Self::Busy => 9,
            Self::Other => 20,
        }
    }
}

/// Outcome of a `submit` call.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SubmitOutcome {
    /// Tx was accepted into the mempool and (if a broadcast backend is
    /// configured) queued for P2P propagation. Returns the canonical
    /// 32-byte transaction id.
    Accepted([u8; 32]),
    /// Refused before it was taken in: the code says why, the reason is
    /// the text wallets see.
    Rejected { code: RefusalCode, reason: String },
    /// The node has no mempool/broadcast layer configured. Distinct
    /// from `Rejected` so wallets know to retry against a different
    /// node rather than re-encode the same transaction.
    Unsupported,
}

/// Trait every mempool backend implements.
pub trait Mempool: Send + Sync {
    /// Accept a raw transaction. The bytes are protocol-defined: for
    /// TRON, this is the `protobuf-encoded Transaction` (NOT
    /// RLP-encoded as on Ethereum). For Ethereum compatibility via
    /// `eth_sendRawTransaction`, callers should decode RLP first and
    /// re-encode into TRON form before invoking this.
    fn submit_tron(&self, raw: &[u8]) -> SubmitOutcome;

    /// Number of pending transactions awaiting block inclusion.
    fn pending_count(&self) -> usize {
        0
    }

    /// Snapshot every pending transaction. Used by the `txpool_*`
    /// JSON-RPC family (`status` / `content` / `inspect`) to expose
    /// the pool to clients. Default impl returns an empty list — a
    /// no-op for mempools that don't track per-tx state.
    fn pending_snapshot(&self) -> Vec<MempoolEntry> {
        Vec::new()
    }
}

/// Default in-memory implementation. Accepts the bytes, records them
/// in a `Vec`, returns the sha256 as the id. **No broadcast.** Useful
/// for tests and dev nodes; a production node should wire up a real
/// `tron-net` mempool instead.
#[derive(Default)]
pub struct InMemoryMempool {
    pending: Mutex<Vec<Vec<u8>>>,
}

impl InMemoryMempool {
    pub fn new() -> Arc<Self> {
        Arc::new(Self::default())
    }

    /// Snapshot every pending transaction. Used by tests + by the
    /// future broadcast layer when it picks up tx to send to peers.
    pub fn drain(&self) -> Vec<Vec<u8>> {
        let mut p = self.pending.lock().unwrap();
        std::mem::take(&mut *p)
    }
}

impl Mempool for InMemoryMempool {
    fn submit_tron(&self, raw: &[u8]) -> SubmitOutcome {
        if raw.is_empty() {
            return SubmitOutcome::Rejected { code: RefusalCode::Other, reason: "empty payload".into() };
        }
        let tx_id = tron_crypto::hash::sha256(raw);
        self.pending.lock().unwrap().push(raw.to_vec());
        SubmitOutcome::Accepted(tx_id)
    }

    fn pending_count(&self) -> usize {
        self.pending.lock().unwrap().len()
    }

    fn pending_snapshot(&self) -> Vec<MempoolEntry> {
        // No real timestamp tracking — synthesise a monotonic value
        // from insertion order so callers that sort by `received_at_ms`
        // get a stable ordering.
        let pending = self.pending.lock().unwrap();
        pending
            .iter()
            .enumerate()
            .map(|(idx, raw)| MempoolEntry {
                tx_id: tron_crypto::hash::sha256(raw),
                raw_bytes: raw.clone(),
                received_at_ms: idx as i64,
            })
            .collect()
    }
}
