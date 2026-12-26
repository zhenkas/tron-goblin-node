//! A latest `triggerConstantContract` answers from one applied state.
//!
//! The node publishes a block store by store and rolls a branch back store by
//! store (`snapshot_reorg = false`, the BlockSession/undo path). A call that
//! reads the live stores while that happens can see the head header of one
//! state and an account of another. On a node without a witness the RPC runs
//! the whole call inside the committed-read gate, which is the fleet apply
//! lock every applier holds for its whole apply region.
//!
//! The chain: genesis (block 1), branch A = block 2a with an ALICE→BOB
//! transfer that creates BOB, branch B = empty 2b + 3b. The contract returns
//! `NUMBER` (the head header, read from dyn-props before the VM) and
//! `BALANCE(BOB)` (an account read inside the VM). Each test is also run
//! with the gate off and must then see a mixed answer — the proof that the
//! pause really falls between the two reads or the two publications.

use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use std::sync::mpsc;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use hex_literal::hex;
use prost::Message as _;
use serde_json::{json, Value};
use tron_chainbase::{AccountStore, CodeStore, KvBackend, KvError, MemBackend, WriteOp};
use tron_crypto::address::Address;
use tron_executor::StateBackends;
use tron_node::sync::{AcceptOutcome, SyncConfig, SyncDriver, SyncLeadership};
use tron_proto::block_header::Raw as BlockHeaderRaw;
use tron_proto::transaction::{contract::ContractType, Contract as TxContract, Raw as TxRaw};
use tron_proto::{Account, AccountType, Block, BlockHeader, Transaction, TransferContract};
use tron_rpc::{methods, EthCallBackends, RpcState};
use tron_tvm::database::code_hash;
use tron_types::{block_id_from_block, sign_block, BlockId};

const ALICE: [u8; 21] = hex!("412e988a386a799f506693793c6a5af6b54dfaabfb");
const ALICE_PRIV: [u8; 32] =
    hex!("1234567890123456789012345678901234567890123456789012345678901234");
const BOB: [u8; 21] = hex!("41bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb");
const VIEW: [u8; 21] = hex!("41c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1c1");
const REVERTS: [u8; 21] = hex!("41c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2c2");
const LOOPS: [u8; 21] = hex!("41c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3");
const SENT: i64 = 500_000;
const WAIT: Duration = Duration::from_secs(10);

// ---------------------------------------------------------------- stores

/// A one-shot stop: the stopped thread tells it has arrived, then waits.
struct Pause {
    reached: mpsc::Sender<()>,
    go: mpsc::Receiver<()>,
}

fn pause() -> (Pause, mpsc::Receiver<()>, mpsc::Sender<()>) {
    let (reached, reached_rx) = mpsc::channel();
    let (go_tx, go) = mpsc::channel();
    (Pause { reached, go }, reached_rx, go_tx)
}

impl Pause {
    fn stop(self) {
        self.reached.send(()).unwrap();
        self.go.recv_timeout(WAIT).expect("the test lets a paused thread go");
    }
}

/// What the two watched stores (accounts and dyn-props) have seen.
#[derive(Default)]
struct Probe {
    /// Stop the next account read (armed for the reader only).
    on_account_read: Mutex<Option<Pause>>,
    /// Stop the next write to one of the two stores once the other one has
    /// been written since arming: between the publications of the two.
    between_publications: Mutex<Option<Pause>>,
    written: Mutex<Vec<&'static str>>,
    writes: AtomicUsize,
}

impl Probe {
    fn arm_read(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        let (p, reached, go) = pause();
        *self.on_account_read.lock().unwrap() = Some(p);
        (reached, go)
    }

    fn arm_between(&self) -> (mpsc::Receiver<()>, mpsc::Sender<()>) {
        self.written.lock().unwrap().clear();
        let (p, reached, go) = pause();
        *self.between_publications.lock().unwrap() = Some(p);
        (reached, go)
    }
}

struct Watched {
    name: &'static str,
    inner: Arc<dyn KvBackend>,
    probe: Arc<Probe>,
}

impl Watched {
    fn read(&self) {
        if self.name == "accounts" {
            let p = self.probe.on_account_read.lock().unwrap().take();
            if let Some(p) = p {
                p.stop();
            }
        }
    }

    fn write<T>(&self, f: impl FnOnce() -> Result<T, KvError>) -> Result<T, KvError> {
        let other = if self.name == "accounts" { "dyn_props" } else { "accounts" };
        let stop = self.probe.written.lock().unwrap().contains(&other);
        if stop {
            let p = self.probe.between_publications.lock().unwrap().take();
            if let Some(p) = p {
                p.stop();
            }
        }
        let r = f();
        self.probe.written.lock().unwrap().push(self.name);
        self.probe.writes.fetch_add(1, Ordering::SeqCst);
        r
    }
}

impl KvBackend for Watched {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        self.read();
        self.inner.get(key)
    }
    fn multi_get(&self, keys: &[&[u8]]) -> Result<Vec<Option<Vec<u8>>>, KvError> {
        self.read();
        self.inner.multi_get(keys)
    }
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        self.write(|| self.inner.put(key, value))
    }
    fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        self.write(|| self.inner.delete(key))
    }
    fn write_batch(&self, ops: &[WriteOp]) -> Result<(), KvError> {
        self.write(|| self.inner.write_batch(ops))
    }
    fn write_batch_sync(&self, ops: &[WriteOp]) -> Result<(), KvError> {
        self.write(|| self.inner.write_batch_sync(ops))
    }
    fn scan_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        self.inner.scan_all()
    }
    fn scan_from(&self, start: &[u8], limit: usize) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        self.inner.scan_from(start, limit)
    }
    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        self.inner.scan_prefix(prefix)
    }
    fn scan_back_from(
        &self,
        before: &[u8],
        limit: usize,
    ) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        self.inner.scan_back_from(before, limit)
    }
}

fn mem() -> Arc<dyn KvBackend> {
    Arc::new(MemBackend::new())
}

fn watched(name: &'static str, probe: &Arc<Probe>) -> Arc<dyn KvBackend> {
    Arc::new(Watched { name, inner: mem(), probe: probe.clone() })
}

// ---------------------------------------------------------------- chain

fn block_time_base_ms() -> i64 {
    use std::sync::OnceLock;
    static BASE: OnceLock<i64> = OnceLock::new();
    *BASE.get_or_init(|| {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_millis() as i64;
        (now / 3_000) * 3_000
    })
}

/// The `n`-th transfer (its own timestamp, so its own id).
fn alice_transfer(to: [u8; 21], amount: i64, n: i64) -> Transaction {
    let base_ms = block_time_base_ms();
    let tc = TransferContract {
        owner_address: ALICE.to_vec(),
        to_address: to.to_vec(),
        amount,
    };
    let mut tx = Transaction {
        raw_data: Some(TxRaw {
            contract: vec![TxContract {
                r#type: ContractType::TransferContract as i32,
                parameter: Some(prost_types::Any {
                    type_url: "type.googleapis.com/protocol.TransferContract".into(),
                    value: tc.encode_to_vec(),
                }),
                ..Default::default()
            }],
            expiration: base_ms + 600_000,
            timestamp: base_ms + n,
            ..Default::default()
        }),
        signature: vec![],
        ret: vec![],
        unparsed_field10: None,
        pq_auth_sig: Vec::new(),
    };
    tron_types::sign_transaction(&mut tx, &ALICE_PRIV).unwrap();
    tx
}

/// Block `num` over `parent`, `offset_ms` after the genesis time.
fn block(num: i64, parent: &BlockId, offset_ms: i64, txs: Vec<Transaction>) -> Block {
    let tx_trie = tron_types::calc_tx_trie_root(&txs)
        .map(|h| h.to_vec())
        .unwrap_or_default();
    let mut block = Block {
        transactions: txs,
        block_header: Some(BlockHeader {
            raw_data: Some(BlockHeaderRaw {
                timestamp: block_time_base_ms() + offset_ms,
                tx_trie_root: tx_trie,
                parent_hash: parent.as_bytes().to_vec(),
                number: num,
                witness_id: 0,
                witness_address: ALICE.to_vec(),
                version: 28,
                account_state_root: Vec::new(),
            }),
            witness_signature: Vec::new(),
            pq_auth_sig: None,
        }),
    };
    sign_block(&mut block, &ALICE_PRIV).expect("sign");
    block
}

fn id(b: &Block) -> BlockId {
    block_id_from_block(b).unwrap()
}

// ---------------------------------------------------------------- node

struct Node {
    state: StateBackends,
    driver: SyncDriver,
    leadership: Arc<SyncLeadership>,
    probe: Arc<Probe>,
    rpc: RpcState,
    genesis: Block,
}

fn push(code: &mut Vec<u8>, bytes: &[u8]) {
    code.push(0x60 + bytes.len() as u8 - 1);
    code.extend_from_slice(bytes);
}

/// `return (NUMBER, BALANCE(BOB))`.
fn view_code() -> Vec<u8> {
    let mut c = vec![0x43];
    push(&mut c, &[0]);
    c.push(0x52);
    push(&mut c, &BOB[1..]);
    c.push(0x31);
    push(&mut c, &[32]);
    c.push(0x52);
    push(&mut c, &[64]);
    push(&mut c, &[0]);
    c.push(0xf3);
    c
}

fn install(state: &StateBackends, address: [u8; 21], code: Vec<u8>) {
    let hash = code_hash(&code);
    CodeStore::new(state.code.clone().unwrap())
        .put(hash.as_slice(), &code)
        .unwrap();
    AccountStore::new(state.accounts.clone())
        .put(
            &Address::from_raw(address),
            &Account {
                address: address.to_vec(),
                r#type: AccountType::Contract as i32,
                code,
                code_hash: hash.as_slice().to_vec(),
                ..Default::default()
            },
        )
        .unwrap();
}

fn node(gated: bool) -> Node {
    let probe = Arc::new(Probe::default());
    let state = StateBackends {
        accounts: watched("accounts", &probe),
        witnesses: mem(),
        votes: mem(),
        delegation: mem(),
        delegated_resources: mem(),
        delegated_resource_account_index: None,
        dyn_props: watched("dyn_props", &probe),
        proposals: mem(),
        name_index: mem(),
        id_index: mem(),
        asset_v1: mem(),
        asset_v2: mem(),
        contracts: mem(),
        abi: mem(),
        exchange_v1: mem(),
        exchange_v2: mem(),
        market_orders: mem(),
        market_account: mem(),
        nullifiers: mem(),
        merkle_trees: None,
        code: Some(mem()),
        storage_row: Some(mem()),
        contract_state: Some(mem()),
        block_index: Some(mem()),
        witness_schedule: Some(mem()),
        reward_vi: None,
        account_asset: None,
    };
    AccountStore::new(state.accounts.clone())
        .put(
            &Address::from_raw(ALICE),
            &Account {
                address: ALICE.to_vec(),
                balance: 1_000_000_000,
                r#type: AccountType::Normal as i32,
                ..Default::default()
            },
        )
        .unwrap();
    install(&state, VIEW, view_code());
    install(&state, REVERTS, vec![0x60, 0, 0x60, 0, 0xfd]);
    install(&state, LOOPS, vec![0x5b, 0x60, 0, 0x56]);

    let blocks_be = mem();
    let leadership = Arc::new(SyncLeadership::new());
    let cfg = SyncConfig {
        peers: vec![],
        max_blocks: None,
        tail_interval: Duration::from_millis(1),
        initial_backoff: Duration::from_millis(1),
        blocks_backend: blocks_be.clone(),
        progress_log_interval: 0,
        advertise_port: 18_888,
        tip_test: false,
        p2p_rate_limits: Default::default(),
        fetch_block_timeout: Duration::from_millis(200),
        fetch_inflight_per_peer: 64,
        peer_is_fast_forward: false,
        follow_tip: false,
    };
    let mut driver = SyncDriver::new(state.clone(), cfg)
        .with_undo_store(tron_chainbase::BlockUndoStore::new(mem()))
        .with_leadership(leadership.clone());

    let backends = EthCallBackends {
        accounts: state.accounts.clone(),
        code: state.code.clone().unwrap(),
        storage: state.storage_row.clone().unwrap(),
        witnesses: state.witnesses.clone(),
        votes: state.votes.clone(),
        contract_state: state.contract_state.clone().unwrap(),
        dyn_props: state.dyn_props.clone(),
        delegated_resources: state.delegated_resources.clone(),
        delegation: state.delegation.clone(),
        contracts: state.contracts.clone(),
        block_index: state.block_index.clone(),
    };
    let mut rpc = RpcState::new(
        state.accounts.clone(),
        blocks_be,
        state.block_index.clone().unwrap(),
        mem(),
        state.dyn_props.clone(),
        11_111,
    )
    .with_support_constant(true)
    .with_eth_call_backends(backends);
    if gated {
        rpc = rpc.with_committed_read_gate(leadership.committed_read_gate());
    }

    let genesis = block(1, &BlockId::from_raw([0u8; 32]), 0, vec![]);
    assert!(matches!(driver.accept_block_synced(&genesis, None), AcceptOutcome::Accepted(_)));
    Node { state, driver, leadership, probe, rpc, genesis }
}

/// `(head number, BOB's balance)` as one constant call saw them.
fn view(rpc: &RpcState) -> (i64, i64) {
    let v = call(rpc, VIEW).expect("the view answers");
    assert_eq!(v["result"]["result"], json!(true), "{v}");
    let out = hex::decode(v["constant_result"][0].as_str().unwrap()).unwrap();
    assert_eq!(out.len(), 64, "{v}");
    let word = |w: &[u8]| i64::from_be_bytes(w[24..32].try_into().unwrap());
    (word(&out[..32]), word(&out[32..]))
}

fn call(rpc: &RpcState, contract: [u8; 21]) -> Result<Value, methods::RpcError> {
    methods::trigger_constant_contract(
        &json!([{
            "from": hex::encode(ALICE),
            "to": hex::encode(contract),
            "data": "0x",
        }]),
        rpc,
    )
}

fn wait_until(what: &str, f: impl Fn() -> bool) {
    let until = Instant::now() + WAIT;
    while !f() {
        assert!(Instant::now() < until, "timed out waiting for {what}");
        std::thread::yield_now();
    }
}

const A_AT_1: (i64, i64) = (1, 0);
const A_AT_2: (i64, i64) = (2, SENT);
const B_AT_3: (i64, i64) = (3, 0);

/// Branch A applied on genesis (head 2a, BOB funded) and 2b recorded as a
/// side fork; 3b, which switches to branch B, is returned to be applied.
fn on_branch_a(n: &mut Node) -> Block {
    let gid = id(&n.genesis);
    let b2a = block(2, &gid, 3_000, vec![alice_transfer(BOB, SENT, 0)]);
    assert!(matches!(n.driver.accept_block_synced(&b2a, Some(gid)), AcceptOutcome::Accepted(_)));
    let b2b = block(2, &gid, 999, vec![]);
    n.driver.accept_block_synced(&b2b, Some(gid));
    assert_eq!(view(&n.rpc), A_AT_2, "branch A is the head before the switch");
    block(3, &id(&b2b), 5_000, vec![])
}

// ---------------------------------------------------------------- reader first

/// The reader stops after the header and before the account; a writer then
/// applies `next`. Returns what the paused call answered and the next call.
fn reader_paused_writer_applies(gated: bool, n: &mut Node, next: Block, parent: Option<BlockId>) -> ((i64, i64), (i64, i64)) {
    let (reached, go) = n.probe.arm_read();
    let rpc = n.rpc.clone();
    let leadership = n.leadership.clone();
    let probe = n.probe.clone();
    let driver = &mut n.driver;
    let answered = std::thread::scope(|s| {
        let reader = s.spawn(move || view(&rpc));
        reached.recv_timeout(WAIT).expect("the reader reached its account read");
        let writes_before = probe.writes.load(Ordering::SeqCst);
        let (done_tx, done_rx) = mpsc::channel();
        let writer = s.spawn(move || {
            let outcome = driver.accept_block_synced(&next, parent);
            done_tx.send(()).unwrap();
            outcome
        });
        if gated {
            // The writer has reached the apply lock and waits on it: while
            // the call holds the gate nothing of the block is published.
            wait_until("the writer to wait for the apply lock", || leadership.appliers_waiting());
            assert_eq!(probe.writes.load(Ordering::SeqCst), writes_before, "a store was written under the gate");
            assert!(done_rx.try_recv().is_err());
        } else {
            done_rx.recv_timeout(WAIT).expect("without the gate the writer goes through");
        }
        go.send(()).unwrap();
        let answered = reader.join().unwrap();
        assert!(matches!(writer.join().unwrap(), AcceptOutcome::Accepted(_)));
        answered
    });
    (answered, view(&n.rpc))
}

#[test]
fn a_call_holds_a_block_off_until_it_has_answered() {
    let mut n = node(true);
    let gid = id(&n.genesis);
    let b2 = block(2, &gid, 3_000, vec![alice_transfer(BOB, SENT, 0)]);
    let (answered, next) = reader_paused_writer_applies(true, &mut n, b2, Some(gid));
    assert_eq!(answered, A_AT_1, "the whole state before the block");
    assert_eq!(next, A_AT_2, "the block is applied after the call, the next call sees it whole");
}

#[test]
fn without_the_gate_a_block_published_between_two_reads_is_seen_half() {
    let mut n = node(false);
    let gid = id(&n.genesis);
    let b2 = block(2, &gid, 3_000, vec![alice_transfer(BOB, SENT, 0)]);
    let (answered, next) = reader_paused_writer_applies(false, &mut n, b2, Some(gid));
    assert_eq!(answered, (1, SENT), "header of block 1, account of block 2");
    assert_eq!(next, A_AT_2);
}

#[test]
fn a_call_holds_a_branch_change_off_until_it_has_answered() {
    let mut n = node(true);
    let b3b = on_branch_a(&mut n);
    let (answered, next) = reader_paused_writer_applies(true, &mut n, b3b, None);
    assert_eq!(answered, A_AT_2, "the whole branch A");
    assert_eq!(next, B_AT_3, "after the switch the whole branch B");
}

#[test]
fn without_the_gate_a_branch_change_between_two_reads_is_seen_half() {
    let mut n = node(false);
    let b3b = on_branch_a(&mut n);
    let (answered, next) = reader_paused_writer_applies(false, &mut n, b3b, None);
    assert_eq!(answered, (2, 0), "header of branch A, account of branch B");
    assert_eq!(next, B_AT_3);
}

// ---------------------------------------------------------------- writer first

/// The writer stops between publishing the accounts and the dyn-props of
/// `next`; a call is made then. Returns what it answered.
fn writer_paused_reader_calls(gated: bool, n: &mut Node, next: Block, parent: Option<BlockId>) -> (i64, i64) {
    let (reached, go) = n.probe.arm_between();
    let rpc = n.rpc.clone();
    let leadership = n.leadership.clone();
    let driver = &mut n.driver;
    std::thread::scope(|s| {
        let writer = s.spawn(move || driver.accept_block_synced(&next, parent));
        reached.recv_timeout(WAIT).expect("the writer stopped between two stores");
        let (answer_tx, answer_rx) = mpsc::channel();
        let reader = s.spawn(move || answer_tx.send(view(&rpc)).unwrap());
        let answered = if gated {
            // The call waits for the gate while the block is half published.
            wait_until("the call to wait for the gate", || leadership.readers_waiting());
            assert!(answer_rx.try_recv().is_err(), "the call answered from a half published state");
            go.send(()).unwrap();
            answer_rx.recv_timeout(WAIT).expect("the call answers after the writer")
        } else {
            let answered = answer_rx.recv_timeout(WAIT).expect("without the gate the call answers at once");
            go.send(()).unwrap();
            answered
        };
        reader.join().unwrap();
        assert!(matches!(writer.join().unwrap(), AcceptOutcome::Accepted(_)));
        answered
    })
}

#[test]
fn a_call_made_while_a_block_is_half_published_waits_and_sees_it_whole() {
    let mut n = node(true);
    let gid = id(&n.genesis);
    let b2 = block(2, &gid, 3_000, vec![alice_transfer(BOB, SENT, 0)]);
    assert_eq!(writer_paused_reader_calls(true, &mut n, b2, Some(gid)), A_AT_2);
}

#[test]
fn without_the_gate_a_half_published_block_is_seen_half() {
    let mut n = node(false);
    let gid = id(&n.genesis);
    let b2 = block(2, &gid, 3_000, vec![alice_transfer(BOB, SENT, 0)]);
    let answered = writer_paused_reader_calls(false, &mut n, b2, Some(gid));
    assert!(answered != A_AT_1 && answered != A_AT_2, "a mixed state, got {answered:?}");
}

#[test]
fn a_call_made_in_the_middle_of_a_branch_change_waits_and_sees_the_new_branch_whole() {
    let mut n = node(true);
    let b3b = on_branch_a(&mut n);
    assert_eq!(writer_paused_reader_calls(true, &mut n, b3b, None), B_AT_3);
}

#[test]
fn without_the_gate_the_middle_of_a_branch_change_is_seen_half() {
    let mut n = node(false);
    let b3b = on_branch_a(&mut n);
    let answered = writer_paused_reader_calls(false, &mut n, b3b, None);
    assert!(answered != A_AT_2 && answered != B_AT_3, "a mixed state, got {answered:?}");
}

// ---------------------------------------------------------------- release

/// After `contract` is called, a block is applied and the next call answers.
fn released_after(n: &mut Node, contract: [u8; 21]) -> Value {
    let v = call(&n.rpc, contract).expect("a failing contract still answers");
    let gid = id(&n.genesis);
    let b2 = block(2, &gid, 3_000, vec![alice_transfer(BOB, SENT, 0)]);
    let driver = &mut n.driver;
    let (tx, rx) = mpsc::channel();
    std::thread::scope(|s| {
        s.spawn(move || tx.send(driver.accept_block_synced(&b2, Some(gid))).unwrap());
        let outcome = rx.recv_timeout(WAIT).expect("the gate was let go after the call");
        assert!(matches!(outcome, AcceptOutcome::Accepted(_)));
    });
    assert_eq!(view(&n.rpc), A_AT_2);
    v
}

#[test]
fn a_reverted_call_lets_the_gate_go() {
    let mut n = node(true);
    let v = released_after(&mut n, REVERTS);
    assert_eq!(v["result"]["result"], json!(false), "{v}");
    assert_eq!(v["transaction"]["ret"][0]["contractRet"], json!("REVERT"), "{v}");
}

#[test]
fn a_call_stopped_by_its_deadline_lets_the_gate_go() {
    let mut n = node(true);
    n.rpc = n.rpc.clone().with_constant_call_timeout_ms(50);
    let v = released_after(&mut n, LOOPS);
    assert_eq!(v["result"]["result"], json!(false), "{v}");
    assert_eq!(v["result"]["message"], json!("constant call timed out after 50ms"), "{v}");
}

#[test]
fn a_call_enters_the_gate_once_and_runs_inside_it() {
    let mut n = node(false);
    let entered = Arc::new(AtomicUsize::new(0));
    let inside = Arc::new(AtomicBool::new(false));
    let (e, i) = (entered.clone(), inside.clone());
    let gate = n.leadership.committed_read_gate();
    n.rpc = n.rpc.clone().with_committed_read_gate(Arc::new(move |read| {
        e.fetch_add(1, Ordering::SeqCst);
        assert!(!i.swap(true, Ordering::SeqCst), "the gate is entered again inside itself");
        let r = gate(read);
        i.store(false, Ordering::SeqCst);
        r
    }));
    assert_eq!(view(&n.rpc), A_AT_1);
    assert_eq!(entered.load(Ordering::SeqCst), 1);
    call(&n.rpc, REVERTS).unwrap();
    assert_eq!(entered.load(Ordering::SeqCst), 2);
}

// ---------------------------------------------------------------- progress

/// Constant calls queued without a pause on several threads while blocks
/// are applied: the writer keeps making progress. Prints the timings; no
/// bound on the writer's wait is promised.
#[test]
fn blocks_keep_being_applied_under_a_queue_of_calls() {
    const BLOCKS: i64 = 30;
    const CALLERS: usize = 8;
    let mut n = node(true);
    let stop = Arc::new(AtomicBool::new(false));
    let calls = Arc::new(AtomicUsize::new(0));
    let mut parent = id(&n.genesis);
    let mut worst = Duration::ZERO;
    let started = Instant::now();
    std::thread::scope(|s| {
        for _ in 0..CALLERS {
            let (rpc, stop, calls) = (n.rpc.clone(), stop.clone(), calls.clone());
            s.spawn(move || {
                while !stop.load(Ordering::SeqCst) {
                    let (head, bob) = view(&rpc);
                    assert!(head >= 1 && bob == SENT * (head - 1), "({head}, {bob})");
                    calls.fetch_add(1, Ordering::SeqCst);
                }
            });
        }
        wait_until("the callers to start", || calls.load(Ordering::SeqCst) >= CALLERS);
        for num in 2..=BLOCKS + 1 {
            let next = block(num, &parent, 3_000 * (num - 1), vec![alice_transfer(BOB, SENT, num)]);
            let asked = Instant::now();
            let outcome = n.driver.accept_block_synced(&next, Some(parent));
            worst = worst.max(asked.elapsed());
            assert!(matches!(outcome, AcceptOutcome::Accepted(_)), "block {num}: {outcome:?}");
            parent = id(&next);
        }
        stop.store(true, Ordering::SeqCst);
    });
    let took = started.elapsed();
    assert_eq!(n.driver.head_number(), BLOCKS + 1);
    assert_eq!(view(&n.rpc), (BLOCKS + 1, SENT * BLOCKS));
    eprintln!(
        "{BLOCKS} blocks under {CALLERS} callers: {took:?}, slowest block {worst:?}, {} calls",
        calls.load(Ordering::SeqCst)
    );
    let _ = &n.state;
}
