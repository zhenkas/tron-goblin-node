//! What the producer puts in its block (node commit 2): each candidate tried
//! in its turn on the state the accepted prefix leaves; what the block would
//! fail let go from the pool unmarked, what it took marked as included, what
//! it did not reach left; a trial that fails decides nothing.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use hex_literal::hex;
use prost::Message as _;
use tron_chainbase::{
    AccountStore, BlockIndexStore, BlockStore, BlockUndoStore, DynamicPropertiesStore, KvBackend, KvError,
    MemBackend, WitnessScheduleStore, WitnessStore, WriteOp,
};
use tron_crypto::address::Address;
use tron_executor::StateBackends;
use tron_node::{SrIdentity, SrRuntime, WitnessConfig};
use tron_proto::transaction::contract::ContractType;
use tron_proto::transaction::{Contract as TxContract, Raw as TxRaw};
use tron_proto::{block_header::Raw as BlockHeaderRaw, Account, Block, BlockHeader, Transaction, TransferContract, Witness};

const ALICE_PRIV: [u8; 32] = hex!("1234567890123456789012345678901234567890123456789012345678901234");
const ALICE: [u8; 21] = hex!("412e988a386a799f506693793c6a5af6b54dfaabfb");
const BOB: [u8; 21] = hex!("41a614f803b6fd780986a42c78ec9c7f77e6ded13c");

fn mem() -> Arc<dyn KvBackend> {
    Arc::new(MemBackend::new())
}
fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}

/// The accounts store, failing its reads once told to.
struct Failing {
    inner: MemBackend,
    fail: AtomicBool,
}
impl KvBackend for Failing {
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        if self.fail.load(Ordering::SeqCst) {
            return Err(KvError::Backend("disk gone".into()));
        }
        self.inner.get(key)
    }
    fn put(&self, key: &[u8], value: &[u8]) -> Result<(), KvError> {
        self.inner.put(key, value)
    }
    fn delete(&self, key: &[u8]) -> Result<(), KvError> {
        self.inner.delete(key)
    }
    fn write_batch(&self, ops: &[WriteOp]) -> Result<(), KvError> {
        self.inner.write_batch(ops)
    }
    fn scan_all(&self) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        self.inner.scan_all()
    }
    fn scan_prefix(&self, prefix: &[u8]) -> Result<Vec<(Vec<u8>, Vec<u8>)>, KvError> {
        self.inner.scan_prefix(prefix)
    }
}

/// A producer that owns every slot, on head 1, with ALICE funded.
struct Producer {
    state: StateBackends,
    accounts: Arc<Failing>,
    blocks: Arc<dyn KvBackend>,
    runtime: SrRuntime,
    pool: Arc<tron_mempool::TxMempool>,
    head: [u8; 32],
}
impl Producer {
    fn new(balance: i64, users: &[[u8; 21]]) -> Self {
        let accounts = Arc::new(Failing { inner: MemBackend::new(), fail: AtomicBool::new(false) });
        let (blocks, schedule) = (mem(), mem());
        let state = StateBackends {
            accounts: accounts.clone(),
            witnesses: mem(),
            votes: mem(),
            delegation: mem(),
            delegated_resources: mem(),
            delegated_resource_account_index: None,
            dyn_props: mem(),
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
            witness_schedule: Some(schedule.clone()),
            reward_vi: None,
            account_asset: None,
        };
        WitnessStore::new(state.witnesses.clone())
            .put(&Address::from_raw(ALICE), &Witness { address: ALICE.to_vec(), vote_count: 100, ..Default::default() })
            .unwrap();
        let put = |address: [u8; 21], balance: i64| {
            AccountStore::new(state.accounts.clone())
                .put(&Address::from_raw(address), &Account { address: address.to_vec(), balance, ..Default::default() })
                .unwrap();
        };
        put(ALICE, balance);
        put(BOB, 0);
        for user in users {
            put(*user, balance);
        }
        // Block 1, as the chain has it.
        let mut block = Block {
            block_header: Some(BlockHeader {
                raw_data: Some(BlockHeaderRaw {
                    number: 1,
                    parent_hash: vec![0u8; 32],
                    timestamp: 1_700_000_000_000,
                    tx_trie_root: tron_types::calc_tx_trie_root(&[]).map(|h| h.to_vec()).unwrap_or_default(),
                    witness_address: ALICE.to_vec(),
                    version: 28,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            transactions: Vec::new(),
        };
        tron_types::sign_block(&mut block, &ALICE_PRIV).unwrap();
        let id = tron_types::block_id_from_block(&block).unwrap();
        BlockStore::new(blocks.clone()).put(&id, &block).unwrap();
        BlockIndexStore::new(state.block_index.clone().unwrap()).put(&id).unwrap();
        tron_executor::execute_block(&state, &block, None).unwrap();
        let khaos = Arc::new(tron_consensus::KhaosDb::new());
        khaos.start(block).unwrap();
        WitnessScheduleStore::new(schedule.clone()).save_active(&[Address::from_raw(ALICE)]).unwrap();
        // A slot past the head is due.
        let dp = DynamicPropertiesStore::new(state.dyn_props.clone());
        let now = now_ms();
        dp.save_latest_block_header_timestamp(now - 10_000);
        dp.save_genesis_block_timestamp(now - 1_000_000_000);
        let identity =
            SrIdentity::from_config(&WitnessConfig { key_hex: Some(hex::encode(ALICE_PRIV)), ..Default::default() }).unwrap();
        let pool = Arc::new(tron_mempool::TxMempool::new(tron_mempool::MempoolConfig {
            per_sender_cap: 10_000,
            ..Default::default()
        }));
        let runtime = SrRuntime::new(
            state.clone(),
            blocks.clone(),
            schedule,
            khaos,
            BlockUndoStore::new(mem()),
            pool.clone(),
            identity,
            5_000,
        );
        Self { state, accounts, blocks, runtime, pool, head: *id.as_bytes() }
    }
    /// `owner` sends BOB `amount`, signed by `key`, made on block 1.
    fn transfer(&self, owner: [u8; 21], key: &[u8; 32], amount: i64) -> Transaction {
        let value = TransferContract { owner_address: owner.to_vec(), to_address: BOB.to_vec(), amount }.encode_to_vec();
        let now = now_ms();
        let mut tx = Transaction {
            raw_data: Some(TxRaw {
                ref_block_bytes: vec![0, 1],
                ref_block_hash: self.head[8..16].to_vec(),
                contract: vec![TxContract {
                    r#type: ContractType::TransferContract as i32,
                    parameter: Some(prost_types::Any {
                        type_url: "type.googleapis.com/protocol.TransferContract".into(),
                        value,
                    }),
                    ..Default::default()
                }],
                timestamp: now,
                expiration: now + 60_000,
                ..Default::default()
            }),
            ..Default::default()
        };
        tron_types::sign_transaction(&mut tx, key).unwrap();
        tx
    }
    /// Into the pool, one after another in time: the order they came.
    fn submit(&self, tx: &Transaction) -> [u8; 32] {
        std::thread::sleep(std::time::Duration::from_millis(2));
        self.pool.submit(&tx.encode_to_vec()).expect("submit")
    }
    fn balance(&self, address: [u8; 21]) -> i64 {
        AccountStore::new(self.state.accounts.clone()).get(&Address::from_raw(address)).unwrap().unwrap().balance
    }
    fn head_number(&self) -> Option<i64> {
        DynamicPropertiesStore::new(self.state.dyn_props.clone()).latest_block_header_number()
    }
    fn produce(&self) -> Block {
        let notice = self.runtime.try_produce_for_test(i64::MIN).expect("produce").expect("a block");
        BlockStore::new(self.blocks.clone()).get(&notice.block_id).unwrap()
    }
    fn dump(&self) -> Vec<(Vec<u8>, Vec<u8>)> {
        let mut all = self.state.accounts.scan_all().unwrap();
        all.extend(self.state.dyn_props.scan_all().unwrap());
        all
    }
}

/// Two spends that each pass alone and together exceed the balance, a
/// third that fits after the second is let go: the block takes the first
/// and the third; the second leaves the pool unmarked — sent again once the
/// balance allows, it is taken (no false DUP_TRANSACTION_ERROR) — the two
/// taken are marked as included. The balances are those of the block.
#[tokio::test]
async fn the_block_takes_what_applies_and_lets_go_the_rest_unmarked() {
    let producer = Producer::new(10_000_000, &[]);
    let (first, second, third) = (
        producer.transfer(ALICE, &ALICE_PRIV, 6_000_000),
        producer.transfer(ALICE, &ALICE_PRIV, 6_000_001),
        producer.transfer(ALICE, &ALICE_PRIV, 1_000_000),
    );
    let ids = [producer.submit(&first), producer.submit(&second), producer.submit(&third)];
    let block = producer.produce();
    assert_eq!(block.transactions, vec![first, third]);
    assert_eq!(producer.pool.pending_count(), 0);
    assert!(producer.pool.is_recently_included(&ids[0]) && producer.pool.is_recently_included(&ids[2]));
    assert!(!producer.pool.is_recently_included(&ids[1]), "the one let go is not marked as included");
    assert_eq!(producer.balance(BOB), 7_000_000);
    // What the block moved, less any bandwidth it paid (free net may cover it).
    assert!(producer.balance(ALICE) <= 3_000_000);

    // Once the balance allows, the same transaction is taken.
    AccountStore::new(producer.state.accounts.clone())
        .put(&Address::from_raw(ALICE), &Account { address: ALICE.to_vec(), balance: 100_000_000, ..Default::default() })
        .unwrap();
    assert_eq!(producer.submit(&second), ids[1], "admitted again, no duplicate");
    let dp = DynamicPropertiesStore::new(producer.state.dyn_props.clone());
    dp.save_latest_block_header_timestamp(now_ms() - 10_000);
    let next = producer.produce();
    assert_eq!(next.transactions, vec![second]);
}

/// A transaction made on another chain (its TAPOS names another block) is
/// let go by the producer's gate, and the block is made without it.
#[tokio::test]
async fn a_transaction_of_another_chain_is_let_go() {
    let producer = Producer::new(10_000_000, &[]);
    let mut elsewhere = producer.transfer(ALICE, &ALICE_PRIV, 1);
    elsewhere.raw_data.as_mut().unwrap().ref_block_hash = vec![9u8; 8];
    elsewhere.signature.clear();
    tron_types::sign_transaction(&mut elsewhere, &ALICE_PRIV).unwrap();
    let here = producer.transfer(ALICE, &ALICE_PRIV, 2);
    let (a, _) = (producer.submit(&elsewhere), producer.submit(&here));
    let block = producer.produce();
    assert_eq!(block.transactions, vec![here]);
    assert!(producer.pool.get(&a).is_none() && !producer.pool.is_recently_included(&a));
}

/// A trial that fails (a store unreadable) decides nothing: no block, the
/// head, the state and the pool as they were.
#[tokio::test]
async fn a_failed_trial_leaves_head_state_and_pool_as_they_were() {
    let producer = Producer::new(10_000_000, &[]);
    producer.submit(&producer.transfer(ALICE, &ALICE_PRIV, 1));
    producer.submit(&producer.transfer(ALICE, &ALICE_PRIV, 2));
    let before = producer.dump();
    producer.accounts.fail.store(true, Ordering::SeqCst);
    let failed = producer.runtime.try_produce_for_test(i64::MIN);
    producer.accounts.fail.store(false, Ordering::SeqCst);
    assert!(failed.is_err(), "{:?}", failed.map(|n| n.map(|n| n.block_num)));
    assert_eq!(producer.head_number(), Some(1));
    assert_eq!(producer.dump(), before);
    assert_eq!(producer.pool.pending_count(), 2);
}

/// An account row that does not decode is the store failing, not the owner
/// missing: no block, the head and the pool as they were; with the row
/// restored the same candidate is taken.
#[tokio::test]
async fn an_unreadable_account_fails_the_trial_and_once_restored_the_candidate_is_taken() {
    let producer = Producer::new(10_000_000, &[]);
    let tx = producer.transfer(ALICE, &ALICE_PRIV, 1_000_000);
    let id = producer.submit(&tx);
    let good = producer.state.accounts.get(&ALICE).unwrap().unwrap();
    producer.state.accounts.put(&ALICE, &[0xff]).unwrap();
    let failed = producer.runtime.try_produce_for_test(i64::MIN);
    assert!(failed.is_err(), "{:?}", failed.map(|n| n.map(|n| n.block_num)));
    assert_eq!(producer.head_number(), Some(1));
    assert_eq!(producer.pool.pending_ids(), vec![id]);
    producer.state.accounts.put(&ALICE, &good).unwrap();
    assert_eq!(producer.produce().transactions, vec![tx]);
}

/// The next slot begins at `slot_start`: the head one slot before it, on
/// the genesis grid, not a maintenance block (no skipped slots).
fn slot_begins_at(producer: &Producer, slot_start: i64) {
    let dp = DynamicPropertiesStore::new(producer.state.dyn_props.clone());
    let head = slot_start - 3_000;
    dp.save_latest_block_header_timestamp(head);
    dp.save_genesis_block_timestamp(head - 3_000 * 100_000);
    dp.save_state_flag(0);
}

/// The share for selection is counted from when the attempt began, before
/// it waited for the writer fence. An attempt begun 1 s into its slot (half
/// a second of the share left) that then waited a second begins no
/// candidate: the block is made empty, the queue stays whole and unmarked.
/// Counted from after the wait, the half second would still be ahead. The
/// next attempt takes the candidate.
#[tokio::test]
async fn an_attempt_that_waited_past_its_share_begins_no_candidate() {
    let producer = Producer::new(10_000_000, &[]);
    let tx = producer.transfer(ALICE, &ALICE_PRIV, 1_000_000);
    let id = producer.submit(&tx);
    let started = Instant::now().checked_sub(std::time::Duration::from_secs(1)).expect("a monotonic clock 1 s old");
    // The attempt's clock reads now - 1 s; its slot began 1 s before that.
    slot_begins_at(&producer, now_ms() - 2_000);
    let notice = producer.runtime.try_produce_started_for_test(i64::MIN, started).expect("produce").expect("a block");
    let block = BlockStore::new(producer.blocks.clone()).get(&notice.block_id).unwrap();
    assert!(block.transactions.is_empty(), "{} taken past the share", block.transactions.len());
    assert_eq!(producer.pool.pending_ids(), vec![id], "left in the pool");
    assert!(!producer.pool.is_recently_included(&id));

    // A slot just begun: the whole share ahead.
    slot_begins_at(&producer, now_ms() - 100);
    assert_eq!(producer.produce().transactions, vec![tx]);
}

/// A measure, for the slot: a typical batch — 1000 transfers of 200
/// senders — tried and the block made and applied. The trial must leave
/// nothing behind it did not decide on; the times are told.
#[tokio::test]
async fn a_measure_of_selection_and_production_against_the_slot() {
    let keys: Vec<([u8; 32], [u8; 21])> = (1..=200u8).map(keypair).collect();
    let addresses: Vec<[u8; 21]> = keys.iter().map(|(_, a)| *a).collect();
    let producer = Producer::new(1_000_000_000, &addresses);
    let mut candidates = Vec::new();
    for round in 0..5 {
        for (secret, address) in &keys {
            candidates.push(producer.transfer(*address, secret, 1_000 + round));
        }
    }
    for tx in &candidates {
        producer.pool.submit(&tx.encode_to_vec()).expect("submit");
    }
    // The trial alone, on the same state, before the block is made.
    let draft = tron_executor::BlockDraft {
        parent: tron_types::BlockId::from_raw(producer.head),
        number: 2,
        timestamp_ms: now_ms(),
        witness_address: ALICE.to_vec(),
        version: 28,
    };
    let limits = tron_executor::SelectionLimits { max_transactions: 5_000, empty_block_size: 200, deadline: None };
    let started = Instant::now();
    let selection = tron_executor::select_transactions(
        &producer.state,
        &draft,
        &candidates,
        limits,
        &Default::default(),
        &|_| tron_executor::Gate::Pass,
    )
    .unwrap();
    let trial = started.elapsed();
    assert_eq!(selection.kept.len(), candidates.len(), "{:?}", selection.dropped.first());
    let started = Instant::now();
    let block = producer.produce();
    let production = started.elapsed();
    eprintln!(
        "selection of {} transfers: {trial:?} (trial's own {:?}); whole production with selection: {production:?}, {} in the block, {} left; slot 3 s, selection share 1.5 s",
        candidates.len(),
        selection.elapsed,
        block.transactions.len(),
        producer.pool.pending_count(),
    );
    assert_eq!(block.transactions.len() + producer.pool.pending_count(), candidates.len(), "taken or left, none lost");
    // The same production with nothing to take, for what is not selection.
    DynamicPropertiesStore::new(producer.state.dyn_props.clone()).save_latest_block_header_timestamp(now_ms() - 10_000);
    let started = Instant::now();
    let empty = producer.produce();
    eprintln!("production of an empty block: {:?} ({} transactions)", started.elapsed(), empty.transactions.len());
}

fn keypair(seed: u8) -> ([u8; 32], [u8; 21]) {
    use tron_crypto::signature::RecoverableSignature;
    let mut secret = [0u8; 32];
    secret[0] = 0x10;
    secret[31] = seed;
    let dummy = [0x42u8; 32];
    let pubkey = RecoverableSignature::sign_prehash(&secret, &dummy).unwrap().recover_uncompressed_pubkey(&dummy).unwrap();
    let h = tron_crypto::hash::keccak256(&pubkey[1..]);
    let mut address = [0u8; 21];
    address[0] = 0x41;
    address[1..].copy_from_slice(&h[12..]);
    (secret, address)
}
