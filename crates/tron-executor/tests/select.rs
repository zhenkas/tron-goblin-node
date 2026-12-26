//! Block production's trial run ([`tron_executor::select_transactions`]):
//! each candidate tried on the state the accepted prefix leaves, the base
//! state untouched, the selected block applying exactly as tried.
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Instant;

use hex_literal::hex;
use prost::Message;
use prost_types::Any;
use tron_chainbase::{AccountStore, DynamicPropertiesStore, KvBackend, KvError, MemBackend, WriteOp};
use tron_crypto::address::Address;
use tron_executor::{
    compute_state_root, execute_block, select_transactions, BlockDraft, Dropped, Gate, SelectError, SelectionLimits,
    StateBackends, TxOutcome,
};
use tron_proto::block_header::Raw as BlockHeaderRaw;
use tron_proto::transaction::contract::ContractType;
use tron_proto::transaction::{Contract as TxContract, Raw as TxRaw};
use tron_proto::{Account, AccountType, Block, BlockHeader, Transaction, TransferContract};
use tron_types::{calc_tx_trie_root, sign_block, BlockId};

const ALICE: [u8; 21] = hex!("412e988a386a799f506693793c6a5af6b54dfaabfb");
const ALICE_PRIV: [u8; 32] = hex!("1234567890123456789012345678901234567890123456789012345678901234");
const BOB: [u8; 21] = hex!("41a614f803b6fd780986a42c78ec9c7f77e6ded13c");
const BASE: i64 = 1_700_000_000_000;

/// A store that fails its reads once told to.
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

struct Chain {
    state: StateBackends,
    accounts: Arc<Failing>,
    stores: Vec<Arc<dyn KvBackend>>,
}
fn mem() -> Arc<dyn KvBackend> {
    Arc::new(MemBackend::new())
}
impl Chain {
    /// ALICE with `balance`, BOB with nothing; the head at block 0.
    fn new(balance: i64) -> Self {
        let accounts = Arc::new(Failing { inner: MemBackend::new(), fail: AtomicBool::new(false) });
        let mut stores: Vec<Arc<dyn KvBackend>> = vec![accounts.clone()];
        let mut m = || {
            let s = mem();
            stores.push(s.clone());
            s
        };
        let state = StateBackends {
            accounts: accounts.clone(),
            witnesses: m(),
            votes: m(),
            delegation: m(),
            delegated_resources: m(),
            delegated_resource_account_index: None,
            dyn_props: m(),
            proposals: m(),
            name_index: m(),
            id_index: m(),
            asset_v1: m(),
            asset_v2: m(),
            contracts: m(),
            abi: m(),
            exchange_v1: m(),
            exchange_v2: m(),
            market_orders: m(),
            market_account: m(),
            nullifiers: m(),
            merkle_trees: None,
            code: None,
            storage_row: None,
            contract_state: None,
            block_index: None,
            witness_schedule: None,
            reward_vi: None,
            account_asset: None,
        };
        DynamicPropertiesStore::new(state.dyn_props.clone()).save_latest_block_header_timestamp(BASE);
        let chain = Self { state, accounts, stores };
        chain.put(ALICE, balance);
        chain.put(BOB, 0);
        chain
    }
    fn put(&self, address: [u8; 21], balance: i64) {
        AccountStore::new(self.state.accounts.clone())
            .put(
                &Address::from_raw(address),
                &Account { address: address.to_vec(), balance, r#type: AccountType::Normal as i32, ..Default::default() },
            )
            .unwrap();
    }
    fn balance(&self, address: [u8; 21]) -> i64 {
        AccountStore::new(self.state.accounts.clone()).get(&Address::from_raw(address)).unwrap().unwrap().balance
    }
    /// Every store, whole: what the trial must leave as it was.
    fn dump(&self) -> Vec<Vec<(Vec<u8>, Vec<u8>)>> {
        self.stores.iter().map(|s| s.scan_all().unwrap()).collect()
    }
    fn dyn_props(&self) -> DynamicPropertiesStore {
        DynamicPropertiesStore::new(self.state.dyn_props.clone())
    }
}

fn signed(kind: ContractType, name: &str, value: Vec<u8>, key: &[u8; 32]) -> Transaction {
    let mut tx = Transaction {
        raw_data: Some(TxRaw {
            ref_block_bytes: vec![0, 1],
            ref_block_hash: vec![0u8; 8],
            expiration: BASE + 60_000,
            contract: vec![TxContract {
                r#type: kind as i32,
                parameter: Some(Any { type_url: format!("type.googleapis.com/protocol.{name}"), value }),
                ..Default::default()
            }],
            timestamp: BASE,
            ..Default::default()
        }),
        ..Default::default()
    };
    tron_types::sign_transaction(&mut tx, key).expect("sign");
    tx
}
/// ALICE sends BOB `amount`, signed by `key`.
fn transfer_by(amount: i64, key: &[u8; 32]) -> Transaction {
    let tc = TransferContract { owner_address: ALICE.to_vec(), to_address: BOB.to_vec(), amount };
    signed(ContractType::TransferContract, "TransferContract", tc.encode_to_vec(), key)
}
fn transfer(amount: i64) -> Transaction {
    transfer_by(amount, &ALICE_PRIV)
}
/// A key of its own and its address.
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
/// ALICE hands her owner and active permissions to `to` alone.
fn hand_permissions_to(to: [u8; 21]) -> Transaction {
    use tron_proto::permission::PermissionType;
    use tron_proto::{AccountPermissionUpdateContract, Key, Permission};
    let key = || vec![Key { address: to.to_vec(), weight: 1 }];
    let mut operations = vec![0u8; 32];
    operations[0] = 1 << (ContractType::TransferContract as i32);
    let update = AccountPermissionUpdateContract {
        owner_address: ALICE.to_vec(),
        owner: Some(Permission { r#type: PermissionType::Owner as i32, threshold: 1, keys: key(), ..Default::default() }),
        witness: None,
        actives: vec![Permission {
            r#type: PermissionType::Active as i32,
            id: 2,
            threshold: 1,
            operations,
            keys: key(),
            ..Default::default()
        }],
    };
    signed(
        ContractType::AccountPermissionUpdateContract,
        "AccountPermissionUpdateContract",
        update.encode_to_vec(),
        &ALICE_PRIV,
    )
}

fn draft() -> BlockDraft {
    BlockDraft {
        parent: BlockId::from_raw([0u8; 32]),
        number: 1,
        timestamp_ms: BASE + 3_000,
        witness_address: ALICE.to_vec(),
        version: 28,
    }
}
fn limits() -> SelectionLimits {
    SelectionLimits { max_transactions: 1_000, empty_block_size: 200, deadline: None }
}
fn pass(_: &Transaction) -> Gate {
    Gate::Pass
}
/// The block the draft makes of `transactions`, signed, as the producer
/// makes it.
fn block(transactions: Vec<Transaction>, account_state_root: Vec<u8>) -> Block {
    let tx_trie_root = calc_tx_trie_root(&transactions).map(|h| h.to_vec()).unwrap_or_default();
    let mut block = Block {
        transactions,
        block_header: Some(BlockHeader {
            raw_data: Some(BlockHeaderRaw {
                timestamp: BASE + 3_000,
                tx_trie_root,
                parent_hash: vec![0u8; 32],
                number: 1,
                witness_address: ALICE.to_vec(),
                version: 28,
                account_state_root,
                ..Default::default()
            }),
            ..Default::default()
        }),
    };
    sign_block(&mut block, &ALICE_PRIV).expect("sign");
    block
}

/// Two spends that each pass on the parent and together exceed the
/// balance: the first is taken, the second let go, a third that fits
/// after it taken. The base state is untouched by the trial; the selected
/// block, applied once from the same parent, gives the trial's results.
#[test]
fn two_spends_each_fine_together_too_much_keep_the_first_and_the_one_after() {
    let chain = Chain::new(10_000_000);
    let candidates = vec![transfer(6_000_000), transfer(6_000_001), transfer(1_000_000)];
    for tx in &candidates {
        let alone = select_transactions(&chain.state, &draft(), std::slice::from_ref(tx), limits(), &Default::default(), &pass)
            .unwrap();
        assert_eq!(alone.kept, vec![0], "each passes alone on the parent");
    }
    let before = chain.dump();
    let selection = select_transactions(&chain.state, &draft(), &candidates, limits(), &Default::default(), &pass).unwrap();
    assert_eq!(selection.kept, vec![0, 2]);
    assert_eq!(selection.dropped.len(), 1);
    let (index, why) = &selection.dropped[0];
    assert_eq!(*index, 1);
    assert!(matches!(why, Dropped::Outcome(TxOutcome::Invalid(_))), "{why:?}");
    assert!(selection.left.is_empty());
    assert_eq!(chain.dump(), before, "the trial wrote nothing");

    let kept: Vec<Transaction> = selection.kept.iter().map(|&i| candidates[i].clone()).collect();
    let report = execute_block(&chain.state, &block(kept, Vec::new()), None).unwrap();
    assert_eq!(report.tx_results.len(), 2);
    for (applied, tried) in report.tx_results.iter().zip(&selection.results) {
        assert_eq!((&applied.outcome, applied.receipt.net_fee, applied.receipt.net_usage), (&tried.outcome, tried.receipt.net_fee, tried.receipt.net_usage));
        assert!(applied.outcome.is_success());
    }
    assert_eq!(chain.balance(BOB), 7_000_000);
    let fees: i64 = report.tx_results.iter().map(|r| r.receipt.net_fee).sum();
    assert_eq!(chain.balance(ALICE), 10_000_000 - 7_000_000 - fees);
}

/// The second spend let go is taken alone once the balance allows it: it
/// was refused for the block, not for good.
#[test]
fn a_candidate_let_go_is_taken_once_its_conditions_hold() {
    let chain = Chain::new(10_000_000);
    let candidates = vec![transfer(6_000_000), transfer(6_000_001)];
    let selection = select_transactions(&chain.state, &draft(), &candidates, limits(), &Default::default(), &pass).unwrap();
    assert_eq!(selection.kept, vec![0]);
    chain.put(ALICE, 20_000_000);
    let again = select_transactions(&chain.state, &draft(), &candidates[1..], limits(), &Default::default(), &pass).unwrap();
    assert_eq!(again.kept, vec![0]);
}

/// With ALLOW_ACCOUNT_STATE_ROOT the trial gives the root of exactly the
/// selected block, which the block applied with it verifies; without the
/// flag there is none.
#[test]
fn the_state_root_is_that_of_the_selected_block_and_only_with_the_flag() {
    let candidates = vec![transfer(6_000_000), transfer(6_000_001), transfer(1_000_000)];
    let off = Chain::new(10_000_000);
    let selection = select_transactions(&off.state, &draft(), &candidates, limits(), &Default::default(), &pass).unwrap();
    assert_eq!(selection.account_state_root, None);

    let on = Chain::new(10_000_000);
    on.dyn_props().put_long(b"ALLOW_ACCOUNT_STATE_ROOT", 1);
    let before_root = compute_state_root(&on.state).unwrap();
    let selection = select_transactions(&on.state, &draft(), &candidates, limits(), &Default::default(), &pass).unwrap();
    let root = selection.account_state_root.expect("a root with the flag on");
    assert_eq!(compute_state_root(&on.state).unwrap(), before_root, "the trial wrote nothing");
    assert_ne!(root, before_root);
    let kept: Vec<Transaction> = selection.kept.iter().map(|&i| candidates[i].clone()).collect();
    // The block carries the root and is verified against it as it applies.
    execute_block(&on.state, &block(kept, root.to_vec()), None).expect("the root verifies");
    assert_eq!(compute_state_root(&on.state).unwrap(), root);
}

/// A store that fails during the trial decides nothing: an error, the base
/// state as it was.
#[test]
fn a_store_failing_during_the_trial_decides_nothing() {
    let chain = Chain::new(10_000_000);
    let before = chain.dump();
    chain.accounts.fail.store(true, Ordering::SeqCst);
    let failed = select_transactions(&chain.state, &draft(), &[transfer(1)], limits(), &Default::default(), &pass);
    chain.accounts.fail.store(false, Ordering::SeqCst);
    assert!(matches!(failed, Err(SelectError::Store(_))), "{failed:?}");
    assert_eq!(chain.dump(), before);
}

/// The owner's account row that does not decode is the store failing, not
/// the owner missing: the permission check's read error is kept to the
/// trial's decision — an error, no candidate let go, the state as it was —
/// and with the row restored the same candidate is taken.
#[test]
fn an_unreadable_account_decides_nothing_and_once_restored_the_candidate_is_taken() {
    let chain = Chain::new(100_000_000);
    let good = chain.state.accounts.get(&ALICE).unwrap().unwrap();
    chain.state.accounts.put(&ALICE, &[0xff]).unwrap();
    assert!(AccountStore::new(chain.state.accounts.clone()).get(&Address::from_raw(ALICE)).is_err());
    let before = chain.dump();
    let out = select_transactions(&chain.state, &draft(), &[transfer(1_000_000)], limits(), &Default::default(), &pass);
    assert!(matches!(out, Err(SelectError::Store(_))), "{out:?}");
    assert_eq!(chain.dump(), before);

    chain.state.accounts.put(&ALICE, &good).unwrap();
    let again =
        select_transactions(&chain.state, &draft(), &[transfer(1_000_000)], limits(), &Default::default(), &pass).unwrap();
    assert_eq!(again.kept, vec![0], "{:?}", again.dropped);
}

/// The flat fees' errors are typed: an owner that cannot pay is the
/// transaction's; an account row that does not decode is the store's.
#[test]
fn a_flat_fee_tells_the_store_failing_from_the_owner_unable_to_pay() {
    let chain = Chain::new(10);
    let tx = transfer(1);
    let contract = &tx.raw_data.as_ref().unwrap().contract[0];
    let accounts = AccountStore::new(chain.state.accounts.clone());
    let short = tron_executor::charge_flat_fee(&accounts, &chain.dyn_props(), contract, ContractType::TransferContract, 11)
        .unwrap_err();
    assert!(short.store_failure().is_none(), "{short}");
    chain.state.accounts.put(&ALICE, &[0xff]).unwrap();
    let broken = tron_executor::charge_flat_fee(&accounts, &chain.dyn_props(), contract, ContractType::TransferContract, 1)
        .unwrap_err();
    assert!(broken.store_failure().is_some(), "{broken}");
}

/// The gate's word: refused is let go; a fault of the gate is the trial's.
#[test]
fn the_producer_s_gate_refuses_or_fails_the_trial() {
    let chain = Chain::new(10_000_000);
    let candidates = vec![transfer(1), transfer(2)];
    let refuse_first = |tx: &Transaction| {
        if tx == &candidates[0] {
            Gate::Refuse("ref_block: elsewhere".into())
        } else {
            Gate::Pass
        }
    };
    let selection = select_transactions(&chain.state, &draft(), &candidates, limits(), &Default::default(), &refuse_first).unwrap();
    assert_eq!((selection.kept, selection.dropped), (vec![1], vec![(0, Dropped::Gate("ref_block: elsewhere".into()))]));
    let fault = |_: &Transaction| Gate::Fault("index unreadable".into());
    assert!(matches!(
        select_transactions(&chain.state, &draft(), &candidates, limits(), &Default::default(), &fault),
        Err(SelectError::Store(_))
    ));
}

/// What the deadline or the count did not reach, and what did not fit,
/// stays for a later block — neither taken nor let go.
#[test]
fn what_is_not_reached_or_does_not_fit_stays_in_the_queue() {
    let chain = Chain::new(10_000_000);
    let candidates = vec![transfer(1), transfer(2), transfer(3)];
    let late = SelectionLimits { deadline: Some(Instant::now()), ..limits() };
    let selection = select_transactions(&chain.state, &draft(), &candidates, late, &Default::default(), &pass).unwrap();
    assert_eq!((selection.kept.len(), selection.dropped.len(), selection.left), (0, 0, vec![0, 1, 2]));
    let one = SelectionLimits { max_transactions: 1, ..limits() };
    let selection = select_transactions(&chain.state, &draft(), &candidates, one, &Default::default(), &pass).unwrap();
    assert_eq!((selection.kept, selection.left), (vec![0], vec![1, 2]));
    let full = SelectionLimits { empty_block_size: 2_000_000, ..limits() };
    let selection = select_transactions(&chain.state, &draft(), &candidates, full, &Default::default(), &pass).unwrap();
    assert_eq!((selection.kept.len(), selection.dropped.len(), selection.left), (0, 0, vec![0, 1, 2]));
}

/// A change of permissions acts on the very next candidate: once ALICE has
/// handed her permissions to K in the block, her own signature no longer
/// moves her TRX and K's does. Between the pool's door and the block alike:
/// a transfer ALICE signed, tried after the update was applied, is let go.
#[test]
fn a_change_of_permissions_acts_on_the_next_candidate_and_on_the_next_block() {
    let chain = Chain::new(1_000_000_000);
    chain.dyn_props().put_long(b"ALLOW_MULTI_SIGN", 1);
    let (k_secret, k) = keypair(0x51);
    let candidates = vec![hand_permissions_to(k), transfer(1_000), transfer_by(2_000, &k_secret)];
    let selection = select_transactions(&chain.state, &draft(), &candidates, limits(), &Default::default(), &pass).unwrap();
    assert_eq!(selection.kept, vec![0, 2], "{:?}", selection.dropped);
    assert!(
        matches!(&selection.dropped[..], [(1, Dropped::Outcome(TxOutcome::Invalid(tron_actuator::ActuatorError::PermissionDenied(_))))]),
        "{:?}",
        selection.dropped
    );
    let kept: Vec<Transaction> = selection.kept.iter().map(|&i| candidates[i].clone()).collect();
    let report = execute_block(&chain.state, &block(kept, Vec::new()), None).unwrap();
    assert!(report.tx_results.iter().all(|r| r.outcome.is_success()), "{:?}", report.tx_results);
    assert_eq!(chain.balance(BOB), 2_000);

    // The next block, made on the update applied: ALICE's signature is let go.
    let mut next = draft();
    next.parent = report.block_id;
    next.number = 2;
    next.timestamp_ms = BASE + 6_000;
    let late = vec![transfer(3_000), transfer_by(4_000, &k_secret)];
    let selection = select_transactions(&chain.state, &next, &late, limits(), &Default::default(), &pass).unwrap();
    assert_eq!(selection.kept, vec![1]);
    assert_eq!(selection.dropped.iter().map(|(i, _)| *i).collect::<Vec<_>>(), vec![0]);
}

/// Under strict ECDSA validation a signature longer than 68 bytes would make
/// every peer refuse the whole block: that candidate is let go.
#[test]
fn a_signature_of_a_strict_length_breach_is_let_go() {
    let chain = Chain::new(10_000_000);
    chain.dyn_props().put_long(b"ALLOW_STRICT_ECDSA_VALIDATION", 1);
    let mut long = transfer(1);
    long.signature[0].extend_from_slice(&[0u8; 4]);
    let candidates = vec![long, transfer(2)];
    let selection = select_transactions(&chain.state, &draft(), &candidates, limits(), &Default::default(), &pass).unwrap();
    assert_eq!((selection.kept, selection.dropped), (vec![1], vec![(0, Dropped::SignatureLength(69))]));
}
