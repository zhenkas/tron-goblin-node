//! A chain in memory for unit tests: the node's own block execution and
//! virtual machine over in-memory stores, no producers, no network, no disk,
//! no waiting. Contracts are the real compiled ones and really run.
//!
//! A test makes blocks when it wants and gives them the time it wants, and
//! says which block is final. Every block is also given the way the node
//! gives it to an indexer (`applied`), made by the node's own code.
//!
//! `serve` opens the node's own two doors on it: the feed of blocks an
//! indexer follows (gRPC) and the wallet's HTTP calls. What listens there is
//! the node's code over this chain's stores, so a service under test talks to
//! it exactly as it talks to a node.
use ethabi::Token;
use prost::Message;
use prost_types::Any;
use axum::response::IntoResponse;
use std::collections::BTreeMap;
use std::sync::Arc;
use tron_chainbase::{
    AccountStore, BlockIndexStore, BlockStore, BlockUndoStore, DynamicPropertiesStore, KvBackend,
    MemBackend, UndoStoreId,
};
use tron_crypto::address::Address;
use tron_executor::{
    execute_block_with_undo_and_config, CapturedDelta, ExecConfig, StateBackends, TxOutcome, TxResult,
};
pub use tron_grpc::firehose_proto::{BlockApplied, TrxBalanceChange};
use tron_node::{
    firehose::{build_apply, FirehoseWriter},
    index_hook::{build_transaction_ret, IndexHook},
};
use tron_proto::{
    transaction::{contract::ContractType, Contract as TxContract, Raw as TxRaw},
    Account, Block, BlockHeader, CreateSmartContract, SmartContract, Transaction, TransferContract,
    TriggerSmartContract,
};
use tron_types::BlockId;

/// The upgrades a chain has from its first block, unless its profile names a
/// live network.
const UPGRADES: &[&[u8]] = &[
    b"ALLOW_CREATION_OF_CONTRACTS",
    b"ALLOW_MULTI_SIGN",
    b"ALLOW_DELEGATE_RESOURCE",
    b" ALLOW_SAME_TOKEN_NAME",
    b"ALLOW_TVM_TRANSFER_TRC10",
    b"ALLOW_TVM_CONSTANTINOPLE",
    b"ALLOW_TVM_SOLIDITY_059",
    b"ALLOW_TVM_ISTANBUL",
    b"CHANGE_DELEGATION",
    b"ALLOW_BLACKHOLE_OPTIMIZATION",
    b"ALLOW_NEW_RESOURCE_MODEL",
    b"ALLOW_TVM_FREEZE",
    b"ALLOW_TVM_VOTE",
    b"ALLOW_TVM_LONDON",
    b"ALLOW_HIGHER_LIMIT_FOR_MAX_CPU_TIME_OF_ONE_TX",
    b"ALLOW_OPTIMIZED_RETURN_VALUE_OF_CHAIN_ID",
    b"ALLOW_TVM_SHANGHAI",
    b"ALLOW_OLD_REWARD_OPT",
    b"ALLOW_ENERGY_ADJUSTMENT",
    b"ALLOW_STRICT_MATH",
    b"CONSENSUS_LOGIC_OPTIMIZATION",
    b"ALLOW_TVM_CANCUN",
    b"ALLOW_ASSET_OPTIMIZATION",
    b"ALLOW_NEW_REWARD",
    b"ALLOW_DELEGATE_OPTIMIZATION",
];

/// A key and the address it signs for.
#[derive(Clone)]
pub struct Key {
    pub secret: [u8; 32],
    pub address: [u8; 21],
}
impl Key {
    /// The key number `n` of a test.
    pub fn of(n: u8) -> Self {
        let mut secret = [0u8; 32];
        secret[0] = 0x10;
        secret[31] = n;
        Self::from_secret(secret)
    }
    /// The key of this secret: for a program that is given the secret
    /// itself.
    pub fn from_secret(secret: [u8; 32]) -> Self {
        use tron_crypto::signature::RecoverableSignature;
        let probe = [0x42u8; 32];
        let signature = RecoverableSignature::sign_prehash(&secret, &probe).expect("sign");
        let public = signature.recover_uncompressed_pubkey(&probe).expect("recover");
        let hash = tron_crypto::hash::keccak256(&public[1..]);
        let mut address = [0u8; 21];
        address[0] = 0x41;
        address[1..].copy_from_slice(&hash[12..]);
        Self { secret, address }
    }
    pub fn token(&self) -> Token {
        token(&self.address)
    }
}
/// An address as a contract argument.
pub fn token(address: &[u8; 21]) -> Token {
    Token::Address(ethabi::ethereum_types::H160::from_slice(&address[1..]))
}
/// A log a contract gave.
#[derive(Clone, Debug)]
pub struct Log {
    pub address: [u8; 21],
    pub topics: Vec<[u8; 32]>,
    pub data: Vec<u8>,
}
/// What a transaction did.
#[derive(Clone, Debug)]
pub struct Done {
    pub txid: [u8; 32],
    pub success: bool,
    pub outcome: String,
    pub logs: Vec<Log>,
    pub returned: Vec<u8>,
    pub energy: i64,
    pub fee: i64,
}
/// What a reorg does with a transaction of the branch it takes off
/// ([`Chain::reorg`]).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Fate {
    /// Back into the pool, as the node puts it back.
    Back,
    /// Back into the pool and left out of blocks until released.
    Hold,
    /// Not put back: gone as if never sent; it may be sent again.
    Forget,
}
/// What a reorg did ([`Chain::reorg`]).
#[derive(Debug, Default)]
pub struct Reorg {
    /// The blocks taken off, newest first: number, id, transactions.
    pub taken: Vec<(i64, [u8; 32], Vec<[u8; 32]>)>,
    /// Their transactions the pool took back.
    pub back: Vec<[u8; 32]>,
    /// Those it refused, with its refusal.
    pub refused: Vec<([u8; 32], String)>,
    /// Those not put back ([`Fate::Forget`]).
    pub forgotten: Vec<[u8; 32]>,
    /// What the new blocks let go of the pool (anything it held), and why.
    pub dropped: Vec<([u8; 32], String)>,
    /// What each new block did, oldest first.
    pub blocks: Vec<Vec<Done>>,
}
/// A live network's parameters, as its own nodes answered
/// `getchainparameters` and `getaccountresource` (the totals) at the blocks
/// named in the file (memnode/networks, made by its capture.py). A chain made
/// with one differs from another in these alone: nothing that runs on it is
/// told which it is.
#[derive(Clone, Debug)]
pub struct Network {
    pub name: String,
    /// The answer's rows as they were: a zero has no `value`.
    pub parameters: Vec<serde_json::Value>,
    /// All the stake of the network for a resource, TRX.
    pub energy_weight: i64,
    pub net_weight: i64,
}
impl Network {
    /// The network of this name: `mainnet` or `nile`.
    pub fn named(name: &str) -> Self {
        let said = match name {
            "mainnet" => include_str!("../networks/mainnet.json"),
            "nile" => include_str!("../networks/nile.json"),
            other => panic!("no parameters of a network {other}"),
        };
        let said: serde_json::Value = serde_json::from_str(said).expect("a network's parameters");
        let total = |name: &str| said["totals"][name].as_i64().expect("a network's total");
        Self {
            name: name.to_owned(),
            parameters: said["chainParameter"].as_array().expect("a network's parameters").clone(),
            energy_weight: total("TotalEnergyWeight"),
            net_weight: total("TotalNetWeight"),
        }
    }
    /// The store's key and value of each row: java's getter name is the key's,
    /// but for the few named here.
    fn stored(&self) -> Vec<(Vec<u8>, i64)> {
        self.parameters
            .iter()
            .map(|row| {
                let name = row["key"].as_str().expect("a parameter's name").strip_prefix("get").expect("a getter's name");
                let value = row["value"].as_i64().unwrap_or(0);
                let key: &[u8] = match name {
                    // The key's own leading space.
                    "AllowSameTokenName" => b" ALLOW_SAME_TOKEN_NAME",
                    "AllowOptimizeBlackHole" => b"ALLOW_BLACKHOLE_OPTIMIZATION",
                    "AllowTvmSolidity059" => b"ALLOW_TVM_SOLIDITY_059",
                    "AllowTvmShangHai" => b"ALLOW_TVM_SHANGHAI",
                    "AllowShieldedTRC20Transaction" => b"ALLOW_SHIELDED_TRC20_TRANSACTION",
                    "Witness127PayPerBlock" => b"WITNESS_127_PAY_PER_BLOCK",
                    "AllowPBFT" => b"ALLOW_PBFT",
                    "AllowFnDsa512" => b"ALLOW_FN_DSA_512",
                    "AllowMlDsa44" => b"ALLOW_ML_DSA_44",
                    // Kept by the day's 1,440 periods.
                    "AdaptiveResourceLimitTargetRatio" => return (b"ADAPTIVE_RESOURCE_LIMIT_TARGET_RATIO".to_vec(), value * 1_440),
                    _ => {
                        let mut key = String::new();
                        for c in name.chars() {
                            if c.is_ascii_uppercase() && !key.is_empty() {
                                key.push('_');
                            }
                            key.push(c.to_ascii_uppercase());
                        }
                        return (key.into_bytes(), value);
                    }
                };
                (key.to_vec(), value)
            })
            .collect()
    }
}
/// How a chain is made.
pub struct Profile {
    /// ALLOW_NEW_RESOURCE_MODEL on, with every other upgrade; off, a stake for Bandwidth or Energy gives Tron Power. A
    /// property of the chain from its first block: an account's first stake
    /// fixes how its power is counted, so it is never switched on a chain made.
    pub new_resource_model: bool,
    /// The calendar the chain's wallet stamps by, its pool judges by and
    /// `block_now` keeps up with; the host's when none. Monotonic time is
    /// never moved.
    pub calendar: Option<tron_mempool::ClockFn>,
    /// A live network's parameters in the place of memnode's own, those of
    /// this profile among them. Its stake is for whoever makes the chain.
    pub network: Option<Network>,
}
impl Default for Profile {
    fn default() -> Self {
        Self { new_resource_model: true, calendar: None, network: None }
    }
}
pub struct Chain {
    /// The calendar ([`Profile::calendar`]).
    calendar: tron_mempool::ClockFn,
    pub state: StateBackends,
    head: Option<BlockId>,
    number: i64,
    /// The time of the next block, ms. A test moves it as it likes.
    pub time_ms: i64,
    pending: Vec<Transaction>,
    nonce: i64,
    undo: BlockUndoStore,
    blocks: Arc<dyn KvBackend>,
    transactions: Arc<dyn KvBackend>,
    results: Arc<dyn KvBackend>,
    /// The node's own log of blocks for indexers. Its file is in memory too
    /// where the system has a place for that.
    firehose: Arc<FirehoseWriter>,
    _log: tempfile::TempDir,
    /// The state as it was at every block, for whoever asks about the past.
    archive: Arc<tron_index::ArchiveWriter>,
    /// What the node does with every block it has applied: keeps its
    /// transactions and their results, the balances it changed, the state
    /// before it, and adds it to the log for indexers.
    hook: IndexHook,
    /// The witness the blocks are made by; none unless set ([`Chain::made_by`]).
    maker: Vec<u8>,
    /// The number of the final block, as the next block will say it. A test
    /// moves it as it likes (`set_solid`); a block never says more than its
    /// own number, nor less than the block before said.
    pub solid: i64,
    /// The final number the last block said.
    said_solid: i64,
    /// The id of block 0: the network's.
    genesis: [u8; 32],
    applied: Option<BlockApplied>,
    /// What each block above the said final one gave the feed, by number:
    /// what `applied` is again after a reorg takes the blocks above off.
    applied_at: std::collections::BTreeMap<i64, BlockApplied>,
    /// What the last block let go of the pool, and why.
    dropped: Vec<([u8; 32], String)>,
    /// What `/wallet/broadcasttransaction` takes in: the node's own pool of
    /// transactions with the node's own checks of them (the signature, the
    /// reference block, the expiration, the state), as a node without peers
    /// runs it. The next block takes what it holds.
    mempool: Arc<tron_mempool::TxMempool>,
    /// Transactions the pool holds that the next blocks leave out, until
    /// released or forgotten.
    held: std::collections::HashSet<[u8; 32]>,
    /// One critical section for a block's whole application and for a read
    /// of the latest state that must see one applied state: the node's
    /// committed-read gate.
    gate: Arc<std::sync::Mutex<()>>,
}
/// The liquid TRX balances a block changed, from what it wrote to the
/// accounts — for `applied`, which a test reads without going through the
/// feed. The feed's own come from the node's code; `tests/node/served.rs` holds
/// the two to each other.
fn balances(deltas: &[CapturedDelta]) -> Vec<TrxBalanceChange> {
    let balance = |bytes: &Option<Vec<u8>>| {
        bytes.as_ref().map_or(0, |bytes| Account::decode(bytes.as_slice()).expect("account").balance)
    };
    let mut rows: Vec<TrxBalanceChange> = deltas
        .iter()
        .filter(|delta| delta.store == UndoStoreId::Accounts)
        .map(|delta| TrxBalanceChange {
            address: delta.key.clone(),
            balance_before: balance(&delta.before),
            balance_after: balance(&delta.after),
        })
        .filter(|row| row.balance_before != row.balance_after)
        .collect();
    rows.sort_by(|a, b| a.address.cmp(&b.address));
    rows
}
/// The stores of the state, each under the name the node knows it by.
fn stores(state: &StateBackends) -> Vec<(UndoStoreId, Arc<dyn KvBackend>)> {
    use UndoStoreId as Id;
    let mut all = vec![
        (Id::Accounts, state.accounts.clone()),
        (Id::Witnesses, state.witnesses.clone()),
        (Id::Votes, state.votes.clone()),
        (Id::Delegation, state.delegation.clone()),
        (Id::DelegatedResources, state.delegated_resources.clone()),
        (Id::DynProps, state.dyn_props.clone()),
        (Id::Proposals, state.proposals.clone()),
        (Id::NameIndex, state.name_index.clone()),
        (Id::IdIndex, state.id_index.clone()),
        (Id::AssetV1, state.asset_v1.clone()),
        (Id::AssetV2, state.asset_v2.clone()),
        (Id::Contracts, state.contracts.clone()),
        (Id::Abi, state.abi.clone()),
        (Id::ExchangeV1, state.exchange_v1.clone()),
        (Id::ExchangeV2, state.exchange_v2.clone()),
        (Id::MarketOrders, state.market_orders.clone()),
        (Id::MarketAccount, state.market_account.clone()),
        (Id::Nullifiers, state.nullifiers.clone()),
    ];
    for (id, store) in [
        (Id::Code, &state.code),
        (Id::StorageRow, &state.storage_row),
        (Id::ContractState, &state.contract_state),
        (Id::BlockIndex, &state.block_index),
        (Id::WitnessSchedule, &state.witness_schedule),
        (Id::DelegatedResourceAccountIndex, &state.delegated_resource_account_index),
    ] {
        if let Some(store) = store {
            all.push((id, store.clone()));
        }
    }
    all
}
fn mem() -> Arc<dyn KvBackend> {
    Arc::new(MemBackend::new())
}
impl Chain {
    /// An empty chain whose first block will be made at `time_ms`; each of
    /// `funded` holds `balance` sun.
    pub fn new(time_ms: i64, funded: &[&Key], balance: i64) -> Self {
        Self::with_profile(time_ms, funded, balance, Profile::default())
    }
    pub fn with_resource_model(time_ms: i64, funded: &[&Key], balance: i64, new_resource_model: bool) -> Self {
        Self::with_profile(time_ms, funded, balance, Profile { new_resource_model, ..Profile::default() })
    }
    /// The same, made as `profile` says ([`Profile`]).
    pub fn with_profile(time_ms: i64, funded: &[&Key], balance: i64, profile: Profile) -> Self {
        let Profile { new_resource_model, calendar, network } = profile;
        let calendar: tron_mempool::ClockFn = calendar.unwrap_or_else(|| Arc::new(wall_ms));
        let state = StateBackends {
            accounts: mem(),
            witnesses: mem(),
            votes: mem(),
            delegation: mem(),
            delegated_resources: mem(),
            delegated_resource_account_index: Some(mem()),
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
            witness_schedule: Some(mem()),
            reward_vi: None,
            account_asset: None,
        };
        let properties = DynamicPropertiesStore::new(state.dyn_props.clone());
        for key in UPGRADES {
            properties.put_long(key, 1);
        }
        if !new_resource_model {
            properties.put_long(b"ALLOW_NEW_RESOURCE_MODEL", 0);
        }
        // The rules since block 4,727,890 (ENERGY_LIMIT_HARD_FORK), which every
        // live network is past: a fee limit buys Energy at the network's price
        // of it, a contract's owner pays no more than its own limit, a call
        // undone leaves nothing in storage (tests/node/fork_rule.rs). Said as the
        // private network says it, whose blocks begin at 0 too.
        properties.put_long(b"PRIVATE_PROTOCOL_VERSION", i64::from(tron_chainbase::BLOCK_VERSION));
        properties.put_long(b"UNFREEZE_DELAY_DAYS", 1);
        properties.put_long(b"ALLOW_DYNAMIC_ENERGY", 0);
        properties.put_long(b"NEW_REWARD_ALGORITHM_EFFECTIVE_CYCLE", 0);
        properties.put_long(b"MAINTENANCE_TIME_INTERVAL", 60_000);
        properties.put_long(b"NEXT_MAINTENANCE_TIME", time_ms + 60_000);
        // What a block pays: to the
        // SR that made it, and to the paid SRs by their votes.
        properties.put_long(b"WITNESS_PAY_PER_BLOCK", 8_000_000);
        properties.put_long(b"WITNESS_127_PAY_PER_BLOCK", 128_000_000);
        properties.put_long(b"TRANSACTION_FEE", 1_000);
        // Named, as every live network names it: without it the node burns by its
        // default and tells a price of nothing.
        properties.put_long(b"ENERGY_FEE", 100);
        properties.save_total_energy_limit(50_000_000_000);
        properties.save_total_energy_current_limit(50_000_000_000);
        properties.save_total_energy_target_limit(50_000_000_000 / 14_400);
        if let Some(network) = &network {
            for (key, value) in network.stored() {
                properties.put_long(&key, value);
            }
            let period = properties.get_long(b"MAINTENANCE_TIME_INTERVAL").expect("the network's maintenance period");
            properties.put_long(b"NEXT_MAINTENANCE_TIME", time_ms + period);
        }
        properties.save_latest_block_header_number(0);
        properties.save_latest_block_header_timestamp(time_ms - 3000);
        properties.save_genesis_block_timestamp(time_ms - 3000);
        let accounts = AccountStore::new(state.accounts.clone());
        for key in funded {
            accounts
                .put(
                    &Address::from_raw(key.address),
                    &Account { address: key.address.to_vec(), balance, ..Default::default() },
                )
                .expect("account");
        }
        // The block everything begins from.
        let genesis = Block {
            block_header: Some(BlockHeader {
                raw_data: Some(tron_proto::block_header::Raw {
                    number: 0,
                    parent_hash: vec![0; 32],
                    timestamp: time_ms - 3000,
                    ..Default::default()
                }),
                ..Default::default()
            }),
            transactions: Vec::new(),
        };
        let id = tron_types::block_id_from_block(&genesis).expect("block id");
        let (blocks, transactions, results) = (mem(), mem(), mem());
        BlockStore::new(blocks.clone()).put(&id, &genesis).expect("block");
        let index = state.block_index.clone().expect("block index");
        BlockIndexStore::new(index.clone()).put(&id).expect("block index");
        properties.save_latest_block_header_hash(id.as_bytes());
        properties.save_latest_solidified_block_num(0);
        let memory = std::path::Path::new("/dev/shm");
        let log = if memory.is_dir() { tempfile::tempdir_in(memory) } else { tempfile::tempdir() }
            .expect("a place for the log");
        let firehose = FirehoseWriter::open(
            log.path(),
            1 << 30,
            blocks.clone(),
            index,
            results.clone(),
            state.dyn_props.clone(),
        )
        .expect("the log of blocks");
        let firehose = Arc::new(firehose);
        let undo = mem();
        let archive = Arc::new(tron_index::ArchiveWriter::new(
            mem(),
            Some(BlockUndoStore::new(undo.clone())),
            stores(&state),
        ));
        archive.check_or_init().expect("archive");
        let hook = IndexHook::new(results.clone())
            .with_tx_refs(transactions.clone())
            .with_archive(archive.clone())
            .with_firehose(firehose.clone());
        let mempool = Arc::new(
            tron_mempool::TxMempool::new(tron_mempool::MempoolConfig::default())
                .with_validator(tron_node::mempool_validator::build(&state))
                .with_clock(calendar.clone()),
        );
        Self {
            calendar,
            genesis: *id.as_bytes(),
            said_solid: 0,
            mempool,
            held: Default::default(),
            gate: Default::default(),
            state,
            head: Some(id),
            number: 0,
            time_ms,
            pending: Vec::new(),
            nonce: 0,
            undo: BlockUndoStore::new(undo),
            blocks,
            transactions,
            results,
            firehose,
            _log: log,
            archive,
            hook,
            maker: Vec::new(),
            solid: 0,
            applied: None,
            applied_at: Default::default(),
            dropped: Vec::new(),
        }
    }
    fn transaction(&mut self, kind: ContractType, url: &str, value: Vec<u8>, by: &Key) -> [u8; 32] {
        self.nonce += 1;
        let mut tx = Transaction {
            raw_data: Some(TxRaw {
                contract: vec![TxContract {
                    r#type: kind as i32,
                    parameter: Some(Any { type_url: format!("type.googleapis.com/protocol.{url}"), value }),
                    ..Default::default()
                }],
                // Two transactions that say the same are still two.
                timestamp: self.time_ms + self.nonce,
                expiration: self.time_ms + 60_000,
                // The most the network allows (`MAX_FEE_LIMIT`, its
                // genesis value).
                fee_limit: 1_000_000_000,
                ..Default::default()
            }),
            signature: Vec::new(),
            ret: Vec::new(),
            unparsed_field10: None,
            pq_auth_sig: Vec::new(),
        };
        tron_types::sign_transaction(&mut tx, &by.secret).expect("sign");
        let id = tron_types::tx_id(&tx).expect("transaction id");
        self.pending.push(tx);
        id
    }
    /// A contract to be made in the next block; its address.
    pub fn deploy(&mut self, by: &Key, creation: &[u8], arguments: &[Token]) -> [u8; 21] {
        self.deploy_paying(by, creation, arguments, 100, 1)
    }
    /// The same, `caller_percent` of a call's Energy paid by its caller and the
    /// rest by `by`, up to `origin_energy_limit` a call.
    pub fn deploy_paying(&mut self, by: &Key, creation: &[u8], arguments: &[Token], caller_percent: i64, origin_energy_limit: i64) -> [u8; 21] {
        let mut bytecode = creation.to_vec();
        bytecode.extend(ethabi::encode(arguments));
        let create = CreateSmartContract {
            owner_address: by.address.to_vec(),
            new_contract: Some(SmartContract {
                origin_address: by.address.to_vec(),
                bytecode,
                consume_user_resource_percent: caller_percent,
                origin_energy_limit,
                ..Default::default()
            }),
            ..Default::default()
        };
        let id = self.transaction(
            ContractType::CreateSmartContract,
            "CreateSmartContract",
            create.encode_to_vec(),
            by,
        );
        let mut seed = id.to_vec();
        seed.extend_from_slice(&by.address);
        let hash = tron_crypto::hash::keccak256(&seed);
        let mut address = [0x41u8; 21];
        address[1..].copy_from_slice(&hash[12..]);
        address
    }
    /// TRX to be sent in the next block; its transaction.
    pub fn transfer(&mut self, by: &Key, to: &[u8; 21], amount: i64) -> [u8; 32] {
        let transfer = TransferContract {
            owner_address: by.address.to_vec(),
            to_address: to.to_vec(),
            amount,
        };
        self.transaction(ContractType::TransferContract, "TransferContract", transfer.encode_to_vec(), by)
    }
    /// TRX to be staked by `by` in the next block for a resource (0
    /// Bandwidth, 1 Energy); its transaction.
    pub fn freeze(&mut self, by: &Key, amount: i64, resource: i32) -> [u8; 32] {
        let freeze = tron_proto::FreezeBalanceV2Contract { owner_address: by.address.to_vec(), frozen_balance: amount, resource };
        self.transaction(ContractType::FreezeBalanceV2Contract, "FreezeBalanceV2Contract", freeze.encode_to_vec(), by)
    }
    /// TRX to be unstaked by `by` in the next block, of what it staked for a
    /// resource; its transaction.
    pub fn unfreeze(&mut self, by: &Key, amount: i64, resource: i32) -> [u8; 32] {
        let unfreeze = tron_proto::UnfreezeBalanceV2Contract { owner_address: by.address.to_vec(), unfreeze_balance: amount, resource };
        self.transaction(ContractType::UnfreezeBalanceV2Contract, "UnfreezeBalanceV2Contract", unfreeze.encode_to_vec(), by)
    }
    /// So much more TRX (sun) on an account of the genesis, before the first
    /// block.
    pub fn endow(&mut self, address: &[u8; 21], sun: i64) {
        assert_eq!(self.number, 0, "the genesis is made");
        let accounts = AccountStore::new(self.state.accounts.clone());
        let at = Address::from_raw(*address);
        let mut account = accounts.get(&at).expect("the account store").expect("an account of the genesis");
        account.balance += sun;
        accounts.put(&at, &account).expect("the account store");
    }
    /// A prepared past for a fixture: the account's native `allowance` —
    /// voting rewards already accrued to it and not yet withdrawn — set to
    /// `sun`, every other field of the account as it is. Written into the
    /// state directly, in no block: only while a fixture is being made,
    /// before any service reads the chain. It proves nothing about how a
    /// reward accrues; what the chain does with it afterwards (rewardBalance,
    /// withdrawreward, a stake) is the node's own code.
    pub fn set_allowance(&mut self, address: &[u8; 21], sun: i64) {
        let accounts = AccountStore::new(self.state.accounts.clone());
        let at = Address::from_raw(*address);
        let mut account = accounts.get(&at).expect("the account store").expect("an account");
        account.allowance = sun;
        accounts.put(&at, &account).expect("the account store");
    }
    /// `by` made a witness (a super representative candidate) in the next
    /// block, at the network's price of it; its transaction.
    pub fn create_witness(&mut self, by: &Key, url: &str) -> [u8; 32] {
        let create = tron_proto::WitnessCreateContract { owner_address: by.address.to_vec(), url: url.as_bytes().to_vec() };
        self.transaction(ContractType::WitnessCreateContract, "WitnessCreateContract", create.encode_to_vec(), by)
    }
    /// The part of its rewards the witness `by` keeps, in hundredths,
    /// declared in the next block; its transaction.
    pub fn update_brokerage(&mut self, by: &Key, brokerage: i32) -> [u8; 32] {
        let update = tron_proto::UpdateBrokerageContract { owner_address: by.address.to_vec(), brokerage };
        self.transaction(ContractType::UpdateBrokerageContract, "UpdateBrokerageContract", update.encode_to_vec(), by)
    }
    /// The votes of `by` given in the next block, all of them anew: so many
    /// to each witness; its transaction.
    pub fn vote(&mut self, by: &Key, votes: &[([u8; 21], i64)]) -> [u8; 32] {
        let vote = tron_proto::VoteWitnessContract {
            owner_address: by.address.to_vec(),
            votes: votes
                .iter()
                .map(|(witness, count)| tron_proto::vote_witness_contract::Vote { vote_address: witness.to_vec(), vote_count: *count })
                .collect(),
            support: true,
        };
        self.transaction(ContractType::VoteWitnessContract, "VoteWitnessContract", vote.encode_to_vec(), by)
    }
    /// Of what `by` staked, a resource lent to `to` in the next block; its
    /// transaction.
    pub fn delegate(&mut self, by: &Key, to: &[u8; 21], amount: i64, resource: i32) -> [u8; 32] {
        let delegate = tron_proto::DelegateResourceContract {
            owner_address: by.address.to_vec(),
            resource,
            balance: amount,
            receiver_address: to.to_vec(),
            lock: false,
            lock_period: 0,
        };
        self.transaction(ContractType::DelegateResourceContract, "DelegateResourceContract", delegate.encode_to_vec(), by)
    }
    /// A call to be made in the next block; its transaction.
    pub fn call(&mut self, by: &Key, contract: &[u8; 21], data: Vec<u8>, value: i64) -> [u8; 32] {
        let trigger = TriggerSmartContract {
            owner_address: by.address.to_vec(),
            contract_address: contract.to_vec(),
            call_value: value,
            data,
            call_token_value: 0,
            token_id: 0,
        };
        self.transaction(
            ContractType::TriggerSmartContract,
            "TriggerSmartContract",
            trigger.encode_to_vec(),
            by,
        )
    }
    /// A transaction as a wallet would send it, signed by `by`, referring
    /// to the head and expiring a minute after the host's time; not
    /// put in any block — for whoever sends it to the node.
    pub fn signed_transfer(&mut self, by: &Key, to: &[u8; 21], amount: i64) -> Transaction {
        let transfer = TransferContract { owner_address: by.address.to_vec(), to_address: to.to_vec(), amount };
        self.signed(ContractType::TransferContract, "TransferContract", transfer.encode_to_vec(), by)
    }
    /// Any contract, as [`Self::signed_transfer`] makes a transfer: `kind`
    /// with its protobuf `name` and encoded `value`, signed by `by`, at the
    /// head, for whoever sends it to the node.
    pub fn signed(&mut self, kind: ContractType, name: &str, value: Vec<u8>, by: &Key) -> Transaction {
        self.nonce += 1;
        let head = self.head.as_ref().expect("a head");
        let number = self.number.to_be_bytes();
        let stamped = (self.calendar)() + self.nonce;
        let mut tx = Transaction {
            raw_data: Some(TxRaw {
                contract: vec![TxContract {
                    r#type: kind as i32,
                    parameter: Some(Any { type_url: format!("type.googleapis.com/protocol.{name}"), value }),
                    ..Default::default()
                }],
                ref_block_bytes: number[6..8].to_vec(),
                ref_block_hash: head.as_bytes()[8..16].to_vec(),
                // Stamped by the wallet's own clock and living a minute, as
                // a wallet's; the chain's time may run ahead of that clock.
                timestamp: stamped,
                expiration: stamped + 60_000,
                ..Default::default()
            }),
            signature: Vec::new(),
            ret: Vec::new(),
            unparsed_field10: None,
            pq_auth_sig: Vec::new(),
        };
        tron_types::sign_transaction(&mut tx, &by.secret).expect("sign");
        tx
    }
    /// The next block leaves this transaction of the pool out, until it is
    /// released: a transaction sent and not included.
    pub fn hold(&mut self, txid: [u8; 32]) {
        self.held.insert(txid);
    }
    pub fn release(&mut self, txid: [u8; 32]) {
        self.held.remove(&txid);
    }
    /// The pool lets a transaction it still holds go as if it had never had
    /// it: it is in no block, and may be sent again. One already included,
    /// or never sent, is left as it is — its inclusion is still known, and a
    /// second sending is still refused.
    pub fn forget(&mut self, txid: [u8; 32]) {
        if self.mempool.get(&txid).is_some() {
            self.drop_pending(&txid);
        }
        self.held.remove(&txid);
    }
    /// Out of the pool and never included, as the node's producer lets a
    /// transaction go (`discard_pending`): marked as nothing.
    fn drop_pending(&self, txid: &[u8; 32]) {
        self.mempool.discard_pending(txid);
    }
    /// The transactions the pool holds now.
    pub fn in_pool(&self) -> Vec<[u8; 32]> {
        let mut ids = self.mempool.pending_ids();
        ids.sort();
        ids
    }
    /// What the last block let go of the pool, and why.
    pub fn dropped(&self) -> &[([u8; 32], String)] {
        &self.dropped
    }
    /// What the next block was asked for directly, in its order.
    pub fn asked(&self) -> &[Transaction] {
        &self.pending
    }
    /// The serialized length of the next block without transactions: where
    /// java's byte cap (`BLOCK_SIZE`) starts counting it.
    pub fn empty_block_size(&self) -> usize {
        let parent = self.head.as_ref().map_or([0u8; 32], |id| *id.as_bytes());
        block_of(parent, self.number + 1, self.time_ms, &self.maker, Vec::new()).encoded_len()
    }
    /// The blocks from the next one on are made by the witness `by`: it is
    /// paid for them, and the paid witnesses by their votes, as the network
    /// pays. Until this is said no witness makes them and none is paid.
    pub fn made_by(&mut self, by: &Key) {
        self.maker = by.address.to_vec();
    }
    /// The final block the next block will say: never back, never above
    /// the head.
    pub fn set_solid(&mut self, solid: i64) {
        assert!(solid >= self.said_solid && solid <= self.number, "solid {solid}: said {}, head {}", self.said_solid, self.number);
        self.solid = solid;
    }
    /// The next block at the time of the chain's calendar (the host's, or
    /// the one its profile gave), or three seconds after the last if that
    /// is later: for services that check times against their own clock.
    pub fn block_now(&mut self) -> Vec<Done> {
        self.time_ms = self.time_ms.max((self.calendar)());
        self.block()
    }
    /// The next block, with everything asked for since the last one and
    /// what the pool holds (but what is held back), in the order the pool
    /// took it — chosen as the node's producer chooses
    /// (`tron_executor::select_transactions`): each tried in its turn on the
    /// state the block's accepted prefix leaves, by the producer's own gate
    /// (`tron_node::sr_runtime::producer_gate`); what the block would fail
    /// leaves the pool unmarked, what it took marked as included. What was
    /// asked for directly must all be taken: a test that asks for a
    /// transaction no block would take is told so. The time moves on by the
    /// three seconds of a block afterwards. The whole application is one
    /// critical section with the reads that must see one state.
    pub fn block(&mut self) -> Vec<Done> {
        let gate = self.gate.clone();
        let _applying = gate.lock().unwrap_or_else(|e| e.into_inner());
        self.block_inside_gate()
    }
    /// The time of the head block, as its header and the chain's state have
    /// it. `time_ms` is not it: once a block is made, `time_ms` is the next
    /// block's slot, three seconds on.
    pub fn head_time_ms(&self) -> i64 {
        DynamicPropertiesStore::new(self.state.dyn_props.clone()).latest_block_header_timestamp().expect("the head's time")
    }
    /// [`Self::block`] with the gate already held by the caller.
    fn block_inside_gate(&mut self) -> Vec<Done> {
        self.dropped.clear();
        let asked = std::mem::take(&mut self.pending);
        // What the pool holds that has expired by the time of the head this
        // block is made on — the time the node's own application compares
        // with (tron-executor, java `validateCommon`) — leaves the pool, held
        // or not, and is in no block: no one included it before it expired.
        // Its age by the host's clock is not asked.
        let parent_time = DynamicPropertiesStore::new(self.state.dyn_props.clone())
            .latest_block_header_timestamp()
            .expect("the head's time");
        for id in self.mempool.pending_ids() {
            let expired = self.mempool.get(&id).is_some_and(|p| {
                p.tx.raw_data.as_ref().is_some_and(|raw| raw.expiration <= parent_time)
            });
            if expired {
                self.drop_pending(&id);
                self.held.remove(&id);
            }
        }
        let mut waiting: Vec<tron_mempool::PendingTx> = self
            .mempool
            .pending_ids()
            .iter()
            .filter(|id| !self.held.contains(*id))
            .filter_map(|id| self.mempool.get(id))
            .collect();
        waiting.sort_by_key(|p| (p.received_at_ms, p.tx_id));
        let mut candidates = asked.clone();
        candidates.extend(waiting.iter().map(|p| p.tx.clone()));
        assert!(self.solid >= self.said_solid, "solid {} went back from {}", self.solid, self.said_solid);
        let parent_number = self.number;
        let parent = self.head.as_ref().map_or([0u8; 32], |id| *id.as_bytes());
        // The node's own rules for a block it applies — every transaction's
        // signers recovered and checked, every call's Energy bounded by its
        // fee limit — but the producer's signature: no witness makes these
        // blocks (`require_signature` is the block's, not a transaction's).
        // Serial, as the trial and the node's producer apply.
        let config = ExecConfig {
            save_internal_tx: true,
            capture_state_deltas: true,
            require_signature: false,
            parallel_exec: false,
            ..ExecConfig::default()
        };
        let draft = tron_executor::BlockDraft {
            parent: tron_types::BlockId::from_raw(parent),
            number: parent_number + 1,
            timestamp_ms: self.time_ms,
            witness_address: self.maker.clone(),
            version: 0,
        };
        // java's byte cap counts the header: the running size starts at this
        // chain's own block without transactions, as the node's producer
        // starts at its own.
        let limits = tron_executor::SelectionLimits {
            max_transactions: usize::MAX,
            empty_block_size: block_of(parent, parent_number + 1, self.time_ms, &self.maker, Vec::new()).encoded_len(),
            deadline: None,
        };
        // The producer's gate is for what came in at the node's door; what a
        // test asks for directly is the test's own block content (made
        // without a reference, from the first block on), tried by the
        // executor's rules only.
        let block_index = self.state.block_index.clone();
        let asked_ids: std::collections::HashSet<[u8; 32]> =
            asked.iter().map(|tx| tron_types::tx_id(tx).expect("transaction id")).collect();
        let producer_gate = |tx: &Transaction| {
            if asked_ids.contains(&tron_types::tx_id(tx).expect("transaction id")) {
                tron_executor::Gate::Pass
            } else {
                tron_node::sr_runtime::producer_gate(tx, parent_number, block_index.as_ref())
            }
        };
        let selection =
            tron_executor::select_transactions(&self.state, &draft, &candidates, limits, &config, &producer_gate)
                .expect("the trial of the block");
        // Everything asked for directly is in the block, first and in its
        // order — before anything is applied. One let go or left (it did not
        // fit) is told, not lost.
        let in_order = selection.kept.len() >= asked.len()
            && selection.kept[..asked.len()].iter().copied().eq(0..asked.len());
        if !in_order {
            let dropped: Vec<_> = selection.dropped.iter().filter(|(index, _)| *index < asked.len()).collect();
            let left: Vec<_> = selection.left.iter().filter(|index| **index < asked.len()).collect();
            panic!("asked for, and no block would take it: dropped {dropped:?}, left (did not fit) {left:?}");
        }
        let transactions: Vec<Transaction> = selection.kept.iter().map(|&index| candidates[index].clone()).collect();
        self.number += 1;
        let block = block_of(parent, self.number, self.time_ms, &self.maker, transactions);
        // Kept, and in the index, before the application moves the head to
        // it, as the node does (tron-node sync.rs, sr_runtime.rs): whoever
        // reads the head meanwhile finds its block.
        let id = tron_types::block_id_from_block(&block).expect("block id");
        BlockStore::new(self.blocks.clone()).put(&id, &block).expect("block");
        BlockIndexStore::new(self.state.block_index.clone().expect("block index")).put(&id).expect("block index");
        let report =
            execute_block_with_undo_and_config(&self.state, &block, self.head.clone(), &self.undo, &config, None)
                .expect("block");
        // The block applied is the block tried: each transaction's outcome
        // and charges as the trial had them, empty block or not.
        let tried: Vec<_> = selection
            .results
            .iter()
            .map(|r| (r.tx_id, r.outcome.clone(), r.receipt.net_usage, r.receipt.net_fee, r.receipt.energy_usage_total))
            .collect();
        let applied: Vec<_> = report
            .tx_results
            .iter()
            .map(|r| (r.tx_id, r.outcome.clone(), r.receipt.net_usage, r.receipt.net_fee, r.receipt.energy_usage_total))
            .collect();
        assert_eq!(applied, tried, "block {}: applied otherwise than tried", self.number);
        // Applied: what the block took is out of the pool and not taken in
        // again; what it let go is out of the pool, unmarked.
        let pooled = |index: usize| index.checked_sub(asked.len()).map(|at| waiting[at].tx_id);
        for &index in &selection.kept {
            if let Some(id) = pooled(index) {
                self.mempool.remove(&id);
            }
        }
        for (index, why) in &selection.dropped {
            if let Some(id) = pooled(*index) {
                self.drop_pending(&id);
                self.dropped.push((id, format!("{why:?}")));
            }
        }
        // The block as the node gives it to an indexer, by the node's own
        // two steps: the transaction results, then the entry of its feed.
        let results = build_transaction_ret(&block, &id, &report);
        let solid = self.solid.min(self.number);
        self.said_solid = solid;
        let mut applied = build_apply(self.number, &block, Some(&results), solid);
        applied.trx_balance_changes = balances(report.state_deltas.as_deref().expect("the block's writes"));
        applied.trx_balances_complete = true;
        // The node's own hook does with the block what the node does with
        // every block it has applied.
        DynamicPropertiesStore::new(self.state.dyn_props.clone()).save_latest_solidified_block_num(solid);
        self.hook.on_block_applied(&block, &id, &report);
        // Kept while a reorg may still take the block off: above the final
        // block said, and that one, a reorg's lowest point.
        self.applied_at.insert(self.number, applied.clone());
        self.applied_at = self.applied_at.split_off(&solid);
        self.applied = Some(applied);
        self.head = Some(id);
        self.time_ms += 3000;
        // What each transaction cost is the node's own sum, the one the
        // feed gives too.
        report
            .tx_results
            .iter()
            .zip(&results.transactioninfo)
            .map(|(result, info)| done(result, info.fee))
            .collect()
    }
    /// A change of branch above the final block, as the node switches to
    /// another fork (tron-node sync.rs, the reorg by undo): every block above
    /// `to` — the last block kept, the final one at the lowest — undone by
    /// its undo record, newest first; their transactions put back into the
    /// pool as the node puts them back (`repush_reorged_txs`: the inclusion
    /// forgotten, the original bytes handed to the pool with its own checks,
    /// reference block among them); then `blocks` blocks of the new branch
    /// made on `to`, at least as many as were taken off, so that the new
    /// branch covers every height of the old (a node takes the longer one).
    /// The new blocks are later in time than the old: other ids at the same
    /// heights, even with the same content. The node's hook gives them to
    /// the feed (UNWIND to `to`, then each block), the archive and the
    /// receipts as any block applied again.
    ///
    /// The whole change — the undoing and the new blocks — holds the
    /// committed-read gate once: a read made under that gate
    /// (`committed_read_gate`) never sees the chain between the two branches.
    /// Nothing more is promised: an ordinary HTTP read or a transaction
    /// handed in meanwhile does not wait for the gate and may see, or be
    /// checked against, the chain between them.
    ///
    /// What `plan` says of a transaction of the old branch: put back
    /// ([`Fate::Back`], what the node does), put back and left out of the
    /// new blocks until released ([`Fate::Hold`]), or never put back and gone
    /// as if never sent ([`Fate::Forget`]). Each one named must be one of the
    /// old branch. What the pool held before is not touched by the reorg
    /// itself; the new blocks then take from it as any block does (the
    /// producer's choice under its own gate), and drop from it what expired
    /// or refers to a block of the old branch, as any block does — those are
    /// in [`Reorg::dropped`].
    ///
    /// Refused before anything changes: `to` below the final block set or
    /// said, or not below the head; the node's final block above `to`; a
    /// block to undo without its undo record; transactions asked for
    /// directly and not yet in a block; fewer new blocks than old.
    pub fn reorg(&mut self, to: i64, blocks: usize, plan: &[([u8; 32], Fate)]) -> Reorg {
        let properties = DynamicPropertiesStore::new(self.state.dyn_props.clone());
        let final_now = properties.latest_solidified_block_num().unwrap_or(0);
        assert!(
            to >= self.solid && to >= self.said_solid && to >= final_now && to < self.number,
            "reorg to {to}: final block set {}, said {}, the node's {final_now}, head {}",
            self.solid,
            self.said_solid,
            self.number
        );
        let taken = (self.number - to) as usize;
        assert!(blocks >= taken, "reorg to {to}: {blocks} new blocks for {taken} taken off");
        assert!(self.pending.is_empty(), "reorg to {to}: transactions asked for and not yet in a block");
        let index = BlockIndexStore::new(self.state.block_index.clone().expect("block index"));
        let store = BlockStore::new(self.blocks.clone());
        // The old branch, newest first, each block with its undo record.
        let mut old = Vec::with_capacity(taken);
        for number in ((to + 1)..=self.number).rev() {
            let id = index.get(number).expect("the block's id");
            let block = store.get(&id).expect("the block");
            assert!(
                self.undo.get(number).expect("the undo record").is_some(),
                "reorg to {to}: block {number} has no undo record"
            );
            old.push((number, *id.as_bytes(), block));
        }
        let ids: Vec<[u8; 32]> = old
            .iter()
            .flat_map(|(_, _, block)| block.transactions.iter().map(|tx| tron_types::tx_id(tx).expect("transaction id")))
            .collect();
        for (id, _) in plan {
            assert!(ids.contains(id), "reorg to {to}: {} is in no block taken off", hex::encode(id));
        }
        let fate = |id: &[u8; 32]| plan.iter().find(|(named, _)| named == id).map_or(Fate::Back, |(_, fate)| *fate);
        let kept = index.get(to).expect("the block kept");

        let gate = self.gate.clone();
        let _changing = gate.lock().unwrap_or_else(|e| e.into_inner());
        for (number, _, _) in &old {
            tron_executor::rollback_block(&self.state, *number, &self.undo).expect("the block undone");
        }
        // The state is the kept block's: its number, its id, its time; the
        // final block (written apart from the block's own writes) not above it.
        assert_eq!(properties.latest_block_header_number(), Some(to));
        assert_eq!(properties.latest_block_header_hash().expect("the head's id"), Some(*kept.as_bytes()));
        assert!(properties.latest_solidified_block_num().unwrap_or(0) <= to);
        self.number = to;
        self.head = Some(kept);
        self.applied_at.split_off(&(to + 1));
        self.applied = self.applied_at.get(&to).cloned();

        let mut report = Reorg {
            taken: old.iter().map(|(number, id, block)| {
                let txids = block.transactions.iter().map(|tx| tron_types::tx_id(tx).expect("transaction id")).collect();
                (*number, *id, txids)
            }).collect(),
            ..Reorg::default()
        };
        for (_, _, block) in &old {
            for tx in &block.transactions {
                let id = tron_types::tx_id(tx).expect("transaction id");
                self.mempool.forget_included(&id);
                match fate(&id) {
                    Fate::Forget => {
                        self.held.remove(&id);
                        report.forgotten.push(id);
                        continue;
                    }
                    Fate::Hold => {
                        self.held.insert(id);
                    }
                    Fate::Back => {}
                }
                match self.mempool.submit_local(&tx.encode_to_vec()) {
                    Ok(_) | Err(tron_mempool::MempoolError::Duplicate) => report.back.push(id),
                    Err(refused) => {
                        self.held.remove(&id);
                        report.refused.push((id, refused.to_string()));
                    }
                }
            }
        }
        // The pool took them back while the index still named the old blocks,
        // as the node's pool does. The node's producer then runs on the new
        // branch, whose blocks have taken those heights: here the new blocks
        // are made one by one, so the old ids leave the index first, and a
        // transaction whose reference block was one of them fails the
        // producer's check of it (TAPOS) and is let go, with the reason.
        for (number, _, _) in &old {
            index.delete(*number).expect("the old block's height freed");
        }
        for _ in 0..blocks {
            let done = self.block_inside_gate();
            report.dropped.extend(self.dropped.iter().cloned());
            report.blocks.push(done);
        }
        report
    }
    /// The node's two doors, opened on free ports of this machine: the feed
    /// of blocks and the wallet's HTTP calls. They close when what is
    /// returned is let go.
    pub async fn serve(&self) -> Served {
        use tron_grpc::firehose::FirehoseService;
        use tron_grpc::firehose_proto::firehose_server::FirehoseServer;
        let state = &self.state;
        // A read of the latest state that must see one applied state waits
        // for the block being applied, as on the node.
        let gate = self.gate.clone();
        let committed: tron_rpc::state::CommittedReadGate = Arc::new(
            move |read: &mut dyn FnMut() -> Result<serde_json::Value, tron_rpc::methods::RpcError>| {
                let _applied = gate.lock().unwrap_or_else(|e| e.into_inner());
                read()
            },
        );
        // The stores as the node gives them to its wallet (storage.rs,
        // to_rpc_state), those this chain keeps.
        let rpc = tron_rpc::state::RpcState::new(
            state.accounts.clone(),
            self.blocks.clone(),
            state.block_index.clone().expect("block index"),
            self.transactions.clone(),
            state.dyn_props.clone(),
            1,
        )
        .with_transaction_ret(self.results.clone())
        .with_evm_stores(state.code.clone().expect("code"), state.storage_row.clone().expect("storage"))
        .with_governance_stores(
            state.witnesses.clone(),
            state.delegation.clone(),
            state.delegated_resources.clone(),
            state.proposals.clone(),
            state.asset_v2.clone(),
            state.exchange_v2.clone(),
        )
        .with_account_id_index(state.id_index.clone())
        .with_contract_stores(state.contracts.clone(), state.abi.clone())
        .with_delegated_resource_account_index(state.delegated_resource_account_index.clone().expect("index"))
        .with_eth_call_backends(tron_rpc::EthCallBackends {
            accounts: state.accounts.clone(),
            code: state.code.clone().expect("code"),
            storage: state.storage_row.clone().expect("storage"),
            witnesses: state.witnesses.clone(),
            votes: state.votes.clone(),
            contract_state: state.contract_state.clone().expect("contract state"),
            dyn_props: state.dyn_props.clone(),
            delegated_resources: state.delegated_resources.clone(),
            delegation: state.delegation.clone(),
            contracts: state.contracts.clone(),
            block_index: state.block_index.clone(),
        })
        .with_mempool(self.mempool.clone())
        .with_committed_read_gate(committed)
        .with_support_constant(true)
        .with_archive(tron_rpc::ArchiveApiState::new(self.archive.reader(), stores(state)));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let http = listener.local_addr().expect("address");
        let stats = Arc::new(HttpStats::default());
        // Each call counted where it is answered — alone or inside a bulk —
        // and each exchange where it comes in, after the delay if one is set.
        let router = tron_rpc::http_rest::router(rpc);
        let bare = tron_rpc::http_rest::with_bulk(router.clone());
        let calls = router.layer(axum::middleware::from_fn_with_state(stats.clone(), count_call));
        let app = tron_rpc::http_rest::with_bulk(calls).layer(axum::middleware::from_fn_with_state(stats.clone(), exchange));
        let wallet = tokio::spawn(async move {
            // With `/wallet/bulk`, as the node serves its wallet.
            let _ = axum::serve(listener, app).await;
        });
        // The same wallet at another door, counted nowhere.
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let checks = listener.local_addr().expect("address");
        let checking = tokio::spawn(async move {
            let _ = axum::serve(listener, bare).await;
        });
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.expect("a port");
        let grpc = listener.local_addr().expect("address");
        let feed = FirehoseServer::new(FirehoseService::new(self.firehose.tail_handle()));
        let blocks = tokio::spawn(async move {
            let _ = tonic::transport::Server::builder()
                .add_service(feed)
                .serve_with_incoming(tokio_stream::wrappers::TcpListenerStream::new(listener))
                .await;
        });
        Served { grpc, http, checks, stats, tasks: vec![wallet, checking, blocks] }
    }
    /// The last block, as the node gives it to an indexer.
    pub fn applied(&self) -> &BlockApplied {
        self.applied.as_ref().expect("a block was made")
    }
    pub fn number(&self) -> i64 {
        self.number
    }
    /// The id of the head block.
    pub fn head(&self) -> [u8; 32] {
        *self.head.as_ref().expect("a head").as_bytes()
    }
    /// Every row of every store of the state, by the store's name and in
    /// the order of the keys: the state whole, to compare two of its moments.
    pub fn state_rows(&self) -> Vec<(&'static str, Vec<(Vec<u8>, Vec<u8>)>)> {
        stores(&self.state)
            .into_iter()
            .map(|(id, store)| {
                let mut rows = store.scan_all().expect("the store's rows");
                rows.sort();
                (id.db_name(), rows)
            })
            .collect()
    }
    /// The id of the block at `number` on the chain as it is now.
    pub fn id_at(&self, number: i64) -> [u8; 32] {
        let index = BlockIndexStore::new(self.state.block_index.clone().expect("block index"));
        *index.get(number).expect("a block at that number").as_bytes()
    }
    /// The id of block 0, which names the network.
    pub fn genesis(&self) -> [u8; 32] {
        self.genesis
    }
    pub fn balance(&self, address: &[u8; 21]) -> i64 {
        AccountStore::new(self.state.accounts.clone())
            .get(&Address::from_raw(*address))
            .ok()
            .flatten()
            .map_or(0, |account| account.balance)
    }
}
/// Where the node's doors are.
pub struct Served {
    /// The feed of blocks, gRPC.
    pub grpc: std::net::SocketAddr,
    /// The wallet's calls, HTTP.
    pub http: std::net::SocketAddr,
    /// The same calls for a test's own questions: neither counted, nor
    /// delayed, nor lost.
    pub checks: std::net::SocketAddr,
    /// What the wallet's door was asked, and the delay it answers after.
    pub stats: Arc<HttpStats>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}
/// The wallet door's counts and its delay (a test's negative control: a
/// node far away). Off unless set.
#[derive(Default)]
pub struct HttpStats {
    /// Each HTTP exchange waits this long before it is answered — once an
    /// exchange, a bulk of many calls once.
    pub delay_ms: std::sync::atomic::AtomicU64,
    /// Exchanges by path (a bulk as `/wallet/bulk`).
    exchanges: std::sync::Mutex<BTreeMap<String, u64>>,
    /// Calls by path and the account they name (`address`,
    /// `owner_address`, `fromAddress` — the lender of
    /// getdelegatedresourcev2 — or none), alone or inside a bulk.
    calls: std::sync::Mutex<BTreeMap<(String, Option<String>), u64>>,
    /// So many next `/wallet/broadcasttransaction` calls are taken by the
    /// node and their answer lost: the sender reads a broken exchange (502,
    /// no JSON) and cannot tell whether the node has its transaction.
    pub lose_broadcast_answers: std::sync::atomic::AtomicU64,
    /// So many next ones are lost before the node takes them, answered the
    /// same way: the node never has the transaction.
    pub lose_broadcast_requests: std::sync::atomic::AtomicU64,
    /// Set, each `/wallet/broadcasttransaction` call waits until this is 0
    /// again: 1, before the node takes it; 2, after. How many came to wait.
    pub hold_broadcasts: std::sync::atomic::AtomicU64,
    pub held_broadcasts: std::sync::atomic::AtomicU64,
    /// Set, each `/wallet/broadcasttransaction` call is counted by its
    /// transaction (the hash of its bytes) before anything is done with it.
    pub trace_broadcasts: std::sync::atomic::AtomicBool,
    broadcasts: std::sync::Mutex<BTreeMap<String, u64>>,
}
/// One of `counter` used, if any was left.
fn take_one(counter: &std::sync::atomic::AtomicU64) -> bool {
    counter.fetch_update(std::sync::atomic::Ordering::SeqCst, std::sync::atomic::Ordering::SeqCst, |n| n.checked_sub(1)).is_ok()
}
/// What a sender reads of an exchange broken on the way back.
fn broken() -> axum::response::Response {
    (axum::http::StatusCode::BAD_GATEWAY, "connection lost").into_response()
}
impl HttpStats {
    /// The counts so far, and then none: exchanges by path, calls by path
    /// and account.
    pub fn take(&self) -> (BTreeMap<String, u64>, BTreeMap<(String, Option<String>), u64>) {
        (std::mem::take(&mut *self.exchanges.lock().unwrap()), std::mem::take(&mut *self.calls.lock().unwrap()))
    }
    /// The calls so far by path, left as they are.
    pub fn calls_by_path(&self) -> BTreeMap<String, u64> {
        let mut by = BTreeMap::new();
        for ((path, _), n) in self.calls.lock().unwrap().iter() {
            *by.entry(path.clone()).or_default() += n;
        }
        by
    }
    /// The exchanges so far by path — a bulk of many calls is one — left as
    /// they are.
    pub fn exchanges_by_path(&self) -> BTreeMap<String, u64> {
        self.exchanges.lock().unwrap().clone()
    }
    /// How often each transaction was handed in since `trace_broadcasts` was
    /// set, by its id.
    pub fn broadcasts_by_txid(&self) -> BTreeMap<String, u64> {
        self.broadcasts.lock().unwrap().clone()
    }
}
/// The largest body a counted call is read with (bulk's own bound is
/// below it).
const COUNTED_BODY: usize = 16 * 1024 * 1024;
async fn exchange(
    axum::extract::State(stats): axum::extract::State<Arc<HttpStats>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let delay = stats.delay_ms.load(std::sync::atomic::Ordering::Relaxed);
    if delay > 0 {
        tokio::time::sleep(std::time::Duration::from_millis(delay)).await;
    }
    *stats.exchanges.lock().unwrap().entry(request.uri().path().to_owned()).or_default() += 1;
    next.run(request).await
}
async fn count_call(
    axum::extract::State(stats): axum::extract::State<Arc<HttpStats>>,
    request: axum::extract::Request,
    next: axum::middleware::Next,
) -> axum::response::Response {
    let (parts, body) = request.into_parts();
    let Ok(bytes) = axum::body::to_bytes(body, COUNTED_BODY).await else {
        return (axum::http::StatusCode::PAYLOAD_TOO_LARGE, "too large").into_response();
    };
    let account = serde_json::from_slice::<serde_json::Value>(&bytes).ok().and_then(|v| {
        ["address", "owner_address", "fromAddress"].iter().find_map(|k| v.get(*k).and_then(|a| a.as_str()).map(|a| a.to_ascii_lowercase()))
    });
    let path = parts.uri.path().to_owned();
    *stats.calls.lock().unwrap().entry((path.clone(), account)).or_default() += 1;
    if path == "/wallet/broadcasttransaction" {
        if stats.trace_broadcasts.load(std::sync::atomic::Ordering::SeqCst) {
            // Its bytes name it, not what the caller calls it; one without
            // them is counted under no id, never passed over.
            let raw = serde_json::from_slice::<serde_json::Value>(&bytes).ok().and_then(|v| hex::decode(v["raw_data_hex"].as_str()?).ok());
            let id = raw.map_or_else(|| "no bytes".into(), |raw| hex::encode(tron_crypto::hash::sha256(&raw)));
            *stats.broadcasts.lock().unwrap().entry(id).or_default() += 1;
        }
        let released = async || {
            stats.held_broadcasts.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            while stats.hold_broadcasts.load(std::sync::atomic::Ordering::SeqCst) != 0 {
                tokio::time::sleep(std::time::Duration::from_millis(5)).await;
            }
        };
        match stats.hold_broadcasts.load(std::sync::atomic::Ordering::SeqCst) {
            0 => {}
            1 => released().await,
            _ => {
                let taken = next.run(axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes))).await;
                released().await;
                return taken;
            }
        }
        if take_one(&stats.lose_broadcast_requests) {
            return broken();
        }
        if take_one(&stats.lose_broadcast_answers) {
            let _taken = next.run(axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes))).await;
            return broken();
        }
    }
    next.run(axum::extract::Request::from_parts(parts, axum::body::Body::from(bytes))).await
}
impl Drop for Served {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}
/// A block of this chain, as the trial lays it out (`BlockDraft`): of the
/// witness `maker` (empty: none), version 0, and the all-zero trie root of a block without
/// transactions, as java's. Its length without transactions is where the
/// byte cap starts.
fn block_of(parent: [u8; 32], number: i64, timestamp: i64, maker: &[u8], transactions: Vec<Transaction>) -> Block {
    Block {
        block_header: Some(BlockHeader {
            raw_data: Some(tron_proto::block_header::Raw {
                number,
                parent_hash: parent.to_vec(),
                timestamp,
                witness_address: maker.to_vec(),
                tx_trie_root: tron_types::calc_tx_trie_root(&transactions)
                    .map(|hash| hash.to_vec())
                    .unwrap_or_else(|| vec![0u8; 32]),
                ..Default::default()
            }),
            ..Default::default()
        }),
        transactions,
    }
}

fn done(result: &TxResult, fee: i64) -> Done {
    Done {
        txid: result.tx_id,
        success: result.outcome == TxOutcome::Success,
        outcome: format!("{:?}", result.outcome),
        logs: result
            .vm_logs
            .iter()
            .map(|log| {
                let mut address = [0x41u8; 21];
                address[1..].copy_from_slice(&log.address);
                Log { address, topics: log.topics.clone(), data: log.data.clone() }
            })
            .collect(),
        returned: result.vm_return_data.clone(),
        energy: result.receipt.energy_usage_total,
        fee,
    }
}

/// The time of this host, in milliseconds.
fn wall_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).expect("clock").as_millis() as i64
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicI64, Ordering};

    /// Whoever sees a head finds its block and its index row, as at the real
    /// node: a read of `getnowblock` between the two was answered `{}`. A reader without any
    /// pause looks up every head it sees while blocks are made, until it has
    /// seen 500 of them.
    #[test]
    fn a_head_seen_has_its_block_and_its_index_row() {
        const HEADS: i64 = 500;
        // Of both threads: a head that stops moving fails, not hangs.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(60);
        let alice = Key::of(1);
        let mut chain = Chain::new(1_800_000_000_000, &[&alice], 1_000_000_000_000);
        chain.block();
        let seen = Arc::new(AtomicI64::new(0));
        let reader = {
            let properties = DynamicPropertiesStore::new(chain.state.dyn_props.clone());
            let blocks = BlockStore::new(chain.blocks.clone());
            let index = BlockIndexStore::new(chain.state.block_index.clone().expect("block index"));
            let seen = seen.clone();
            std::thread::spawn(move || {
                let mut last = [0u8; 32];
                while seen.load(Ordering::Relaxed) < HEADS {
                    let raw = properties.latest_block_header_hash().expect("the head's id").expect("a head");
                    if raw == last {
                        let seen = seen.load(Ordering::Relaxed);
                        assert!(std::time::Instant::now() < deadline, "{seen} of {HEADS} heads seen, the last {}", hex::encode(last));
                        continue;
                    }
                    last = raw;
                    let id = BlockId::from_raw(raw);
                    let number = i64::from_be_bytes(raw[..8].try_into().expect("eight bytes"));
                    assert!(blocks.get(&id).is_ok(), "head {number} seen, its block not kept yet");
                    assert_eq!(index.get(number).ok(), Some(id), "head {number} seen, not in the index yet");
                    seen.fetch_add(1, Ordering::Relaxed);
                }
            })
        };
        while !reader.is_finished() {
            let seen = seen.load(Ordering::Relaxed);
            assert!(std::time::Instant::now() < deadline, "{seen} of {HEADS} heads seen, the chain at {}", chain.number());
            chain.block();
        }
        if let Err(why) = reader.join() {
            std::panic::resume_unwind(why);
        }
        assert_eq!(seen.load(Ordering::Relaxed), HEADS);
    }
}
