//! `gettransactionbyid` of a transaction known by a block reference
//! (txid → height): the canonical block at that height is read once; the
//! transaction is found in it by the id of its original wire bytes; a block
//! read that does not hold it — its block replaced, the reference outliving
//! it — is answered as an unknown id; a block whose body is gone (pruned)
//! still gives `block_ref_only`; a store that fails to read or decode is an
//! error, never an absence. The confirmed (solidity) path the same.

use std::sync::Arc;

use axum::body::Body;
use axum::http::{Method, Request};
use http_body_util::BodyExt;
use prost::Message as _;
use serde_json::{json, Value};
use tower::ServiceExt;
use tron_chainbase::{
    BlockIndexStore, BlockStore, DynamicPropertiesStore, KvBackend, KvError, MemBackend, TransactionStore,
};
use tron_proto::{transaction::Raw, Block, BlockHeader, Transaction};
use tron_rpc::{http_rest::router, methods, RpcState};

fn mem() -> Arc<dyn KvBackend> {
    Arc::new(MemBackend::new())
}
/// A backend whose every read fails.
struct Failing;
impl KvBackend for Failing {
    fn get(&self, _key: &[u8]) -> Result<Option<Vec<u8>>, KvError> {
        Err(KvError::Backend("disk read failed".into()))
    }
    fn put(&self, _key: &[u8], _value: &[u8]) -> Result<(), KvError> {
        Ok(())
    }
    fn delete(&self, _key: &[u8]) -> Result<(), KvError> {
        Ok(())
    }
}
/// A transaction told apart by `n`.
fn tx(n: i64) -> Transaction {
    Transaction {
        raw_data: Some(Raw { timestamp: 1_800_000_000_000 + n, expiration: 1_800_000_060_000, ..Default::default() }),
        signature: vec![vec![n as u8; 65]],
        ..Default::default()
    }
}
fn id(tx: &Transaction) -> [u8; 32] {
    tron_types::tx_id(tx).unwrap()
}
fn block(number: i64, salt: i64, transactions: Vec<Transaction>) -> Block {
    Block {
        block_header: Some(BlockHeader {
            raw_data: Some(tron_proto::block_header::Raw { number, timestamp: 1_800_000_000_000 + salt, ..Default::default() }),
            ..Default::default()
        }),
        transactions,
    }
}
struct Chain {
    blocks: Arc<dyn KvBackend>,
    index: Arc<dyn KvBackend>,
    transactions: Arc<dyn KvBackend>,
    dyn_props: Arc<dyn KvBackend>,
}
impl Chain {
    fn new() -> Self {
        Self { blocks: mem(), index: mem(), transactions: mem(), dyn_props: mem() }
    }
    /// The block canonical at its height, and the head there.
    fn canonical(&self, block: &Block) -> tron_types::BlockId {
        let id = tron_types::block_id_from_block(block).unwrap();
        BlockStore::new(self.blocks.clone()).put(&id, block).unwrap();
        BlockIndexStore::new(self.index.clone()).put(&id).unwrap();
        let properties = DynamicPropertiesStore::new(self.dyn_props.clone());
        let number = id.num() as i64;
        if properties.latest_block_header_number().unwrap_or(0) < number {
            properties.save_latest_block_header_number(number);
        }
        id
    }
    fn refer(&self, tx: &Transaction, height: i64) {
        TransactionStore::new(self.transactions.clone()).put_block_ref(&id(tx), height).unwrap();
    }
    fn state(&self) -> RpcState {
        RpcState::new(mem(), self.blocks.clone(), self.index.clone(), self.transactions.clone(), self.dyn_props.clone(), 1)
    }
}
/// An id as the method writes it (the HTTP layer writes it without `0x`).
fn hx(id: impl AsRef<[u8]>) -> String {
    format!("0x{}", hex::encode(id))
}
fn by_id(s: &RpcState, id: &[u8; 32]) -> Result<Value, tron_rpc::methods::RpcError> {
    methods::get_transaction_by_id(&json!([format!("0x{}", hex::encode(id))]), s)
}
async fn http(s: RpcState, path: &str, id: &[u8; 32]) -> Value {
    let response = router(s)
        .oneshot(
            Request::builder()
                .method(Method::POST)
                .uri(path)
                .header("content-type", "application/json")
                .body(Body::from(json!({"value":hex::encode(id)}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let bytes = response.into_body().collect().await.unwrap().to_bytes();
    serde_json::from_slice(&bytes).expect("JSON")
}

/// Found in its block; its block replaced at that height by another that
/// does not hold it: as an unknown id, through the method and through HTTP;
/// included again at another height: found there. Another transaction of
/// the replacing block is found in it.
#[tokio::test]
async fn a_reference_whose_block_was_replaced_is_an_unknown_id() {
    let chain = Chain::new();
    let (ours, theirs) = (tx(1), tx(2));
    chain.canonical(&block(5, 0, vec![ours.clone()]));
    chain.refer(&ours, 5);
    let s = chain.state();
    let found = by_id(&s, &id(&ours)).unwrap();
    assert_eq!((&found["txID"], found.get("status")), (&json!(hx(id(&ours))), None), "{found}");

    // Block 5 replaced; the reference stays.
    chain.canonical(&block(5, 1, vec![theirs.clone()]));
    chain.refer(&theirs, 5);
    let unknown = [9u8; 32];
    assert_eq!(by_id(&s, &unknown).unwrap(), Value::Null);
    assert_eq!(by_id(&s, &id(&ours)).unwrap(), Value::Null, "as an unknown id");
    assert_eq!(by_id(&s, &id(&theirs)).unwrap()["txID"], json!(hx(id(&theirs))));
    let gone = http(chain.state(), "/wallet/gettransactionbyid", &id(&ours)).await;
    assert_eq!(gone, http(chain.state(), "/wallet/gettransactionbyid", &unknown).await, "the same answer as an unknown id");

    // Included again, at 7.
    chain.canonical(&block(7, 0, vec![ours.clone()]));
    chain.refer(&ours, 7);
    assert_eq!(by_id(&s, &id(&ours)).unwrap()["txID"], json!(hx(id(&ours))));
}

/// A reference above the head (a branch replaced by a shorter one): no
/// canonical block there, as an unknown id. A reference at or below the
/// head whose block body or index entry is gone (pruned): `block_ref_only`.
#[test]
fn a_pruned_block_is_still_block_ref_only_and_one_above_the_head_unknown() {
    let chain = Chain::new();
    let (above, pruned, unindexed) = (tx(1), tx(2), tx(3));
    let five = chain.canonical(&block(5, 0, vec![pruned.clone()]));
    chain.refer(&above, 6);
    chain.refer(&pruned, 5);
    chain.refer(&unindexed, 4);
    let s = chain.state();
    assert_eq!(by_id(&s, &id(&above)).unwrap(), Value::Null);
    BlockStore::new(chain.blocks.clone()).delete(&five).unwrap();
    for (tx, height) in [(&pruned, 5), (&unindexed, 4)] {
        assert_eq!(
            by_id(&s, &id(tx)).unwrap(),
            json!({"txID":hx(&id(tx)),"status":"block_ref_only","block_num":height})
        );
    }
}

/// A block that cannot be read, or not decoded, or an index that cannot be
/// read: an error of the source, never an absence.
#[test]
fn a_store_that_fails_is_an_error_not_an_absence() {
    let ours = tx(1);
    let chain = Chain::new();
    let five = chain.canonical(&block(5, 0, vec![ours.clone()]));
    chain.refer(&ours, 5);
    let failing: Arc<dyn KvBackend> = Arc::new(Failing);
    let blocks_fail = RpcState::new(mem(), failing.clone(), chain.index.clone(), chain.transactions.clone(), chain.dyn_props.clone(), 1);
    assert!(by_id(&blocks_fail, &id(&ours)).is_err());
    let index_fails = RpcState::new(mem(), chain.blocks.clone(), failing, chain.transactions.clone(), chain.dyn_props.clone(), 1);
    assert!(by_id(&index_fails, &id(&ours)).is_err());
    BlockStore::new(chain.blocks.clone()).put_raw(&five, &[0xff, 0xff, 0xff]).unwrap();
    assert!(by_id(&chain.state(), &id(&ours)).is_err(), "undecodable block");
}

/// Above the applied head nothing is included, whatever is stored there:
/// an index entry and a body at 5 with the head at 4 (an entry written
/// before its block was executed), or the entry without its body. At the
/// head itself a missing body is still pruned.
#[test]
fn above_the_head_nothing_is_included_whatever_is_stored_there() {
    let (ours, other) = (tx(1), tx(2));
    let chain = Chain::new();
    let five = chain.canonical(&block(5, 0, vec![ours.clone()]));
    chain.refer(&ours, 5);
    let properties = DynamicPropertiesStore::new(chain.dyn_props.clone());
    properties.save_latest_block_header_number(4);
    let s = chain.state();
    assert_eq!(by_id(&s, &id(&ours)).unwrap(), Value::Null, "index and body above the head");
    BlockStore::new(chain.blocks.clone()).delete(&five).unwrap();
    assert_eq!(by_id(&s, &id(&ours)).unwrap(), Value::Null, "index without body above the head");
    properties.save_latest_block_header_number(5);
    assert_eq!(by_id(&s, &id(&ours)).unwrap()["status"], json!("block_ref_only"), "at the head: pruned");
    chain.refer(&other, 5);
    assert_eq!(by_id(&s, &id(&other)).unwrap()["status"], json!("block_ref_only"));
}

/// The head or the final block that cannot be read, or is not stored at
/// all, is an error of the source: neither is taken for height 0, and
/// nothing panics.
#[test]
fn a_head_that_cannot_be_read_or_is_not_stored_is_an_error() {
    let ours = tx(1);
    let mut chain = Chain::new();
    chain.refer(&ours, 5);
    assert!(by_id(&chain.state(), &id(&ours)).is_err(), "no head stored");
    chain.dyn_props = Arc::new(Failing);
    assert!(by_id(&chain.state(), &id(&ours)).is_err(), "the head unreadable");
    let solid = |s: &RpcState| methods::get_transaction_by_id_solidity(&json!([hx(id(&ours))]), s);
    assert!(solid(&chain.state()).is_err(), "the final block unreadable");
    chain.dyn_props = mem();
    DynamicPropertiesStore::new(chain.dyn_props.clone()).save_latest_block_header_number(5);
    assert!(solid(&chain.state()).is_err(), "no final block stored");
}

/// A transaction whose raw_data carries a field this node does not know:
/// its id is the hash of its original bytes, which a re-encode drops; it is
/// found by that id in the block's stored wire bytes.
#[test]
fn a_transaction_is_found_by_the_id_of_its_original_bytes() {
    let mut raw = tx(1).raw_data.unwrap().encode_to_vec();
    // Field 99, varint 1: unknown to the node's proto.
    raw.extend_from_slice(&[0x98, 0x06, 0x01]);
    let wire_id = tron_crypto::hash::sha256(&raw);
    let mut tx_bytes = Vec::new();
    prost::encoding::bytes::encode(1, &raw, &mut tx_bytes);
    prost::encoding::bytes::encode(2, &vec![7u8; 65], &mut tx_bytes);
    let header = block(5, 0, Vec::new()).block_header.unwrap();
    let mut block_bytes = Vec::new();
    prost::encoding::bytes::encode(1, &tx_bytes, &mut block_bytes);
    prost::encoding::message::encode(2, &header, &mut block_bytes);
    let decoded = Block::decode(block_bytes.as_slice()).unwrap();
    assert_ne!(id(&decoded.transactions[0]), wire_id, "a re-encode loses the field");
    let chain = Chain::new();
    let block_id = tron_types::block_id_from_block(&decoded).unwrap();
    BlockStore::new(chain.blocks.clone()).put_raw(&block_id, &block_bytes).unwrap();
    BlockIndexStore::new(chain.index.clone()).put(&block_id).unwrap();
    DynamicPropertiesStore::new(chain.dyn_props.clone()).save_latest_block_header_number(5);
    TransactionStore::new(chain.transactions.clone()).put_block_ref(&wire_id, 5).unwrap();
    let found = by_id(&chain.state(), &wire_id).unwrap();
    assert_eq!(found["txID"], json!(hx(wire_id)), "{found}");
    assert!(found.get("status").is_none(), "{found}");
}

/// The confirmed path after the replacing block is final: the replaced
/// transaction is unknown there too, the replacing one found.
#[tokio::test]
async fn the_confirmed_path_after_the_replacement_is_final() {
    let chain = Chain::new();
    let (ours, theirs) = (tx(1), tx(2));
    chain.canonical(&block(5, 0, vec![ours.clone()]));
    chain.refer(&ours, 5);
    chain.canonical(&block(5, 1, vec![theirs.clone()]));
    chain.refer(&theirs, 5);
    DynamicPropertiesStore::new(chain.dyn_props.clone()).save_latest_solidified_block_num(5);
    let s = chain.state();
    let solid = |id: [u8; 32]| methods::get_transaction_by_id_solidity(&json!([format!("0x{}", hex::encode(id))]), &s).unwrap();
    assert_eq!(solid(id(&ours)), Value::Null);
    assert_eq!(solid(id(&theirs))["txID"], json!(hx(id(&theirs))));
    let gone = http(chain.state(), "/walletsolidity/gettransactionbyid", &id(&ours)).await;
    assert_eq!(gone, http(chain.state(), "/walletsolidity/gettransactionbyid", &[9u8; 32]).await);
}
