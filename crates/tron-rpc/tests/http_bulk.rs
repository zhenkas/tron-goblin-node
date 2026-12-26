//! `POST /wallet/bulk` (several wallet reads in one request) and the range
//! read `/wallet/getblockbylimitnext`, over real TCP.

use std::sync::Arc;

use hex_literal::hex;
use serde_json::{json, Value};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tron_chainbase::{
    AccountStore, BlockIndexStore, BlockStore, DynamicPropertiesStore, KvBackend, MemBackend,
};
use tron_crypto::address::Address;
use tron_proto::block_header::Raw as BlockHeaderRaw;
use tron_proto::{Account, AccountType, Block, BlockHeader};
use tron_rpc::{RpcState, MAINNET_CHAIN_ID};
use tron_types::block_id_from_block;

const ALICE: [u8; 21] = hex!("412e988a386a799f506693793c6a5af6b54dfaabfb");
const HEAD: i64 = 5;

fn mem() -> Arc<dyn KvBackend> {
    Arc::new(MemBackend::new())
}

/// A node holding blocks 1..=HEAD and Alice's account, serving the wallet
/// API with bulk reads.
async fn node() -> std::net::SocketAddr {
    let (accounts, blocks, index, transactions, props) = (mem(), mem(), mem(), mem(), mem());
    AccountStore::new(accounts.clone())
        .put(
            &Address::from_raw(ALICE),
            &Account {
                address: ALICE.to_vec(),
                balance: 7_000_000,
                r#type: AccountType::Normal as i32,
                ..Default::default()
            },
        )
        .unwrap();
    let mut parent = vec![0u8; 32];
    for number in 1..=HEAD {
        let block = Block {
            block_header: Some(BlockHeader {
                raw_data: Some(BlockHeaderRaw {
                    number,
                    parent_hash: parent.clone(),
                    timestamp: 1_700_000_000_000 + number * 3000,
                    witness_address: ALICE.to_vec(),
                    tx_trie_root: tron_types::calc_tx_trie_root(&[])
                        .map(|h| h.to_vec())
                        .unwrap_or_default(),
                    ..Default::default()
                }),
                witness_signature: vec![number as u8; 65],
                pq_auth_sig: None,
            }),
            transactions: Vec::new(),
        };
        let id = block_id_from_block(&block).unwrap();
        BlockStore::new(blocks.clone()).put(&id, &block).unwrap();
        BlockIndexStore::new(index.clone()).put(&id).unwrap();
        parent = id.as_bytes().to_vec();
        let dp = DynamicPropertiesStore::new(props.clone());
        dp.save_latest_block_header_number(number);
        dp.save_latest_block_header_hash(id.as_bytes());
        dp.save_latest_solidified_block_num(number);
    }
    let state = RpcState::new(accounts, blocks, index, transactions, props, MAINNET_CHAIN_ID);
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = tron_rpc::http_rest::with_bulk(tron_rpc::http_rest::router(state));
    tokio::spawn(async move {
        axum::serve(listener, app.into_make_service()).await.unwrap();
    });
    tokio::task::yield_now().await;
    addr
}

/// POST `body` to `path`: the HTTP status and the JSON answer (Null if none).
async fn post(addr: std::net::SocketAddr, path: &str, body: &str) -> (u16, Value) {
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = tokio::net::TcpStream::connect(addr).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut response = Vec::new();
    stream.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response).to_string();
    let status = response.split(' ').nth(1).unwrap().parse().unwrap();
    let (head, body) = response.split_once("\r\n\r\n").unwrap();
    let body = if head.to_ascii_lowercase().contains("transfer-encoding: chunked") {
        dechunk(body)
    } else {
        body.to_string()
    };
    (status, serde_json::from_str(&body).unwrap_or(Value::Null))
}

fn dechunk(mut body: &str) -> String {
    let mut out = String::new();
    while let Some((size, rest)) = body.split_once("\r\n") {
        let size = usize::from_str_radix(size.trim(), 16).unwrap_or(0);
        if size == 0 {
            break;
        }
        out.push_str(&rest[..size]);
        body = &rest[size + 2..];
    }
    out
}

/// Each call of a bulk is answered in order, exactly as it is answered
/// alone; a call that would write, or any path outside the read set, is
/// refused on its own without touching the others.
#[tokio::test]
async fn a_bulk_is_answered_call_by_call_and_refuses_writes() {
    let addr = node().await;
    let alice = hex::encode(ALICE);
    let calls = json!([
        {"path": "/wallet/getblockbynum", "body": {"num": 2}},
        {"path": "/wallet/getnowblock", "body": {}},
        {"path": "/wallet/broadcasttransaction", "body": {"raw_data_hex": "00"}},
        {"path": "/wallet/getaccount", "body": {"address": alice}},
        {"path": "/wallet/createtransaction", "body": {"owner_address": alice, "to_address": alice, "amount": 1}},
        {"path": "/wallet/getblockbynum", "body": {}},
        {"path": "/wallet/nosuchmethod", "body": {}},
        {"body": {}},
        {"path": "/walletsolidity/getblockbynum", "body": {"num": 3}},
    ]);
    let (status, answers) = post(addr, "/wallet/bulk", &calls.to_string()).await;
    assert_eq!(status, 200);
    let answers = answers.as_array().expect("a list of answers").clone();
    assert_eq!(answers.len(), 9, "one answer per call");
    for (i, call) in calls.as_array().unwrap().iter().enumerate() {
        let answer = &answers[i];
        let path = call["path"].as_str().unwrap_or("");
        let read = matches!(
            path,
            "/wallet/getblockbynum" | "/wallet/getnowblock" | "/wallet/getaccount"
                | "/walletsolidity/getblockbynum"
        );
        if read {
            let (alone_status, alone) = post(addr, path, &call["body"].to_string()).await;
            assert_eq!(answer["status"], alone_status, "call {i}: status as alone");
            assert_eq!(answer["body"], alone, "call {i}: answer as alone");
        } else if path.is_empty() {
            assert_eq!(answer, &json!({"status": 400, "error": "invalid_call"}));
        } else {
            assert_eq!(
                answer,
                &json!({"status": 403, "error": "not_allowed_in_bulk"}),
                "call {i} ({path}) refused"
            );
        }
    }
    assert_eq!(answers[0]["body"]["block_header"]["raw_data"]["number"], 2);
    assert_eq!(answers[1]["body"]["block_header"]["raw_data"]["number"], HEAD);
    assert_eq!(answers[3]["body"]["balance"], 7_000_000);
    assert!(
        answers[5]["status"] != 200 || answers[5]["body"].get("Error").is_some(),
        "a malformed read fails alone: {}",
        answers[5]
    );
    assert_eq!(answers[8]["body"]["block_header"]["raw_data"]["number"], 3);
}

/// A bulk that is not a list of 1..=64 calls is refused as a whole.
#[tokio::test]
async fn a_malformed_or_oversized_bulk_is_refused_whole() {
    let addr = node().await;
    let one = json!({"path": "/wallet/getnowblock", "body": {}});
    let too_many = Value::Array(vec![one.clone(); tron_rpc::http_rest::MAX_BULK_CALLS + 1]);
    for body in [json!({}).to_string(), "[]".into(), "not json".into(), too_many.to_string()] {
        let (status, answer) = post(addr, "/wallet/bulk", &body).await;
        assert_eq!(status, 400, "{body:.40}");
        assert!(answer["Error"].as_str().unwrap().contains("invalid bulk"));
    }
    let full = Value::Array(vec![one; tron_rpc::http_rest::MAX_BULK_CALLS]);
    let (status, answers) = post(addr, "/wallet/bulk", &full.to_string()).await;
    assert_eq!(status, 200);
    assert_eq!(answers.as_array().unwrap().len(), tron_rpc::http_rest::MAX_BULK_CALLS);
}

/// The range read holds each block exactly as `getblockbynum` gives it.
#[tokio::test]
async fn a_range_read_equals_the_blocks_read_one_by_one() {
    let addr = node().await;
    let (status, range) =
        post(addr, "/wallet/getblockbylimitnext", &json!({"startNum": 2, "endNum": 5}).to_string())
            .await;
    assert_eq!(status, 200);
    let range = range["block"].as_array().expect("block list").clone();
    assert_eq!(range.len(), 3);
    for (i, num) in (2..5).enumerate() {
        let (_, alone) =
            post(addr, "/wallet/getblockbynum", &json!({"num": num}).to_string()).await;
        assert_eq!(range[i], alone, "block {num}");
    }
    // Past the head the range simply ends.
    let (_, tail) = post(
        addr,
        "/wallet/getblockbylimitnext",
        &json!({"startNum": HEAD, "endNum": HEAD + 10}).to_string(),
    )
    .await;
    assert_eq!(tail["block"].as_array().unwrap().len(), 1);
}
