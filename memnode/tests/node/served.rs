//! The node's own doors on the chain in memory: what an indexer and a wallet
//! are given there is what the chain made.
use memnode::{Chain, Key};
use prost::Message;
use serde_json::{json, Value};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tron_grpc::firehose_proto::{entry::Event, firehose_client::FirehoseClient, TailRequest};

/// One call of the wallet over HTTP.
async fn wallet(at: std::net::SocketAddr, path: &str, body: Value) -> Value {
    let body = body.to_string();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: node\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    answer(at, request).await
}
async fn get(at: std::net::SocketAddr, path: &str) -> Value {
    answer(at, format!("GET {path} HTTP/1.1\r\nHost: node\r\nConnection: close\r\n\r\n")).await
}
async fn answer(at: std::net::SocketAddr, request: String) -> Value {
    let mut stream = tokio::net::TcpStream::connect(at).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    let answer = String::from_utf8(answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").expect("an HTTP answer");
    assert!(head.starts_with("HTTP/1.1 200"), "{head}");
    serde_json::from_str(body).unwrap_or_else(|_| panic!("not JSON: {head}\n{body}"))
}

#[tokio::test]
async fn the_node_s_feed_and_wallet_answer_from_the_chain_in_memory() {
    let (alice, bob) = (Key::of(3), Key::of(4));
    let mut chain = Chain::new(1_800_000_000_000, &[&alice], 1_000_000_000);
    // Sending to an account that does not exist yet costs its creation.
    const CREATION: i64 = 1_000_000;
    tron_chainbase::DynamicPropertiesStore::new(chain.state.dyn_props.clone())
        .put_long(b"CREATE_NEW_ACCOUNT_FEE_IN_SYSTEM_CONTRACT", CREATION);
    chain.block();
    chain.solid = 1;
    chain.transfer(&alice, &bob.address, 250_000_000);
    let sent = chain.block();
    assert!(sent[0].success, "{}", sent[0].outcome);
    // One transaction, one cost, wherever it is read.
    assert_eq!(sent[0].fee, chain.applied().txs[0].fee);
    assert!(sent[0].fee >= CREATION, "fee {}", sent[0].fee);
    let served = chain.serve().await;

    // The past: what an account held at a block, as an indexer asks it
    // when it begins to watch the account.
    let coverage = get(served.http, "/v1/archive/coverage").await;
    assert_eq!((&coverage["success"], &coverage["data"]["base"], &coverage["data"]["head"]), (&json!(true), &json!(0), &json!(2)), "{coverage}");
    let held = |address: &[u8; 21], block: i64| {
        let ask = json!({"address": hex::encode(address), "block": block});
        async move {
            let account = wallet(served.http, "/v1/archive/account", ask).await;
            assert_eq!((&account["success"], &account["block"]), (&json!(true), &json!(block)), "{account}");
            account["data"]["balance"].as_i64().unwrap_or(0)
        }
    };
    assert_eq!(held(&alice.address, 1).await, 1_000_000_000);
    assert_eq!(held(&bob.address, 1).await, 0);
    assert_eq!(held(&bob.address, 2).await, 250_000_000);
    let fee = chain.applied().txs[0].fee;
    assert_eq!(held(&alice.address, 2).await, 750_000_000 - fee);

    let now = wallet(served.http, "/wallet/getnowblock", json!({})).await;
    assert_eq!(now["block_header"]["raw_data"]["number"], 2, "{now}");
    let solid = wallet(served.http, "/walletsolidity/getnowblock", json!({})).await;
    assert_eq!(solid["block_header"]["raw_data"]["number"], 1, "{solid}");
    let first = wallet(served.http, "/wallet/getblockbynum", json!({"num":0})).await;
    assert_eq!(first["block_header"]["raw_data"]["timestamp"], 1_799_999_997_000i64, "{first}");
    assert_eq!(first["blockID"].as_str().unwrap().len(), 64);
    let second = wallet(served.http, "/wallet/getblockbynum", json!({"num":2})).await;
    assert_eq!(second["blockID"], hex::encode(&chain.applied().block_id));

    let mut feed = FirehoseClient::connect(format!("http://{}", served.grpc)).await.unwrap();
    let mut stream = feed
        .tail(TailRequest { from_seq: 0, from_height: Some(1) })
        .await
        .unwrap()
        .into_inner();
    for height in 1..=2 {
        let entry = stream.message().await.unwrap().unwrap();
        let Some(Event::Apply(block)) = entry.event else { panic!("an applied block") };
        // Each block says the final one as it was when the block was made.
        assert_eq!((block.height, block.solidified_height), (height, height - 1));
        assert!(block.trx_balances_complete && block.tx_fees_complete);
    }
    // A block made now reaches the follower at once, and is the block the
    // chain says it made.
    let started = Instant::now();
    chain.block();
    let entry = tokio::time::timeout(Duration::from_secs(10), stream.message()).await.unwrap().unwrap().unwrap();
    let waited = started.elapsed();
    let Some(Event::Apply(block)) = entry.event else { panic!("an applied block") };
    assert_eq!(block.encode_to_vec(), chain.applied().encode_to_vec());
    eprintln!("a block made and received by the follower in {waited:?}");
    let now = wallet(served.http, "/wallet/getnowblock", json!({})).await;
    assert_eq!(now["block_header"]["raw_data"]["number"], 3);
}

/// The checks' door gives the wallet's own answers and is counted nowhere;
/// the wallet's door counts each call, alone or inside a bulk.
#[tokio::test]
async fn a_test_s_own_questions_are_counted_nowhere() {
    let alice = Key::of(3);
    let mut chain = Chain::new(1_800_000_000_000, &[&alice], 1_000_000_000);
    chain.block();
    let served = chain.serve().await;
    let account = json!({"address":hex::encode(alice.address),"visible":false});
    let bulk = json!([{"path":"/wallet/getaccount","body":account},{"path":"/wallet/getnowblock","body":{}}]);
    for (path, body) in [("/wallet/getaccount", &account), ("/wallet/bulk", &bulk)] {
        wallet(served.checks, path, body.clone()).await;
    }
    assert!(served.stats.calls_by_path().is_empty(), "{:?}", served.stats.calls_by_path());
    assert_eq!(wallet(served.checks, "/wallet/getaccount", account.clone()).await, wallet(served.http, "/wallet/getaccount", account.clone()).await);
    wallet(served.http, "/wallet/bulk", bulk).await;
    let counted: Vec<(String, u64)> = served.stats.calls_by_path().into_iter().collect();
    assert_eq!(counted, [("/wallet/getaccount".to_owned(), 2), ("/wallet/getnowblock".to_owned(), 1)]);
    assert!(!served.stats.take().0.is_empty());
}
