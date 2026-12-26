//! A change of branch above the final block on the chain in memory
//! (`Chain::reorg`), apart from any service: the state it leaves is the
//! state of a chain that never had the old branch, byte for byte; the feed
//! says UNWIND, then the new blocks; the archive and the receipts are the
//! new branch's; the final prefix is untouched; what the old branch held is
//! taken back, held, forgotten, or let go by the producer with its reason —
//! the reference block (TAPOS) still checked; and what it may not do is
//! refused before anything changes.
use memnode::{Chain, Fate, Key};
use prost::Message;
use serde_json::{json, Value};
use std::time::Duration;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tron_grpc::firehose_proto::{entry::Event, firehose_client::FirehoseClient, Entry, TailRequest};

const FUNDS: i64 = 1_000_000_000;

fn now_ms() -> i64 {
    std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64
}
async fn wallet(at: std::net::SocketAddr, path: &str, body: Value) -> Value {
    let body = body.to_string();
    let request = format!(
        "POST {path} HTTP/1.1\r\nHost: node\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
        body.len()
    );
    let mut stream = tokio::net::TcpStream::connect(at).await.unwrap();
    stream.write_all(request.as_bytes()).await.unwrap();
    let mut answer = Vec::new();
    stream.read_to_end(&mut answer).await.unwrap();
    let answer = String::from_utf8(answer).unwrap();
    let (head, body) = answer.split_once("\r\n\r\n").expect("an HTTP answer");
    assert!(head.starts_with("HTTP/1.1 200"), "{path}: {head}");
    serde_json::from_str(body).unwrap_or_else(|_| panic!("{path}: not JSON: {body}"))
}
/// A transaction as a wallet hands it to the node.
fn wire(tx: &tron_proto::Transaction) -> Value {
    json!({"txID":hex::encode(tron_types::tx_id(tx).unwrap()),
        "raw_data_hex":hex::encode(tx.raw_data.as_ref().unwrap().encode_to_vec()),
        "signature":tx.signature.iter().map(hex::encode).collect::<Vec<_>>()})
}
/// Sent through the node's door and taken in by its pool.
async fn send(at: std::net::SocketAddr, tx: &tron_proto::Transaction) -> [u8; 32] {
    let sent = wallet(at, "/wallet/broadcasttransaction", wire(tx)).await;
    assert_eq!(sent["result"], json!(true), "{sent}");
    tron_types::tx_id(tx).unwrap()
}
fn keys() -> [Key; 3] {
    [Key::of(3), Key::of(4), Key::of(5)]
}
/// Two blocks, the first final: where both chains of a test begin.
fn begun(start: i64) -> Chain {
    let [alice, bob, carol] = keys();
    let mut chain = Chain::new(start, &[&alice, &bob, &carol], FUNDS);
    chain.block();
    chain.set_solid(1);
    chain.block();
    chain
}
async fn next(stream: &mut tonic::Streaming<Entry>) -> Event {
    let entry = tokio::time::timeout(Duration::from_secs(10), stream.message()).await.expect("an entry in time").unwrap().unwrap();
    entry.event.expect("an event")
}
async fn applied(stream: &mut tonic::Streaming<Entry>) -> tron_grpc::firehose_proto::BlockApplied {
    match next(stream).await {
        Event::Apply(block) => block,
        other => panic!("an applied block, not {other:?}"),
    }
}
/// What the archive says an account held at a block.
async fn held_at(at: std::net::SocketAddr, address: &[u8; 21], block: i64) -> i64 {
    let account = wallet(at, "/v1/archive/account", json!({"address":hex::encode(address),"block":block})).await;
    assert_eq!((&account["success"], &account["block"]), (&json!(true), &json!(block)), "{account}");
    account["data"]["balance"].as_i64().unwrap_or(0)
}

/// One block replaced at its height. The old block 3 holds two transfers;
/// another transfer waits in the pool. The reorg keeps block 2 (above the
/// final block 1) and makes one new block: the first transfer is put back,
/// the second forgotten. The new block 3 holds the waiting transfer and the
/// first, in the pool's order; the state is then, byte for byte, the state
/// of a chain made the same way that never had the old block 3. The feed
/// says UNWIND to 2, then the new block 3 under another id; the archive and
/// the head are the new block's; the first transfer's receipt names the new
/// block; the forgotten one has no receipt, none of another transaction
/// either, and no transaction; blocks 1 and 2 and the final block are as
/// they were. The forgotten transfer may be sent again, and is taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_block_replaced_at_its_height_leaves_the_state_of_a_chain_without_it() {
    let [alice, bob, carol] = keys();
    let start = now_ms();
    let mut chain = begun(start);
    let served = chain.serve().await;
    let (first_ids, kept) = ((chain.id_at(1), chain.id_at(2)), chain.head());
    let mut feed = FirehoseClient::connect(format!("http://{}", served.grpc)).await.unwrap();
    let mut stream = feed.tail(TailRequest { from_seq: 0, from_height: Some(1) }).await.unwrap().into_inner();
    for height in 1..=2 {
        assert_eq!(applied(&mut stream).await.height, height);
    }

    // Signed now, referring to block 2, which the new branch keeps; sent later.
    let waiting_tx = chain.signed_transfer(&bob, &carol.address, 1_000_000);
    let kept_tx = chain.signed_transfer(&alice, &bob.address, 5_000_000);
    let forgotten_tx = chain.signed_transfer(&carol, &bob.address, 3_000_000);
    // The pool's order is (received, txid): apart in time, so that it is the order sent.
    let kept_id = send(served.http, &kept_tx).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    let forgotten_id = send(served.http, &forgotten_tx).await;
    let old = chain.block();
    assert_eq!(old.iter().map(|d| (d.txid, d.success)).collect::<Vec<_>>().len(), 2);
    assert!(old.iter().all(|d| d.success));
    let old_id = chain.head();
    assert_eq!(applied(&mut stream).await.block_id, old_id.to_vec());
    let waiting_id = send(served.http, &waiting_tx).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    let time_of_new = chain.time_ms;

    let reorg = chain.reorg(2, 1, &[(forgotten_id, Fate::Forget)]);
    assert_eq!(reorg.taken, vec![(3, old_id, vec![kept_id, forgotten_id])]);
    assert_eq!((&reorg.back, &reorg.forgotten), (&vec![kept_id], &vec![forgotten_id]));
    assert!(reorg.refused.is_empty() && reorg.dropped.is_empty(), "{reorg:?}");
    assert_eq!(reorg.blocks.len(), 1);
    let new: Vec<_> = reorg.blocks[0].iter().map(|d| (d.txid, d.success)).collect();
    assert_eq!(new, vec![(waiting_id, true), (kept_id, true)], "the pool's order");
    let new_id = chain.head();
    assert_ne!(new_id, old_id);
    assert_eq!((chain.number(), chain.id_at(3), chain.applied().block_id.clone()), (3, new_id, new_id.to_vec()));

    // The same chain made without the old block 3: the same state, byte for byte.
    let mut other = begun(start);
    assert_eq!(other.head(), kept);
    let other_served = other.serve().await;
    send(other_served.http, &waiting_tx).await;
    tokio::time::sleep(Duration::from_millis(5)).await;
    send(other_served.http, &kept_tx).await;
    other.time_ms = time_of_new;
    other.block();
    assert_eq!(other.head(), new_id, "the same new block");
    assert!(chain.state_rows() == other.state_rows(), "the state of a chain that never had the old block");

    // The feed: UNWIND to the block kept, then the new block.
    match next(&mut stream).await {
        Event::Unwind(unwind) => assert_eq!(unwind.to_height, 2),
        other => panic!("an unwind, not {other:?}"),
    }
    let fed = applied(&mut stream).await;
    assert_eq!((fed.height, fed.block_id.clone(), fed.solidified_height), (3, new_id.to_vec(), 1));
    assert_eq!(fed.encode_to_vec(), chain.applied().encode_to_vec());
    // The archive, the head, the receipts.
    assert_eq!(held_at(served.http, &bob.address, 3).await, chain.balance(&bob.address));
    assert_eq!(held_at(served.http, &carol.address, 3).await, FUNDS + 1_000_000, "the forgotten transfer is not in it");
    let now = wallet(served.http, "/wallet/getnowblock", json!({})).await;
    assert_eq!(now["blockID"], json!(hex::encode(new_id)), "{now}");
    let receipt = wallet(served.http, "/wallet/gettransactioninfobyid", json!({"value":hex::encode(kept_id)})).await;
    assert_eq!((&receipt["id"], &receipt["blockNumber"]), (&json!(hex::encode(kept_id)), &json!(3)), "{receipt}");
    let gone = wallet(served.http, "/wallet/gettransactioninfobyid", json!({"value":hex::encode(forgotten_id)})).await;
    assert_eq!(gone, json!({}), "no receipt, none of another transaction");
    // The reference txid → height survives the reorg (the node never takes
    // it back); block 3 no longer holding the transaction, it is answered on
    // the same route as an id never seen — not as a pruned block, and
    // neither answer an error.
    let gone = wallet(served.http, "/wallet/gettransactionbyid", json!({"value":hex::encode(forgotten_id)})).await;
    let unknown = wallet(served.http, "/wallet/gettransactionbyid", json!({"value":hex::encode([0x5au8; 32])})).await;
    assert_eq!(gone, unknown, "as an unknown id");
    for answer in [&gone, &unknown] {
        assert!(answer.get("Error").is_none() && answer.get("status").is_none(), "{answer}");
    }
    // The final prefix.
    assert_eq!((chain.id_at(1), chain.id_at(2)), first_ids);
    let solid = wallet(served.http, "/walletsolidity/getnowblock", json!({})).await;
    assert_eq!(solid["block_header"]["raw_data"]["number"], json!(1), "{solid}");

    // Forgotten: it may be sent again, and is taken.
    send(served.http, &forgotten_tx).await;
    let again = chain.block();
    assert_eq!(again.iter().map(|d| (d.txid, d.success)).collect::<Vec<_>>(), vec![(forgotten_id, true)]);
    assert_eq!(applied(&mut stream).await.height, 4);
    // Included again: found by its id in block 4.
    let found = wallet(served.http, "/wallet/gettransactionbyid", json!({"value":hex::encode(forgotten_id)})).await;
    assert_eq!(found["txID"], json!(hex::encode(forgotten_id)), "{found}");
    assert!(found.get("status").is_none() && found.get("Error").is_none(), "{found}");
    let receipt = wallet(served.http, "/wallet/gettransactioninfobyid", json!({"value":hex::encode(forgotten_id)})).await;
    assert_eq!(receipt["blockNumber"], json!(4), "{receipt}");
}

/// Three blocks replaced by four. The old branch: block 3 a transfer that
/// refers to block 2, block 4 one that refers to the old block 3, block 5
/// one that refers to the old block 4. In the pool: a transfer referring to
/// block 2, and one referring to the old block 5. Reorg to 2, the first old
/// transfer held. The pool, by its own checks on the state of block 2,
/// takes the first back and refuses the other two (their reference blocks
/// above its head), each with its reason; the producer lets the one waiting
/// on the old block 5 go (TAPOS), with the reason; the new block 3 holds
/// the transfer on block 2; blocks 4 to 6 are empty. Released, the first is
/// taken into block 7. The feed says UNWIND to 2 once, then the new blocks;
/// what the old branch moved is not in the state, the archive or the
/// receipts.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_longer_branch_replaces_three_blocks_and_the_reference_block_is_still_checked() {
    let [alice, bob, carol] = keys();
    let mut chain = begun(now_ms());
    let served = chain.serve().await;
    let mut feed = FirehoseClient::connect(format!("http://{}", served.grpc)).await.unwrap();
    let mut stream = feed.tail(TailRequest { from_seq: 0, from_height: Some(3) }).await.unwrap().into_inner();
    // Signed now, referring to block 2, which the new branch keeps; sent later.
    let waiting_tx = chain.signed_transfer(&alice, &carol.address, 1_000_000);
    let waiting_id = tron_types::tx_id(&waiting_tx).unwrap();
    let mut old = Vec::new();
    for (by, to) in [(&alice, &bob), (&bob, &carol), (&carol, &alice)] {
        let tx = chain.signed_transfer(by, &to.address, 2_000_000);
        let id = send(served.http, &tx).await;
        let done = chain.block();
        assert_eq!(done.iter().map(|d| (d.txid, d.success)).collect::<Vec<_>>(), vec![(id, true)]);
        assert_eq!(applied(&mut stream).await.height, chain.number());
        old.push((id, chain.head()));
    }
    let [(first, _), (second, _), (third, _)] = [old[0], old[1], old[2]];
    send(served.http, &waiting_tx).await;
    // Referring to the old block 5.
    let stale_id = send(served.http, &chain.signed_transfer(&bob, &alice.address, 500_000)).await;

    let reorg = chain.reorg(2, 4, &[(first, Fate::Hold)]);
    assert_eq!(reorg.taken.iter().map(|(n, id, txs)| (*n, *id, txs.clone())).collect::<Vec<_>>(),
        vec![(5, old[2].1, vec![third]), (4, old[1].1, vec![second]), (3, old[0].1, vec![first])]);
    assert_eq!(reorg.back, vec![first], "{reorg:?}");
    assert!(reorg.forgotten.is_empty(), "{reorg:?}");
    assert_eq!(reorg.refused.iter().map(|(id, _)| *id).collect::<Vec<_>>(), vec![third, second], "{reorg:?}");
    for (_, why) in reorg.refused.iter().chain(&reorg.dropped) {
        assert!(why.contains("ref_block"), "the reference block: {why}");
    }
    assert_eq!(reorg.dropped.iter().map(|(id, _)| *id).collect::<Vec<_>>(), vec![stale_id], "{reorg:?}");
    let blocks: Vec<Vec<_>> = reorg.blocks.iter().map(|b| b.iter().map(|d| (d.txid, d.success)).collect()).collect();
    assert_eq!(blocks.len(), 4);
    assert_eq!(blocks[0], vec![(waiting_id, true)], "{blocks:?}");
    assert!(blocks[1..].iter().all(Vec::is_empty), "{blocks:?}");
    assert_eq!(chain.number(), 6);
    for (n, (_, id)) in old.iter().enumerate() {
        assert_ne!(chain.id_at(3 + n as i64), *id);
    }
    assert_eq!(chain.in_pool(), vec![first], "the held one alone");

    // Released: taken into the next block.
    chain.release(first);
    let again = chain.block();
    assert_eq!(again.iter().map(|d| (d.txid, d.success)).collect::<Vec<_>>(), vec![(first, true)]);
    assert!(chain.dropped().is_empty() && chain.in_pool().is_empty());

    // The feed: one UNWIND, then the new branch.
    match next(&mut stream).await {
        Event::Unwind(unwind) => assert_eq!(unwind.to_height, 2),
        other => panic!("an unwind, not {other:?}"),
    }
    for height in 3..=7 {
        let fed = applied(&mut stream).await;
        assert_eq!((fed.height, fed.block_id.clone()), (height, chain.id_at(height).to_vec()));
    }
    // What the old branch moved is nowhere.
    for id in [second, third, stale_id] {
        let gone = wallet(served.http, "/wallet/gettransactioninfobyid", json!({"value":hex::encode(id)})).await;
        assert_eq!(gone, json!({}), "no receipt for {}", hex::encode(id));
    }
    let receipt = wallet(served.http, "/wallet/gettransactioninfobyid", json!({"value":hex::encode(first)})).await;
    assert_eq!(receipt["blockNumber"], json!(7), "{receipt}");
    assert_eq!(chain.balance(&bob.address), FUNDS + 2_000_000);
    assert_eq!(chain.balance(&alice.address), FUNDS - 2_000_000 - again[0].fee - 1_000_000 - reorg.blocks[0][0].fee);
    assert_eq!(chain.balance(&carol.address), FUNDS + 1_000_000);
    for height in 3..=7 {
        assert_eq!(held_at(served.http, &carol.address, height).await, FUNDS + 1_000_000);
    }
}

/// Refused, each before anything changes: below the final block said or
/// set, at or above the head, fewer new blocks than old, transactions asked
/// for and not in a block, a plan for a transaction of no old block. At the
/// final block itself a reorg is made.
#[test]
fn what_a_reorg_may_not_do_changes_nothing() {
    let [alice, bob, _] = keys();
    let mut chain = begun(now_ms());
    chain.transfer(&alice, &bob.address, 1);
    chain.block();
    chain.block();
    // Final 1 said; head 4.
    let refused = |chain: &mut Chain, to: i64, blocks: usize, plan: &[([u8; 32], Fate)]| {
        let before = (chain.state_rows(), chain.head(), chain.number());
        let outcome = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            chain.reorg(to, blocks, plan);
        }));
        assert!(outcome.is_err(), "reorg to {to} with {blocks} blocks was made");
        assert!((chain.state_rows(), chain.head(), chain.number()) == before, "reorg to {to} changed the chain");
    };
    refused(&mut chain, 0, 4, &[]);
    refused(&mut chain, 4, 1, &[]);
    refused(&mut chain, 2, 1, &[]);
    refused(&mut chain, 2, 2, &[([7; 32], Fate::Forget)]);
    chain.transfer(&alice, &bob.address, 2);
    refused(&mut chain, 2, 2, &[]);
    chain.block();
    // Final set at 3 and not said yet: nothing below it.
    chain.set_solid(3);
    refused(&mut chain, 2, 3, &[]);
    // At the final block set: made.
    let reorg = chain.reorg(3, 2, &[]);
    assert_eq!(reorg.taken.len(), 2);
    assert_eq!(chain.number(), 5);
}
