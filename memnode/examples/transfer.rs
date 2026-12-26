//! A chain with mainnet's parameters, a contract deployed and called, TRX sent,
//! and the node's API opened on it.
use memnode::{Chain, Key, Network, Profile};

const TRX: i64 = 1_000_000;

#[tokio::main]
async fn main() {
    let (alice, bob) = (Key::of(1), Key::of(2));
    let profile = Profile { network: Some(Network::named("mainnet")), ..Default::default() };
    let mut chain = Chain::with_profile(1_800_000_000_000, &[&alice], 10_000 * TRX, profile);

    // The contract's code is SSTORE(0, 1); STOP, after the part that returns it.
    let contract = chain.deploy(&alice, &hex::decode("600680600b6000396000f3600160005500").unwrap(), &[]);
    chain.transfer(&alice, &bob.address, 25 * TRX);
    for done in chain.block() {
        println!("block {}: {} energy {} fee {} sun", chain.number(), done.outcome, done.energy, done.fee);
    }
    chain.call(&alice, &contract, vec![], 0);
    let called = chain.block();
    assert!(called[0].success, "{}", called[0].outcome);
    println!("block {}: {} energy {} fee {} sun", chain.number(), called[0].outcome, called[0].energy, called[0].fee);
    assert_eq!(chain.balance(&bob.address), 25 * TRX);

    let served = chain.serve().await;
    println!("wallet HTTP API at http://{}, firehose gRPC at {}", served.http, served.grpc);
}
