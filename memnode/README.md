# memnode

A TRON chain in memory for tests. Blocks are executed by the node's own
executor and virtual machine over in-memory stores: no peers, no producers, no
waiting for block time. Contracts are ordinary compiled TRON contracts and really
run, with Energy, Bandwidth, fees, staking, delegation, votes and rewards.

It is a library, not a replacement for a node: state is lost when the chain is
dropped, blocks carry no producer signature, and there is no peer-to-peer
network. A test decides when a block is made, what time it has and which block
is final.

```sh
cd memnode
cargo test --release
cargo run --release --example transfer
```

## What it does

| | |
| --- | --- |
| `Chain::new(time_ms, &keys, balance)` | a chain whose accounts hold `balance` sun each |
| `Profile { network: Some(Network::named("mainnet")), .. }` | the chain parameters of mainnet or Nile, from the snapshots in `networks/` (`capture.py` renews them) |
| `transfer`, `deploy`, `call`, `freeze`, `unfreeze`, `delegate`, `vote` … | a signed transaction for the next block |
| `block()` | the next block; for each transaction its outcome, logs, returned data, Energy and fee |
| `time_ms`, `set_solid(n)` | the time of the next block; the final block |
| `reorg(to, blocks, plan)` | a change of branch above the final block |
| `serve()` | the node's own wallet HTTP API and gRPC firehose on free local ports |

`serve()` gives services under test the API they use on a real node, including
`/wallet/broadcasttransaction` with the node's own pool and checks. The HTTP side
can count calls, delay answers and lose a broadcast or its answer
(`Served::stats`), to test how a service behaves then.

It is a Cargo workspace of its own: it turns on the `private-network` feature of
`tron-chainbase`, which must not reach a build of the node.
