//! Live-tip protocol test.
//!
//! Verifies the `BlockInventory` adv path end-to-end at the wire
//! level: when a peer (here, a TCP mock) pushes a tip-block
//! announcement, the `SyncDriver` queues it and responds with a
//! `FetchInvData` carrying the announced hash.
//!
//! This proves the dispatch wiring that takes effect *after* the sync
//! catches up to peer's head — at which point `needSyncFromUs` flips
//! to false on the peer side and live tip blocks arrive as adv
//! broadcasts instead of via the `SyncBlockChain` / `ChainInventory`
//! request/response pair.
//!
//! The mock peer doesn't deliver an actual `Block` payload (we only
//! care that the FetchInvData request is well-formed), so the driver
//! never calls `accept_block`; we don't need to construct signed
//! blocks just to validate the protocol-level interaction.

use std::sync::Arc;
use std::time::Duration;

use prost::Message as _;
use tokio::net::TcpListener;
use tokio::sync::broadcast;
use tron_chainbase::{KvBackend, MemBackend};
use tron_executor::StateBackends;
use tron_net::{
    Frame, HelloInputs, Libp2pHelloInputs, MessageType, PeerConnection,
    MAINNET_P2P_VERSION,
};
use tron_node::sync::{SyncConfig, SyncDriver};
use tron_proto::{chain_inventory, inventory, ChainInventory, Endpoint, Inventory};
use tron_types::{genesis_block_id, mainnet_inputs};

fn mem() -> Arc<dyn KvBackend> {
    Arc::new(MemBackend::new())
}

fn fresh_state() -> (StateBackends, Arc<dyn KvBackend>) {
    let blocks_be = mem();
    let state = StateBackends {
        accounts: mem(),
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
        witness_schedule: Some(mem()),
        reward_vi: None,
        account_asset: None,
    };
    (state, blocks_be)
}

#[tokio::test(flavor = "current_thread")]
async fn block_inventory_adv_triggers_fetch_inv_data() {
    // 1. Listen for the driver's outbound TCP dial. Port 0 → OS picks.
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = listener.local_addr().unwrap();
    let peer_addr = format!("{bound}");

    // 2. The tip-block hash the mock will advertise. The first 8 bytes
    //    of a BlockId must be the block number in big-endian — the
    //    peer reconstructs `BlockId(hash, num)` and overlays them. We
    //    set num=1 here; the rest is filler.
    const TIP_NUM: u64 = 1;
    let mut tip_id_bytes = [0u8; 32];
    tip_id_bytes[0..8].copy_from_slice(&TIP_NUM.to_be_bytes());
    for (i, b) in tip_id_bytes[8..].iter_mut().enumerate() {
        *b = (i as u8).wrapping_mul(0x37).wrapping_add(0x99);
    }
    let tip_id_vec = tip_id_bytes.to_vec();

    // 3. Mock peer task. Uses `PeerConnection` symmetrically — the
    //    libp2p + app handshakes are valid on both sides as long as
    //    both call `libp2p_handshake` / `handshake` (they each send
    //    then read; the TCP buffer absorbs the simultaneous sends).
    let genesis = genesis_block_id(&mainnet_inputs());
    let mock_tip = tip_id_vec.clone();
    let mock = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut conn = PeerConnection::new(stream);

        // libp2p connection-layer handshake. Matches what the driver
        // is sending (network_id=11_111 = mainnet, version=2 = v0.2).
        conn.libp2p_handshake(Libp2pHelloInputs {
            from: Endpoint {
                address: b"127.0.0.1".to_vec(),
                address_ipv6: Vec::new(),
                port: bound.port() as i32,
                node_id: vec![0xAA; 64],
            },
            network_id: 11_111,
            version: 2,
            timestamp_ms: 0,
        })
        .await
        .expect("mock libp2p handshake");

        // App-level handshake. Mock claims to be at genesis (head =
        // genesis) so the driver's subsequent `SyncBlockChain` will
        // resolve to a 1-id `ChainInventory` (nothing more to sync).
        conn.handshake(HelloInputs {
            from: Endpoint {
                address: b"127.0.0.1".to_vec(),
                address_ipv6: Vec::new(),
                port: bound.port() as i32,
                node_id: vec![0xAA; 64],
            },
            version: MAINNET_P2P_VERSION,
            timestamp_ms: 0,
            genesis,
            solid: genesis,
            head: genesis,
            node_type: 0,
            lowest_block_num: 0,
            code_version: b"mock/0.0.1",
        })
        .await
        .expect("mock app handshake");

        // Read the driver's initial `SyncBlockChain`.
        let frame = conn
            .next_frame()
            .await
            .expect("read SyncBlockChain")
            .expect("non-EOF");
        assert_eq!(
            frame.ty,
            MessageType::SyncBlockChain,
            "driver should send SyncBlockChain right after handshake"
        );

        // Respond with `ChainInventory([genesis])` — peer reports
        // we're at head. java-tron's SyncBlockChainMsgHandler treats
        // a 1-id response as "needSyncFromUs = false" → we're now in
        // the AdvService.broadcast eligible set.
        let chain_inv = ChainInventory {
            ids: vec![chain_inventory::BlockId {
                hash: genesis.as_bytes().to_vec(),
                number: 0,
            }],
            remain_num: 0,
        };
        conn.send_frame(Frame {
            ty: MessageType::BlockChainInventory,
            payload: chain_inv.encode_to_vec().into(),
        })
        .await
        .expect("send ChainInventory");

        // Push a tip-block adv (the live-tip scenario). Real mainnet
        // peers use `MessageType::Inventory` (0x06) with the
        // `Inventory` proto here — NOT `BlockInventory` (0x12).
        // `AdvService.broadcast` constructs `InventoryMessage(hashList,
        // InventoryType.BLOCK)` and `peer.sendMessage()`s it. The
        // wire shape is `Inventory{type=BLOCK, ids=[raw_hash, ...]}`,
        // not the `{hash, number}` pair list used by sync.
        let inv = Inventory {
            r#type: inventory::InventoryType::Block as i32,
            ids: vec![mock_tip.clone()],
        };
        conn.send_frame(Frame {
            ty: MessageType::Inventory,
            payload: inv.encode_to_vec().into(),
        })
        .await
        .expect("send Inventory (adv)");

        // **The assertion this test exists for**: read the driver's
        // response and confirm it's a `FetchInvData` carrying our
        // tip hash. Wait up to 5s — the driver's REQ_MIN_INTERVAL
        // throttle (400ms) gates the send.
        let frame = tokio::time::timeout(
            Duration::from_secs(5),
            conn.next_frame(),
        )
        .await
        .expect("FetchInvData should arrive within 5s")
        .expect("read FetchInvData")
        .expect("non-EOF");
        assert_eq!(
            frame.ty,
            MessageType::FetchInvData,
            "driver should respond to Inventory adv with FetchInvData"
        );
        let inv = Inventory::decode(frame.payload).expect("decode Inventory");
        assert!(
            inv.ids.iter().any(|h| h == &mock_tip),
            "FetchInvData must carry the adv'd hash; got {:?}",
            inv.ids
        );
    });

    // 4. Driver setup. `max_blocks = Some(1)` is a soft cap that the
    //    driver checks at the top of each dispatch iteration — since
    //    the mock never sends an actual `Block`, the cap doesn't
    //    fire; the driver exits when the mock closes the connection
    //    (on a successful assertion the task returns Ok and the
    //    socket drops, surfacing as a clean EOF / PeerFailure).
    let (state, blocks_be) = fresh_state();
    let cfg = SyncConfig {
        peers: vec![peer_addr],
        max_blocks: Some(1),
        tail_interval: Duration::from_secs(1),
        initial_backoff: Duration::from_millis(50),
        blocks_backend: blocks_be,
        progress_log_interval: 1,
        advertise_port: 18888,
        tip_test: false,
        p2p_rate_limits: Default::default(),
        fetch_block_timeout: Duration::from_millis(200),
        fetch_inflight_per_peer: 64,
        peer_is_fast_forward: false,
        follow_tip: false,
    };
    let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
    let driver_task = tokio::spawn(async move {
        let mut driver = SyncDriver::new(state, cfg);
        driver.run(shutdown_rx).await
    });

    // 5. Wait for the mock to finish asserting (it returns when the
    //    FetchInvData verification is done). If the mock panics, this
    //    `.unwrap()` propagates the failure.
    mock.await.expect("mock peer assertion");

    // 6. Tell the driver to exit. It may still be looping if the mock
    //    connection didn't close yet; we don't care about its final
    //    stats — only the assertion above matters for this test.
    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(2), driver_task).await;
}

/// Read frames until the driver asks for blocks, answering its locators
/// ("you have all I have") and keepalives on the way. `None` after `wait`.
async fn next_fetch(
    conn: &mut PeerConnection<tokio::net::TcpStream>,
    genesis: tron_types::BlockId,
    wait: Duration,
) -> Option<Inventory> {
    let until = tokio::time::Instant::now() + wait;
    loop {
        let frame = match tokio::time::timeout_at(until, conn.next_frame()).await {
            Ok(Ok(Some(f))) => f,
            _ => return None,
        };
        match frame.ty {
            MessageType::FetchInvData => return Some(Inventory::decode(frame.payload).unwrap()),
            MessageType::SyncBlockChain => {
                let inv = ChainInventory {
                    ids: vec![chain_inventory::BlockId {
                        hash: genesis.as_bytes().to_vec(),
                        number: 0,
                    }],
                    remain_num: 0,
                };
                conn.send_frame(Frame {
                    ty: MessageType::BlockChainInventory,
                    payload: inv.encode_to_vec().into(),
                })
                .await
                .unwrap();
            }
            MessageType::Libp2pKeepAlivePing => {
                let pong = tron_proto::libp2p::KeepAliveMessage {
                    timestamp: tron_net::keepalive::keepalive_timestamp_ms(),
                };
                conn.send_frame(Frame {
                    ty: MessageType::Libp2pKeepAlivePong,
                    payload: pong.encode_to_vec().into(),
                })
                .await
                .unwrap();
            }
            _ => {}
        }
    }
}

/// With first-advert fetch, a peer that announces next blocks and never
/// delivers them is struck like a peer feeding fork blocks: each such
/// block is asked for once, and after the third its announcements are
/// ignored for a while.
#[tokio::test(flavor = "current_thread")]
async fn announced_blocks_that_never_come_get_the_peer_ignored_after_three() {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = listener.local_addr().unwrap();
    let genesis = genesis_block_id(&mainnet_inputs());
    let mock = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut conn = PeerConnection::new(stream);
        let from = Endpoint {
            address: b"127.0.0.1".to_vec(),
            address_ipv6: Vec::new(),
            port: bound.port() as i32,
            node_id: vec![0xAB; 64],
        };
        conn.libp2p_handshake(Libp2pHelloInputs {
            from: from.clone(),
            network_id: 11_111,
            version: 2,
            timestamp_ms: 0,
        })
        .await
        .unwrap();
        conn.handshake(HelloInputs {
            from,
            version: MAINNET_P2P_VERSION,
            timestamp_ms: 0,
            genesis,
            solid: genesis,
            head: genesis,
            node_type: 0,
            lowest_block_num: 0,
            code_version: b"mock/0.0.1",
        })
        .await
        .unwrap();
        let fake = |tag: u8| {
            let mut id = [tag; 32];
            id[..8].copy_from_slice(&1u64.to_be_bytes()); // block 1 = head + 1
            id.to_vec()
        };
        let announce = |id: Vec<u8>| Frame {
            ty: MessageType::Inventory,
            payload: Inventory { r#type: inventory::InventoryType::Block as i32, ids: vec![id] }
                .encode_to_vec()
                .into(),
        };
        for tag in 1..=3u8 {
            conn.send_frame(announce(fake(tag))).await.unwrap();
            let asked = next_fetch(&mut conn, genesis, Duration::from_secs(2))
                .await
                .unwrap_or_else(|| panic!("announcement {tag} must be fetched"));
            assert_eq!(asked.ids, vec![fake(tag)]);
            // Never delivered. Past the driver's deadline (15 × 100 ms) it
            // counts against us; nothing is asked again meanwhile.
            assert!(
                next_fetch(&mut conn, genesis, Duration::from_millis(1800)).await.is_none(),
                "an undelivered block must not be asked for twice"
            );
        }
        conn.send_frame(announce(fake(4))).await.unwrap();
        assert!(
            next_fetch(&mut conn, genesis, Duration::from_secs(1)).await.is_none(),
            "after three undelivered blocks the peer's announcements are ignored"
        );
    });

    let (state, blocks_be) = fresh_state();
    let cfg = SyncConfig {
        peers: vec![bound.to_string()],
        max_blocks: None,
        tail_interval: Duration::from_secs(1),
        initial_backoff: Duration::from_secs(30),
        blocks_backend: blocks_be,
        progress_log_interval: 0,
        advertise_port: 18888,
        tip_test: false,
        p2p_rate_limits: Default::default(),
        fetch_block_timeout: Duration::from_millis(100),
        fetch_inflight_per_peer: 64,
        peer_is_fast_forward: false,
        follow_tip: false,
    };
    let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
    let driver_task = tokio::spawn(async move {
        let mut driver = SyncDriver::new(state, cfg)
            .with_leadership(Arc::new(tron_node::sync::SyncLeadership::new()))
            .with_first_advert_fetch();
        driver.run(shutdown_rx).await
    });
    mock.await.expect("mock peer assertions");
    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(2), driver_task).await;
}

fn signed_transfer(seed: u8) -> Vec<u8> {
    use tron_proto::transaction::{contract::ContractType, Contract, Raw};
    let now = tron_mempool::now_ms();
    let transfer = tron_proto::TransferContract { owner_address: vec![0x41; 21], to_address: vec![0x42; 21], amount: seed.into() };
    let mut tx = tron_proto::Transaction {
        raw_data: Some(Raw {
            contract: vec![Contract {
                r#type: ContractType::TransferContract as i32,
                parameter: Some(prost_types::Any {
                    type_url: "type.googleapis.com/protocol.TransferContract".into(),
                    value: transfer.encode_to_vec(),
                }),
                ..Default::default()
            }],
            expiration: now + 60_000,
            timestamp: now,
            ..Default::default()
        }),
        ..Default::default()
    };
    let mut key = [0x10u8; 32];
    key[31] = seed;
    tron_types::sign_transaction(&mut tx, &key).unwrap();
    tx.encode_to_vec()
}

/// Read frames until the driver announces transactions, answering its
/// locators ("you have all I have") and keepalives on the way: the ids, and
/// whether a locator had been answered before them. `None` after `wait`.
async fn next_announced(
    conn: &mut PeerConnection<tokio::net::TcpStream>,
    genesis: tron_types::BlockId,
    answered: &mut bool,
    wait: Duration,
) -> Option<Vec<Vec<u8>>> {
    let until = tokio::time::Instant::now() + wait;
    loop {
        let frame = match tokio::time::timeout_at(until, conn.next_frame()).await {
            Ok(Ok(Some(f))) => f,
            _ => return None,
        };
        let reply = match frame.ty {
            MessageType::Inventory => {
                let inv = Inventory::decode(frame.payload).unwrap();
                if inv.r#type == inventory::InventoryType::Trx as i32 {
                    return Some(inv.ids);
                }
                continue;
            }
            MessageType::SyncBlockChain => {
                *answered = true;
                let inv = ChainInventory {
                    ids: vec![chain_inventory::BlockId { hash: genesis.as_bytes().to_vec(), number: 0 }],
                    remain_num: 0,
                };
                Frame { ty: MessageType::BlockChainInventory, payload: inv.encode_to_vec().into() }
            }
            MessageType::Libp2pKeepAlivePing => {
                let pong = tron_proto::libp2p::KeepAliveMessage {
                    timestamp: tron_net::keepalive::keepalive_timestamp_ms(),
                };
                Frame { ty: MessageType::Libp2pKeepAlivePong, payload: pong.encode_to_vec().into() }
            }
            _ => continue,
        };
        conn.send_frame(reply).await.unwrap();
    }
}

/// A node that restarts brings its pending transactions back from disk
/// before any peer is connected. A peer that connects later is told of those
/// submitted at this node, once it says we are in step with it (it drops
/// announcements while either side syncs); one relayed to us by another peer
/// is not told — unless it was before the restart: the disk does not keep
/// which was which, and all it holds is told. A client that submits one again, still pending, has it
/// announced again to the peer already connected.
#[tokio::test(flavor = "current_thread")]
async fn a_peer_connected_after_a_restart_is_told_of_the_transactions_submitted_here() {
    use tron_mempool::{MempoolConfig, MempoolError, TxMempool};
    let disk = mem();
    let ours = signed_transfer(1);
    let id;
    let mut kept: Vec<Vec<u8>>;
    {
        let before = TxMempool::new(MempoolConfig::default()).with_persistence(disk.clone());
        id = before.submit_local(&ours).unwrap();
        kept = vec![id.to_vec(), before.submit(&signed_transfer(3)).unwrap().to_vec()];
        kept.sort();
    }
    let mempool = Arc::new(TxMempool::new(MempoolConfig::default()).with_persistence(disk));
    assert_eq!(mempool.reload_from_disk().restored, 2);
    let relayed = signed_transfer(2);
    mempool.submit(&relayed).unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let bound = listener.local_addr().unwrap();
    let genesis = genesis_block_id(&mainnet_inputs());
    let pool = mempool.clone();
    let mock = tokio::spawn(async move {
        let (stream, _) = listener.accept().await.unwrap();
        let mut conn = PeerConnection::new(stream);
        let from = Endpoint {
            address: b"127.0.0.1".to_vec(),
            address_ipv6: Vec::new(),
            port: bound.port() as i32,
            node_id: vec![0xAC; 64],
        };
        conn.libp2p_handshake(Libp2pHelloInputs { from: from.clone(), network_id: 11_111, version: 2, timestamp_ms: 0 })
            .await
            .unwrap();
        conn.handshake(HelloInputs {
            from,
            version: MAINNET_P2P_VERSION,
            timestamp_ms: 0,
            genesis,
            solid: genesis,
            head: genesis,
            node_type: 0,
            lowest_block_num: 0,
            code_version: b"mock/0.0.1",
        })
        .await
        .unwrap();
        let mut answered = false;
        let mut told = next_announced(&mut conn, genesis, &mut answered, Duration::from_secs(3)).await;
        told.iter_mut().for_each(|ids| ids.sort());
        assert_eq!(told, Some(kept), "what the disk held, and that alone");
        assert!(answered, "told while the peer still counts us as syncing, it drops it");
        // Submitted again by its client, sooner than the next locator.
        assert_eq!(pool.submit_local(&ours).unwrap_err(), MempoolError::Duplicate);
        // The connection looks at its pool when anything comes from the peer.
        let ping = || Frame {
            ty: MessageType::Libp2pKeepAlivePing,
            payload: tron_proto::libp2p::KeepAliveMessage { timestamp: tron_net::keepalive::keepalive_timestamp_ms() }
                .encode_to_vec()
                .into(),
        };
        conn.send_frame(ping()).await.unwrap();
        let told = next_announced(&mut conn, genesis, &mut answered, Duration::from_secs(2)).await;
        assert_eq!(told, Some(vec![id.to_vec()]), "submitted again");
        // Relayed again by a peer it is not: no echo of what others send.
        assert_eq!(pool.submit(&relayed).unwrap_err(), MempoolError::Duplicate);
        conn.send_frame(ping()).await.unwrap();
        assert_eq!(next_announced(&mut conn, genesis, &mut answered, Duration::from_millis(500)).await, None);
    });

    let (state, blocks_be) = fresh_state();
    let cfg = SyncConfig {
        peers: vec![bound.to_string()],
        max_blocks: None,
        tail_interval: Duration::from_secs(10),
        initial_backoff: Duration::from_secs(30),
        blocks_backend: blocks_be,
        progress_log_interval: 0,
        advertise_port: 18888,
        tip_test: false,
        p2p_rate_limits: Default::default(),
        fetch_block_timeout: Duration::from_millis(100),
        fetch_inflight_per_peer: 64,
        peer_is_fast_forward: false,
        follow_tip: false,
    };
    let (shutdown_tx, shutdown_rx) = broadcast::channel(1);
    let driver_task = tokio::spawn(async move {
        SyncDriver::new(state, cfg).with_mempool(mempool).run(shutdown_rx).await
    });
    mock.await.expect("mock peer assertions");
    let _ = shutdown_tx.send(());
    let _ = tokio::time::timeout(Duration::from_secs(2), driver_task).await;
}
