//! Inbound P2P server — lets other peers (java-tron deployments and our own
//! kind) **sync FROM us**.
//!
//! The rest of the node is an outbound-only client: it dials peers and pulls
//! blocks (`crate::sync::SyncDriver`). That makes us a leech — no peer can reach
//! us, so none can sync from us, and well-behaved networks deprioritise nodes
//! they can't connect to. This module closes that gap by binding the mainnet
//! P2P port, accepting inbound connections, completing the java-tron-compatible
//! handshake as the *responder*, and serving the sync protocol:
//!
//!   * `SyncBlockChain`  → `BlockChainInventory` (our ids past the shared block)
//!   * `FetchInvData`    → `Block` / `Trx` frames for the requested ids
//!   * `Libp2pKeepAlivePing` → `Libp2pKeepAlivePong` (so the peer keeps us alive)
//!
//! The serving logic itself is shared verbatim with the outbound dispatch loop
//! (`crate::sync::serve_sync_block_chain_ids` / `serve_tx_fetch_inv_data`), so
//! inbound and outbound answer identically. The handshake primitives
//! (`PeerConnection::libp2p_handshake` / `handshake`) are symmetric — both sides
//! send their Hello unconditionally — so the same functions the outbound dialer
//! uses against real java-tron work here for the responder direction.
//!
//! This task only ever SERVES an inbound peer; it never pulls blocks from it
//! (outbound dialers cover our own syncing). So it's deliberately simple and
//! fully isolated from the throughput-sensitive `run_against_peer` loop.

use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use prost::Message as _;
use tokio::net::TcpListener;
use tracing::{debug, info, warn};

use tron_chainbase::{BlockIndexStore, DynamicPropertiesStore, KvBackend};
use tron_mempool::TxMempool;
use tron_net::{
    Frame, HelloInputs, InboundByteBudget, Libp2pHelloInputs, MessageType, PeerConnection,
    MAINNET_P2P_VERSION,
};
use tron_proto::Endpoint;
use tron_types::BlockId;

use crate::sync::{
    chain_inventory_ends_below_announced_head, random_node_id, serve_sync_block_chain_ids,
    serve_tx_fetch_inv_data,
};

/// Mainnet libp2p network id (java-tron `Args.getNodeP2pVersion()` default).
const NETWORK_ID_MAINNET: i32 = 11_111;
/// libp2p protocol version we advertise (matches the outbound dialer).
const LIBP2P_VERSION: i32 = 2;
/// Send a keepalive ping at most this often, and treat the read loop's wakeup
/// cadence as this interval.
const KEEPALIVE_INTERVAL: Duration = Duration::from_secs(10);
/// Drop an inbound peer that has sent us nothing for this long.
const KEEPALIVE_INBOUND_DEADLINE: Duration = Duration::from_secs(120);

/// Shared, read-only serving context handed to every inbound peer task. Holds
/// Arc-cloned stores so accept-loop tasks serve concurrently without the
/// single-owner `SyncDriver`.
pub struct InboundServer {
    block_index: Option<Arc<dyn KvBackend>>,
    blocks: Arc<dyn KvBackend>,
    dyn_props: Arc<dyn KvBackend>,
    mempool: Option<Arc<TxMempool>>,
    genesis: BlockId,
    advertise_port: i32,
    /// IPv4 address named in our Hello endpoints (`p2p.advertise_host`).
    /// Never the listener's bind address: that is `0.0.0.0` by default, and
    /// java-tron's `NetUtil.validNode` refuses it.
    advertise_host: String,
    network_id: i32,
    metrics: Option<Arc<tron_rpc::Metrics>>,
    max_inbound: usize,
    inbound: AtomicUsize,
    /// Shared process-wide inbound-bytes budget (N-3). When set, every
    /// accepted peer's inbound frames draw from this pool along with the
    /// outbound dialers, capping total buffered bytes across all peers.
    inbound_budget: Option<InboundByteBudget>,
    /// Announce every new head to each served peer (`Inventory(BLOCK)`,
    /// java `AdvService`), woken by the node's applied-block events. Set
    /// in private-network builds, where nobody else tells a follower that
    /// a block exists; `None` keeps the java-facing behaviour of serving
    /// only.
    head_events: Option<Arc<tron_rpc::PubSubBroker>>,
    /// Where recently applied blocks came from, so a head is never
    /// announced back to the peer that gave it to us.
    tip_sources: Option<Arc<crate::sync::SyncLeadership>>,
    #[cfg(test)]
    fetch_log: std::sync::Mutex<Vec<(String, Vec<u8>)>>,
}

/// After a head event, how often and how long to look again for the new
/// head in the store (a pipelined commit can land just after the event).
const HEAD_RECHECK_INTERVAL: Duration = Duration::from_millis(50);
const HEAD_RECHECKS: u32 = 10;
/// Distinct block ids remembered per connection as already announced.
const ANNOUNCED_KEPT: usize = 256;

impl InboundServer {
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        block_index: Option<Arc<dyn KvBackend>>,
        blocks: Arc<dyn KvBackend>,
        dyn_props: Arc<dyn KvBackend>,
        mempool: Option<Arc<TxMempool>>,
        genesis: BlockId,
        advertise_port: i32,
        metrics: Option<Arc<tron_rpc::Metrics>>,
        max_inbound: usize,
    ) -> Self {
        Self {
            block_index,
            blocks,
            dyn_props,
            mempool,
            genesis,
            advertise_port,
            advertise_host: tron_net::DEFAULT_ADVERTISE_HOST.to_string(),
            network_id: MAINNET_P2P_VERSION,
            metrics,
            max_inbound: max_inbound.max(1),
            inbound: AtomicUsize::new(0),
            inbound_budget: None,
            head_events: None,
            tip_sources: None,
            #[cfg(test)]
            fetch_log: std::sync::Mutex::new(Vec::new()),
        }
    }

    /// Announce new heads to served peers, woken by `head_events`; never
    /// announce a block to the peer `tip_sources` says it came from.
    /// Wired by the runtime in private-network builds only.
    #[cfg_attr(not(feature = "private-network"), allow(dead_code))]
    pub(crate) fn with_head_announcements(
        mut self,
        head_events: Arc<tron_rpc::PubSubBroker>,
        tip_sources: Arc<crate::sync::SyncLeadership>,
    ) -> Self {
        self.head_events = Some(head_events);
        self.tip_sources = Some(tip_sources);
        self
    }

    /// The id of our head block, from the index at the head number (as the
    /// announcement names it), else the head pointer itself.
    fn head_block_id(&self) -> BlockId {
        let head = self.head_number();
        self.block_index
            .as_ref()
            .and_then(|bi| BlockIndexStore::new(bi.clone()).get(head).ok())
            .unwrap_or_else(|| self.head_id())
    }

    /// The p2p network this server answers for (`node.p2p.version`).
    pub(crate) fn with_network_id(mut self, network_id: i32) -> Self {
        self.network_id = network_id;
        self
    }

    #[cfg(feature = "private-network")]
    pub(crate) fn with_private_network(mut self, network_id: i32) -> Self {
        self.network_id = network_id;
        self
    }

    /// Attach the shared process-wide inbound-bytes budget (N-3). Use the
    /// SAME [`InboundByteBudget`] as the outbound dialers so the cap spans
    /// every connection.
    pub fn with_inbound_budget(mut self, budget: InboundByteBudget) -> Self {
        self.inbound_budget = Some(budget);
        self
    }

    /// Set the IPv4 address named in our Hello endpoints
    /// (`p2p.advertise_host`). An address java-tron's `NetUtil.validIpV4`
    /// would refuse (`0.0.0.0`, a hostname) is ignored and the default kept.
    pub fn with_advertise_host(mut self, host: &str) -> Self {
        if tron_net::is_valid_advertise_ipv4(host) {
            self.advertise_host = host.to_string();
        }
        self
    }

    fn head_number(&self) -> i64 {
        DynamicPropertiesStore::new(self.dyn_props.clone())
            .latest_block_header_number()
            .unwrap_or(0)
    }

    fn head_id(&self) -> BlockId {
        DynamicPropertiesStore::new(self.dyn_props.clone())
            .latest_block_header_hash()
            .ok()
            .flatten()
            .map(BlockId::from_raw)
            .unwrap_or(self.genesis)
    }

    /// Our latest solidified block id for the Hello `solid` field (falls back to
    /// head when there's no solid pointer / index entry — same as the dialer).
    fn solid_id(&self) -> BlockId {
        let head = self.head_id();
        let Some(num) = DynamicPropertiesStore::new(self.dyn_props.clone())
            .latest_solidified_block_num()
        else {
            return head;
        };
        self.block_index
            .as_ref()
            .and_then(|bi| BlockIndexStore::new(bi.clone()).get(num).ok())
            .unwrap_or(head)
    }

    /// Lowest block number we hold (Hello `lowest_block_num`); 0 if unknown.
    fn lowest_block_num(&self) -> i64 {
        self.block_index
            .as_ref()
            .and_then(|bi| BlockIndexStore::new(bi.clone()).lowest().ok().flatten())
            .unwrap_or(0)
    }

    fn note_served(&self) {
        if let Some(m) = &self.metrics {
            m.inc_p2p_inbound_served();
        }
    }

    fn set_peer_gauge(&self) {
        if let Some(m) = &self.metrics {
            m.set_p2p_inbound_peers(self.inbound.load(Ordering::Relaxed) as i64);
        }
    }
}

/// Wait for the next applied-block event. `true` when one came (or some
/// were missed), `false` once the channel is closed; never resolves without
/// a receiver.
async fn next_head_event(
    rx: &mut Option<tokio::sync::broadcast::Receiver<tron_rpc::pubsub::HeadEvent>>,
) -> bool {
    match rx {
        Some(rx) => !matches!(
            rx.recv().await,
            Err(tokio::sync::broadcast::error::RecvError::Closed)
        ),
        None => std::future::pending().await,
    }
}

fn now_ms() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as i64)
        .unwrap_or(0)
}

/// Bind `listen_addr` and accept inbound peers until `shutdown` fires. Each
/// accepted connection is handshaked + served on its own task; a bind failure
/// is logged and the listener exits (the node keeps running as outbound-only).
pub async fn run_inbound_listener(
    server: Arc<InboundServer>,
    listen_addr: SocketAddr,
    shutdown: tokio::sync::broadcast::Receiver<()>,
) {
    let listener = match TcpListener::bind(listen_addr).await {
        Ok(l) => l,
        Err(e) => {
            warn!(%listen_addr, error = %e,
                "p2p inbound: bind failed — peers will NOT be able to sync from us");
            return;
        }
    };
    info!(%listen_addr, max_inbound = server.max_inbound,
        "📡 p2p inbound listener up — peers can now sync from us");
    accept_loop(server, listener, shutdown).await;
}

/// The accept loop over an already-bound listener — factored out so tests can
/// bind an ephemeral port and drive a real TCP connection through it.
pub(crate) async fn accept_loop(
    server: Arc<InboundServer>,
    listener: TcpListener,
    mut shutdown: tokio::sync::broadcast::Receiver<()>,
) {
    loop {
        let (stream, peer_addr) = tokio::select! {
            _ = shutdown.recv() => {
                info!("p2p inbound listener shutting down");
                return;
            }
            accepted = listener.accept() => match accepted {
                Ok(x) => x,
                Err(e) => {
                    debug!(error = %e, "p2p inbound accept error");
                    continue;
                }
            },
        };

        // Cap concurrent inbound connections (matches `max_peers`). Over the cap
        // we just drop the freshly-accepted socket — the peer retries elsewhere.
        if server.inbound.load(Ordering::Relaxed) >= server.max_inbound {
            debug!(%peer_addr, max = server.max_inbound, "p2p inbound at cap; refusing");
            drop(stream);
            continue;
        }

        let _ = stream.set_nodelay(true);
        let server = server.clone();
        let mut conn_shutdown = shutdown.resubscribe();
        // Counted here, in the one loop that also checks the cap: counted
        // inside the spawned task, two sockets accepted back to back both
        // passed the check before either task had run.
        server.inbound.fetch_add(1, Ordering::Relaxed);
        server.set_peer_gauge();
        tokio::spawn(async move {
            // Race the serve loop against shutdown. This task holds keepalive
            // timers and is not in the runtime's drained handle set, so without
            // a shutdown branch it would run into teardown and re-arm a timer
            // against the closing runtime. Observing the broadcast lets it exit
            // inside the drain window instead.
            let peer_addr_str = peer_addr.to_string();
            tokio::select! {
                _ = conn_shutdown.recv() => {}
                r = serve_inbound_peer(&server, stream, &peer_addr_str) => {
                    if let Err(e) = r {
                        debug!(%peer_addr, error = %e, "inbound peer ended");
                    }
                }
            }
            server.inbound.fetch_sub(1, Ordering::Relaxed);
            server.set_peer_gauge();
        });
    }
}

/// Handshake (as responder) + serve one inbound peer until it disconnects.
/// Generic over the stream so it can be driven over an in-memory duplex in
/// tests as well as a real `TcpStream`.
pub(crate) async fn serve_inbound_peer<S>(
    server: &InboundServer,
    stream: S,
    peer_addr: &str,
) -> Result<(), String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let mut conn = PeerConnection::new(stream);
    if let Some(budget) = &server.inbound_budget {
        conn = conn.with_inbound_budget(budget.clone());
    }
    let node_id = random_node_id();
    let ts = now_ms();

    // STEP 1 — libp2p connection handshake. Both sides send their Hello
    // unconditionally, so the dialer's send-then-receive helper also drives the
    // responder correctly (our Hello crosses theirs on the wire).
    //
    // The endpoint names our advertise address. The bind address would be
    // `0.0.0.0`, which fails java-tron's `PATTERN_IPv4`: the peer's libp2p
    // `Message.parse` then rejects our Hello (`HelloMessage.valid` →
    // `NetUtil.validNode`, BAD_MESSAGE) and closes the connection. The SAME
    // endpoint goes into the application Hello below — from 4.8.3 java
    // validates that one too and disconnects with `UNEXPECTED_IDENTITY` if
    // its node id differs from this one.
    let from = Endpoint {
        address: server.advertise_host.as_bytes().to_vec(),
        address_ipv6: Vec::new(),
        port: server.advertise_port,
        node_id: node_id.clone(),
    };
    conn.libp2p_handshake(Libp2pHelloInputs {
        from: from.clone(),
        network_id: server.network_id,
        version: LIBP2P_VERSION,
        timestamp_ms: ts,
    })
    .await
    .map_err(|e| format!("libp2p_handshake: {e}"))?;

    // STEP 2 — application Hello. Advertise our TRUE genesis / solid / head /
    // lowest so a strict peer (java-tron `Channel` validation) accepts us.
    let head = server.head_id();
    // The head this connection announces; a terminal `BlockChainInventory`
    // must not end below it (see the SyncBlockChain arm).
    let hello_head_num = head.num() as i64;
    conn.handshake(HelloInputs {
        from,
        version: server.network_id,
        timestamp_ms: ts,
        genesis: server.genesis,
        solid: server.solid_id(),
        head,
        node_type: 0,
        lowest_block_num: server.lowest_block_num(),
        code_version: tron_types::CODE_VERSION_BYTES,
    })
    .await
    .map_err(|e| format!("handshake: {e}"))?;

    let peer_head = conn
        .peer_hello()
        .and_then(|h| h.head_block_id.as_ref().map(|b| b.number))
        .unwrap_or(-1);
    info!(%peer_addr, our_head = server.head_number(), peer_head,
        "inbound peer handshake ok — serving sync");

    // Serving loop. Keepalive is handled OUTSIDE the read (no &mut conn borrow
    // overlap): each iteration sends a ping if due and enforces the silence
    // deadline, then reads the next frame with a bounded timeout so the loop
    // always wakes to tick keepalive even when the peer is quiet.
    let mut last_inbound = Instant::now();
    let mut last_ping = Instant::now();
    // FETCH_INV_DATA is limited to 3 requests/s by ordinary peers. Queue
    // bursts of advertisements and pace requests instead of losing a request
    // to the peer's silent rate-limit drop.
    const TX_FETCH_INTERVAL: Duration = Duration::from_millis(400);
    const TX_FETCH_QUEUE_CAP: usize = 1000;
    // Ids a fetch asks for, and transactions one `Trxs` answer may hand in:
    // java `NetConstants.MAX_TRX_FETCH_PER_PEER` (1000) — its fetch packs up
    // to that many per peer, and `TransactionsMessage` refuses more. The
    // outbound driver's fetch (`drain_tx_fetch_requests`) packs as many.
    const TX_FETCH_BATCH: usize = 1000;
    let mut tx_fetch_queue = std::collections::VecDeque::<[u8; 32]>::new();
    let mut tx_fetch_queued = std::collections::HashSet::<[u8; 32]>::new();
    let mut last_tx_fetch: Option<Instant> = None;
    // Head announcements: every new head goes to this peer as
    // `Inventory(BLOCK)` (java `AdvService`), so it can fetch the block at
    // once instead of polling for it. Woken by the node's applied-block
    // events; the devnet-fast build keeps its own 100 ms look.
    let announce = server.head_events.is_some() || cfg!(feature = "devnet-fast");
    let mut head_rx = server.head_events.as_ref().map(|b| b.subscribe_heads());
    // The peer as our drivers name it (its advertised host:port), to tell
    // whether a block came from it.
    let peer_key = conn
        .peer_hello()
        .and_then(|h| h.from.as_ref())
        .map(|f| format!("{}:{}", String::from_utf8_lossy(&f.address), f.port));
    // The head last looked at (the Hello told the peer about the first),
    // the head last announced, and the ids already announced here.
    let mut considered_head = hello_head_num;
    let mut announced_head = hello_head_num;
    let mut announced_ids = std::collections::HashSet::<[u8; 32]>::new();
    let mut announced_order = std::collections::VecDeque::<[u8; 32]>::new();
    let mut head_rechecks: u32 = 0;
    loop {
        if announce {
            let head = server.head_number();
            if head != considered_head {
                considered_head = head;
                head_rechecks = 0;
                let id = server.head_block_id();
                let from_this_peer = match (&server.tip_sources, &peer_key) {
                    (Some(sources), Some(key)) => {
                        sources.tip_source(id.as_bytes()).as_deref() == Some(key.as_str())
                    }
                    _ => false,
                };
                if !from_this_peer && announced_ids.insert(*id.as_bytes()) {
                    announced_order.push_back(*id.as_bytes());
                    if announced_order.len() > ANNOUNCED_KEPT {
                        if let Some(old) = announced_order.pop_front() {
                            announced_ids.remove(&old);
                        }
                    }
                    conn.send_frame(Frame {
                        ty: MessageType::Inventory,
                        payload: Bytes::from(
                            tron_proto::Inventory {
                                r#type: tron_proto::inventory::InventoryType::Block as i32,
                                ids: vec![id.as_bytes().to_vec()],
                            }
                            .encode_to_vec(),
                        ),
                    })
                    .await
                    .map_err(|e| format!("head announcement: {e}"))?;
                    announced_head = head;
                    debug!(%peer_addr, head, "announced new head");
                }
            } else if head_rechecks > 0 {
                head_rechecks -= 1;
            }
        }

        if !tx_fetch_queue.is_empty()
            && last_tx_fetch.map_or(true, |t| t.elapsed() >= TX_FETCH_INTERVAL)
        {
            let mut ids = Vec::new();
            while ids.len() < TX_FETCH_BATCH {
                let Some(id) = tx_fetch_queue.pop_front() else { break; };
                tx_fetch_queued.remove(&id);
                if server.mempool.as_ref().map_or(false, |mp| mp.get(&id).is_some()) {
                    continue;
                }
                ids.push(id.to_vec());
            }
            if !ids.is_empty() {
                let count = ids.len();
                conn.send_frame(Frame {
                    ty: MessageType::FetchInvData,
                    payload: Bytes::from(tron_proto::Inventory {
                        r#type: tron_proto::inventory::InventoryType::Trx as i32,
                        ids,
                    }.encode_to_vec()),
                }).await.map_err(|e| format!("request inbound tx bodies: {e}"))?;
                last_tx_fetch = Some(Instant::now());
                debug!(count, "requested inbound transaction bodies");
            }
        }

        if last_inbound.elapsed() > KEEPALIVE_INBOUND_DEADLINE {
            debug!(%peer_addr, "inbound peer silent past keepalive deadline; dropping");
            return Ok(());
        }
        if last_ping.elapsed() >= KEEPALIVE_INTERVAL {
            let ping = tron_proto::libp2p::KeepAliveMessage {
                timestamp: tron_net::keepalive::keepalive_timestamp_ms(),
            };
            conn.send_frame(Frame {
                ty: MessageType::Libp2pKeepAlivePing,
                payload: Bytes::from(ping.encode_to_vec()),
            })
            .await
            .map_err(|e| format!("send keepalive ping: {e}"))?;
            last_ping = Instant::now();
        }

        let mut read_timeout = if cfg!(feature="devnet-fast") {
            Duration::from_millis(100)
        } else {
            KEEPALIVE_INTERVAL
        };
        if !tx_fetch_queue.is_empty() {
            let remaining = last_tx_fetch.map_or(Duration::ZERO,
                |t| TX_FETCH_INTERVAL.saturating_sub(t.elapsed()));
            read_timeout = read_timeout.min(remaining);
        }
        if head_rechecks > 0 {
            read_timeout = read_timeout.min(HEAD_RECHECK_INTERVAL);
        }
        // A head event wakes the loop to announce (reading a frame is
        // cancel-safe: the codec keeps a partly read frame buffered).
        let read = tokio::select! {
            r = tokio::time::timeout(read_timeout, conn.next_frame()) => r,
            open = next_head_event(&mut head_rx) => {
                if open {
                    head_rechecks = HEAD_RECHECKS;
                } else {
                    head_rx = None;
                }
                continue;
            }
        };
        let frame = match read {
            Ok(Ok(Some(f))) => f,
            Ok(Ok(None)) => {
                debug!(%peer_addr, "inbound peer closed connection");
                return Ok(());
            }
            Ok(Err(e)) => return Err(format!("read: {e}")),
            Err(_) => continue, // read timeout → loop to tick keepalive
        };
        last_inbound = Instant::now();

        match frame.ty {
            MessageType::Libp2pKeepAlivePing => {
                let pong = tron_proto::libp2p::KeepAliveMessage {
                    timestamp: tron_net::keepalive::keepalive_timestamp_ms(),
                };
                conn.send_frame(Frame {
                    ty: MessageType::Libp2pKeepAlivePong,
                    payload: Bytes::from(pong.encode_to_vec()),
                })
                .await
                .map_err(|e| format!("send keepalive pong: {e}"))?;
            }
            MessageType::Libp2pKeepAlivePong | MessageType::P2pPong => {}
            MessageType::SyncBlockChain => {
                // The peer wants to catch up FROM us: it sent its chain locator
                // and expects our `BlockChainInventory` of ids past the shared
                // block. Identical logic to the outbound dispatch loop.
                let inv = match tron_proto::BlockInventory::decode(frame.payload) {
                    Ok(i) => i,
                    Err(e) => {
                        // No reply is possible, and the peer waits for one:
                        // java-tron's `PeerStatusCheck` disconnects with
                        // TIME_OUT when a SyncBlockChain goes unanswered
                        // (10 s from 4.8.3). java itself raises BAD_MESSAGE
                        // and disconnects here; never drop the request
                        // silently.
                        debug!(%peer_addr, error = %e,
                            "undecodable inbound SyncBlockChain; disconnecting");
                        return Ok(());
                    }
                };
                let (ids, remain) = match &server.block_index {
                    Some(bi) => serve_sync_block_chain_ids(
                        &BlockIndexStore::new(bi.clone()),
                        server.head_number(),
                        &inv.ids,
                    ),
                    None => (Vec::new(), 0),
                };
                // Empty ids means the peer's locator shares no block with our
                // main chain. java-tron's `SyncBlockChainMsgHandler` never replies
                // with an empty `BlockChainInventory` in this case — `getLostBlockIds`
                // throws (`SYNC_FAILED`) and the peer is disconnected with
                // `INCOMPATIBLE_CHAIN`. A java peer that DID receive an empty
                // inventory would reject it in `ChainInventoryMsgHandler.check()`
                // ("blockIds is empty") with `BAD_MESSAGE` and drop us. Mirror java:
                // close the connection instead of emitting an inventory it refuses.
                if ids.is_empty() {
                    debug!(%peer_addr, "inbound SyncBlockChain shares no common block; disconnecting");
                    return Ok(());
                }
                // "That is all I have" below the head we announced on this
                // connection is refused by java-tron 4.8.3
                // (`ChainInventoryMsgHandler.check`, SYNC_FAIL). It can only
                // arise when we cannot serve up to that head — an index gap,
                // or a reorg that lowered it — so close and let the peer
                // reconnect to a fresh Hello rather than send it.
                // A head announced after the Hello counts too, less the one
                // block java allows an announcement to run ahead.
                let announced_head_num = if announce {
                    hello_head_num.max(announced_head - 1)
                } else {
                    hello_head_num
                };
                if chain_inventory_ends_below_announced_head(&ids, remain, announced_head_num) {
                    debug!(%peer_addr, announced_head_num,
                        last = ids.last().map(|l| l.num()),
                        "cannot serve sync up to the announced head; disconnecting");
                    return Ok(());
                }
                let reply = tron_net::sync::chain_inventory_from_ids(&ids, remain);
                tron_net::sync::send_chain_inventory(&mut conn, &reply)
                    .await
                    .map_err(|e| format!("send_chain_inventory: {e}"))?;
                server.note_served();
                debug!(%peer_addr, served = ids.len(), remain, "served SyncBlockChain");
            }
            MessageType::Inventory => {
                // An inbound peer can submit transactions even if it only
                // downloads blocks from us. A producer may have no other
                // outbound connection to that peer.
                if let (Some(mp), Ok(inv)) = (
                    server.mempool.as_ref(),
                    tron_proto::Inventory::decode(frame.payload.as_ref()),
                ) {
                    if inv.r#type == tron_proto::inventory::InventoryType::Trx as i32 {
                        for raw in inv.ids {
                            let Ok(id) = <[u8; 32]>::try_from(raw.as_slice()) else { continue; };
                            if tx_fetch_queue.len() >= TX_FETCH_QUEUE_CAP { break; }
                            if mp.get(&id).is_none() && tx_fetch_queued.insert(id) {
                                tx_fetch_queue.push_back(id);
                            }
                        }
                    }
                }
            }
            MessageType::Trx => {
                if let Some(mp)=server.mempool.as_ref() {
                    let outcome=mp.submit(&frame.payload);
                    debug!(?outcome, "inbound transaction admission");
                }
            }
            MessageType::Trxs => {
                if let (Some(mp),Ok(batch))=(server.mempool.as_ref(),
                    tron_proto::Transactions::decode(frame.payload.as_ref())) {
                    for tx in batch.transactions.into_iter().take(TX_FETCH_BATCH) {
                        let outcome=mp.submit(&tx.encode_to_vec());
                        debug!(?outcome, "inbound transaction admission");
                    }
                }
            }
            MessageType::FetchInvData => {
                #[cfg(test)]
                if let Ok(inv) = tron_proto::Inventory::decode(frame.payload.as_ref()) {
                    let mut log = server.fetch_log.lock().unwrap();
                    for id in inv.ids {
                        log.push((peer_addr.to_string(), id));
                    }
                }
                // The peer asks for the actual block (or tx) bodies. Served from
                // the BlockStore / mempool, shared with the outbound path.
                serve_tx_fetch_inv_data(
                    &mut conn,
                    frame.payload,
                    server.mempool.as_deref(),
                    Some(&server.blocks),
                    peer_addr,
                )
                .await?;
                server.note_served();
                debug!(%peer_addr, "served FetchInvData");
            }
            MessageType::P2pDisconnect | MessageType::Libp2pDisconnect => {
                debug!(%peer_addr, "inbound peer disconnected");
                return Ok(());
            }
            // Block announcements from a peer we serve are
            // not needed for the sync-from-us role — our outbound dialers handle
            // pulling new data. Ignore them (don't drop the peer).
            other => {
                debug!(%peer_addr, ty = ?other, "inbound: ignoring non-serving frame");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tron_chainbase::{BlockStore, MemBackend};
    use tron_net::{HelloInputs, Libp2pHelloInputs};
    use tron_proto::block_header::Raw as BlockHeaderRaw;
    use tron_proto::{Block, BlockHeader};
    use tron_types::{genesis_block_id, mainnet_inputs};

    fn block_id(num: i64) -> BlockId {
        let mut raw = [0u8; 32];
        raw[..8].copy_from_slice(&(num as u64).to_be_bytes());
        // Vary the hash tail so distinct numbers get distinct ids.
        raw[8] = (num & 0xff) as u8;
        raw[9] = ((num >> 8) & 0xff) as u8;
        raw[31] = 0xab;
        BlockId::from_raw(raw)
    }

    fn mk_block(num: i64) -> Block {
        Block {
            block_header: Some(BlockHeader {
                raw_data: Some(BlockHeaderRaw {
                    number: num,
                    ..Default::default()
                }),
                witness_signature: Vec::new(),
                pq_auth_sig: None,
            }),
            transactions: Vec::new(),
        }
    }

    const HEAD: i64 = 10;

    /// Build an `InboundServer` backed by an in-memory `1..=HEAD` chain.
    fn test_server() -> Arc<InboundServer> {
        test_server_holding(1..=HEAD)
    }

    /// As [`test_server`], but holding only the blocks in `held` while the
    /// head pointer still says `HEAD`.
    fn test_server_holding(held: impl IntoIterator<Item = i64>) -> Arc<InboundServer> {
        let bi_be: Arc<dyn KvBackend> = Arc::new(MemBackend::new());
        let blocks_be: Arc<dyn KvBackend> = Arc::new(MemBackend::new());
        let dp_be: Arc<dyn KvBackend> = Arc::new(MemBackend::new());
        let bi = BlockIndexStore::new(bi_be.clone());
        let bs = BlockStore::new(blocks_be.clone());
        let dp = DynamicPropertiesStore::new(dp_be.clone());
        for num in held {
            let id = block_id(num);
            bi.put(&id).unwrap();
            bs.put(&id, &mk_block(num)).unwrap();
        }
        dp.save_latest_block_header_number(HEAD);
        dp.save_latest_block_header_hash(block_id(HEAD).as_bytes());
        dp.save_latest_solidified_block_num(HEAD - 3);
        Arc::new(InboundServer::new(
            Some(bi_be),
            blocks_be,
            dp_be,
            None,
            genesis_block_id(&mainnet_inputs()),
            18_888,
            None,
            30,
        ))
    }

    /// Drive the full java-tron-compatible client protocol over `conn` and
    /// assert we sync blocks `3..=HEAD` from the server.
    async fn drive_client<S>(conn: &mut PeerConnection<S>)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let genesis = genesis_block_id(&mainnet_inputs());
        let ts = now_ms();
        let from = Endpoint {
            address: b"127.0.0.1".to_vec(),
            address_ipv6: Vec::new(),
            port: 18_888,
            node_id: random_node_id(),
        };
        conn.libp2p_handshake(Libp2pHelloInputs {
            from: from.clone(),
            network_id: NETWORK_ID_MAINNET,
            version: LIBP2P_VERSION,
            timestamp_ms: ts,
        })
        .await
        .expect("client libp2p handshake");
        let outcome = conn
            .handshake(HelloInputs {
                from,
                version: MAINNET_P2P_VERSION,
                timestamp_ms: ts,
                genesis,
                solid: block_id(3),
                head: block_id(3),
                node_type: 0,
                lowest_block_num: 1,
                code_version: b"test-client",
            })
            .await
            .expect("client app handshake");
        assert_eq!(
            outcome
                .hello()
                .expect("server reciprocal Hello")
                .head_block_id
                .as_ref()
                .unwrap()
                .number,
            HEAD,
        );
        let locator = vec![block_id(3), block_id(2), block_id(1)];
        tron_net::sync::send_sync_request(conn, &locator)
            .await
            .expect("send sync request");
        let inv = tron_net::sync::recv_chain_inventory(conn)
            .await
            .expect("recv chain inventory");
        assert_eq!(inv.ids.first().unwrap().number, 3);
        assert_eq!(inv.ids.last().unwrap().number, HEAD);
        assert_eq!(inv.ids.len(), (HEAD - 3 + 1) as usize);
        let fetch_ids: Vec<Vec<u8>> = inv.ids.iter().map(|b| b.hash.clone()).collect();
        tron_net::sync::send_fetch_inv_data(conn, &fetch_ids)
            .await
            .expect("send fetch inv data");
        for expect_num in 3..=HEAD {
            let blk = tron_net::sync::recv_block(conn).await.expect("recv block");
            assert_eq!(blk.block_header.unwrap().raw_data.unwrap().number, expect_num);
        }
    }

    /// Real-TCP path: bind an ephemeral port, run the accept loop, and have a
    /// client connect over a genuine `TcpStream` and sync — exactly what a
    /// java-tron deployment dialing us will do.
    #[tokio::test]
    async fn inbound_listener_serves_a_real_tcp_peer() {
        let server = test_server();
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_sd_tx, sd_rx) = tokio::sync::broadcast::channel::<()>(1);
        let srv = server.clone();
        let accept = tokio::spawn(async move { accept_loop(srv, listener, sd_rx).await });

        let stream = tokio::net::TcpStream::connect(addr).await.unwrap();
        let mut conn = PeerConnection::new(stream);
        drive_client(&mut conn).await;
        assert_eq!(server.inbound.load(Ordering::Relaxed), 1, "one inbound peer tracked");

        drop(conn);
        drop(_sd_tx); // close shutdown channel → accept loop exits
        accept.abort();
    }

    /// Sockets that arrive back to back must not get past the cap together:
    /// the count is taken in the accept loop itself, before the connection's
    /// task has had a chance to run.
    #[tokio::test]
    async fn connections_arriving_together_do_not_exceed_the_cap() {
        const CAP: usize = 2;
        let mut server = test_server();
        Arc::get_mut(&mut server).unwrap().max_inbound = CAP;
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (_sd_tx, sd_rx) = tokio::sync::broadcast::channel::<()>(1);

        // All sockets are connected (they sit in the listen backlog) before
        // the accept loop takes its first one.
        let mut clients = Vec::new();
        for _ in 0..8 {
            clients.push(tokio::net::TcpStream::connect(addr).await.unwrap());
        }
        let srv = server.clone();
        let accept = tokio::spawn(async move { accept_loop(srv, listener, sd_rx).await });

        // A refused socket is closed by the server: reading it ends. The ones
        // let in stay open waiting for our Hello.
        let mut refused = 0;
        for client in &mut clients {
            let mut byte = [0u8; 1];
            let read = tokio::time::timeout(
                std::time::Duration::from_millis(500),
                tokio::io::AsyncReadExt::read(client, &mut byte),
            )
            .await;
            if matches!(read, Ok(Ok(0)) | Ok(Err(_))) {
                refused += 1;
            }
        }
        assert_eq!(server.inbound.load(Ordering::Relaxed), CAP);
        assert_eq!(refused, clients.len() - CAP);
        accept.abort();
    }

    /// End-to-end proof that a peer can sync FROM us. The client side drives the
    /// SAME `PeerConnection` handshake + `tron_net::sync` client functions the
    /// outbound dialer uses against real java-tron — so if it can handshake and
    /// pull a block range from our inbound server, a java-tron deployment can too.
    #[tokio::test]
    async fn inbound_peer_handshakes_and_syncs_blocks_from_us() {
        let server = test_server();
        // In-memory duplex stands in for the accepted TCP socket.
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let srv = server.clone();
        let server_task =
            tokio::spawn(async move { serve_inbound_peer(&srv, server_io, "test-client").await });

        let mut conn = PeerConnection::new(client_io);
        drive_client(&mut conn).await;

        drop(conn);
        let _ = server_task.await;
    }

    /// A peer whose locator shares no block with our main chain must NOT receive
    /// an empty `BlockChainInventory` (java-tron's `ChainInventoryMsgHandler`
    /// rejects an empty inventory with `BAD_MESSAGE`). Mirror java's
    /// `SyncBlockChainMsgHandler`, which disconnects instead. We assert the
    /// connection is closed with no inventory frame on the wire.
    #[tokio::test]
    async fn inbound_no_common_block_disconnects_without_empty_inventory() {
        let server = test_server();
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let srv = server.clone();
        let server_task =
            tokio::spawn(async move { serve_inbound_peer(&srv, server_io, "fork-peer").await });

        let genesis = genesis_block_id(&mainnet_inputs());
        let ts = now_ms();
        let from = Endpoint {
            address: b"127.0.0.1".to_vec(),
            address_ipv6: Vec::new(),
            port: 18_888,
            node_id: random_node_id(),
        };
        let mut conn = PeerConnection::new(client_io);
        conn.libp2p_handshake(Libp2pHelloInputs {
            from: from.clone(),
            network_id: NETWORK_ID_MAINNET,
            version: LIBP2P_VERSION,
            timestamp_ms: ts,
        })
        .await
        .expect("client libp2p handshake");
        conn.handshake(HelloInputs {
            from,
            version: MAINNET_P2P_VERSION,
            timestamp_ms: ts,
            genesis,
            solid: genesis,
            head: genesis,
            node_type: 0,
            lowest_block_num: 0,
            code_version: b"test-client",
        })
        .await
        .expect("client app handshake");

        // Locator entries that exist at NO number on the server's 1..=HEAD chain
        // (numbers above HEAD), so there's no common ancestor.
        let locator = vec![block_id(HEAD + 5), block_id(HEAD + 4)];
        tron_net::sync::send_sync_request(&mut conn, &locator)
            .await
            .expect("send sync request");

        // The server must close WITHOUT sending a (BlockChain)Inventory frame.
        // A clean EOF surfaces as PeerClosed; never a decoded inventory.
        match tron_net::sync::recv_chain_inventory(&mut conn).await {
            Err(tron_net::SyncError::PeerClosed) => {}
            Err(tron_net::SyncError::Frame(_)) => {}
            other => panic!("expected peer close, got {other:?}"),
        }

        drop(conn);
        let _ = server_task.await;
    }

    /// Run the client side of both handshakes and return the two endpoints
    /// the server named itself with: libp2p Hello first, application Hello
    /// second.
    async fn client_handshake<S>(conn: &mut PeerConnection<S>) -> (Endpoint, Endpoint)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let genesis = genesis_block_id(&mainnet_inputs());
        let ts = now_ms();
        let from = Endpoint {
            address: b"127.0.0.1".to_vec(),
            address_ipv6: Vec::new(),
            port: 18_888,
            node_id: random_node_id(),
        };
        let libp2p_hello = conn
            .libp2p_handshake(Libp2pHelloInputs {
                from: from.clone(),
                network_id: NETWORK_ID_MAINNET,
                version: LIBP2P_VERSION,
                timestamp_ms: ts,
            })
            .await
            .expect("client libp2p handshake");
        let outcome = conn
            .handshake(HelloInputs {
                from,
                version: MAINNET_P2P_VERSION,
                timestamp_ms: ts,
                genesis,
                solid: block_id(3),
                head: block_id(3),
                node_type: 0,
                lowest_block_num: 1,
                code_version: b"test-client",
            })
            .await
            .expect("client app handshake");
        let app_hello = outcome.hello().expect("server reciprocal Hello").clone();
        assert_eq!(app_hello.head_block_id.as_ref().unwrap().number, HEAD);
        (
            libp2p_hello.from.expect("libp2p Hello names an endpoint"),
            app_hello.from.expect("app Hello names an endpoint"),
        )
    }

    /// What java-tron's `NetUtil.validNode` demands of an endpoint: 64-byte
    /// node id, port `1..=65535`, IPv4 text matching `PATTERN_IPv4`.
    fn assert_java_accepts_endpoint(ep: &Endpoint) {
        assert_eq!(ep.node_id.len(), 64, "node id length");
        assert!((1..=65_535).contains(&ep.port), "port {}", ep.port);
        let host = std::str::from_utf8(&ep.address).expect("ascii address");
        assert!(tron_net::is_valid_advertise_ipv4(host), "address {host:?}");
        assert!(ep.address_ipv6.is_empty());
    }

    /// The responder binds `0.0.0.0` but must never name it: a java peer's
    /// libp2p `Message.parse` rejects such a Hello (BAD_MESSAGE) and from
    /// 4.8.3 the application Hello is held to the same rule, plus the two
    /// must carry one node id (`UNEXPECTED_IDENTITY` otherwise).
    #[tokio::test]
    async fn inbound_hellos_name_a_valid_endpoint_with_one_node_id() {
        let server = test_server();
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let srv = server.clone();
        let server_task =
            tokio::spawn(async move { serve_inbound_peer(&srv, server_io, "hello-peer").await });

        let mut conn = PeerConnection::new(client_io);
        let (libp2p_from, app_from) = client_handshake(&mut conn).await;
        assert_java_accepts_endpoint(&libp2p_from);
        assert_java_accepts_endpoint(&app_from);
        assert_eq!(libp2p_from.address, b"127.0.0.1".to_vec(), "default advertise address");
        assert_eq!(libp2p_from.port, 18_888);
        assert_eq!(libp2p_from, app_from, "one endpoint, one node id, in both Hellos");

        drop(conn);
        let _ = server_task.await;
    }

    #[tokio::test]
    async fn inbound_hellos_name_the_configured_advertise_host() {
        let server = Arc::try_unwrap(test_server())
            .ok()
            .unwrap()
            .with_advertise_host("203.0.113.7")
            // The bind address is not an advertise address; it is ignored.
            .with_advertise_host("0.0.0.0");
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let server_task = tokio::spawn(async move {
            serve_inbound_peer(&server, server_io, "configured-host-peer").await
        });

        let mut conn = PeerConnection::new(client_io);
        let (libp2p_from, app_from) = client_handshake(&mut conn).await;
        assert_java_accepts_endpoint(&libp2p_from);
        assert_eq!(libp2p_from.address, b"203.0.113.7".to_vec());
        assert_eq!(libp2p_from, app_from);

        drop(conn);
        let _ = server_task.await;
    }

    /// Expect the server to close the connection without ever putting a
    /// `BlockChainInventory` on the wire.
    async fn assert_closed_without_inventory<S>(conn: &mut PeerConnection<S>)
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let reply = tokio::time::timeout(
            Duration::from_secs(5),
            tron_net::sync::recv_chain_inventory(conn),
        )
        .await
        .expect("server must close promptly, not leave the request unanswered");
        match reply {
            Err(tron_net::SyncError::PeerClosed) => {}
            Err(tron_net::SyncError::Frame(_)) => {}
            other => panic!("expected peer close, got {other:?}"),
        }
    }

    /// Our Hello announced `HEAD`, but the index stops at 5 (6..HEAD-1 are
    /// missing). The walk from the peer's block 3 ends at 5 with nothing more
    /// to offer — "remain 0" three blocks in, five short of the announced
    /// head. java-tron 4.8.3 answers that with SYNC_FAIL
    /// (`ChainInventoryMsgHandler.check`: "lastNum 5 (remainNum=0) is below
    /// hello head 10"); we close instead of sending it.
    #[tokio::test]
    async fn inbound_terminal_reply_below_announced_head_disconnects() {
        let server = test_server_holding((1..=5).chain([HEAD]));
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let srv = server.clone();
        let server_task =
            tokio::spawn(async move { serve_inbound_peer(&srv, server_io, "gap-peer").await });

        let mut conn = PeerConnection::new(client_io);
        client_handshake(&mut conn).await;
        let locator = vec![block_id(1), block_id(2), block_id(3)];
        tron_net::sync::send_sync_request(&mut conn, &locator)
            .await
            .expect("send sync request");
        assert_closed_without_inventory(&mut conn).await;

        drop(conn);
        let _ = server_task.await;
    }

    /// A block being applied is indexed before the head moves to it. A
    /// locator naming it, with an earlier block we share, is answered from
    /// that block up to our head and the connection stays: a second
    /// request on it is answered too.
    #[tokio::test]
    async fn inbound_locator_naming_a_block_being_applied_is_answered() {
        // Index holds HEAD+1, the head pointer still says HEAD.
        let server = test_server_holding(1..=HEAD + 1);
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let srv = server.clone();
        let server_task =
            tokio::spawn(async move { serve_inbound_peer(&srv, server_io, "applying-peer").await });
        let mut conn = PeerConnection::new(client_io);
        client_handshake(&mut conn).await;
        let wait = Duration::from_secs(5);
        let locator = vec![block_id(3), block_id(HEAD - 1), block_id(HEAD + 1)];
        tron_net::sync::send_sync_request(&mut conn, &locator).await.expect("send sync request");
        let inv = tokio::time::timeout(wait, tron_net::sync::recv_chain_inventory(&mut conn))
            .await.expect("an answer within 5 s").expect("a chain inventory");
        let nums: Vec<i64> = inv.ids.iter().map(|b| b.number).collect();
        assert_eq!(nums, vec![HEAD - 1, HEAD], "from the shared block at or below our head to it");
        assert_eq!(inv.remain_num, 0);
        // Still connected: the next request on this connection is answered.
        tron_net::sync::send_sync_request(&mut conn, &[block_id(HEAD)]).await.expect("send again");
        let inv = tokio::time::timeout(wait, tron_net::sync::recv_chain_inventory(&mut conn))
            .await.expect("an answer within 5 s").expect("a chain inventory");
        assert_eq!(inv.ids.iter().map(|b| b.number).collect::<Vec<_>>(), vec![HEAD]);
        drop(conn);
        let _ = server_task.await;
    }

    /// A SyncBlockChain we cannot decode gets no reply, and the peer waits
    /// for one until its own timeout (java `PeerStatusCheck`, TIME_OUT). It
    /// is answered with a disconnect, never dropped silently.
    #[tokio::test]
    async fn inbound_undecodable_sync_request_disconnects() {
        let server = test_server();
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let srv = server.clone();
        let server_task =
            tokio::spawn(async move { serve_inbound_peer(&srv, server_io, "garbage-peer").await });

        let mut conn = PeerConnection::new(client_io);
        client_handshake(&mut conn).await;
        // Field 1, length-delimited, declaring more bytes than follow.
        conn.send_frame(Frame {
            ty: MessageType::SyncBlockChain,
            payload: Bytes::from_static(&[0x0a, 0x7f, 0x01]),
        })
        .await
        .expect("send malformed sync request");
        assert_closed_without_inventory(&mut conn).await;

        drop(conn);
        let _ = server_task.await;
    }
    #[cfg(feature="devnet-fast")]
    #[tokio::test]
    async fn private_peer_receives_new_head_after_initial_sync() {
        let server=test_server();
        let (client_io,server_io)=tokio::io::duplex(1<<16);
        let srv=server.clone();
        let task=tokio::spawn(async move {serve_inbound_peer(&srv,server_io,"live-private").await});
        let mut conn=PeerConnection::new(client_io);
        drive_client(&mut conn).await;
        let next=block_id(HEAD+1);
        BlockStore::new(server.blocks.clone()).put(&next,&mk_block(HEAD+1)).unwrap();
        BlockIndexStore::new(server.block_index.as_ref().unwrap().clone()).put(&next).unwrap();
        DynamicPropertiesStore::new(server.dyn_props.clone()).save_latest_block_header_number(HEAD+1);
        let frame=tokio::time::timeout(Duration::from_secs(2),conn.next_frame()).await.unwrap().unwrap().unwrap();
        assert_eq!(frame.ty,MessageType::Inventory);
        let inv=tron_proto::Inventory::decode(frame.payload).unwrap();
        assert_eq!(inv.r#type,tron_proto::inventory::InventoryType::Block as i32);
        assert_eq!(inv.ids,vec![next.as_bytes().to_vec()]);
        drop(conn);task.await.unwrap().unwrap();
    }

    #[tokio::test]
    async fn inbound_transaction_fetches_batch_bursts_under_peer_rate_limit() {
        let mut server = Arc::try_unwrap(test_server()).ok().unwrap();
        server.mempool = Some(TxMempool::new_arc(Default::default()));
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let task = tokio::spawn(async move {
            serve_inbound_peer(&server, server_io, "tx-burst-peer").await
        });
        let mut conn = PeerConnection::new(client_io);
        drive_client(&mut conn).await;
        let limiter = crate::p2p_rate_limiter::P2pRateLimiter::new();
        limiter.register(MessageType::FetchInvData.as_byte(), 3.0);
        let advertise = |ids| Frame {
            ty: MessageType::Inventory,
            payload: Bytes::from(tron_proto::Inventory {
                r#type: tron_proto::inventory::InventoryType::Trx as i32, ids,
            }.encode_to_vec()),
        };
        conn.send_frame(advertise(vec![vec![1; 32]])).await.unwrap();
        let first = tokio::time::timeout(Duration::from_secs(2), conn.next_frame())
            .await.unwrap().unwrap().unwrap();
        assert_eq!(first.ty, MessageType::FetchInvData);
        assert!(limiter.try_acquire(first.ty.as_byte()));
        assert_eq!(tron_proto::Inventory::decode(first.payload).unwrap().ids, vec![vec![1;32]]);
        // Distinct advertisements arrive together after the first permit was
        // consumed. The next request must wait, batch, and deduplicate them.
        conn.send_frame(advertise(vec![vec![2;32]])).await.unwrap();
        conn.send_frame(advertise(vec![vec![2;32], vec![3;32]])).await.unwrap();
        let second = tokio::time::timeout(Duration::from_secs(2), conn.next_frame())
            .await.unwrap().unwrap().unwrap();
        assert_eq!(second.ty, MessageType::FetchInvData);
        assert!(limiter.try_acquire(second.ty.as_byte()), "peer must accept the second fetch");
        assert_eq!(tron_proto::Inventory::decode(second.payload).unwrap().ids,
            vec![vec![2;32], vec![3;32]]);
        drop(conn);
        task.await.unwrap().unwrap();
    }

    /// A transfer signed by key `n` of its own (so no sender cap is met),
    /// with `memo` bytes of note to give it weight; its bytes and txid.
    fn weighted_transfer(n: u16, memo: usize) -> (Vec<u8>, [u8; 32]) {
        use tron_proto::transaction::{contract::ContractType, Contract, Raw};
        let now_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH).unwrap().as_millis() as i64;
        let transfer = tron_proto::TransferContract {
            owner_address: [&[0x41u8][..], &[n as u8; 20][..]].concat(),
            to_address: [&[0x41u8][..], &[0xee; 20][..]].concat(),
            amount: 1 + n as i64,
        };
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
                data: vec![0x6d; memo],
                expiration: now_ms + 60_000,
                timestamp: now_ms,
                ..Default::default()
            }),
            ..Default::default()
        };
        let mut key = [0u8; 32];
        key[0] = 0x20;
        key[30..].copy_from_slice(&(n + 1).to_be_bytes());
        tron_types::sign_transaction(&mut tx, &key).unwrap();
        let raw = tx.encode_to_vec();
        let id = tron_types::tx_id_from_tx_bytes(&raw).unwrap();
        (raw, id)
    }

    fn trx_inventory(ty: MessageType, ids: Vec<Vec<u8>>) -> Frame {
        Frame {
            ty,
            payload: Bytes::from(tron_proto::Inventory {
                r#type: tron_proto::inventory::InventoryType::Trx as i32, ids,
            }.encode_to_vec()),
        }
    }

    /// A burst of 1000 advertised transactions is asked for in one fetch
    /// (java `MAX_TRX_FETCH_PER_PEER`), not ten paced 400 ms apart; the
    /// next advertisement in a fetch of its own, nothing of either lost.
    #[tokio::test]
    async fn a_thousand_advertised_transactions_are_fetched_in_one_request() {
        let mut server = Arc::try_unwrap(test_server()).ok().unwrap();
        server.mempool = Some(TxMempool::new_arc(Default::default()));
        let (client_io, server_io) = tokio::io::duplex(1 << 20);
        let task = tokio::spawn(async move {
            serve_inbound_peer(&server, server_io, "tx-thousand-peer").await
        });
        let mut conn = PeerConnection::new(client_io);
        drive_client(&mut conn).await;
        let id = |k: u32| [&k.to_be_bytes()[..], &[0x5a; 28][..]].concat();
        let first: Vec<Vec<u8>> = (0..1000).map(id).collect();
        conn.send_frame(trx_inventory(MessageType::Inventory, first.clone())).await.unwrap();
        let fetch = tokio::time::timeout(Duration::from_secs(2), conn.next_frame())
            .await.unwrap().unwrap().unwrap();
        assert_eq!(fetch.ty, MessageType::FetchInvData);
        assert_eq!(tron_proto::Inventory::decode(fetch.payload).unwrap().ids, first);
        let next: Vec<Vec<u8>> = (1000..1500).map(id).collect();
        conn.send_frame(trx_inventory(MessageType::Inventory, next.clone())).await.unwrap();
        let fetch = tokio::time::timeout(Duration::from_secs(2), conn.next_frame())
            .await.unwrap().unwrap().unwrap();
        assert_eq!(fetch.ty, MessageType::FetchInvData);
        assert_eq!(tron_proto::Inventory::decode(fetch.payload).unwrap().ids, next);
        drop(conn);
        task.await.unwrap().unwrap();
    }

    /// Both ends of a fetch of 1000: the serving side answers it in `Trxs`
    /// batches split by bytes (java `FetchInvDataMsgHandler.MAX_SIZE`,
    /// 1 MB), each transaction once; the asking side admits every
    /// transaction of every batch — none of a batch past its first 100
    /// left out. Checked by txid.
    #[tokio::test]
    async fn a_fetch_of_a_thousand_split_by_bytes_is_admitted_whole() {
        let source = TxMempool::new(Default::default());
        let mut asked = Vec::new();
        for n in 0..1000u16 {
            let (raw, id) = weighted_transfer(n, 1500);
            assert_eq!(source.submit(&raw).unwrap(), id);
            asked.push(id);
        }
        let (us_io, peer_io) = tokio::io::duplex(8 << 20);
        let mut us = PeerConnection::new(us_io);
        let mut peer = PeerConnection::new(peer_io);
        let fetch = trx_inventory(MessageType::FetchInvData, asked.iter().map(|i| i.to_vec()).collect());
        crate::sync::serve_tx_fetch_inv_data(&mut us, fetch.payload, Some(&source), None, "asking-peer")
            .await.unwrap();
        drop(us);
        let mut batches = Vec::new();
        while let Some(frame) = tokio::time::timeout(Duration::from_secs(5), peer.next_frame())
            .await.unwrap().unwrap()
        {
            assert_eq!(frame.ty, MessageType::Trxs);
            batches.push(frame);
        }
        assert!(batches.len() >= 2, "1000 transactions of ~1.6 kB are more than one 1 MB batch");
        let mut served = Vec::new();
        for b in &batches {
            let txs = tron_proto::Transactions::decode(b.payload.as_ref()).unwrap().transactions;
            // The batch closes once its transactions pass 1 MB: at most 1 MB
            // and the one that passed it (field framing not counted).
            let largest = txs.iter().map(|t| t.encoded_len()).max().unwrap();
            let carried: usize = txs.iter().map(|t| t.encoded_len()).sum();
            assert!(carried <= 1_000_000 + largest, "a batch carrying {carried} bytes");
            assert!(b.payload.len() < 5 << 20, "a batch of {} bytes", b.payload.len());
            served.extend(txs.iter().map(|t| tron_types::tx_id_from_tx_bytes(&t.encode_to_vec()).unwrap()));
        }
        assert_eq!(served, asked, "every asked transaction served once, in order");
        assert!(batches.iter().any(|b| tron_proto::Transactions::decode(b.payload.as_ref())
            .unwrap().transactions.len() > 100), "a batch over 100 transactions");

        let mut server = Arc::try_unwrap(test_server()).ok().unwrap();
        let mempool = TxMempool::new_arc(Default::default());
        server.mempool = Some(mempool.clone());
        let (client_io, server_io) = tokio::io::duplex(8 << 20);
        let task = tokio::spawn(async move {
            serve_inbound_peer(&server, server_io, "tx-batches-peer").await
        });
        let mut conn = PeerConnection::new(client_io);
        drive_client(&mut conn).await;
        for b in batches {
            conn.send_frame(b).await.unwrap();
        }
        let until = tokio::time::Instant::now() + Duration::from_secs(10);
        while asked.iter().any(|id| mempool.get(id).is_none()) {
            assert!(tokio::time::Instant::now() < until, "admitted {} of 1000",
                asked.iter().filter(|id| mempool.get(id).is_some()).count());
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        drop(conn);
        task.await.unwrap().unwrap();
    }

    // ---- head announcements (private-network builds) ----

    type Events = Arc<tron_rpc::PubSubBroker>;
    type Sources = Arc<crate::sync::SyncLeadership>;

    fn announcing(server: InboundServer) -> (Arc<InboundServer>, Events, Sources) {
        let events = tron_rpc::PubSubBroker::new_arc();
        let sources = Arc::new(crate::sync::SyncLeadership::new());
        let server = server.with_head_announcements(events.clone(), sources.clone());
        (Arc::new(server), events, sources)
    }

    /// Store `block` as the server's new head, as an applied block does.
    fn give(server: &InboundServer, block: &Block) -> BlockId {
        let id = tron_types::block_id_from_block(block).unwrap();
        BlockStore::new(server.blocks.clone()).put(&id, block).unwrap();
        BlockIndexStore::new(server.block_index.as_ref().unwrap().clone()).put(&id).unwrap();
        let dp = DynamicPropertiesStore::new(server.dyn_props.clone());
        dp.save_latest_block_header_number(id.num() as i64);
        dp.save_latest_block_header_hash(id.as_bytes());
        id
    }

    fn head_event(block: &Block) -> tron_rpc::pubsub::HeadEvent {
        let id = tron_types::block_id_from_block(block).unwrap();
        tron_rpc::pubsub::head_event_from_block(block, id.as_bytes())
    }

    /// The next block announcement within `wait`, skipping other frames.
    async fn next_announcement<S>(
        conn: &mut PeerConnection<S>,
        wait: Duration,
    ) -> Option<tron_proto::Inventory>
    where
        S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
    {
        let until = tokio::time::Instant::now() + wait;
        loop {
            let frame = match tokio::time::timeout_at(until, conn.next_frame()).await {
                Ok(Ok(Some(f))) => f,
                _ => return None,
            };
            if frame.ty == MessageType::Inventory {
                return Some(tron_proto::Inventory::decode(frame.payload).unwrap());
            }
        }
    }

    /// A served peer hears of every new head as soon as it is applied — the
    /// applied-block event wakes the connection, no poll — but never of a
    /// block that came from that very peer. An event that arrives before
    /// the store shows the block (a pipelined commit) is still honoured.
    #[tokio::test]
    async fn a_new_head_is_announced_at_once_but_never_to_the_peer_it_came_from() {
        let (server, events, sources) = announcing(Arc::try_unwrap(test_server()).ok().unwrap());
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let srv = server.clone();
        let task = tokio::spawn(async move { serve_inbound_peer(&srv, server_io, "announce-peer").await });
        let mut conn = PeerConnection::new(client_io);
        client_handshake(&mut conn).await;

        // Block HEAD+1 came from this peer (its advertised 127.0.0.1:18888).
        let b1 = mk_block(HEAD + 1);
        let id1 = tron_types::block_id_from_block(&b1).unwrap();
        sources.note_tip_source(*id1.as_bytes(), "127.0.0.1:18888");
        give(&server, &b1);
        events.publish_head(head_event(&b1));
        assert!(
            next_announcement(&mut conn, Duration::from_millis(300)).await.is_none(),
            "a block must not be announced back to the peer it came from"
        );

        // Any other new head goes out at once.
        let mut b2 = mk_block(HEAD + 2);
        b2.block_header.as_mut().unwrap().raw_data.as_mut().unwrap().parent_hash =
            id1.as_bytes().to_vec();
        let asked = Instant::now();
        let id2 = give(&server, &b2);
        events.publish_head(head_event(&b2));
        let inv = next_announcement(&mut conn, Duration::from_secs(2))
            .await
            .expect("the new head is announced");
        assert!(asked.elapsed() < Duration::from_millis(500), "took {:?}", asked.elapsed());
        assert_eq!(inv.r#type, tron_proto::inventory::InventoryType::Block as i32);
        assert_eq!(inv.ids, vec![id2.as_bytes().to_vec()]);

        // Event first, block in the store a little later.
        let b3 = mk_block(HEAD + 3);
        events.publish_head(head_event(&b3));
        tokio::time::sleep(Duration::from_millis(120)).await;
        let id3 = give(&server, &b3);
        let inv = next_announcement(&mut conn, Duration::from_secs(2))
            .await
            .expect("a head committed just after its event is announced");
        assert_eq!(inv.ids, vec![id3.as_bytes().to_vec()]);

        drop(conn);
        let _ = task.await;
    }

    /// Without head announcements (every non-private build) the server
    /// keeps the java-facing behaviour: it serves and announces nothing.
    #[cfg(not(feature = "devnet-fast"))]
    #[tokio::test]
    async fn a_server_without_head_announcements_announces_nothing() {
        let server = test_server();
        let (client_io, server_io) = tokio::io::duplex(1 << 16);
        let srv = server.clone();
        let task = tokio::spawn(async move { serve_inbound_peer(&srv, server_io, "quiet-peer").await });
        let mut conn = PeerConnection::new(client_io);
        client_handshake(&mut conn).await;
        give(&server, &mk_block(HEAD + 1));
        assert!(next_announcement(&mut conn, Duration::from_millis(500)).await.is_none());
        drop(conn);
        let _ = task.await;
    }

    mod at_tip {
        //! Three nodes in one process: a producer P, and a follower A whose
        //! leader is the other follower B. B learns of each block only
        //! some time after P. A must take every new block from P — the
        //! first connection to announce it — within about one round trip,
        //! not from its leader B, and then make P its leader.

        use super::*;
        use crate::sync::{SyncConfig, SyncDriver, SyncLeadership};
        use hex_literal::hex;
        use tron_executor::StateBackends;

        const ALICE: [u8; 21] = hex!("412e988a386a799f506693793c6a5af6b54dfaabfb");
        const ALICE_PRIV: [u8; 32] =
            hex!("1234567890123456789012345678901234567890123456789012345678901234");
        /// How long after P the other follower B has each block.
        const B_LAG: Duration = Duration::from_millis(1500);
        const BLOCK_INTERVAL: Duration = Duration::from_millis(2000);

        fn mem() -> Arc<dyn KvBackend> {
            Arc::new(MemBackend::new())
        }

        fn mem_state() -> StateBackends {
            StateBackends {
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
            }
        }

        /// A chain of `n` signed blocks ending a little before now.
        fn chain(n: i64) -> Vec<Block> {
            let start = now_ms() - 60_000;
            let mut parent = [0u8; 32];
            (1..=n)
                .map(|num| {
                    let mut block = Block {
                        transactions: Vec::new(),
                        block_header: Some(BlockHeader {
                            raw_data: Some(BlockHeaderRaw {
                                timestamp: start + num * 3000,
                                tx_trie_root: tron_types::calc_tx_trie_root(&[])
                                    .map(|h| h.to_vec())
                                    .unwrap_or_default(),
                                parent_hash: parent.to_vec(),
                                number: num,
                                witness_id: 0,
                                witness_address: ALICE.to_vec(),
                                version: 28,
                                account_state_root: Vec::new(),
                            }),
                            witness_signature: Vec::new(),
                            pq_auth_sig: None,
                        }),
                    };
                    tron_types::sign_block(&mut block, &ALICE_PRIV).unwrap();
                    parent = *tron_types::block_id_from_block(&block).unwrap().as_bytes();
                    block
                })
                .collect()
        }

        /// A serving node holding `blocks`, announcing its heads, on a
        /// loopback port. Returns the server, its events and its peer key.
        async fn serving_node(
            blocks: &[Block],
            shutdown: &tokio::sync::broadcast::Sender<()>,
        ) -> (Arc<InboundServer>, Events, String) {
            let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
            let port = listener.local_addr().unwrap().port();
            let server = InboundServer::new(
                Some(mem()),
                mem(),
                mem(),
                None,
                genesis_block_id(&mainnet_inputs()),
                port as i32,
                None,
                8,
            );
            for b in blocks {
                give(&server, b);
            }
            let (server, events, _) = announcing(server);
            tokio::spawn(accept_loop(server.clone(), listener, shutdown.subscribe()));
            (server, events, format!("127.0.0.1:{port}"))
        }

        fn config(peer: &str, blocks: Arc<dyn KvBackend>) -> SyncConfig {
            SyncConfig {
                peers: vec![peer.to_string()],
                max_blocks: None,
                // Re-poll a caught-up peer every 1 s, like the stand.
                tail_interval: Duration::from_millis(250),
                initial_backoff: Duration::from_millis(100),
                blocks_backend: blocks,
                progress_log_interval: 0,
                advertise_port: 18_888,
                tip_test: false,
                p2p_rate_limits: Default::default(),
                fetch_block_timeout: Duration::from_millis(200),
                fetch_inflight_per_peer: 16,
                peer_is_fast_forward: false,
                follow_tip: false,
            }
        }

        #[tokio::test(flavor = "multi_thread", worker_threads = 4)]
        async fn a_follower_takes_each_new_block_from_the_first_node_to_announce_it() {
            let blocks = chain(8);
            let (shutdown, _keep) = tokio::sync::broadcast::channel::<()>(4);
            let (p, p_events, p_key) = serving_node(&blocks[..3], &shutdown).await;
            let (b, b_events, b_key) = serving_node(&blocks[..3], &shutdown).await;

            // Follower A: blocks 1..=3 applied, B leading, a driver per peer.
            let state = mem_state();
            let a_blocks = mem();
            let khaos = Arc::new(tron_consensus::KhaosDb::new());
            let leadership = Arc::new(SyncLeadership::new());
            let mut seed = SyncDriver::new(state.clone(), config("", a_blocks.clone()))
                .with_shared_khaos(khaos.clone())
                .with_leadership(leadership.clone());
            for block in &blocks[..3] {
                assert!(matches!(
                    seed.accept_block_synced(block, None),
                    crate::AcceptOutcome::Accepted(_)
                ));
            }
            assert!(leadership.claim_or_check(&b_key, Duration::from_secs(30), true));
            let mut drivers = Vec::new();
            for key in [&p_key, &b_key] {
                let mut driver = SyncDriver::new(state.clone(), config(key, a_blocks.clone()))
                    .with_shared_khaos(khaos.clone())
                    .with_leadership(leadership.clone())
                    .with_first_advert_fetch();
                let rx = shutdown.subscribe();
                drivers.push(tokio::spawn(async move { driver.run(rx).await }));
            }
            let connected = Instant::now();
            while p.inbound.load(Ordering::Relaxed) == 0 || b.inbound.load(Ordering::Relaxed) == 0 {
                assert!(connected.elapsed() < Duration::from_secs(5), "drivers never connected");
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            tokio::time::sleep(Duration::from_millis(500)).await;
            assert_eq!(leadership.leader().as_deref(), Some(b_key.as_str()), "B leads at first");

            let head = || {
                DynamicPropertiesStore::new(state.dyn_props.clone())
                    .latest_block_header_number()
                    .unwrap_or(0)
            };
            let mut took = Vec::new();
            for block in &blocks[3..] {
                let num = block.block_header.as_ref().unwrap().raw_data.as_ref().unwrap().number;
                let produced = Instant::now();
                give(&p, block);
                p_events.publish_head(head_event(block));
                while head() < num {
                    assert!(produced.elapsed() < B_LAG, "block {num} did not come from P in time");
                    tokio::time::sleep(Duration::from_millis(2)).await;
                }
                took.push(produced.elapsed());
                tokio::time::sleep(B_LAG.saturating_sub(produced.elapsed())).await;
                give(&b, block);
                b_events.publish_head(head_event(block));
                tokio::time::sleep(BLOCK_INTERVAL.saturating_sub(produced.elapsed())).await;
            }
            eprintln!("A took each new block from P after {took:?}");
            assert!(
                took.iter().all(|t| *t < Duration::from_millis(1000)),
                "a block took {took:?}"
            );
            assert_eq!(
                leadership.leader().as_deref(),
                Some(p_key.as_str()),
                "the peer that keeps bringing the next block first leads"
            );

            // Each new block was asked of P once and of B never; no id was
            // ever asked twice on one connection.
            let new_ids: Vec<Vec<u8>> = blocks[3..]
                .iter()
                .map(|b| tron_types::block_id_from_block(b).unwrap().as_bytes().to_vec())
                .collect();
            let p_log = p.fetch_log.lock().unwrap().clone();
            let b_log = b.fetch_log.lock().unwrap().clone();
            for id in &new_ids {
                assert_eq!(p_log.iter().filter(|(_, i)| i == id).count(), 1, "asked of P once");
                assert!(!b_log.iter().any(|(_, i)| i == id), "never asked of B");
            }
            for log in [&p_log, &b_log] {
                let mut seen = std::collections::HashSet::new();
                assert!(log.iter().all(|entry| seen.insert(entry.clone())), "an id asked twice on one connection");
            }

            let _ = shutdown.send(());
            for d in drivers {
                let _ = tokio::time::timeout(Duration::from_secs(5), d).await;
            }
        }
    }
}
