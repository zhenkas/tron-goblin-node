//! A link by which a node lends its local endpoints to the program that reads it.
//!
//! Normally whatever reads a node connects to the node. That needs the node
//! to be reachable, which a node behind NAT is not. Here the roles of the
//! connection are turned round: the reader listens ([`listen`]) and the node
//! dials out to it ([`dial_forever`]). The reader then finds the node's named
//! endpoints on loopback ports of its own and uses them as if the node stood
//! beside it.
//!
//! ```text
//!   reader ── 127.0.0.1:P ──▶ its own listener ◀══ TLS ══ node ──▶ 127.0.0.1:Q
//! ```
//!
//! Every connection is made by the node. There is one control connection,
//! and the node keeps a few spare connections dialed in advance (`spare`):
//! a use of a loopback port takes a spare and names the service on it
//! (`use <service>`), so it does not wait for a TCP and TLS handshake across
//! the network. Only when no spare is left does the listener ask over the
//! control connection for a stream (`open <id> <service>`), and the node
//! answers by dialing once more. Either way the connection is tied to the
//! node's local endpoint. No multiplexing: one use, one TCP connection each
//! way, so back-pressure is TCP's own. An idle spare is replaced after
//! [`SPARE_LIFE`], so one silently lost on the way is never handed out.
//!
//! The link is dialed only once the lent endpoints accept connections, so a
//! node that is still starting does not refuse the reader's first uses.
//!
//! Each end holds a certificate with its key and a copy of the other end's
//! certificate, and talks to nobody else: the TLS handshake fails for a peer
//! that does not own exactly that certificate. Nothing else is trusted, no
//! authority, no name, no date.

use std::collections::{BTreeMap, HashMap};
use std::fmt;
use std::io;
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde::{Deserialize, Serialize};
use tokio::io::{AsyncBufReadExt, AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, BufReader};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, Semaphore};
use tokio::time::timeout;
use tokio_rustls::rustls::pki_types::ServerName;
use tokio_rustls::{TlsAcceptor, TlsConnector};

const PROTOCOL: &str = "uplink/2";
/// A fresh dial after the link is lost or refused. The other end is our own
/// machine, so there is nothing to be polite about.
const REDIAL: Duration = Duration::from_secs(5);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(10);
const HELLO_TIMEOUT: Duration = Duration::from_secs(5);
const PING_EVERY: Duration = Duration::from_secs(15);
/// Silence on the control connection for this long means it is dead.
const CONTROL_SILENCE: Duration = Duration::from_secs(45);
/// How long a use of a loopback port waits for the node to bring its stream.
const OPEN_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_LINE: usize = 256;
/// Streams served at once; the next one waits for a place.
const MAX_STREAMS: usize = 256;
/// Callers still inside the handshake.
const MAX_UNPROVEN: usize = 32;
/// Connections the node keeps dialed in advance for the next uses.
const SPARES: usize = 4;
/// Spares the listener keeps at most; more are closed.
const MAX_SPARES: usize = 16;
/// An unused spare is closed by the node and dialed anew after this long.
const SPARE_LIFE: Duration = Duration::from_secs(60);
/// The listener hands out only spares younger than this, well inside
/// [`SPARE_LIFE`], so it never writes into one the node is closing.
const SPARE_TRUST: Duration = Duration::from_secs(45);
/// A spare that could not be dialed is tried again after this pause.
const SPARE_RETRY: Duration = Duration::from_secs(1);
const SPARE_RETRY_MAX: Duration = Duration::from_secs(60);
/// A lent endpoint that refuses (the node still starting) is tried again
/// this often, for up to [`HELLO_TIMEOUT`].
const LOCAL_RETRY: Duration = Duration::from_millis(200);
/// Before the first dial, how long to wait for the lent endpoints to accept;
/// after that the link is dialed anyway.
const SERVICES_WAIT: Duration = Duration::from_secs(120);

/// Where each end says what happened to the link; one line per event.
pub type Report = Arc<dyn Fn(&str) + Send + Sync>;

/// The node's side (`[uplink]` in its configuration): where to keep a link
/// to and what to lend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DialConfig {
    /// `host:port` of the listener.
    pub server: String,
    /// The listener's certificate (PEM); nobody else is talked to.
    pub server_cert_file: PathBuf,
    /// This node's certificate (PEM) and its key.
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// Name → local address of each endpoint lent, e.g. `http = "127.0.0.1:8090"`.
    pub services: BTreeMap<String, SocketAddr>,
}

/// The reader's side: where the node dials in and where its endpoints appear.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
pub struct ListenConfig {
    /// Where the node dials in.
    pub listen: SocketAddr,
    /// This listener's certificate (PEM) and its key.
    pub cert_file: PathBuf,
    pub key_file: PathBuf,
    /// The certificate (PEM) of the one node allowed in.
    pub node_cert_file: PathBuf,
    /// Name → loopback address on which the node's endpoint of that name appears.
    pub services: BTreeMap<String, SocketAddr>,
}

#[derive(Debug)]
pub enum UplinkError {
Config(String),
Io { what: String, source: io::Error },
Tls(pinned_tls::Error),
}

impl fmt::Display for UplinkError {
fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
    match self {
        Self::Config(why) => write!(f, "uplink configuration: {why}"),
        Self::Io { what, source } => write!(f, "uplink {what}: {source}"),
        Self::Tls(error) => write!(f, "uplink certificates: {error}"),
    }
}
}

impl std::error::Error for UplinkError {}

impl From<pinned_tls::Error> for UplinkError {
fn from(error: pinned_tls::Error) -> Self {
    Self::Tls(error)
}
}

fn io_error(what: impl Into<String>) -> impl FnOnce(io::Error) -> UplinkError {
    let what = what.into();
    move |source| UplinkError::Io { what, source }
}

fn check_services(services: &BTreeMap<String, SocketAddr>) -> Result<(), UplinkError> {
    if services.is_empty() {
        return Err(UplinkError::Config("no services named".into()));
    }
    for (name, address) in services {
        let plain = !name.is_empty()
            && name.len() <= 16
            && name.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-');
        if !plain {
            return Err(UplinkError::Config(format!("service name {name:?}: 1-16 of a-z, 0-9, -")));
        }
        // Only this machine's own endpoints are lent or shown: the link must
        // not become a way into either network.
        if !address.ip().is_loopback() {
            return Err(UplinkError::Config(format!("service {name}: {address} is not a loopback address")));
        }
    }
    Ok(())
}

/// Reads one `\n`-terminated line of at most [`MAX_LINE`] bytes, byte by byte
/// so nothing past the line is taken from the stream.
async fn read_line<S: AsyncRead + Unpin>(stream: &mut S) -> io::Result<String> {
    let mut line = Vec::with_capacity(48);
    loop {
        let byte = stream.read_u8().await?;
        if byte == b'\n' {
            return String::from_utf8(line).map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "line is not text"));
        }
        if line.len() == MAX_LINE {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "line too long"));
        }
        line.push(byte);
    }
}

async fn pipe<A, B>(mut a: A, mut b: B)
where
    A: AsyncRead + AsyncWrite + Unpin,
    B: AsyncRead + AsyncWrite + Unpin,
{
    let _ = tokio::io::copy_bidirectional(&mut a, &mut b).await;
    let _ = a.shutdown().await;
    let _ = b.shutdown().await;
}

// ───────────────────────────── the node's side ─────────────────────────────

struct Dialer {
    server: String,
    connector: TlsConnector,
    services: BTreeMap<String, SocketAddr>,
    streams: Arc<Semaphore>,
    /// Set when the listener has answered the hello; read by the redial loop.
    connected: AtomicBool,
    report: Report,
}

impl Dialer {
    fn new(config: &DialConfig, report: Report) -> Result<Self, UplinkError> {
        check_services(&config.services)?;
        let tls = pinned_tls::client_config(&config.server_cert_file, &config.cert_file, &config.key_file)?;
        Ok(Self {
            server: config.server.clone(),
            connector: TlsConnector::from(tls),
            services: config.services.clone(),
            streams: Arc::new(Semaphore::new(MAX_STREAMS)),
            connected: AtomicBool::new(false),
            report,
        })
    }

    async fn dial(&self, purpose: &str) -> io::Result<tokio_rustls::client::TlsStream<TcpStream>> {
        let tcp = timeout(CONNECT_TIMEOUT, TcpStream::connect(&self.server))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "connect timed out"))??;
        tcp.set_nodelay(true)?;
        // The name is not what is checked: the certificate itself is.
        let name = ServerName::try_from("uplink").expect("a valid name");
        let mut tls = timeout(CONNECT_TIMEOUT, self.connector.connect(name, tcp))
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "handshake timed out"))??;
        tls.write_all(format!("{PROTOCOL} {purpose}\n").as_bytes()).await?;
        tls.flush().await?;
        Ok(tls)
    }

    /// One life of the control connection; returns why it ended.
    async fn control(self: &Arc<Self>) -> io::Result<()> {
        let tls = self.dial("control").await?;
        let (read, mut write) = tokio::io::split(tls);
        let mut lines = BufReader::new(read).lines();
        let first = timeout(HELLO_TIMEOUT, lines.next_line())
            .await
            .map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "no answer to the hello"))??;
        if first.as_deref() != Some("ok") {
            return Err(io::Error::new(io::ErrorKind::PermissionDenied, "the listener did not take the link"));
        }
        self.connected.store(true, Ordering::Relaxed);
        let names = self.services.keys().map(String::as_str).collect::<Vec<_>>().join(",");
        (self.report)(&format!("uplink connected to {} lending {names}", self.server));
        // The spares live as long as this control connection; dropping the
        // guard stops them (a spare already in use goes on in its own task).
        let _spares = Spares(
            (0..SPARES)
                .map(|_| {
                    let this = self.clone();
                    tokio::spawn(async move { this.keep_spare().await })
                })
                .collect(),
        );
        let (failed_tx, mut failed) = mpsc::channel::<u64>(64);
        loop {
            tokio::select! {
                line = timeout(CONTROL_SILENCE, lines.next_line()) => {
                    let line = line.map_err(|_| io::Error::new(io::ErrorKind::TimedOut, "the listener went silent"))??;
                    let Some(line) = line else { return Err(io::ErrorKind::UnexpectedEof.into()) };
                    let mut words = line.split(' ');
                    match (words.next(), words.next(), words.next()) {
                        (Some("ping"), None, None) => write.write_all(b"pong\n").await?,
                        (Some("open"), Some(id), Some(service)) => {
                            let Ok(id) = id.parse::<u64>() else { continue };
                            let this = self.clone();
                            let service = service.to_string();
                            let failed_tx = failed_tx.clone();
                            tokio::spawn(async move {
                                if let Err(error) = this.stream(id, &service).await {
                                    (this.report)(&format!("uplink stream for {service} not opened: {error}"));
                                    let _ = failed_tx.send(id).await;
                                }
                            });
                        }
                        _ => {}
                    }
                }
                Some(id) = failed.recv() => write.write_all(format!("fail {id}\n").as_bytes()).await?,
            }
        }
    }

    /// A place for one more stream and a connection to the named local endpoint.
    async fn local(&self, service: &str) -> io::Result<(tokio::sync::OwnedSemaphorePermit, TcpStream)> {
        let target = *self
            .services
            .get(service)
            .ok_or_else(|| io::Error::new(io::ErrorKind::NotFound, "no such service here"))?;
        let Ok(place) = self.streams.clone().try_acquire_owned() else {
            return Err(io::Error::new(io::ErrorKind::WouldBlock, "too many streams"));
        };
        let local = connect_local(target).await?;
        Ok((place, local))
    }

    async fn stream(&self, id: u64, service: &str) -> io::Result<()> {
        let (place, local) = self.local(service).await?;
        let remote = self.dial(&format!("stream {id}")).await?;
        tokio::spawn(async move {
            pipe(local, remote).await;
            drop(place);
        });
        Ok(())
    }

    /// Keeps one spare connection dialed, for as long as the task lives.
    /// Failures in a row lengthen the pause up to [`SPARE_RETRY_MAX`]: a
    /// listener of an older build closes spares at once and must not be
    /// dialed several times a second.
    async fn keep_spare(self: Arc<Self>) {
        let mut failures: u32 = 0;
        loop {
            match self.spare().await {
                Ok(()) => failures = 0,
                Err(_) => {
                    failures = failures.saturating_add(1);
                    tokio::time::sleep((SPARE_RETRY * failures).min(SPARE_RETRY_MAX)).await;
                }
            }
        }
    }

    /// One spare: dialed, then either used for the service the listener
    /// names, or closed unused after [`SPARE_LIFE`] (`Ok` in both cases, and
    /// the next is dialed at once).
    async fn spare(&self) -> io::Result<()> {
        let mut remote = self.dial("spare").await?;
        let line = match timeout(SPARE_LIFE, read_line(&mut remote)).await {
            Err(_) => {
                let _ = remote.shutdown().await;
                return Ok(());
            }
            Ok(line) => line?,
        };
        let Some(service) = line.strip_prefix("use ") else {
            return Err(io::Error::new(io::ErrorKind::InvalidData, "not a use of a spare"));
        };
        match self.local(service).await {
            Ok((place, local)) => {
                tokio::spawn(async move {
                    pipe(local, remote).await;
                    drop(place);
                });
            }
            Err(error) => {
                // The reader sees its connection closed, as with a failed open.
                (self.report)(&format!("uplink stream for {service} not opened: {error}"));
                let _ = remote.shutdown().await;
            }
        }
        Ok(())
    }

    /// Whether every lent endpoint accepts a connection now.
    async fn services_up(&self) -> bool {
        for target in self.services.values() {
            if timeout(LOCAL_RETRY, TcpStream::connect(target)).await.map_or(true, |r| r.is_err()) {
                return false;
            }
        }
        true
    }
}

/// Stops the spare tasks of one control connection when dropped.
struct Spares(Vec<tokio::task::JoinHandle<()>>);

impl Drop for Spares {
    fn drop(&mut self) {
        for task in &self.0 {
            task.abort();
        }
    }
}

/// Connects to a lent endpoint; one that refuses (still starting) is tried
/// again every [`LOCAL_RETRY`] for up to [`HELLO_TIMEOUT`].
async fn connect_local(target: SocketAddr) -> io::Result<TcpStream> {
    let started = tokio::time::Instant::now();
    loop {
        match timeout(HELLO_TIMEOUT, TcpStream::connect(target)).await {
            Ok(Ok(local)) => {
                local.set_nodelay(true)?;
                return Ok(local);
            }
            Ok(Err(error)) if error.kind() == io::ErrorKind::ConnectionRefused && started.elapsed() + LOCAL_RETRY < HELLO_TIMEOUT => {
                tokio::time::sleep(LOCAL_RETRY).await;
            }
            Ok(Err(error)) => return Err(error),
            Err(_) => return Err(io::Error::new(io::ErrorKind::TimedOut, "local endpoint timed out")),
        }
    }
}

/// Keeps the node's link up for as long as the process lives. A lost or
/// refused link is dialed again every [`REDIAL`]; the node itself is not
/// affected by the state of the link.
pub async fn dial_forever(config: DialConfig, report: Report) {
    let dialer = match Dialer::new(&config, report.clone()) {
        Ok(dialer) => Arc::new(dialer),
        Err(error) => {
            // A link that cannot be configured must not stop a node.
            report(&format!("uplink is off: {error}"));
            return;
        }
    };
    // A node still starting has not opened its endpoints yet: the reader's
    // first uses would be refused. Wait for them, but not forever: a service
    // that never comes up must not keep the others from being lent.
    let waited = tokio::time::Instant::now();
    while waited.elapsed() < SERVICES_WAIT && !dialer.services_up().await {
        tokio::time::sleep(LOCAL_RETRY).await;
    }
    // One line per change of state, not one per redial: the same failure
    // repeating every five seconds says nothing new.
    let mut last_failure: Option<io::ErrorKind> = None;
    loop {
        let Err(error) = dialer.control().await else { continue };
        if dialer.connected.swap(false, Ordering::Relaxed) {
            last_failure = None;
        }
        if last_failure != Some(error.kind()) {
            report(&format!("uplink to {} is down, redialing every {} s: {error}", dialer.server, REDIAL.as_secs()));
            last_failure = Some(error.kind());
        }
        tokio::time::sleep(REDIAL).await;
    }
}

// ──────────────────────────── the reader's side ────────────────────────────

type Tls = tokio_rustls::server::TlsStream<TcpStream>;

#[derive(Default)]
struct Shared {
    /// The live control connection: where `open` requests go. The latest
    /// to connect holds it.
    control: Option<(u64, mpsc::Sender<String>)>,
    /// Uses of a loopback port waiting for the node's stream, by request id.
    waiting: HashMap<u64, oneshot::Sender<Tls>>,
    /// Connections the node dialed in advance, oldest first, with the time
    /// each arrived.
    spares: Vec<(tokio::time::Instant, Tls)>,
}

impl Shared {
    /// The youngest spare still within [`SPARE_TRUST`]; older ones are closed.
    fn take_spare(&mut self) -> Option<Tls> {
        self.spares.retain(|(arrived, _)| arrived.elapsed() < SPARE_TRUST);
        self.spares.pop().map(|(_, spare)| spare)
    }
}

static NEXT_ID: AtomicU64 = AtomicU64::new(1);

fn next_id() -> u64 {
    NEXT_ID.fetch_add(1, Ordering::Relaxed)
}

/// A running listener: its bound addresses, and the tasks that end with it.
pub struct Listener {
    pub listen: SocketAddr,
    pub services: BTreeMap<String, SocketAddr>,
    shared: Arc<Mutex<Shared>>,
    tasks: Vec<tokio::task::JoinHandle<()>>,
}

impl Listener {
    /// Connections the node has dialed in advance and that wait for a use.
    pub fn spares(&self) -> usize {
        self.shared.lock().unwrap_or_else(|e| e.into_inner()).spares.len()
    }
}

impl Drop for Listener {
    fn drop(&mut self) {
        for task in &self.tasks {
            task.abort();
        }
    }
}

fn server_tls(config: &ListenConfig) -> Result<TlsAcceptor, UplinkError> {
let tls = pinned_tls::server_config(&config.node_cert_file, &config.cert_file, &config.key_file)?;
Ok(TlsAcceptor::from(tls))
}

/// Starts listening and returns once every address is bound.
pub async fn listen(config: ListenConfig, report: Report) -> Result<Listener, UplinkError> {
    check_services(&config.services)?;
    let tls = server_tls(&config)?;
    let shared = Arc::new(Mutex::new(Shared::default()));
    let streams = Arc::new(Semaphore::new(MAX_STREAMS));
    let mut tasks = Vec::new();
    let mut services = BTreeMap::new();
    for (name, address) in &config.services {
        let listener = TcpListener::bind(address).await.map_err(io_error(format!("service {name} on {address}")))?;
        services.insert(name.clone(), listener.local_addr().map_err(io_error("local address"))?);
        tasks.push(tokio::spawn(offer(listener, name.clone(), shared.clone(), streams.clone())));
    }
    let listener = TcpListener::bind(config.listen).await.map_err(io_error(format!("listen on {}", config.listen)))?;
    let listen = listener.local_addr().map_err(io_error("local address"))?;
    tasks.push(tokio::spawn(admit(listener, tls, shared.clone(), report)));
    Ok(Listener { listen, services, shared, tasks })
}

/// Loopback side: every use gets a stream from the node, or is closed at
/// once when no node is connected.
async fn offer(listener: TcpListener, service: String, shared: Arc<Mutex<Shared>>, streams: Arc<Semaphore>) {
    loop {
        let Ok((reader, _)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(place) = streams.clone().try_acquire_owned() else { continue };
        let (shared, service) = (shared.clone(), service.clone());
        tokio::spawn(async move {
            let _place = place;
            let _ = reader.set_nodelay(true);
            // A spare first: no handshake to wait for. One that cannot be
            // written to is dead; the next is tried, then the slow way.
            loop {
                let spare = shared.lock().unwrap_or_else(|e| e.into_inner()).take_spare();
                let Some(mut spare) = spare else { break };
                let named = async {
                    spare.write_all(format!("use {service}\n").as_bytes()).await?;
                    spare.flush().await
                };
                if named.await.is_ok() {
                    pipe(reader, spare).await;
                    return;
                }
            }
            let id = next_id();
            let (arrived, arrival) = oneshot::channel();
            let control = {
                let mut state = shared.lock().unwrap_or_else(|e| e.into_inner());
                let control = state.control.as_ref().map(|(_, sender)| sender.clone());
                if control.is_some() {
                    state.waiting.insert(id, arrived);
                }
                control
            };
            let Some(control) = control else { return };
            let asked = control.send(format!("open {id} {service}\n")).await.is_ok();
            let stream = if asked { timeout(OPEN_TIMEOUT, arrival).await.ok().and_then(Result::ok) } else { None };
            shared.lock().unwrap_or_else(|e| e.into_inner()).waiting.remove(&id);
            if let Some(stream) = stream {
                pipe(reader, stream).await;
            }
        });
    }
}

/// Public side: the handshake itself lets in only the configured node.
async fn admit(listener: TcpListener, tls: TlsAcceptor, shared: Arc<Mutex<Shared>>, report: Report) {
    let unproven = Arc::new(Semaphore::new(MAX_UNPROVEN));
    loop {
        let Ok((tcp, peer)) = listener.accept().await else {
            tokio::time::sleep(Duration::from_millis(100)).await;
            continue;
        };
        let Ok(place) = unproven.clone().try_acquire_owned() else { continue };
        let (tls, shared, report) = (tls.clone(), shared.clone(), report.clone());
        tokio::spawn(async move {
            let hello = timeout(HELLO_TIMEOUT, async {
                tcp.set_nodelay(true)?;
                let mut stream = tls.accept(tcp).await?;
                let line = read_line(&mut stream).await?;
                io::Result::Ok((stream, line))
            })
            .await;
            drop(place);
            // Strangers end here, unanswered and unreported: the port is public.
            let Ok(Ok((stream, line))) = hello else { return };
            let mut words = line.split(' ');
            if words.next() != Some(PROTOCOL) {
                return;
            }
            match (words.next(), words.next(), words.next()) {
                (Some("control"), None, None) => control(stream, peer, shared, report).await,
                (Some("spare"), None, None) => {
                    let mut state = shared.lock().unwrap_or_else(|e| e.into_inner());
                    // Kept only while the node's control connection is up, and
                    // never more than a few; anything else is closed by the drop.
                    if state.control.is_some() && state.spares.len() < MAX_SPARES {
                        state.spares.push((tokio::time::Instant::now(), stream));
                    }
                }
                (Some("stream"), Some(id), None) => {
                    let Ok(id) = id.parse::<u64>() else { return };
                    let waiting = shared.lock().unwrap_or_else(|e| e.into_inner()).waiting.remove(&id);
                    if let Some(waiting) = waiting {
                        let _ = waiting.send(stream);
                    }
                }
                _ => {}
            }
        });
    }
}

async fn control(stream: Tls, peer: SocketAddr, shared: Arc<Mutex<Shared>>, report: Report) {
    let (read, mut write) = tokio::io::split(stream);
    let (requests, mut asked) = mpsc::channel::<String>(64);
    let me = next_id();
    shared.lock().unwrap_or_else(|e| e.into_inner()).control = Some((me, requests));
    report(&format!("node connected from {peer}"));
    let mut lines = BufReader::new(read).lines();
    let mut ping = tokio::time::interval(PING_EVERY);
    let mut heard = tokio::time::Instant::now();
    let _ = write.write_all(b"ok\n").await;
    let why = loop {
        tokio::select! {
            line = lines.next_line() => match line {
                Ok(Some(line)) => {
                    heard = tokio::time::Instant::now();
                    if let Some(id) = line.strip_prefix("fail ").and_then(|id| id.parse::<u64>().ok()) {
                        shared.lock().unwrap_or_else(|e| e.into_inner()).waiting.remove(&id);
                    }
                }
                _ => break "closed by the node",
            },
            Some(request) = asked.recv() => {
                if write.write_all(request.as_bytes()).await.is_err() { break "write failed" }
            }
            _ = ping.tick() => {
                if heard.elapsed() > CONTROL_SILENCE { break "the node went silent" }
                if write.write_all(b"ping\n").await.is_err() { break "write failed" }
            }
        }
    };
    {
        let mut state = shared.lock().unwrap_or_else(|e| e.into_inner());
        // A node that reconnected has already taken the place; leave it alone.
        if state.control.as_ref().is_some_and(|(holder, _)| *holder == me) {
            state.control = None;
            state.waiting.clear();
            state.spares.clear();
        }
    }
    report(&format!("node from {peer} disconnected: {why}"));
}

#[cfg(test)]
mod tests {
    use super::*;

    // Throwaway certificates and keys made for these tests only
    // (`openssl req -x509 -newkey ec …`); they guard nothing.
    const LISTENER_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBgjCCASmgAwIBAgIUM2HM2sw2JfhOrbSpxyvfJqQQykAwCgYIKoZIzj0EAwIw
FjEUMBIGA1UEAwwLdXBsaW5rLXRlc3QwIBcNMjYxMjE3MjMwODI4WhgPMjEyNjEx
MjMyMzA4MjhaMBYxFDASBgNVBAMMC3VwbGluay10ZXN0MFkwEwYHKoZIzj0CAQYI
KoZIzj0DAQcDQgAEtVTnPaGsP06bdbSLJyKsWxS/zvajRmsHVZYmS8PysgNQ/+Et
eHBZbZRbatpwbsrslK6DOSq5LJxVYHI0BrAjM6NTMFEwHQYDVR0OBBYEFKDtgNLU
u8duGa0OVcyhMTD3IO4BMB8GA1UdIwQYMBaAFKDtgNLUu8duGa0OVcyhMTD3IO4B
MA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwIDRwAwRAIgZ3ekYSS+Vqi+w9ZO
x9kcvzVXxTjfqUg443Z9ZJGsELgCIDn5lDSSG5Bp/IjxBgw4eAIX+z4VqVyz6TaE
xUfIk3ae
-----END CERTIFICATE-----
";
    const LISTENER_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgND9Fb6mvyyZtObmd
ekglTj5/1rzKbDL3SU/vdzOHH5ehRANCAAS1VOc9oaw/Tpt1tIsnIqxbFL/O9qNG
awdVliZLw/KyA1D/4S14cFltlFtq2nBuyuyUroM5KrksnFVgcjQGsCMz
-----END PRIVATE KEY-----
";
    const NODE_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBjjCCATOgAwIBAgIUSeJQvvQHZ3E2or412jrbXdFg29swCgYIKoZIzj0EAwIw
GzEZMBcGA1UEAwwQdXBsaW5rLXRlc3Qtbm9kZTAgFw0yNjEyMTcyMzMwNDRaGA8y
MTI2MTEyMzIzMzA0NFowGzEZMBcGA1UEAwwQdXBsaW5rLXRlc3Qtbm9kZTBZMBMG
ByqGSM49AgEGCCqGSM49AwEHA0IABCeskLqHZgwiB0GPL2LHf3h2rNNBaTDZymT8
tXe/oJ3/KFuiLNJsSFzjM+GOG06ocUwI8J8+5m/cyYZHCn4LyDajUzBRMB0GA1Ud
DgQWBBQFOEIRuFnXL1ixLK/JxM8oursvsjAfBgNVHSMEGDAWgBQFOEIRuFnXL1ix
LK/JxM8oursvsjAPBgNVHRMBAf8EBTADAQH/MAoGCCqGSM49BAMCA0kAMEYCIQDv
cldsfHI30IxSZmEEfQrwPChapgfMoHlX8b2g36WBcwIhAMiG+uOHKc3WNy/zXe8M
cDT/wKKukCra0PmmkKSV4Fe4
-----END CERTIFICATE-----
";
    const NODE_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgpLprgWzU/cIjcMcE
W4YYdMjyKeJHEWf+GhoSkgORMe+hRANCAAQnrJC6h2YMIgdBjy9ix394dqzTQWkw
2cpk/LV3v6Cd/yhboizSbEhc4zPhjhtOqHFMCPCfPuZv3MmGRwp+C8g2
-----END PRIVATE KEY-----
";
    const STRANGER_CERT: &str = "-----BEGIN CERTIFICATE-----
MIIBlTCCATugAwIBAgIUS3taTtR8TTuvdGE7Wd8daQ5zNGQwCgYIKoZIzj0EAwIw
HzEdMBsGA1UEAwwUdXBsaW5rLXRlc3Qtc3RyYW5nZXIwIBcNMjYxMjE3MjMzMDQ0
WhgPMjEyNjExMjMyMzMwNDRaMB8xHTAbBgNVBAMMFHVwbGluay10ZXN0LXN0cmFu
Z2VyMFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEzAZN5/xQNNgS1xjMjrbvI7iy
uZuoIwGHhXyLTIbboKzNaZ5dm6nWsBwTlb3DbDuqjLTMMHBn8C2BvhYS8JmZZaNT
MFEwHQYDVR0OBBYEFPdMF69BMdoVvsZwOnoFJ2PL7/yIMB8GA1UdIwQYMBaAFPdM
F69BMdoVvsZwOnoFJ2PL7/yIMA8GA1UdEwEB/wQFMAMBAf8wCgYIKoZIzj0EAwID
SAAwRQIhAMIDrwsaqVjPg17csY0dbwfIdMUxIUTRxettCFMz35p0AiByafcDUi+I
hVKhVhQ0wKhllKO5LyL+gImMbgGlU5K6AQ==
-----END CERTIFICATE-----
";
    const STRANGER_KEY: &str = "-----BEGIN PRIVATE KEY-----
MIGHAgEAMBMGByqGSM49AgEGCCqGSM49AwEHBG0wawIBAQQgX9Tv6Tc+x0RoK1a8
ta+OCv6E8z+xqA3vykVHZYa/ToOhRANCAATMBk3n/FA02BLXGMyOtu8juLK5m6gj
AYeFfItMhtugrM1pnl2bqdawHBOVvcNsO6qMtMwwcGfwLYG+FhLwmZll
-----END PRIVATE KEY-----
";

    static DIRS: AtomicU64 = AtomicU64::new(0);

    struct Files(PathBuf);
    impl Files {
        fn new(label: &str) -> Self {
            let n = DIRS.fetch_add(1, Ordering::Relaxed);
            let dir = std::env::temp_dir().join(format!("uplink-test-{label}-{}-{n}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            for (name, text) in [
                ("listener.pem", LISTENER_CERT),
                ("listener.key", LISTENER_KEY),
                ("node.pem", NODE_CERT),
                ("node.key", NODE_KEY),
                ("stranger.pem", STRANGER_CERT),
                ("stranger.key", STRANGER_KEY),
            ] {
                std::fs::write(dir.join(name), text).unwrap();
            }
            Self(dir)
        }
        fn path(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }
    impl Drop for Files {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn any() -> SocketAddr {
        "127.0.0.1:0".parse().unwrap()
    }

    fn quiet() -> Report {
        Arc::new(|_| {})
    }

    /// A report that keeps what was said.
    fn noted() -> (Report, Arc<Mutex<Vec<String>>>) {
        let said = Arc::new(Mutex::new(Vec::new()));
        let keep = said.clone();
        (Arc::new(move |line: &str| keep.lock().unwrap().push(line.to_string())), said)
    }

    async fn listener(files: &Files, report: Report) -> Listener {
        listen(
            ListenConfig {
                listen: any(),
                cert_file: files.path("listener.pem"),
                key_file: files.path("listener.key"),
                node_cert_file: files.path("node.pem"),
                services: BTreeMap::from([("echo".to_string(), any())]),
            },
            report,
        )
        .await
        .unwrap()
    }

    /// Stands for the node's local endpoint: sends back what it gets, in capitals.
    async fn shouting_endpoint() -> SocketAddr {
        shouting_endpoint_at(any()).await
    }

    async fn shouting_endpoint_at(at: SocketAddr) -> SocketAddr {
        let listener = TcpListener::bind(at).await.unwrap();
        let address = listener.local_addr().unwrap();
        tokio::spawn(async move {
            while let Ok((mut stream, _)) = listener.accept().await {
                tokio::spawn(async move {
                    let mut buffer = [0u8; 1024];
                    while let Ok(n) = stream.read(&mut buffer).await {
                        if n == 0 || stream.write_all(&buffer[..n].to_ascii_uppercase()).await.is_err() {
                            break;
                        }
                    }
                });
            }
        });
        address
    }

    /// A node's configuration: who it is (`me`) and whom it expects (`server_cert`).
    fn node(files: &Files, listener: &Listener, endpoint: SocketAddr, me: &str, server_cert: &str) -> DialConfig {
        DialConfig {
            server: listener.listen.to_string(),
            server_cert_file: files.path(server_cert),
            cert_file: files.path(&format!("{me}.pem")),
            key_file: files.path(&format!("{me}.key")),
            services: BTreeMap::from([("echo".to_string(), endpoint)]),
        }
    }

    /// What a use of the offered port gets: the answer, or nothing when the
    /// port closes on it.
    async fn ask(address: SocketAddr, question: &[u8]) -> Option<Vec<u8>> {
        let mut stream = TcpStream::connect(address).await.ok()?;
        stream.write_all(question).await.ok()?;
        let mut answer = vec![0u8; question.len()];
        timeout(Duration::from_secs(15), stream.read_exact(&mut answer)).await.ok()?.ok()?;
        Some(answer)
    }

    async fn ask_until_served(address: SocketAddr, question: &[u8]) -> Vec<u8> {
        for _ in 0..100 {
            if let Some(answer) = ask(address, question).await {
                return answer;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("the reader was never served");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_reader_talks_to_the_nodes_local_endpoint_through_its_own_port() {
        let files = Files::new("serve");
        let listener = listener(&files, quiet()).await;
        let offered = listener.services["echo"];
        // Before the node has dialed in, the offered port serves nobody.
        assert_eq!(ask(offered, b"anyone").await, None);

        let endpoint = shouting_endpoint().await;
        let link = tokio::spawn(dial_forever(node(&files, &listener, endpoint, "node", "listener.pem"), quiet()));
        assert_eq!(ask_until_served(offered, b"first use").await, b"FIRST USE");
        // Several uses at once, each on a stream of its own.
        let many: Vec<_> = (0..20)
            .map(|i| tokio::spawn(async move { ask(offered, format!("use number {i:02}").as_bytes()).await }))
            .collect();
        for (i, answer) in many.into_iter().enumerate() {
            assert_eq!(answer.await.unwrap(), Some(format!("USE NUMBER {i:02}").into_bytes()));
        }
        link.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_with_another_certificate_is_not_let_in_and_takes_no_ones_place() {
        let files = Files::new("stranger");
        let (report, said) = noted();
        let listener = listener(&files, report).await;
        let offered = listener.services["echo"];
        let endpoint = shouting_endpoint().await;
        let stranger = tokio::spawn(dial_forever(node(&files, &listener, endpoint, "stranger", "listener.pem"), quiet()));
        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(ask(offered, b"anyone").await, None, "a stranger's link must lend nothing");
        assert!(said.lock().unwrap().is_empty(), "a stranger is not a node: {:?}", said.lock().unwrap());

        // The rightful node connects while the stranger keeps trying.
        let link = tokio::spawn(dial_forever(node(&files, &listener, endpoint, "node", "listener.pem"), quiet()));
        assert_eq!(ask_until_served(offered, b"served").await, b"SERVED");
        assert!(said.lock().unwrap()[0].starts_with("node connected from "));
        stranger.abort();
        link.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_showing_the_right_certificate_without_its_key_is_not_let_in() {
        let files = Files::new("nokey");
        // The node's certificate is public; the stranger's key does not fit it.
        std::fs::copy(files.path("stranger.key"), files.path("node.key")).unwrap();
        let listener = listener(&files, quiet()).await;
        let endpoint = shouting_endpoint().await;
        let made = Dialer::new(&node(&files, &listener, endpoint, "node", "listener.pem"), quiet());
        // Either the mismatch is caught when the pair is loaded, or the
        // handshake fails; in both cases nothing is lent.
        if let Ok(dialer) = made {
            assert!(Arc::new(dialer).control().await.is_err());
        }
        assert_eq!(ask(listener.services["echo"], b"anyone").await, None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_node_talks_only_to_the_listener_whose_certificate_it_holds() {
        let files = Files::new("pin");
        let listener = listener(&files, quiet()).await;
        let endpoint = shouting_endpoint().await;
        // The node expects another certificate than the listener shows.
        let dialer = Arc::new(Dialer::new(&node(&files, &listener, endpoint, "node", "stranger.pem"), quiet()).unwrap());
        let refused = dialer.control().await.unwrap_err();
        assert!(refused.to_string().contains("not the configured one"), "got: {refused}");
        assert_eq!(ask(listener.services["echo"], b"anyone").await, None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_that_comes_back_is_served_again() {
        let files = Files::new("again");
        let (report, said) = noted();
        let listener = listener(&files, report).await;
        let offered = listener.services["echo"];
        let endpoint = shouting_endpoint().await;
        let first = tokio::spawn(dial_forever(node(&files, &listener, endpoint, "node", "listener.pem"), quiet()));
        assert_eq!(ask_until_served(offered, b"one").await, b"ONE");
        first.abort();
        let _ = first.await;
        let second = tokio::spawn(dial_forever(node(&files, &listener, endpoint, "node", "listener.pem"), quiet()));
        assert_eq!(ask_until_served(offered, b"two").await, b"TWO");
        second.abort();
        assert!(said.lock().unwrap().iter().filter(|line| line.starts_with("node connected")).count() >= 2);
    }

    async fn until(what: &str, mut done: impl FnMut() -> bool) {
        for _ in 0..200 {
            if done() {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!("never: {what}");
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn uses_take_connections_the_node_dialed_in_advance_and_the_node_dials_new_ones() {
        let files = Files::new("spares");
        let listener = listener(&files, quiet()).await;
        let offered = listener.services["echo"];
        let endpoint = shouting_endpoint().await;
        let link = tokio::spawn(dial_forever(node(&files, &listener, endpoint, "node", "listener.pem"), quiet()));
        assert_eq!(ask_until_served(offered, b"first").await, b"FIRST");
        until("all spares dialed", || listener.spares() == SPARES).await;
        // Fewer uses than spares: every one is served from a spare, none asked for.
        let uses: Vec<_> = (0..SPARES - 1)
            .map(|i| tokio::spawn(async move {
                let mut stream = TcpStream::connect(offered).await.unwrap();
                stream.write_all(format!("spare {i}").as_bytes()).await.unwrap();
                let mut answer = [0u8; 7];
                stream.read_exact(&mut answer).await.unwrap();
                (stream, answer)
            }))
            .collect();
        let mut open = Vec::new();
        for (i, used) in uses.into_iter().enumerate() {
            let (stream, answer) = used.await.unwrap();
            assert_eq!(&answer, format!("SPARE {i}").as_bytes());
            open.push(stream);
        }
        // While those connections stay open, the node has already dialed new spares.
        until("spares made up again", || listener.spares() == SPARES).await;
        drop(open);
        link.abort();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn the_link_is_dialed_once_the_lent_endpoint_accepts() {
        let files = Files::new("starting");
        let (report, said) = noted();
        let listener = listener(&files, report).await;
        let offered = listener.services["echo"];
        // An address that nothing listens on yet: the node is still starting.
        let place = TcpListener::bind(any()).await.unwrap();
        let endpoint = place.local_addr().unwrap();
        drop(place);
        let link = tokio::spawn(dial_forever(node(&files, &listener, endpoint, "node", "listener.pem"), quiet()));
        tokio::time::sleep(Duration::from_millis(600)).await;
        assert!(said.lock().unwrap().is_empty(), "dialed before the endpoint was up: {:?}", said.lock().unwrap());
        assert_eq!(ask(offered, b"early").await, None);
        shouting_endpoint_at(endpoint).await;
        until("the node connected", || !said.lock().unwrap().is_empty()).await;
        // The first use after the link is up is served.
        assert_eq!(ask(offered, b"in time").await.as_deref(), Some(&b"IN TIME"[..]));
        link.abort();
    }

    #[test]
    fn only_loopback_endpoints_and_plain_names_are_accepted() {
        let good = BTreeMap::from([("http".to_string(), "127.0.0.1:8090".parse().unwrap())]);
        assert!(check_services(&good).is_ok());
        for (name, address) in [("http", "10.0.0.5:8090"), ("http", "0.0.0.0:8090"), ("Http", "127.0.0.1:1"), ("", "127.0.0.1:1"), ("a b", "127.0.0.1:1")] {
            let services = BTreeMap::from([(name.to_string(), address.parse().unwrap())]);
            assert!(check_services(&services).is_err(), "{name} {address}");
        }
        assert!(check_services(&BTreeMap::new()).is_err());
    }

    #[test]
    fn both_configurations_read_as_documented_and_refuse_unknown_fields() {
        let node = "server = \"203.0.113.7:18790\"\nserver_cert_file = \"/x/reader.pem\"\ncert_file = \"/x/node.pem\"\nkey_file = \"/x/node.key\"\n[services]\ngrpc = \"127.0.0.1:50051\"\nhttp = \"127.0.0.1:8090\"\n";
        let config: DialConfig = toml::from_str(node).unwrap();
        assert_eq!(config.services.len(), 2);
        assert!(toml::from_str::<DialConfig>(&("extra = 1\n".to_string() + node)).is_err());

        let reader = r#"{"listen":"0.0.0.0:18790","certFile":"/x/reader.pem","keyFile":"/x/reader.key","nodeCertFile":"/x/node.pem","services":{"grpc":"127.0.0.1:19201"}}"#;
        let config: ListenConfig = serde_json::from_str(reader).unwrap();
        assert_eq!(config.node_cert_file, PathBuf::from("/x/node.pem"));
        assert!(serde_json::from_str::<ListenConfig>(&reader.replace("\"listen\"", "\"extra\":1,\"listen\"")).is_err());
    }
}
