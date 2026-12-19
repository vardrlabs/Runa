//! The server's own accept loop, for the clearnet and onion listeners.
//!
//! `axum::serve` builds each hyper connection without a timer, and hyper
//! needs one to run its header-read timeout. So under it a connection that
//! sent part of a request head and stopped was kept forever, with hyper's
//! read buffer (up to about 400 KB) behind it, and a kept-alive connection
//! that went quiet after a response stayed open just as long. Locally, 1,000
//! such connections held 425 MB. Behind Caddy that lands on Caddy, but the
//! onion listener has Tor connect straight to this process.
//!
//! This loop is `axum::serve` (0.8.9) with these limits added to each
//! connection:
//!
//! - a request's head has `Config::http_header_timeout` to arrive, counted
//!   from the moment hyper starts waiting for it, which for a kept-alive
//!   connection is the end of the previous response. So the same limit
//!   closes an idle kept-alive connection;
//! - hyper buffers at most `MAX_HEAD_BYTES` of a connection's input, and a
//!   head that does not fit is answered 431 and closed;
//! - a write that makes no progress for `Config::http_write_stall` closes the
//!   connection. Without it a client that sent a request and never read the
//!   answer held the connection, its descriptor and its buffers (and for a
//!   static file a second descriptor) until the process exited, and enough of
//!   them used up the descriptor table both listeners share. Each socket gets
//!   a low-water mark on its unsent bytes (`limit_unsent`), so on Linux a
//!   reader who is still reading shows progress every few seconds;
//! - each listener serves at most `Config::max_http_connections` HTTP
//!   connections at once, and one client at most
//!   `Config::max_http_conns_per_ip` of them. A client past its share is
//!   closed at once. On a full listener a newcomer within its share takes the
//!   place of the connection that has gone longest without moving a byte,
//!   once that is `EVICT_QUIET`, and is closed if there is none, so clients
//!   that hold connections they never use cannot keep a listener full. A
//!   client is its address where the listener sees it
//!   directly, its Tor circuit on the onion listener, and its forwarded
//!   address behind a trusted proxy, where it is counted per request in
//!   flight rather than per connection, since every connection comes from
//!   the proxy;
//! - when the server stops, connections still in flight get `DRAIN_LIMIT`
//!   to finish before the process exits anyway.
//!
//! A connection leaves all of these when it becomes a websocket: hyper hands
//! the socket to the websocket layer, which has its own caps and its own
//! write limit, and the connection's task here ends.
//!
//! Anything a listener reads before HTTP starts (the onion listener's PROXY
//! line) is read in the connection's own task, so one connection that sends
//! nothing delays no other.
//!
//! Everything else is as before: HTTP/1.1 only (axum is built without
//! HTTP/2), websocket upgrades, the peer address as `ConnectInfo`, and the
//! same order at a stop: stop accepting, ask every open HTTP connection to
//! finish what it is doing and close, wait for them, return. An upgraded
//! websocket has left hyper by then, as it had under `axum::serve`; the
//! restart handover in `shutdown_sequence` has already told it to restart
//! before the stop signal resolves.
//!
//! One thing is new at a stop: `main` now stops the onion listener at the
//! same moment as the clearnet one. Before, it kept accepting until the
//! process exited.

use std::convert::Infallible;
use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::pin::{pin, Pin};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use axum::body::{Body, HttpBody};
use axum::extract::ConnectInfo;
use axum::http::{header, HeaderMap, Response, StatusCode};
use axum::Router;
use futures_util::future::Either;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{watch, Notify, OwnedSemaphorePermit, Semaphore};

use crate::bifrost::limits::ConnGuard;
use crate::config::Config;
use crate::heimdall::clientip;

/// The most of a connection's input hyper will hold, and so the largest
/// request head it accepts. Browsers send well under 8 KiB here (nothing on
/// this origin sets a cookie); hyper's minimum is 8 KiB.
pub const MAX_HEAD_BYTES: usize = 16 * 1024;

/// How long connections still in flight at a stop get to finish. `/api`
/// requests are held to `Config::http_request_timeout` (ten seconds) and
/// request heads to `Config::http_header_timeout`, so this is reached only
/// by something like a very slow download of a static file.
pub const DRAIN_LIMIT: Duration = Duration::from_secs(10);

/// How long a connection must have gone without reading or writing a byte
/// before a full listener may close it to make room for a new one. Under the
/// 10 s header timeout, so a connection that sends nothing can be made to
/// give way before that timeout would close it anyway; over the gap an
/// honest visitor reading at 20 KB/s leaves between writes (about 6.5 s on
/// Linux with `limit_unsent`'s mark), so such a visitor is not picked, and
/// the quietest connection goes first in any case.
pub const EVICT_QUIET: Duration = Duration::from_secs(8);

/// The per-connection limits `serve` applies.
#[derive(Clone, Copy, Debug)]
pub struct HttpLimits {
    pub header_timeout: Duration,
    pub max_head_bytes: usize,
    pub drain_limit: Duration,
    pub write_stall: Duration,
    pub max_connections: usize,
    pub max_per_client: usize,
    pub trusted_proxy: bool,
    pub evict_quiet: Duration,
}

impl HttpLimits {
    pub fn from_config(cfg: &Config) -> Self {
        HttpLimits {
            header_timeout: cfg.http_header_timeout,
            max_head_bytes: MAX_HEAD_BYTES,
            drain_limit: DRAIN_LIMIT,
            write_stall: cfg.http_write_stall,
            max_connections: cfg.max_http_connections,
            max_per_client: cfg.max_http_conns_per_ip,
            trusted_proxy: cfg.trusted_proxy,
            evict_quiet: EVICT_QUIET,
        }
    }

    fn builder(&self) -> http1::Builder {
        let mut b = http1::Builder::new();
        b.timer(TokioTimer::new())
            .header_read_timeout(self.header_timeout)
            .max_buf_size(self.max_head_bytes)
            .keep_alive(true);
        b
    }
}

/// A listener `serve` runs: the clearnet `TcpListener` or the onion
/// listener's `TorListener`.
pub trait Accept: Send + 'static {
    /// Whether a trusted reverse proxy may stand between this listener and
    /// its clients. If so, and `RUNA_TRUSTED_PROXY=1`, the peer is the proxy
    /// and a client is known only from the request's forwarded address.
    const MAY_BE_PROXIED: bool;

    /// The next connection, as soon as the kernel has one. Must not wait on
    /// anything the client sends.
    fn accept(&mut self) -> impl Future<Output = (TcpStream, SocketAddr)> + Send;

    /// What the connection must say before HTTP starts, read in the
    /// connection's own task. `None` drops the connection.
    fn handshake(
        stream: TcpStream,
        peer: SocketAddr,
    ) -> impl Future<Output = Option<(TcpStream, SocketAddr)>> + Send;
}

impl Accept for TcpListener {
    const MAY_BE_PROXIED: bool = true;

    async fn accept(&mut self) -> (TcpStream, SocketAddr) {
        // axum's handling of accept errors: back off on running out of
        // descriptors, log it, never give up.
        axum::serve::Listener::accept(self).await
    }

    async fn handshake(stream: TcpStream, peer: SocketAddr) -> Option<(TcpStream, SocketAddr)> {
        Some((stream, peer))
    }
}

/// Serve `app` on `listener` until `signal` resolves, then stop accepting,
/// let open HTTP connections finish (for at most `limits.drain_limit`), and
/// return. Accept errors are handled by the listener, as under `axum::serve`.
pub async fn serve<L, F>(mut listener: L, app: Router, limits: HttpLimits, signal: F)
where
    L: Accept,
    F: Future<Output = ()> + Send + 'static,
{
    // As in axum: `signal_tx` closes when the stop signal has resolved, and
    // `close_tx` closes when the last connection task has dropped its
    // receiver.
    let (signal_tx, signal_rx) = watch::channel(());
    tokio::spawn(async move {
        signal.await;
        drop(signal_rx);
    });
    let (close_tx, close_rx) = watch::channel(());
    let shared = Arc::new(Shared {
        builder: limits.builder(),
        app,
        clients: Arc::new(ConnGuard::new(limits.max_per_client, Duration::ZERO)),
        per_request: limits.trusted_proxy && L::MAY_BE_PROXIED,
        write_stall: limits.write_stall,
        evict_quiet: limits.evict_quiet,
        slots: Arc::new(Semaphore::new(limits.max_connections.clamp(1, Semaphore::MAX_PERMITS))),
        contenders: Arc::new(Semaphore::new(CONTENDERS)),
        live: Mutex::new(HashMap::new()),
        next_id: AtomicU64::new(0),
        origin: Instant::now(),
        said_full: AtomicU64::new(0),
        max_connections: limits.max_connections,
    });

    loop {
        let (io, peer) = tokio::select! {
            conn = listener.accept() => conn,
            _ = signal_tx.closed() => break,
        };
        // A free place, or else a place among the few that may try to make
        // room once they have said who they are. Past both, the connection
        // is closed at once, so a flood costs a descriptor for no time.
        let place = match shared.slots.clone().try_acquire_owned() {
            Ok(slot) => Place::Free(slot),
            Err(_) => match shared.contenders.clone().try_acquire_owned() {
                Ok(waiting) => Place::Contending(waiting),
                Err(_) => {
                    drop(io);
                    shared.say_full();
                    continue;
                }
            },
        };
        tokio::spawn(serve_connection::<L>(
            shared.clone(),
            io,
            peer,
            place,
            signal_tx.clone(),
            close_rx.clone(),
        ));
    }

    drop(close_rx);
    drop(listener);
    let open = close_tx.receiver_count();
    if tokio::time::timeout(limits.drain_limit, close_tx.closed()).await.is_err() {
        tracing::info!(
            open = close_tx.receiver_count(),
            of = open,
            "connections still open after the drain limit; stopping anyway"
        );
    }
}

/// Connections a full listener lets finish their handshake and look for a
/// quiet connection to replace. Small: the onion handshake takes at most
/// two seconds, and the clearnet one none.
const CONTENDERS: usize = 16;

/// How long a newcomer waits for the place a closed connection gives back.
/// The closed connection's task lets go of it as soon as it runs.
const ROOM_WAIT: Duration = Duration::from_secs(2);

/// A connection's place on its listener.
enum Place {
    Free(OwnedSemaphorePermit),
    /// The listener was full at accept: the connection must make room.
    Contending(OwnedSemaphorePermit),
}

/// What every connection of one listener shares.
struct Shared {
    builder: http1::Builder,
    app: Router,
    clients: Arc<ConnGuard>,
    per_request: bool,
    write_stall: Duration,
    evict_quiet: Duration,
    slots: Arc<Semaphore>,
    contenders: Arc<Semaphore>,
    /// Every connection being served, by id, for finding the quietest when
    /// the listener is full. A std lock: it is never held across an await,
    /// and only for a scan of at most `max_connections` entries.
    live: Mutex<HashMap<u64, Arc<WriteProgress>>>,
    next_id: AtomicU64,
    /// Where every connection's clock starts, so their quiet times compare.
    origin: Instant,
    /// When the listener last said it was full, in ms after `origin` plus one.
    said_full: AtomicU64,
    max_connections: usize,
}

impl Shared {
    /// Said once a minute at most, since a flood would fill the journal.
    fn say_full(&self) {
        let now = ms_since(self.origin);
        let last = self.said_full.load(Ordering::Relaxed);
        if (last == 0 || now.saturating_sub(last) >= 60_000)
            && self.said_full.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
        {
            tracing::warn!(
                max = self.max_connections,
                "HTTP connection ceiling reached on a listener, with no connection quiet enough to give way; \
                 closing new connections until some finish"
            );
        }
    }

    /// Close the connection that has gone longest without moving a byte,
    /// if it has gone at least `evict_quiet`. True if one was asked to go.
    fn make_room(&self) -> bool {
        let live = self.live.lock().unwrap_or_else(|e| e.into_inner());
        let quietest = live
            .values()
            .filter(|p| !p.evicted.load(Ordering::Relaxed))
            .map(|p| (p.quiet_for(), p))
            .filter(|(q, _)| *q >= self.evict_quiet)
            .max_by_key(|(q, _)| *q);
        match quietest {
            Some((_, p)) => {
                p.evicted.store(true, Ordering::Relaxed);
                p.abort.store(true, Ordering::Relaxed);
                p.wake.notify_one();
                true
            }
            None => false,
        }
    }
}

/// Takes a connection off the live list when its task ends.
struct Listed<'a> {
    shared: &'a Shared,
    id: u64,
}

impl Drop for Listed<'_> {
    fn drop(&mut self) {
        self.shared.live.lock().unwrap_or_else(|e| e.into_inner()).remove(&self.id);
    }
}

async fn serve_connection<L: Accept>(
    shared: Arc<Shared>,
    io: TcpStream,
    peer: SocketAddr,
    place: Place,
    signal_tx: watch::Sender<()>,
    _close_rx: watch::Receiver<()>,
) {
    let (io, peer) = tokio::select! {
        done = L::handshake(io, peer) => match done {
            Some(c) => c,
            None => return,
        },
        _ = signal_tx.closed() => return,
    };
    // Where the peer is the client, the client's share is taken here, for
    // the life of the connection. Behind a proxy it is taken per request.
    let _client = if shared.per_request {
        None
    } else {
        let key = clientip::rate_limit_key(false, &HeaderMap::new(), peer);
        match ClientSlot::take(&shared.clients, key) {
            Some(s) => Some(s),
            None => {
                tracing::debug!("per-client HTTP connection limit reached; closing");
                return;
            }
        }
    };
    // A full listener: a client within its share may take the place of a
    // connection that has gone quiet. One that holds its share already was
    // turned away above, so no client can push others out to grow past it.
    let _slot = match place {
        Place::Free(slot) => slot,
        Place::Contending(waiting) => {
            if !shared.make_room() {
                drop(waiting);
                shared.say_full();
                return;
            }
            match tokio::time::timeout(ROOM_WAIT, shared.slots.clone().acquire_owned()).await {
                Ok(Ok(slot)) => slot,
                _ => return,
            }
        }
    };

    limit_unsent(&io);

    // The router as one tower service; each request gets the peer address
    // the way `into_make_service_with_connect_info` gave it before.
    let router = TowerToHyperService::new(shared.app.clone());
    let forwarded = shared.per_request.then(|| shared.clients.clone());
    let service = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
        req.extensions_mut().insert(ConnectInfo(peer));
        let slot = match &forwarded {
            None => None,
            Some(clients) => {
                let key = clientip::rate_limit_key(true, req.headers(), peer);
                match ClientSlot::take(clients, key) {
                    Some(s) => Some(s),
                    None => return Either::Left(std::future::ready(Ok(too_many_in_flight()))),
                }
            }
        };
        let answer = hyper::service::Service::call(&router, req);
        Either::Right(async move {
            let res: Response<Body> = answer.await?;
            Ok::<_, Infallible>(match slot {
                None => res,
                // Held until hyper has taken the last of the body, or the
                // connection is gone. The tail of a large answer may still
                // be in hyper's and the kernel's buffers then; the
                // connection itself is still counted against the listener.
                Some(slot) => res.map(|body| Body::new(HeldBody { body, _slot: slot })),
            })
        })
    });

    let progress = Arc::new(WriteProgress::new(shared.origin));
    let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
    shared.live.lock().unwrap_or_else(|e| e.into_inner()).insert(id, progress.clone());
    let _listed = Listed { shared: &shared, id };

    let io = Watched { io, progress: progress.clone() };
    let conn = shared.builder.serve_connection(TokioIo::new(io), service).with_upgrades();
    let write_stall = shared.write_stall;

    let mut conn = pin!(conn);
    let mut signal_closed = pin!(signal_tx.closed());
    let mut shutting_down = false;
    loop {
        // The sleep is worked out again whenever a stall begins (the socket
        // wakes this task then), so the limit is counted from the stall.
        let check_in = progress.stalled_for().map_or(write_stall, |d| write_stall.saturating_sub(d));
        tokio::select! {
            result = conn.as_mut() => {
                if let Err(e) = result {
                    tracing::debug!(error = %e, "http connection ended with an error");
                }
                break;
            }
            _ = &mut signal_closed, if !shutting_down => {
                shutting_down = true;
                conn.as_mut().graceful_shutdown();
            }
            _ = progress.wake.notified() => {
                if progress.evicted.load(Ordering::Relaxed) {
                    tracing::debug!("http connection went quiet on a full listener; closing it to make room");
                    break;
                }
            }
            _ = tokio::time::sleep(check_in) => {
                if progress.stalled_for().is_some_and(|d| d >= write_stall) {
                    tracing::debug!("http connection wrote nothing for the write limit; closing");
                    progress.abort.store(true, Ordering::Relaxed);
                    break;
                }
            }
        }
    }
}

/// How much of an answer the kernel may hold unsent for one HTTP socket.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const UNSENT_LOW_WATER: i32 = 128 * 1024;

/// Sets `TCP_NOTSENT_LOWAT` on an HTTP socket. Linux reports a TCP socket
/// writable only once a third of its send buffer has drained, and on
/// loopback, where both production listeners face their relay (Caddy, the
/// Tor daemon), the kernel sizes that buffer at about 2.6 MB. A visitor
/// reading steadily at 20 KB/s then went more than 30 s between writes that
/// moved a byte, and the write limit cut them. With the mark, a write is
/// taken only while less than `UNSENT_LOW_WATER` is waiting to be sent, and
/// the socket is writable again as soon as it is, so at 20 KB/s progress
/// shows every six seconds or so, and the kernel holds at most about that
/// much of an unread answer (the cgroup charges it to the service). Bytes
/// already in flight are not limited, so throughput is not either. It stays
/// on the socket after a websocket upgrade, which on loopback costs nothing.
///
/// Linux only: it is where RÚNA is deployed. macOS's loopback behaves
/// differently (see `a_reader_at_a_steady_modest_rate_is_never_cut`), and
/// macOS is a development platform here.
#[allow(unsafe_code)]
fn limit_unsent(io: &TcpStream) {
    #[cfg(target_os = "linux")]
    {
        use std::os::fd::AsRawFd;
        let v: libc::c_int = UNSENT_LOW_WATER;
        // SAFETY: setsockopt on a descriptor this function borrows open, with
        // a pointer to a live c_int and its exact size; nothing is retained.
        let rc = unsafe {
            libc::setsockopt(
                io.as_raw_fd(),
                libc::IPPROTO_TCP,
                libc::TCP_NOTSENT_LOWAT,
                (&v as *const libc::c_int).cast::<libc::c_void>(),
                std::mem::size_of::<libc::c_int>() as libc::socklen_t,
            )
        };
        if rc != 0 {
            tracing::debug!(error = %io::Error::last_os_error(), "could not set TCP_NOTSENT_LOWAT");
        }
    }
    #[cfg(not(target_os = "linux"))]
    let _ = io;
}

/// One client's share of a listener, given back on drop.
struct ClientSlot {
    clients: Arc<ConnGuard>,
    key: String,
}

impl ClientSlot {
    fn take(clients: &Arc<ConnGuard>, key: String) -> Option<Self> {
        clients.acquire(&key).then(|| ClientSlot { clients: clients.clone(), key })
    }
}

impl Drop for ClientSlot {
    fn drop(&mut self) {
        self.clients.release(&self.key);
    }
}

/// The answer to a forwarded client with too many requests in flight. It
/// closes the connection, so the proxy does not reuse one this client may be
/// holding up.
fn too_many_in_flight() -> Response<Body> {
    let mut res = Response::new(Body::from("too many requests in flight from one client\n"));
    *res.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    let headers = res.headers_mut();
    headers.insert(header::CONTENT_TYPE, header::HeaderValue::from_static("text/plain; charset=utf-8"));
    headers.insert(header::CONNECTION, header::HeaderValue::from_static("close"));
    headers.insert(header::RETRY_AFTER, header::HeaderValue::from_static("5"));
    res
}

/// A response body that holds its client's share until hyper drops it,
/// which is when hyper has taken the last of it (some may still be waiting in
/// hyper's and the kernel's buffers) or the connection is gone.
struct HeldBody {
    body: Body,
    _slot: ClientSlot,
}

impl HttpBody for HeldBody {
    type Data = <Body as HttpBody>::Data;
    type Error = <Body as HttpBody>::Error;

    fn poll_frame(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<Option<Result<hyper::body::Frame<Self::Data>, Self::Error>>> {
        Pin::new(&mut self.body).poll_frame(cx)
    }

    fn is_end_stream(&self) -> bool {
        self.body.is_end_stream()
    }

    fn size_hint(&self) -> hyper::body::SizeHint {
        self.body.size_hint()
    }
}

/// What a connection's socket reports to its task, and to a full listener
/// looking for a connection to close.
struct WriteProgress {
    origin: Instant,
    /// Milliseconds after `origin`, plus one, since a write has been waiting
    /// with nothing written; zero while no write is waiting.
    stalled_since: AtomicU64,
    /// Milliseconds after `origin`, plus one, of the last read or write that
    /// moved a byte (or of the connection's start).
    moved_at: AtomicU64,
    /// Set when the task gives up on the connection: the socket is then reset
    /// on drop rather than closed, so the kernel does not keep the unsent
    /// answer, and keep probing a client that is not reading, after the
    /// descriptor is gone.
    abort: AtomicBool,
    /// Set by a full listener that chose this connection to make room.
    evicted: AtomicBool,
    /// Wakes the task when a stall begins or the connection is chosen.
    wake: Notify,
}

fn ms_since(origin: Instant) -> u64 {
    u64::try_from(origin.elapsed().as_millis()).unwrap_or(u64::MAX - 1) + 1
}

impl WriteProgress {
    fn new(origin: Instant) -> Self {
        WriteProgress {
            origin,
            stalled_since: AtomicU64::new(0),
            moved_at: AtomicU64::new(ms_since(origin)),
            abort: AtomicBool::new(false),
            evicted: AtomicBool::new(false),
            wake: Notify::new(),
        }
    }

    fn note_write(&self, result: &Poll<io::Result<usize>>) {
        match result {
            Poll::Pending => {
                let now = ms_since(self.origin);
                if self.stalled_since.compare_exchange(0, now, Ordering::Relaxed, Ordering::Relaxed).is_ok() {
                    self.wake.notify_one();
                }
            }
            Poll::Ready(Ok(n)) if *n > 0 => {
                self.stalled_since.store(0, Ordering::Relaxed);
                self.moved_at.store(ms_since(self.origin), Ordering::Relaxed);
            }
            Poll::Ready(_) => {}
        }
    }

    fn note_read(&self) {
        self.moved_at.store(ms_since(self.origin), Ordering::Relaxed);
    }

    /// How long a write has been waiting with nothing written, if one is.
    fn stalled_for(&self) -> Option<Duration> {
        match self.stalled_since.load(Ordering::Relaxed) {
            0 => None,
            since => Some(Duration::from_millis(ms_since(self.origin).saturating_sub(since))),
        }
    }

    /// How long since a byte moved either way.
    fn quiet_for(&self) -> Duration {
        Duration::from_millis(ms_since(self.origin).saturating_sub(self.moved_at.load(Ordering::Relaxed)))
    }
}

/// A connection's socket, reporting each write's progress. It stays under
/// the connection after a websocket upgrade, where nothing reads the reports
/// any more and it is a plain socket.
struct Watched {
    io: TcpStream,
    progress: Arc<WriteProgress>,
}

impl Drop for Watched {
    fn drop(&mut self) {
        if self.progress.abort.load(Ordering::Relaxed) {
            let _ = self.io.set_zero_linger();
        }
    }
}

impl AsyncRead for Watched {
    fn poll_read(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &mut ReadBuf<'_>) -> Poll<io::Result<()>> {
        let before = buf.filled().len();
        let result = Pin::new(&mut self.io).poll_read(cx, buf);
        if matches!(result, Poll::Ready(Ok(()))) && buf.filled().len() > before {
            self.progress.note_read();
        }
        result
    }
}

impl AsyncWrite for Watched {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write(cx, buf);
        self.progress.note_write(&result);
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.progress.note_write(&result);
        result
    }

    fn is_write_vectored(&self) -> bool {
        self.io.is_write_vectored()
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.io).poll_shutdown(cx)
    }
}

/// Resolves when the process should stop serving: `main` hands it to both
/// listeners as their stop signal. `signal` resolves on a stop request
/// (SIGTERM or Ctrl-C in `main`); it is called once for the first and once
/// more to listen for a second. Tests pass their own.
///
/// Rooms live only in memory. With people connected, the first signal warns
/// every open room and waits out `RUNA_SHUTDOWN_GRACE_SECS`. It stops early if
/// everyone leaves, and a second signal stops it at once. Then, with a restart
/// key, every member still connected is handed a ticket for their room and
/// disconnected, and brings the room back on the next process. Without one,
/// the rooms end here. With nobody connected there is nobody to warn or hand
/// anything to, so it stops straight away.
///
/// Until this resolves both listeners keep accepting, as they did under
/// `axum::serve`.
pub async fn shutdown_sequence<S, Fut>(state: crate::AppState, mut signal: S)
where
    S: FnMut() -> Fut,
    Fut: Future<Output = ()>,
{
    signal().await;
    let grace = state.cfg.shutdown_grace;
    let live = state.live_connections();
    if live == 0 {
        tracing::info!("shutdown signal received with nobody connected; stopping");
        return;
    }
    if grace.is_zero() {
        hand_over(&state).await;
        return;
    }
    // Listening for the second signal starts before the countdown, so one sent
    // during it cannot be missed.
    let second = signal();
    tokio::pin!(second);
    let rooms = state.begin_restart(grace).await;
    tracing::info!(
        connections = live,
        rooms,
        grace_secs = grace.as_secs(),
        "shutdown signal received; warned every open room. Send it again to stop now"
    );
    let deadline = tokio::time::Instant::now() + grace;
    loop {
        tokio::select! {
            _ = tokio::time::sleep_until(deadline) => break,
            _ = &mut second => {
                tracing::info!("second shutdown signal; stopping now");
                break;
            }
            _ = tokio::time::sleep(std::time::Duration::from_millis(500)) => {
                if state.live_connections() == 0 {
                    tracing::info!("everyone left before the restart; stopping now");
                    break;
                }
            }
        }
    }
    hand_over(&state).await;
}

/// Give out the tickets, then wait briefly for the connections they close.
async fn hand_over(state: &crate::AppState) {
    let rooms = state.hand_over().await;
    if rooms == 0 {
        tracing::info!("stopping; the open rooms end with this process");
        return;
    }
    let deadline = tokio::time::Instant::now() + std::time::Duration::from_secs(3);
    while state.live_connections() > 0 && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    tracing::info!(rooms, "handed open rooms their tickets to the next process; stopping");
}
