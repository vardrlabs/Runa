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
//!   them used up the descriptor table both listeners share;
//! - each listener serves at most `Config::max_http_connections` HTTP
//!   connections at once, and one client at most
//!   `Config::max_http_conns_per_ip` of them. Past either, a new connection
//!   is closed at once. A client is its address where the listener sees it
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
use std::sync::Arc;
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
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};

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
    });
    let slots = Arc::new(Semaphore::new(limits.max_connections.clamp(1, Semaphore::MAX_PERMITS)));
    let mut said_full: Option<Instant> = None;

    loop {
        let (io, peer) = tokio::select! {
            conn = listener.accept() => conn,
            _ = signal_tx.closed() => break,
        };
        let Ok(slot) = slots.clone().try_acquire_owned() else {
            // Full: closed at once, so a flood costs a descriptor for no time
            // at all. Said once a minute at most, since a flood would fill the
            // journal otherwise.
            drop(io);
            if said_full.is_none_or(|t| t.elapsed() >= Duration::from_secs(60)) {
                said_full = Some(Instant::now());
                tracing::warn!(
                    max = limits.max_connections,
                    "HTTP connection ceiling reached on a listener; closing new connections until some finish"
                );
            }
            continue;
        };
        tokio::spawn(serve_connection::<L>(
            shared.clone(),
            io,
            peer,
            slot,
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

/// What every connection of one listener shares.
struct Shared {
    builder: http1::Builder,
    app: Router,
    clients: Arc<ConnGuard>,
    per_request: bool,
    write_stall: Duration,
}

async fn serve_connection<L: Accept>(
    shared: Arc<Shared>,
    io: TcpStream,
    peer: SocketAddr,
    _slot: OwnedSemaphorePermit,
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
                // Held until the answer has been written out or the
                // connection is gone.
                Some(slot) => res.map(|body| Body::new(HeldBody { body, _slot: slot })),
            })
        })
    });

    let progress = Arc::new(WriteProgress::new());
    let io = Watched { io, progress: progress.clone() };
    let conn = shared.builder.serve_connection(TokioIo::new(io), service).with_upgrades();
    let write_stall = shared.write_stall;

    let mut conn = pin!(conn);
    let mut signal_closed = pin!(signal_tx.closed());
    let mut shutting_down = false;
    loop {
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
/// which is when the answer is complete or the connection is gone.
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

/// When a write to a connection last made progress, as its IO reports it to
/// the connection's task.
struct WriteProgress {
    origin: Instant,
    /// Milliseconds after `origin`, plus one, since a write has been waiting
    /// with nothing written; zero while no write is waiting.
    stalled_since: AtomicU64,
    /// Set when the task gives up on the connection: the socket is then reset
    /// on drop rather than closed, so the kernel does not keep the unsent
    /// answer, and keep probing a client that is not reading, after the
    /// descriptor is gone.
    abort: AtomicBool,
}

impl WriteProgress {
    fn new() -> Self {
        WriteProgress { origin: Instant::now(), stalled_since: AtomicU64::new(0), abort: AtomicBool::new(false) }
    }

    fn now(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_millis()).unwrap_or(u64::MAX - 1) + 1
    }

    fn note(&self, result: &Poll<io::Result<usize>>) {
        match result {
            Poll::Pending => {
                let _ = self.stalled_since.compare_exchange(0, self.now(), Ordering::Relaxed, Ordering::Relaxed);
            }
            Poll::Ready(Ok(n)) if *n > 0 => self.stalled_since.store(0, Ordering::Relaxed),
            Poll::Ready(_) => {}
        }
    }

    /// How long a write has been waiting with nothing written, if one is.
    fn stalled_for(&self) -> Option<Duration> {
        match self.stalled_since.load(Ordering::Relaxed) {
            0 => None,
            since => Some(Duration::from_millis(self.now().saturating_sub(since))),
        }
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
        Pin::new(&mut self.io).poll_read(cx, buf)
    }
}

impl AsyncWrite for Watched {
    fn poll_write(mut self: Pin<&mut Self>, cx: &mut Context<'_>, buf: &[u8]) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write(cx, buf);
        self.progress.note(&result);
        result
    }

    fn poll_write_vectored(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let result = Pin::new(&mut self.io).poll_write_vectored(cx, bufs);
        self.progress.note(&result);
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
