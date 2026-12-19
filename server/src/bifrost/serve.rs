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
//!   reader who is still reading shows progress;
//! - each listener holds at most `Config::max_http_connections` places, and
//!   one client at most `Config::max_http_conns_per_ip` of them. A place is a
//!   connection, or behind a trusted proxy a request in flight. A client is
//!   its address where the listener sees it directly, its Tor circuit on the
//!   onion listener, and its forwarded address behind a trusted proxy, where
//!   every connection comes from the proxy. A full listener is shared out
//!   fairly: a newcomer whose client holds at least two places fewer than
//!   the biggest holder takes that holder's oldest place, and one that would
//!   be the biggest holder itself is turned away. What the holders do with
//!   their places (read slowly, trickle bytes, poll) makes no difference;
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
        per_request: limits.trusted_proxy && L::MAY_BE_PROXIED,
        write_stall: limits.write_stall,
        max_held: limits.max_connections.max(1),
        max_per_client: limits.max_per_client.max(1),
        handshakes: Arc::new(Semaphore::new(HANDSHAKES)),
        registry: Mutex::new(Registry::default()),
        next_id: AtomicU64::new(0),
        origin: Instant::now(),
        said_full: AtomicU64::new(0),
    });

    loop {
        let (io, peer) = tokio::select! {
            conn = listener.accept() => conn,
            _ = signal_tx.closed() => break,
        };
        // A connection waits here for its handshake (the onion listener's
        // PROXY line) and its admission; past that many at once it is closed.
        let Ok(waiting) = shared.handshakes.clone().try_acquire_owned() else {
            drop(io);
            shared.say_full();
            continue;
        };
        tokio::spawn(serve_connection::<L>(shared.clone(), io, peer, waiting, signal_tx.clone(), close_rx.clone()));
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

/// Connections a listener holds between accept and admission: the onion
/// listener's PROXY line takes at most two seconds, the clearnet listener
/// has nothing to read. Only a process on the box can hold these (the onion
/// listener takes loopback only), and only for those two seconds.
const HANDSHAKES: usize = 64;

/// What every connection of one listener shares.
struct Shared {
    builder: http1::Builder,
    app: Router,
    /// Behind a trusted proxy: clients are forwarded addresses, known per
    /// request, so what is held and shared out is requests in flight. Else
    /// clients are peers, and what is held is connections.
    per_request: bool,
    write_stall: Duration,
    /// Connections (or, behind a proxy, requests in flight) the listener
    /// holds at once: `Config::max_http_connections`.
    max_held: usize,
    max_per_client: usize,
    handshakes: Arc<Semaphore>,
    /// A std lock: never held across an await, and every operation on it is
    /// a map update or a scan of at most a few hundred entries.
    registry: Mutex<Registry>,
    next_id: AtomicU64,
    /// Where every connection's clock starts, so their ages compare.
    origin: Instant,
    /// When the listener last said it was full, in ms after `origin` plus one.
    said_full: AtomicU64,
}

impl Shared {
    fn now(&self) -> u64 {
        ms_since(self.origin)
    }

    fn registry(&self) -> std::sync::MutexGuard<'_, Registry> {
        self.registry.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Said once a minute at most, since a flood would fill the journal.
    fn say_full(&self) {
        let now = self.now();
        let last = self.said_full.load(Ordering::Relaxed);
        if (last == 0 || now.saturating_sub(last) >= 60_000)
            && self.said_full.compare_exchange(last, now, Ordering::Relaxed, Ordering::Relaxed).is_ok()
        {
            tracing::warn!(
                max = self.max_held,
                "HTTP connection ceiling reached on a listener; turning away newcomers whose client already \
                 holds as many places as anyone, until some finish"
            );
        }
    }

    /// Whether client `key` may take one more place, closing the oldest of
    /// the biggest holder's to make room if the listener is full.
    fn take_place(&self, reg: &mut Registry, key: &str) -> Result<(), Refused> {
        if reg.count(key) >= self.max_per_client {
            return Err(Refused::Share);
        }
        if reg.held < self.max_held || reg.make_room_for(key) {
            Ok(())
        } else {
            Err(Refused::Full)
        }
    }

    /// Admits a connection that has said who it is, or says why not.
    fn admit(&self, id: u64, progress: &Arc<WriteProgress>, peer: SocketAddr) -> Result<(), Refused> {
        let mut reg = self.registry();
        let now = self.now();
        if self.per_request {
            // Connections behind a proxy belong to nobody between requests.
            // They are bounded at twice the requests in flight; past that the
            // oldest idle one goes, which the proxy simply reopens.
            if reg.conns.len() >= 2 * self.max_held && !reg.close_oldest_idle() {
                return Err(Refused::Full);
            }
            reg.add(id, progress.clone(), None, now);
        } else {
            let key = clientip::rate_limit_key(false, &HeaderMap::new(), peer);
            self.take_place(&mut reg, &key)?;
            reg.add(id, progress.clone(), Some(key), now);
        }
        Ok(())
    }

    /// Behind a proxy: a request from forwarded client `key` starts on
    /// connection `id`. Returns the token that ends it.
    fn start_request(&self, id: u64, key: String) -> Result<u64, Refused> {
        let mut reg = self.registry();
        self.take_place(&mut reg, &key)?;
        let now = self.now();
        Ok(reg.set_owner(id, Some(key), now))
    }

    fn end_request(&self, id: u64, token: u64) {
        let mut reg = self.registry();
        if reg.conns.get(&id).is_some_and(|c| c.token == token) {
            let now = self.now();
            reg.set_owner(id, None, now);
        }
    }
}

#[derive(Debug)]
enum Refused {
    /// The client holds its whole share already.
    Share,
    /// The listener is full and the client holds as many as anyone.
    Full,
}

/// Who holds a listener's places. A place is a connection, or behind a proxy
/// a request in flight; its owner is the client it is counted against.
#[derive(Default)]
struct Registry {
    conns: HashMap<u64, Place>,
    counts: HashMap<String, usize>,
    /// Places with an owner that is not closing: the sum of `counts`.
    held: usize,
    next_token: u64,
}

struct Place {
    progress: Arc<WriteProgress>,
    owner: Option<String>,
    /// When the place was taken, in ms after the listener's origin.
    since: u64,
    token: u64,
    /// Chosen to make room; no longer counted, and on its way out.
    closing: bool,
}

impl Registry {
    fn count(&self, key: &str) -> usize {
        self.counts.get(key).copied().unwrap_or(0)
    }

    fn uncount(&mut self, key: &str) {
        if let Some(n) = self.counts.get_mut(key) {
            *n -= 1;
            if *n == 0 {
                self.counts.remove(key);
            }
            self.held -= 1;
        }
    }

    fn add(&mut self, id: u64, progress: Arc<WriteProgress>, owner: Option<String>, now: u64) {
        if let Some(k) = &owner {
            *self.counts.entry(k.clone()).or_insert(0) += 1;
            self.held += 1;
        }
        self.next_token += 1;
        self.conns.insert(id, Place { progress, owner, since: now, token: self.next_token, closing: false });
    }

    fn set_owner(&mut self, id: u64, owner: Option<String>, now: u64) -> u64 {
        self.next_token += 1;
        let token = self.next_token;
        let Some(place) = self.conns.get_mut(&id) else { return token };
        if place.closing {
            return token;
        }
        let old = std::mem::replace(&mut place.owner, owner.clone());
        place.since = now;
        place.token = token;
        if let Some(k) = old {
            self.uncount(&k);
        }
        if let Some(k) = owner {
            *self.counts.entry(k).or_insert(0) += 1;
            self.held += 1;
        }
        token
    }

    fn remove(&mut self, id: u64) {
        if let Some(place) = self.conns.remove(&id) {
            if let (Some(k), false) = (place.owner, place.closing) {
                self.uncount(&k);
            }
        }
    }

    /// Makes room for `key` if some client holds at least two more places
    /// than `key` does: that client's oldest place is closed. Otherwise
    /// letting `key` in would only make it the biggest holder, and nothing
    /// is closed.
    fn make_room_for(&mut self, key: &str) -> bool {
        let mine = self.count(key);
        let Some((top, n)) = self.counts.iter().max_by(|a, b| a.1.cmp(b.1).then_with(|| b.0.cmp(a.0))) else {
            return false;
        };
        if mine + 2 > *n {
            return false;
        }
        let top = top.clone();
        let victim = self
            .conns
            .iter()
            .filter(|(_, p)| !p.closing && p.owner.as_deref() == Some(top.as_str()))
            .min_by_key(|(_, p)| p.since)
            .map(|(id, _)| *id);
        match victim {
            Some(id) => {
                self.close(id);
                true
            }
            None => false,
        }
    }

    /// Behind a proxy: closes the connection that has been idle longest.
    fn close_oldest_idle(&mut self) -> bool {
        let victim = self
            .conns
            .iter()
            .filter(|(_, p)| !p.closing && p.owner.is_none())
            .min_by_key(|(_, p)| p.since)
            .map(|(id, _)| *id);
        victim.map(|id| self.close(id)).is_some()
    }

    fn close(&mut self, id: u64) {
        let Some(place) = self.conns.get_mut(&id) else { return };
        place.closing = true;
        place.progress.evicted.store(true, Ordering::Relaxed);
        place.progress.abort.store(true, Ordering::Relaxed);
        place.progress.wake.notify_one();
        if let Some(k) = place.owner.clone() {
            self.uncount(&k);
        }
    }
}

/// Takes a connection off its listener's registry when its task ends.
struct Listed<'a> {
    shared: &'a Shared,
    id: u64,
}

impl Drop for Listed<'_> {
    fn drop(&mut self) {
        self.shared.registry().remove(self.id);
    }
}

async fn serve_connection<L: Accept>(
    shared: Arc<Shared>,
    io: TcpStream,
    peer: SocketAddr,
    waiting: OwnedSemaphorePermit,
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
    let id = shared.next_id.fetch_add(1, Ordering::Relaxed);
    let progress = Arc::new(WriteProgress::new(shared.origin));
    if let Err(why) = shared.admit(id, &progress, peer) {
        match why {
            Refused::Share => tracing::debug!("per-client HTTP connection limit reached; closing"),
            Refused::Full => shared.say_full(),
        }
        return;
    }
    let _listed = Listed { shared: &shared, id };
    drop(waiting);

    limit_unsent(&io);

    // The router as one tower service; each request gets the peer address
    // the way `into_make_service_with_connect_info` gave it before.
    let router = TowerToHyperService::new(shared.app.clone());
    let per_request = shared.per_request.then(|| shared.clone());
    let service = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
        req.extensions_mut().insert(ConnectInfo(peer));
        let held = match &per_request {
            None => None,
            Some(shared) => {
                let key = clientip::rate_limit_key(true, req.headers(), peer);
                match shared.start_request(id, key) {
                    Ok(token) => Some(RequestHeld { shared: shared.clone(), id, token }),
                    Err(why) => {
                        if matches!(why, Refused::Full) {
                            shared.say_full();
                        }
                        return Either::Left(std::future::ready(Ok(too_many_in_flight())));
                    }
                }
            }
        };
        let answer = hyper::service::Service::call(&router, req);
        Either::Right(async move {
            let res: Response<Body> = answer.await?;
            Ok::<_, Infallible>(match held {
                None => res,
                // Held until hyper has taken the last of the body, or the
                // connection is gone. The tail of a large answer may still
                // be in hyper's and the kernel's buffers then.
                Some(held) => res.map(|body| Body::new(HeldBody { body, _held: held })),
            })
        })
    });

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
                    tracing::debug!(
                        "a full listener closed the oldest connection of the client holding the most, to make room"
                    );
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

/// Behind a proxy, a request's place, given back when its body is done.
struct RequestHeld {
    shared: Arc<Shared>,
    id: u64,
    token: u64,
}

impl Drop for RequestHeld {
    fn drop(&mut self) {
        self.shared.end_request(self.id, self.token);
    }
}

/// How much of an answer the kernel may hold unsent for one HTTP socket.
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
const UNSENT_LOW_WATER: i32 = 32 * 1024;

/// Sets `TCP_NOTSENT_LOWAT` on an HTTP socket. Linux reports a TCP socket
/// writable only once a third of its send buffer has drained, and on
/// loopback, where both production listeners face their relay (Caddy, the
/// Tor daemon), the kernel sizes that buffer at about 2.6 MB. A visitor
/// reading steadily at 20 KB/s then went more than 30 s between writes that
/// moved a byte, and the write limit cut them. With the mark, a write is
/// taken only while less than `UNSENT_LOW_WATER` is waiting to be sent, and
/// the socket is writable again as soon as it is, so steady readers of the
/// editor bundle at 10, 20 and 30 KB/s all finished on Linux, and the kernel
/// holds at most about that much of an unread answer (the cgroup charges it
/// to the service). 32 KiB gave the same progress as 128 KiB in those runs:
/// on loopback the kernel moves data in steps of up to 64 KiB either way.
/// Bytes already in flight are not limited, so throughput is not either. It
/// stays on the socket after a websocket upgrade, which on loopback costs
/// nothing.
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

/// The answer to a forwarded client past its share, or holding as many as
/// anyone on a full listener. It closes the connection, so the proxy does
/// not reuse one this client may be holding up.
fn too_many_in_flight() -> Response<Body> {
    let mut res = Response::new(Body::from("too many requests in flight from one client\n"));
    *res.status_mut() = StatusCode::TOO_MANY_REQUESTS;
    let headers = res.headers_mut();
    headers.insert(header::CONTENT_TYPE, header::HeaderValue::from_static("text/plain; charset=utf-8"));
    headers.insert(header::CONNECTION, header::HeaderValue::from_static("close"));
    headers.insert(header::RETRY_AFTER, header::HeaderValue::from_static("5"));
    res
}

/// A response body that holds its request's place until hyper drops it,
/// which is when hyper has taken the last of it (some may still be waiting in
/// hyper's and the kernel's buffers) or the connection is gone.
struct HeldBody {
    body: Body,
    _held: RequestHeld,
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

/// What a connection's socket reports to its task.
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
    /// Set when a full listener closes this connection to make room.
    evicted: AtomicBool,
    /// Wakes the task when a stall begins or the connection is closed to
    /// make room.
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
            Poll::Ready(Ok(n)) if *n > 0 => self.stalled_since.store(0, Ordering::Relaxed),
            Poll::Ready(_) => {}
        }
    }

    /// How long a write has been waiting with nothing written, if one is.
    fn stalled_for(&self) -> Option<Duration> {
        match self.stalled_since.load(Ordering::Relaxed) {
            0 => None,
            since => Some(Duration::from_millis(ms_since(self.origin).saturating_sub(since))),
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
