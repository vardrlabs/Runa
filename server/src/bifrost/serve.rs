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
//! This loop is `axum::serve` (0.8.9) with three limits added to each
//! connection:
//!
//! - a request's head has `Config::http_header_timeout` to arrive, counted
//!   from the moment hyper starts waiting for it, which for a kept-alive
//!   connection is the end of the previous response. So the same limit
//!   closes an idle kept-alive connection;
//! - hyper buffers at most `MAX_HEAD_BYTES` of a connection's input, and a
//!   head that does not fit is answered 431 and closed;
//! - when the server stops, connections still in flight get `DRAIN_LIMIT`
//!   to finish before the process exits anyway.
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

use std::future::Future;
use std::net::SocketAddr;
use std::pin::pin;
use std::time::Duration;

use axum::extract::ConnectInfo;
use axum::serve::Listener;
use axum::Router;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper_util::rt::{TokioIo, TokioTimer};
use hyper_util::service::TowerToHyperService;
use tokio::sync::watch;

use crate::config::Config;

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
}

impl HttpLimits {
    pub fn from_config(cfg: &Config) -> Self {
        HttpLimits {
            header_timeout: cfg.http_header_timeout,
            max_head_bytes: MAX_HEAD_BYTES,
            drain_limit: DRAIN_LIMIT,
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

/// Serve `app` on `listener` until `signal` resolves, then stop accepting,
/// let open HTTP connections finish (for at most `limits.drain_limit`), and
/// return. Accept errors are handled by the listener, as under `axum::serve`.
pub async fn serve<L, F>(mut listener: L, app: Router, limits: HttpLimits, signal: F)
where
    L: Listener<Addr = SocketAddr>,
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
    let builder = limits.builder();

    loop {
        let (io, peer) = tokio::select! {
            conn = listener.accept() => conn,
            _ = signal_tx.closed() => break,
        };
        serve_connection(&builder, &app, io, peer, signal_tx.clone(), close_rx.clone());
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

fn serve_connection<I>(
    builder: &http1::Builder,
    app: &Router,
    io: I,
    peer: SocketAddr,
    signal_tx: watch::Sender<()>,
    close_rx: watch::Receiver<()>,
) where
    I: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin + Send + 'static,
{
    // The router as one tower service; each request gets the peer address
    // the way `into_make_service_with_connect_info` gave it before.
    let router = TowerToHyperService::new(app.clone());
    let service = hyper::service::service_fn(move |mut req: hyper::Request<Incoming>| {
        req.extensions_mut().insert(ConnectInfo(peer));
        hyper::service::Service::call(&router, req)
    });
    let conn = builder.serve_connection(TokioIo::new(io), service).with_upgrades();

    tokio::spawn(async move {
        let mut conn = pin!(conn);
        let mut signal_closed = pin!(signal_tx.closed());
        let mut shutting_down = false;
        loop {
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
            }
        }
        drop(close_rx);
    });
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
    tracing::info!(rooms, "handed every open room a ticket to the next process; stopping");
}
