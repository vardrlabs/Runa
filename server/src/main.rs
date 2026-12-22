use std::net::SocketAddr;

use anyhow::Result;
use runa_server::config::Config;
use runa_server::bifrost::onion;
use runa_server::bifrost::serve::{self, HttpLimits};
use runa_server::{build_router, memguard, AppState};

/// The server's own events at info, and axum's only at error. The one error
/// axum logs is a failed accept, such as running out of file descriptors,
/// and it carries the I/O error alone, never a client's address or request.
const DEFAULT_LOG_FILTER: &str = "runa_server=info,axum=error";

fn main() -> Result<()> {
    // Harden first, before any allocation that could hold key material and
    // before the runtime starts a thread, but report afterwards, because the
    // subscriber does not exist yet.
    let hardening = memguard::harden()?;
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .max_blocking_threads(runa_server::config::BLOCKING_THREADS)
        .build()?
        .block_on(run(hardening))
}

async fn run(hardening: memguard::HardeningReport) -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| DEFAULT_LOG_FILTER.into()),
        )
        .init();
    hardening.log();

    let cfg = Config::from_env();
    match (&cfg.restart_key, std::env::var("RUNA_RESTART_KEY").is_ok()) {
        (Some(_), _) => tracing::info!("restart key set: rooms open at a restart are handed over to the next process"),
        (None, true) => tracing::error!(
            "RUNA_RESTART_KEY is set but is not 64 hex characters; ignoring it, so a restart will end every open room"
        ),
        (None, false) => tracing::warn!("RUNA_RESTART_KEY is not set, so a restart will end every open room"),
    }
    if cfg.trusted_proxy {
        tracing::info!(
            "RUNA_TRUSTED_PROXY=1: rate limits keyed on the last X-Forwarded-For entry. \
             Only correct behind exactly one trusted reverse proxy."
        );
    }
    let state = AppState::new(cfg.clone());

    // State the worst case out loud at boot. Rooms live only in RAM, so an
    // operator sharing this host with anything else needs the real ceiling,
    // not a set of per-unit limits they have to multiply themselves.
    tracing::info!(
        max_rooms = cfg.max_rooms,
        max_log_mib_per_room = cfg.max_log_bytes / (1024 * 1024),
        max_total_log_mib = cfg.max_total_log_bytes / (1024 * 1024),
        max_peers_per_room = cfg.max_peers_per_room,
        max_connections = cfg.max_connections,
        max_queue_kib_per_conn = cfg.max_queued_bytes_per_conn / 1024,
        socket_rcvbuf_kib = cfg.socket_recv_buffer / 1024,
        socket_sndbuf_kib = cfg.socket_send_buffer / 1024,
        max_http_connections_per_listener = cfg.max_http_connections,
        http_listeners = cfg.http_listeners(),
        worst_case_mib = cfg.worst_case_bytes() / (1024 * 1024),
        "resource ceiling: retained ciphertext will not exceed max_total_log_mib \
         across all rooms. worst_case_mib is the memory to allow for: every limit at its fullest, \
         history at twice its budget for what the allocator loses between entries. Set \
         RUNA_MAX_TOTAL_LOG_MB and RUNA_MAX_CONNECTIONS to fit the host"
    );
    // The unit or the container caps this process on its own, from another
    // file, and the two drift apart: a kept runa.env can allow far more than
    // the cap. The kernel then stops the process with every document in it.
    if let Some(limit) = runa_server::cgroup::memory_limit() {
        let worst = cfg.worst_case_bytes();
        if worst > limit.bytes {
            tracing::error!(
                worst_case_mib = worst / (1024 * 1024),
                limit_mib = limit.bytes / (1024 * 1024),
                limit_from = limit.file,
                "the memory limit this process runs under is lower than worst_case_mib, so clients can get it \
                 throttled or killed, and a killed process loses every open document: lower \
                 RUNA_MAX_CONNECTIONS or RUNA_MAX_TOTAL_LOG_MB, or raise the limit (MemoryHigh and MemoryMax \
                 in the unit, --memory for a container)"
            );
        }
    }

    tokio::spawn(runa_server::runar::scheduler::run_scheduler(
        state.rooms.clone(),
        cfg.drain_grace,
        cfg.default_idle_ceiling,
    ));
    tokio::spawn(state.clone().run_forgetting());

    let app = build_router(state.clone());
    let limits = HttpLimits::from_config(&cfg);

    // Both listeners stop accepting when the shutdown sequence (the countdown
    // and the restart handover) has run, then let their open HTTP
    // connections finish before the process exits.
    let (stop_tx, stop_rx) = tokio::sync::watch::channel(false);
    let stopped = move || {
        let mut rx = stop_rx.clone();
        async move {
            let _ = rx.wait_for(|stop| *stop).await;
        }
    };
    tokio::spawn({
        let state = state.clone();
        async move {
            serve::shutdown_sequence(state, wait_for_signal).await;
            let _ = stop_tx.send(true);
        }
    });

    let mut onion_task = None;
    if let Some(bind) = cfg.onion_bind.clone() {
        let onion_addr: SocketAddr = bind.parse()?;
        anyhow::ensure!(
            onion_addr.ip().is_loopback(),
            "RUNA_ONION_BIND must be a loopback address: only the local Tor daemon may connect"
        );
        let listener = serve::bind_listener(onion_addr, cfg.socket_recv_buffer, cfg.socket_send_buffer)?;
        let onion_app = onion::router(app.clone());
        onion_task = Some(tokio::spawn(serve::serve(
            onion::TorListener::new(listener),
            onion_app,
            limits.clone(),
            stopped(),
        )));
        tracing::info!(%onion_addr, "onion listener ready: one client per Tor circuit");
    }
    let app = match cfg.onion_url.clone() {
        Some(url) => onion::advertise(app, url),
        None => app,
    };

    if !std::path::Path::new(&cfg.dist_dir).join("index.html").is_file() {
        tracing::warn!(
            dist = %cfg.dist_dir,
            "no index.html under RUNA_DIST — the API and websocket will work but the \
             web UI will not be served. Build it with `npm run build` in web/ and point \
             RUNA_DIST at web/dist."
        );
    }

    let addr: SocketAddr = cfg.bind_addr.parse()?;
    let listener = serve::bind_listener(addr, cfg.socket_recv_buffer, cfg.socket_send_buffer)?;
    if cfg.allow_insecure_ws {
        tracing::warn!("RUNA_ALLOW_INSECURE=1 is for development: this server adds no TLS of its own");
    }
    tracing::info!(%addr, "runa server listening");
    serve::serve(listener, app, limits, stopped()).await;
    if let Some(task) = onion_task {
        let _ = task.await;
    }
    Ok(())
}

async fn wait_for_signal() {
    let ctrl_c = async {
        tokio::signal::ctrl_c().await.ok();
    };
    #[cfg(unix)]
    let terminate = async {
        tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
            .expect("SIGTERM handler")
            .recv()
            .await;
    };
    #[cfg(not(unix))]
    let terminate = std::future::pending::<()>();

    tokio::select! {
        _ = ctrl_c => {},
        _ = terminate => {},
    }
}
