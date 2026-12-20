use std::time::Duration;

/// Rooms are pure RAM. Every one of these is a ceiling on how much of the
/// host a stranger can claim, which is what makes the process safe to run
/// next to other services.
pub const DEFAULT_MAX_ROOMS: usize = 512;

/// Process-wide ceiling on retained ciphertext, across every room. This, not
/// `max_rooms × max_log_bytes`, is the number that bounds the process — the
/// product of the two per-unit limits is 16 GiB at the shipped defaults,
/// which is not a budget anyone can plan a host around.
pub const DEFAULT_TOTAL_LOG_BYTES: u64 = 512 * 1024 * 1024;

/// How long a write to an HTTP connection may make no progress. It counts
/// time without progress, not the length of a download. With the low-water
/// mark `serve` sets on every HTTP socket, a writer moves again as soon as
/// most of what it handed over has gone out, so steady readers of the 3.3 MB
/// editor bundle at 10 KB/s and up finish (measured on Linux over loopback,
/// which is how Caddy and the Tor daemon reach RÚNA). Thirty seconds without
/// one byte leaving is longer than a mobile handover, a congested Tor circuit
/// or a TCP retransmission backoff stalls an honest client, and nginx's
/// equivalent is the same order (60 s). A client that has stopped reading
/// costs a descriptor and its buffers for this long, then nothing.
pub const DEFAULT_HTTP_WRITE_STALL: Duration = Duration::from_secs(30);

/// HTTP connections each listener serves at once (behind a trusted proxy,
/// requests in flight). With the low-water mark `serve` sets on each socket,
/// a download holds its connection for as long as the visitor takes to read
/// it, and every page load fetches the 3.3 MB editor bundle, so this is sized
/// for about a hundred people loading the app at the same moment. When it is
/// full, a newcomer whose client holds at least two fewer than the biggest
/// holder takes the place of that holder's oldest connection, so no set of
/// clients can keep out one that holds less than they do. Each connection is
/// counted at `HTTP_CONN_BYTES` in the memory ceiling.
pub const DEFAULT_MAX_HTTP_CONNECTIONS: usize = 128;

/// HTTP connections one client may hold on one listener, the same as the
/// websocket share of one address. A school or an office behind one address
/// opening a shared room at the same moment is the case it is sized for:
/// each of them holds a connection while the bundle downloads. Fairness, not
/// this share, is what keeps one client from shutting others out of a full
/// listener; this only stops one client taking all of an empty one.
pub const DEFAULT_MAX_HTTP_CONNS_PER_IP: usize = 64;

#[derive(Clone, Debug)]
pub struct Config {
    pub bind_addr: String,
    pub dist_dir: String,
    pub allow_insecure_ws: bool,
    /// Trust `X-Forwarded-For` for per-IP rate limiting. Off unless a reverse
    /// proxy terminates connections, because otherwise the header is forgeable.
    pub trusted_proxy: bool,
    /// A second, loopback-only listener for a Tor onion service (see
    /// `bifrost::onion`). Unset, there is none.
    pub onion_bind: Option<String>,
    /// This server's onion address, `http://<56 base32>.onion`. Advertised to
    /// Tor Browser on clearnet pages with `Onion-Location`.
    pub onion_url: Option<String>,
    pub max_frame_bytes: usize,
    pub max_log_bytes: u64,
    pub max_peers_per_room: usize,
    pub drain_grace: Duration,
    pub default_idle_ceiling: Duration,
    pub auth_floor: Duration,
    /// The longest an `/api` request may take, reading its body included.
    /// Bodies are a few kilobytes; without a deadline a client could hold
    /// a part-sent body, and the memory reserved for it, as long as it liked.
    pub http_request_timeout: Duration,
    /// How long a connection may take to send a request's headers, and how
    /// long a kept-alive connection may sit idle before its next request.
    /// Without it a client could hold a half-sent request head, and the
    /// buffer behind it, for as long as it liked.
    pub http_header_timeout: Duration,
    /// How long a write to an HTTP connection may wait with no byte going
    /// out before the connection is dropped. It bounds a client that sends a
    /// request and never reads the answer, which no other limit does: the
    /// header timeout is not running while an answer is being written. A
    /// slow reader that is still reading is never cut, however long the
    /// download takes.
    pub http_write_stall: Duration,
    /// Concurrent HTTP connections each listener serves, counted from accept
    /// until the connection closes or becomes a websocket. Past it a new
    /// connection is closed at once. Each listener has its own, so a flood on
    /// the onion listener cannot shut the clearnet one, and the other way
    /// round.
    pub max_http_connections: usize,
    /// Concurrent HTTP connections one client may hold on a listener: one
    /// address on a listener the client reaches directly, one Tor circuit on
    /// the onion listener. Behind a trusted proxy the clearnet listener only
    /// sees the proxy, so there it counts the requests one forwarded address
    /// has in flight instead.
    pub max_http_conns_per_ip: usize,
    pub auth_attempts_per_room_per_min: u32,
    pub auth_attempts_per_ip_per_min: u32,
    /// Concurrent websocket connections one address may hold. Offices, schools
    /// and mobile carriers put many people behind a single address, so this sits
    /// well above what one person uses; `max_connections` is what bounds memory.
    pub max_conns_per_ip: usize,
    /// How long open rooms are warned before the process stops on SIGTERM.
    /// Rooms live only in memory, so a restart ends every one of them, and this
    /// is the time people get to export. Zero stops at once.
    pub shutdown_grace: Duration,
    pub frames_per_conn_per_sec: u32,
    pub bytes_per_conn_per_sec: u64,
    pub rooms_created_per_ip_per_hour: u32,
    pub named_rooms_created_per_ip_per_hour: u32,
    pub name_lookups_per_ip_per_min: u32,
    pub name_lookups_global_per_min: u32,
    /// Hard ceiling on live rooms. Creation returns 503 past this.
    pub max_rooms: usize,
    /// Hard ceiling on ciphertext retained across all rooms combined.
    pub max_total_log_bytes: u64,
    /// Bytes a single connection may have queued but not yet written to its
    /// socket. Frames in flight are not retained history, so nothing else
    /// accounts for them.
    pub max_queued_bytes_per_conn: usize,
    /// Hard ceiling on concurrent websocket connections, process-wide. The
    /// per-IP limit bounds one address, not the sum of all of them, and each
    /// live connection carries an outbound queue — so without this the memory
    /// ceiling has no closed form.
    pub max_connections: usize,
    /// Ceiling on the encrypted room-config blob a client may park on the
    /// server. Bounded separately from the body limit because it is retained
    /// for the room's whole life.
    pub max_config_blob_bytes: usize,
    /// Allow clients to opt a room out of the idle ceiling (`ttl: none` +
    /// `ceiling_optout`). Off by default: an immortal, never-swept room is a
    /// permanent memory reservation that any anonymous caller could make.
    pub allow_ceiling_optout: bool,
    /// Signs the tickets that let rooms outlive a restart (amendment I). Both
    /// the stopping and the starting process must have the same one. Unset,
    /// no tickets are issued and a restart ends every room.
    pub restart_key: Option<crate::runar::ticket::RestartKey>,
}

impl Default for Config {
    fn default() -> Self {
        Self {
            bind_addr: "127.0.0.1:3000".into(),
            dist_dir: "dist".into(),
            allow_insecure_ws: false,
            trusted_proxy: false,
            onion_bind: None,
            onion_url: None,
            // Sized for SNAPSHOT, not for keystrokes. A snapshot carries the
            // whole document state and has to fit in one frame or the log can
            // never be compacted — at 256 KiB that ceiling was around 4,000
            // lines, past which the elected snapshotter was disconnected for
            // an oversized frame every ten minutes, forever. 1 MiB puts the
            // ceiling near 17,000 lines.
            max_frame_bytes: 1024 * 1024,
            max_log_bytes: 32 * 1024 * 1024,
            max_peers_per_room: 32,
            drain_grace: Duration::from_secs(60),
            default_idle_ceiling: Duration::from_secs(12 * 3600),
            auth_floor: Duration::from_millis(250),
            http_request_timeout: Duration::from_secs(10),
            http_header_timeout: Duration::from_secs(10),
            http_write_stall: DEFAULT_HTTP_WRITE_STALL,
            max_http_connections: DEFAULT_MAX_HTTP_CONNECTIONS,
            max_http_conns_per_ip: DEFAULT_MAX_HTTP_CONNS_PER_IP,
            auth_attempts_per_room_per_min: 5,
            auth_attempts_per_ip_per_min: 30,
            max_conns_per_ip: 64,
            shutdown_grace: Duration::from_secs(60),
            frames_per_conn_per_sec: 100,
            bytes_per_conn_per_sec: 1024 * 1024,
            rooms_created_per_ip_per_hour: 20,
            named_rooms_created_per_ip_per_hour: 5,
            name_lookups_per_ip_per_min: 20,
            name_lookups_global_per_min: 200,
            max_rooms: DEFAULT_MAX_ROOMS,
            max_total_log_bytes: DEFAULT_TOTAL_LOG_BYTES,
            max_queued_bytes_per_conn: 4 * 1024 * 1024,
            max_connections: 1024,
            max_config_blob_bytes: 4096,
            allow_ceiling_optout: false,
            restart_key: None,
        }
    }
}

fn env<T: std::str::FromStr>(key: &str, fallback: T) -> T {
    std::env::var(key).ok().and_then(|v| v.parse().ok()).unwrap_or(fallback)
}

impl Config {
    pub fn from_env() -> Self {
        let mut c = Config::default();
        c.bind_addr = std::env::var("RUNA_BIND").unwrap_or(c.bind_addr);
        c.dist_dir = std::env::var("RUNA_DIST").unwrap_or(c.dist_dir);
        c.allow_insecure_ws = std::env::var("RUNA_ALLOW_INSECURE").is_ok_and(|v| v == "1");
        c.trusted_proxy = std::env::var("RUNA_TRUSTED_PROXY").is_ok_and(|v| v == "1");
        c.onion_bind = std::env::var("RUNA_ONION_BIND").ok().filter(|v| !v.is_empty());
        c.onion_url = std::env::var("RUNA_ONION_URL").ok().and_then(|v| onion_url(&v));
        c.max_frame_bytes = env("RUNA_MAX_FRAME", c.max_frame_bytes);
        c.max_log_bytes = env("RUNA_MAX_LOG", c.max_log_bytes);
        c.max_peers_per_room = env("RUNA_MAX_PEERS", c.max_peers_per_room);
        if let Some(secs) = std::env::var("RUNA_DRAIN_GRACE").ok().and_then(|v| v.parse().ok()) {
            c.drain_grace = Duration::from_secs(secs);
        }
        if let Some(secs) = std::env::var("RUNA_IDLE_CEILING").ok().and_then(|v| v.parse().ok()) {
            c.default_idle_ceiling = Duration::from_secs(secs);
        }
        if let Some(ms) = std::env::var("RUNA_AUTH_FLOOR_MS").ok().and_then(|v| v.parse().ok()) {
            c.auth_floor = Duration::from_millis(ms);
        }
        c.frames_per_conn_per_sec = env("RUNA_FRAME_RATE", c.frames_per_conn_per_sec);
        c.bytes_per_conn_per_sec = env("RUNA_BYTE_RATE", c.bytes_per_conn_per_sec);
        c.rooms_created_per_ip_per_hour = env("RUNA_ROOMS_PER_HR", c.rooms_created_per_ip_per_hour);
        c.named_rooms_created_per_ip_per_hour =
            env("RUNA_NAMED_PER_HR", c.named_rooms_created_per_ip_per_hour);
        c.name_lookups_per_ip_per_min =
            env("RUNA_NAME_LOOKUP_IP_MIN", c.name_lookups_per_ip_per_min);
        c.name_lookups_global_per_min =
            env("RUNA_NAME_LOOKUP_GLOBAL_MIN", c.name_lookups_global_per_min);
        c.max_rooms = env::<usize>("RUNA_MAX_ROOMS", c.max_rooms).max(1);
        // Expressed in MiB: nobody wants to write a byte count in a unit file.
        if let Some(mb) = std::env::var("RUNA_MAX_TOTAL_LOG_MB").ok().and_then(|v| v.parse::<u64>().ok()) {
            c.max_total_log_bytes = mb.saturating_mul(1024 * 1024).max(1024 * 1024);
        }
        c.max_config_blob_bytes = env("RUNA_MAX_CONFIG_BLOB", c.max_config_blob_bytes);
        if let Some(kb) = std::env::var("RUNA_MAX_QUEUE_KB").ok().and_then(|v| v.parse::<usize>().ok()) {
            c.max_queued_bytes_per_conn = kb.saturating_mul(1024);
        }
        c.max_connections = env::<usize>("RUNA_MAX_CONNECTIONS", c.max_connections).max(1);
        if let Some(secs) =
            std::env::var("RUNA_HTTP_WRITE_STALL_SECS").ok().and_then(|v| v.parse::<u64>().ok())
        {
            c.http_write_stall = Duration::from_secs(secs);
        }
        // The floor `settle_http` keeps, applied first so the per-client default
        // below is half of the listener as it will really be.
        c.max_http_connections = env::<usize>("RUNA_MAX_HTTP_CONNECTIONS", c.max_http_connections).max(8);
        // One client may take at most half of the listener unless told
        // otherwise; fairness on a full listener does the rest.
        let http_per_ip_default =
            c.max_http_conns_per_ip.min((c.max_http_connections / 2).max(1));
        c.max_http_conns_per_ip = env("RUNA_MAX_HTTP_CONNS_PER_IP", http_per_ip_default);
        // One address may take at most a quarter of the connection ceiling, so
        // no single office, carrier or attacker can fill it alone.
        let per_ip_default = c.max_conns_per_ip.min((c.max_connections / 4).max(1));
        c.max_conns_per_ip =
            env("RUNA_MAX_CONNS_PER_IP", per_ip_default).clamp(1, c.max_connections);
        if let Some(secs) =
            std::env::var("RUNA_SHUTDOWN_GRACE_SECS").ok().and_then(|v| v.parse::<u64>().ok())
        {
            c.shutdown_grace = Duration::from_secs(secs.min(600));
        }
        c.allow_ceiling_optout =
            std::env::var("RUNA_ALLOW_CEILING_OPTOUT").is_ok_and(|v| v == "1");
        c.restart_key = std::env::var("RUNA_RESTART_KEY")
            .ok()
            .and_then(|v| crate::runar::ticket::RestartKey::from_hex(&v));
        // A zero rate would brick the endpoint it guards rather than throttle
        // it, and the frame limiter multiplies by two, so keep both in range.
        c.frames_per_conn_per_sec = c.frames_per_conn_per_sec.clamp(1, u32::MAX / 2);
        c.bytes_per_conn_per_sec = c.bytes_per_conn_per_sec.clamp(1, u64::from(u32::MAX) / 2);
        c.max_frame_bytes = c.max_frame_bytes.clamp(1024, 8 * 1024 * 1024);
        c.max_peers_per_room = c.max_peers_per_room.max(1);
        // A queue smaller than one frame could never accept anything.
        c.max_queued_bytes_per_conn = c.max_queued_bytes_per_conn.max(c.max_frame_bytes * 2);
        c.settle_http();
        c
    }

    /// Keeps the HTTP limits in a range that bounds something.
    fn settle_http(&mut self) {
        // Under five seconds a congested but honest client would be cut off;
        // past ten minutes the limit no longer bounds anything.
        self.http_write_stall = self.http_write_stall.clamp(Duration::from_secs(5), Duration::from_secs(600));
        // A listener needs a few connections for even one page load to work.
        self.max_http_connections = self.max_http_connections.max(8);
        self.max_http_conns_per_ip = self.max_http_conns_per_ip.clamp(1, self.max_http_connections);
    }
}

/// What one HTTP place can make the service hold, measured on Linux (kernel
/// 6.8, the release binary, 128 connections on the onion listener, charged to
/// their own cgroup). A download nobody reads: about 240 KiB of the process
/// (hyper's buffers, the static file's 64 KiB read buffer, the task and the
/// allocator's slack) and 39 KiB of kernel send queue; the same with requests
/// pushed at it that are never read: 101 KiB of kernel buffers in all. Taken
/// together, 256 KiB of process and 128 KiB of kernel. Behind a proxy a
/// listener may also keep one idle connection per place, which measured
/// 18 KiB; 32 KiB is counted for it. docs/DEPLOY.md counts it per listener.
pub const HTTP_CONN_BYTES: u64 = (256 + 128 + 32) * 1024;

/// An onion address as `Onion-Location` needs it: scheme, a v3 address (56
/// base32 characters), and nothing else. Anything looser is refused rather
/// than advertised, since the header tells Tor Browser where to send people.
fn onion_url(v: &str) -> Option<String> {
    let v = v.trim().trim_end_matches('/');
    let host = v.strip_prefix("http://").or_else(|| v.strip_prefix("https://"))?;
    let label = host.strip_suffix(".onion")?;
    let ok = label.len() == 56 && label.bytes().all(|b| matches!(b, b'a'..=b'z' | b'2'..=b'7'));
    if !ok {
        tracing::warn!("RUNA_ONION_URL is not a v3 onion address; not advertising it");
        return None;
    }
    Some(v.to_string())
}

#[cfg(test)]
mod tests {
    #[test]
    fn the_http_limits_are_kept_in_a_range_that_bounds_something() {
        use std::time::Duration;
        let mut c = super::Config {
            http_write_stall: Duration::from_secs(1),
            max_http_connections: 0,
            max_http_conns_per_ip: 1000,
            ..super::Config::default()
        };
        c.settle_http();
        assert_eq!(c.http_write_stall, Duration::from_secs(5), "an honest client gets a few seconds of stall");
        assert_eq!(c.max_http_connections, 8, "a listener can always serve a page load");
        assert_eq!(c.max_http_conns_per_ip, 8, "one client never gets more than the listener");
        let mut long = super::Config { http_write_stall: Duration::from_secs(86_400), ..super::Config::default() };
        long.settle_http();
        assert_eq!(long.http_write_stall, Duration::from_secs(600));
        let mut usual = super::Config::default();
        usual.settle_http();
        assert_eq!(
            (usual.http_write_stall, usual.max_http_connections, usual.max_http_conns_per_ip),
            (Duration::from_secs(30), 128, 64),
            "the defaults are left alone"
        );
    }

    #[test]
    fn only_a_v3_onion_address_is_advertised() {
        let good = format!("http://{}.onion", "a".repeat(52) + "2345");
        assert_eq!(super::onion_url(&good), Some(good.clone()));
        assert_eq!(super::onion_url(&format!("{good}/")), Some(good.clone()));
        assert_eq!(super::onion_url("http://example.com"), None);
        assert_eq!(super::onion_url(&format!("http://{}.onion", "a".repeat(16))), None, "v2 is gone");
        assert_eq!(super::onion_url(&format!("http://{}.onion/x", "a".repeat(56))), None);
        assert_eq!(super::onion_url(&format!("ftp://{}.onion", "a".repeat(56))), None);
    }
}
