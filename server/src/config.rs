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
    /// How long after a room moves to a new epoch frames from the epoch it
    /// left are still accepted, so edits already in flight land
    /// (PROTOCOL.md amendment J).
    pub epoch_overlap: Duration,
    /// The shortest time between two epoch steps in one room.
    pub epoch_min_interval: Duration,
    pub frames_per_conn_per_sec: u32,
    pub bytes_per_conn_per_sec: u64,
    /// Bytes all of one room's connections may send in a second between
    /// them, on top of each connection's own limit. Without it, a member
    /// with extra connections could send that many bursts into the room at
    /// once and fill a slower member's queue until the server dropped them.
    /// Never below `bytes_per_conn_per_sec`, so one connection's whole
    /// allowance always fits; the burst is `room_burst_bytes`.
    pub room_bytes_per_sec: u64,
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
    /// How long a joined connection may go without completing a message
    /// before it is closed with 4015. Every bound on a connection counts
    /// whole messages, so without this a connection could hold a message it
    /// never finishes, up to the transport's limit, for as long as it liked.
    /// The page pings every 15 seconds; browsers slow a background tab's
    /// timers, and three minutes leaves room for that.
    pub socket_idle_limit: Duration,
    /// The receive buffer every accepted socket gets, in bytes, set on both
    /// listening sockets (`serve::bind_listener`). Fixed, so the kernel does
    /// not grow it: a websocket whose frame the room's budget holds is not
    /// read meanwhile, and with autotuning Linux let its peer fill up to
    /// 6 MiB there, uncounted. Linux keeps twice this for its bookkeeping,
    /// which is what `worst_case_bytes` counts.
    pub socket_recv_buffer: usize,
    /// The send buffer every accepted socket gets, in bytes, set the same way
    /// (`serve::bind_listener`). Fixed, so the kernel's queue of what RÚNA
    /// has written but a slow reader has not yet taken stays under twice it;
    /// left to autotuning it grew to megabytes a connection, uncounted (final
    /// server review round 2, R2-2).
    pub socket_send_buffer: usize,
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
            epoch_overlap: Duration::from_secs(30),
            epoch_min_interval: Duration::from_secs(5),
            frames_per_conn_per_sec: 100,
            bytes_per_conn_per_sec: 1024 * 1024,
            // One connection's rate. The page holds an edit stream to half
            // of that, so a whole busy room (one person pasting, everyone's
            // presence) fits with room to spare.
            room_bytes_per_sec: 1024 * 1024,
            rooms_created_per_ip_per_hour: 20,
            named_rooms_created_per_ip_per_hour: 5,
            name_lookups_per_ip_per_min: 20,
            name_lookups_global_per_min: 200,
            max_rooms: DEFAULT_MAX_ROOMS,
            max_total_log_bytes: DEFAULT_TOTAL_LOG_BYTES,
            max_queued_bytes_per_conn: 4 * 1024 * 1024,
            socket_idle_limit: Duration::from_secs(180),
            socket_recv_buffer: DEFAULT_SOCKET_RECV_BUFFER,
            socket_send_buffer: DEFAULT_SOCKET_SEND_BUFFER,
            max_connections: 1024,
            max_config_blob_bytes: 4096,
            allow_ceiling_optout: false,
            restart_key: None,
        }
    }
}

/// A number from the environment, or None where it is unset or unusable. A
/// value that is set and does not parse is an error in the log: the limit it
/// was meant to change stays at its default, and an env file line such as
/// `RUNA_MAX_CONNECTIONS=168 # was 256`, whose comment systemd passes on as
/// part of the value, once ran a small box at 1024 connections without a word.
/// The value itself is not repeated, since anything may be pasted there.
fn number<T: std::str::FromStr>(key: &str) -> Option<T> {
    let set = std::env::var_os(key)?;
    let parsed = set.to_str().and_then(|v| v.trim().parse().ok());
    if parsed.is_none() {
        tracing::error!(
            "{key} is set but is not a whole number in range; ignoring it, so its default applies. In an env file \
             a comment after a value is part of the value: give it a line of its own"
        );
    }
    parsed
}

fn env<T: std::str::FromStr>(key: &str, fallback: T) -> T {
    number(key).unwrap_or(fallback)
}

/// A switch from the environment: on only for `1`. Anything but `1`, `0` or
/// nothing is said in the log, for the same reason as `number`.
fn switch(key: &str) -> bool {
    let Some(set) = std::env::var_os(key) else { return false };
    match set.to_str().map(str::trim) {
        Some("1") => true,
        Some("0" | "") => false,
        _ => {
            tracing::error!("{key} is set but is neither 1 nor 0; treating it as off");
            false
        }
    }
}

impl Config {
    pub fn from_env() -> Self {
        let mut c = Config::default();
        c.bind_addr = std::env::var("RUNA_BIND").unwrap_or(c.bind_addr);
        c.dist_dir = std::env::var("RUNA_DIST").unwrap_or(c.dist_dir);
        c.allow_insecure_ws = switch("RUNA_ALLOW_INSECURE");
        c.trusted_proxy = switch("RUNA_TRUSTED_PROXY");
        c.onion_bind = std::env::var("RUNA_ONION_BIND").ok().filter(|v| !v.is_empty());
        c.onion_url = std::env::var("RUNA_ONION_URL").ok().and_then(|v| onion_url(&v));
        c.max_frame_bytes = env("RUNA_MAX_FRAME", c.max_frame_bytes);
        c.max_log_bytes = env("RUNA_MAX_LOG", c.max_log_bytes);
        c.max_peers_per_room = env("RUNA_MAX_PEERS", c.max_peers_per_room);
        if let Some(secs) = number("RUNA_DRAIN_GRACE") {
            c.drain_grace = Duration::from_secs(secs);
        }
        if let Some(secs) = number("RUNA_IDLE_CEILING") {
            c.default_idle_ceiling = Duration::from_secs(secs);
        }
        if let Some(ms) = number("RUNA_AUTH_FLOOR_MS") {
            c.auth_floor = Duration::from_millis(ms);
        }
        c.frames_per_conn_per_sec = env("RUNA_FRAME_RATE", c.frames_per_conn_per_sec);
        c.bytes_per_conn_per_sec = env("RUNA_BYTE_RATE", c.bytes_per_conn_per_sec);
        c.room_bytes_per_sec = env("RUNA_ROOM_BYTE_RATE", c.room_bytes_per_sec);
        c.rooms_created_per_ip_per_hour = env("RUNA_ROOMS_PER_HR", c.rooms_created_per_ip_per_hour);
        c.named_rooms_created_per_ip_per_hour =
            env("RUNA_NAMED_PER_HR", c.named_rooms_created_per_ip_per_hour);
        c.name_lookups_per_ip_per_min =
            env("RUNA_NAME_LOOKUP_IP_MIN", c.name_lookups_per_ip_per_min);
        c.name_lookups_global_per_min =
            env("RUNA_NAME_LOOKUP_GLOBAL_MIN", c.name_lookups_global_per_min);
        c.max_rooms = env::<usize>("RUNA_MAX_ROOMS", c.max_rooms).max(1);
        // Expressed in MiB: nobody wants to write a byte count in a unit file.
        if let Some(mb) = number::<u64>("RUNA_MAX_TOTAL_LOG_MB") {
            c.max_total_log_bytes = mb.saturating_mul(1024 * 1024).max(1024 * 1024);
        }
        c.max_config_blob_bytes = env("RUNA_MAX_CONFIG_BLOB", c.max_config_blob_bytes);
        if let Some(kb) = number::<usize>("RUNA_SOCKET_RCVBUF_KB") {
            c.socket_recv_buffer = kb.saturating_mul(1024);
        }
        if let Some(kb) = number::<usize>("RUNA_SOCKET_SNDBUF_KB") {
            c.socket_send_buffer = kb.saturating_mul(1024);
        }
        if let Some(kb) = number::<usize>("RUNA_MAX_QUEUE_KB") {
            c.max_queued_bytes_per_conn = kb.saturating_mul(1024);
        }
        c.max_connections = env::<usize>("RUNA_MAX_CONNECTIONS", c.max_connections).max(1);
        if let Some(secs) = number::<u64>("RUNA_HTTP_WRITE_STALL_SECS") {
            c.http_write_stall = Duration::from_secs(secs);
        }
        // The floor `settle` keeps, applied first so the per-client default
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
        if let Some(secs) = number::<u64>("RUNA_SHUTDOWN_GRACE_SECS") {
            c.shutdown_grace = Duration::from_secs(secs.min(600));
        }
        c.allow_ceiling_optout = switch("RUNA_ALLOW_CEILING_OPTOUT");
        c.restart_key = std::env::var("RUNA_RESTART_KEY")
            .ok()
            .and_then(|v| crate::runar::ticket::RestartKey::from_hex(&v));
        c.settle_and_report();
        c
    }

    /// `settle`, as `from_env` runs it at startup, with a warning for the one
    /// adjustment an operator could otherwise miss: a room size lowered to
    /// keep a frame's turn within the page's allowance. A room sized for 64
    /// would otherwise start turning people away below that with no word
    /// anywhere. The other adjustments only raise floors the page needs.
    pub fn settle_and_report(&mut self) {
        let asked = self.max_peers_per_room;
        self.settle();
        if self.max_peers_per_room < asked {
            tracing::warn!(
                configured = asked,
                effective = self.max_peers_per_room,
                max_frame_bytes = self.max_frame_bytes,
                room_bytes_per_sec = self.room_bytes_per_sec,
                budget_secs = HELD_WAIT_BUDGET.as_secs(),
                "RUNA_MAX_PEERS lowered: at this frame size and room byte rate a frame could wait longer than \
                 budget_secs for its turn in a full room, past what the page allows; raise RUNA_ROOM_BYTE_RATE \
                 or lower RUNA_MAX_FRAME to keep more people"
            );
        }
    }

    /// Bring the limits into a range the server and the page can both live
    /// with, whatever the environment asked for.
    pub(crate) fn settle(&mut self) {
        let c = self;
        // A zero rate would brick the endpoint it guards rather than throttle
        // it, and the frame limiter multiplies by two, so keep both in range.
        c.frames_per_conn_per_sec = c.frames_per_conn_per_sec.clamp(1, u32::MAX / 2);
        c.bytes_per_conn_per_sec = c.bytes_per_conn_per_sec.clamp(1, u64::from(u32::MAX) / 2);
        c.max_frame_bytes = c.max_frame_bytes.clamp(1024, 8 * 1024 * 1024);
        // A connection may send a burst of twice its byte rate. The page sends
        // anything that fits in one frame as one frame, so a frame larger than
        // the burst could never be sent: the connection would be closed, the
        // page would send the same frame again, and the edit would never be
        // stored. The page also paces itself to no less than 4096 bytes a
        // second, whatever it is told.
        c.bytes_per_conn_per_sec =
            c.bytes_per_conn_per_sec.max(4096).max((c.max_frame_bytes as u64).div_ceil(2));
        // The page does not pace cursor movement or cover traffic, and the two
        // together are about eleven frames a second before any typing.
        c.frames_per_conn_per_sec = c.frames_per_conn_per_sec.max(25);
        c.max_peers_per_room = c.max_peers_per_room.max(1);
        // A queue smaller than one frame could never accept anything, and one
        // of exactly one frame would drop its reader whenever two full frames
        // arrived together.
        c.max_queued_bytes_per_conn = c.max_queued_bytes_per_conn.max(c.max_frame_bytes * 2);
        // A room is never stricter than one connection: below that, a single
        // writer keeping to its own limit would be held back by the room.
        c.room_bytes_per_sec =
            c.room_bytes_per_sec.clamp(c.bytes_per_conn_per_sec, u64::from(u32::MAX) / 2);
        // A restart ticket carries the room's config blob, base64 inside JSON
        // inside base64, and is refused over `MAX_TICKET_LEN`, so a larger
        // blob would give its room a ticket no process opens, and the room
        // would end at every restart (final server review, FR-4).
        c.max_config_blob_bytes = c.max_config_blob_bytes.min(MAX_CONFIG_BLOB_CEILING);
        // Below 16 KiB a connection crawls; above 4 MiB the bound bounds
        // little more than autotuning did.
        c.socket_recv_buffer = c.socket_recv_buffer.clamp(16 * 1024, 4 * 1024 * 1024);
        c.socket_send_buffer = c.socket_send_buffer.clamp(16 * 1024, 4 * 1024 * 1024);
        // A frame can wait for a whole frame from every connection in the
        // room and the others' part beside them (`roombudget::longest_wait`),
        // and the page allows a held frame two minutes (flood review 2, R3).
        // Past `HELD_WAIT_BUDGET` the room is made smaller rather than let a
        // page give up on a member who is only waiting their turn. The room's
        // rate is at least half a frame a second, so this never goes below 25
        // people.
        let cost = c.max_frame_bytes + crate::runar::room::RELAY_OVERHEAD;
        while c.max_peers_per_room > 2
            && crate::heimdall::roombudget::longest_wait(c.max_peers_per_room, cost, c.room_bytes_per_sec) > HELD_WAIT_BUDGET
        {
            c.max_peers_per_room = c.max_peers_per_room.min(1024) - 1;
        }
        // Under five seconds a congested but honest client would be cut off;
        // past ten minutes the limit no longer bounds anything.
        c.http_write_stall = c.http_write_stall.clamp(Duration::from_secs(5), Duration::from_secs(600));
        // A listener needs a few connections for even one page load to work.
        c.max_http_connections = c.max_http_connections.max(8);
        c.max_http_conns_per_ip = c.max_http_conns_per_ip.clamp(1, c.max_http_connections);
    }

    /// The most all of one room's connections may send at once: twice the
    /// room's rate, but no more than half of one peer's queue, the half that
    /// presence and log replay may not use. A burst of frames a peer must
    /// have then fits behind a queue full of presence. Never less than one
    /// whole frame, which must always be able to pass.
    pub fn room_burst_bytes(&self) -> u64 {
        let half_queue = (self.max_queued_bytes_per_conn / 2) as u64;
        let one_frame = (self.max_frame_bytes + crate::runar::room::RELAY_OVERHEAD) as u64;
        self.room_bytes_per_sec.saturating_mul(2).min(half_queue).max(one_frame)
    }

    /// The largest message the websocket layer will buffer for a
    /// connection, in one frame or in fragments. A little over the frame
    /// limit, so a modest overshoot still reaches the handler and is closed
    /// with 4004, while anything larger is cut off by the transport before it
    /// is buffered.
    pub fn transport_message_cap(&self) -> usize {
        self.max_frame_bytes.saturating_add(TRANSPORT_SLACK)
    }

    /// What this configuration has to be given memory for: the sum of what
    /// clients can make the process hold, in bytes, by the closed form in
    /// docs/DEPLOY.md. `server/tests/memory_bounds.rs` measures the terms a
    /// test can. The history term rests on a measurement and not on a proof
    /// (below), so the unit's caps sit above the sum.
    ///
    /// - The process before anyone connects, the rate limiters' tables all
    ///   full, and the stacks of the threads that read files.
    /// - Twice the log budget (`LOG_HELD_PER_BYTE`). The budget counts every
    ///   entry's record and allocations as well as its bytes
    ///   (`log::ENTRY_OVERHEAD`), and what the allocator cannot reuse between
    ///   them can be as much again.
    /// - For each websocket (`websocket_bytes`): its outbound queue, full; the
    ///   websocket layer's three buffers (`transport_buffer_bytes`); and the
    ///   kernel's receive and send queues, up to twice what each is set to
    ///   (FR-2, R2-2). A frame the room's budget holds back takes the place of
    ///   the message being assembled, since the socket is not read meanwhile,
    ///   and the one copy made of it while it is handled the place of the
    ///   read buffer's growth: 64 connections each holding 1 MiB frames peaked
    ///   at about 2.4 MiB each (flood review F4).
    /// - The rooms the registry remembers ending, up to `tombstone_cap` of
    ///   them with the live ones.
    /// - `max_http_connections` places on each listener, at `http_conn_bytes`
    ///   each, until they finish, become websockets or stop taking their
    ///   answer for `http_write_stall`.
    /// - The sockets of connections that have ended with something unsent
    ///   (`bifrost::linger`), at most `max_lingering_sockets` of them, each
    ///   with what the kernel queues both ways.
    pub fn worst_case_bytes(&self) -> u64 {
        const MIB: u64 = 1024 * 1024;
        let tombstones = crate::runar::room::tombstone_cap(self.max_rooms) as u64 * crate::runar::room::TOMBSTONE_BYTES;
        (BASELINE_MIB + LIMITER_TABLES_MIB + BLOCKING_STACKS_MIB) * MIB
            + self.max_total_log_bytes.saturating_mul(LOG_HELD_PER_BYTE)
            + self.max_connections as u64 * self.websocket_bytes()
            + tombstones
            + self.http_listeners() * self.max_http_connections as u64 * self.http_conn_bytes()
            + self.max_lingering_sockets() as u64 * (self.kernel_recv_queue() + self.kernel_send_queue())
    }

    /// Ended connections whose peers are still taking what they were sent, on
    /// both listeners together (`bifrost::linger`). As many as there are
    /// websockets, so a restart can close every one of them at the same
    /// moment and each still gets its ticket.
    pub fn max_lingering_sockets(&self) -> usize {
        self.max_connections
    }

    /// The most one websocket can make the service hold: its queue, its
    /// transport buffers and the kernel's two.
    pub fn websocket_bytes(&self) -> u64 {
        self.max_queued_bytes_per_conn as u64
            + self.transport_buffer_bytes()
            + self.kernel_recv_queue()
            + self.kernel_send_queue()
    }

    /// The most the websocket layer's own buffers hold for one connection:
    /// the one it reads into, the one it assembles a fragmented message in
    /// and the one it writes from. All three grow by doubling and none ever
    /// shrinks, so each is counted at twice the most it is asked to hold
    /// (measured 6.03 MiB on the shipped 1 MiB frames, where three frames'
    /// worth had been counted; second audit, MM-3).
    pub fn transport_buffer_bytes(&self) -> u64 {
        4 * self.transport_message_cap() as u64 + 2 * self.transport_write_cap() as u64
    }

    /// The most the websocket layer may hold unwritten for a connection: one
    /// whole frame and a little. It answers a Ping by queueing a Pong whether
    /// or not the socket will take one, and with no cap a client that pinged
    /// and never read grew that queue without end (second audit, MM-1). Full,
    /// it keeps the latest Pong and drops the ones before it.
    ///
    /// The server's own frames have to fit whatever `RUNA_MAX_FRAME` says: a
    /// roster (JOIN_ACK, PONG) of up to `ROSTER_ENTRY_MAX` bytes a person with
    /// the room's settings, and a restart ticket.
    pub fn transport_write_cap(&self) -> usize {
        let roster = self.max_peers_per_room.saturating_mul(ROSTER_ENTRY_MAX).saturating_add(self.max_config_blob_bytes * 2);
        self.transport_message_cap()
            .max(roster)
            .max(crate::runar::ticket::MAX_TICKET_LEN)
            .saturating_add(TRANSPORT_WRITE_SLACK)
    }

    /// The most the kernel queues for one accepted socket that is not being
    /// read: twice `socket_recv_buffer`, which Linux reserves for its own
    /// bookkeeping beside the data.
    pub fn kernel_recv_queue(&self) -> u64 {
        2 * self.socket_recv_buffer as u64
    }

    /// The most the kernel queues for one accepted socket's unread output:
    /// twice `socket_send_buffer`.
    pub fn kernel_send_queue(&self) -> u64 {
        2 * self.socket_send_buffer as u64
    }

    /// What one HTTP place can make the service hold: `HTTP_CONN_BYTES`, or
    /// more when the receive and send buffers allow its kernel queues more
    /// than the kernel part counted there.
    pub fn http_conn_bytes(&self) -> u64 {
        HTTP_CONN_BYTES + (self.kernel_recv_queue() + self.kernel_send_queue()).saturating_sub(HTTP_KERNEL_BYTES)
    }

    /// Websockets all the clients of one routed block (an IPv6 /56 or /48), or
    /// of the Tor network, may hold between them: half of all there are, and
    /// never less than one client may. A single host can be handed a /48 for
    /// nothing and can open Tor circuits as it likes, and either used to be
    /// enough to take every place.
    pub fn max_conns_per_block(&self) -> usize {
        (self.max_connections / 2).max(self.max_conns_per_ip)
    }

    /// The clearnet listener, and the onion listener if there is one.
    pub fn http_listeners(&self) -> u64 {
        1 + u64::from(self.onion_bind.is_some())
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
/// 18 KiB; 32 KiB is counted for it. The kernel part is what the default
/// fixed buffers allow, twice each of `SO_RCVBUF` and `SO_SNDBUF`
/// (`DEFAULT_SOCKET_RECV_BUFFER`, `DEFAULT_SOCKET_SEND_BUFFER`): 256 KiB,
/// against the 101 KiB measured with autotuning; larger settings add their
/// excess (`Config::http_conn_bytes`).
pub const HTTP_CONN_BYTES: u64 = (256 + HTTP_KERNEL_BYTES / 1024 + 32) * 1024;
/// The kernel part of `HTTP_CONN_BYTES`.
const HTTP_KERNEL_BYTES: u64 = 2 * (DEFAULT_SOCKET_RECV_BUFFER as u64 + DEFAULT_SOCKET_SEND_BUFFER as u64);
/// See `Config::socket_recv_buffer`.
pub const DEFAULT_SOCKET_RECV_BUFFER: usize = 64 * 1024;
/// See `Config::socket_send_buffer`.
pub const DEFAULT_SOCKET_SEND_BUFFER: usize = 64 * 1024;
/// The largest `RUNA_MAX_CONFIG_BLOB` a restart ticket can carry, with room
/// to spare. 32 KiB is 43,692 characters of base64; with every other field
/// at its largest (a 64-character name, every number at its maximum) the
/// ticket's JSON is about 44.2 KB and the whole ticket 59,010 bytes, about
/// 6.5 KB under `MAX_TICKET_LEN` (64 KiB). A ticket test checks it. Above
/// about 36 KiB a ticket no longer fits.
pub const MAX_CONFIG_BLOB_CEILING: usize = 32 * 1024;

/// See `Config::transport_message_cap`.
const TRANSPORT_SLACK: usize = 8 * 1024;
/// See `Config::transport_write_cap`.
const TRANSPORT_WRITE_SLACK: usize = 16 * 1024;
/// One person in a roster: a peer id, two keys and a signature in base64, a
/// join number and the field names, at most 382 bytes (`charge_tests`).
pub const ROSTER_ENTRY_MAX: usize = 512;
/// How much the websocket layer reads from a socket at once, allocated as
/// soon as a connection opens. Its own default is 128 KiB.
pub const TRANSPORT_READ_BUFFER: usize = 32 * 1024;
/// How much it gathers before writing. Every frame here is flushed as it is
/// sent, so this only has to be smaller than `Config::transport_write_cap`.
pub const TRANSPORT_WRITE_BUFFER: usize = 4 * 1024;
/// The longest one frame may have to wait for the room's budget
/// (`roombudget::longest_wait`). The page counts its deadlines from the
/// server's HELD notices for up to two minutes after it sent (PROTOCOL.md
/// amendment G), and gives up ten seconds after that; this leaves room for
/// both and for a slow link.
pub const HELD_WAIT_BUDGET: Duration = Duration::from_secs(100);

/// Memory held for each byte of history the budget counts, as measured. An entry is an allocation of its own, made just before the
/// copies of it that go to the room's members. Members who stop reading keep
/// those copies queued, and when they read on, every entry is left with a hole
/// behind it that a slightly larger frame does not fit. glibc keeps the holes,
/// and under `mlockall` it cannot give even whole free pages back. On Linux,
/// 382 MiB of counted history held 737 MiB with everything else closed, about
/// half of it holes, and 202 MiB held 423 (Linux sweep, SL-2). A twentieth was
/// counted for this before. A harsher pattern may exist: a replay of this one
/// against the allocator alone went to four times.
const LOG_HELD_PER_BYTE: u64 = 2;

/// The process before anyone connects.
const BASELINE_MIB: u64 = 25;
/// The rate limiters' tables, every one full (measured 36.7 MiB).
pub const LIMITER_TABLES_MIB: u64 = 40;

/// Threads that read static files. Tokio's own limit is 512, each with a
/// 2 MiB stack, and under `mlockall` a whole stack is resident from the moment
/// its thread starts: 128 page loads at once on Linux added 138 MiB, against
/// 41 MiB without the lock (second audit, MM-4). Files come out of the page
/// cache, so a few threads keep up; `main` holds the runtime to this many.
pub const BLOCKING_THREADS: usize = 8;
const BLOCKING_STACKS_MIB: u64 = 2 * BLOCKING_THREADS as u64;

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
    fn the_rate_limits_are_kept_where_the_page_can_live_with_them() {
        // A frame larger than the byte burst could never be sent, and a frame
        // rate under what cursor movement alone produces would close every
        // typist's connection.
        let mut c = super::Config {
            frames_per_conn_per_sec: 1,
            bytes_per_conn_per_sec: 1,
            max_frame_bytes: 8 * 1024 * 1024,
            ..super::Config::default()
        };
        c.settle();
        assert_eq!(c.frames_per_conn_per_sec, 25);
        assert_eq!(c.bytes_per_conn_per_sec, 4 * 1024 * 1024, "half the largest frame, so one frame fits the burst");
        let mut small = super::Config {
            bytes_per_conn_per_sec: 1,
            max_frame_bytes: 1024,
            ..super::Config::default()
        };
        small.settle();
        assert_eq!(small.bytes_per_conn_per_sec, 4096, "the page paces to no less than this");
        let mut usual = super::Config::default();
        let (frames, bytes) = (usual.frames_per_conn_per_sec, usual.bytes_per_conn_per_sec);
        usual.settle();
        assert_eq!((usual.frames_per_conn_per_sec, usual.bytes_per_conn_per_sec), (frames, bytes), "the defaults are left alone");
    }

    /// `deploy/runa.env` and the `MemoryHigh` in `deploy/runa.service` must
    /// move together, and the queue floor once made the shipped queue setting
    /// twice what it said, which put the real worst case over `MemoryMax`.
    #[test]
    fn the_shipped_deploy_values_fit_under_the_units_memory_high() {
        let env = include_str!("../../deploy/runa.env");
        let unit = include_str!("../../deploy/runa.service");
        let get = |key: &str| -> u64 {
            env.lines()
                .find_map(|l| l.strip_prefix(&format!("{key}=")))
                .unwrap_or_else(|| panic!("{key} is not set in runa.env"))
                .trim()
                .parse()
                .unwrap()
        };
        let mut c = super::Config {
            max_total_log_bytes: get("RUNA_MAX_TOTAL_LOG_MB") * 1024 * 1024,
            max_rooms: get("RUNA_MAX_ROOMS") as usize,
            max_connections: get("RUNA_MAX_CONNECTIONS") as usize,
            max_queued_bytes_per_conn: get("RUNA_MAX_QUEUE_KB") as usize * 1024,
            max_http_connections: get("RUNA_MAX_HTTP_CONNECTIONS") as usize,
            // The reference deployment runs the onion listener too
            // (`RUNA_ONION=1`), and each listener has its own HTTP budget.
            onion_bind: Some("127.0.0.1:3080".into()),
            ..super::Config::default()
        };
        let asked = c.max_queued_bytes_per_conn;
        c.settle();
        assert_eq!(c.max_queued_bytes_per_conn, asked, "runa.env's queue setting is raised by the floor");
        let high_mib: u64 = unit
            .lines()
            .find_map(|l| l.strip_prefix("MemoryHigh="))
            .and_then(|v| v.trim().strip_suffix('M'))
            .expect("MemoryHigh=<n>M in runa.service")
            .parse()
            .unwrap();
        let worst_mib = c.worst_case_bytes() / (1024 * 1024);
        assert!(worst_mib <= high_mib, "worst case {worst_mib} MiB is over MemoryHigh={high_mib}M");
    }

    /// The Dockerfile's defaults claim a container size in their comment
    /// ("suit a <n> MB container"); this holds them to it.
    #[test]
    fn the_dockerfile_defaults_fit_the_container_they_claim() {
        let file = include_str!("../../Dockerfile");
        let get = |key: &str| -> u64 {
            file.lines()
                .find_map(|l| l.trim().strip_prefix("ENV ").unwrap_or(l.trim()).strip_prefix(&format!("{key}=")))
                .unwrap_or_else(|| panic!("{key} is not set in the Dockerfile"))
                .trim_end_matches('\\')
                .trim()
                .parse()
                .unwrap()
        };
        let claim_mb: u64 = file
            .split("suit a ")
            .nth(1)
            .and_then(|rest| rest.split(" MB container").next())
            .and_then(|n| n.trim().parse().ok())
            .expect("the Dockerfile says which container size its defaults suit");
        let mut c = super::Config {
            max_total_log_bytes: get("RUNA_MAX_TOTAL_LOG_MB") * 1024 * 1024,
            max_rooms: get("RUNA_MAX_ROOMS") as usize,
            max_connections: get("RUNA_MAX_CONNECTIONS") as usize,
            max_queued_bytes_per_conn: get("RUNA_MAX_QUEUE_KB") as usize * 1024,
            max_http_connections: get("RUNA_MAX_HTTP_CONNECTIONS") as usize,
            ..super::Config::default()
        };
        let asked = c.max_queued_bytes_per_conn;
        c.settle();
        assert_eq!(c.max_queued_bytes_per_conn, asked, "the Dockerfile's queue setting is raised by the floor");
        let worst = c.worst_case_bytes();
        assert!(
            worst <= claim_mb * 1024 * 1024,
            "worst case {} MiB does not fit the {claim_mb} MB container the Dockerfile claims",
            worst / (1024 * 1024)
        );
    }

    #[test]
    fn a_rooms_budget_fits_one_connection_and_half_a_queue() {
        const MIB: u64 = 1024 * 1024;
        let mut usual = super::Config::default();
        usual.settle();
        assert_eq!(usual.room_bytes_per_sec, MIB, "one connection's rate by default");
        assert_eq!(usual.room_burst_bytes(), 2 * MIB, "twice the rate, half of a 4 MiB queue");

        // The shipped deployment's queue is floored at two 1 MiB frames, so
        // the burst is half of it: one whole frame and its overhead.
        let mut deployed = super::Config { max_queued_bytes_per_conn: 1024 * 1024, ..super::Config::default() };
        deployed.settle();
        assert_eq!(deployed.max_queued_bytes_per_conn as u64, 2 * MIB);
        assert_eq!(deployed.room_burst_bytes(), MIB + crate::runar::room::RELAY_OVERHEAD as u64);

        let mut low = super::Config { room_bytes_per_sec: 1, ..super::Config::default() };
        low.settle();
        assert_eq!(low.room_bytes_per_sec, low.bytes_per_conn_per_sec, "never stricter than one connection");

        let mut high = super::Config { room_bytes_per_sec: 64 * MIB, ..super::Config::default() };
        high.settle();
        assert_eq!(high.room_bytes_per_sec, 64 * MIB);
        assert_eq!(high.room_burst_bytes(), 2 * MIB, "a faster room still bursts no more than half a queue");
    }

    /// Flood review 2, R3. One frame can wait about the room's whole line of
    /// whole frames, one per connection, at the room's rate, and the page
    /// gives a held frame two minutes. With 64 people and 2 MiB frames at
    /// 1 MiB a second that was over two minutes, and the page gave up.
    #[test]
    fn the_longest_wait_for_one_frame_fits_the_pages_allowance() {
        const MIB: usize = 1024 * 1024;
        let worst = |c: &super::Config| {
            let cost = c.max_frame_bytes + crate::runar::room::RELAY_OVERHEAD;
            crate::heimdall::roombudget::longest_wait(c.max_peers_per_room, cost, c.room_bytes_per_sec).as_secs_f64()
        };
        let mut big = super::Config {
            max_peers_per_room: 64,
            max_frame_bytes: 2 * MIB,
            bytes_per_conn_per_sec: MIB as u64,
            room_bytes_per_sec: MIB as u64,
            ..super::Config::default()
        };
        big.settle();
        assert!(worst(&big) <= super::HELD_WAIT_BUDGET.as_secs_f64(), "{} people, worst wait {:.0} s", big.max_peers_per_room, worst(&big));
        assert!(big.max_peers_per_room >= 25, "clamped to {}", big.max_peers_per_room);
        let mut usual = super::Config::default();
        usual.settle();
        assert_eq!(usual.max_peers_per_room, 32, "the shipped room size is left alone");
        assert!(worst(&usual) < 80.0, "{:.0} s", worst(&usual));
    }

    /// The room-size cap above lowers RUNA_MAX_PEERS on its own. An operator
    /// who set it must be told at startup what they asked for, what they got
    /// and why, or a room they sized for 64 turns people away at 50 with no
    /// word anywhere. Nothing is said when nothing was lowered.
    #[test]
    fn a_room_size_lowered_by_the_wait_budget_is_said_at_startup() {
        const MIB: usize = 1024 * 1024;
        let said = |mut c: super::Config| {
            let buf = std::sync::Arc::new(std::sync::Mutex::new(Vec::<u8>::new()));
            let out = buf.clone();
            let sub = tracing_subscriber::fmt()
                .with_ansi(false)
                .with_writer(move || Captured(out.clone()))
                .finish();
            tracing::subscriber::with_default(sub, || c.settle_and_report());
            let text = String::from_utf8(buf.lock().unwrap().clone()).unwrap();
            (c, text)
        };
        let (big, text) = said(super::Config {
            max_peers_per_room: 64,
            max_frame_bytes: 2 * MIB,
            bytes_per_conn_per_sec: MIB as u64,
            room_bytes_per_sec: MIB as u64,
            ..super::Config::default()
        });
        assert!(text.contains("WARN") && text.contains("RUNA_MAX_PEERS"), "nothing said: {text:?}");
        assert!(text.contains("configured=64"), "{text}");
        assert!(text.contains(&format!("effective={}", big.max_peers_per_room)), "{text}");
        let (_, quiet) = said(super::Config::default());
        assert!(!quiet.contains("RUNA_MAX_PEERS"), "warned with nothing lowered: {quiet}");
    }

    struct Captured(std::sync::Arc<std::sync::Mutex<Vec<u8>>>);

    impl std::io::Write for Captured {
        fn write(&mut self, b: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(b);
            Ok(b.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    /// FR-2: each websocket counts the kernel's receive queue, twice the
    /// receive buffer, and a buffer above the default raises each HTTP
    /// place by what its queue can hold past the 128 KiB counted there.
    #[test]
    fn the_receive_buffer_is_counted_and_kept_in_range() {
        let mut usual = super::Config::default();
        usual.settle();
        assert_eq!(usual.socket_recv_buffer, 64 * 1024);
        assert_eq!(usual.kernel_recv_queue(), 128 * 1024);
        assert_eq!(usual.http_conn_bytes(), super::HTTP_CONN_BYTES);
        let one = super::Config { max_connections: 1, ..usual.clone() };
        let two = super::Config { max_connections: 2, ..usual.clone() };
        assert_eq!(usual.kernel_send_queue(), 128 * 1024);
        assert_eq!(
            two.worst_case_bytes() - one.worst_case_bytes(),
            usual.max_queued_bytes_per_conn as u64 + usual.transport_buffer_bytes() + 256 * 1024 + 256 * 1024,
            "the websocket, and the place its socket may take once it has ended"
        );
        let mut big = super::Config { socket_recv_buffer: 1024 * 1024, ..super::Config::default() };
        big.settle();
        assert_eq!(big.http_conn_bytes(), super::HTTP_CONN_BYTES + 2 * 1024 * 1024 - 128 * 1024);
        let mut tiny_send = super::Config { socket_send_buffer: 1, ..super::Config::default() };
        tiny_send.settle();
        assert_eq!(tiny_send.socket_send_buffer, 16 * 1024);
        let mut tiny = super::Config { socket_recv_buffer: 1, ..super::Config::default() };
        tiny.settle();
        assert_eq!(tiny.socket_recv_buffer, 16 * 1024);
        let mut huge = super::Config { socket_recv_buffer: usize::MAX, ..super::Config::default() };
        huge.settle();
        assert_eq!(huge.socket_recv_buffer, 4 * 1024 * 1024);
    }

    /// Linux sweep, SL-2: 382 MiB of counted history held 737 MiB, where a
    /// twentieth more than the count had been allowed for.
    #[test]
    fn history_is_counted_at_what_it_was_measured_to_hold() {
        const MIB: u64 = 1024 * 1024;
        let held = |mib: u64| super::Config { max_total_log_bytes: mib * MIB, ..super::Config::default() }.worst_case_bytes();
        assert!(held(382) - held(0) >= 737 * MIB);
    }

    #[test]
    fn the_http_limits_are_kept_in_a_range_that_bounds_something() {
        use std::time::Duration;
        let mut c = super::Config {
            http_write_stall: Duration::from_secs(1),
            max_http_connections: 0,
            max_http_conns_per_ip: 1000,
            ..super::Config::default()
        };
        c.settle();
        assert_eq!(c.http_write_stall, Duration::from_secs(5), "an honest client gets a few seconds of stall");
        assert_eq!(c.max_http_connections, 8, "a listener can always serve a page load");
        assert_eq!(c.max_http_conns_per_ip, 8, "one client never gets more than the listener");
        let mut long = super::Config { http_write_stall: Duration::from_secs(86_400), ..super::Config::default() };
        long.settle();
        assert_eq!(long.http_write_stall, Duration::from_secs(600));
        let mut usual = super::Config::default();
        usual.settle();
        assert_eq!(
            (usual.http_write_stall, usual.max_http_connections, usual.max_http_conns_per_ip),
            (Duration::from_secs(30), 128, 64),
            "the defaults are left alone"
        );
        // Each listener counts in the memory ceiling.
        let onion = super::Config { onion_bind: Some("127.0.0.1:3080".into()), ..usual.clone() };
        assert_eq!(
            onion.worst_case_bytes() - usual.worst_case_bytes(),
            128 * super::HTTP_CONN_BYTES,
            "the onion listener adds its own HTTP budget"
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
