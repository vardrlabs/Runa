//! What becomes of a socket whose connection has ended while its peer has
//! yet to take everything it was sent.
//!
//! Closing such a socket does not end it. The kernel keeps it and its unsent
//! bytes, charged to this service, and goes on offering them: to a client
//! that takes nothing but holds its own side open, for five and a half
//! minutes on Linux. A member who stopped reading was dropped by the room
//! within seconds, got its place back and could do it again, and 155 places
//! used that way left 10,850 sockets and 425 MiB in the kernel after five
//! minutes, still growing, counted by nothing. That memory comes out of the
//! pool every TCP socket on the box shares, Caddy's and tor's included
//! (Linux sweep, SL-1).
//!
//! So a connection that ends gives its socket to `Lingering`. The peer is
//! told at once that nothing more is coming, and then has `STALL` from the
//! last byte it took, and `TOTAL` in all, to take the rest. One that does not
//! is reset, which makes the kernel let go of everything.
//!
//! What is still on its way matters. A member who was removed has its reason
//! there (4014), one whose room changed its link has the only copy of the new
//! one (EVICT_COMMIT), and at a restart everyone has the ticket that brings
//! their room back. The kernel has taken those frames, and up to
//! `Config::kernel_send_queue` bytes may be ahead of them. Hence time without
//! progress rather than a fixed few seconds: behind a proxy whose own buffers
//! are full, a visitor on a slow link takes nothing from this socket for many
//! seconds and then all of it. `STALL` is the time HTTP answers get
//! (`config::DEFAULT_HTTP_WRITE_STALL`), and longer than a stopping process
//! has left once the tickets are out, so none is ever cut off here.
//!
//! A stopping process waits for these sockets for `AT_STOP` and no longer.
//! When it is gone the kernel goes on sending what is left, but it resets a
//! socket nobody has open as soon as its peer sends anything, and with it
//! goes the ticket of someone who was still typing.
//!
//! Memory is bounded by number, not by time: at most
//! `Config::max_lingering_sockets`, as many as there are websockets, so all
//! of them can end at one moment, as they do at a restart. Past it one is
//! reset at once, and which one is what keeps a flood from costing anyone
//! else: it belongs to the client holding the most of these places, and is
//! the one of theirs that has gone longest without taking a byte. The /64s of
//! one /48 count as one client in this, and so do all Tor circuits, and inside
//! such a group the address or circuit that itself holds the most pays.
//! Someone who fills the places from a few addresses loses their own. Someone
//! with as many addresses or circuits as there are places can push out a
//! member who has stopped taking bytes for longer than all of theirs have, and
//! that member misses the frames above. It sees its connection drop and joins
//! again.

use std::collections::HashMap;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex, MutexGuard};
use std::task::{Context, Waker};
use std::time::Duration;

use tokio::io::AsyncWrite;
use tokio::net::TcpStream;
use tokio::time::Instant;

/// How long an ended connection's peer may go without taking a byte.
pub const STALL: Duration = Duration::from_secs(30);

/// How long it may take in all: 128 KiB, the most the kernel holds for one
/// socket at the default buffers, at about 1 KB a second.
pub const TOTAL: Duration = Duration::from_secs(120);

/// How long a stopping process waits for these sockets at most. It comes on
/// top of the countdown, the handover and `serve::DRAIN_LIMIT`, and all of it
/// has to fit in the unit's `TimeoutStopSec`.
pub const AT_STOP: Duration = Duration::from_secs(3);

/// How often the sockets are looked at.
const TICK: Duration = Duration::from_millis(50);

/// The ended connections of every listener whose peers are still taking
/// what they were sent.
pub struct Lingering {
    max: usize,
    stall: Duration,
    total: Duration,
    /// A std lock, held for one pass over the sockets at most and never
    /// across an await. Every call made under it returns at once.
    held: Mutex<Held>,
}

#[derive(Default)]
struct Held {
    sockets: Vec<Ended>,
    /// Whether a task is looking after them. It ends with the last one.
    watched: bool,
}

struct Ended {
    io: TcpStream,
    /// The client's groups, as pseudonyms (`clientip::socket_groups`).
    client: Vec<String>,
    pace: Pace,
}

/// How a client is getting on with what it has yet to take.
struct Pace {
    /// Bytes it had yet to take when last looked at.
    left: usize,
    since: Instant,
    /// When it last took any.
    took: Instant,
}

impl Pace {
    fn new(left: usize, now: Instant) -> Self {
        Pace { left, since: now, took: now }
    }

    /// Whether a client with `left` bytes yet to take has had its time.
    fn is_over(&mut self, left: usize, now: Instant, stall: Duration, total: Duration) -> bool {
        if left < self.left {
            self.left = left;
            self.took = now;
        }
        now.duration_since(self.took) >= stall || now.duration_since(self.since) >= total
    }
}

impl Lingering {
    pub fn new(max: usize, stall: Duration, total: Duration) -> Arc<Self> {
        Arc::new(Lingering { max: max.max(1), stall, total, held: Mutex::new(Held::default()) })
    }

    /// How many sockets are held now.
    pub fn count(&self) -> usize {
        self.held().sockets.len()
    }

    /// Returns once no socket is held, or after `limit`.
    pub async fn emptied(&self, limit: Duration) {
        let until = Instant::now() + limit;
        while self.count() > 0 && Instant::now() < until {
            tokio::time::sleep(TICK).await;
        }
    }

    fn held(&self) -> MutexGuard<'_, Held> {
        self.held.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Ends `io`, whose connection is over. Closed here unless its peer has
    /// something left to take.
    pub(super) fn end(self: &Arc<Self>, mut io: TcpStream, client: Vec<String>) {
        // Never waits: it is one shutdown(2). The peer sees the end of the
        // connection when it has read what is before it, as after a close.
        let _ = Pin::new(&mut io).poll_shutdown(&mut Context::from_waker(Waker::noop()));
        let left = untaken(&io);
        if left == 0 || gone(&io) {
            return;
        }
        // Outside a runtime nothing could look after it.
        let Ok(rt) = tokio::runtime::Handle::try_current() else { return };
        let now = Instant::now();
        let mut held = self.held();
        held.sockets.push(Ended { io, client, pace: Pace::new(left, now) });
        if held.sockets.len() > self.max {
            let one = first_to_go(held.sockets.iter().map(|s| (s.client.as_slice(), s.pace.took)));
            reset(held.sockets.swap_remove(one).io);
        }
        if !held.watched {
            held.watched = true;
            rt.spawn(self.clone().watch());
        }
    }

    /// Looks after the sockets until none is left.
    async fn watch(self: Arc<Self>) {
        let mut sink = vec![0u8; 16 * 1024];
        loop {
            tokio::time::sleep(TICK).await;
            let now = Instant::now();
            let mut held = self.held();
            let mut i = 0;
            while i < held.sockets.len() {
                match held.sockets[i].look(now, self.stall, self.total, &mut sink) {
                    Look::Waiting => i += 1,
                    Look::Done => drop(held.sockets.swap_remove(i)),
                    Look::GivenUp => reset(held.sockets.swap_remove(i).io),
                }
            }
            if held.sockets.is_empty() {
                held.watched = false;
                return;
            }
        }
    }
}

enum Look {
    Waiting,
    /// The peer has everything, or is gone.
    Done,
    GivenUp,
}

impl Ended {
    fn look(&mut self, now: Instant, stall: Duration, total: Duration, sink: &mut [u8]) -> Look {
        // What the peer still sends is thrown away. Left unread it would turn
        // the close into a reset, and a client that had not yet read its last
        // frames could lose them to it. One read a look, so a peer that sends
        // without end costs little.
        let _ = self.io.try_read(sink);
        let left = untaken(&self.io);
        if left == 0 || gone(&self.io) {
            return Look::Done;
        }
        if self.pace.is_over(left, now, stall, total) { Look::GivenUp } else { Look::Waiting }
    }
}

/// Which socket is reset to keep the number down, given each one's client and
/// when it last took a byte: among those of the client holding the most, the
/// one that has taken nothing for longest. A client's holding is the largest
/// count among its groups, so the /64s of one /48 hold as one and so do all
/// Tor circuits, as for websockets. That alone would make everyone in such a
/// group equal, and one circuit could push out another's last frames, so
/// between those the one with the most of its own (its first group) pays.
fn first_to_go<'a>(sockets: impl Iterator<Item = (&'a [String], Instant)> + Clone) -> usize {
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for (client, _) in sockets.clone() {
        for g in client {
            *counts.entry(g).or_insert(0) += 1;
        }
    }
    let holding = |client: &[String]| client.iter().map(|g| counts[g.as_str()]).max().unwrap_or(0);
    sockets
        .enumerate()
        .min_by_key(|(_, (client, took))| {
            let own = client.first().map_or(0, |g| counts[g.as_str()]);
            (std::cmp::Reverse(holding(client)), std::cmp::Reverse(own), *took)
        })
        .map_or(0, |(i, _)| i)
}

/// Closes `io` with a reset, so the kernel drops what is unsent with it.
fn reset(io: TcpStream) {
    let _ = io.set_zero_linger();
}

/// Whether the connection is over in the kernel too: the peer reset it, say.
fn gone(io: &TcpStream) -> bool {
    io.peer_addr().is_err()
}

/// Bytes written to `io` that its peer's kernel has not acknowledged. On Linux
/// the end of the stream counts as one, so this reaches zero when the peer
/// has everything. macOS, where RÚNA is developed, does not count it. Anywhere
/// else it is zero and sockets are closed as they always were.
#[allow(unsafe_code)]
fn untaken(io: &TcpStream) -> usize {
    #[cfg(any(target_os = "linux", target_os = "macos"))]
    {
        use std::os::fd::AsRawFd;
        let mut n: libc::c_int = 0;
        #[cfg(target_os = "linux")]
        // SAFETY: SIOCOUTQ (the same number as TIOCOUTQ) on a descriptor this
        // function borrows open, writing one c_int to a live one.
        let rc = unsafe { libc::ioctl(io.as_raw_fd(), libc::TIOCOUTQ as _, &mut n) };
        #[cfg(target_os = "macos")]
        // SAFETY: getsockopt on a descriptor this function borrows open, with
        // a pointer to a live c_int and to its exact size.
        let rc = unsafe {
            let mut len = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
            libc::getsockopt(
                io.as_raw_fd(),
                libc::SOL_SOCKET,
                libc::SO_NWRITE,
                (&mut n as *mut libc::c_int).cast::<libc::c_void>(),
                &mut len,
            )
        };
        if rc != 0 {
            tracing::debug!(error = %io::Error::last_os_error(), "could not read a socket's unsent bytes");
            return 0;
        }
        usize::try_from(n).unwrap_or(0)
    }
    #[cfg(not(any(target_os = "linux", target_os = "macos")))]
    {
        let _ = io;
        0
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pick(sockets: &[(&[&str], u64)]) -> usize {
        let start = Instant::now();
        let all: Vec<(Vec<String>, Instant)> = sockets
            .iter()
            .map(|(c, ago)| (c.iter().map(|g| g.to_string()).collect(), start + Duration::from_secs(100 - ago)))
            .collect();
        first_to_go(all.iter().map(|(c, t)| (c.as_slice(), *t)))
    }

    #[test]
    fn a_client_is_given_up_for_stopping_and_not_for_being_slow() {
        let start = Instant::now();
        let at = |secs| start + Duration::from_secs(secs);
        // One byte every 25 seconds: never without progress for `STALL`, and
        // still over once `TOTAL` has passed.
        let mut slow = Pace::new(100, start);
        for n in 1..=4 {
            assert!(!slow.is_over(100 - n as usize, at(25 * n), STALL, TOTAL), "after {} s", 25 * n);
        }
        assert!(slow.is_over(95, at(125), STALL, TOTAL));
        let mut stopped = Pace::new(100, start);
        assert!(!stopped.is_over(50, at(10), STALL, TOTAL));
        assert!(!stopped.is_over(50, at(39), STALL, TOTAL));
        assert!(stopped.is_over(50, at(40), STALL, TOTAL));
    }

    #[test]
    fn the_client_holding_the_most_gives_up_its_most_stalled_socket() {
        // b has waited longest of all, but a holds more.
        assert_eq!(pick(&[(&["b"], 50), (&["a"], 3), (&["a"], 9), (&["a"], 1)]), 2);
        // Each holds one: the one that has taken nothing for longest.
        assert_eq!(pick(&[(&["a"], 3), (&["b"], 9), (&["c"], 1)]), 1);
    }

    #[test]
    fn one_tor_circuit_does_not_push_out_another() {
        // y has waited longest, and every circuit is in the same group, but x
        // is the one filling it.
        let sockets: [(&[&str], u64); 4] =
            [(&["y", "tor"], 50), (&["x", "tor"], 5), (&["x", "tor"], 6), (&["x", "tor"], 4)];
        assert_eq!(pick(&sockets), 2);
    }

    #[test]
    fn the_addresses_of_one_block_hold_as_one() {
        let sockets: [(&[&str], u64); 5] =
            [(&["b"], 50), (&["b"], 40), (&["x1", "48"], 5), (&["x2", "48"], 6), (&["x3", "48"], 4)];
        assert_eq!(pick(&sockets), 3);
    }
}
