use std::time::Duration;

use dashmap::DashMap;

/// Block entries were only ever removed when the same address came back, so
/// the table grew for the life of the process. Anyone with a large address
/// range could turn that into a slow memory leak.
const MAX_BLOCKED: usize = 4096;

pub struct ConnGuard {
    counts: DashMap<String, usize>,
    blocked: DashMap<String, std::time::Instant>,
    max_concurrent: usize,
}

/// Whose share was full.
#[derive(Debug, PartialEq, Eq)]
pub enum Refused {
    Client,
    /// The routed block or the Tor network the client is part of.
    Block,
}

impl ConnGuard {
    pub fn new(max_concurrent: usize, _block_duration: Duration) -> Self {
        ConnGuard {
            counts: DashMap::new(),
            blocked: DashMap::new(),
            max_concurrent,
        }
    }

    /// A place in each of a client's groups: the first is the client itself,
    /// held to its own cap, and the others are the blocks it is part of,
    /// which hold at most `shared` between all their clients. All or none.
    pub fn acquire_groups(&self, groups: &[String], shared: usize) -> Result<(), Refused> {
        for (i, g) in groups.iter().enumerate() {
            let taken = if i == 0 { self.acquire(g) } else { self.acquire_up_to(g, shared) };
            if !taken {
                self.release_groups(&groups[..i]);
                return Err(if i == 0 { Refused::Client } else { Refused::Block });
            }
        }
        Ok(())
    }

    pub fn release_groups(&self, groups: &[String]) {
        for g in groups {
            self.release(g);
        }
    }

    pub fn acquire(&self, ip: &str) -> bool {
        if let Some(until) = self.blocked.get(ip) {
            if std::time::Instant::now() < *until {
                return false;
            }
            drop(until);
            self.blocked.remove(ip);
        }
        self.acquire_up_to(ip, self.max_concurrent)
    }

    fn acquire_up_to(&self, group: &str, max: usize) -> bool {
        let mut c = self.counts.entry(group.to_string()).or_insert(0);
        if *c >= max {
            return false;
        }
        *c += 1;
        true
    }

    pub fn release(&self, ip: &str) {
        if let Some(mut c) = self.counts.get_mut(ip) {
            *c = c.saturating_sub(1);
        }
        // Removed only if still zero, under the entry's own lock: an
        // `acquire` that lands between the two steps keeps its count. Done
        // as one step after the guard above is gone, never while holding it.
        self.counts.remove_if(ip, |_, c| *c == 0);
    }

    pub fn temp_block(&self, ip: &str, duration: Duration) {
        let now = std::time::Instant::now();
        if self.blocked.len() >= MAX_BLOCKED {
            self.blocked.retain(|_, until| *until > now);
        }
        if self.blocked.len() >= MAX_BLOCKED {
            return;
        }
        self.blocked.insert(ip.to_string(), now + duration);
    }

    /// Drop blocks that have run out. `acquire` clears one only when the same
    /// client returns, so a client who never came back stayed listed for the
    /// life of the process. Live counts need no sweep: `release` removes a
    /// client the moment its last connection closes.
    pub fn sweep(&self) {
        let now = std::time::Instant::now();
        self.blocked.retain(|_, until| *until > now);
    }

    #[cfg(test)]
    pub fn blocked_len(&self) -> usize {
        self.blocked.len()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enforces_concurrency_and_releases() {
        let g = ConnGuard::new(2, Duration::from_secs(10));
        assert!(g.acquire("a"));
        assert!(g.acquire("a"));
        assert!(!g.acquire("a"));
        g.release("a");
        assert!(g.acquire("a"));
        assert!(g.acquire("b"));
    }

    #[test]
    fn blocked_ips_never_acquire() {
        let g = ConnGuard::new(4, Duration::from_secs(10));
        g.temp_block("x", Duration::from_secs(10));
        assert!(!g.acquire("x"));
        g.release("x");
        assert!(!g.acquire("x"));
    }

    #[test]
    fn block_table_is_bounded() {
        let g = ConnGuard::new(4, Duration::from_secs(10));
        for i in 0..(MAX_BLOCKED * 2) {
            g.temp_block(&format!("10.0.{}.{}", i / 256, i % 256), Duration::ZERO);
        }
        assert!(g.blocked_len() <= MAX_BLOCKED);
    }

    #[test]
    fn block_expires_after_duration() {
        let g = ConnGuard::new(4, Duration::ZERO);
        g.temp_block("y", Duration::ZERO);
        assert!(g.acquire("y"), "zero-duration block expires immediately");
    }

    #[test]
    fn a_sweep_forgets_expired_blocks_and_keeps_live_ones() {
        let g = ConnGuard::new(4, Duration::ZERO);
        g.temp_block("gone", Duration::ZERO);
        g.temp_block("held", Duration::from_secs(60));
        g.sweep();
        assert_eq!(g.blocked_len(), 1, "only the live block is remembered");
        assert!(!g.acquire("held"), "a sweep must not lift a live block");
    }

    /// `release` used to decrement, let go of the entry, then remove it, so an
    /// `acquire` for the same client in between was lost with the entry and
    /// the client could hold more than its share.
    #[test]
    fn a_release_racing_an_acquire_never_lets_a_client_past_its_cap() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        use std::sync::Arc;
        let g = Arc::new(ConnGuard::new(1, Duration::ZERO));
        let live = Arc::new(AtomicUsize::new(0));
        let worst = Arc::new(AtomicUsize::new(0));
        let threads: Vec<_> = (0..8)
            .map(|_| {
                let (g, live, worst) = (g.clone(), live.clone(), worst.clone());
                std::thread::spawn(move || {
                    for _ in 0..200_000 {
                        if g.acquire("k") {
                            let n = live.fetch_add(1, Ordering::SeqCst) + 1;
                            worst.fetch_max(n, Ordering::SeqCst);
                            live.fetch_sub(1, Ordering::SeqCst);
                            g.release("k");
                        }
                    }
                })
            })
            .collect();
        for t in threads {
            t.join().unwrap();
        }
        let worst = worst.load(Ordering::SeqCst);
        assert!(worst <= 1, "{worst} held at once against a cap of 1");
    }

    #[test]
    fn the_clients_of_one_block_share_what_the_block_may_hold() {
        let g = ConnGuard::new(2, Duration::ZERO);
        let c = |n: &str, block: &str| vec![n.to_string(), block.to_string()];
        assert_eq!(g.acquire_groups(&c("a", "block"), 3), Ok(()));
        assert_eq!(g.acquire_groups(&c("a", "block"), 3), Ok(()));
        assert_eq!(g.acquire_groups(&c("a", "block"), 3), Err(Refused::Client));
        assert_eq!(g.acquire_groups(&c("b", "block"), 3), Ok(()));
        assert_eq!(g.acquire_groups(&c("c", "block"), 3), Err(Refused::Block));
        // The refusal kept nothing: c is still free elsewhere, twice over.
        assert_eq!(g.acquire_groups(&c("c", "other"), 3), Ok(()));
        assert_eq!(g.acquire_groups(&c("c", "other"), 3), Ok(()));
        g.release_groups(&c("a", "block"));
        assert_eq!(g.acquire_groups(&c("d", "block"), 3), Ok(()));
    }
}
