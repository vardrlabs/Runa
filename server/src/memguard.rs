/// Process hardening that must happen before anything sensitive exists.
///
/// The ordering constraint is awkward: hardening has to run before the first
/// allocation that could hold key material, but the log subscriber is not up
/// that early. Logging from inside `harden` therefore reaches nobody — which
/// is exactly how the silently-failing `mlockall` went unnoticed. So `harden`
/// reports what happened and `main` logs it once tracing is live.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HardeningReport {
    /// `mlockall` succeeded: this process will not be swapped.
    pub memory_locked: bool,
    /// Why it did not, if it did not.
    pub mlock_error: Option<String>,
    /// `PR_SET_DUMPABLE` succeeded: a core dump cannot capture room keys.
    pub dumps_disabled: bool,
    /// Platform has no equivalent; nothing was attempted.
    pub supported: bool,
}

impl HardeningReport {
    /// Call once the tracing subscriber exists.
    pub fn log(&self) {
        if !self.supported {
            tracing::warn!(
                "memory hardening is Linux-only; on this platform the process can be \
                 swapped and core-dumped. Fine for development, not for a deployment \
                 holding real documents."
            );
            return;
        }
        if !self.dumps_disabled {
            tracing::warn!("PR_SET_DUMPABLE failed; a core dump could capture room keys");
        }
        match (self.memory_locked, &self.mlock_error) {
            (true, _) => tracing::info!("memory locked; this process will not be swapped"),
            (false, err) => tracing::warn!(
                error = err.as_deref().unwrap_or("unknown"),
                "memory is not locked: this process CAN be swapped to disk. If the host has \
                 swap enabled, room ciphertext and the room verifier may be written to \
                 it. Grant the service LimitMEMLOCK=infinity (systemd) or \
                 --ulimit memlock=-1:-1 (docker), or run the host without swap."
            ),
        }
    }
}

#[cfg(target_os = "linux")]
mod imp {
    use super::HardeningReport;
    use anyhow::Result;
    use rlimit::Resource;

    /// CAP_IPC_LOCK, which lifts RLIMIT_MEMLOCK, as a bit of `CapEff`.
    const CAP_IPC_LOCK: u64 = 1 << 14;

    /// Raw syscall wrappers over prctl(2) and mlockall(2). No pointers are
    /// dereferenced; the unsafe boundary exists solely to call libc.
    #[allow(unsafe_code)]
    pub fn harden() -> Result<HardeningReport> {
        rlimit::setrlimit(Resource::CORE, 0, 0)?;
        // SAFETY: takes scalars/constants and cannot cause UB.
        let dumpable = unsafe { libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) };
        let mlock_error = match limit_in_the_way(memlock_limit(), effective_capabilities()) {
            Some(limit) => Some(format!("RLIMIT_MEMLOCK is {} KiB", limit / 1024)),
            // SAFETY: takes constants and cannot cause UB.
            None => (unsafe { libc::mlockall(libc::MCL_CURRENT | libc::MCL_FUTURE) } != 0)
                .then(|| std::io::Error::last_os_error().to_string()),
        };
        Ok(HardeningReport {
            memory_locked: mlock_error.is_none(),
            mlock_error,
            dumps_disabled: dumpable == 0,
            supported: true,
        })
    }

    /// The limit that rules locking out, if one does.
    ///
    /// Under a limit `mlockall` still succeeds as long as the process is
    /// small, which it is this early, and everything it asks for afterwards
    /// has to fit too. With the 8 MiB most Linux systems give a login or a
    /// container, the runtime could not get the stacks of its threads and the
    /// server died as it started. Under a larger limit it would die later,
    /// with rooms open. So memory is locked only when nothing bounds it.
    pub(super) fn limit_in_the_way(limit: u64, capabilities: u64) -> Option<u64> {
        (limit != rlimit::INFINITY && capabilities & CAP_IPC_LOCK == 0).then_some(limit)
    }

    /// RLIMIT_MEMLOCK, raised first to all this process may give itself.
    fn memlock_limit() -> u64 {
        let Ok((soft, hard)) = rlimit::getrlimit(Resource::MEMLOCK) else { return 0 };
        if soft < hard && rlimit::setrlimit(Resource::MEMLOCK, hard, hard).is_ok() { hard } else { soft }
    }

    /// The inode of the machine's own user namespace (PROC_USER_INIT_INO).
    const INITIAL_USER_NAMESPACE: u64 = 0xEFFF_FFFD;

    /// `CapEff` of this process, or none if it cannot be read. Also none in a
    /// user namespace, such as a rootless container's: it can show every
    /// capability there, and the kernel holds it to RLIMIT_MEMLOCK all the
    /// same.
    fn effective_capabilities() -> u64 {
        use std::os::unix::fs::MetadataExt;
        if std::fs::metadata("/proc/self/ns/user").map(|m| m.ino()).ok() != Some(INITIAL_USER_NAMESPACE) {
            return 0;
        }
        std::fs::read_to_string("/proc/self/status")
            .ok()
            .and_then(|s| s.lines().find_map(|l| l.strip_prefix("CapEff:").map(str::to_owned)))
            .and_then(|hex| u64::from_str_radix(hex.trim(), 16).ok())
            .unwrap_or(0)
    }
}

#[cfg(not(target_os = "linux"))]
mod imp {
    use super::HardeningReport;
    use anyhow::Result;

    pub fn harden() -> Result<HardeningReport> {
        Ok(HardeningReport {
            memory_locked: false,
            mlock_error: None,
            dumps_disabled: false,
            supported: false,
        })
    }
}

pub use imp::harden;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn harden_reports_rather_than_logging_into_the_void() {
        // The subscriber is not up when `harden` runs in main, so the result
        // has to be data. This is the regression: it used to log directly.
        let r = harden().expect("hardening must not fail the process");
        if cfg!(target_os = "linux") {
            assert!(r.supported);
            // Whether the lock takes depends on RLIMIT_MEMLOCK, so assert the
            // report is coherent rather than asserting an outcome.
            assert_eq!(r.memory_locked, r.mlock_error.is_none());
        } else {
            assert!(!r.supported);
        }
        r.log();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn memory_is_locked_only_when_no_limit_can_stop_the_server_later() {
        use super::imp::limit_in_the_way;
        const ALL: u64 = u64::MAX;
        assert_eq!(limit_in_the_way(rlimit::INFINITY, 0), None);
        assert_eq!(limit_in_the_way(8 << 20, ALL), None, "CAP_IPC_LOCK lifts the limit");
        assert_eq!(limit_in_the_way(8 << 20, 0), Some(8 << 20));
        assert_eq!(limit_in_the_way(4 << 30, ALL & !(1 << 14)), Some(4 << 30));
    }
}
