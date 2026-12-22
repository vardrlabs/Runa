//! The memory limit this process runs under, so the server can say at startup
//! that its own worst case does not fit it.

/// A cgroup v2 memory limit, and the file that sets it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MemoryLimit {
    pub bytes: u64,
    pub file: &'static str,
}

/// The lowest memory limit that applies to this process, if this is Linux
/// with cgroup v2 and it can be read. Under systemd it is the unit's
/// `MemoryHigh` or `MemoryMax`, in a container its `--memory`.
pub fn memory_limit() -> Option<MemoryLimit> {
    if !cfg!(target_os = "linux") {
        return None;
    }
    let own = std::fs::read_to_string("/proc/self/cgroup").ok()?;
    lowest_limit(&own, |path| std::fs::read_to_string(path).ok())
}

/// `memory_limit`, on the text of `/proc/self/cgroup` and a way to read a
/// file. A limit on any cgroup above this one holds here too, so it walks up
/// to the root. In a container the path is `/`, and the files at the root of
/// its view are the container's own.
pub fn lowest_limit(own: &str, read: impl Fn(&str) -> Option<String>) -> Option<MemoryLimit> {
    let path = own.lines().find_map(|l| l.strip_prefix("0::"))?.trim_end_matches('/');
    // A path that climbs out of this process's view names nothing readable.
    let mut path = if path.contains("/..") { "" } else { path };
    let mut lowest: Option<MemoryLimit> = None;
    loop {
        for file in ["memory.high", "memory.max"] {
            // "max" is no limit, and does not parse.
            let bytes = read(&format!("/sys/fs/cgroup{path}/{file}")).and_then(|v| v.trim().parse().ok());
            if let Some(bytes) = bytes {
                if lowest.as_ref().is_none_or(|l| bytes < l.bytes) {
                    lowest = Some(MemoryLimit { bytes, file });
                }
            }
        }
        match path.rfind('/') {
            Some(at) => path = &path[..at],
            None => return lowest,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const MIB: u64 = 1024 * 1024;

    fn with(own: &str, files: &[(&str, &str)]) -> Option<MemoryLimit> {
        lowest_limit(own, |p| files.iter().find(|(f, _)| *f == p).map(|(_, v)| v.to_string()))
    }

    #[test]
    fn a_units_memory_high_is_found_before_its_memory_max() {
        let unit = "0::/system.slice/runa.service\n";
        let files = [
            ("/sys/fs/cgroup/system.slice/runa.service/memory.high", "2306867200\n"),
            ("/sys/fs/cgroup/system.slice/runa.service/memory.max", "2684354560\n"),
            ("/sys/fs/cgroup/system.slice/memory.high", "max\n"),
            ("/sys/fs/cgroup/system.slice/memory.max", "max\n"),
        ];
        assert_eq!(with(unit, &files), Some(MemoryLimit { bytes: 2200 * MIB, file: "memory.high" }));
    }

    #[test]
    fn a_limit_on_a_cgroup_above_counts_too() {
        let files = [
            ("/sys/fs/cgroup/a/b/memory.max", "max\n"),
            ("/sys/fs/cgroup/a/memory.max", "536870912\n"),
        ];
        assert_eq!(with("0::/a/b\n", &files), Some(MemoryLimit { bytes: 512 * MIB, file: "memory.max" }));
    }

    #[test]
    fn a_containers_own_limit_is_at_the_root_of_its_view() {
        let files = [("/sys/fs/cgroup/memory.high", "max\n"), ("/sys/fs/cgroup/memory.max", "268435456\n")];
        let limit = Some(MemoryLimit { bytes: 256 * MIB, file: "memory.max" });
        assert_eq!(with("0::/\n", &files), limit);
        assert_eq!(with("0::/../other\n", &files), limit);
    }

    #[test]
    fn no_limit_or_no_cgroup_v2_is_none() {
        assert_eq!(with("0::/user.slice\n", &[("/sys/fs/cgroup/user.slice/memory.max", "max\n")]), None);
        assert_eq!(with("12:memory:/x\n1:name=systemd:/x\n", &[]), None);
        assert_eq!(with("", &[]), None);
    }
}
