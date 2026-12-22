//! How the binary reads its settings, and that the deploy script's sizing
//! check (`scripts/sizing.awk`) reads the same file to the same figure.

use std::io::{BufRead, BufReader};
use std::process::{Command, Stdio};

/// Start the real binary with these settings and nothing else in its
/// environment, and return what it logs up to the point where it serves.
fn boot(settings: &[(&str, &str)]) -> String {
    let mut child = Command::new(env!("CARGO_BIN_EXE_runa-server"))
        .env_clear()
        .env("RUNA_BIND", "127.0.0.1:0")
        .env("NO_COLOR", "1")
        .envs(settings.iter().copied())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .spawn()
        .expect("the server starts");
    let mut log = String::new();
    for line in BufReader::new(child.stdout.take().unwrap()).lines() {
        let line = line.unwrap();
        log.push_str(&line);
        log.push('\n');
        if line.contains("runa server listening") {
            break;
        }
    }
    let _ = child.kill();
    let _ = child.wait();
    assert!(log.contains("runa server listening"), "the server did not come up:\n{log}");
    log
}

fn field(log: &str, name: &str) -> u64 {
    let at = log.find(&format!(" {name}=")).unwrap_or_else(|| panic!("no {name} in:\n{log}"));
    log[at + name.len() + 2..].split_whitespace().next().unwrap().parse().unwrap()
}

/// Most Linux systems let a process lock 8 MiB. The server used to lock its
/// memory under that limit, before it had started its threads, and then could
/// not start them. It has to come up. (A debug build is over the limit before
/// it asks for anything, so only `cargo test --release` can show the old
/// fault here; the browser jobs in CI run the release build as well.)
#[cfg(target_os = "linux")]
#[test]
fn the_server_starts_under_the_usual_limit_on_locked_memory() {
    let out = Command::new("sh")
        .args(["-c", "ulimit -l 8192 && exec timeout 5 \"$0\"", env!("CARGO_BIN_EXE_runa-server")])
        .env("RUNA_BIND", "127.0.0.1:0")
        .env("NO_COLOR", "1")
        .output()
        .expect("sh starts");
    let log = String::from_utf8_lossy(&out.stdout);
    assert!(log.contains("runa server listening"), "{log}{}", String::from_utf8_lossy(&out.stderr));
}

/// MD-6: `RUNA_MAX_CONNECTIONS=168 # was 256` in an env file reaches the
/// server whole, and it used to run with 1024 connections without a word.
#[test]
fn a_number_that_does_not_parse_is_an_error_in_the_log_and_the_default_stands() {
    let log = boot(&[
        ("RUNA_MAX_CONNECTIONS", "168 # was 256"),
        ("RUNA_MAX_TOTAL_LOG_MB", ""),
        ("RUNA_FRAME_RATE", "-5"),
        ("RUNA_SHUTDOWN_GRACE_SECS", "60s"),
        ("RUNA_TRUSTED_PROXY", "yes"),
    ]);
    for key in [
        "RUNA_MAX_CONNECTIONS",
        "RUNA_MAX_TOTAL_LOG_MB",
        "RUNA_FRAME_RATE",
        "RUNA_SHUTDOWN_GRACE_SECS",
        "RUNA_TRUSTED_PROXY",
    ] {
        assert!(
            log.lines().any(|l| l.contains("ERROR") && l.contains(&format!("{key} is set"))),
            "nothing said about {key}:\n{log}"
        );
    }
    assert!(!log.contains("was 256"), "the value itself is not repeated:\n{log}");
    assert_eq!(field(&log, "max_connections"), 1024);
    assert_eq!(field(&log, "max_total_log_mib"), 512);
}

#[test]
fn whitespace_around_a_number_is_ignored_and_a_good_file_logs_no_error() {
    let log = boot(&[
        ("RUNA_MAX_CONNECTIONS", " 168\t"),
        ("RUNA_MAX_TOTAL_LOG_MB", "400 "),
        ("RUNA_TRUSTED_PROXY", " 1 "),
    ]);
    assert_eq!(field(&log, "max_connections"), 168);
    assert_eq!(field(&log, "max_total_log_mib"), 400);
    assert!(log.contains("RUNA_TRUSTED_PROXY=1"), "{log}");
    assert!(!log.contains("is set"), "complained about good values:\n{log}");
}

/// What systemd hands the server for a line of an env file: the value with
/// the whitespace around it and one pair of quotes gone, and anything after
/// it, a comment included, left in.
fn as_systemd_reads(file: &str) -> Vec<(&str, &str)> {
    file.lines()
        .map(str::trim)
        .filter(|l| !l.starts_with(['#', ';']))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| {
            let v = v.trim();
            let unquoted = ['"', '\'']
                .iter()
                .find_map(|&q| v.strip_prefix(q).and_then(|v| v.strip_suffix(q)));
            (k.trim(), unquoted.unwrap_or(v))
        })
        .collect()
}

/// The deploy's check, run on `file` as the deploy runs it.
fn deploy_check(file: &str, high: &str) -> String {
    use std::io::Write;
    let mut awk = Command::new("awk")
        .args(["-v", &format!("high={high}"), "-v", "onion=0", "-f"])
        .arg(concat!(env!("CARGO_MANIFEST_DIR"), "/../scripts/sizing.awk"))
        .arg("-")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .expect("awk runs");
    awk.stdin.take().unwrap().write_all(file.as_bytes()).unwrap();
    let out = awk.wait_with_output().unwrap();
    assert!(out.status.success());
    String::from_utf8(out.stdout).unwrap()
}

/// The check exists to catch a kept file that no longer fits, so it has to
/// come to the server's own figure on every file it may meet, the ones the
/// server reads differently from how they look included.
#[test]
fn the_deploys_sizing_check_comes_to_the_servers_own_figure() {
    let shipped = include_str!("../../deploy/runa.env");
    let files = [
        shipped.to_string(),
        format!("{shipped}\nRUNA_ONION_BIND=127.0.0.1:0\n"),
        String::new(),
        "RUNA_MAX_CONNECTIONS=168 # was 256\nRUNA_MAX_TOTAL_LOG_MB=400\n".into(),
        "RUNA_MAX_CONNECTIONS=\nRUNA_MAX_ROOMS=lots\n".into(),
        "RUNA_MAX_CONNECTIONS=\"168\"\n RUNA_MAX_TOTAL_LOG_MB = '400' \n#RUNA_MAX_FRAME=1\n".into(),
        "RUNA_MAX_CONNECTIONS=168\nRUNA_MAX_CONNECTIONS=99\n".into(),
        "RUNA_MAX_FRAME=2097152\nRUNA_MAX_QUEUE_KB=1024\nRUNA_MAX_HTTP_CONNECTIONS=1\nRUNA_MAX_ROOMS=4096\n".into(),
        "RUNA_SOCKET_RCVBUF_KB=256\nRUNA_SOCKET_SNDBUF_KB=1\nRUNA_MAX_TOTAL_LOG_MB=0\nRUNA_MAX_CONNECTIONS=0\n".into(),
        // The Dockerfile's values.
        "RUNA_MAX_TOTAL_LOG_MB=64\nRUNA_MAX_ROOMS=128\nRUNA_MAX_CONNECTIONS=30\nRUNA_MAX_QUEUE_KB=2048\nRUNA_MAX_HTTP_CONNECTIONS=32\n".into(),
    ];
    for file in &files {
        let settings: Vec<_> =
            as_systemd_reads(file).into_iter().filter(|(k, _)| *k != "RUNA_BIND" && *k != "RUST_LOG").collect();
        let server = field(&boot(&settings), "worst_case_mib");
        let said = deploy_check(file, "1M");
        assert!(said.contains(&format!("about {server} MiB")), "the server says {server} MiB, the check:\n{said}\nfor:\n{file}");
    }
}

#[test]
fn the_deploys_sizing_check_reads_memory_high_as_systemd_does() {
    let file = include_str!("../../deploy/runa.env");
    for fits in ["2200M", "3G", "2.5G", "2306867200", "2252800K", "infinity"] {
        assert!(!deploy_check(file, fits).contains("WARNING"), "{fits}: {}", deploy_check(file, fits));
    }
    for over in ["1700M", "1G", "1782579200", "1740800K", "80%"] {
        assert!(deploy_check(file, over).contains("WARNING"), "{over} passed without a word");
    }
}

/// The value a file gives `key`, as `KEY=value` or, in a script, as the
/// default in `KEY=${RUNA_...:-value}`.
fn given<'a>(file: &'a str, key: &str) -> &'a str {
    let v = file.lines().find_map(|l| l.strip_prefix(key)?.strip_prefix('=')).unwrap_or_else(|| panic!("no {key}"));
    v.rsplit_once(":-").map_or(v, |(_, v)| v.trim_end_matches('}'))
}

/// The sizing is written down in the unit, the settings file, the deploy
/// script and the documents. They once gave four different figures.
#[test]
fn every_file_that_states_the_shipped_sizing_states_the_same() {
    let env = include_str!("../../deploy/runa.env");
    let unit = include_str!("../../deploy/runa.service");
    let script = include_str!("../../scripts/deploy-oracle.sh");
    let guide = include_str!("../../docs/DEPLOY.md");
    for (ours, theirs) in [("MEM_HIGH", "MemoryHigh"), ("MEM_MAX", "MemoryMax")] {
        let cap = given(unit, theirs);
        assert_eq!(given(script, ours), cap, "the script's {ours}");
        for (name, text) in [("runa.env", env), ("DEPLOY.md", guide)] {
            assert!(text.contains(&format!("{theirs}={cap}")), "{name} does not say {theirs}={cap}");
        }
    }
    for (ours, theirs) in [
        ("LOG_MB", "RUNA_MAX_TOTAL_LOG_MB"),
        ("MAX_ROOMS", "RUNA_MAX_ROOMS"),
        ("MAX_PEERS", "RUNA_MAX_PEERS"),
        ("MAX_CONNS", "RUNA_MAX_CONNECTIONS"),
        ("QUEUE_KB", "RUNA_MAX_QUEUE_KB"),
    ] {
        assert_eq!(given(script, ours), given(env, theirs), "the script's {ours}");
    }
    let mut settings: Vec<_> = as_systemd_reads(env).into_iter().filter(|(k, _)| k.starts_with("RUNA_MAX_")).collect();
    settings.push(("RUNA_ONION_BIND", "127.0.0.1:0"));
    let worst = field(&boot(&settings), "worst_case_mib");
    for (name, text) in [("runa.env", env), ("deploy-oracle.sh", script), ("DEPLOY.md", guide)] {
        assert!(text.contains(&format!("{worst} MB")), "{name} does not give the shipped worst case, {worst} MB");
    }
}

/// The container's two sets of values: what the image has by default, and
/// what `deploy-docker.sh` gives it. Each has to fit the memory it is run with
/// and to come to the figure its file states.
#[test]
fn the_container_sizings_fit_and_come_to_what_their_files_say() {
    let image = include_str!("../../Dockerfile");
    let script = include_str!("../../scripts/deploy-docker.sh");
    let set = |key: &str| {
        let v = image.lines().find_map(|l| l.trim().strip_prefix(key)?.strip_prefix('=')).unwrap_or_else(|| panic!("no {key}"));
        v.trim_end_matches('\\').trim()
    };
    let keys =
        ["RUNA_MAX_TOTAL_LOG_MB", "RUNA_MAX_ROOMS", "RUNA_MAX_CONNECTIONS", "RUNA_MAX_QUEUE_KB", "RUNA_MAX_HTTP_CONNECTIONS"];
    let mut settings: Vec<_> = keys.iter().map(|&k| (k, set(k))).collect();
    let worst = field(&boot(&settings), "worst_case_mib");
    assert!(image.contains(&format!("work out to {worst} MB")), "the Dockerfile's values come to {worst} MB");
    assert!(worst < 512, "{worst} MB in a 512 MB container");
    for (value, ours) in settings.iter_mut().zip(["LOG_MB", "MAX_ROOMS", "MAX_CONNS", "QUEUE_KB"]) {
        value.1 = given(script, ours);
    }
    let worst = field(&boot(&settings), "worst_case_mib");
    assert!(script.contains(&format!("come to {worst} MB")), "deploy-docker.sh's values come to {worst} MB");
    assert_eq!(given(script, "MEM"), "2g");
    assert!(worst < 2048, "{worst} MB in a 2 GB container");
}
