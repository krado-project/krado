//! Ports of the child processes of the process tests (open item T10).
//!
//! A child binds port 0 and the test reads the address it bound back from the child's log.
//! The test never picks a port and releases it again before the child binds it: another test
//! running in parallel, or the ephemeral port of any outgoing connection, could take it in
//! between (the race of the former `free_port()` helpers).
#![allow(dead_code)]

use std::net::SocketAddr;
use std::path::Path;
use std::process::Child;
use std::time::{Duration, Instant};

/// `kradod`'s log line of its P2P listener (info level).
pub const KRADOD_P2P: &str = "p2p listening on ";
/// `kradod`'s log line of its trusted RPC listener (info level).
pub const KRADOD_RPC: &str = "rpc (trusted) listening on ";
/// `kd-wallet-rpc`'s line of its listener (always printed).
pub const WALLET_RPC: &str = "kd-wallet-rpc listening on http://";

/// How long a child may take to listen.
pub const LISTEN_TIMEOUT: Duration = Duration::from_secs(300);

/// The current length of `log` (0 if it does not exist yet): the lines of a run started now
/// follow it.
pub fn log_len(log: &Path) -> u64 {
    std::fs::metadata(log).map(|m| m.len()).unwrap_or(0)
}

/// What `child` appended to `log` after byte `from`.
pub fn log_since(log: &Path, from: u64) -> String {
    let bytes = std::fs::read(log).unwrap_or_default();
    let start = usize::try_from(from).unwrap_or(usize::MAX).min(bytes.len());
    String::from_utf8_lossy(&bytes[start..]).into_owned()
}

/// The socket address right after the last occurrence of `marker` in `text`.
pub fn find_addr(text: &str, marker: &str) -> Option<SocketAddr> {
    text.lines().rev().find_map(|line| {
        let rest = &line[line.find(marker)? + marker.len()..];
        let addr: String = rest
            .chars()
            .take_while(|c| c.is_ascii_hexdigit() || matches!(c, '.' | ':' | '[' | ']'))
            .collect();
        addr.parse().ok()
    })
}

/// Waits until `child` logged every one of `markers` in `log` after byte `from` and returns
/// the addresses after them, in order. `Err` with the new log text if the child exits first or
/// does not listen within `timeout`.
pub fn wait_bound(
    child: &mut Child,
    log: &Path,
    from: u64,
    markers: &[&str],
    timeout: Duration,
) -> Result<Vec<SocketAddr>, String> {
    let deadline = Instant::now() + timeout;
    loop {
        let text = log_since(log, from);
        let found: Vec<SocketAddr> = markers.iter().filter_map(|m| find_addr(&text, m)).collect();
        if found.len() == markers.len() {
            return Ok(found);
        }
        if let Some(status) = child.try_wait().map_err(|e| e.to_string())? {
            return Err(format!(
                "exited ({status}) before it listened; log:\n{}",
                log_since(log, from)
            ));
        }
        if Instant::now() > deadline {
            return Err(format!("not listening after {timeout:?}; log:\n{text}"));
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

/// Whether the lines after byte `from` of `log` report a port taken by another program.
pub fn addr_in_use(log: &Path, from: u64) -> bool {
    let text = log_since(log, from);
    text.contains("Address already in use") || text.contains("AddrInUse")
}

#[test]
fn listen_lines_are_parsed() {
    let log = "2026-11-19T10:00:00.000000Z  INFO kradod: p2p listening on 127.0.0.1:41234\n\
               2026-11-19T10:00:00.000100Z  INFO kradod: rpc (trusted) listening on 127.0.0.1:41235\n\
               kd-wallet-rpc listening on http://127.0.0.1:41236 (call `refresh` to sync)\n";
    let a = |p: u16| SocketAddr::from(([127, 0, 0, 1], p));
    assert_eq!(find_addr(log, KRADOD_P2P), Some(a(41234)));
    assert_eq!(find_addr(log, KRADOD_RPC), Some(a(41235)));
    assert_eq!(find_addr(log, WALLET_RPC), Some(a(41236)));
    assert_eq!(
        find_addr("p2p listening on [::1]:9\n", KRADOD_P2P),
        Some("[::1]:9".parse().expect("v6"))
    );
    assert_eq!(find_addr("p2p listening on \n", KRADOD_P2P), None);
}
