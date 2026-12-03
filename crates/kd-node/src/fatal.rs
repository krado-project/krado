//! Fatal node errors (audit M1): a panic while the node lock is held leaves the in-memory
//! state possibly ahead of the database (for example between applying a block and committing
//! it), and the lock poisoned. Whoever finds the lock poisoned, or sees a node task panic, ends
//! the process with [`EXIT_FATAL`], so that a supervisor (systemd `Restart=on-failure`)
//! restarts the node, which rebuilds its state from storage — never a process that keeps its
//! connections and listeners but silently does nothing.
//!
//! The release profiles keep unwinding on purpose (no `panic = "abort"`): the proof verifiers
//! turn a panic of the STARK verifier on a malformed proof into a rejection
//! (`catch_unwind` in `kd-circuit` and `kd-epoch`); aborting there would let any peer crash
//! every node with one crafted proof.

use std::sync::{Mutex, MutexGuard};

/// Exit status of a fatal node error (`EX_SOFTWARE` of sysexits.h).
pub const EXIT_FATAL: i32 = 70;

/// Logs `what` and ends the process with [`EXIT_FATAL`]. The database needs no shutdown:
/// every commit is durable and atomic, so this is equivalent to a crash, after which the node
/// restarts from storage.
pub fn exit(what: &str) -> ! {
    tracing::error!("fatal: {what}; exiting (status {EXIT_FATAL}) to restart from storage");
    eprintln!("kradod: fatal: {what}");
    std::process::exit(EXIT_FATAL)
}

/// Locks the node, ending the process ([`exit`]) if the lock is poisoned.
pub fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    match m.lock() {
        Ok(g) => g,
        Err(_) => exit("the node lock is poisoned (a thread panicked while holding it)"),
    }
}
