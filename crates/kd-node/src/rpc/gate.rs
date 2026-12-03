//! Proof verifications requested by public RPC clients (06 §6.8): `send_raw_transaction` and
//! `submit_epoch_proof` verify a STARK the caller sent, which costs the caller nothing.
//!
//! - At most [`VerifyGate::slots`] verifications of public clients run at once, over all of
//!   them (half the CPUs, at least one), so that they cannot take every core from block and
//!   relay verification; further requests wait for a slot (each client has at most
//!   [`super::http::PublicLimits::requests_per_ip`] requests in progress).
//! - A client whose proof did not verify waits before its next verification: 1 s after the
//!   first invalid proof, doubling with every further one up to [`MAX_BACKOFF`]; the count is
//!   forgotten [`FORGET`] after its last invalid proof. Requests during the wait are refused
//!   before any work. Honest wallets do not send invalid proofs.
//!
//! Requests without a client key (the trusted loopback binds) are not limited.
//!
//! [`ReadBudget`] bounds the heavy reads of public clients (`get_blocks`, `get_mempool`; 06
//! §6.8, D176): each client has a budget of response bytes that refills at a fixed rate; a
//! read is answered only while the budget is positive, and its response is charged to it.

use std::collections::HashMap;
use std::sync::{Condvar, Mutex, MutexGuard, PoisonError};
use std::time::{Duration, Instant};

use super::http::ClientKey;

/// Longest wait after an invalid proof.
pub const MAX_BACKOFF: Duration = Duration::from_secs(600);
/// An invalid-proof count is forgotten this long after its last invalid proof.
pub const FORGET: Duration = Duration::from_secs(600);
/// Clients with an invalid-proof count remembered at once (the oldest beyond are forgotten).
pub const MAX_CLIENTS: usize = 4096;

#[derive(Clone, Copy, Debug)]
struct Strikes {
    /// Invalid proofs since the count was last forgotten.
    n: u32,
    /// The last invalid proof.
    last: Instant,
}

impl Strikes {
    /// The end of the wait after the last invalid proof.
    fn until(&self) -> Instant {
        let shift = self.n.saturating_sub(1).min(20);
        let wait = Duration::from_secs(1u64 << shift).min(MAX_BACKOFF);
        self.last + wait
    }
}

/// Verification slots and invalid-proof backoff of public clients.
#[derive(Debug)]
pub struct VerifyGate {
    slots: usize,
    busy: Mutex<usize>,
    freed: Condvar,
    strikes: Mutex<HashMap<ClientKey, Strikes>>,
}

/// A verification slot of a public client (freed on drop); `None` inside for trusted clients.
#[derive(Debug)]
pub struct Permit<'a> {
    gate: Option<&'a VerifyGate>,
}

impl Drop for Permit<'_> {
    fn drop(&mut self) {
        if let Some(g) = self.gate {
            let mut b = g.busy.lock().unwrap_or_else(PoisonError::into_inner);
            *b = b.saturating_sub(1);
            g.freed.notify_one();
        }
    }
}

impl Default for VerifyGate {
    fn default() -> Self {
        let cpus = std::thread::available_parallelism().map_or(1, std::num::NonZeroUsize::get);
        Self::new((cpus / 2).max(1))
    }
}

impl VerifyGate {
    /// A gate with `slots` concurrent verifications for public clients.
    pub fn new(slots: usize) -> Self {
        Self {
            slots: slots.max(1),
            busy: Mutex::new(0),
            freed: Condvar::new(),
            strikes: Mutex::new(HashMap::new()),
        }
    }

    /// Verifications of public clients at once.
    pub fn slots(&self) -> usize {
        self.slots
    }

    fn strikes(&self) -> MutexGuard<'_, HashMap<ClientKey, Strikes>> {
        self.strikes.lock().unwrap_or_else(PoisonError::into_inner)
    }

    /// A verification for `client`: `Err(wait)` while it waits after an invalid proof, else a
    /// slot (blocks until one is free; at once for trusted clients).
    pub fn admit(&self, client: Option<ClientKey>, now: Instant) -> Result<Permit<'_>, Duration> {
        let Some(key) = client else {
            return Ok(Permit { gate: None });
        };
        if let Some(s) = self.strikes().get(&key)
            && now < s.until()
        {
            return Err(s.until() - now);
        }
        let mut b = self.busy.lock().unwrap_or_else(PoisonError::into_inner);
        while *b >= self.slots {
            b = self.freed.wait(b).unwrap_or_else(PoisonError::into_inner);
        }
        *b += 1;
        Ok(Permit { gate: Some(self) })
    }

    /// The proof of `client` did (`valid`) or did not verify.
    pub fn verified(&self, client: Option<ClientKey>, valid: bool, now: Instant) {
        let Some(key) = client else {
            return;
        };
        if valid {
            return;
        }
        let mut m = self.strikes();
        if m.len() >= MAX_CLIENTS && !m.contains_key(&key) {
            m.retain(|_, s| now.saturating_duration_since(s.last) < FORGET);
            if m.len() >= MAX_CLIENTS
                && let Some(oldest) = m.iter().min_by_key(|(_, s)| s.last).map(|(k, _)| *k)
            {
                m.remove(&oldest);
            }
        }
        let s = m.entry(key).or_insert(Strikes { n: 0, last: now });
        if now.saturating_duration_since(s.last) >= FORGET {
            s.n = 0;
        }
        s.n = s.n.saturating_add(1);
        s.last = now;
    }
}

/// Response bytes of heavy reads a public client may take at once ([`ReadBudget`]).
pub const READ_BURST: u64 = 64 << 20;
/// Refill of a client's read budget, bytes per second ([`ReadBudget`]).
pub const READ_RATE: u64 = 4 << 20;

/// A client's read budget: `level` bytes (negative: a debt) as of `at`.
#[derive(Clone, Copy, Debug)]
struct Level {
    level: i64,
    at: Instant,
}

/// Per-client budgets of heavy-read response bytes (public clients only): a token bucket of
/// [`READ_BURST`] bytes refilled at [`READ_RATE`] bytes per second. A read may overdraw the
/// budget by its own response (at least one block is always served); the next read then waits
/// until the debt is repaid.
#[derive(Debug)]
pub struct ReadBudget {
    burst: u64,
    rate: u64,
    levels: Mutex<HashMap<ClientKey, Level>>,
}

impl Default for ReadBudget {
    fn default() -> Self {
        Self::new(READ_BURST, READ_RATE)
    }
}

impl ReadBudget {
    /// A budget of `burst` bytes refilled at `rate` bytes per second.
    pub fn new(burst: u64, rate: u64) -> Self {
        Self {
            burst,
            rate: rate.max(1),
            levels: Mutex::new(HashMap::new()),
        }
    }

    fn levels(&self) -> MutexGuard<'_, HashMap<ClientKey, Level>> {
        self.levels.lock().unwrap_or_else(PoisonError::into_inner)
    }

    fn cap(&self) -> i64 {
        i64::try_from(self.burst).unwrap_or(i64::MAX)
    }

    /// The level of `l` at `now` (refilled, capped at the burst).
    fn refilled(&self, l: &Level, now: Instant) -> i64 {
        let ms = u64::try_from(now.saturating_duration_since(l.at).as_millis()).unwrap_or(u64::MAX);
        let add = ms.saturating_mul(self.rate) / 1000;
        l.level
            .saturating_add(i64::try_from(add).unwrap_or(i64::MAX))
            .min(self.cap())
    }

    /// The bytes `client` may read now (`None`: a trusted client, unlimited), or `Err(wait)`
    /// while its budget is spent.
    pub fn available(
        &self,
        client: Option<ClientKey>,
        now: Instant,
    ) -> Result<Option<u64>, Duration> {
        let Some(key) = client else {
            return Ok(None);
        };
        let level = self
            .levels()
            .get(&key)
            .map_or(self.cap(), |l| self.refilled(l, now));
        if level <= 0 {
            let debt = level.unsigned_abs().saturating_add(1);
            let ms = debt.saturating_mul(1000).div_ceil(self.rate);
            return Err(Duration::from_millis(ms));
        }
        Ok(Some(level.unsigned_abs()))
    }

    /// Charges `bytes` of a response to `client` (nothing for trusted clients).
    pub fn charge(&self, client: Option<ClientKey>, bytes: u64, now: Instant) {
        let Some(key) = client else {
            return;
        };
        let cap = self.cap();
        let mut m = self.levels();
        if m.len() >= MAX_CLIENTS && !m.contains_key(&key) {
            // A full budget is the same as none.
            m.retain(|_, l| self.refilled(l, now) < cap);
            if m.len() >= MAX_CLIENTS
                && let Some(k) = m
                    .iter()
                    .max_by_key(|(_, l)| self.refilled(l, now))
                    .map(|(k, _)| *k)
            {
                m.remove(&k);
            }
        }
        let level = m.get(&key).map_or(cap, |l| self.refilled(l, now));
        let level = level.saturating_sub(i64::try_from(bytes).unwrap_or(i64::MAX));
        m.insert(key, Level { level, at: now });
    }
}

#[cfg(test)]
mod tests {
    #![allow(clippy::unwrap_used)]

    use super::*;

    fn key(i: u8) -> ClientKey {
        ClientKey::Addr(std::net::IpAddr::from([192, 0, 2, i]))
    }

    #[test]
    fn invalid_proofs_back_off_per_client_and_are_forgotten() {
        let g = VerifyGate::new(2);
        let t = Instant::now();
        let (a, b) = (Some(key(1)), Some(key(2)));
        assert!(g.admit(a, t).is_ok());
        g.verified(a, false, t);
        assert_eq!(g.admit(a, t).err(), Some(Duration::from_secs(1)));
        // Another client and local requests are not affected.
        assert!(g.admit(b, t).is_ok());
        assert!(g.admit(None, t).is_ok());
        let t1 = t + Duration::from_secs(1);
        assert!(g.admit(a, t1).is_ok());
        g.verified(a, false, t1);
        assert_eq!(g.admit(a, t1).err(), Some(Duration::from_secs(2)));
        // A valid proof does not add a wait.
        let t2 = t1 + Duration::from_secs(2);
        g.verified(a, true, t2);
        assert!(g.admit(a, t2).is_ok());
        // Many invalid proofs: at most MAX_BACKOFF.
        let mut now = t2;
        for _ in 0..40 {
            g.verified(a, false, now);
            now += Duration::from_millis(1);
        }
        assert!(g.admit(a, now).err().unwrap() <= MAX_BACKOFF);
        // Forgotten after FORGET: the next invalid proof waits 1 s again.
        let later = now + FORGET + MAX_BACKOFF;
        g.verified(a, false, later);
        assert_eq!(g.admit(a, later).err(), Some(Duration::from_secs(1)));
    }

    #[test]
    fn public_verifications_share_the_slots() {
        let g = std::sync::Arc::new(VerifyGate::new(1));
        let t = Instant::now();
        let p = g.admit(Some(key(1)), t).unwrap();
        let g2 = std::sync::Arc::clone(&g);
        let waiter = std::thread::spawn(move || {
            let _p = g2.admit(Some(key(2)), Instant::now()).unwrap();
        });
        std::thread::sleep(Duration::from_millis(100));
        assert!(
            !waiter.is_finished(),
            "a second public verification ran at once"
        );
        // Local requests never wait.
        drop(g.admit(None, t).unwrap());
        drop(p);
        waiter.join().unwrap();
    }

    /// D176 (M4 of the node audit): heavy reads are bounded per client by a byte budget; a
    /// read may overdraw it once, then the client waits until the debt is repaid.
    #[test]
    fn read_budgets_are_per_client_and_refill() {
        let b = ReadBudget::new(1000, 100);
        let t = Instant::now();
        let (a, c) = (Some(key(1)), Some(key(2)));
        assert_eq!(
            b.available(None, t),
            Ok(None),
            "trusted clients are not limited"
        );
        assert_eq!(b.available(a, t), Ok(Some(1000)));
        b.charge(a, 600, t);
        assert_eq!(b.available(a, t), Ok(Some(400)));
        // Overdrawn by a large response: refused until the debt is repaid.
        b.charge(a, 900, t);
        assert_eq!(b.available(a, t).err(), Some(Duration::from_millis(5010)));
        assert_eq!(
            b.available(c, t),
            Ok(Some(1000)),
            "another client is not affected"
        );
        assert!(b.available(a, t + Duration::from_millis(5000)).is_err());
        assert_eq!(b.available(a, t + Duration::from_millis(5010)), Ok(Some(1)));
        // Refilled up to the burst only.
        assert_eq!(
            b.available(a, t + Duration::from_secs(3600)),
            Ok(Some(1000))
        );
        b.charge(None, u64::MAX, t);
        for i in 0..(MAX_CLIENTS + 10) {
            let ip = std::net::IpAddr::from(u32::try_from(i).unwrap().to_be_bytes());
            b.charge(Some(ClientKey::Addr(ip)), 1, t);
        }
        assert!(b.levels().len() <= MAX_CLIENTS);
    }

    #[test]
    fn the_table_is_bounded() {
        let g = VerifyGate::new(1);
        let t = Instant::now();
        for i in 0..(MAX_CLIENTS + 10) {
            let ip = std::net::IpAddr::from(u32::try_from(i).unwrap().to_be_bytes());
            g.verified(Some(ClientKey::Addr(ip)), false, t);
        }
        assert!(g.strikes().len() <= MAX_CLIENTS);
    }
}
