//! The per-zone network state kept across restarts (06 §6.8, D177, D181; H8 of the
//! 2026-11-15 audit), as Monero keeps its peer lists (`p2pstate.bin`) and Bitcoin Core its
//! `peers.dat`, `banlist` and `anchors.dat`.
//!
//! One file per zone, `p2p-<zone>.dat` in [`super::NetConfig::state_dir`]: the address book's
//! salt and learned entries (with their bucket, failures, last verification and claim flag),
//! the bans and discouragements in force, and the anchors (the outbound peers when the file was
//! written, dialled first after a restart). Configured peers are not stored (they come from the
//! configuration), nor are bans of Tor circuits or single connections (Tor numbers circuits
//! anew, connections end with the process).
//!
//! The format is a private, versioned binary encoding (it never travels on the wire). The file
//! is local but read defensively all the same: every count is bounded, every address is checked
//! like one received in `Peers`, and anything malformed makes the node start with an empty
//! state for that zone (logged), never a panic. It is written to a temporary file, synced and
//! renamed, so a crash leaves the old or the new file.

use std::io::Write;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use kd_core::wire::{Reader, Writer};
use kd_p2p::message::PeerAddr;

use super::addrbook::{BUCKETS, StoredEntry};
use super::ban::{BanKey, MAX_SANCTIONED, Sanction};
use super::zone::Zone;

/// File magic and format version.
const MAGIC: &[u8; 8] = b"krado-p2";
const VERSION: u8 = 1;
/// The largest state file read (a full book, a full ban list and the anchors fit easily).
const MAX_FILE: u64 = 64 * 1024 * 1024;
/// Learned entries read at most (the book holds `BUCKETS × BUCKET_SIZE`).
const MAX_ENTRIES: usize = BUCKETS * super::addrbook::BUCKET_SIZE;
/// Anchors read at most.
const MAX_ANCHORS: usize = 16;

/// What is kept of one zone.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub(crate) struct ZoneFile {
    /// The address book's secret salt (the buckets of the entries depend on it).
    pub(crate) salt: u64,
    /// Learned addresses.
    pub(crate) entries: Vec<StoredEntry>,
    /// Bans and discouragements in force: key, end (Unix seconds), kind.
    pub(crate) sanctions: Vec<(BanKey, u64, Sanction)>,
    /// Outbound peers to dial first.
    pub(crate) anchors: Vec<PeerAddr>,
}

/// The state file of `zone` in `dir`.
pub(crate) fn path(dir: &Path, zone: Zone) -> PathBuf {
    dir.join(format!("p2p-{}.dat", zone.name()))
}

fn write_key(w: &mut Writer, k: &BanKey) -> bool {
    match k {
        BanKey::Prefix { ip, len } => {
            w.u8(1);
            match ip {
                IpAddr::V4(v4) => {
                    w.u8(4);
                    w.bytes(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    w.u8(6);
                    w.bytes(&v6.octets());
                }
            }
            w.u8(*len);
            true
        }
        BanKey::Host(h) if !h.is_empty() && h.len() <= 255 => {
            w.u8(2);
            w.u8(u8::try_from(h.len()).unwrap_or(u8::MAX));
            w.bytes(h.as_bytes());
            true
        }
        // Circuits are renumbered by Tor, connections end with the process.
        _ => false,
    }
}

fn read_key(r: &mut Reader<'_>) -> Option<BanKey> {
    match r.u8().ok()? {
        1 => {
            let ip = match r.u8().ok()? {
                4 => IpAddr::from(r.array::<4>().ok()?),
                6 => IpAddr::from(r.array::<16>().ok()?),
                _ => return None,
            };
            let len = r.u8().ok()?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            (len <= max && super::ban::mask(ip, len) == ip).then_some(BanKey::Prefix { ip, len })
        }
        2 => {
            let n = usize::from(r.u8().ok()?);
            let b = r.bytes(n).ok()?;
            let h = std::str::from_utf8(b).ok()?;
            (!h.is_empty() && h.bytes().all(|c| c.is_ascii_graphic()))
                .then(|| BanKey::Host(h.to_owned()))
        }
        _ => None,
    }
}

/// Encodes a zone's state.
pub(crate) fn encode(zone: Zone, f: &ZoneFile) -> Vec<u8> {
    let mut w = Writer::new();
    w.bytes(MAGIC);
    w.u8(VERSION);
    w.u8(u8::try_from(zone.index()).unwrap_or(u8::MAX));
    w.u64_le(f.salt);
    let entries: Vec<&StoredEntry> = f.entries.iter().take(MAX_ENTRIES).collect();
    w.varint(entries.len() as u64);
    for e in entries {
        e.addr.write_to(&mut w);
        w.varint(e.bucket as u64);
        w.varint(u64::from(e.fails));
        w.varint(e.verified.map_or(0, |t| t.saturating_add(1)));
        w.u8(u8::from(e.inbound));
    }
    let mut body = Writer::new();
    let mut n = 0u64;
    for (k, until, s) in f.sanctions.iter().take(MAX_SANCTIONED) {
        let mut one = Writer::new();
        if write_key(&mut one, k) {
            body.bytes(&one.into_bytes());
            body.u64_le(*until);
            body.u8(match s {
                Sanction::Ban => 1,
                Sanction::Discourage => 2,
            });
            n += 1;
        }
    }
    w.varint(n);
    w.bytes(&body.into_bytes());
    let anchors: Vec<&PeerAddr> = f.anchors.iter().take(MAX_ANCHORS).collect();
    w.varint(anchors.len() as u64);
    for a in anchors {
        a.write_to(&mut w);
    }
    w.into_bytes()
}

/// Decodes a zone's state; `None` if anything is malformed or belongs to another zone.
/// Addresses of another zone are dropped.
pub(crate) fn decode(zone: Zone, b: &[u8]) -> Option<ZoneFile> {
    let mut r = Reader::new(b);
    if r.bytes(MAGIC.len()).ok()? != MAGIC || r.u8().ok()? != VERSION {
        return None;
    }
    if usize::from(r.u8().ok()?) != zone.index() {
        return None;
    }
    let salt = r.u64_le().ok()?;
    let n = usize::try_from(r.varint().ok()?).ok()?;
    if n > MAX_ENTRIES {
        return None;
    }
    let mut entries = Vec::with_capacity(n.min(1 << 12));
    for _ in 0..n {
        let addr = PeerAddr::read_from(&mut r).ok()?;
        let bucket = usize::try_from(r.varint().ok()?).ok()?;
        let fails = u32::try_from(r.varint().ok()?).ok()?;
        let verified = r.varint().ok()?.checked_sub(1);
        let inbound = match r.u8().ok()? {
            0 => false,
            1 => true,
            _ => return None,
        };
        if bucket >= BUCKETS {
            return None;
        }
        if Zone::of_addr(&addr) == zone {
            entries.push(StoredEntry {
                addr,
                bucket,
                fails,
                verified,
                inbound,
            });
        }
    }
    let n = usize::try_from(r.varint().ok()?).ok()?;
    if n > MAX_SANCTIONED {
        return None;
    }
    let mut sanctions = Vec::with_capacity(n.min(1 << 12));
    for _ in 0..n {
        let k = read_key(&mut r)?;
        let until = r.u64_le().ok()?;
        let s = match r.u8().ok()? {
            1 => Sanction::Ban,
            2 => Sanction::Discourage,
            _ => return None,
        };
        sanctions.push((k, until, s));
    }
    let n = usize::try_from(r.varint().ok()?).ok()?;
    if n > MAX_ANCHORS {
        return None;
    }
    let mut anchors = Vec::with_capacity(n);
    for _ in 0..n {
        let a = PeerAddr::read_from(&mut r).ok()?;
        if Zone::of_addr(&a) == zone {
            anchors.push(a);
        }
    }
    r.finish().ok()?;
    Some(ZoneFile {
        salt,
        entries,
        sanctions,
        anchors,
    })
}

/// Reads the state file of `zone` (`None`: missing, unreadable or malformed; a malformed file
/// is logged).
pub(crate) fn load(dir: &Path, zone: Zone) -> Option<ZoneFile> {
    let p = path(dir, zone);
    let meta = std::fs::metadata(&p).ok()?;
    if meta.len() > MAX_FILE {
        tracing::warn!("{}: too large, ignored", p.display());
        return None;
    }
    let b = std::fs::read(&p).ok()?;
    let f = decode(zone, &b);
    if f.is_none() {
        tracing::warn!("{}: malformed network state, starting afresh", p.display());
    }
    f
}

/// Writes the state file of `zone` atomically (temporary file, sync, rename). The file holds
/// peer addresses and bans: it is created readable by its owner only (`0600` on Unix), and a
/// missing directory `0700`, as kradod creates the network's directory (07 §7.15).
pub(crate) fn store(dir: &Path, zone: Zone, f: &ZoneFile) -> std::io::Result<()> {
    let mut db = std::fs::DirBuilder::new();
    db.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt as _;
        db.mode(0o700);
    }
    db.create(dir)?;
    let p = path(dir, zone);
    // A name of its own: a periodic write may still run when the one at shutdown starts.
    let tmp = p.with_extension(format!("dat.{:016x}.tmp", super::util::random_u64()));
    let r = (|| {
        let mut opts = std::fs::OpenOptions::new();
        opts.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt as _;
            opts.mode(0o600);
        }
        let mut file = opts.open(&tmp)?;
        file.write_all(&encode(zone, f))?;
        file.sync_all()?;
        std::fs::rename(&tmp, &p)
    })();
    if r.is_err() {
        let _ = std::fs::remove_file(&tmp);
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn sample() -> ZoneFile {
        let a = PeerAddr::Ipv4 {
            ip: Ipv4Addr::new(8, 8, 8, 8),
            port: 1,
        };
        ZoneFile {
            salt: 77,
            entries: vec![StoredEntry {
                addr: a.clone(),
                bucket: 5,
                fails: 2,
                verified: Some(1_700_000_000),
                inbound: false,
            }],
            sanctions: vec![
                (
                    super::super::ban::prefix_key(IpAddr::from([1, 2, 3, 4]), 32, 64),
                    1_800_000_000,
                    Sanction::Discourage,
                ),
                (BanKey::Host("9.9.9.9".into()), 1_800_000_001, Sanction::Ban),
                // Not kept.
                (BanKey::Conn(3), 1_800_000_002, Sanction::Ban),
            ],
            anchors: vec![a],
        }
    }

    #[test]
    fn state_round_trips_and_rejects_garbage() {
        let f = sample();
        let b = encode(Zone::Clearnet, &f);
        let back = decode(Zone::Clearnet, &b).expect("decodes");
        assert_eq!(back.entries, f.entries);
        assert_eq!(back.anchors, f.anchors);
        assert_eq!(back.sanctions.len(), 2);
        assert_eq!(back.salt, 77);
        // Another zone's file, truncations and trailing bytes are refused.
        assert!(decode(Zone::Tor, &b).is_none());
        for cut in 0..b.len() {
            assert!(decode(Zone::Clearnet, &b[..cut]).is_none(), "{cut}");
        }
        let mut long = b.clone();
        long.push(0);
        assert!(decode(Zone::Clearnet, &long).is_none());
    }

    #[test]
    fn state_files_are_written_atomically_per_zone() {
        let dir = tempfile::tempdir().expect("dir");
        let f = sample();
        store(dir.path(), Zone::Clearnet, &f).expect("store");
        assert!(load(dir.path(), Zone::Tor).is_none());
        assert_eq!(
            load(dir.path(), Zone::Clearnet).expect("load").entries,
            f.entries
        );
        std::fs::write(path(dir.path(), Zone::Clearnet), b"garbage").expect("write");
        assert!(load(dir.path(), Zone::Clearnet).is_none());
    }

    /// 07 §7.15: the state files hold peer addresses, so they are the owner's only (`0600`),
    /// whatever the umask, also when they replace a readable file; a directory the node
    /// creates for them is `0700`.
    #[cfg(unix)]
    #[test]
    fn state_files_are_owner_only() {
        use std::os::unix::fs::PermissionsExt as _;
        let mode = |p: &Path| std::fs::metadata(p).expect("meta").permissions().mode() & 0o777;
        let root = tempfile::tempdir().expect("dir");
        let dir = root.path().join("net").join("devnet");
        store(&dir, Zone::Clearnet, &sample()).expect("store");
        assert_eq!(mode(&dir), 0o700);
        assert_eq!(mode(&path(&dir, Zone::Clearnet)), 0o600);
        let p = path(&dir, Zone::Tor);
        std::fs::write(&p, b"old").expect("write");
        std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o644)).expect("chmod");
        store(&dir, Zone::Tor, &sample()).expect("store");
        assert_eq!(mode(&p), 0o600);
        let names: Vec<_> = std::fs::read_dir(&dir)
            .expect("dir")
            .map(|e| e.expect("entry").file_name())
            .collect();
        assert_eq!(names.len(), 2, "no temporary file left: {names:?}");
    }
}
