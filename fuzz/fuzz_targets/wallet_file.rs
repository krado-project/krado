//! Opening a wallet file whose bytes are the input (`Wallet::open` with the fixture password:
//! the `redb` file format, the plaintext header, Argon2id, decryption of the key record and
//! every record read afterwards): no panics on corrupted or truncated files. The corpus seed is
//! a real wallet file (`gen_seeds`), so most mutations keep a valid header and pay one
//! Argon2id derivation (64 MiB): this target is slow by design. `KD_FUZZ_DEBUG=1` prints the
//! result of every open (for triage).
#![no_main]

use std::path::PathBuf;
use std::sync::OnceLock;

use kd_fuzz::{OfflineNode, WALLET_PASSWORD};
use kd_wallet::Wallet;
use libfuzzer_sys::fuzz_target;

fn path() -> &'static PathBuf {
    static P: OnceLock<PathBuf> = OnceLock::new();
    P.get_or_init(|| {
        // `kd_wallet::db` opens and checks the file under `catch_unwind` (redb panics on some
        // corrupt files); a panic that escapes still aborts.
        kd_fuzz::allow_caught_panics();
        let base = PathBuf::from("/dev/shm");
        let base = if base.is_dir() {
            base
        } else {
            std::env::temp_dir()
        };
        let dir = base.join(format!("kd-fuzz-wallet-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("scratch dir");
        dir.join("wallet.redb")
    })
}

fuzz_target!(|data: &[u8]| {
    let p = path();
    let _ = std::fs::remove_file(p);
    if std::fs::write(p, data).is_err() {
        return;
    }
    let opened = Wallet::open(
        p,
        WALLET_PASSWORD,
        kd_fuzz::wallet_config(),
        Box::new(OfflineNode),
    );
    if std::env::var_os("KD_FUZZ_DEBUG").is_some() {
        eprintln!("Wallet::open: {:?}", opened.as_ref().map(|_| ()));
    }
    if let Ok(w) = opened {
        let _ = w.synced_height();
        let _ = w.balance();
        let _ = w.notes();
        let _ = w.flagged_notes();
        let _ = w.transfers();
        let _ = w.contacts();
        let _ = w.address(0);
        let _ = w.export_viewkey(true);
    }
});
