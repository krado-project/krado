//! The plaintext wallet-file header (`kd_wallet::crypt`): `decode_header` never panics and
//! bounds the KDF parameters before any work; `unlock` with a wrong password fails with
//! `WrongPassword` or `Corrupt`. Argon2id (64 MiB) runs for one in 16 decodable headers only,
//! to keep the target fast.
#![no_main]

use kd_wallet::WalletError;
use kd_wallet::crypt::{HEADER_LEN, decode_header, unlock};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(p) = decode_header(data) else {
        assert!(unlock(data, b"wrong").is_err());
        return;
    };
    assert_eq!(data.len(), HEADER_LEN);
    assert!(p.m_cost <= 1024 * 1024 && p.t_cost <= 64 && p.p_cost <= 64);
    let mix = data.iter().fold(0u8, |a, &b| a.wrapping_add(b));
    if mix & 0x0f == 0 {
        match unlock(data, b"not the fixture password") {
            Err(WalletError::WrongPassword | WalletError::Corrupt(_)) => {}
            Err(e) => panic!("unexpected unlock error: {e}"),
            Ok(_) => panic!("wrong password unlocked a header"),
        }
    }
});
