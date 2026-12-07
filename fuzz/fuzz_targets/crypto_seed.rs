//! Seed phrases (26 BIP-39 English words, checksum, version): no panics; a parsed phrase
//! re-encodes to its words; the master secret is derivable with any passphrase (the input
//! after the first newline).
#![no_main]

use kd_crypto::seed::Seed;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    let (phrase, passphrase) = s.split_once('\n').unwrap_or((s, ""));
    let Ok(seed) = Seed::from_phrase(phrase) else {
        return;
    };
    let words: Vec<&str> = phrase.split_whitespace().collect();
    assert_eq!(seed.to_words().as_slice(), words.as_slice());
    assert_eq!(
        Seed::from_phrase(&seed.to_phrase()).ok(),
        Some(seed.clone())
    );
    assert!(seed.master(passphrase).is_ok());
});
