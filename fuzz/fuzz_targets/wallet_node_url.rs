//! Node URLs, `kdn1…` fingerprints and public-node entries (06 §6.11, 07 §7.10, §7.11): no
//! panics; a parsed fingerprint re-encodes to the lowercase input; a parsed `https://` URL with a
//! fragment carries exactly that fingerprint; an accepted public-node entry is an `https://` URL
//! with a fingerprint that parses again; stored node keys survive a round trip.
#![no_main]

use kd_wallet::discovery::endpoint_url;
use kd_wallet::http::{Endpoint, Scheme};
use kd_wallet::nodekeys::{Fingerprint, NodeKeys};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let Ok(s) = std::str::from_utf8(data) else {
        return;
    };
    if let Ok(fp) = s.parse::<Fingerprint>() {
        assert_eq!(fp.to_string(), s.to_ascii_lowercase());
    }
    if let Ok(e) = Endpoint::parse(s) {
        let frag = s.split_once('#').map(|(_, f)| f);
        match frag {
            Some(f) => {
                assert_eq!(e.scheme(), Scheme::Https);
                assert_eq!(
                    e.fingerprint().map(|x| x.to_string()),
                    Some(f.to_ascii_lowercase())
                );
            }
            None => assert!(e.fingerprint().is_none()),
        }
        let key = e.key();
        assert!(
            key.rsplit_once(':')
                .is_some_and(|(_, p)| p.parse::<u16>().is_ok())
        );
    }
    for allow_private in [false, true] {
        if let Some(url) = endpoint_url(s, allow_private) {
            let e = Endpoint::parse(&url).expect("an accepted entry is a valid URL");
            assert_eq!(e.scheme(), Scheme::Https);
            assert!(e.fingerprint().is_some());
            assert_eq!(
                endpoint_url(url.trim_start_matches("https://"), allow_private),
                Some(url)
            );
        }
    }
    if let Ok(v) = serde_json::from_str::<serde_json::Value>(s) {
        let k = NodeKeys::from_json(&v);
        assert_eq!(NodeKeys::from_json(&k.to_json()), k);
    }
});
