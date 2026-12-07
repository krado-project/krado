//! The snapshot-sync validators of `kd_p2p::snapshot` (06 §6.7, §6.9) on decoded
//! `SnapshotManifest` / `SnapshotChunk` messages: the state part against the `state_root` it
//! implies (σ, frontier, coinbase queue, chunk count), the chunk-root accumulator, chunk length
//! and root checks and the sorted-leaves check. No panics; a chunk verifies against its own root
//! exactly when its length matches.
#![no_main]

use kd_p2p::Message;
use kd_p2p::snapshot::{
    check_sorted_leaves, chunk_root, expected_chunk_len, nf_root_from_chunk_roots,
};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    match Message::decode(data) {
        Ok(Message::SnapshotManifest(m)) => {
            let _ = nf_root_from_chunk_roots(&m.chunk_roots);
            if let Some(s) = &m.state {
                for b in [63u64, 64, 1000, u64::MAX] {
                    let root = s.sigma.state_root(b);
                    let _ = s.verify(b, &root, m.n_chunks);
                }
                let _ = s.sigma.elements();
            }
        }
        Ok(Message::SnapshotChunk(c)) => {
            let _ = check_sorted_leaves(&c.leaves);
            let own = chunk_root(&c.leaves);
            for nf_count in [0u64, 1, 1 << 16, (1 << 16) + 1, 1 << 40, u64::MAX] {
                if let Ok(root) = &own {
                    let ok = c.verify(nf_count, root).is_ok();
                    assert_eq!(
                        ok,
                        expected_chunk_len(nf_count, c.index) == Some(c.leaves.len())
                    );
                }
                let _ = c.verify(nf_count, &[0; 52]);
            }
        }
        _ => {}
    }
});
