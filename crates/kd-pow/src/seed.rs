//! RandomX seed schedule (spec 05 §5.5).

/// RandomX seed epoch length in blocks (05 §5.1; must be a power of two).
pub const RX_EPOCH: u64 = 2048;
/// RandomX seed lag in blocks (05 §5.1).
pub const RX_LAG: u64 = 64;

const _: () = assert!(RX_EPOCH.is_power_of_two());

/// Height of the block whose `block_id` is the RandomX seed for a block at
/// height `h`:
/// `0` if `h ≤ RX_EPOCH + RX_LAG`, else `(h − RX_LAG − 1) & !(RX_EPOCH − 1)`.
///
/// Total for every `u64`; the result is always `< h` for `h > 0`.
pub const fn seed_height(h: u64) -> u64 {
    if h <= RX_EPOCH + RX_LAG {
        0
    } else {
        // No underflow: h > RX_EPOCH + RX_LAG > RX_LAG + 1.
        (h - RX_LAG - 1) & !(RX_EPOCH - 1)
    }
}

/// The RandomX key of a seed block: the first 32 bytes of its 48-byte `block_id`
/// (05 §5.5, D344). Bytes beyond 32 are ignored; the key is a public dataset selector.
#[must_use]
pub fn rx_key(block_id: &[u8]) -> [u8; 32] {
    let mut k = [0u8; 32];
    let n = block_id.len().min(32);
    k[..n].copy_from_slice(&block_id[..n]);
    k
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn first_epochs() {
        assert_eq!(seed_height(0), 0);
        assert_eq!(seed_height(1), 0);
        assert_eq!(seed_height(RX_EPOCH), 0);
        assert_eq!(seed_height(RX_EPOCH + RX_LAG - 1), 0);
        assert_eq!(seed_height(RX_EPOCH + RX_LAG), 0); // 2112
        assert_eq!(seed_height(RX_EPOCH + RX_LAG + 1), RX_EPOCH); // 2113 -> 2048
        assert_eq!(seed_height(2 * RX_EPOCH + RX_LAG), RX_EPOCH); // 4160 -> 2048
        assert_eq!(seed_height(2 * RX_EPOCH + RX_LAG + 1), 2 * RX_EPOCH); // 4161 -> 4096
    }

    #[test]
    fn switch_points() {
        // The seed switches exactly at h = k·RX_EPOCH + RX_LAG + 1 (k ≥ 1).
        for k in 1..1000u64 {
            let switch = k * RX_EPOCH + RX_LAG + 1;
            assert_eq!(seed_height(switch), k * RX_EPOCH);
            assert_eq!(seed_height(switch - 1), (k - 1) * RX_EPOCH);
        }
    }

    #[test]
    fn properties() {
        let mut prev = 0;
        for h in 0..20_000u64 {
            let s = seed_height(h);
            assert_eq!(s % RX_EPOCH, 0);
            assert!(s >= prev, "monotone");
            if h > 0 {
                assert!(s < h);
            }
            if h > RX_EPOCH + RX_LAG {
                // The seed block is at least RX_LAG + 1 blocks old.
                assert!(h - s > RX_LAG);
                assert!(h - s <= RX_EPOCH + RX_LAG);
            }
            prev = s;
        }
    }

    #[test]
    fn extremes() {
        assert_eq!(
            seed_height(u64::MAX),
            (u64::MAX - RX_LAG - 1) & !(RX_EPOCH - 1)
        );
        assert_eq!(seed_height(u64::MAX) % RX_EPOCH, 0);
        assert!(seed_height(u64::MAX) < u64::MAX);
    }
}
