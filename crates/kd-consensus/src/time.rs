//! Block timestamp rules (spec 05 §5.6).

use crate::params::MTP_WINDOW;

/// Upper bound on any valid timestamp (keeps ASERT intermediates within signed 64-bit).
pub const MAX_TIMESTAMP: u64 = 1 << 40;

/// Timestamp rule violations.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum TimeError {
    /// Not strictly greater than the median time past.
    #[error("timestamp {got} not after median time past {mtp}")]
    TooOld {
        /// Block timestamp.
        got: u64,
        /// Median time past.
        mtp: u64,
    },
    /// Beyond the absolute bound.
    #[error("timestamp beyond 2^40")]
    OutOfRange,
    /// Too far in the future relative to the local clock (temporary).
    #[error("timestamp {got} more than FTL ahead of local time {now}")]
    Future {
        /// Block timestamp.
        got: u64,
        /// Local time.
        now: u64,
    },
}

/// Median time past: element `floor(n/2)` of the ascending-sorted last `min(h, 11)` timestamps.
/// `recent` holds the timestamps of the blocks before the new one, oldest first.
pub fn median_time_past(recent: &[u64]) -> Option<u64> {
    let start = recent.len().saturating_sub(MTP_WINDOW);
    let mut v = recent[start..].to_vec();
    if v.is_empty() {
        return None;
    }
    v.sort_unstable();
    Some(v[v.len() / 2])
}

/// Consensus part of the timestamp rules (independent of the local clock).
pub fn check_timestamp(timestamp: u64, recent: &[u64]) -> Result<(), TimeError> {
    if timestamp >= MAX_TIMESTAMP {
        return Err(TimeError::OutOfRange);
    }
    if let Some(mtp) = median_time_past(recent)
        && timestamp <= mtp
    {
        return Err(TimeError::TooOld {
            got: timestamp,
            mtp,
        });
    }
    Ok(())
}

/// Local-clock rule: reject (for now) blocks more than `ftl` seconds in the future.
pub fn check_future(timestamp: u64, now: u64, ftl: u64) -> Result<(), TimeError> {
    if timestamp > now.saturating_add(ftl) {
        return Err(TimeError::Future {
            got: timestamp,
            now,
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn even_count_uses_upper_middle() {
        assert_eq!(median_time_past(&[100, 103]), Some(103));
        assert_eq!(
            check_timestamp(101, &[100, 103]),
            Err(TimeError::TooOld { got: 101, mtp: 103 })
        );
        assert_eq!(check_timestamp(104, &[100, 103]), Ok(()));
    }

    #[test]
    fn window_is_last_eleven() {
        let recent: Vec<u64> = (0..20).collect();
        assert_eq!(median_time_past(&recent), Some(14)); // last 11 = 9..=19, median index 5 → 14
        assert_eq!(median_time_past(&[]), None);
        assert_eq!(median_time_past(&[1_800_000_000]), Some(1_800_000_000));
    }

    #[test]
    fn bounds() {
        assert_eq!(
            check_timestamp(MAX_TIMESTAMP, &[]),
            Err(TimeError::OutOfRange)
        );
        assert!(check_future(1_000, 100, 900).is_ok());
        assert!(check_future(1_001, 100, 900).is_err());
    }
}
