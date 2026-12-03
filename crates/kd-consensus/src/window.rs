//! Sliding windows of block values with an incrementally maintained sorted copy, so that the
//! padded medians of spec 05 §5.8 cost O(log n) instead of a sort per block.

use std::collections::VecDeque;

/// A FIFO window of at most `cap` values plus their sorted multiset.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SortedWindow {
    cap: usize,
    order: VecDeque<u64>,
    sorted: Vec<u64>,
}

impl SortedWindow {
    /// Empty window of capacity `cap` (≥ 1).
    pub fn new(cap: usize) -> Self {
        Self {
            cap: cap.max(1),
            order: VecDeque::new(),
            sorted: Vec::new(),
        }
    }

    /// The window after pushing `values` in order into an empty window of capacity `cap`, built
    /// with one sort (O(n log n)) instead of `n` sorted insertions.
    pub fn from_values(cap: usize, values: impl IntoIterator<Item = u64>) -> Self {
        let cap = cap.max(1);
        let mut order: VecDeque<u64> = values.into_iter().collect();
        while order.len() > cap {
            order.pop_front();
        }
        let mut sorted: Vec<u64> = order.iter().copied().collect();
        sorted.sort_unstable();
        Self { cap, order, sorted }
    }

    /// Number of real values.
    pub fn len(&self) -> usize {
        self.order.len()
    }

    /// True if no values.
    pub fn is_empty(&self) -> bool {
        self.order.is_empty()
    }

    /// Values, oldest first.
    pub fn values(&self) -> impl Iterator<Item = u64> + '_ {
        self.order.iter().copied()
    }

    fn insert_sorted(&mut self, v: u64) {
        let i = self.sorted.partition_point(|x| *x < v);
        self.sorted.insert(i, v);
    }

    fn remove_sorted(&mut self, v: u64) {
        let i = self.sorted.partition_point(|x| *x < v);
        if self.sorted.get(i) == Some(&v) {
            self.sorted.remove(i);
        }
    }

    /// Append a value; returns the value evicted from the front, if the window was full.
    pub fn push(&mut self, v: u64) -> Option<u64> {
        self.order.push_back(v);
        self.insert_sorted(v);
        if self.order.len() > self.cap {
            let old = self.order.pop_front()?;
            self.remove_sorted(old);
            return Some(old);
        }
        None
    }

    /// Exact inverse of `push(v)` that returned `evicted`.
    pub fn unpush(&mut self, evicted: Option<u64>) {
        if let Some(v) = self.order.pop_back() {
            self.remove_sorted(v);
        }
        if let Some(e) = evicted {
            self.order.push_front(e);
            self.insert_sorted(e);
        }
    }

    fn kth_padded(&self, k: usize, fill: u64, pad: usize) -> u64 {
        let below = self.sorted.partition_point(|x| *x < fill);
        if k < below {
            self.sorted[k]
        } else if k < below + pad {
            fill
        } else {
            self.sorted[k - pad]
        }
    }

    /// Median (spec 05 §5.8) of the window where missing positions are filled with `fill`.
    pub fn median_padded(&self, fill: u64) -> u64 {
        let pad = self.cap.saturating_sub(self.sorted.len());
        let n = self.sorted.len() + pad;
        if n % 2 == 1 {
            self.kth_padded(n / 2, fill, pad)
        } else {
            let a = u128::from(self.kth_padded(n / 2 - 1, fill, pad));
            let b = u128::from(self.kth_padded(n / 2, fill, pad));
            u64::try_from((a + b) / 2).unwrap_or(u64::MAX)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::weight::padded_window_median;
    use proptest::prelude::*;

    proptest! {
        #[test]
        fn matches_reference_median(cap in 1usize..40, vals in proptest::collection::vec(0u64..50, 0..120), fill in 0u64..50) {
            let mut w = SortedWindow::new(cap);
            let mut all = Vec::new();
            for v in vals {
                w.push(v);
                all.push(v);
                prop_assert_eq!(w.median_padded(fill), padded_window_median(&all, cap, fill));
            }
        }

        #[test]
        fn from_values_equals_pushes(cap in 1usize..40, vals in proptest::collection::vec(0u64..50, 0..120)) {
            let mut w = SortedWindow::new(cap);
            for &v in &vals {
                w.push(v);
            }
            prop_assert_eq!(SortedWindow::from_values(cap, vals), w);
        }

        #[test]
        fn unpush_is_inverse(cap in 1usize..10, vals in proptest::collection::vec(any::<u64>(), 1..30), extra in any::<u64>()) {
            let mut w = SortedWindow::new(cap);
            for v in vals {
                w.push(v);
            }
            let before = w.clone();
            let ev = w.push(extra);
            w.unpush(ev);
            prop_assert_eq!(w, before);
        }
    }
}
