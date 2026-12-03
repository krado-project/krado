//! Canonical packing of an epoch into leaves — **packing v1** (spec 04 §4.5.3, D83) — and the
//! canonical leaf count `n(E)` (05 §5.10).
//!
//! The item stream of an epoch is grouped into units of four kinds: `B` (one boundary slot),
//! `C` (one `CL` slot: a further `Matured` item or a `CoinbaseOut` item before the last two of
//! its block), `T2` / `T8` (one 2→2 / 8→2 transaction). In chain order the units are `B`, then
//! for every block `h` of the epoch `C × max(0, m_h − 2)`, the transactions of `h` in block
//! order, `C × max(0, o_h − 2)`, `B`, where `m_h` is the number of commitments maturing in `h`
//! and `o_h = n_out(h)`. The greedy rule forms one leaf at a time: with `r` the number of `B`
//! units at the head and `v` the first unit after them, the template is `BL` if `r ≥ 3`, else
//! `L2` if `v` is a `T2`, else `L8` if `v` is a `T8`, else `BL` if `r ≥ 1`, else `CL`; its
//! slots are filled in order, a slot taking the next unit if that unit has the slot's kind and
//! staying inactive otherwise. `n(E)` is the number of leaves.
//!
//! [`Packer`] is the one implementation: a streaming state machine fed block by block (the
//! consensus state keeps one per epoch and finishes it at `last(E)`), with a look-ahead of at
//! most three units and run-length queued units, so it needs O(1) memory per epoch. With
//! recording enabled ([`Packer::recording`], [`pack`]) it also returns the leaves (template,
//! first unit, number of units), which aggregator software uses to coordinate (07 §7.8).
//! Pure integer code; it never panics.

use std::collections::VecDeque;

use kd_core::types::Shape;

/// Kind of a unit of the item stream (04 §4.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum UnitKind {
    /// One boundary slot (`Close(h)`, `Open(h + 1)` with up to two inline outputs and two
    /// inline maturing commitments).
    B,
    /// One `CL` slot: a further `Matured` or `CoinbaseOut` item.
    C,
    /// One 2→2 transaction.
    T2,
    /// One 8→2 transaction.
    T8,
}

impl UnitKind {
    /// The unit kind of a transaction shape.
    pub const fn of_shape(s: Shape) -> Self {
        match s {
            Shape::TwoToTwo => Self::T2,
            Shape::EightToTwo => Self::T8,
        }
    }

    /// Short name (`"B"`, `"C"`, `"T2"`, `"T8"`; vectors).
    pub const fn name(self) -> &'static str {
        match self {
            Self::B => "B",
            Self::C => "C",
            Self::T2 => "T2",
            Self::T8 => "T8",
        }
    }
}

/// Leaf templates (slot kinds of the leaf relations, 04 §4.5.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum Template {
    /// `L2 = (B, B, T2, B, T2, B)`.
    L2,
    /// `L8 = (B, B, T8, B, B)`.
    L8,
    /// `BL = (B × 32)`.
    Bl,
    /// `CL = (C × 64)`.
    Cl,
}

const L2_SLOTS: [UnitKind; 6] = [
    UnitKind::B,
    UnitKind::B,
    UnitKind::T2,
    UnitKind::B,
    UnitKind::T2,
    UnitKind::B,
];
const L8_SLOTS: [UnitKind; 5] = [
    UnitKind::B,
    UnitKind::B,
    UnitKind::T8,
    UnitKind::B,
    UnitKind::B,
];
const BL_SLOTS: [UnitKind; 32] = [UnitKind::B; 32];
const CL_SLOTS: [UnitKind; 64] = [UnitKind::C; 64];

impl Template {
    /// The slot kinds in order.
    pub fn slots(self) -> &'static [UnitKind] {
        match self {
            Self::L2 => &L2_SLOTS,
            Self::L8 => &L8_SLOTS,
            Self::Bl => &BL_SLOTS,
            Self::Cl => &CL_SLOTS,
        }
    }

    /// The relation byte of the template (`L2` 0, `L8` 1, `BL` 2, `CL` 3; the order of the leaf
    /// keys, 04 §4.5.5).
    pub const fn as_u8(self) -> u8 {
        match self {
            Self::L2 => 0,
            Self::L8 => 1,
            Self::Bl => 2,
            Self::Cl => 3,
        }
    }

    /// The template of a relation byte `0 … 3`.
    pub const fn from_u8(b: u8) -> Option<Self> {
        Some(match b {
            0 => Self::L2,
            1 => Self::L8,
            2 => Self::Bl,
            3 => Self::Cl,
            _ => return None,
        })
    }

    /// Name of the leaf relation (`"L2"`, `"L8"`, `"BL"`, `"CL"`).
    pub const fn name(self) -> &'static str {
        match self {
            Self::L2 => "L2",
            Self::L8 => "L8",
            Self::Bl => "BL",
            Self::Cl => "CL",
        }
    }
}

/// One leaf of the canonical packing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LeafDesc {
    /// The leaf's template.
    pub template: Template,
    /// Index of its first unit in the epoch's unit sequence.
    pub first_unit: u64,
    /// Number of units it holds (its active slots, `≥ 1`).
    pub n_units: u64,
}

/// What packing v1 needs of one block of the epoch (from permanent bodies only).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockUnits {
    /// `m_h`: commitments maturing in the block (`n_out` of block `h − COINBASE_MATURITY`, 0
    /// below maturity).
    pub n_matured: u64,
    /// Transaction shapes in block order.
    pub shapes: Vec<Shape>,
    /// `o_h`: the number of coinbase outputs of the block.
    pub n_out: u64,
}

/// Streaming packer of one epoch (see the module documentation).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Packer {
    /// Units not yet assigned to a leaf, run-length encoded (adjacent runs differ in kind).
    queue: VecDeque<(UnitKind, u64)>,
    /// Number of units in `queue`.
    queued: u64,
    /// The leaf being filled: its template and the next slot.
    cur: Option<(Template, usize)>,
    /// Leaves started so far.
    leaves: u64,
    /// Units assigned to leaves so far.
    consumed: u64,
    /// Recorded leaves (aggregator use); `None` in consensus.
    record: Option<Vec<LeafDesc>>,
}

impl Packer {
    fn start(record: Option<Vec<LeafDesc>>) -> Self {
        let mut p = Self {
            queue: VecDeque::new(),
            queued: 0,
            cur: None,
            leaves: 0,
            consumed: 0,
            record,
        };
        p.push(UnitKind::B, 1);
        p
    }

    /// The packer of a new epoch: the stream starts with the `B` unit of `Open(s(E))`.
    pub fn new() -> Self {
        Self::start(None)
    }

    /// Like [`Packer::new`], recording every leaf (returned by [`Packer::finish_leaves`]).
    pub fn recording() -> Self {
        Self::start(Some(Vec::new()))
    }

    /// A recording packer of a unit sequence supplied entirely through [`Packer::push`]
    /// (without the implicit first `B` of [`Packer::new`]; for callers that build the unit
    /// sequence themselves, e.g. with [`annotated_units`]).
    pub fn recording_empty() -> Self {
        Self {
            queue: VecDeque::new(),
            queued: 0,
            cur: None,
            leaves: 0,
            consumed: 0,
            record: Some(Vec::new()),
        }
    }

    /// Feeds the units of the next block of the epoch: `C × max(0, m − 2)`, its transactions,
    /// `C × max(0, o − 2)` and the boundary `B` after it.
    pub fn push_block(
        &mut self,
        n_matured: u64,
        shapes: impl IntoIterator<Item = Shape>,
        n_out: u64,
    ) {
        self.push(UnitKind::C, n_matured.saturating_sub(2));
        for s in shapes {
            self.push(UnitKind::of_shape(s), 1);
        }
        self.push(UnitKind::C, n_out.saturating_sub(2));
        self.push(UnitKind::B, 1);
    }

    /// Appends `count` units of one kind to the stream.
    pub fn push(&mut self, kind: UnitKind, count: u64) {
        if count == 0 {
            return;
        }
        match self.queue.back_mut() {
            Some((k, c)) if *k == kind => *c = c.saturating_add(count),
            _ => self.queue.push_back((kind, count)),
        }
        self.queued = self.queued.saturating_add(count);
        self.drain(false);
    }

    /// Leaves started so far (all leaves once the stream is finished).
    pub fn leaves(&self) -> u64 {
        self.leaves
    }

    /// Ends the stream and returns the leaf count `n(E)`.
    pub fn finish(mut self) -> u64 {
        self.drain(true);
        self.leaves
    }

    /// Ends the stream and returns the recorded leaves (empty unless created with
    /// [`Packer::recording`]).
    pub fn finish_leaves(mut self) -> Vec<LeafDesc> {
        self.drain(true);
        self.record.unwrap_or_default()
    }

    /// The template for the head of the queue (needs the first three units, or all of them
    /// at the end of the stream).
    fn choose(&self) -> Template {
        let mut head = [None; 3];
        let mut at = 0;
        for &(k, c) in &self.queue {
            let mut c = c;
            while c > 0 && at < 3 {
                head[at] = Some(k);
                at += 1;
                c -= 1;
            }
            if at == 3 {
                break;
            }
        }
        let r = head.iter().take_while(|k| **k == Some(UnitKind::B)).count();
        if r >= 3 {
            return Template::Bl;
        }
        match head[r] {
            Some(UnitKind::T2) => Template::L2,
            Some(UnitKind::T8) => Template::L8,
            _ if r >= 1 => Template::Bl,
            _ => Template::Cl,
        }
    }

    fn close_leaf(&mut self) {
        self.cur = None;
        if let Some(rec) = self.record.as_mut()
            && let Some(last) = rec.last_mut()
        {
            last.n_units = self.consumed - last.first_unit;
        }
    }

    /// Assigns queued units to leaves as far as the look-ahead allows (all of them when the
    /// stream is `finished`).
    fn drain(&mut self, finished: bool) {
        loop {
            let Some((template, slot)) = self.cur else {
                if self.queued == 0 || (!finished && self.queued < 3) {
                    return;
                }
                let template = self.choose();
                self.cur = Some((template, 0));
                self.leaves = self.leaves.saturating_add(1);
                if let Some(rec) = self.record.as_mut() {
                    rec.push(LeafDesc {
                        template,
                        first_unit: self.consumed,
                        n_units: 0,
                    });
                }
                continue;
            };
            let slots = template.slots();
            if slot >= slots.len() {
                self.close_leaf();
                continue;
            }
            let Some(front) = self.queue.front_mut() else {
                if finished {
                    // The remaining slots stay inactive.
                    self.close_leaf();
                    continue;
                }
                return;
            };
            let (kind, count) = *front;
            if slots[slot] != kind {
                self.cur = Some((template, slot + 1));
                continue;
            }
            // Consecutive slots of this kind take units of the run.
            let run = slots[slot..].iter().take_while(|s| **s == kind).count();
            let take = count.min(run as u64);
            front.1 -= take;
            if front.1 == 0 {
                self.queue.pop_front();
            }
            self.queued -= take;
            self.consumed = self.consumed.saturating_add(take);
            // take ≤ run ≤ 64.
            self.cur = Some((template, slot + usize::try_from(take).unwrap_or(run)));
        }
    }
}

impl Default for Packer {
    /// The packer of a new epoch ([`Packer::new`]).
    fn default() -> Self {
        Self::new()
    }
}

/// The unit sequence of an epoch's blocks (`s(E) … last(E)` in order), each unit with the index
/// of the block whose items it carries (a boundary unit: the block it closes; the first unit,
/// `Open(s(E))`: block 0).
pub fn annotated_units(blocks: &[BlockUnits]) -> Vec<(UnitKind, usize)> {
    let mut v = vec![(UnitKind::B, 0)];
    let rep = |v: &mut Vec<(UnitKind, usize)>, k, n: u64, j: usize| {
        v.extend(std::iter::repeat_n((k, j), usize::try_from(n).unwrap_or(0)));
    };
    for (j, b) in blocks.iter().enumerate() {
        rep(&mut v, UnitKind::C, b.n_matured.saturating_sub(2), j);
        v.extend(b.shapes.iter().map(|s| (UnitKind::of_shape(*s), j)));
        rep(&mut v, UnitKind::C, b.n_out.saturating_sub(2), j);
        v.push((UnitKind::B, j));
    }
    v
}

/// The unit sequence of an epoch's blocks (`s(E) … last(E)` in order; vectors and tests).
pub fn unit_stream(blocks: &[BlockUnits]) -> Vec<UnitKind> {
    annotated_units(blocks)
        .into_iter()
        .map(|(k, _)| k)
        .collect()
}

/// The leaves of the canonical packing of an epoch's blocks (`s(E) … last(E)` in order).
pub fn pack(blocks: &[BlockUnits]) -> Vec<LeafDesc> {
    let mut p = Packer::recording();
    for b in blocks {
        p.push_block(b.n_matured, b.shapes.iter().copied(), b.n_out);
    }
    p.finish_leaves()
}

/// The canonical leaf count `n(E)` of an epoch's blocks (`s(E) … last(E)` in order).
pub fn leaf_count(blocks: &[BlockUnits]) -> u64 {
    let mut p = Packer::new();
    for b in blocks {
        p.push_block(b.n_matured, b.shapes.iter().copied(), b.n_out);
    }
    p.finish()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Reference greedy packer over the materialised unit sequence (the rule as written).
    fn naive(units: &[UnitKind]) -> Vec<LeafDesc> {
        let mut out = Vec::new();
        let mut pos = 0usize;
        while pos < units.len() {
            let r = units[pos..]
                .iter()
                .take_while(|u| **u == UnitKind::B)
                .count();
            let v = units.get(pos + r).copied();
            let template = if r >= 3 {
                Template::Bl
            } else if v == Some(UnitKind::T2) {
                Template::L2
            } else if v == Some(UnitKind::T8) {
                Template::L8
            } else if r >= 1 {
                Template::Bl
            } else {
                Template::Cl
            };
            let start = pos;
            for s in template.slots() {
                if units.get(pos) == Some(s) {
                    pos += 1;
                }
            }
            assert!(pos > start, "every leaf receives a unit");
            out.push(LeafDesc {
                template,
                first_unit: start as u64,
                n_units: (pos - start) as u64,
            });
        }
        out
    }

    fn blk(n_matured: u64, txs: &str, n_out: u64) -> BlockUnits {
        BlockUnits {
            n_matured,
            shapes: txs
                .chars()
                .map(|c| {
                    if c == '8' {
                        Shape::EightToTwo
                    } else {
                        Shape::TwoToTwo
                    }
                })
                .collect(),
            n_out,
        }
    }

    #[test]
    fn empty_epoch() {
        // 720 empty blocks with one coinbase output each: 721 B units, 23 BL leaves.
        let blocks: Vec<_> = (0..720).map(|_| blk(1, "", 1)).collect();
        assert_eq!(unit_stream(&blocks).len(), 721);
        let leaves = pack(&blocks);
        assert_eq!(leaves.len(), 23);
        assert!(leaves.iter().all(|l| l.template == Template::Bl));
        assert_eq!(leaf_count(&blocks), 23);
        assert_eq!(leaves, naive(&unit_stream(&blocks)));
    }

    #[test]
    fn hand_example() {
        use UnitKind::*;
        let blocks = vec![blk(0, "22", 1), blk(5, "8", 4)];
        assert_eq!(
            unit_stream(&blocks),
            vec![B, T2, T2, B, C, C, C, T8, C, C, B]
        );
        let leaves = pack(&blocks);
        let t: Vec<_> = leaves.iter().map(|l| (l.template, l.n_units)).collect();
        // L2 takes B, T2, (B slot inactive), T2, B; CL takes C C C; L8 takes T8; CL; BL.
        assert_eq!(
            t,
            vec![
                (Template::L2, 4),
                (Template::Cl, 3),
                (Template::L8, 1),
                (Template::Cl, 2),
                (Template::Bl, 1)
            ]
        );
        assert_eq!(leaf_count(&blocks), 5);
    }

    #[test]
    fn streaming_matches_naive() {
        let mut x = 0x1234_5678_9abc_def0u64;
        let mut next = || {
            x ^= x << 13;
            x ^= x >> 7;
            x ^= x << 17;
            x
        };
        for round in 0..300u32 {
            let n_blocks = 1 + next() % 30;
            let blocks: Vec<_> = (0..n_blocks)
                .map(|_| {
                    let r = next();
                    let ntx = if round.is_multiple_of(3) {
                        r % 3
                    } else {
                        r % 9
                    };
                    let txs: String = (0..ntx)
                        .map(|j| if (r >> (8 + j)) & 3 == 0 { '8' } else { '2' })
                        .collect();
                    let big = (r >> 40).is_multiple_of(11);
                    let m = if big { (r >> 20) % 200 } else { (r >> 20) % 5 };
                    let o = if big { (r >> 30) % 300 } else { (r >> 30) % 5 };
                    blk(m, &txs, o)
                })
                .collect();
            let units = unit_stream(&blocks);
            let want = naive(&units);
            assert_eq!(pack(&blocks), want, "round {round}");
            assert_eq!(leaf_count(&blocks), want.len() as u64, "round {round}");
            // Leaves are consecutive, non-empty and cover the stream.
            let mut at = 0;
            for l in &want {
                assert_eq!(l.first_unit, at);
                assert!(l.n_units >= 1);
                at += l.n_units;
            }
            assert_eq!(at, units.len() as u64);
        }
    }

    #[test]
    fn deterministic_and_incremental() {
        let blocks = vec![blk(3, "2828", 7), blk(0, "", 0), blk(70, "22222", 2)];
        let mut p = Packer::new();
        let mut q = Packer::new();
        for b in &blocks {
            p.push_block(b.n_matured, b.shapes.iter().copied(), b.n_out);
            // Feeding the same units unit by unit gives the same state.
            q.push(UnitKind::C, b.n_matured.saturating_sub(2));
            for s in &b.shapes {
                q.push(UnitKind::of_shape(*s), 1);
            }
            for _ in 0..b.n_out.saturating_sub(2) {
                q.push(UnitKind::C, 1);
            }
            q.push(UnitKind::B, 1);
            assert_eq!(p, q);
        }
        assert_eq!(p.clone().finish(), leaf_count(&blocks));
        assert_eq!(p.finish(), q.finish());
    }
}
