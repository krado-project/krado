//! Share-chain math over a graph of shares: uncle credit, the PPLNS window, the retarget, uncle
//! eligibility and targets (spec 06 §6.12.3–6.12.5). Pure and integer-only; a walk that needs a
//! share the graph does not hold returns [`Missing`].

use std::collections::HashMap;

use ruint::aliases::U256;

use crate::params::ChainParams;
use crate::share::{Id, Pd};

/// What a walk needs to know about a share.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Node {
    /// Share id.
    pub id: Id,
    /// Parent id (`0^32` for the first share).
    pub parent: Id,
    /// Share height.
    pub side_height: u64,
    /// Difficulty.
    pub difficulty: u128,
    /// Cumulative difficulty.
    pub cum_difficulty: u128,
    /// Payout destination.
    pub pd: Pd,
    /// Uncle ids (ascending).
    pub uncles: Vec<Id>,
    /// Header timestamp.
    pub timestamp: u64,
    /// Main-chain height of the header.
    pub main_height: u64,
}

/// A set of shares by id.
pub trait Graph {
    /// The share `id` with full parent-walk context, if held.
    fn node(&self, id: &Id) -> Option<&Node>;

    /// Verified direct uncle facts (D235); these need not be a parent candidate.
    fn uncle(&self, id: &Id) -> Option<&Node> {
        self.node(id)
    }
}

impl Graph for HashMap<Id, Node> {
    fn node(&self, id: &Id) -> Option<&Node> {
        self.get(id)
    }
}

/// A walk needed a share that is not held.
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
#[error("share {} not held", hex::encode(.0))]
pub struct Missing(pub Id);

fn get<'a, G: Graph + ?Sized>(g: &'a G, id: &Id) -> Result<&'a Node, Missing> {
    g.node(id).ok_or(Missing(*id))
}

fn get_uncle<'a, G: Graph + ?Sized>(g: &'a G, id: &Id) -> Result<&'a Node, Missing> {
    g.uncle(id).ok_or(Missing(*id))
}

/// `c(U) = ⌊d · (100 − UNCLE_PENALTY) / 100⌋`, the credit of an uncle of difficulty `d`.
pub fn uncle_credit(d: u128, penalty: u64) -> u128 {
    let keep = U256::from(100u64.saturating_sub(penalty));
    let c = U256::from(d) * keep / U256::from(100u8);
    // c ≤ d.
    u128::try_from(c).unwrap_or(d)
}

/// The window limit `L = K · D_main` (saturating at 2^256 − 1).
pub fn window_limit(k: u64, d_main: U256) -> U256 {
    d_main.saturating_mul(U256::from(k))
}

/// The share target `⌊(2^256 − 1) / difficulty⌋` (difficulty 0 is treated as 1).
pub fn share_target(difficulty: u128) -> U256 {
    U256::MAX / U256::from(difficulty.max(1))
}

/// `window(S)` (06 §6.12.5): the `(pd, weight)` contributions in walk order. `s` need not be
/// in the graph (a template's own share); its ancestors and uncles must be.
pub fn window<G: Graph + ?Sized>(
    g: &G,
    s: &Node,
    limit: U256,
    params: &ChainParams,
) -> Result<Vec<(Pd, U256)>, Missing> {
    let mut out = Vec::new();
    let mut total = U256::ZERO;
    let mut n = 0u64;
    let mut x = s;
    loop {
        let mut w = U256::from(x.difficulty);
        for uid in &x.uncles {
            let u = get_uncle(g, uid)?;
            if s.side_height.saturating_sub(u.side_height) >= params.w_max {
                continue;
            }
            let c = uncle_credit(u.difficulty, params.uncle_penalty);
            let cu = U256::from(c);
            if total.saturating_add(cu) > limit {
                continue;
            }
            out.push((u.pd, cu));
            total = total.saturating_add(cu);
            w += U256::from(u.difficulty - c);
        }
        out.push((x.pd, w));
        total = total.saturating_add(w);
        n += 1;
        if total >= limit || n >= params.w_max || x.side_height == 0 {
            return Ok(out);
        }
        x = get(g, &x.parent)?;
    }
}

/// The ids of the shares (not uncles) `window(S)` walks, `S` first (for checks that the whole
/// window is held, and for payout estimates).
pub fn window_span<G: Graph + ?Sized>(
    g: &G,
    s: &Node,
    limit: U256,
    params: &ChainParams,
) -> Result<u64, Missing> {
    // Same stopping rule as `window`; counts the shares walked.
    let mut total = U256::ZERO;
    let mut n = 0u64;
    let mut x = s;
    loop {
        let mut w = U256::from(x.difficulty);
        for uid in &x.uncles {
            let u = get_uncle(g, uid)?;
            if s.side_height.saturating_sub(u.side_height) >= params.w_max {
                continue;
            }
            let c = U256::from(uncle_credit(u.difficulty, params.uncle_penalty));
            if total.saturating_add(c) > limit {
                continue;
            }
            total = total.saturating_add(c);
            w += U256::from(u.difficulty) - c;
        }
        total = total.saturating_add(w);
        n += 1;
        if total >= limit || n >= params.w_max || x.side_height == 0 {
            return Ok(n);
        }
        x = get(g, &x.parent)?;
    }
}

/// `retarget(P)` (06 §6.12.4): the difficulty of a child of `p` (`None`: the first share).
pub fn retarget<G: Graph + ?Sized>(
    g: &G,
    p: Option<&Node>,
    params: &ChainParams,
) -> Result<u128, Missing> {
    let Some(p) = p else {
        return Ok(params.min_share_difficulty);
    };
    if p.side_height.saturating_add(1) < 10 {
        return Ok(params.min_share_difficulty);
    }
    let count = params.w_max.min(p.side_height.saturating_add(1));
    let mut pts: Vec<(u64, u128)> = Vec::new();
    let mut x = p;
    for i in 0..count {
        pts.push((x.timestamp, x.cum_difficulty));
        for uid in &x.uncles {
            let u = get_uncle(g, uid)?;
            if p.side_height.saturating_sub(u.side_height) < params.w_max {
                pts.push((u.timestamp, u.cum_difficulty));
            }
        }
        if i + 1 < count {
            x = get(g, &x.parent)?;
        }
    }
    Ok(retarget_points(&pts, params))
}

/// The retarget of a set of `(timestamp, cum_difficulty)` points (06 §6.12.4).
pub fn retarget_points(pts: &[(u64, u128)], params: &ChainParams) -> u128 {
    let n = pts.len();
    if n == 0 {
        return params.min_share_difficulty;
    }
    let mut ts: Vec<u64> = pts.iter().map(|p| p.0).collect();
    ts.sort_unstable();
    // P2Pool's trimming (`SideChain::get_difficulty`, D184): `cut = ⌈n/10⌉`, the timestamps at
    // sorted indices `cut − 1` and `n − cut` (in bounds and ordered for every `n ≥ 1`).
    let cut = n.div_ceil(10);
    let (i1, i2) = (cut - 1, n - cut);
    let t1 = ts[i1];
    let t2 = ts[i2];
    let mut lo = u128::MAX;
    let mut hi = 0u128;
    for &(t, cd) in pts {
        if t1 <= t && t <= t2 {
            lo = lo.min(cd);
            hi = hi.max(cd);
        }
    }
    // P2Pool's floor (D184, owner decision 2026-11-16): Δt is at least the index distance
    // `index2 − index1` (1 if not positive), as every share should be at least a second later.
    let delta_index = if i2 > i1 {
        u64::try_from(i2 - i1).unwrap_or(u64::MAX)
    } else {
        1
    };
    let dt = (t2 - t1).max(delta_index);
    let dcd = U256::from(hi.saturating_sub(lo));
    let d = dcd * U256::from(params.t_s) / U256::from(dt);
    let d = u128::try_from(d).unwrap_or(u128::MAX);
    d.max(params.min_share_difficulty)
}

/// Why an uncle is not eligible (rule 2 of 06 §6.12.3).
#[derive(Clone, Copy, Debug, PartialEq, Eq, thiserror::Error)]
pub enum UncleError {
    /// More uncles than `MAX_UNCLES`.
    #[error("too many uncles")]
    TooMany,
    /// Not strictly ascending.
    #[error("uncles not strictly ascending")]
    Order,
    /// Height outside `[h − UNCLE_DEPTH, h − 1]`.
    #[error("uncle height out of range")]
    Height,
    /// The uncle is an ancestor.
    #[error("uncle is an ancestor")]
    Ancestor,
    /// Already an uncle of a near ancestor.
    #[error("uncle already included")]
    Included,
    /// The uncle's parent is not an ancestor.
    #[error("uncle's parent is not an ancestor")]
    Parent,
    /// A share the check needs is not held.
    #[error("{0}")]
    Missing(#[from] Missing),
}

/// The ancestors of a share with parent `parent` at heights `h − 1, h − 2, …` down to
/// `h − depth` (fewer near the first share), nearest first.
fn near_ancestors<'a, G: Graph + ?Sized>(
    g: &'a G,
    parent: Option<&'a Node>,
    depth: u64,
) -> Result<Vec<&'a Node>, Missing> {
    let mut out = Vec::new();
    let mut cur = parent;
    while let Some(x) = cur {
        out.push(x);
        if out.len() as u64 >= depth.saturating_add(1) || x.side_height == 0 {
            break;
        }
        cur = Some(get(g, &x.parent)?);
    }
    Ok(out)
}

fn check_uncle_sequence(uncles: &[Id], params: &ChainParams) -> Result<(), UncleError> {
    if uncles.len() as u64 > params.max_uncles {
        return Err(UncleError::TooMany);
    }
    if uncles.windows(2).any(|w| w[0] >= w[1]) {
        return Err(UncleError::Order);
    }
    Ok(())
}

fn check_uncle_height(uncle: u64, height: u64, depth: u64) -> Result<(), UncleError> {
    if uncle == 0 || uncle >= height || height - uncle > depth {
        return Err(UncleError::Height);
    }
    Ok(())
}

/// The parts of the uncle rule available even without a sync base's parent chain.
pub(super) fn check_base_uncles(
    g: &impl Graph,
    base: &Node,
    params: &ChainParams,
) -> Result<(), UncleError> {
    check_uncle_sequence(&base.uncles, params)?;
    for id in &base.uncles {
        if *id == base.parent {
            return Err(UncleError::Ancestor);
        }
        if *id == base.id || base.side_height <= 1 {
            return Err(UncleError::Height);
        }
        if let Some(uncle) = g.uncle(id) {
            check_uncle_height(uncle.side_height, base.side_height, params.uncle_depth)?;
        }
    }
    Ok(())
}

/// Rule 2 for the uncles of a share at `side_height` with parent `parent` (06 §6.12.3).
pub fn check_uncles<G: Graph + ?Sized>(
    g: &G,
    parent: Option<&Node>,
    side_height: u64,
    uncles: &[Id],
    params: &ChainParams,
) -> Result<(), UncleError> {
    check_uncle_sequence(uncles, params)?;
    if uncles.is_empty() {
        return Ok(());
    }
    // Ancestors at heights h − 1 … h − depth − 1 (the uncles' parents can be one deeper).
    let anc = near_ancestors(g, parent, params.uncle_depth)?;
    for uid in uncles {
        let u = get_uncle(g, uid)?;
        check_uncle_height(u.side_height, side_height, params.uncle_depth)?;
        // Index of the ancestor at height x: h − 1 − x.
        let at = |x: u64| anc.get(usize::try_from(side_height - 1 - x).ok()?).copied();
        let same = at(u.side_height).ok_or(UncleError::Height)?;
        if same.id == u.id {
            return Err(UncleError::Ancestor);
        }
        let up = at(u.side_height - 1).ok_or(UncleError::Height)?;
        if up.id != u.parent {
            return Err(UncleError::Parent);
        }
        let depth = usize::try_from(params.uncle_depth).unwrap_or(usize::MAX);
        if anc.iter().take(depth).any(|a| a.uncles.contains(uid)) {
            return Err(UncleError::Included);
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn params() -> ChainParams {
        ChainParams {
            w_max: 100,
            min_share_difficulty: 10,
            ..ChainParams::main()
        }
    }

    fn id(h: u64, branch: u8) -> Id {
        let mut i = [branch; 32];
        i[..8].copy_from_slice(&h.to_le_bytes());
        i
    }

    /// A straight chain of `n` shares with difficulty `d`, 30 s apart, pd = height % 3.
    fn chain(n: u64, d: u128) -> HashMap<Id, Node> {
        let mut g = HashMap::new();
        let mut cum = 0u128;
        for h in 0..n {
            cum += d;
            g.insert(
                id(h, 0),
                Node {
                    id: id(h, 0),
                    parent: if h == 0 { [0; 32] } else { id(h - 1, 0) },
                    side_height: h,
                    difficulty: d,
                    cum_difficulty: cum,
                    pd: [u8::try_from(h % 3).unwrap_or(0) + 1; 32],
                    uncles: vec![],
                    timestamp: 1_000 + 30 * h,
                    main_height: h / 4,
                },
            );
        }
        g
    }

    #[test]
    fn sync_base_checks_held_uncle_facts_without_inventing_ancestry() {
        let graph = chain(3, 100);
        let params = params();
        let mut base = graph[&id(2, 0)].clone();
        base.parent = id(1, 8);
        base.uncles = vec![id(1, 0)];
        assert_eq!(check_base_uncles(&graph, &base, &params), Ok(()));
        base.uncles.push(id(1, 0));
        assert_eq!(
            check_base_uncles(&graph, &base, &params),
            Err(UncleError::Order)
        );
        base.uncles = vec![base.parent];
        assert_eq!(
            check_base_uncles(&graph, &base, &params),
            Err(UncleError::Ancestor)
        );
        base.uncles = vec![id(0, 0)];
        assert_eq!(
            check_base_uncles(&graph, &base, &params),
            Err(UncleError::Height)
        );
    }

    #[test]
    fn uncle_credit_rounds_down() {
        assert_eq!(uncle_credit(100, 10), 90);
        assert_eq!(uncle_credit(19, 10), 17);
        assert_eq!(
            uncle_credit(u128::MAX, 10),
            u128::MAX / 100 * 90 + (u128::MAX % 100) * 90 / 100
        );
        assert_eq!(uncle_credit(5, 100), 0);
    }

    #[test]
    fn window_stops_at_the_limit_or_count() {
        let g = chain(50, 100);
        let p = params();
        let tip = &g[&id(49, 0)];
        // Limit 1000: ten shares of 100.
        let w = window(&g, tip, U256::from(1000u64), &p).expect("window");
        assert_eq!(w.len(), 10);
        // Limit 1001: the crossing share is included.
        let w = window(&g, tip, U256::from(1001u64), &p).expect("window");
        assert_eq!(w.len(), 11);
        // Huge limit: the whole chain (50 < W_MAX).
        let w = window(&g, tip, U256::MAX, &p).expect("window");
        assert_eq!(w.len(), 50);
        let p2 = ChainParams { w_max: 7, ..p };
        let w = window(&g, tip, U256::MAX, &p2).expect("window");
        assert_eq!(w.len(), 7);
        assert_eq!(window_span(&g, tip, U256::MAX, &p2), Ok(7));
    }

    #[test]
    fn window_with_uncles() {
        let mut g = chain(10, 100);
        let p = params();
        // Uncle at height 7 (sibling of id(7)), included by a share at height 9.
        let u = Node {
            id: id(7, 9),
            parent: id(6, 0),
            side_height: 7,
            difficulty: 100,
            cum_difficulty: 0,
            pd: [9; 32],
            uncles: vec![],
            timestamp: 0,
            main_height: 0,
        };
        g.insert(u.id, u.clone());
        let s = Node {
            id: id(10, 0),
            parent: id(9, 0),
            side_height: 10,
            difficulty: 100,
            cum_difficulty: 0,
            pd: [8; 32],
            uncles: vec![u.id],
            timestamp: 0,
            main_height: 0,
        };
        check_uncles(&g, g.get(&id(9, 0)), 10, &s.uncles, &p).expect("eligible");
        let w = window(&g, &s, U256::MAX, &p).expect("window");
        assert_eq!(w[0], ([9; 32], U256::from(90u8)));
        assert_eq!(w[1], ([8; 32], U256::from(110u8)));
        // A limit the uncle would cross: skipped together with its penalty.
        let w = window(&g, &s, U256::from(50u8), &p).expect("window");
        assert_eq!(w, vec![([8; 32], U256::from(100u8))]);
        // Not eligible: too deep, an ancestor, wrong parent, already included.
        assert_eq!(
            check_uncles(&g, g.get(&id(9, 0)), 10, &[id(6, 0)], &p),
            Err(UncleError::Height)
        );
        assert_eq!(
            check_uncles(&g, g.get(&id(9, 0)), 10, &[id(8, 0)], &p),
            Err(UncleError::Ancestor)
        );
        let mut bad = u.clone();
        bad.id = id(7, 8);
        bad.parent = id(5, 0);
        g.insert(bad.id, bad.clone());
        assert_eq!(
            check_uncles(&g, g.get(&id(9, 0)), 10, &[bad.id], &p),
            Err(UncleError::Parent)
        );
        if let Some(n) = g.get_mut(&id(9, 0)) {
            n.uncles = vec![u.id];
        }
        assert_eq!(
            check_uncles(&g, g.get(&id(9, 0)), 10, &[u.id], &p),
            Err(UncleError::Included)
        );
        assert_eq!(
            check_uncles(&g, g.get(&id(9, 0)), 10, &[[0xee; 32]], &p),
            Err(UncleError::Missing(Missing([0xee; 32])))
        );
    }

    #[test]
    fn retarget_tracks_the_rate() {
        let p = params();
        // Fewer than 10 shares: minimum.
        let g = chain(5, 1000);
        assert_eq!(retarget(&g, g.get(&id(4, 0)), &p), Ok(10));
        assert_eq!(retarget(&g, None, &p), Ok(10));
        // 30 s apart at difficulty 1000: stays 1000.
        let g = chain(60, 1000);
        assert_eq!(retarget(&g, g.get(&id(59, 0)), &p), Ok(1000));
        // Same chain, half the target time: double.
        let p2 = ChainParams {
            t_s: 60,
            ..p.clone()
        };
        assert_eq!(retarget(&g, g.get(&id(59, 0)), &p2), Ok(2000));
        // Equal timestamps: Δt floored by P2Pool's index distance `index2 − index1` = 18 − 1
        // (D184, owner decision 2026-11-16; the former floor `|kept| − 1` gave 19).
        let pts: Vec<(u64, u128)> = (0..20).map(|i| (5, 100 * i)).collect();
        assert_eq!(retarget_points(&pts, &p), 1900 * 30 / 17);
        // One point: no index distance, Δt = 1.
        assert_eq!(retarget_points(&[(5, 7)], &p), p.min_share_difficulty);
    }

    /// P2Pool's trimming (D184): `cut = ⌈n/10⌉` and the timestamps at sorted indices `cut − 1`
    /// and `n − cut`, so 10 points keep both extremes (the former `⌊n/10⌋` form dropped one
    /// on each side and gave 100 here).
    #[test]
    fn retarget_trims_as_p2pool() {
        let p = params();
        let mut pts: Vec<(u64, u128)> = (0..10u64).map(|i| (30 * i, 100 * u128::from(i))).collect();
        pts[9].0 += 300;
        // Kept: all 10; Δt = 570, Δcd = 900.
        assert_eq!(retarget_points(&pts, &p), 900 * 30 / 570);
        // 20 points: cut 2, the timestamps at indices 1 and 18 (one dropped on each side).
        let mut pts: Vec<(u64, u128)> = (0..20u64).map(|i| (30 * i, 100 * u128::from(i))).collect();
        pts[0].0 = 0;
        pts[19].0 += 3000;
        assert_eq!(retarget_points(&pts, &p), 1700 * 30 / (30 * 17));
        // Every count is in bounds (no panic on any non-empty set).
        for n in 1..64u64 {
            let pts: Vec<(u64, u128)> = (0..n).map(|i| (i, u128::from(i))).collect();
            assert!(retarget_points(&pts, &p) >= p.min_share_difficulty);
        }
    }

    #[test]
    fn missing_parent_is_reported() {
        let mut g = chain(20, 100);
        g.remove(&id(10, 0));
        let tip = g[&id(19, 0)].clone();
        assert_eq!(
            window(&g, &tip, U256::MAX, &params()),
            Err(Missing(id(10, 0)))
        );
        assert_eq!(retarget(&g, Some(&tip), &params()), Err(Missing(id(10, 0))));
    }

    #[test]
    fn share_targets() {
        assert_eq!(share_target(1), U256::MAX);
        assert_eq!(share_target(2), U256::MAX / U256::from(2u8));
        assert_eq!(window_limit(2, U256::MAX), U256::MAX);
    }
}
