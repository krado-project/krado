//! What a send confirmation shows (07 §7.14): one [`Breakdown`] per transaction — the payments,
//! the change, the fee tier and the implied fee — computed before the transaction exists by
//! [`Breakdown::of`] over the outputs the wallet will build (`kd_wallet::build`), and the
//! [`Summary`] of a built transaction ([`summarize`]: the same tally with `txid`), so the two
//! cannot disagree.

use kd_consensus::params::Params;
use kd_consensus::weight::{implied_fee, nominal_weight};
use kd_core::ids::Id;
use kd_core::types::{Shape, Tx, WideDigest};

/// What an output pays, as the wallet plans it (07 §7.14).
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Pays {
    /// A recipient address with this payment destination.
    Recipient(WideDigest),
    /// The account's own change (its `pd_int`) on self-channel counter `n` (D173).
    Change {
        /// The self-channel counter of the output.
        n: u32,
    },
}

/// What a built transaction pays (07 §7.14): the send confirmation with `txid`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Summary {
    /// `txid`.
    pub txid: Id,
    /// `(output index, pd, value)` of every payment to a recipient.
    pub payments: Vec<(usize, WideDigest, u64)>,
    /// Total change to the account.
    pub change: u64,
    /// Fee tier.
    pub tier: u8,
    /// Implied fee `FEE_TIERS[tier] · F_min · nominal_weight(kind)` with the `F_min` of the
    /// request.
    pub fee: u64,
}

impl Summary {
    /// The summary without `txid` and output order: what a send confirmation shows before the
    /// transaction is built.
    pub fn breakdown(&self) -> Breakdown {
        Breakdown {
            payments: self.payments.iter().map(|&(_, pd, v)| (pd, v)).collect(),
            change: self.change,
            tier: self.tier,
            fee: self.fee,
        }
    }
}

/// One transaction as a send confirmation shows it: the [`Summary`] without the
/// transaction id and the output order, which exist only once it is built.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Breakdown {
    /// `(pd, value)` of every payment to a recipient.
    pub payments: Vec<(WideDigest, u64)>,
    /// Total change to the account (for a consolidation: the merged value).
    pub change: u64,
    /// Fee tier.
    pub tier: u8,
    /// Implied fee.
    pub fee: u64,
}

impl Breakdown {
    /// The breakdown of a transaction whose outputs pay `outputs` (`(what it pays, value)`,
    /// in any order), at fee tier `tier` with implied fee `fee`: the same tally as
    /// [`summarize`]. `None` if the change overflows.
    pub fn of(outputs: &[(Pays, u64)], tier: u8, fee: u64) -> Option<Self> {
        let (payments, change) = tally(outputs.iter().map(|(p, v)| (p, *v)))?;
        Some(
            Summary {
                txid: [0; 48],
                payments,
                change,
                tier,
                fee,
            }
            .breakdown(),
        )
    }

    /// Total paid to recipients.
    pub fn amount(&self) -> u128 {
        self.payments.iter().map(|&(_, v)| u128::from(v)).sum()
    }
}

/// Payments `(output index, pd, value)` and total change.
type Tally = (Vec<(usize, WideDigest, u64)>, u64);

/// The payments `(output index, pd, value)` and the total change of outputs given in output
/// order with what each pays. `None` if the change overflows.
fn tally<'a>(outputs: impl IntoIterator<Item = (&'a Pays, u64)>) -> Option<Tally> {
    let mut payments = Vec::new();
    let mut change = 0u64;
    for (j, (pays, value)) in outputs.into_iter().enumerate() {
        match pays {
            Pays::Recipient(pd) => payments.push((j, *pd, value)),
            Pays::Change { .. } => change = change.checked_add(value)?,
        }
    }
    Some((payments, change))
}

/// The implied fee of a transaction of `tx_bytes` serialized bytes and shape `shape` at fee
/// tier `tier` (05 §5.8): `FEE_TIERS[tier] · f_min · nominal_weight`. `None` on an invalid tier
/// or if it exceeds `u64`.
pub fn implied_tx_fee(
    params: &Params,
    tier: u8,
    f_min: u128,
    tx_bytes: u64,
    shape: Shape,
) -> Option<u64> {
    let wmax = *params
        .witness_max
        .get(usize::from(shape == Shape::EightToTwo))?;
    let nominal = nominal_weight(params, tx_bytes, wmax);
    u64::try_from(implied_fee(params, usize::from(tier), f_min, nominal)?).ok()
}

/// The summary of a built transaction (07 §7.14): `txid` recomputed from the serialized
/// transaction `tx`, the payments and the change from what each output pays (`outputs` in
/// output order), the fee tier and the implied fee at `f_min`.
pub fn summarize(
    tx: &[u8],
    f_min: u64,
    outputs: &[(Pays, u64)],
    params: &Params,
) -> Result<Summary, String> {
    let decoded = Tx::decode(tx).map_err(|e| e.to_string())?;
    let (payments, change) =
        tally(outputs.iter().map(|(p, v)| (p, *v))).ok_or("change overflows")?;
    let fee = implied_tx_fee(
        params,
        decoded.fee_tier,
        u128::from(f_min),
        tx.len() as u64,
        decoded.shape,
    )
    .ok_or("invalid fee tier or fee overflow")?;
    Ok(Summary {
        txid: kd_core::ids::txid(&decoded),
        payments,
        change,
        tier: decoded.fee_tier,
        fee,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn pd(b: u8) -> WideDigest {
        [b; std::mem::size_of::<WideDigest>()]
    }

    #[test]
    fn implied_tx_fee_is_tier_times_f_min_times_nominal_weight() {
        let p = Params::devnet();
        for (shape, w) in [(Shape::TwoToTwo, 0), (Shape::EightToTwo, 1)] {
            let fee = implied_tx_fee(&p, 1, 7, 1_331, shape).expect("fee");
            let nominal = nominal_weight(&p, 1_331, p.witness_max[w]);
            assert_eq!(
                u128::from(fee),
                u128::from(p.fee_tiers[1]) * 7 * u128::from(nominal)
            );
        }
        assert_eq!(implied_tx_fee(&p, 4, 7, 1_331, Shape::TwoToTwo), None);
        assert_eq!(
            implied_tx_fee(&p, 1, u128::MAX, 1_331, Shape::TwoToTwo),
            None
        );
    }

    #[test]
    fn breakdown_of_outputs_in_either_order_is_the_same() {
        let a = [
            (Pays::Change { n: 0 }, 234),
            (Pays::Recipient(pd(5)), 1_000),
        ];
        let b = [
            (Pays::Recipient(pd(5)), 1_000),
            (Pays::Change { n: 0 }, 234),
        ];
        let want = Breakdown {
            payments: vec![(pd(5), 1_000)],
            change: 234,
            tier: 1,
            fee: 99,
        };
        assert_eq!(Breakdown::of(&a, 1, 99), Some(want.clone()));
        assert_eq!(Breakdown::of(&b, 1, 99), Some(want.clone()));
        assert_eq!(want.amount(), 1_000);
    }

    #[test]
    fn breakdown_amount_sums_payments_and_change_overflow_is_none() {
        let outs = [
            (Pays::Recipient(pd(1)), u64::MAX),
            (Pays::Recipient(pd(2)), u64::MAX),
        ];
        let b = Breakdown::of(&outs, 0, 0).expect("payments do not overflow");
        assert_eq!(b.amount(), 2 * u128::from(u64::MAX));
        assert_eq!(b.change, 0);
        let change = [
            (Pays::Change { n: 0 }, u64::MAX),
            (Pays::Change { n: 1 }, 1),
        ];
        assert_eq!(Breakdown::of(&change, 0, 0), None);
    }
}
