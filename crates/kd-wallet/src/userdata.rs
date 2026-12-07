//! Local user data for front ends (krado-lite, 07 §7.8): address labels,
//! transaction notes, frozen notes and free-form attributes, plus the coin list.
//!
//! Everything lives in the encrypted local table [`T::User`] (07 §7.6): reorgs and rescans never
//! touch it, and none of it is recoverable from the seed. Keys are `prefix ‖ body`:
//! `L ‖ kind ‖ u32be index` (label; kind 0 = subaddress, 1 = deposit address), `N ‖ txid`
//! (transaction note), `F ‖ rho` (frozen note), `A ‖ key` (attribute), and
//! `D ‖ u32be index` (explicitly issued deposit address, D214).

use std::collections::HashSet;

use kd_core::types::Digest;

use crate::db::{Get, T, WTx};
use crate::error::{Result, WalletError};
use crate::records::{Dest, NoteRec};
use crate::wallet::{Wallet, block_rec, chain_tip, meta_u32};

/// Maximum length of a label or a transaction note, in bytes.
pub const MAX_LABEL_BYTES: usize = 1024;
/// Maximum length of an attribute key, in bytes.
pub const MAX_ATTRIBUTE_KEY_BYTES: usize = 256;
/// Maximum length of an attribute value, in bytes.
pub const MAX_ATTRIBUTE_BYTES: usize = 1 << 20;

const LABEL: u8 = b'L';
const NOTE: u8 = b'N';
const FROZEN: u8 = b'F';
const ATTRIBUTE: u8 = b'A';
const DEPOSIT_ISSUED: u8 = b'D';

pub(crate) fn record_deposit_issuance(w: &mut WTx, index: u32) -> Result<()> {
    w.put_raw(T::User, &key(DEPOSIT_ISSUED, &index.to_be_bytes()), &[1])
}

fn key(prefix: u8, body: &[u8]) -> Vec<u8> {
    let mut k = Vec::with_capacity(1 + body.len());
    k.push(prefix);
    k.extend_from_slice(body);
    k
}

fn label_key(dest: Dest) -> Result<Vec<u8>> {
    let (kind, i) = match dest {
        Dest::Sub(i) => (0u8, i),
        Dest::Deposit(j) => (1u8, j),
        Dest::Internal | Dest::Mining(_) => {
            return Err(WalletError::Invalid(
                "change and mining destinations have no label".into(),
            ));
        }
    };
    let mut body = vec![kind];
    body.extend_from_slice(&i.to_be_bytes());
    Ok(key(LABEL, &body))
}

fn utf8(b: Vec<u8>) -> Result<String> {
    String::from_utf8(b).map_err(|_| WalletError::Corrupt("user data"))
}

/// The notes frozen by the user (excluded from automatic coin selection).
pub(crate) fn frozen_set(r: &impl Get) -> Result<HashSet<Digest>> {
    let mut out = HashSet::new();
    for (k, _) in r.range(T::User, &[FROZEN], Some(&[FROZEN + 1]))? {
        let rho: Digest = k[1..]
            .try_into()
            .map_err(|_| WalletError::Corrupt("frozen note"))?;
        out.insert(rho);
    }
    Ok(out)
}

/// State of a coin (an unspent or spent received note).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoinStatus {
    /// Spent by a mined transaction.
    Spent,
    /// Coinbase output not yet matured (not in the note tree).
    Immature,
    /// Locked by a pending transaction of this wallet.
    Locked,
    /// In the note tree but not yet at the anchor (fewer than 10 confirmations, 07 §7.2).
    Confirming,
    /// Spendable now (with the spending key).
    Spendable,
}

/// One received note with its local state.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Coin {
    /// The note.
    pub note: NoteRec,
    /// State.
    pub status: CoinStatus,
    /// Frozen by the user.
    pub frozen: bool,
}

impl Wallet {
    /// Issuance high-water marks (subaddresses include the primary address, index 0).
    /// The deposit mark alone does not distinguish gaps from addresses actually issued.
    pub fn issued(&self) -> Result<(u32, u32)> {
        let r = self.db.read()?;
        Ok((
            meta_u32(&r, "subs_issued", 1)?,
            meta_u32(&r, "deps_issued", 0)?,
        ))
    }

    /// Deposit addresses with a stored issuance record (D214). Legacy indexes and the
    /// recovered watermark are not issuance evidence; payment history is independent.
    pub fn issued_deposit_indexes(&self) -> Result<Vec<u32>> {
        let rows = self.db.read()?;
        let watermark = meta_u32(&rows, "deps_issued", 0)?;
        rows.range(T::User, &[DEPOSIT_ISSUED], Some(&[DEPOSIT_ISSUED + 1]))?
            .into_iter()
            .map(|(key, value)| {
                let raw = key
                    .strip_prefix(&[DEPOSIT_ISSUED])
                    .and_then(|b| <[u8; 4]>::try_from(b).ok())
                    .ok_or(WalletError::Corrupt("deposit issuance key"))?;
                let index = u32::from_be_bytes(raw);
                if value.as_slice() != [1] || index >= watermark {
                    return Err(WalletError::Corrupt("deposit issuance record"));
                }
                Ok(index)
            })
            .collect()
    }

    fn check_issued(&self, dest: Dest) -> Result<()> {
        let rows = self.db.read()?;
        let ok = match dest {
            Dest::Sub(i) => i < meta_u32(&rows, "subs_issued", 1)?,
            Dest::Deposit(j) => match rows.get(T::User, &key(DEPOSIT_ISSUED, &j.to_be_bytes()))? {
                Some(value) => {
                    if value.as_slice() != [1] || j >= meta_u32(&rows, "deps_issued", 0)? {
                        return Err(WalletError::Corrupt("deposit issuance record"));
                    }
                    true
                }
                None => false,
            },
            Dest::Internal | Dest::Mining(_) => false,
        };
        if ok {
            Ok(())
        } else {
            Err(WalletError::NotFound("address not issued".into()))
        }
    }

    /// Set the label of an issued subaddress or deposit address (empty: remove it).
    /// A legacy deposit label can still be removed without explicit issuance evidence.
    pub fn set_label(&mut self, dest: Dest, label: &str) -> Result<()> {
        if !label.is_empty() || !matches!(dest, Dest::Deposit(_)) {
            self.check_issued(dest)?;
        }
        if label.len() > MAX_LABEL_BYTES {
            return Err(WalletError::Invalid("label too long".into()));
        }
        let k = label_key(dest)?;
        let mut w = self.db.write()?;
        if label.is_empty() {
            w.del_raw(T::User, &k)?;
        } else {
            w.put_raw(T::User, &k, label.as_bytes())?;
        }
        w.commit()
    }

    /// Label of a subaddress or deposit address.
    pub fn label(&self, dest: Dest) -> Result<Option<String>> {
        let r = self.db.read()?;
        r.get(T::User, &label_key(dest)?)?.map(utf8).transpose()
    }

    /// Set the note of a transaction (any txid; empty: remove it).
    pub fn set_tx_note(&mut self, txid: &kd_core::ids::Id, note: &str) -> Result<()> {
        if note.len() > MAX_LABEL_BYTES {
            return Err(WalletError::Invalid("note too long".into()));
        }
        let k = key(NOTE, txid);
        let mut w = self.db.write()?;
        if note.is_empty() {
            w.del_raw(T::User, &k)?;
        } else {
            w.put_raw(T::User, &k, note.as_bytes())?;
        }
        w.commit()
    }

    /// Note of a transaction.
    pub fn tx_note(&self, txid: &kd_core::ids::Id) -> Result<Option<String>> {
        let r = self.db.read()?;
        r.get(T::User, &key(NOTE, txid))?.map(utf8).transpose()
    }

    /// Set (`Some`) or remove (`None`) a free-form attribute (front-end settings, address
    /// book, ...). Stored encrypted like every other record.
    pub fn set_attribute(&mut self, name: &str, value: Option<&str>) -> Result<()> {
        if name.is_empty() || name.len() > MAX_ATTRIBUTE_KEY_BYTES {
            return Err(WalletError::Invalid(format!(
                "attribute key must be 1..={MAX_ATTRIBUTE_KEY_BYTES} bytes"
            )));
        }
        let k = key(ATTRIBUTE, name.as_bytes());
        let mut w = self.db.write()?;
        match value {
            Some(v) if v.len() > MAX_ATTRIBUTE_BYTES => {
                return Err(WalletError::Invalid("attribute value too long".into()));
            }
            Some(v) => w.put_raw(T::User, &k, v.as_bytes())?,
            None => w.del_raw(T::User, &k)?,
        }
        w.commit()
    }

    /// A free-form attribute.
    pub fn attribute(&self, name: &str) -> Result<Option<String>> {
        let r = self.db.read()?;
        r.get(T::User, &key(ATTRIBUTE, name.as_bytes()))?
            .map(utf8)
            .transpose()
    }

    /// Freeze (exclude from automatic coin selection) or thaw a received note, by `rho`.
    pub fn set_frozen(&mut self, rho: &Digest, frozen: bool) -> Result<()> {
        let mut w = self.db.write()?;
        if w.get(T::Notes, rho)?.is_none() {
            return Err(WalletError::NotFound("note".into()));
        }
        let k = key(FROZEN, rho);
        if frozen {
            w.put_raw(T::User, &k, &[])?;
        } else {
            w.del_raw(T::User, &k)?;
        }
        w.commit()
    }

    /// All received notes (spent ones included) with their state.
    pub fn coins(&self) -> Result<Vec<Coin>> {
        let r = self.db.read()?;
        let tip = chain_tip(&r)?.map_or(0, |(h, _)| h);
        let anchor_size = tip
            .checked_sub(crate::ANCHOR_CONFIRMATIONS - 1)
            .map(|a| block_rec(&r, a))
            .transpose()?
            .flatten()
            .map_or(0, |b| b.size);
        let locked: HashSet<Digest> = self.locked_rhos(&r, tip)?.into_iter().collect();
        let frozen = frozen_set(&r)?;
        let mut out = Vec::new();
        for (_, v) in r.all(T::Notes)? {
            let note = NoteRec::decode(&v)?;
            let status = if note.spent.is_some() {
                CoinStatus::Spent
            } else if note.position.is_none() {
                CoinStatus::Immature
            } else if locked.contains(&note.rho) {
                CoinStatus::Locked
            } else if note.position.is_some_and(|p| p < anchor_size) {
                CoinStatus::Spendable
            } else {
                CoinStatus::Confirming
            };
            out.push(Coin {
                frozen: frozen.contains(&note.rho),
                note,
                status,
            });
        }
        out.sort_by_key(|c| (c.note.height, c.note.rho));
        Ok(out)
    }
}
