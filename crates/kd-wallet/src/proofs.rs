//! Payment proofs (07 §7.5).
//!
//! * First-contact output: reveal `eseed` and the output reference; the verifier recomputes
//!   `(ct, ss) = XWing.EncapsDerand(xwing_pk, eseed)`, requires `ct` to equal the on-chain
//!   ciphertext (so the recipient can decapsulate it), derives `K`, checks `tag_0`, decrypts `v`
//!   and checks `cm` with the recipient's `pd`.
//! * Later output on a contact channel: the channel's first-contact proof (checked as above)
//!   plus `n` and the output reference.
//! * Deposit output: `n` and the output reference; the verifier holds the deposit address.
//!
//! [`Wallet::verify_payment_proof`] only accepts outputs in blocks of the wallet's own (PoW
//! checked) chain: the block the node returns must have the id the wallet stored at that height.

use kd_core::channel::{ChannelKey, contact_key, open_channel_output, tag};
use kd_core::crypto::{digest_fe, wide_fe};
use kd_core::note::output_rho;
use kd_core::types::Output;
use kd_core::wire::{DecodeError, Reader, Writer};
use kd_crypto::address::FullAddress;

use crate::build::Recipient;
use crate::db::{Get, T};
use crate::error::{Result, WalletError};
use crate::node::{ChainBlock, NodeClient};
use crate::records::{OutChannelRec, OutKind, OutRole, SentRec, decode_u64};
use crate::wallet::{Wallet, block_rec};

/// Extra check of every block a proof references (e.g. "is it on my chain?").
pub type BlockCheck<'a> = &'a dyn Fn(&ChainBlock) -> Result<()>;

/// Reference to a transaction output on chain.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct OutputRef {
    /// Height of the including block.
    pub height: u64,
    /// Transaction id.
    pub txid: kd_core::ids::Id,
    /// Output index.
    pub index: u8,
}

/// A payment proof. It is meant to be handed to a verifier, but its `eseed` reveals the
/// channel secret, so `Debug` does not print it.
#[derive(Clone, PartialEq, Eq)]
pub enum PaymentProof {
    /// The paid output is a first contact.
    FirstContact {
        /// The output.
        out: OutputRef,
        /// `eseed`.
        eseed: [u8; 64],
    },
    /// The paid output is payment `n ≥ 1` on a contact channel.
    Contact {
        /// The channel's first-contact output.
        fc: OutputRef,
        /// Its `eseed`.
        eseed: [u8; 64],
        /// Counter of the paid output.
        n: u32,
        /// The paid output.
        out: OutputRef,
    },
    /// The paid output is payment `n` to a deposit address.
    Deposit {
        /// Counter.
        n: u32,
        /// The paid output.
        out: OutputRef,
    },
}

impl std::fmt::Debug for PaymentProof {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            PaymentProof::FirstContact { out, .. } => f
                .debug_struct("FirstContact")
                .field("out", out)
                .field("eseed", &"<redacted>")
                .finish(),
            PaymentProof::Contact { fc, n, out, .. } => f
                .debug_struct("Contact")
                .field("fc", fc)
                .field("eseed", &"<redacted>")
                .field("n", n)
                .field("out", out)
                .finish(),
            PaymentProof::Deposit { n, out } => f
                .debug_struct("Deposit")
                .field("n", n)
                .field("out", out)
                .finish(),
        }
    }
}

/// Proof encoding version: 3 = 48-byte txids and 52-byte `pd` (D369).
const VERSION: u8 = 3;

fn w_ref(w: &mut Writer, r: &OutputRef) {
    w.u64_le(r.height);
    w.bytes(&r.txid);
    w.u8(r.index);
}

fn r_ref(r: &mut Reader<'_>) -> core::result::Result<OutputRef, DecodeError> {
    let out = OutputRef {
        height: r.u64_le()?,
        txid: r.array()?,
        index: r.u8()?,
    };
    if out.index > 1 {
        return Err(DecodeError::Invalid("output index"));
    }
    Ok(out)
}

impl PaymentProof {
    /// Binary encoding.
    pub fn encode(&self) -> Vec<u8> {
        let mut w = Writer::new();
        w.u8(VERSION);
        match self {
            PaymentProof::FirstContact { out, eseed } => {
                w.u8(0);
                w_ref(&mut w, out);
                w.bytes(eseed);
            }
            PaymentProof::Contact { fc, eseed, n, out } => {
                w.u8(1);
                w_ref(&mut w, fc);
                w.bytes(eseed);
                w.bytes(&n.to_le_bytes());
                w_ref(&mut w, out);
            }
            PaymentProof::Deposit { n, out } => {
                w.u8(2);
                w.bytes(&n.to_le_bytes());
                w_ref(&mut w, out);
            }
        }
        w.into_bytes()
    }

    /// Decode (rejects unknown versions, trailing bytes).
    pub fn decode(b: &[u8]) -> Result<Self> {
        let bad = |_| WalletError::ProofRejected("malformed proof encoding");
        let mut r = Reader::new(b);
        if r.u8().map_err(bad)? != VERSION {
            return Err(WalletError::ProofRejected("unknown proof version"));
        }
        let p = match r.u8().map_err(bad)? {
            0 => PaymentProof::FirstContact {
                out: r_ref(&mut r).map_err(bad)?,
                eseed: r.array().map_err(bad)?,
            },
            1 => PaymentProof::Contact {
                fc: r_ref(&mut r).map_err(bad)?,
                eseed: r.array().map_err(bad)?,
                n: u32::from_le_bytes(r.array().map_err(bad)?),
                out: r_ref(&mut r).map_err(bad)?,
            },
            2 => PaymentProof::Deposit {
                n: u32::from_le_bytes(r.array().map_err(bad)?),
                out: r_ref(&mut r).map_err(bad)?,
            },
            _ => return Err(WalletError::ProofRejected("unknown proof kind")),
        };
        r.finish().map_err(bad)?;
        Ok(p)
    }

    /// Hex string form.
    pub fn to_hex(&self) -> String {
        hex::encode(self.encode())
    }

    /// Parse the hex string form.
    pub fn from_hex(s: &str) -> Result<Self> {
        Self::decode(
            &hex::decode(s.trim()).map_err(|_| WalletError::ProofRejected("proof is not hex"))?,
        )
    }
}

/// Fetch an output and its `rho` from the chain.
fn fetch(
    node: &dyn NodeClient,
    check: BlockCheck<'_>,
    r: &OutputRef,
) -> Result<(Output, kd_crypto::poseidon::DigestFe)> {
    let blocks = node.blocks(r.height, 1)?;
    let b = blocks
        .first()
        .ok_or(WalletError::ProofRejected("referenced block not found"))?;
    b.check()?;
    if !b.verified {
        // The node has not verified the block's transaction proofs yet (05 §5.10).
        return Err(WalletError::ProofRejected(
            "referenced block not verified by the node yet",
        ));
    }
    check(b)?;
    let tx = b
        .body
        .txs
        .iter()
        .find(|t| kd_core::ids::txid(t) == r.txid)
        .ok_or(WalletError::ProofRejected(
            "transaction not in the referenced block",
        ))?;
    let out = tx
        .outputs
        .get(usize::from(r.index))
        .ok_or(WalletError::ProofRejected("output index"))?
        .clone();
    let nf0 = digest_fe(&tx.nullifiers[0]).map_err(|_| WalletError::ProofRejected("nullifier"))?;
    Ok((out, output_rho(&nf0, u32::from(r.index))?))
}

/// Check output `(K, n)` paying `pd`; returns its value.
fn check_output(
    k: &ChannelKey,
    n: u32,
    pd: &kd_core::types::WideDigest,
    out: &Output,
    rho: &kd_crypto::poseidon::DigestFe,
) -> Result<u64> {
    if tag(k, n)? != out.tag {
        return Err(WalletError::ProofRejected("tag mismatch"));
    }
    let pd = wide_fe(pd).map_err(|_| WalletError::ProofRejected("pd"))?;
    let cm = wide_fe(&out.cm).map_err(|_| WalletError::ProofRejected("cm"))?;
    open_channel_output(k, n, &pd, rho, &out.enc_v, &cm)?
        .map(|note| note.v)
        .ok_or(WalletError::ProofRejected("commitment does not verify"))
}

/// Check a first-contact output against `eseed`; returns `(K, value)`.
fn check_first_contact(
    node: &dyn NodeClient,
    check: BlockCheck<'_>,
    addr: &FullAddress,
    r: &OutputRef,
    eseed: &[u8; 64],
) -> Result<(ChannelKey, u64)> {
    let (out, rho) = fetch(node, check, r)?;
    let ct = out
        .kem_ct
        .as_ref()
        .ok_or(WalletError::ProofRejected("output is not a first contact"))?;
    let (ct2, ss) = addr
        .kem_pk
        .encapsulate_derand(eseed)
        .map_err(|_| WalletError::ProofRejected("encapsulation failed"))?;
    if ct2.as_bytes() != &**ct {
        return Err(WalletError::ProofRejected(
            "ciphertext does not match the revealed eseed",
        ));
    }
    let k = contact_key(&ss)?;
    let v = check_output(&k, 0, &addr.pd, &out, &rho)?;
    Ok((k, v))
}

/// Verify a payment proof for `recipient`; returns the proven value. `check` is applied to
/// every referenced block (e.g. that it is on the verifier's own chain).
pub fn verify_payment_proof(
    node: &dyn NodeClient,
    check: BlockCheck<'_>,
    recipient: &Recipient,
    proof: &PaymentProof,
) -> Result<u64> {
    match (proof, recipient) {
        (PaymentProof::FirstContact { out, eseed }, Recipient::Full(addr)) => {
            Ok(check_first_contact(node, check, addr, out, eseed)?.1)
        }
        (PaymentProof::Contact { fc, eseed, n, out }, Recipient::Full(addr)) => {
            if *n == 0 {
                return Err(WalletError::ProofRejected("contact proof with n = 0"));
            }
            let (k, _) = check_first_contact(node, check, addr, fc, eseed)?;
            let (o, rho) = fetch(node, check, out)?;
            check_output(&k, *n, &addr.pd, &o, &rho)
        }
        (PaymentProof::Deposit { n, out }, Recipient::Deposit(dep)) => {
            let (o, rho) = fetch(node, check, out)?;
            check_output(
                &dep.key(),
                *n,
                &kd_core::crypto::wide_bytes(&dep.pd),
                &o,
                &rho,
            )
        }
        _ => Err(WalletError::ProofRejected(
            "proof kind does not match the address kind",
        )),
    }
}

impl Wallet {
    /// Create a payment proof for the payment output of a mined transaction of this wallet.
    pub fn payment_proof(&self, txid: &kd_core::ids::Id) -> Result<PaymentProof> {
        let r = self.db.read()?;
        let sent = SentRec::decode(
            &r.get(T::Sent, txid)?
                .ok_or_else(|| WalletError::NotFound("transaction".into()))?,
        )?;
        let pay = sent
            .outputs
            .iter()
            .find(|o| o.role == OutRole::Payment)
            .ok_or_else(|| WalletError::NotFound("payment output".into()))?;
        let height_of = |t: &kd_core::ids::Id| -> Result<u64> {
            let b = r
                .get(T::TxHeights, t)?
                .ok_or_else(|| WalletError::NotFound("transaction is not mined".into()))?;
            Ok(decode_u64(&b)?)
        };
        let out = OutputRef {
            height: height_of(txid)?,
            txid: *txid,
            index: pay.index,
        };
        let oc = OutChannelRec::decode(
            &r.get(T::OutChannels, &pay.channel)?
                .ok_or(WalletError::Corrupt("outgoing channel"))?,
        )?;
        match oc.kind {
            OutKind::Deposit => Ok(PaymentProof::Deposit { n: pay.n, out }),
            OutKind::Contact => {
                let fc = oc.fc.clone().ok_or(WalletError::Corrupt("first contact"))?;
                if pay.n == 0 {
                    Ok(PaymentProof::FirstContact {
                        out,
                        eseed: fc.eseed,
                    })
                } else {
                    Ok(PaymentProof::Contact {
                        fc: OutputRef {
                            height: height_of(&fc.txid)?,
                            txid: fc.txid,
                            index: fc.index,
                        },
                        eseed: fc.eseed,
                        n: pay.n,
                        out,
                    })
                }
            }
        }
    }

    /// Verify a payment proof against a recipient address string (full, short or deposit).
    pub fn verify_payment_proof(&self, address: &str, proof: &PaymentProof) -> Result<u64> {
        let rcpt = self.resolve(address)?;
        let on_my_chain = |b: &ChainBlock| -> Result<()> {
            match block_rec(&self.db.read()?, b.height)? {
                Some(rec) if rec.id == b.id => Ok(()),
                Some(_) => Err(WalletError::ProofRejected(
                    "referenced block is not on the wallet's chain",
                )),
                None => Err(WalletError::ProofRejected(
                    "referenced block is not synced yet",
                )),
            }
        };
        verify_payment_proof(self.node.as_ref(), &on_my_chain, &rcpt, proof)
    }
}
