//! Key hierarchy, viewing keys and addresses (spec 02 §2.2–2.6).
//!
//! ```text
//! master (64 B)
//! ├── sk_a  = KDF_F("spend", master, a, 8)
//! │   ├── ak_a = H(DS_AK, sk_a),  nk_a = H(DS_NK, sk_a)
//! │   └── ok_a = H(DS_OK, [0] ‖ ak_a ‖ nk_a)
//! ├── view_a = KDF("view", master, a, 32)
//! │   ├── d_{a,i}       = KDF_F("div", view_a, i, 4)
//! │   ├── kemseed_{a,i} = KDF("kem", view_a, i, 32)        → X-Wing keypair of subaddress i
//! │   ├── dep_{a,j}     = KDF("deposit", view_a, j, 32)
//! │   ├── ddiv_{a,j}    = KDF_F("deposit-div", view_a, j, 4)
//! │   └── mine_a        = KDF("mining", view_a, 32)         → mining key (02 §2.7, D167)
//! │       └── mdiv_{a,j} = KDF_F("mining-div", mine_a, j, 4)
//! └── out_a = KDF("out", master, a, 32)
//!     ├── self_a  = KDF("self", out_a, 32)
//!     └── d_int_a = KDF_F("internal-div", out_a, 4)
//! pd = H(DS_PD, ok ‖ d)
//! ```
//!
//! Integer KDF inputs (`a`, `i`, `j`) are 4-byte little-endian; byte-string inputs are given
//! as-is (each prefixed with its length by the KDF).
//!
//! Capabilities: [`MiningKey`] (`ok_a`, `mine_a`) derives only the mining destinations;
//! [`Ivk`] (`view_a`, `ok_a`) derives every address and deposit secret;
//! [`Fvk`] adds `out_a`, `ak_a`, `nk_a` (self channel, internal destination, nullifiers);
//! [`SpendingKey`] adds `sk_a`.
//!
//! Every key type here (and [`DepositAddress`], which is a channel secret) is zeroised on drop,
//! compares in constant time and has a redacted `Debug` output.

use core::fmt;

use subtle::{Choice, ConstantTimeEq};
use zeroize::{Zeroize, ZeroizeOnDrop, Zeroizing};

use kd_crypto::address::{self, AddressKind, FullAddress, Network};
use kd_crypto::kdf::{self, u32_input};
use kd_crypto::kem::{self, XWingPublicKey, XWingSecretKey};
use kd_crypto::poseidon::{self, DS_AK, DS_NK, DS_OK, DS_PD, DigestFe, Fe, P};

use crate::channel::ChannelKey;
use crate::crypto::{CryptoError, Result, digest_bytes, digest_fe};
use crate::types::Digest;

/// Master secret length.
pub const MASTER_BYTES: usize = kd_crypto::seed::MASTER_BYTES;
/// Owner type of a plain key owner (02 §2.2).
pub const OWNER_TYPE_KEY: u32 = 0;
/// Owner type of an authorized account (02 §2.8, D151).
pub const OWNER_TYPE_AUTHORIZED: u32 = 1;
/// Elements of a diversifier.
pub const DIVERSIFIER_LEN: usize = 4;
/// Incoming viewing key payload length (`view_a ‖ ok_a`).
pub const IVK_BYTES: usize = 64;
/// Full viewing key payload length (`view_a ‖ out_a ‖ ak_a ‖ nk_a`).
pub const FVK_BYTES: usize = 129;
/// Deposit address payload length (`pd' ‖ dep`).
pub const DEPOSIT_ADDRESS_BYTES: usize = 64;
/// Mining key payload length (`ok_a ‖ mine_a`, 02 §2.7).
pub const MINING_KEY_BYTES: usize = 64;

/// A diversifier (4 field elements).
pub type Diversifier = [Fe; DIVERSIFIER_LEN];

/// `KDF_F(label, inputs, N)` as field elements.
pub(crate) fn kdf_f<const N: usize>(label: &str, inputs: &[&[u8]]) -> Result<[Fe; N]> {
    let v = kdf::kdf_field(label, inputs, N, P)?;
    let e = poseidon::elements_from_u32s(&v)?;
    let mut out = [Fe::ZERO; N];
    out.copy_from_slice(&e);
    Ok(out)
}

/// `ok = H(DS_OK, [0] ‖ ak ‖ nk)`.
pub fn owner_key(ak: &DigestFe, nk: &DigestFe) -> Result<DigestFe> {
    let mut input = Vec::with_capacity(17);
    input.push(Fe::reduce_u32(OWNER_TYPE_KEY));
    input.extend_from_slice(ak);
    input.extend_from_slice(nk);
    Ok(poseidon::sponge_digest(DS_OK, &input)?)
}

/// The owner key of an authorized account (owner type 1, spec 02 §2.8, D151):
/// `ok = H(DS_OK, [1] ‖ A ‖ nk)` with the auth root `A` of its signing key.
pub fn authorized_owner_key(auth_root: &DigestFe, nk: &DigestFe) -> Result<DigestFe> {
    let mut input = Vec::with_capacity(17);
    input.push(Fe::reduce_u32(OWNER_TYPE_AUTHORIZED));
    input.extend_from_slice(auth_root);
    input.extend_from_slice(nk);
    Ok(poseidon::sponge_digest(DS_OK, &input)?)
}

/// The secrets of authorized account `a` (owner type 1, spec 02 §2.8): the prover's
/// `nsk = KDF_F("auth-nsk", master, a, 8)` and the signer's secret seed
/// `ss = KDF_F("auth-sign", master, a, 8)`. Returned zeroising.
pub fn authorized_secrets(
    master: &[u8; MASTER_BYTES],
    account: u32,
) -> Result<(Zeroizing<DigestFe>, Zeroizing<DigestFe>)> {
    let a = u32_input(account);
    let nsk = Zeroizing::new(kdf_f("auth-nsk", &[master, &a])?);
    let ss = Zeroizing::new(kdf_f("auth-sign", &[master, &a])?);
    Ok((nsk, ss))
}

/// `pd = H(DS_PD, ok ‖ d)`.
pub fn payment_destination(ok: &DigestFe, d: &Diversifier) -> Result<DigestFe> {
    let mut input = ok.to_vec();
    input.extend_from_slice(d);
    Ok(poseidon::sponge_digest(DS_PD, &input)?)
}

/// Spending key of account `a` (02 §2.2): `sk_a` plus its full viewing key.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct SpendingKey {
    account: u32,
    sk: DigestFe,
    fvk: Fvk,
}

impl ConstantTimeEq for SpendingKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.account.ct_eq(&other.account) & self.sk.ct_eq(&other.sk) & self.fvk.ct_eq(&other.fvk)
    }
}

impl PartialEq for SpendingKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for SpendingKey {}

impl fmt::Debug for SpendingKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "SpendingKey(account {}, <redacted>)", self.account)
    }
}

impl SpendingKey {
    /// Derives account `a` from the 64-byte master secret.
    pub fn from_master(master: &[u8; MASTER_BYTES], account: u32) -> Result<Self> {
        let a = u32_input(account);
        let sk: Zeroizing<DigestFe> = Zeroizing::new(kdf_f("spend", &[master, &a])?);
        let ak = poseidon::sponge_digest(DS_AK, &sk[..])?;
        let nk = poseidon::sponge_digest(DS_NK, &sk[..])?;
        let view = Zeroizing::new(kdf::kdf_array::<32>("view", &[master, &a])?);
        let out = Zeroizing::new(kdf::kdf_array::<32>("out", &[master, &a])?);
        Ok(Self {
            account,
            sk: *sk,
            fvk: Fvk::from_parts(*view, *out, ak, nk)?,
        })
    }

    /// Account index `a`.
    #[must_use]
    pub const fn account(&self) -> u32 {
        self.account
    }

    /// `sk_a`.
    #[must_use]
    pub const fn sk(&self) -> &DigestFe {
        &self.sk
    }

    /// `ak_a`.
    #[must_use]
    pub const fn ak(&self) -> &DigestFe {
        &self.fvk.x
    }

    /// `nk_a`.
    #[must_use]
    pub const fn nk(&self) -> &DigestFe {
        &self.fvk.nk
    }

    /// `ok_a`.
    #[must_use]
    pub const fn ok(&self) -> &DigestFe {
        &self.fvk.ivk.ok
    }

    /// The full viewing key.
    #[must_use]
    pub const fn fvk(&self) -> &Fvk {
        &self.fvk
    }

    /// The incoming viewing key.
    #[must_use]
    pub const fn ivk(&self) -> &Ivk {
        &self.fvk.ivk
    }
}

/// Incoming viewing key (02 §2.3): `view_a`, `ok_a`. Derives all addresses; sees payments
/// received from others.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Ivk {
    view: [u8; 32],
    ok: DigestFe,
}

impl ConstantTimeEq for Ivk {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.view.ct_eq(&other.view) & self.ok.ct_eq(&other.ok)
    }
}

impl PartialEq for Ivk {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Ivk {}

impl fmt::Debug for Ivk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Ivk(<redacted>)")
    }
}

impl Ivk {
    /// From its components.
    #[must_use]
    pub const fn from_parts(view: [u8; 32], ok: DigestFe) -> Self {
        Self { view, ok }
    }

    /// `view_a`.
    #[must_use]
    pub const fn view(&self) -> &[u8; 32] {
        &self.view
    }

    /// `ok_a`.
    #[must_use]
    pub const fn ok(&self) -> &DigestFe {
        &self.ok
    }

    /// Payload `view_a ‖ ok_a` (64 bytes).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; IVK_BYTES] {
        let mut out = [0u8; IVK_BYTES];
        out[..32].copy_from_slice(&self.view);
        out[32..].copy_from_slice(&digest_bytes(&self.ok));
        out
    }

    /// Parses a 64-byte payload (`ok_a` must be canonical).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let b: &[u8; IVK_BYTES] = bytes.try_into().map_err(|_| wrong_len(IVK_BYTES, bytes))?;
        let (view, ok) = split32(b)?;
        Ok(Self { view, ok })
    }

    /// `bech32m("kdv"/"kdvt", payload)`.
    pub fn encode(&self, network: Network) -> Result<String> {
        Ok(address::encode(
            AddressKind::IncomingViewingKey,
            network,
            &self.to_bytes(),
            P,
        )?)
    }

    /// Decodes an incoming viewing key of `network`.
    pub fn decode(network: Network, s: &str) -> Result<Self> {
        Self::from_bytes(&address::decode_as(
            AddressKind::IncomingViewingKey,
            network,
            s,
            P,
        )?)
    }

    /// `d_{a,i} = KDF_F("div", view_a, i, 4)`.
    pub fn diversifier(&self, i: u32) -> Result<Diversifier> {
        kdf_f("div", &[&self.view, &u32_input(i)])
    }

    /// `kemseed_{a,i} = KDF("kem", view_a, i, 32)`.
    pub fn kem_seed(&self, i: u32) -> Result<[u8; kem::SEED_LEN]> {
        Ok(kdf::kdf_array("kem", &[&self.view, &u32_input(i)])?)
    }

    /// X-Wing keypair of subaddress `i` (from `kemseed_{a,i}`).
    pub fn kem_keypair(&self, i: u32) -> Result<(XWingSecretKey, XWingPublicKey)> {
        let seed = Zeroizing::new(self.kem_seed(i)?);
        Ok(kem::keypair_from_seed(*seed)?)
    }

    /// Expanded X-Wing decapsulation key and public key of subaddress `i` (for scanning: the
    /// expansion is done once, not per trial decapsulation).
    pub fn kem_decaps_key(&self, i: u32) -> Result<(kem::XWingDecapsKey, XWingPublicKey)> {
        let seed = Zeroizing::new(self.kem_seed(i)?);
        Ok(XWingSecretKey::from_seed(*seed).expand()?)
    }

    /// `pd_{a,i} = H(DS_PD, ok ‖ d_{a,i})`.
    pub fn subaddress_pd(&self, i: u32) -> Result<DigestFe> {
        payment_destination(&self.ok, &self.diversifier(i)?)
    }

    /// Full address of subaddress `i`: `pd_{a,i} ‖ xwing_pk_{a,i}` (02 §2.4).
    pub fn full_address(&self, i: u32) -> Result<FullAddress> {
        let (_, kem_pk) = self.kem_keypair(i)?;
        Ok(FullAddress {
            pd: digest_bytes(&self.subaddress_pd(i)?),
            kem_pk,
        })
    }

    /// `dep_{a,j} = KDF("deposit", view_a, j, 32)`.
    pub fn deposit_secret(&self, j: u32) -> Result<ChannelKey> {
        Ok(ChannelKey::from_bytes(kdf::kdf_array(
            "deposit",
            &[&self.view, &u32_input(j)],
        )?))
    }

    /// `ddiv_{a,j} = KDF_F("deposit-div", view_a, j, 4)`.
    pub fn deposit_diversifier(&self, j: u32) -> Result<Diversifier> {
        kdf_f("deposit-div", &[&self.view, &u32_input(j)])
    }

    /// `pd'_{a,j} = H(DS_PD, ok ‖ ddiv_{a,j})`.
    pub fn deposit_pd(&self, j: u32) -> Result<DigestFe> {
        payment_destination(&self.ok, &self.deposit_diversifier(j)?)
    }

    /// The mining key of the account (02 §2.7): `ok_a ‖ mine_a` with
    /// `mine_a = KDF("mining", view_a, 32)`.
    pub fn mining_key(&self) -> Result<MiningKey> {
        Ok(MiningKey {
            ok: self.ok,
            mine: kdf::kdf_array("mining", &[&self.view])?,
        })
    }

    /// Deposit address `j` (02 §2.5).
    pub fn deposit_address(&self, j: u32) -> Result<DepositAddress> {
        Ok(DepositAddress {
            pd: self.deposit_pd(j)?,
            secret: *self.deposit_secret(j)?.as_bytes(),
        })
    }
}

/// Full viewing key (02 §2.3, D172): IVK + the owner type `t`, `out_a`, `X_a` (`ak_a` for
/// `t = 0`, the auth root `A_a` for `t = 1`), `nk_a`; `ok_a` is recomputed.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct Fvk {
    ivk: Ivk,
    owner_type: u8,
    out: [u8; 32],
    x: DigestFe,
    nk: DigestFe,
}

impl ConstantTimeEq for Fvk {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.ivk.ct_eq(&other.ivk)
            & self.owner_type.ct_eq(&other.owner_type)
            & self.out.ct_eq(&other.out)
            & self.x.ct_eq(&other.x)
            & self.nk.ct_eq(&other.nk)
    }
}

impl PartialEq for Fvk {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for Fvk {}

impl fmt::Debug for Fvk {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("Fvk(<redacted>)")
    }
}

impl Fvk {
    /// From `view_a`, `out_a`, `ak_a`, `nk_a` of a type-0 account (computes `ok_a`).
    pub fn from_parts(view: [u8; 32], out: [u8; 32], ak: DigestFe, nk: DigestFe) -> Result<Self> {
        let ok = owner_key(&ak, &nk)?;
        Ok(Self {
            ivk: Ivk { view, ok },
            owner_type: 0,
            out,
            x: ak,
            nk,
        })
    }

    /// From `view_a`, `out_a`, the auth root `A_a` and `nk_a` of an authorized account
    /// (owner type 1, 02 §2.8; computes `ok_a = H(DS_OK, [1] ‖ A_a ‖ nk_a)`).
    pub fn from_parts_authorized(
        view: [u8; 32],
        out: [u8; 32],
        auth_root: DigestFe,
        nk: DigestFe,
    ) -> Result<Self> {
        let ok = authorized_owner_key(&auth_root, &nk)?;
        Ok(Self {
            ivk: Ivk { view, ok },
            owner_type: 1,
            out,
            x: auth_root,
            nk,
        })
    }

    /// The owner type: 0 (key) or 1 (authorized).
    #[must_use]
    pub const fn owner_type(&self) -> u8 {
        self.owner_type
    }

    /// `ak_a` of a type-0 account.
    #[must_use]
    pub const fn ak(&self) -> Option<&DigestFe> {
        if self.owner_type == 0 {
            Some(&self.x)
        } else {
            None
        }
    }

    /// The auth root `A_a` of an authorized (type-1) account.
    #[must_use]
    pub const fn auth_root(&self) -> Option<&DigestFe> {
        if self.owner_type == 1 {
            Some(&self.x)
        } else {
            None
        }
    }

    /// The incoming viewing key.
    #[must_use]
    pub const fn ivk(&self) -> &Ivk {
        &self.ivk
    }

    /// `out_a`.
    #[must_use]
    pub const fn out(&self) -> &[u8; 32] {
        &self.out
    }

    /// `nk_a`.
    #[must_use]
    pub const fn nk(&self) -> &DigestFe {
        &self.nk
    }

    /// `ok_a`.
    #[must_use]
    pub const fn ok(&self) -> &DigestFe {
        &self.ivk.ok
    }

    /// Payload `[t] ‖ view_a ‖ out_a ‖ X_a ‖ nk_a` (129 bytes, D172).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; FVK_BYTES] {
        let mut out = [0u8; FVK_BYTES];
        out[0] = self.owner_type;
        out[1..33].copy_from_slice(&self.ivk.view);
        out[33..65].copy_from_slice(&self.out);
        out[65..97].copy_from_slice(&digest_bytes(&self.x));
        out[97..].copy_from_slice(&digest_bytes(&self.nk));
        out
    }

    /// Parses a 129-byte payload: owner type 0 or 1 (2 is reserved for m-of-n and, like every
    /// other value, rejected); `X_a` and `nk_a` must be canonical.
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let b: &[u8; FVK_BYTES] = bytes.try_into().map_err(|_| wrong_len(FVK_BYTES, bytes))?;
        let mut view = [0u8; 32];
        view.copy_from_slice(&b[1..33]);
        let mut out = [0u8; 32];
        out.copy_from_slice(&b[33..65]);
        let x = digest_at(b, 65)?;
        let nk = digest_at(b, 97)?;
        match b[0] {
            0 => Self::from_parts(view, out, x, nk),
            1 => Self::from_parts_authorized(view, out, x, nk),
            t => Err(CryptoError::OwnerType(t)),
        }
    }

    /// `bech32m("kdx"/"kdxt", F4Jumble(payload))`.
    pub fn encode(&self, network: Network) -> Result<String> {
        Ok(address::encode(
            AddressKind::FullViewingKey,
            network,
            &self.to_bytes(),
            P,
        )?)
    }

    /// Decodes a full viewing key of `network`.
    pub fn decode(network: Network, s: &str) -> Result<Self> {
        Self::from_bytes(&address::decode_as(
            AddressKind::FullViewingKey,
            network,
            s,
            P,
        )?)
    }

    /// `self_a = KDF("self", out_a, 32)` (self/change channel secret).
    pub fn self_secret(&self) -> Result<ChannelKey> {
        Ok(ChannelKey::from_bytes(kdf::kdf_array(
            "self",
            &[&self.out],
        )?))
    }

    /// `d_int_a = KDF_F("internal-div", out_a, 4)`.
    pub fn internal_diversifier(&self) -> Result<Diversifier> {
        kdf_f("internal-div", &[&self.out])
    }

    /// `pd_int = H(DS_PD, ok ‖ d_int_a)` (change destination, never shown as an address).
    pub fn internal_pd(&self) -> Result<DigestFe> {
        payment_destination(&self.ivk.ok, &self.internal_diversifier()?)
    }

    /// Nullifier of a note with `rho` owned by this key: `H(DS_NF, nk ‖ rho)`.
    pub fn nullifier(&self, rho: &DigestFe) -> Result<DigestFe> {
        crate::note::nullifier(&self.nk, rho)
    }
}

/// Deposit address (02 §2.5): `pd'_{a,j} ‖ dep_{a,j}`. The payload is a channel secret;
/// `Debug` is redacted; zeroised on drop; constant-time `==`.
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct DepositAddress {
    /// `pd'_{a,j}`.
    pub pd: DigestFe,
    /// `dep_{a,j}` (the channel secret `K`).
    pub secret: [u8; 32],
}

impl DepositAddress {
    /// The channel secret `K = dep_{a,j}`.
    #[must_use]
    pub fn key(&self) -> ChannelKey {
        ChannelKey::from_bytes(self.secret)
    }
}

impl ConstantTimeEq for DepositAddress {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.pd.ct_eq(&other.pd) & self.secret.ct_eq(&other.secret)
    }
}

impl PartialEq for DepositAddress {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for DepositAddress {}

impl fmt::Debug for DepositAddress {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("DepositAddress(<redacted>)")
    }
}

impl DepositAddress {
    /// Payload (64 bytes).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; DEPOSIT_ADDRESS_BYTES] {
        let mut out = [0u8; DEPOSIT_ADDRESS_BYTES];
        out[..32].copy_from_slice(&digest_bytes(&self.pd));
        out[32..].copy_from_slice(&self.secret);
        out
    }

    /// Parses a 64-byte payload (`pd'` must be canonical).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let b: &[u8; DEPOSIT_ADDRESS_BYTES] = bytes
            .try_into()
            .map_err(|_| wrong_len(DEPOSIT_ADDRESS_BYTES, bytes))?;
        let pd = digest_at(b, 0)?;
        let mut secret = [0u8; 32];
        secret.copy_from_slice(&b[32..]);
        Ok(Self { pd, secret })
    }

    /// `bech32m("kdd"/"kddt", F4Jumble(payload))`.
    pub fn encode(&self, network: Network) -> Result<String> {
        Ok(address::encode(
            AddressKind::Deposit,
            network,
            &self.to_bytes(),
            P,
        )?)
    }

    /// Decodes a deposit address of `network`.
    pub fn decode(network: Network, s: &str) -> Result<Self> {
        Self::from_bytes(&address::decode_as(AddressKind::Deposit, network, s, P)?)
    }
}

/// Mining key (02 §2.7, D167): `ok_a` and `mine_a`. Derives the mining destinations
/// `pd_{a,j}` and nothing else (no other address, no incoming payment, no spend).
#[derive(Clone, Zeroize, ZeroizeOnDrop)]
pub struct MiningKey {
    ok: DigestFe,
    mine: [u8; 32],
}

impl ConstantTimeEq for MiningKey {
    fn ct_eq(&self, other: &Self) -> Choice {
        self.ok.ct_eq(&other.ok) & self.mine.ct_eq(&other.mine)
    }
}

impl PartialEq for MiningKey {
    fn eq(&self, other: &Self) -> bool {
        self.ct_eq(other).into()
    }
}

impl Eq for MiningKey {}

impl fmt::Debug for MiningKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("MiningKey(<redacted>)")
    }
}

impl MiningKey {
    /// From its components.
    #[must_use]
    pub const fn from_parts(ok: DigestFe, mine: [u8; 32]) -> Self {
        Self { ok, mine }
    }

    /// `ok_a`.
    #[must_use]
    pub const fn ok(&self) -> &DigestFe {
        &self.ok
    }

    /// `mine_a`.
    #[must_use]
    pub const fn mine(&self) -> &[u8; 32] {
        &self.mine
    }

    /// Payload `ok_a ‖ mine_a` (64 bytes).
    #[must_use]
    pub fn to_bytes(&self) -> [u8; MINING_KEY_BYTES] {
        let mut out = [0u8; MINING_KEY_BYTES];
        out[..32].copy_from_slice(&digest_bytes(&self.ok));
        out[32..].copy_from_slice(&self.mine);
        out
    }

    /// Parses a 64-byte payload (`ok_a` must be canonical).
    pub fn from_bytes(bytes: &[u8]) -> Result<Self> {
        let b: &[u8; MINING_KEY_BYTES] = bytes
            .try_into()
            .map_err(|_| wrong_len(MINING_KEY_BYTES, bytes))?;
        let ok = digest_at(b, 0)?;
        let mut mine = [0u8; 32];
        mine.copy_from_slice(&b[32..]);
        Ok(Self { ok, mine })
    }

    /// `bech32m("kdm"/"kdmt", F4Jumble(payload ‖ chk))`.
    pub fn encode(&self, network: Network) -> Result<String> {
        Ok(address::encode(
            AddressKind::MiningKey,
            network,
            &self.to_bytes(),
            P,
        )?)
    }

    /// Decodes a mining key of `network`.
    pub fn decode(network: Network, s: &str) -> Result<Self> {
        Self::from_bytes(&address::decode_as(AddressKind::MiningKey, network, s, P)?)
    }

    /// `mdiv_{a,j} = KDF_F("mining-div", mine_a, j, 4)`.
    pub fn diversifier(&self, j: u32) -> Result<Diversifier> {
        kdf_f("mining-div", &[&self.mine, &u32_input(j)])
    }

    /// `pd_{a,j} = H(DS_PD, ok_a ‖ mdiv_{a,j})`.
    pub fn pd(&self, j: u32) -> Result<DigestFe> {
        payment_destination(&self.ok, &self.diversifier(j)?)
    }

    /// `pd_{a,j}` as bytes.
    pub fn pd_bytes(&self, j: u32) -> Result<Digest> {
        Ok(digest_bytes(&self.pd(j)?))
    }
}

fn wrong_len(expected: usize, bytes: &[u8]) -> CryptoError {
    CryptoError::Poseidon(poseidon::PoseidonError::WrongLength {
        expected,
        actual: bytes.len(),
    })
}

fn digest_at(b: &[u8], start: usize) -> Result<DigestFe> {
    let mut d: Digest = [0u8; 32];
    d.copy_from_slice(&b[start..start + 32]);
    digest_fe(&d)
}

fn split32(b: &[u8; 64]) -> Result<([u8; 32], DigestFe)> {
    let mut first = [0u8; 32];
    first.copy_from_slice(&b[..32]);
    Ok((first, digest_at(b, 32)?))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn master(tag: u8) -> [u8; 64] {
        core::array::from_fn(|i| u8::try_from(i).unwrap_or(0) ^ tag)
    }

    #[test]
    fn hierarchy_and_roundtrips() {
        let sk = SpendingKey::from_master(&master(7), 0).expect("derive");
        assert_eq!(
            *sk.ak(),
            poseidon::sponge_digest(DS_AK, sk.sk()).expect("sponge")
        );
        assert_eq!(*sk.ok(), owner_key(sk.ak(), sk.nk()).expect("ok"));
        let fvk = sk.fvk();
        assert_eq!(Fvk::from_bytes(&fvk.to_bytes()).as_ref(), Ok(fvk));
        assert_eq!(Ivk::from_bytes(&sk.ivk().to_bytes()).as_ref(), Ok(sk.ivk()));
        for net in Network::ALL {
            let s = fvk.encode(net).expect("encode");
            assert_eq!(Fvk::decode(net, &s).as_ref(), Ok(fvk));
            let s = sk.ivk().encode(net).expect("encode");
            assert_eq!(Ivk::decode(net, &s).as_ref(), Ok(sk.ivk()));
            let dep = sk.ivk().deposit_address(3).expect("dep");
            let s = dep.encode(net).expect("encode");
            assert_eq!(DepositAddress::decode(net, &s), Ok(dep));
            let fa = sk.ivk().full_address(1).expect("addr");
            let s = fa.encode(net, P).expect("encode");
            assert_eq!(FullAddress::decode(net, &s, P), Ok(fa));
        }
        // Different subaddresses, accounts and masters are unrelated.
        let ivk = sk.ivk();
        assert_ne!(ivk.subaddress_pd(0), ivk.subaddress_pd(1));
        assert_ne!(ivk.kem_seed(0), ivk.kem_seed(1));
        assert_ne!(ivk.deposit_pd(0), ivk.subaddress_pd(0));
        let sk1 = SpendingKey::from_master(&master(7), 1).expect("derive");
        assert_ne!(sk1.sk(), sk.sk());
        assert_ne!(sk1.ivk().view(), sk.ivk().view());
        assert!(!format!("{sk:?}{fvk:?}{ivk:?}").contains(&format!("{:?}", sk.sk()[0])));
    }

    #[test]
    fn mining_key_derives_only_mining_destinations() {
        let sk = SpendingKey::from_master(&master(9), 0).expect("derive");
        let ivk = sk.ivk();
        let mk = ivk.mining_key().expect("mining key");
        assert_eq!(mk.ok(), ivk.ok());
        assert_eq!(
            mk.mine(),
            &kdf::kdf_array::<32>("mining", &[ivk.view()]).expect("kdf")
        );
        // pd_{a,j} = H(DS_PD, ok ‖ KDF_F("mining-div", mine, j, 4)): spendable as any pd of a.
        let d = kdf_f::<4>("mining-div", &[mk.mine(), &u32_input(5)]).expect("div");
        assert_eq!(mk.pd(5), payment_destination(ivk.ok(), &d));
        assert_ne!(mk.pd(0), mk.pd(1));
        assert_ne!(mk.pd(0), ivk.subaddress_pd(0));
        assert_ne!(mk.pd(0), ivk.deposit_pd(0));
        for net in Network::ALL {
            let s = mk.encode(net).expect("encode");
            assert!(s.starts_with(if net == Network::Mainnet {
                "kdm1"
            } else {
                "kdmt1"
            }));
            assert_eq!(s.len(), if net == Network::Mainnet { 126 } else { 127 });
            assert_eq!(MiningKey::decode(net, &s).as_ref(), Ok(&mk));
        }
        let other = Network::Testnet;
        let s = mk.encode(Network::Mainnet).expect("encode");
        assert!(MiningKey::decode(other, &s).is_err());
        let mut b = mk.to_bytes();
        b[..4].copy_from_slice(&P.to_le_bytes());
        assert!(MiningKey::from_bytes(&b).is_err());
        assert_eq!(format!("{mk:?}"), "MiningKey(<redacted>)");
    }

    #[test]
    fn keys_zeroize_and_compare_in_constant_time() {
        let sk = SpendingKey::from_master(&master(3), 0).expect("derive");
        let other = SpendingKey::from_master(&master(4), 0).expect("derive");
        assert!(bool::from(sk.ct_eq(&sk.clone())));
        assert!(!bool::from(sk.ct_eq(&other)));
        assert_ne!(sk.fvk(), other.fvk());
        let mut z = sk.clone();
        z.zeroize();
        assert_eq!(z.sk(), &[Fe::ZERO; 8]);
        assert_eq!(z.fvk().to_bytes(), [0u8; FVK_BYTES]);
        assert_eq!(z.ivk().view(), &[0u8; 32]);
        let mut dep = sk.ivk().deposit_address(0).expect("dep");
        assert_eq!(dep.key().as_bytes(), &dep.secret);
        dep.zeroize();
        assert_eq!(dep.secret, [0u8; 32]);
        // The expanded subaddress key decapsulates like the seed form.
        let (dk, pk) = sk.ivk().kem_decaps_key(2).expect("dk");
        let (sk2, pk2) = sk.ivk().kem_keypair(2).expect("kp");
        assert_eq!(pk, pk2);
        let (ct, ss) = pk.encapsulate_derand(&[3; 64]).expect("encaps");
        assert_eq!(dk.decapsulate(&ct), sk2.decapsulate(&ct));
        assert_eq!(dk.decapsulate(&ct).expect("ss"), ss);
    }

    #[test]
    fn decoders_reject_bad_payloads() {
        let sk = SpendingKey::from_master(&master(1), 0).expect("derive");
        let mut b = sk.fvk().to_bytes();
        b[65..69].copy_from_slice(&P.to_le_bytes());
        assert!(Fvk::from_bytes(&b).is_err());
        assert!(Fvk::from_bytes(&b[..128]).is_err());
        // Owner types other than 0 and 1 (2 is reserved for m-of-n, D172).
        for t in [2u8, 3, 255] {
            let mut b = sk.fvk().to_bytes();
            b[0] = t;
            assert!(matches!(Fvk::from_bytes(&b), Err(CryptoError::OwnerType(x)) if x == t));
        }
        let mut b = sk.ivk().to_bytes();
        b[60..64].copy_from_slice(&u32::MAX.to_le_bytes());
        assert!(Ivk::from_bytes(&b).is_err());
        assert!(DepositAddress::from_bytes(&[0u8; 65]).is_err());
        let fvk_s = sk.fvk().encode(Network::Mainnet).expect("encode");
        assert!(Ivk::decode(Network::Mainnet, &fvk_s).is_err());
        assert!(Fvk::decode(Network::Testnet, &fvk_s).is_err());
    }

    /// D172: an authorized account's FVK carries `t = 1` and `A`; it round-trips, gives
    /// `ok = H(DS_OK, [1] ‖ A ‖ nk)`, and differs from a type-0 FVK with the same 32 bytes.
    #[test]
    fn authorized_fvk_roundtrip() {
        let sk = SpendingKey::from_master(&master(3), 0).expect("derive");
        let a: DigestFe =
            core::array::from_fn(|k| Fe::reduce_u32(77 + u32::try_from(k).unwrap_or(0)));
        let view = *sk.fvk().ivk().view();
        let out = *sk.fvk().out();
        let f = Fvk::from_parts_authorized(view, out, a, *sk.nk()).expect("fvk");
        assert_eq!(f.owner_type(), 1);
        assert_eq!(f.auth_root(), Some(&a));
        assert!(f.ak().is_none());
        assert_eq!(*f.ok(), authorized_owner_key(&a, sk.nk()).expect("ok"));
        let b = f.to_bytes();
        assert_eq!(b[0], 1);
        assert_eq!(Fvk::from_bytes(&b).expect("decode"), f);
        let s = f.encode(Network::Testnet).expect("encode");
        assert_eq!(s.len(), 231);
        assert_eq!(Fvk::decode(Network::Testnet, &s).expect("decode"), f);
        let t0 = Fvk::from_parts(view, out, a, *sk.nk()).expect("t0");
        assert_ne!(t0.ok(), f.ok());
        assert_eq!(sk.fvk().to_bytes()[0], 0);
        assert_eq!(
            sk.fvk().encode(Network::Mainnet).expect("encode").len(),
            230
        );
    }
}
