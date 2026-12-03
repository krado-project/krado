//! Shared helpers of the epoch-circuit tests: stand-in leaves, node proofs with statements, a
//! small chain system (`I_2`, `I_3` roots, `B`, `C`) under `testing::SET`.
#![allow(dead_code)]

use std::panic::{AssertUnwindSafe, catch_unwind};

use kd_epoch::EpochError;
use kd_epoch::chain::{self, BaseProver, StepProver};
use kd_epoch::config::{Challenge, F, NodeConfig};
use kd_epoch::inner::{self, InnerProver};
use kd_epoch::leaf::Template;
use kd_epoch::native::witness::RecordW;
use kd_epoch::node::{self, NodeProof, NodeVerifier};
use kd_epoch::slot::Child;
use kd_epoch::statement::{ChainStmt, Dig8, Digest, NodeStatement, ZERO, y_task};
use kd_epoch::system::{ParamSet, Relation};
use kd_epoch::testing::{self, StandInProver};
use p3_circuit::tables::Traces;
use p3_circuit_prover::PreparedCircuitProver;
use p3_field::PrimeCharacteristicRing;

/// The test parameter set (insecure, stand-in leaves).
pub const SET: ParamSet = testing::SET;

/// A digest with distinct elements.
pub fn dig(s: u64) -> Digest {
    core::array::from_fn(|i| F::from_u64(s * 1000 + i as u64 + 1))
}

/// A payout destination.
pub fn pd(s: u64) -> Dig8 {
    core::array::from_fn(|i| F::from_u64(s * 100 + i as u64 + 1))
}

/// The zero payout destination.
pub const PD0: Dig8 = [F::ZERO; 8];

/// A node proof with its statement.
pub struct Node {
    pub proof: NodeProof,
    pub el: Vec<F>,
}

impl Node {
    pub fn st(&self) -> NodeStatement {
        NodeStatement::from_elements(&self.el).expect("node statement")
    }
    pub fn chain(&self) -> ChainStmt {
        ChainStmt::from_elements(&self.el).expect("chain statement")
    }
    pub fn child<'a>(&'a self, verifier: &'a NodeVerifier, source: usize) -> Child<'a> {
        Child {
            proof: &self.proof,
            verifier,
            statement: &self.el,
            source,
        }
    }
}

/// A leaf statement (`c = 1`, `P = dig(900 + epoch)`).
pub fn leaf_st(d_in: Digest, d_out: Digest, epoch: u64, d: u32) -> NodeStatement {
    leaf_st_p(d_in, d_out, epoch, d, dig(900 + epoch))
}

/// The stand-in `P_E` of an epoch whose transition starts at `d_in`: the root of a record tree
/// whose boundary slot (D86) holds a record with `R = d_in` ([`boundary`]).
pub fn epoch_p(epoch: u64, d_in: &Digest) -> Digest {
    boundary(d_in, epoch).root()
}

/// The boundary opening of the stand-in `P_E` of [`epoch_p`].
pub fn boundary(d_in: &Digest, epoch: u64) -> RecordW {
    testing::boundary(d_in, epoch)
}

/// The boundary opening matching a root built with [`epoch_p`] (from its `D_in` and `E`).
pub fn boundary_of(t: &Node) -> RecordW {
    let st = t.st();
    boundary(&st.d_in, st.epoch)
}

/// A leaf statement with `P = p`.
pub fn leaf_st_p(d_in: Digest, d_out: Digest, epoch: u64, d: u32, p: Digest) -> NodeStatement {
    NodeStatement {
        d_in,
        d_out,
        p,
        epoch,
        y: if d <= 7 { y_task(&pd(50)) } else { ZERO },
        c: 1,
        d,
    }
}

/// The four stand-in leaves (variant 0) in `Template::ALL` order.
pub fn leaves(set: &ParamSet) -> Vec<StandInProver> {
    Template::ALL
        .iter()
        .map(|&t| testing::build(set, t, 0).expect("stand-in leaf"))
        .collect()
}

/// A stand-in leaf proof.
pub fn leaf(p: &StandInProver, st: &NodeStatement) -> Node {
    let (proof, el) = p.prove(st).expect("leaf proof");
    Node { proof, el }
}

fn short(s: &str) -> String {
    s.chars().take(200).collect()
}

/// `Some` iff witness generation succeeds and the proof verifies against its own attached
/// statement (a valid proof of the relation came out).
pub fn accepted(
    prepared: &PreparedCircuitProver<NodeConfig>,
    verifier: &NodeVerifier,
    run: impl FnOnce() -> Result<Traces<Challenge>, EpochError>,
) -> Option<Node> {
    let traces = match catch_unwind(AssertUnwindSafe(run)) {
        Ok(Ok(t)) => t,
        Ok(Err(e)) => {
            eprintln!(
                "  rejected at witness generation: {}",
                short(&e.to_string())
            );
            return None;
        }
        Err(_) => {
            eprintln!("  rejected at witness generation (panic)");
            return None;
        }
    };
    let proof = match inner::prove(prepared, &traces) {
        Ok(p) => p,
        Err(e) => {
            eprintln!("  rejected by the prover: {}", short(&e.to_string()));
            return None;
        }
    };
    let el = node::attached_statement(verifier, &proof)?;
    let ok =
        catch_unwind(AssertUnwindSafe(|| verifier.verify(&proof, &el).is_ok())).unwrap_or(false);
    if !ok {
        eprintln!("  rejected by the verifier");
    }
    ok.then_some(Node { proof, el })
}

/// [`accepted`] for an inner prover.
pub fn accepted_inner(
    ip: &InnerProver,
    run: impl FnOnce() -> Result<Traces<Challenge>, EpochError>,
) -> Option<Node> {
    accepted(&ip.prepared, &ip.relation.verifier, run)
}

/// A padded `I_k` node over `n` (verifier `v`, source `s`) with prover `pd`.
pub fn padded(ip: &InnerProver, n: &Node, v: &NodeVerifier, s: usize, pd: &Dig8) -> Node {
    let (proof, st) = ip.prove(n.child(v, s), None, pd).expect("padded node");
    Node {
        proof,
        el: st.to_elements(),
    }
}

/// An unpadded `I_k` node.
pub fn pair(ip: &InnerProver, l: &Node, r: &Node, v: &NodeVerifier, pd: &Dig8) -> Node {
    let (proof, st) = ip
        .prove(l.child(v, 0), Some(r.child(v, 0)), pd)
        .expect("unpadded node");
    Node {
        proof,
        el: st.to_elements(),
    }
}

/// The relations of a small chain system: stand-in leaves, `I_2`, `I_3` (both roots), `B`, `C`.
pub struct System {
    pub leaves: Vec<StandInProver>,
    pub i2: InnerProver,
    pub i3: InnerProver,
    pub b: BaseProver,
    pub c: StepProver,
    pub r0: Digest,
    /// A padded `I_2` sample (the shape template of `I_3`, `B`, `C`).
    pub sample: Node,
    /// A leaf sample (the shape template of `I_2`).
    pub leaf_sample: Node,
}

impl System {
    pub fn new() -> Self {
        let set = SET;
        let leaves = leaves(&set);
        let lrel: Vec<&Relation> = leaves.iter().map(|l| &l.relation).collect();
        let s = leaf(&leaves[0], &testing::sample_statement(24));
        let i2 = inner::build(&set, 2, &lrel, &s.proof).expect("I_2");
        let sample = padded(&i2, &s, &leaves[0].relation.verifier, 0, &PD0);
        let i3 = inner::build(&set, 3, &[&i2.relation], &sample.proof).expect("I_3");
        let r0 = chain::genesis_root().expect("R_0");
        let roots = [&i2.relation, &i3.relation];
        let b = chain::build_base(&set, &roots, &sample.proof, &r0).expect("B");
        let c = chain::build_step(
            &set,
            &i2.relation,
            &sample.proof,
            &b.relation,
            &roots,
            &sample.proof,
        )
        .expect("C");
        eprintln!(
            "heights I_2 {:?} I_3 {:?} B {:?} C {:?}",
            node::table_heights(&i2.relation.verifier),
            node::table_heights(&i3.relation.verifier),
            node::table_heights(&b.relation.verifier),
            node::table_heights(&c.relation.verifier)
        );
        Self {
            leaves,
            i2,
            i3,
            b,
            c,
            r0,
            sample,
            leaf_sample: s,
        }
    }

    pub fn lv(&self, i: usize) -> &NodeVerifier {
        &self.leaves[i].relation.verifier
    }

    /// A transition root of epoch `e` from `d_in`: one leaf (`n = 1`) under a padded `I_2`
    /// (`d = 2`), or with `two` two leaves under an unpadded `I_2`.
    pub fn root(&self, e: u64, d_in: Digest, two: bool) -> Node {
        self.root_p(e, d_in, two, epoch_p(e, &d_in))
    }

    /// [`System::root`] with `P = p`.
    pub fn root_p(&self, e: u64, d_in: Digest, two: bool, p: Digest) -> Node {
        if two {
            let a = leaf(&self.leaves[0], &leaf_st_p(d_in, dig(10 * e + 1), e, 2, p));
            let b = leaf(
                &self.leaves[1],
                &leaf_st_p(dig(10 * e + 1), dig(10 * e + 2), e, 2, p),
            );
            let (proof, st) = self
                .i2
                .prove(
                    a.child(self.lv(0), 0),
                    Some(b.child(self.lv(1), 1)),
                    &pd(20 + e),
                )
                .expect("root");
            Node {
                proof,
                el: st.to_elements(),
            }
        } else {
            let a = leaf(&self.leaves[2], &leaf_st_p(d_in, dig(10 * e + 3), e, 2, p));
            padded(&self.i2, &a, self.lv(2), 2, &pd(20 + e))
        }
    }

    /// A transition root of level 3 (`n = 3`: two leaves and one) of epoch `e`.
    pub fn root3(&self, e: u64, d_in: Digest) -> Node {
        let x = dig(10 * e + 5);
        let y = dig(10 * e + 6);
        let z = dig(10 * e + 7);
        let p = epoch_p(e, &d_in);
        let a = leaf(&self.leaves[0], &leaf_st_p(d_in, x, e, 3, p));
        let b = leaf(&self.leaves[0], &leaf_st_p(x, y, e, 3, p));
        let c = leaf(&self.leaves[0], &leaf_st_p(y, z, e, 3, p));
        let l = pair(&self.i2, &a, &b, self.lv(0), &pd(30));
        let r = padded(&self.i2, &c, self.lv(0), 0, &pd(31));
        pair(&self.i3, &l, &r, &self.i2.relation.verifier, &pd(32))
    }

    /// `B_0` over `t`.
    pub fn base(&self, t: &Node, pd: &Dig8) -> Node {
        let vk = self.c.vk().expect("vk");
        let (proof, st) = self.b.prove(self.as_root(t), &vk, pd).expect("B_0");
        Node {
            proof,
            el: st.to_elements(),
        }
    }

    /// `C_E` over `prev` and `t` (with the boundary opening of [`boundary_of`]).
    pub fn step(&self, prev: &Node, prev_v: &NodeVerifier, t: &Node, pd: &Dig8) -> Node {
        let ps = prev.chain();
        let (proof, st) = self
            .c
            .prove(
                (&prev.proof, prev_v, &ps),
                self.as_root(t),
                &boundary_of(t),
                pd,
            )
            .expect("C_E");
        Node {
            proof,
            el: st.to_elements(),
        }
    }

    /// The root view of a node proof of `I_2` or `I_3` (by its `d`).
    pub fn as_root<'a>(&'a self, t: &'a Node) -> chain::Root<'a> {
        let v = if t.st().d == 3 {
            &self.i3.relation.verifier
        } else {
            &self.i2.relation.verifier
        };
        chain::Root {
            proof: &t.proof,
            verifier: v,
            statement: &t.el,
        }
    }
}

impl Default for System {
    fn default() -> Self {
        Self::new()
    }
}

/// The statement elements as `u32` (the verifier's input).
pub fn u32s(st: &ChainStmt) -> Vec<u32> {
    st.to_elements()
        .iter()
        .map(p3_field::PrimeField32::as_canonical_u32)
        .collect()
}

/// The consensus proof object.
pub fn proof(bytes: &[u8]) -> kd_core::types::Proof {
    kd_core::types::Proof {
        system_id: kd_consensus::state::EPOCH_SYSTEM_ID,
        bytes: bytes.to_vec(),
    }
}

/// Encoded proof bytes of a relation.
pub fn bytes(r: &Relation, p: &NodeProof) -> Vec<u8> {
    r.encode_proof(p).expect("encode")
}
