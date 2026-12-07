//! Epoch prover (spec 04 §4.5): per-node proving — one leaf, one inner node or one chain step
//! at a time, for the aggregator overlay (`kd-agg-net`'s `NodeProver` is a thin adapter over
//! [`Prover`]) — and a whole-epoch convenience prover ([`Prover::prove_epoch`]).
//!
//! A [`Prover`] holds the verifiers of all 29 relations and one sample proof per tree level
//! (the shape templates of the in-circuit verifiers), produced by deterministic key generation
//! and checked against the pinned key hashes when the parameter set has them. Proving
//! relations (≈ 1.5–2 GB each when resident) are built on demand and kept in a small cache;
//! [`Prover::release`] drops them.
//!
//! Every node proof is verified natively against the statement the prover expects before it
//! is returned. A node travels as [`Node`]: its relation, its 56-element statement, the proof
//! and its canonical bytes (the artifact).

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use kd_core::statement::TxStatement;
use p3_field::{PrimeCharacteristicRing, PrimeField32};

use crate::chain::{self, BaseProver, Root, StepProver};
use crate::config::F;
use crate::error::EpochError;
use crate::inner::{self, InnerProver};
use crate::keygen::{self, Generated};
use crate::leaf::{self, LeafProver, Template, TxContext};
use crate::native::EpochData;
use crate::native::model::{self, LeafJob};
use crate::native::witness::{RecordW, RhoW, SigmaW};
use crate::node::NodeProof;
use crate::slot::Child;
use crate::statement::{ChainStmt, Digest, NodeStatement, PD, Pd, payee_count, root_level};
use crate::system::{ParamSet, Relation, RelationId};
use crate::tree;

// ---------------------------------------------------------------------------- nodes

/// A proven node of `T_E` or a chain proof.
pub struct Node {
    /// Its relation.
    pub id: RelationId,
    /// Its statement (56 elements; node layout for leaves and `I_k`, chain layout for `B`, `C`).
    pub statement: Vec<F>,
    /// The proof.
    pub proof: NodeProof,
    /// Its canonical encoding (the artifact; for a chain proof the `EpochProof.proof.bytes`).
    pub bytes: Vec<u8>,
}

impl core::fmt::Debug for Node {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Node")
            .field("id", &self.id)
            .field("bytes", &self.bytes.len())
            .finish_non_exhaustive()
    }
}

impl Node {
    /// The node statement (`None` for `B`/`C` or a malformed statement).
    pub fn node_statement(&self) -> Option<NodeStatement> {
        match self.id {
            RelationId::Leaf(_) | RelationId::Inner(_) => {
                NodeStatement::from_elements(&self.statement)
            }
            RelationId::Base | RelationId::Chain => None,
        }
    }

    /// The chain statement (`None` for transition nodes).
    pub fn chain_statement(&self) -> Option<ChainStmt> {
        match self.id {
            RelationId::Base | RelationId::Chain => ChainStmt::from_elements(&self.statement),
            RelationId::Leaf(_) | RelationId::Inner(_) => None,
        }
    }
}

// ---------------------------------------------------------------------------- leaves for keygen

/// The genesis state as a closed running state (the start of epoch 0; also the start state of
/// the key-generation sample leaf).
pub fn genesis_rho() -> Result<RhoW, EpochError> {
    let c = kd_consensus::crypto::PoseidonCrypto;
    let sigma = SigmaW::from_state(&kd_consensus::state::genesis_sigma(&c))
        .ok_or_else(|| EpochError::Relation("genesis σ".into()))?;
    Ok(RhoW {
        h: 0,
        sigma,
        acc: None,
    })
}

// ---------------------------------------------------------------------------- the prover

/// How many inner levels stay prepared at once by default (each prepared inner relation keeps
/// its preprocessed data resident; the post-order of [`Prover::prove_epoch`] alternates
/// between the lowest levels, so a few cached levels avoid most rebuilds).
pub const INNER_CACHE: usize = 4;

/// Per-node and whole-epoch prover of one parameter set.
pub struct Prover {
    set: ParamSet,
    tx: TxContext,
    relations: BTreeMap<RelationId, Relation>,
    /// Encoded sample proofs and statements (`L2` and every `I_k`).
    samples: BTreeMap<RelationId, (Vec<u8>, Vec<F>)>,
    r0: Digest,
    leaves: Mutex<BTreeMap<Template, Arc<LeafProver>>>,
    inner: Mutex<Vec<(u8, Arc<InnerProver>)>>,
    base: Mutex<Option<Arc<BaseProver>>>,
    step: Mutex<Option<Arc<StepProver>>>,
    inner_cache: usize,
}

impl core::fmt::Debug for Prover {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.debug_struct("Prover")
            .field("set", &self.set.name)
            .finish_non_exhaustive()
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(std::sync::PoisonError::into_inner)
}

impl Prover {
    /// Generates every relation of `set` deterministically (key generation; minutes under the
    /// consensus parameters), checks the pinned key hashes where the set has them, and keeps
    /// the verifiers and samples.
    pub fn new(set: ParamSet, report: &mut dyn FnMut(&Generated)) -> Result<Self, EpochError> {
        let leaves = leaf::LeafRelations::new(set.tx)?;
        let generated = keygen::generate(&set, &leaves, 24, report)?;
        Self::from_generated(set, leaves.tx, generated)
    }

    /// A prover over the output of [`keygen::generate`] (with the real leaves of `tx`).
    pub fn from_generated(
        set: ParamSet,
        tx: TxContext,
        generated: Vec<Generated>,
    ) -> Result<Self, EpochError> {
        let mut relations = BTreeMap::new();
        let mut samples = BTreeMap::new();
        for g in generated {
            if let Some((p, st)) = &g.sample {
                samples.insert(g.id, (g.relation.encode_proof(p)?, st.clone()));
            }
            relations.insert(g.id, g.relation);
        }
        Self::assemble(set, tx, relations, samples)
    }

    /// The verifier keys and sample proofs of this prover, for a key cache
    /// ([`Prover::from_cache`] rebuilds a prover from them without key generation).
    pub fn cached_relations(&self) -> Vec<CachedRelation> {
        self.relations
            .iter()
            .map(|(id, r)| CachedRelation {
                id: *id,
                key: r.key.clone(),
                sample: self.samples.get(id).map(|(bytes, st)| {
                    (
                        bytes.clone(),
                        st.iter().map(PrimeField32::as_canonical_u32).collect(),
                    )
                }),
            })
            .collect()
    }

    /// A prover from a key cache written from [`Prover::cached_relations`] (by this build: the
    /// cache is not authenticated beyond the pinned key hashes of the parameter set, which are
    /// checked when the set has them, and the canonical decoding of every key and sample).
    pub fn from_cache(set: ParamSet, cached: &[CachedRelation]) -> Result<Self, EpochError> {
        let tx = leaf::LeafRelations::new(set.tx)?.tx;
        let mut relations = BTreeMap::new();
        let mut samples = BTreeMap::new();
        for c in cached {
            let r = Relation::from_key(c.id, &c.key, &set)?;
            if let Some((bytes, st)) = &c.sample {
                let p = r.decode_proof(bytes)?;
                if r.encode_proof(&p)? != *bytes {
                    return Err(EpochError::Malformed("cached sample: non-canonical".into()));
                }
                let st = st
                    .iter()
                    .map(|&x| (x < F::ORDER_U32).then(|| F::from_u32(x)))
                    .collect::<Option<Vec<F>>>()
                    .ok_or_else(|| EpochError::Malformed("cached sample statement".into()))?;
                samples.insert(c.id, (bytes.clone(), st));
            }
            if relations.insert(c.id, r).is_some() {
                return Err(EpochError::Relation(format!(
                    "key cache: {} twice",
                    c.id.name()
                )));
            }
        }
        Self::assemble(set, tx, relations, samples)
    }

    fn assemble(
        set: ParamSet,
        tx: TxContext,
        relations: BTreeMap<RelationId, Relation>,
        samples: BTreeMap<RelationId, (Vec<u8>, Vec<F>)>,
    ) -> Result<Self, EpochError> {
        for (id, r) in &relations {
            if let Some(h) = crate::keys::pinned_hash(&set, *id)
                && h != r.hash()
            {
                return Err(EpochError::KeyMismatch {
                    relation: id.name(),
                });
            }
        }
        for id in RelationId::all() {
            if !relations.contains_key(&id) {
                return Err(EpochError::Relation(format!(
                    "prover: {} missing",
                    id.name()
                )));
            }
        }
        Ok(Self {
            set,
            tx,
            relations,
            samples,
            r0: chain::genesis_root()?,
            leaves: Mutex::new(BTreeMap::new()),
            inner: Mutex::new(Vec::new()),
            base: Mutex::new(None),
            step: Mutex::new(None),
            inner_cache: INNER_CACHE,
        })
    }

    /// The parameter set.
    pub fn set(&self) -> &ParamSet {
        &self.set
    }

    /// Keep at most `n ≥ 1` prepared inner relations (memory versus rebuilds).
    #[must_use]
    pub fn with_inner_cache(mut self, n: usize) -> Self {
        self.inner_cache = n.max(1);
        self
    }

    /// Transaction keys and samples.
    pub fn tx_context(&self) -> &TxContext {
        &self.tx
    }

    /// The verifier of a relation.
    pub fn relation(&self, id: RelationId) -> Result<&Relation, EpochError> {
        self.relations
            .get(&id)
            .ok_or_else(|| EpochError::Relation(format!("no relation {}", id.name())))
    }

    /// `vk = S12(DS_VK, commit(C))`.
    pub fn vk(&self) -> Result<Digest, EpochError> {
        chain::vk_digest(&self.relation(RelationId::Chain)?.verifier)
    }

    /// Drops every prepared proving relation (they are rebuilt on demand).
    pub fn release(&self) {
        lock(&self.leaves).clear();
        lock(&self.inner).clear();
        *lock(&self.base) = None;
        *lock(&self.step) = None;
    }

    /// Builds and caches the proving relation `id` ahead of use (otherwise it is built on the
    /// first node that needs it; benchmarks separate the two).
    pub fn prepare(&self, id: RelationId) -> Result<(), EpochError> {
        match id {
            RelationId::Leaf(t) => self.leaf_prover(t).map(drop),
            RelationId::Inner(k) => self.inner_prover(k).map(drop),
            RelationId::Base => self.base_prover().map(drop),
            RelationId::Chain => self.step_prover().map(drop),
        }
    }

    fn sample(&self, id: RelationId) -> Result<NodeProof, EpochError> {
        let (bytes, _) = self
            .samples
            .get(&id)
            .ok_or_else(|| EpochError::Relation(format!("no sample of {}", id.name())))?;
        self.relation(id)?.decode_proof(bytes)
    }

    fn same_key(&self, built: &Relation) -> Result<(), EpochError> {
        if self.relation(built.id)?.key != built.key {
            return Err(EpochError::KeyMismatch {
                relation: built.id.name(),
            });
        }
        Ok(())
    }

    fn leaf_prover(&self, t: Template) -> Result<Arc<LeafProver>, EpochError> {
        let mut m = lock(&self.leaves);
        if let Some(p) = m.get(&t) {
            return Ok(p.clone());
        }
        let p = Arc::new(leaf::build(&self.set, &self.tx, t)?);
        self.same_key(&p.relation)?;
        m.insert(t, p.clone());
        Ok(p)
    }

    fn inner_prover(&self, k: u8) -> Result<Arc<InnerProver>, EpochError> {
        let mut m = lock(&self.inner);
        if let Some(i) = m.iter().position(|(l, _)| *l == k) {
            let e = m.remove(i);
            let p = e.1.clone();
            m.push(e);
            return Ok(p);
        }
        let (children, below): (Vec<&Relation>, RelationId) = if k == 2 {
            let c = Template::ALL
                .iter()
                .map(|&t| self.relation(RelationId::Leaf(t)))
                .collect::<Result<_, _>>()?;
            (c, RelationId::Leaf(Template::ALL[0]))
        } else {
            let id = RelationId::Inner(k - 1);
            (vec![self.relation(id)?], id)
        };
        let sample = self.sample(below)?;
        let p = Arc::new(inner::build(&self.set, k, &children, &sample)?);
        self.same_key(&p.relation)?;
        if m.len() >= self.inner_cache {
            m.remove(0);
        }
        m.push((k, p.clone()));
        Ok(p)
    }

    fn roots(&self) -> Result<Vec<&Relation>, EpochError> {
        (2..=24u8)
            .map(|k| self.relation(RelationId::Inner(k)))
            .collect()
    }

    fn base_prover(&self) -> Result<Arc<BaseProver>, EpochError> {
        let mut m = lock(&self.base);
        if let Some(p) = m.as_ref() {
            return Ok(p.clone());
        }
        let roots = self.roots()?;
        let sample = self.sample(RelationId::Inner(2))?;
        let p = Arc::new(chain::build_base(&self.set, &roots, &sample, &self.r0)?);
        self.same_key(&p.relation)?;
        *m = Some(p.clone());
        Ok(p)
    }

    fn step_prover(&self) -> Result<Arc<StepProver>, EpochError> {
        let mut m = lock(&self.step);
        if let Some(p) = m.as_ref() {
            return Ok(p.clone());
        }
        let roots = self.roots()?;
        let sample = self.sample(RelationId::Inner(2))?;
        let p = Arc::new(chain::build_step(
            &self.set,
            self.relation(RelationId::Inner(2))?,
            &sample,
            self.relation(RelationId::Base)?,
            &roots,
            &sample,
        )?);
        self.same_key(&p.relation)?;
        *m = Some(p.clone());
        Ok(p)
    }

    fn node(
        &self,
        id: RelationId,
        proof: NodeProof,
        statement: Vec<F>,
    ) -> Result<Node, EpochError> {
        let bytes = self.relation(id)?.encode_proof(&proof)?;
        Ok(Node {
            id,
            statement,
            proof,
            bytes,
        })
    }

    /// Proves one leaf of the epoch's canonical packing (`job` from the native model) for a tree
    /// of root level `d` with prover `pd` (bound only at task positions; `0^13` otherwise).
    pub fn prove_leaf(&self, job: &LeafJob, d: u32, pd: &Pd) -> Result<Node, EpochError> {
        let t = job.witness.template;
        let expected = tree::leaf_statement(
            &job.d_in,
            &job.d_out,
            &job.witness.p,
            job.witness.epoch,
            d,
            pd,
        )
        .ok_or_else(|| EpochError::Circuit("leaf: d or pd out of range".into()))?;
        if job.witness.start.digest() != job.d_in {
            return Err(EpochError::Circuit(
                "leaf: D_in does not match the start state".into(),
            ));
        }
        let p = self.leaf_prover(t)?;
        let proof = p.prove(&self.tx, &job.witness, d, pd)?;
        let st = expected.to_elements();
        p.relation.verify(&proof, &st)?;
        self.node(RelationId::Leaf(t), proof, st)
    }

    /// Proves the inner node of level `k` over `left` and `right` (`None`: padded).
    pub fn prove_inner(
        &self,
        k: u8,
        left: &Node,
        right: Option<&Node>,
        pd: &Pd,
    ) -> Result<Node, EpochError> {
        let child = |n: &'_ Node| -> Result<(), EpochError> {
            let ok = match n.id {
                RelationId::Leaf(_) => k == 2,
                RelationId::Inner(j) => k >= 3 && j == k - 1,
                RelationId::Base | RelationId::Chain => false,
            };
            if ok {
                Ok(())
            } else {
                Err(EpochError::Circuit(format!(
                    "{} is not a child of I{k:02}",
                    n.id.name()
                )))
            }
        };
        child(left)?;
        if let Some(r) = right {
            child(r)?;
        }
        let p = self.inner_prover(k)?;
        let source = |n: &Node| match n.id {
            RelationId::Leaf(t) => t.index(),
            _ => 0,
        };
        let lc = Child {
            proof: &left.proof,
            verifier: &self.relation(left.id)?.verifier,
            statement: &left.statement,
            source: source(left),
        };
        let rv = match right {
            Some(r) => Some(&self.relation(r.id)?.verifier),
            None => None,
        };
        let rc = match (right, rv) {
            (Some(r), Some(v)) => Some(Child {
                proof: &r.proof,
                verifier: v,
                statement: &r.statement,
                source: source(r),
            }),
            _ => None,
        };
        let (proof, st) = p.prove(lc, rc, pd)?;
        self.node(RelationId::Inner(k), proof, st.to_elements())
    }

    /// Proves the chain step over the root of `T_E`: `B` for `prev = None` (epoch 0), else `C`
    /// over `prev = C_{E−1}` (or `B_0`) with `boundary`, the opening of `rec_{last(E−1)}` in
    /// `P_E` (D86; `RecordTree::boundary_opening`, required for `C`).
    pub fn prove_chain(
        &self,
        prev: Option<&Node>,
        root: &Node,
        boundary: Option<&RecordW>,
        pd: &Pd,
    ) -> Result<Node, EpochError> {
        if !matches!(root.id, RelationId::Inner(_)) {
            return Err(EpochError::Circuit(
                "the transition root must be an inner node".into(),
            ));
        }
        let t = Root {
            proof: &root.proof,
            verifier: &self.relation(root.id)?.verifier,
            statement: &root.statement,
        };
        match prev {
            None => {
                let p = self.base_prover()?;
                let (proof, st) = p.prove(t, &self.vk()?, pd)?;
                self.node(RelationId::Base, proof, st.to_elements())
            }
            Some(prev) => {
                let ps = prev
                    .chain_statement()
                    .ok_or_else(|| EpochError::Circuit("prev is not a chain proof".into()))?;
                let pv = &self.relation(prev.id)?.verifier;
                let boundary = boundary.ok_or_else(|| {
                    EpochError::Circuit("C needs the boundary record opening (D86)".into())
                })?;
                let p = self.step_prover()?;
                let (proof, st) = p.prove((&prev.proof, pv, &ps), t, boundary, pd)?;
                self.node(RelationId::Chain, proof, st.to_elements())
            }
        }
    }

    /// Decodes an artifact of relation `id` (bounded, canonical; not verified) with the
    /// statement attached to it.
    pub fn decode_node(&self, id: RelationId, bytes: &[u8]) -> Result<Node, EpochError> {
        let r = self.relation(id)?;
        let proof = r.decode_proof(bytes)?;
        if r.encode_proof(&proof)? != bytes {
            return Err(EpochError::Malformed("non-canonical encoding".into()));
        }
        let statement = crate::node::attached_statement(&r.verifier, &proof)
            .ok_or_else(|| EpochError::Malformed("no statement".into()))?;
        Ok(Node {
            id,
            statement,
            proof,
            bytes: bytes.to_vec(),
        })
    }

    /// Decodes and verifies an artifact of relation `id` against the expected statement.
    pub fn verify_node(
        &self,
        id: RelationId,
        bytes: &[u8],
        expected: &[F],
    ) -> Result<Node, EpochError> {
        let n = self.decode_node(id, bytes)?;
        if n.statement != expected {
            return Err(EpochError::Rejected("statement differs".into()));
        }
        self.relation(id)?.verify(&n.proof, expected)?;
        Ok(n)
    }

    /// Proves a whole epoch: replays it natively (packing v1), proves every leaf and inner node
    /// of the canonical tree in a bounded-memory order and the chain step over `prev`
    /// (`None` for epoch 0). One prover `pd` holds every payee position. Node proofs found in
    /// `store` are reused after verification; new ones are stored.
    pub fn prove_epoch(
        &self,
        data: &EpochData,
        prev: Option<&Node>,
        pd: &Pd,
        store: &mut dyn NodeStore,
        progress: &mut dyn FnMut(Progress),
    ) -> Result<EpochOutput, EpochError> {
        if (data.epoch == 0) != prev.is_none() {
            return Err(EpochError::Circuit(
                "epoch 0 has no previous chain proof, every other epoch needs one".into(),
            ));
        }
        let n = model::leaf_count(data);
        let d = root_level(n);
        let task = crate::statement::task_level_of(d);
        let zero = [F::ZERO; PD];
        let pd_at = |level: u32| if level >= task { *pd } else { zero };
        let (tx_jobs, rx_jobs) = std::sync::mpsc::sync_channel::<LeafJob>(2);
        let timings = std::cell::RefCell::new(Vec::new());
        let store = std::cell::RefCell::new(store);
        let progress = std::cell::RefCell::new(progress);
        let root = std::thread::scope(|s| -> Result<Node, EpochError> {
            let replayer = s.spawn(move || {
                model::replay(data, &mut |job| {
                    tx_jobs
                        .send(job)
                        .map_err(|_| EpochError::Relation("prover stopped".into()))
                })
            });
            let root = tree::build(
                n,
                |j| {
                    let job = rx_jobs
                        .recv()
                        .map_err(|_| EpochError::Relation("replay ended early".into()))?;
                    if job.index != j {
                        return Err(EpochError::Relation("replay out of order".into()));
                    }
                    let id = RelationId::Leaf(job.witness.template);
                    let pd1 = pd_at(1);
                    let expected = tree::leaf_statement(
                        &job.d_in,
                        &job.d_out,
                        &job.witness.p,
                        job.witness.epoch,
                        d,
                        &pd1,
                    )
                    .ok_or_else(|| EpochError::Circuit("leaf statement".into()))?
                    .to_elements();
                    self.node_with_store(
                        &mut **store.borrow_mut(),
                        &mut **progress.borrow_mut(),
                        &mut timings.borrow_mut(),
                        1,
                        j,
                        id,
                        &expected,
                        || self.prove_leaf(&job, d, &pd1),
                    )
                },
                |pos, left, right| {
                    let k = u8::try_from(pos.level)
                        .map_err(|_| EpochError::Relation("level".into()))?;
                    let pdk = pd_at(pos.level);
                    let ls = left
                        .node_statement()
                        .ok_or_else(|| EpochError::Relation("left statement".into()))?;
                    let rs = right.as_ref().and_then(Node::node_statement);
                    let expected = tree::combine(pos.level, &ls, rs.as_ref(), &pdk)
                        .ok_or_else(|| EpochError::Circuit("children do not combine".into()))?
                        .to_elements();
                    self.node_with_store(
                        &mut **store.borrow_mut(),
                        &mut **progress.borrow_mut(),
                        &mut timings.borrow_mut(),
                        pos.level,
                        pos.index,
                        RelationId::Inner(k),
                        &expected,
                        || self.prove_inner(k, &left, right.as_ref(), &pdk),
                    )
                },
            );
            // Unblock and join the replay thread whatever happened.
            drop(rx_jobs);
            let replayed = replayer
                .join()
                .map_err(|_| EpochError::Panicked("native replay"))?;
            // A replay error (invalid epoch data) explains a stopped leaf stream.
            replayed?;
            root
        })?;
        let t = Instant::now();
        let boundary = match prev {
            Some(_) => Some(
                crate::native::records::RecordTree::new(data)?
                    .boundary_opening()
                    .ok_or_else(|| {
                        EpochError::Circuit("no record of last(E − 1) in P_E (D86)".into())
                    })?,
            ),
            None => None,
        };
        let chain = self.prove_chain(prev, &root, boundary.as_ref(), pd)?;
        let chain_time = t.elapsed();
        let mut timings = timings.into_inner();
        let progress = progress.into_inner();
        let chain_timing = NodeTiming {
            level: 0,
            index: 0,
            run: Duration::ZERO,
            prove: chain_time,
            bytes: chain.bytes.len(),
            reused: false,
        };
        timings.push(chain_timing.clone());
        progress(Progress::Node(chain_timing));
        let payees = vec![*pd; payee_count(n)];
        Ok(EpochOutput {
            n,
            d,
            payees,
            root,
            chain,
            nodes: timings,
        })
    }

    #[allow(clippy::too_many_arguments)]
    fn node_with_store(
        &self,
        store: &mut dyn NodeStore,
        progress: &mut dyn FnMut(Progress),
        timings: &mut Vec<NodeTiming>,
        level: u32,
        index: u64,
        id: RelationId,
        expected: &[F],
        prove: impl FnOnce() -> Result<Node, EpochError>,
    ) -> Result<Node, EpochError> {
        let (l, i) = (level as usize, usize::try_from(index).unwrap_or(usize::MAX));
        if let Some(bytes) = store.load(l, i)
            && let Ok(n) = self.verify_node(id, &bytes, expected)
        {
            let t = NodeTiming {
                level: l,
                index: i,
                run: Duration::ZERO,
                prove: Duration::ZERO,
                bytes: bytes.len(),
                reused: true,
            };
            progress(Progress::Node(t.clone()));
            timings.push(t);
            return Ok(n);
        }
        let t0 = Instant::now();
        let n = prove()?;
        if n.statement != expected {
            return Err(EpochError::Circuit(format!(
                "{} at ({level}, {index}): statement differs from the native one",
                id.name()
            )));
        }
        let _ = store.save(l, i, &n.bytes);
        let t = NodeTiming {
            level: l,
            index: i,
            run: Duration::ZERO,
            prove: t0.elapsed(),
            bytes: n.bytes.len(),
            reused: false,
        };
        progress(Progress::Node(t.clone()));
        timings.push(t);
        Ok(n)
    }
}

/// The result of [`Prover::prove_epoch`].
#[derive(Debug)]
pub struct EpochOutput {
    /// `n(E)`: leaf count.
    pub n: u64,
    /// `d(n)`: root level.
    pub d: u32,
    /// The positional payee list (`P(n)` entries, all the prover's `pd`).
    pub payees: Vec<Pd>,
    /// The root of `T_E`.
    pub root: Node,
    /// The chain proof `C_E` (or `B_0`): `EpochProof.proof.bytes = chain.bytes`.
    pub chain: Node,
    /// Per-node timings (level 0 = the chain step).
    pub nodes: Vec<NodeTiming>,
}

/// One relation of a key cache ([`Prover::cached_relations`]): its canonical verifier key
/// and, for `L2` and every `I_k`, the encoded sample proof with its statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CachedRelation {
    /// The relation.
    pub id: RelationId,
    /// Its canonical verifier key.
    pub key: Vec<u8>,
    /// The sample proof (canonical bytes) and its statement (canonical elements).
    pub sample: Option<(Vec<u8>, Vec<u32>)>,
}

// ---------------------------------------------------------------------------- store and progress

/// Persistent storage of node proofs (resumable proving).
pub trait NodeStore: Send + Sync {
    /// The stored proof of node `index` at `level`, if any.
    fn load(&self, level: usize, index: usize) -> Option<Vec<u8>>;
    /// Stores a node proof (errors are reported and ignored by the prover).
    fn save(&mut self, level: usize, index: usize, bytes: &[u8]) -> Result<(), String>;
}

/// A store that keeps nothing.
#[derive(Clone, Copy, Debug, Default)]
pub struct NoStore;

impl NodeStore for NoStore {
    fn load(&self, _: usize, _: usize) -> Option<Vec<u8>> {
        None
    }
    fn save(&mut self, _: usize, _: usize, _: &[u8]) -> Result<(), String> {
        Ok(())
    }
}

/// Timing of one node.
#[derive(Clone, Debug)]
pub struct NodeTiming {
    /// Level (0 = chain step).
    pub level: usize,
    /// Index in the level.
    pub index: usize,
    /// Witness generation (included in `prove` for the per-node API).
    pub run: Duration,
    /// Proving.
    pub prove: Duration,
    /// Encoded proof bytes.
    pub bytes: usize,
    /// Reused from the store.
    pub reused: bool,
}

/// Progress events.
#[derive(Clone, Debug)]
pub enum Progress {
    /// A relation was built and committed.
    Relation {
        /// Name.
        name: String,
        /// Build + prepare time.
        time: Duration,
    },
    /// A node is done.
    Node(NodeTiming),
}

// ---------------------------------------------------------------------------- legacy interface

/// Inputs of one epoch in the pre-D65 interface of `kd-aggregator` (transaction statements and
/// proofs only). The D65 prover needs the whole epoch ([`EpochData`], e.g. from
/// `native::ChainTracker`); this interface is kept so that the aggregator builds until it
/// switches to [`Prover::prove_epoch`] (S5).
#[derive(Clone, Copy, Debug)]
pub struct EpochInput<'a> {
    /// Epoch number.
    pub epoch: u64,
    /// Aggregator payout destination.
    pub pd_agg: [u8; kd_core::field::WIDE_BYTES],
    /// Transaction statements (assembled from chain data).
    pub statements: &'a [TxStatement],
    /// Transaction proof bytes (system id 1), one per statement.
    pub proofs: &'a [&'a [u8]],
}

/// The result of the legacy interface.
#[derive(Clone, Debug)]
pub struct EpochProofOutput {
    /// Canonical proof bytes.
    pub bytes: Vec<u8>,
}

/// The legacy epoch prover of `kd-aggregator`: it cannot prove a D65 epoch from transaction
/// statements alone and always fails (use [`Prover`]).
#[derive(Debug)]
pub struct EpochProver {
    set: ParamSet,
    jobs: usize,
}

impl EpochProver {
    /// Prover for `set`.
    pub fn new(set: ParamSet) -> Result<Self, EpochError> {
        Ok(Self { set, jobs: 1 })
    }

    /// Prove up to `jobs` nodes concurrently.
    #[must_use]
    pub fn with_jobs(mut self, jobs: usize) -> Self {
        self.jobs = jobs.max(1);
        self
    }

    /// The parameter set.
    pub fn set(&self) -> &ParamSet {
        &self.set
    }

    /// A stored root proof (never: the legacy interface cannot verify D65 chain proofs).
    pub fn cached_root(
        &self,
        _epoch: u64,
        _pd_agg: [u8; kd_core::field::WIDE_BYTES],
        _statements: &[TxStatement],
        _store: &dyn NodeStore,
    ) -> Option<Vec<u8>> {
        None
    }

    /// Always fails: a D65 epoch proof needs the whole epoch ([`Prover::prove_epoch`]).
    pub fn prove(
        &self,
        _input: &EpochInput<'_>,
        _store: &mut dyn NodeStore,
        _progress: &mut dyn FnMut(Progress),
    ) -> Result<EpochProofOutput, EpochError> {
        Err(EpochError::Relation(
            "a D65 epoch proof needs the whole epoch (kd_epoch::prover::Prover::prove_epoch)"
                .into(),
        ))
    }
}

/// Legacy depth helper of `kd-aggregator` (`max(1, ⌈log2 m⌉)`; `None` for `m = 0`).
pub fn depth(m: usize) -> Option<usize> {
    (m > 0).then(|| (m.next_power_of_two().trailing_zeros() as usize).max(1))
}
