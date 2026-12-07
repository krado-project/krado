//! Epoch-circuit tool: key generation and benchmarks of the D65 relations.
//!
//! ```text
//! epoch-tool keygen [--set v1|test|test-standin] [--levels N] [--leaves real|standin]
//!                   [--out DIR [--rs FILE] [--allow-standin]] [--threads N]
//! epoch-tool bench  [--set v1|test-standin] [--levels N] [--reps R] [--threads N]
//! ```
//!
//! `keygen` builds every relation (`L2, L8, BL, CL, I02 … I{N}, B, C`; `N = 24` by default),
//! prints its table heights, operation counts, timings, key size and hash, and `VK_C`; with
//! `--out` it writes `<name>.key` files and `keys_v1.rs` (default `DIR/../../src/keys_v1.rs`).
//! The leaves are the real relations by default; writing stand-in keys (`--leaves standin`)
//! needs `--allow-standin` (they are not consensus keys).
//!
//! `bench` generates the relations, rebuilds the leaf `L2`, `I_2`, `B` and `C` provers and
//! proves an honest chain `B_0 → C_1 → C_2` over `I_2` roots, reporting witness generation,
//! proving and verification times, proof sizes and the peak RSS of every step.

// The release programs' allocator (mimalloc on musl, D188; nothing elsewhere).
use kd_alloc as _;

use std::fmt::Write as _;
use std::time::{Duration, Instant};

use kd_core::types::{MAX_EPOCH_PROOF_BYTES, Proof};
use kd_epoch::chain;
use kd_epoch::keygen::{self, Generated};
use kd_epoch::keys::{self, Pins};
use kd_epoch::leaf::Template;
use kd_epoch::node::NodeProof;
use kd_epoch::slot::Child;
use kd_epoch::statement::{ChainStmt, Digest, NodeStatement, y_task};
use kd_epoch::system::{ParamSet, Relation, RelationId};
use kd_epoch::testing::{self, StandInProvider};
use kd_epoch::{EpochError, EpochVerifier, inner};
use p3_field::PrimeCharacteristicRing;

fn arg(args: &[String], flag: &str) -> Option<String> {
    args.iter()
        .position(|a| a == flag)
        .and_then(|i| args.get(i + 1).cloned())
}

fn flag(args: &[String], f: &str) -> bool {
    args.iter().any(|a| a == f)
}

fn reset_hwm() {
    let _ = std::fs::write("/proc/self/clear_refs", "5");
}

fn hwm_mb() -> u64 {
    std::fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("VmHWM:"))
                .and_then(|l| l.split_whitespace().nth(1))
                .and_then(|kb| kb.parse::<u64>().ok())
        })
        .map_or(0, |kb| kb / 1024)
}

fn hex(b: &[u8]) -> String {
    b.iter().fold(String::new(), |mut s, x| {
        let _ = write!(s, "{x:02x}");
        s
    })
}

fn ms(d: Duration) -> u128 {
    d.as_millis()
}

fn die(msg: &str) -> ! {
    eprintln!("epoch-tool: {msg}");
    std::process::exit(1)
}

fn set_named(name: &str) -> ParamSet {
    match name {
        "v1" => ParamSet::V1,
        "test" => ParamSet::TEST,
        "test-standin" => testing::SET,
        // Natural inner heights (measurement of a profile; keys are not consensus keys).
        "v1-natural" => ParamSet {
            name: "v1-natural",
            inner: kd_epoch::profile::Profile::NATURAL,
            ..ParamSet::V1
        },
        "v1-leaf-natural" => ParamSet {
            name: "v1-leaf-natural",
            leaf: kd_epoch::profile::Profile::NATURAL,
            ..ParamSet::V1
        },
        "test-natural" => ParamSet {
            name: "test-natural",
            inner: kd_epoch::profile::Profile::NATURAL,
            ..testing::SET
        },
        other => candidate_set(other).unwrap_or_else(|| die(&format!("unknown set {other}"))),
    }
}

/// Node-parameter candidates of D386, measurement only: `v1-lb{L}q{Q}` (log_blowup `L`, `Q`
/// queries; soundness by `refimpl/soundness/fri_soundness.py --regime johnson`), the v1 leaf
/// profile and natural inner heights; `v1-lb{L}q{Q}-i{A}`
/// fixes the inner profile to `INNER_V1` with ALU height `A`.
fn candidate_set(name: &str) -> Option<ParamSet> {
    let rest = name.strip_prefix("v1-lb")?;
    let (lb, rest) = rest.split_once('q')?;
    let (q, alu) = match rest.split_once("-i") {
        Some((q, a)) => (q, Some(a.parse::<usize>().ok()?)),
        None => (rest, None),
    };
    let inner = match alu {
        Some(a) => kd_epoch::profile::Profile::fixed([12, 9, a, 19, 14]),
        None => kd_epoch::profile::Profile::NATURAL,
    };
    Some(ParamSet {
        name: Box::leak(name.to_string().into_boxed_str()),
        node: kd_epoch::config::NodeParams {
            log_blowup: lb.parse().ok()?,
            num_queries: q.parse().ok()?,
            ..kd_epoch::config::NodeParams::V1
        },
        leaf: ParamSet::V1.leaf,
        inner,
        ..ParamSet::V1
    })
}

fn report(t0: Instant) -> impl FnMut(&Generated) {
    move |g: &Generated| {
        let o = &g.ops;
        println!(
            "{:<4} heights {:?} | const {} public {} alu {} hint {} perm {} recompose {} other {} | \
             build {} ms, sample run {} ms prove {} ms, {} B | key {} B hash {} | t={} s VmHWM {} MB",
            g.relation.name(),
            g.heights,
            o.consts,
            o.publics,
            o.alu,
            o.hints,
            o.poseidon,
            o.recompose,
            o.other,
            ms(g.build),
            ms(g.run),
            ms(g.prove),
            g.sample
                .as_ref()
                .and_then(|(p, _)| g.relation.encode_proof(p).ok())
                .map_or(0, |b| b.len()),
            g.relation.key.len(),
            hex(&g.relation.hash()),
            t0.elapsed().as_secs(),
            hwm_mb()
        );
    }
}

fn generate(set: &ParamSet, args: &[String]) -> Vec<Generated> {
    let levels: u8 = arg(args, "--levels").map_or(24, |s| s.parse().unwrap_or(24));
    let leaves = arg(args, "--leaves").unwrap_or_else(|| "real".into());
    println!(
        "set {} levels {levels}, leaves: {leaves}, threads {}, loadavg {}",
        set.name,
        rayon::current_num_threads(),
        std::fs::read_to_string("/proc/loadavg")
            .unwrap_or_default()
            .trim()
    );
    let t0 = Instant::now();
    let generated = match leaves.as_str() {
        "standin" => keygen::generate(set, &StandInProvider, levels, &mut report(t0)),
        "real" => kd_epoch::leaf::LeafRelations::new(set.tx)
            .and_then(|p| keygen::generate(set, &p, levels, &mut report(t0))),
        other => die(&format!("leaf provider {other}: real or standin")),
    }
    .unwrap_or_else(|e| die(&format!("keygen failed: {e}")));
    match keygen::vk_c(&generated) {
        Some(vk) => println!("VK_C {}", hex(&vk)),
        None => println!("VK_C: no chain relation generated"),
    }
    println!(
        "keygen done in {} s, VmHWM {} MB",
        t0.elapsed().as_secs(),
        hwm_mb()
    );
    generated
}

/// Build-only measurement of a parameter set (D386): the four leaves (heights, counts), one
/// `L2` sample proof (`--sample-all`: one per leaf), then `I_2` built over it — heights and
/// counts, no inner proof.
fn shapes_cmd(args: &[String]) {
    use kd_epoch::keygen::{LeafProvider, OpCounts};
    let set = set_named(&arg(args, "--set").unwrap_or_else(|| "v1".into()));
    let t0 = Instant::now();
    let p = kd_epoch::leaf::LeafRelations::new(set.tx)
        .unwrap_or_else(|e| die(&format!("leaf relations: {e}")));
    let mut leaves = Vec::new();
    let mut sample = None;
    for template in Template::ALL {
        let t = Instant::now();
        let prover = p
            .build(&set, template)
            .unwrap_or_else(|e| die(&format!("leaf build: {e}")));
        let rel = p.relation(&prover).clone();
        let o = p.op_counts(&prover);
        println!(
            "{:<4} heights {:?} | alu {} perm {} const {} public {} recompose {} | build {} ms | t={} s VmHWM {} MB",
            rel.name(),
            kd_epoch::node::table_heights(&rel.verifier),
            o.alu,
            o.poseidon,
            o.consts,
            o.publics,
            o.recompose,
            ms(t.elapsed()),
            t0.elapsed().as_secs(),
            hwm_mb()
        );
        // `--sample-all` proves every leaf once (with `RUST_LOG=info` the prover logs each
        // leaf's table rows); `I_2` is built over the `L2` sample.
        if template == Template::ALL[0] || flag(args, "--sample-all") {
            let t = Instant::now();
            let s = p
                .sample(&prover, keygen::SAMPLE_D)
                .unwrap_or_else(|e| die(&format!("leaf sample: {e}")));
            let bytes = rel.encode_proof(&s.0).map_or(0, |b| b.len());
            println!(
                "{:<4} sample prove {} ms, {bytes} B | VmHWM {} MB",
                rel.name(),
                ms(t.elapsed()),
                hwm_mb()
            );
            if sample.is_none() {
                sample = Some(s);
            }
        }
        drop(prover);
        leaves.push(rel);
    }
    let (proof, _) = sample.unwrap_or_else(|| die("no sample"));
    let children: Vec<&Relation> = leaves.iter().collect();
    let t = Instant::now();
    let ip = inner::build(&set, 2, &children, &proof)
        .unwrap_or_else(|e| die(&format!("I_2 build: {e}")));
    let o = OpCounts::of(&ip.circuit.circuit);
    println!(
        "I02  heights {:?} | alu {} perm {} const {} recompose {} hint {} | build {} ms | t={} s VmHWM {} MB",
        kd_epoch::node::table_heights(&ip.relation.verifier),
        o.alu,
        o.poseidon,
        o.consts,
        o.recompose,
        o.hints,
        ms(t.elapsed()),
        t0.elapsed().as_secs(),
        hwm_mb()
    );
}

fn keygen_cmd(args: &[String]) {
    let set = set_named(&arg(args, "--set").unwrap_or_else(|| "v1".into()));
    let generated = generate(&set, args);
    let Some(dir) = arg(args, "--out") else {
        return;
    };
    if arg(args, "--leaves").as_deref() == Some("standin") && !flag(args, "--allow-standin") {
        die("refusing to write stand-in keys (not consensus keys); pass --allow-standin");
    }
    let vk = keygen::vk_c(&generated).unwrap_or_else(|| die("no C generated"));
    let rels: Vec<&Relation> = generated.iter().map(|g| &g.relation).collect();
    let pins = Pins::of(&rels, vk).unwrap_or_else(|e| die(&format!("pins: {e}")));
    std::fs::create_dir_all(&dir).unwrap_or_else(|e| die(&format!("{dir}: {e}")));
    for g in &generated {
        let path = format!("{dir}/{}.key", g.relation.name());
        std::fs::write(&path, &g.relation.key).unwrap_or_else(|e| die(&format!("{path}: {e}")));
    }
    let rs = arg(args, "--rs").unwrap_or_else(|| format!("{dir}/../../src/keys_v1.rs"));
    std::fs::write(&rs, keys::render_v1(&pins)).unwrap_or_else(|e| die(&format!("{rs}: {e}")));
    let bytes: Vec<String> = vk.iter().map(|b| format!("0x{b:02x}")).collect();
    println!(
        "wrote {} keys to {dir} and {rs}\nkd-consensus params.rs: pub const VK_C: [u8; 52] = [{}];",
        generated.len(),
        bytes.join(", ")
    );
}

// ---------------------------------------------------------------------------- bench

fn step<T>(name: &str, f: impl FnOnce() -> Result<T, EpochError>) -> T {
    reset_hwm();
    let t = Instant::now();
    let r = f().unwrap_or_else(|e| die(&format!("{name}: {e}")));
    println!(
        "  {name:<28} {:>8} ms   peak RSS {:>6} MB",
        ms(t.elapsed()),
        hwm_mb()
    );
    r
}

fn find(g: &[Generated], id: RelationId) -> &Generated {
    g.iter()
        .find(|x| x.id == id)
        .unwrap_or_else(|| die(&format!("{} not generated", id.name())))
}

fn dig(s: u64) -> Digest {
    core::array::from_fn(|i| kd_epoch::config::F::from_u64(s * 1000 + i as u64))
}

struct Node {
    proof: NodeProof,
    st: Vec<kd_epoch::config::F>,
}

fn child<'a>(n: &'a Node, verifier: &'a kd_epoch::node::NodeVerifier) -> Child<'a> {
    Child {
        proof: &n.proof,
        verifier,
        statement: &n.st,
        source: 0,
    }
}

fn bench_cmd(args: &[String]) {
    let set = set_named(&arg(args, "--set").unwrap_or_else(|| "v1".into()));
    let reps: usize = arg(args, "--reps").map_or(1, |s| s.parse().unwrap_or(1));
    // The chain benchmark proves stand-in leaves (its own leaf statements).
    let mut args = args.to_vec();
    args.extend(["--leaves".to_string(), "standin".to_string()]);
    let args = args.as_slice();
    let generated = generate(&set, args);
    let leaves: Vec<&Relation> = Template::ALL
        .iter()
        .map(|&t| &find(&generated, RelationId::Leaf(t)).relation)
        .collect();
    let i2g = find(&generated, RelationId::Inner(2));
    let l2g = find(&generated, RelationId::Leaf(Template::L2));
    let roots: Vec<&Relation> = generated
        .iter()
        .filter(|g| matches!(g.id, RelationId::Inner(_)))
        .map(|g| &g.relation)
        .collect();
    let i2_sample = i2g.sample_proof().unwrap_or_else(|e| die(&e.to_string()));
    let l2_sample = l2g.sample_proof().unwrap_or_else(|e| die(&e.to_string()));
    let r0 = chain::genesis_root().unwrap_or_else(|e| die(&e.to_string()));
    println!("rebuilding provers:");
    let leaf = step("L2 (stand-in) build", || {
        testing::build(&set, Template::L2, 0)
    });
    let i2 = step("I02 build", || inner::build(&set, 2, &leaves, l2_sample));
    let bp = step("B build", || {
        chain::build_base(&set, &roots, i2_sample, &r0)
    });
    let base_rel = find(&generated, RelationId::Base).relation.clone();
    let cp = step("C build", || {
        chain::build_step(&set, &i2g.relation, i2_sample, &base_rel, &roots, i2_sample)
    });
    let vk = cp.vk().unwrap_or_else(|e| die(&e.to_string()));
    let key = cp.key().unwrap_or_else(|e| die(&e.to_string()));
    let pd: [kd_epoch::config::F; kd_epoch::statement::PD] =
        core::array::from_fn(|i| kd_epoch::config::F::from_u64(7 + i as u64));
    let max = usize::try_from(MAX_EPOCH_PROOF_BYTES).unwrap_or(usize::MAX);

    let leaf_node = |d_in: Digest, d_out: Digest, e: u64, p: Digest, label: &str| -> Node {
        let st = NodeStatement {
            d_in,
            d_out,
            p,
            epoch: e,
            y: y_task(&pd),
            c: 1,
            d: 2,
        };
        let traces = step(&format!("{label} run"), || leaf.run(&st));
        let proof = step(&format!("{label} prove"), || {
            inner::prove(&leaf.prepared, &traces)
        });
        Node {
            proof,
            st: st.to_elements(),
        }
    };
    let size = |r: &Relation, p: &NodeProof| r.encode_proof(p).map_or(0, |b| b.len());
    // An I_2 root over two leaves (unpadded) of epoch `e` from `d_in`.
    let root = |e: u64, d_in: Digest| -> Node {
        // P_E: a stand-in record tree whose boundary record (D86) has R = d_in.
        let p = testing::boundary(&d_in, e).root();
        let a = leaf_node(d_in, dig(10 * e + 1), e, p, &format!("leaf E{e}a"));
        let b = leaf_node(
            dig(10 * e + 1),
            dig(10 * e + 2),
            e,
            p,
            &format!("leaf E{e}b"),
        );
        let ls = NodeStatement::from_elements(&a.st).unwrap_or_else(|| die("st"));
        let rs = NodeStatement::from_elements(&b.st).unwrap_or_else(|| die("st"));
        let st = inner::combine(2, &ls, Some(&rs), &pd).unwrap_or_else(|| die("combine"));
        let traces = step(&format!("I02 E{e} run"), || {
            i2.circuit.run(
                child(&a, &leaf.relation.verifier),
                child(&b, &leaf.relation.verifier),
                false,
                &pd,
            )
        });
        let mut proof = None;
        for r in 0..reps.max(1) {
            proof = Some(step(&format!("I02 E{e} prove #{r}"), || {
                inner::prove(&i2.prepared, &traces)
            }));
        }
        let proof = proof.unwrap_or_else(|| die("no proof"));
        step(&format!("I02 E{e} verify"), || {
            i2.relation.verify(&proof, &st.to_elements())
        });
        println!("  I02 E{e} proof {} bytes", size(&i2.relation, &proof));
        Node {
            proof,
            st: st.to_elements(),
        }
    };
    let verifier = EpochVerifier::with_relations(set, bp.relation.clone(), cp.relation.clone())
        .unwrap_or_else(|e| die(&e.to_string()));
    let check = |name: &str, r: &Relation, p: &NodeProof, st: &ChainStmt| {
        let bytes = r.encode_proof(p).unwrap_or_else(|e| die(&e.to_string()));
        let over = if bytes.len() > max {
            "  ** OVER MAX_EPOCH_PROOF_BYTES **"
        } else {
            ""
        };
        println!("  {name} proof {} bytes{over}", bytes.len());
        let elements: Vec<u32> = st
            .to_elements()
            .iter()
            .map(p3_field::PrimeField32::as_canonical_u32)
            .collect();
        step(&format!("{name} chain verify"), || {
            verifier.verify_elements(
                &elements,
                &Proof {
                    system_id: 2,
                    bytes: bytes.clone(),
                },
            )
        });
    };

    println!("epoch 0:");
    let t0 = root(0, r0);
    let (b0, b0s) = {
        let traces = step("B run", || {
            let src = bp.circuit.roots.source(2).unwrap_or(0);
            bp.circuit.run(
                Child {
                    proof: &t0.proof,
                    verifier: &i2.relation.verifier,
                    statement: &t0.st,
                    source: src,
                },
                &vk,
                &pd,
            )
        });
        let mut proof = None;
        for r in 0..reps.max(1) {
            proof = Some(step(&format!("B prove #{r}"), || {
                inner::prove(&bp.prepared, &traces)
            }));
        }
        let proof = proof.unwrap_or_else(|| die("no proof"));
        let ts = NodeStatement::from_elements(&t0.st).unwrap_or_else(|| die("st"));
        let st = chain::base_statement(&ts, &r0, &vk, &pd).unwrap_or_else(|| die("B st"));
        step("B verify", || bp.relation.verify(&proof, &st.to_elements()));
        (proof, st)
    };
    check("B_0", &bp.relation, &b0, &b0s);
    let mut prev = (b0, b0s, bp.relation.clone());
    for e in 1..=2u64 {
        println!("epoch {e}:");
        let t = root(e, prev.1.r);
        let (p, s) = {
            let ts = NodeStatement::from_elements(&t.st).unwrap_or_else(|| die("st"));
            let st =
                chain::step_statement(&prev.1, &ts, &testing::boundary(&prev.1.r, e), &vk, &pd)
                    .unwrap_or_else(|| die("C st"));
            let prev_st = prev.1.to_elements();
            let source = if prev.2.id == RelationId::Base {
                chain::PREV_BASE
            } else {
                chain::PREV_SELF
            };
            let traces = step(&format!("C_{e} run"), || {
                cp.circuit.run(
                    Child {
                        proof: &prev.0,
                        verifier: &prev.2.verifier,
                        statement: &prev_st,
                        source,
                    },
                    Child {
                        proof: &t.proof,
                        verifier: &i2.relation.verifier,
                        statement: &t.st,
                        source: cp.circuit.roots.source(2).unwrap_or(0),
                    },
                    &chain::StepInputs::new(&key, e, &pd, &testing::boundary(&prev.1.r, e)),
                )
            });
            let mut proof = None;
            for r in 0..reps.max(1) {
                proof = Some(step(&format!("C_{e} prove #{r}"), || {
                    inner::prove(&cp.prepared, &traces)
                }));
            }
            let proof = proof.unwrap_or_else(|| die("no proof"));
            step(&format!("C_{e} verify"), || {
                cp.relation.verify(&proof, &st.to_elements())
            });
            (proof, st)
        };
        check(&format!("C_{e}"), &cp.relation, &p, &s);
        prev = (p, s, cp.relation.clone());
    }
    println!("bench done, VmHWM {} MB", hwm_mb());
}

fn main() {
    let args: Vec<String> = std::env::args().collect();
    if std::env::var_os("RUST_LOG").is_some() {
        // AIR shape logs of the prover (table rows per relation) for fitting profiles.
        tracing_subscriber::fmt()
            .with_env_filter(tracing_subscriber::EnvFilter::from_default_env())
            .with_writer(std::io::stderr)
            .init();
    }
    if let Some(n) = arg(&args, "--threads").and_then(|s| s.parse::<usize>().ok()) {
        let _ = rayon::ThreadPoolBuilder::new()
            .num_threads(n)
            .build_global();
    }
    match args.get(1).map(String::as_str) {
        Some("keygen") => keygen_cmd(&args),
        Some("bench") => bench_cmd(&args),
        Some("shapes") => shapes_cmd(&args),
        _ => {
            eprintln!("usage: epoch-tool keygen|bench|shapes [options]");
            std::process::exit(2)
        }
    }
}
