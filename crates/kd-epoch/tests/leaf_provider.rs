//! The real leaf relations as a key-generation `LeafProvider`: sample proofs for the task
//! class (`d = 2`) and below it (`d = 24`) verify against their statements; proof sizes.

use kd_epoch::keygen::LeafProvider;
use kd_epoch::leaf::{LeafRelations, Template};
use kd_epoch::system::ParamSet;

fn samples(set: &ParamSet, templates: &[Template]) {
    let p = LeafRelations::new(set.tx).expect("provider");
    for &t in templates {
        let prover = p.build(set, t).expect("build");
        let rel = p.relation(&prover);
        for d in [2u32, 24] {
            let (proof, st) = p.sample(&prover, d).expect("sample");
            rel.verify(&proof, &st).expect("verify sample");
            let bytes = rel.encode_proof(&proof).expect("encode");
            eprintln!(
                "{} {} d = {d}: proof {} bytes, ALU {}",
                set.name,
                t.name(),
                bytes.len(),
                p.op_counts(&prover).alu
            );
        }
    }
}

#[test]
fn provider_samples_verify() {
    samples(&ParamSet::TEST, &[Template::L2, Template::Cl]);
}

#[test]
#[ignore = "V1 proofs of all four leaves (≈ minutes); run for proof sizes"]
fn v1_leaf_proof_sizes() {
    samples(&ParamSet::V1, &Template::ALL);
}
