//! Operation counts of the four leaf relations (measurement; `--ignored`): ALU operations,
//! Poseidon1 rows and constants of each leaf circuit built for the current transaction AIR,
//! against the leaf-profile capacities. Used to size the leaf profile after a transaction-AIR
//! change (`docs/design/hw-wallets-multisig.md` §12).

use kd_epoch::leaf::{self, Template, TxContext};
use kd_epoch::system::ParamSet;

#[test]
#[ignore = "measurement: builds both sample transaction proofs and the four leaf circuits"]
fn leaf_counts() {
    let tx = TxContext::new(ParamSet::V1.tx).expect("tx context");
    for n_in in [2, 8] {
        let air = kd_circuit::air::TxAir::new(n_in, ParamSet::V1.tx.trace_height(n_in));
        eprintln!(
            "tx {n_in}->2: height {}, periodic columns {}",
            air.height(),
            p3_air::BaseAir::<kd_epoch::config::F>::num_periodic_columns(&air)
        );
    }
    for t in Template::ALL {
        let n = leaf::build_circuit(&tx, t).expect("build").counts();
        eprintln!(
            "{}: ALU {} / {} | Poseidon1 {} / {} | const {} / {} | public {} | recompose {}",
            t.name(),
            n.alu,
            4 << 17,
            n.poseidon,
            1 << 15,
            n.consts,
            1 << 17,
            n.publics,
            n.recompose
        );
    }
}
