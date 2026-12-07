//! Key generation and pinning (04 §4.5.5): keys are deterministic (two generations give the
//! same bytes and `VK_C`), the pins detect a changed key, pinned keys load and decode, the
//! generated `keys_v1.rs` lists every relation, and the embedded v1 keys (once pinned) match
//! their pins and `kd_consensus::params::VK_C`.

mod common;

use common::SET;
use kd_epoch::EpochError;
use kd_epoch::keygen::{self, Generated};
use kd_epoch::keys::{self, Pins, RELATIONS};
use kd_epoch::system::{ParamSet, Relation, RelationId, key_hash};
use kd_epoch::testing::StandInProvider;

fn generate(levels: u8) -> Vec<Generated> {
    keygen::generate(&SET, &StandInProvider, levels, &mut |g| {
        eprintln!(
            "{} heights {:?} ops {:?} build {:?} prove {:?}",
            g.relation.name(),
            g.heights,
            g.ops,
            g.build,
            g.prove
        );
    })
    .expect("keygen")
}

/// Pins over a partial generation (missing relations keep a zero hash).
fn partial_pins(g: &[Generated]) -> Pins {
    let mut hashes = [[0u8; 32]; RELATIONS];
    for x in g {
        hashes[x.id.index()] = x.relation.hash();
    }
    Pins {
        hashes,
        vk_c: keygen::vk_c(g).expect("vk_c"),
    }
}

#[test]
fn keys_are_deterministic_and_pins_detect_changes() {
    let a = generate(3);
    let b = generate(3);
    let ids: Vec<RelationId> = a.iter().map(|g| g.id).collect();
    assert_eq!(
        ids,
        [
            RelationId::all()[..6].to_vec(),
            vec![RelationId::Base, RelationId::Chain]
        ]
        .concat()
    );
    for (x, y) in a.iter().zip(&b) {
        assert_eq!(x.id, y.id);
        assert_eq!(
            x.relation.key,
            y.relation.key,
            "{} differs",
            x.relation.name()
        );
        assert_eq!(x.heights, y.heights);
    }
    assert_eq!(keygen::vk_c(&a), keygen::vk_c(&b));
    // Every inner-profile relation has the profile's heights; all hashes differ.
    let inner = &a
        .iter()
        .find(|g| g.id == RelationId::Inner(2))
        .expect("I02")
        .heights;
    for g in &a {
        if !matches!(g.id, RelationId::Leaf(_)) {
            assert_eq!(&g.heights, inner, "{} heights", g.relation.name());
        }
    }
    for (i, x) in a.iter().enumerate() {
        for y in &a[i + 1..] {
            assert_ne!(x.relation.hash(), y.relation.hash());
        }
    }

    // Pins: a complete list is required to make pins; partial pins check what they cover.
    let rels: Vec<&Relation> = a.iter().map(|g| &g.relation).collect();
    assert!(
        Pins::of(&rels, [0; kd_core::field::PROOF_DIGEST_BYTES]).is_err(),
        "incomplete list pinned"
    );
    let pins = partial_pins(&a);
    pins.check_all(&rels).expect("pins match");
    let brels: Vec<&Relation> = b.iter().map(|g| &g.relation).collect();
    pins.check_all(&brels)
        .expect("regenerated keys match the pins");
    // A changed key is detected, by hash and when loading.
    let c = a.iter().find(|g| g.id == RelationId::Chain).expect("C");
    for i in [0, 17, c.relation.key.len() / 2, c.relation.key.len() - 1] {
        let mut k = c.relation.key.clone();
        k[i] ^= 0x40;
        assert!(matches!(
            pins.check(RelationId::Chain, &k),
            Err(EpochError::KeyMismatch { .. })
        ));
        let mut table: Vec<Option<&[u8]>> = vec![None; RELATIONS];
        table[RelationId::Chain.index()] = Some(&k);
        assert!(matches!(
            keys::load(&SET, &pins, &table, RelationId::Chain),
            Err(EpochError::KeyMismatch { .. })
        ));
    }
    // Honest keys load and decode to the same relation.
    let table: Vec<Option<&[u8]>> = RelationId::all()
        .iter()
        .map(|id| {
            a.iter()
                .find(|g| g.id == *id)
                .map(|g| g.relation.key.as_slice())
        })
        .collect();
    for g in &a {
        let r = keys::load(&SET, &pins, &table, g.id).expect("load");
        assert_eq!(r.hash(), g.relation.hash());
        assert_eq!(
            kd_epoch::slot::commitment(&r.verifier).expect("commitment"),
            kd_epoch::slot::commitment(&g.relation.verifier).expect("commitment")
        );
    }
    // A key of another relation under this pin, a missing key.
    let i2 = a
        .iter()
        .find(|g| g.id == RelationId::Inner(2))
        .expect("I02");
    assert!(pins.check(RelationId::Inner(3), &i2.relation.key).is_err());
    assert!(keys::load(&SET, &pins, &table, RelationId::Inner(4)).is_err());
    // Another parameter set does not decode the keys.
    assert!(Relation::from_key(RelationId::Inner(2), &i2.relation.key, &ParamSet::TEST).is_err());

    // The generated keys_v1.rs lists every relation, its hash and VK_C.
    let rs = keys::render_v1(&pins);
    for id in RelationId::all() {
        assert!(rs.contains(&format!("../keys/v1/{}.key", id.name())));
    }
    let h = |b: &[u8]| -> String {
        b.iter()
            .map(|x| format!("0x{x:02x}"))
            .collect::<Vec<_>>()
            .join(", ")
    };
    assert!(rs.contains(&h(&key_hash(&c.relation.key))));
    assert!(rs.contains(&h(&pins.vk_c)));
    assert!(rs.contains("pub static V1_PINS: Option<&Pins> = Some(&V1_PINS_DATA);"));
}

#[test]
fn embedded_v1_keys_match_their_pins() {
    match keys::pins(&ParamSet::V1) {
        None => {
            // S4: nothing is pinned until the real leaves exist.
            for id in RelationId::all() {
                assert!(keys::embedded_v1(id).is_none());
                assert!(keys::load_v1(id).is_err());
            }
        }
        Some(p) => {
            assert_eq!(p.vk_c, kd_consensus::params::VK_C);
            for id in RelationId::all() {
                let key = keys::embedded_v1(id).expect("embedded");
                assert_eq!(Some(key_hash(key)), keys::pinned_hash(&ParamSet::V1, id));
                keys::load_v1(id).expect("decodes");
            }
            let c = keys::load_v1(RelationId::Chain).expect("C");
            assert_eq!(
                kd_epoch::chain::vk_bytes(&c.verifier).expect("vk"),
                p.vk_c,
                "VK_C = commit(C)"
            );
            kd_epoch::EpochVerifier::v1()
                .self_check()
                .expect("self check");
        }
    }
}

#[test]
#[ignore = "heavy: generates all 29 relations of the test set (minutes); run with --ignored"]
fn all_29_test_relations_generate_and_pin() {
    let a = generate(24);
    assert_eq!(a.len(), RELATIONS);
    let rels: Vec<&Relation> = a.iter().map(|g| &g.relation).collect();
    let pins = Pins::of(&rels, keygen::vk_c(&a).expect("vk_c")).expect("pins");
    pins.check_all(&rels).expect("check");
    for (g, id) in a.iter().zip(RelationId::all()) {
        assert_eq!(g.id, id);
    }
}

/// Regenerates the consensus relations from the circuits (real leaves, `ParamSet::V1`) up to
/// `levels` and checks every generated key against its pin (with `levels = 24` also `B`, `C`
/// and `VK_C`; with fewer levels `B`/`C` are built over fewer roots and are not compared).
fn regenerate_v1(levels: u8) {
    let Some(pins) = keys::pins(&ParamSet::V1) else {
        eprintln!("v1 keys are not pinned yet: nothing to regenerate against");
        return;
    };
    let leaves = kd_epoch::leaf::LeafRelations::new(ParamSet::V1.tx).expect("tx context");
    let got = keygen::generate(&ParamSet::V1, &leaves, levels, &mut |g| {
        eprintln!("{} {:?} build {:?}", g.relation.name(), g.heights, g.build);
    })
    .expect("keygen");
    for g in &got {
        if levels < 24 && matches!(g.id, RelationId::Base | RelationId::Chain) {
            continue;
        }
        assert_eq!(
            Some(g.relation.hash()),
            keys::pinned_hash(&ParamSet::V1, g.id),
            "{} does not regenerate to its pinned key",
            g.relation.name()
        );
        assert_eq!(Some(g.relation.key.as_slice()), keys::embedded_v1(g.id));
    }
    if levels == 24 {
        assert_eq!(keygen::vk_c(&got), Some(pins.vk_c));
    }
}

#[test]
fn v1_leaf_and_level_two_keys_regenerate_to_their_pins() {
    regenerate_v1(2);
}

#[test]
#[ignore = "heavy: regenerates all 29 V1 relations (≈ 2.6 h and 93 GB at Q128 on 24 threads)"]
fn v1_keys_regenerate_to_their_pins() {
    regenerate_v1(24);
}

/// D193: `I02`, `B` and `C` build and prepare under the strict V1 profiles (stand-in leaves of
/// the V1 leaf profile, consensus node parameters). Their in-circuit verifiers materialise the
/// 2 379 distinct constants of the Poseidon1 table's constraints, so they need more than the
/// `2^9` CONST rows of the inner profile before D193 (key generation failed with
/// `ProfileOverflow { table: "CONST", .. }`), and fit `2^12`. D386: also `I03`, the smallest
/// relation with inner-profile children — `I03 … I24` and `C` verify inner-profile proofs and
/// are the largest (an `I02`-only check let an ALU overflow of `C` through).
#[test]
fn v1_inner_and_chain_relations_fit_the_strict_profiles() {
    let got = keygen::generate(&ParamSet::V1, &StandInProvider, 3, &mut |g| {
        eprintln!("{} {:?} ops {:?}", g.relation.name(), g.heights, g.ops);
    })
    .expect("I02, I03, B and C fit the strict V1 profiles");
    for id in [
        RelationId::Inner(2),
        RelationId::Inner(3),
        RelationId::Base,
        RelationId::Chain,
    ] {
        let g = got.iter().find(|g| g.id == id).expect("generated");
        // Q128 (D = 16, D386): the fixed INNER_V1 heights.
        assert_eq!(g.heights, [12, 9, 20, 19, 14, 0], "{}", g.relation.name());
        assert!(
            g.ops.consts > 1 << 9 && g.ops.consts <= 1 << 12,
            "{}: {} constants",
            g.relation.name(),
            g.ops.consts
        );
    }
}
