//! Packing v1 (spec 04 §4.5.3, D83) for the native model: the one implementation is
//! `kd_consensus::packing` (which also gives the consensus leaf count `n(E)`); this module
//! re-exports it and maps its templates to the leaf relations of this crate.

pub use kd_consensus::packing::{
    BlockUnits, LeafDesc, Packer, Template as PackTemplate, UnitKind, annotated_units, leaf_count,
    pack, unit_stream,
};

use crate::leaf::Template;

/// The leaf relation of a packing template.
pub const fn template(t: PackTemplate) -> Template {
    match t {
        PackTemplate::L2 => Template::L2,
        PackTemplate::L8 => Template::L8,
        PackTemplate::Bl => Template::Bl,
        PackTemplate::Cl => Template::Cl,
    }
}

/// The packing template of a leaf relation.
pub const fn pack_template(t: Template) -> PackTemplate {
    match t {
        Template::L2 => PackTemplate::L2,
        Template::L8 => PackTemplate::L8,
        Template::Bl => PackTemplate::Bl,
        Template::Cl => PackTemplate::Cl,
    }
}

/// The slot kinds of a leaf relation in order (04 §4.5.3).
pub fn slots(t: Template) -> &'static [UnitKind] {
    pack_template(t).slots()
}
