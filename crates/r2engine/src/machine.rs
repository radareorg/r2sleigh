//! A decoder with the architecture tables the analysis reads, built once when a program opens.

use std::ops::Deref;
use std::sync::Arc;

use r2sleigh_lift::EmbeddedMachine;

/// An embedded machine and its architecture's tables, over the one specification both share.
pub struct Machine {
    embedded: EmbeddedMachine,
    tables: r2ssa::Arch,
}

/// What a listing reads of a machine: its decoder, its architecture and the tables built over it.
/// A worker's decoder is its own, of the one shared specification, beside the shared tables (D719).
#[derive(Clone, Copy)]
pub struct Decoder<'a> {
    pub disasm: &'a r2sleigh_lift::Disassembler,
    pub arch: &'a r2il::ArchSpec,
    pub tables: &'a r2ssa::Arch,
}

impl Machine {
    /// The machine as a listing reads it, with its own decoder.
    pub fn decoder(&self) -> Decoder<'_> {
        Decoder {
            disasm: &self.embedded.disasm,
            arch: &self.embedded.arch,
            tables: &self.tables,
        }
    }

    pub fn new(embedded: EmbeddedMachine) -> Self {
        let tables = r2ssa::Arch::new(Arc::clone(&embedded.arch));
        Self { embedded, tables }
    }

    /// The architecture with its tables, shared by every function this machine prepares.
    pub fn tables(&self) -> &r2ssa::Arch {
        &self.tables
    }
}

impl Deref for Machine {
    type Target = EmbeddedMachine;

    fn deref(&self) -> &EmbeddedMachine {
        &self.embedded
    }
}
