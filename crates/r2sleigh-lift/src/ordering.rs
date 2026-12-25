//! The reviewed list of synchronising accesses the Sleigh does not mark (D842, V5'): each stays
//! here, with its reason, until the vendored Sleigh states it; the lift never reads one as `Plain`.

use r2il::{AccessOrdering, MemoryOrdering, R2ILOp};

/// Which of a listed instruction's accesses its row orders.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Sides {
    Loads,
    Stores,
    Both,
}

/// One reviewed row: the A32 and T32 spellings, the accesses they order and the ordering stated.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listed {
    pub mnemonics: &'static [&'static str],
    pub(crate) sides: Sides,
    pub ordering: AccessOrdering,
}

/// The rows; each lifts to a bare `*Rn` access in `ARMv8.sinc` or `ARMinstructions.sinc`, in A32
/// and, where T32's Sleigh marks nothing either, in T32.
pub const LISTED: [Listed; 7] = [
    // LDA, LDAB, LDAH (Arm ARM F5.1.57, .58, .63): load-acquire.
    Listed {
        mnemonics: &["lda", "ldab", "ldah"],
        sides: Sides::Loads,
        ordering: AccessOrdering::Acquire,
    },
    // LDAEX, LDAEXB, LDAEXD, LDAEXH (F5.1.59-62): load-acquire under the exclusive monitor.
    Listed {
        mnemonics: &["ldaex", "ldaexb", "ldaexd", "ldaexh"],
        sides: Sides::Loads,
        ordering: AccessOrdering::Exclusive(MemoryOrdering::Acquire),
    },
    // LDREX, LDREXB, LDREXD, LDREXH (A8.8.75-78): A32's Sleigh marks no monitor, T32's does.
    Listed {
        mnemonics: &["ldrex", "ldrexb", "ldrexd", "ldrexh"],
        sides: Sides::Loads,
        ordering: AccessOrdering::Exclusive(MemoryOrdering::Relaxed),
    },
    // STL, STLB, STLH (F5.1.217, .218, .223): store-release.
    Listed {
        mnemonics: &["stl", "stlb", "stlh"],
        sides: Sides::Stores,
        ordering: AccessOrdering::Release,
    },
    // STLEX, STLEXB, STLEXD, STLEXH (F5.1.219-222): store-release under the exclusive monitor.
    Listed {
        mnemonics: &["stlex", "stlexb", "stlexd", "stlexh"],
        sides: Sides::Stores,
        ordering: AccessOrdering::Exclusive(MemoryOrdering::Release),
    },
    // STREXB, STREXH (A8.8.213, .215) keep a guarded store beside `hasExclusiveAccess`; STREXD's
    // second word is a bare store after its conditional one.
    Listed {
        mnemonics: &["strex", "strexb", "strexd", "strexh"],
        sides: Sides::Stores,
        ordering: AccessOrdering::Exclusive(MemoryOrdering::Relaxed),
    },
    // SWP, SWPB (A8.8.229): the load and the store are one indivisible access, with no barrier.
    Listed {
        mnemonics: &["swp", "swpb"],
        sides: Sides::Both,
        ordering: AccessOrdering::Exclusive(MemoryOrdering::Relaxed),
    },
];

/// The condition suffixes Sleigh spells after an A32 mnemonic or a T32 one inside an IT block.
const CONDITIONS: [&str; 15] = [
    "eq", "ne", "cs", "cc", "mi", "pl", "vs", "vc", "hi", "ls", "ge", "lt", "gt", "le", "al",
];

/// The row Sleigh's spelling of an A32 or T32 instruction is listed in, read with its condition.
pub(crate) fn listed(mnemonic: &str) -> Option<&'static Listed> {
    let mnemonic = mnemonic.to_ascii_lowercase();
    let spelled = |listed: &&str| {
        (mnemonic.strip_prefix(*listed))
            .is_some_and(|rest| rest.is_empty() || CONDITIONS.contains(&rest))
    };
    LISTED.iter().find(|row| row.mnemonics.iter().any(&spelled))
}

/// Whether `op` is a load or a store that states no ordering: only such an access is read here.
pub(crate) fn plain_access(op: &R2ILOp) -> bool {
    (op.access_ordering()).is_some_and(|(ordering, _)| !ordering.synchronises())
}

impl Listed {
    /// States the row's ordering on `op` where it is a plain access of the row's sides.
    pub(crate) fn state(&self, op: &mut R2ILOp) {
        let Some((current, store)) = op.access_ordering() else {
            return;
        };
        let ordered = match self.sides {
            Sides::Loads => !store,
            Sides::Stores => store,
            Sides::Both => true,
        };
        if let (true, false) = (ordered, current.synchronises())
            && let R2ILOp::Load { ordering, .. }
            | R2ILOp::LoadGuarded { ordering, .. }
            | R2ILOp::Store { ordering, .. }
            | R2ILOp::StoreGuarded { ordering, .. } = op
        {
            *ordering = self.ordering;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::{CONDITIONS, LISTED, Listed, listed};
    use r2il::{AccessOrdering, R2ILOp, SpaceId, Varnode};

    #[test]
    fn a_listed_mnemonic_is_read_with_its_condition_and_nothing_else() {
        for (spelled, row) in [
            ("ldrex", 2),
            ("ldrexb", 2),
            ("ldrexeq", 2),
            ("ldrexbne", 2),
            ("LDREX", 2),
            ("lda", 0),
            ("ldahi", 0),
            ("ldaexd", 1),
            ("stl", 3),
            ("stlhne", 3),
            ("stlexd", 4),
            ("strexb", 5),
            ("swpb", 6),
            ("swpeq", 6),
        ] {
            assert_eq!(listed(spelled), Some(&LISTED[row]), "{spelled}");
        }
        for spelled in [
            "ldr",
            "ldrb",
            "ldrd",
            "str",
            "ldrexx",
            "ldrexdeqq",
            "ldar",
            "swi",
        ] {
            assert_eq!(listed(spelled), None, "{spelled}");
        }
    }

    /// A row states its ordering on a plain access of its sides only, and never restates one the
    /// instruction rule already stated.
    #[test]
    fn a_row_orders_only_a_plain_access_of_its_sides() {
        let row = |mnemonic: &str| listed(mnemonic).expect("listed");
        let load = |ordering| R2ILOp::Load {
            dst: Varnode::register(0, 4),
            space: SpaceId::Ram,
            addr: Varnode::register(4, 4),
            ordering,
        };
        let stated = |row: &Listed, mut op: R2ILOp| {
            row.state(&mut op);
            let R2ILOp::Load { ordering, .. } = op else {
                unreachable!("a load stays a load")
            };
            Some(ordering)
        };
        assert_eq!(
            stated(row("lda"), load(AccessOrdering::Plain)),
            Some(AccessOrdering::Acquire)
        );
        assert_eq!(
            stated(row("stl"), load(AccessOrdering::Plain)),
            Some(AccessOrdering::Plain)
        );
        let acquired = stated(row("ldrex"), load(AccessOrdering::Acquire));
        assert_eq!(acquired, Some(AccessOrdering::Acquire));
    }

    /// No spelling, with or without its condition, could be read as two rows' instruction.
    #[test]
    fn every_listed_spelling_names_one_row() {
        let rows = |spelled: &str| {
            let reads = |listed: &&str| {
                (spelled.strip_prefix(*listed))
                    .is_some_and(|rest| rest.is_empty() || CONDITIONS.contains(&rest))
            };
            LISTED
                .iter()
                .filter(|row| row.mnemonics.iter().any(reads))
                .count()
        };
        for (at, row) in LISTED.iter().enumerate() {
            let spellings = (row.mnemonics.iter()).flat_map(|mnemonic| {
                let conditions = [""].into_iter().chain(CONDITIONS);
                conditions.map(move |condition| format!("{mnemonic}{condition}"))
            });
            for spelled in spellings {
                assert_eq!(rows(&spelled), 1, "{spelled}");
                assert_eq!(listed(&spelled), Some(&LISTED[at]), "{spelled}");
            }
        }
    }
}
