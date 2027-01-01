//! The C type of every value of a function, with what it rests on (ROADMAP D779;
//! doc/adr-typed-spelling.md, "The C-type fact" and "S0 as built").

use std::cmp::{Ordering, Reverse};
use std::collections::BTreeMap;

use r2source::Basis;
use r2ssa::dense::{IdMap, IdVec};
use r2ssa::{MachineSignedness, MachineType, ValueId};
use rustc_hash::FxHashMap;

use crate::{CTypeLike, Declaration, PrintedType, Signedness};

mod formals;
pub(crate) use formals::integer;
pub use formals::{
    FormalClass, FormalClasses, ResultHeader, agreed_class, argument_class, held_as, passed_class,
    result_class, storage_class,
};

/// One entry of [`CTypeFacts`], by its position.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct EntryId(pub u32);

/// Why an entry has no stated type (OR23's fallback).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ClassAtWidthCause {
    /// Nothing states a type for the class.
    Unstated,
    /// Two sources of the strongest grade disagree within the class (ruling 2).
    Conflict,
    /// The stated type does not hold the class's bits; kept with its basis for `pddj`.
    NotHeld { refused: CTypeLike, basis: Basis },
}

/// What an entry's type rests on; each maps to the [`Basis`] that grades it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CTypeBasis {
    /// The program's DWARF: a formal, a frame local, or a callee's parameter an argument reaches.
    Dwarf,
    /// An r2abi row with its citation, reached through an argument of a library callee.
    CitedRow,
    /// An interface row on any other basis: a formal's or a callee's stated pointer.
    Interface(Basis),
    /// The body: sign-seeding operations (`Decoded`) or the solver's pointer evidence (`Solved`).
    Body(Basis),
    /// Nothing: a float or a bit vector is its class's own type, an integer the unproven carrier.
    ClassAtWidth(ClassAtWidthCause),
}

impl CTypeBasis {
    /// The basis that grades the type, where one is stated.
    pub const fn basis(&self) -> Option<Basis> {
        match self {
            Self::Dwarf => Some(Basis::DebugInfo),
            Self::CitedRow => Some(Basis::Declared),
            Self::Interface(basis) | Self::Body(basis) => Some(*basis),
            Self::ClassAtWidth(_) => None,
        }
    }
}

/// One C variable's type: the class every value of it is held at, and the type C declares it at.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CTypeEntry {
    /// The machine class at its C class: an integer's sign and an address's provenance are the
    /// operations' (ruling 1), so both are erased to an unsigned integer of the width.
    pub class: MachineType,
    /// The type to spell; `None` where the class has no C type (an x87 float, an odd width).
    pub spelled: Option<CTypeLike>,
    pub basis: CTypeBasis,
    /// The variable's own declaration, where it has one.
    pub own: Option<Declaration>,
}

impl CTypeEntry {
    /// The type a local's values are read and computed at: its class's own C type.
    pub fn class_type(&self) -> Option<CTypeLike> {
        class_type(&self.class)
    }

    /// The type a local is declared at: its class's own type where that is what the variable's own
    /// declaration states, until S6 declares any stated type; else no claim (D884).
    pub fn declared_type(&self) -> Option<CTypeLike> {
        let class = self.class_type()?;
        let stated = (self.own.zip(self.spelled.as_ref()))
            .filter(|(_, spelled)| *spelled.unaliased() == class);
        let printed = match stated {
            Some((by, _)) => PrintedType::declared(class, by),
            None => PrintedType::undeclared(&class),
        };
        Some(printed.into_ty())
    }
}

/// The C type of every value, one entry per local class and C class. `O(1)` per lookup.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CTypeFacts {
    by_value: IdVec<ValueId, EntryId>,
    entries: Vec<CTypeEntry>,
}

impl Default for CTypeFacts {
    fn default() -> Self {
        Self {
            by_value: IdVec::filled(0, EntryId(0)),
            entries: Vec::new(),
        }
    }
}

impl CTypeFacts {
    /// The type each promoted frame slot is declared at, by entry offset, where the entries of every
    /// value written to it agree on one, so `afv` reads what `pdd` declares (D876). O(V log S).
    pub fn slot_types(&self, source: &r2ssa::SsaArtifact) -> BTreeMap<i64, CTypeLike> {
        let mut agreed = BTreeMap::<i64, Option<CTypeLike>>::new();
        for value in &source.graph().values {
            let offset = (value.canonical_storage.as_ref()).and_then(r2ssa::promoted_slot_offset);
            let (Some(offset), Some(_)) = (offset, source.graph().def_inst(value.id)) else {
                continue;
            };
            let declared = self.entry(value.id).and_then(CTypeEntry::declared_type);
            (agreed.entry(offset))
                .and_modify(|held| *held = held.take().filter(|ty| Some(ty) == declared.as_ref()))
                .or_insert(declared);
        }
        (agreed.into_iter())
            .filter_map(|(offset, ty)| Some((offset, ty?)))
            .collect()
    }

    /// The entry `value` reads; `None` only where the function had no machine projection.
    pub fn entry(&self, value: ValueId) -> Option<&CTypeEntry> {
        self.entries.get(self.entry_id(value)?.0 as usize)
    }

    pub fn entry_id(&self, value: ValueId) -> Option<EntryId> {
        self.by_value.get(value).copied()
    }

    pub fn entries(&self) -> &[CTypeEntry] {
        &self.entries
    }

    /// How many values the fact covers: every value of the graph, or none.
    pub fn values(&self) -> usize {
        self.by_value.len()
    }

    /// Join and decide in one pass over the values, `O(V)`, at a listed register formal's class,
    /// else `projection`'s (the reader's own over `source`, the artifact of `seeds`).
    pub fn of(
        source: &r2ssa::SsaArtifact,
        seeds: &CTypeSeeds,
        formals: &FormalClasses,
        projection: &r2ssa::MachineProjection,
    ) -> Self {
        let graph = source.graph();
        assert_eq!(
            seeds.stated.count,
            graph.values.len(),
            "seeds of another artifact"
        );
        let width = |value| source.value_var(value).map_or(0, |var| var.size * 8);
        let mut formal = IdMap::new(graph.values.len());
        for listed in &formals.listed {
            if let r2ssa::FormalHome::Register { value, .. } = listed.home {
                formal.insert(value, listed.class);
            }
        }
        let class_of = |value| {
            if let Some(class) = formal.get(value) {
                return c_class(*class);
            }
            let projected = (projection.entity_for_output(graph, value))
                .and_then(|entity| projection.expr(entity.root()))
                .map(|expr| *expr.ty());
            c_class(projected.unwrap_or(MachineType::Integer {
                width_bits: width(value),
                signedness: MachineSignedness::Unsigned,
            }))
        };
        let body = |value, reached: bool, out: &mut Vec<Seed>| {
            out.extend(sign_seed(seeds.signs[value], width(value)));
            out.extend(seeds.pointers.get(value).filter(|_| !reached).cloned());
        };
        let joins = Joins {
            class_of: &class_of,
            local: &|value| source.facts().classes.class_of(value),
            solve: &|value| seeds.solve.get(value).copied(),
            body: &body,
        };
        joins.assemble(&seeds.stated, seeds.ptr_bits)
    }
}

/// What the solve states of each value's C type, kept on `FunctionTypeFacts` so [`CTypeFacts::of`]
/// runs only where a reader holds the projection (doc/adr-typed-spelling.md, "S0 as built", Cost).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CTypeSeeds {
    stated: Seeds,
    signs: IdVec<ValueId, Signs>,
    /// The solve's pointer of each value it types as one.
    pointers: IdMap<ValueId, Seed>,
    /// Each value's equality class in the solve.
    solve: IdMap<ValueId, u32>,
    ptr_bits: u32,
}

impl Default for CTypeSeeds {
    fn default() -> Self {
        Self {
            stated: Seeds::new(0),
            signs: IdVec::filled(0, Signs::Neither),
            pointers: IdMap::new(0),
            solve: IdMap::new(0),
            ptr_bits: 0,
        }
    }
}

impl CTypeSeeds {
    /// The formals' rows, the callee slots, the body's signs and the solve's pointers: `O(V + I)`.
    pub(crate) fn of(
        source: &r2ssa::SsaArtifact,
        solved: &crate::function_facts::SolvedFunction,
        parameters: &crate::ParameterTypes,
    ) -> Self {
        let count = source.graph().values.len();
        let mut stated = Seeds::new(count);
        stated.formals(source, parameters);
        for (value, ty, basis) in solved.evidence.stated() {
            let seed = Seed {
                ty: Some(ty.clone()),
                origin: Origin::of_row(*basis),
                own: None,
            };
            stated.add(*value, seed);
        }
        let mut signs = IdVec::filled(count, Signs::Neither);
        let mut pointers = IdMap::new(count);
        let mut solve = IdMap::new(count);
        for index in 0..count {
            let value = ValueId(index as u32);
            signs[value] = Signs::of(solved.signedness.get(value));
            if let Some(seed) = solved.evidence.value_type(value).and_then(pointer_seed) {
                pointers.insert(value, seed);
            }
            if let Some(class) = solved.evidence.class_of(value) {
                solve.insert(value, class);
            }
        }
        let ptr_bits = source
            .machine_context()
            .memory_model()
            .default_address_bits();
        Self {
            stated,
            signs,
            pointers,
            solve,
            ptr_bits,
        }
    }
}

/// What the assembly reads of each value: its class, its local class's name, its solve class, and
/// the body's seeds (told whether a stated seed reached it).
struct Joins<'a> {
    class_of: &'a dyn Fn(ValueId) -> MachineType,
    local: &'a dyn Fn(ValueId) -> ValueId,
    solve: &'a dyn Fn(ValueId) -> Option<u32>,
    body: &'a dyn Fn(ValueId, bool, &mut Vec<Seed>),
}

impl Joins<'_> {
    /// One entry per local class and C class. A stated seed reaches every value of its solve class,
    /// reduced first to one per class; a declaration binds its variable alone. `O(V + seeds)`.
    fn assemble(&self, stated: &Seeds, ptr_bits: u32) -> CTypeFacts {
        let count = stated.count;
        let mut by_solve = FxHashMap::<u32, Vec<Seed>>::default();
        for (value, seeds) in stated.by_value.iter() {
            if let Some(class) = (self.solve)(value) {
                by_solve
                    .entry(class)
                    .or_default()
                    .extend((seeds.iter().cloned()).map(|seed| Seed { own: None, ..seed }));
            }
        }
        let by_solve = (by_solve.into_iter())
            .filter_map(|(class, seeds)| Some((class, strongest(seeds)?)))
            .collect::<FxHashMap<_, _>>();
        let mut by_value = IdVec::filled(count, EntryId(0));
        let mut entries = Vec::<(MachineType, Vec<Seed>)>::new();
        let mut named = FxHashMap::<(u32, MachineType), u32>::default();
        let mut reached = rustc_hash::FxHashSet::<(u32, u32)>::default();
        for index in 0..count {
            let value = ValueId(index as u32);
            let class = (self.class_of)(value);
            let id = *named
                .entry(((self.local)(value).0, class))
                .or_insert_with(|| {
                    entries.push((class, Vec::new()));
                    entries.len() as u32 - 1
                });
            by_value[value] = EntryId(id);
            let seeds = &mut entries[id as usize].1;
            let solve = (self.solve)(value);
            let reaching = solve.and_then(|class| Some((class, by_solve.get(&class)?)));
            if let Some((class, seed)) = reaching
                && reached.insert((id, class))
            {
                seeds.push(seed.clone());
            }
            let stated = stated.by_value.get(value).into_iter().flatten();
            seeds.extend((stated.filter(|seed| seed.own.is_some() || reaching.is_none())).cloned());
            (self.body)(value, reaching.is_some(), seeds);
        }
        let entries = (entries.into_iter())
            .map(|(class, seeds)| decide(class, seeds, ptr_bits))
            .collect();
        CTypeFacts { by_value, entries }
    }
}

/// Where a seed's type comes from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Origin {
    Dwarf,
    CitedRow,
    Interface(Basis),
    Body(Basis),
}

impl Origin {
    /// What a declaration's row on `basis` is: the program's DWARF, a cited row, else an interface.
    const fn of_row(basis: Basis) -> Self {
        match basis {
            Basis::DebugInfo => Self::Dwarf,
            Basis::Declared => Self::CitedRow,
            basis => Self::Interface(basis),
        }
    }

    const fn basis(self) -> Basis {
        match self {
            Self::Dwarf => Basis::DebugInfo,
            Self::CitedRow => Basis::Declared,
            Self::Interface(basis) | Self::Body(basis) => basis,
        }
    }

    const fn stated(self) -> CTypeBasis {
        match self {
            Self::Dwarf => CTypeBasis::Dwarf,
            Self::CitedRow => CTypeBasis::CitedRow,
            Self::Interface(basis) => CTypeBasis::Interface(basis),
            Self::Body(basis) => CTypeBasis::Body(basis),
        }
    }
}

/// One source's type for a value; `None` where the source itself disagrees (both signs seeded).
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seed {
    ty: Option<CTypeLike>,
    origin: Origin,
    /// The variable's own declaration where it is the type, which a use of it does not refine.
    own: Option<Declaration>,
}

/// The stated seeds by value over the function's `count` values, before they reach the solve's
/// classes.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Seeds {
    count: usize,
    by_value: IdMap<ValueId, Vec<Seed>>,
}

impl Seeds {
    fn new(count: usize) -> Self {
        let by_value = IdMap::new(count);
        Self { count, by_value }
    }

    fn add(&mut self, value: ValueId, seed: Seed) {
        if seed.ty.as_ref().is_none_or(states_a_type) {
            (self.by_value.get_or_insert_with(value, Vec::new)).push(seed);
        }
    }

    /// Each register formal's row that states a type or a pointer.
    fn formals(&mut self, source: &r2ssa::SsaArtifact, parameters: &crate::ParameterTypes) {
        for (index, formal) in &source.facts().boundaries.parameters {
            let (Some(value), Some(row)) = (formal.value(), parameters.row(*index as usize)) else {
                continue;
            };
            let ty = row.ty.spelled();
            // A width states nothing, and a row resting on the solve repeats the solve's own seed.
            let read =
                matches!(ty.unaliased(), CTypeLike::Pointer(_)) && row.ty.basis() != Basis::Solved;
            if !row.ty.is_declared() && !read {
                continue;
            }
            let seed = Seed {
                ty: Some(ty.clone()),
                origin: Origin::of_row(row.ty.basis()),
                own: row.ty.printed().declaration(),
            };
            self.add(value, seed);
        }
    }
}

/// Which signs the body's operations seed on a value.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Signs {
    Neither,
    Signed,
    Unsigned,
    Both,
}

impl Signs {
    fn of(
        evidence: Option<&std::collections::BTreeSet<crate::signedness::ScalarSignednessEvidence>>,
    ) -> Self {
        use crate::signedness::ScalarSignednessEvidence::{Signed, Unsigned};
        let has = |kind| evidence.is_some_and(|set| set.contains(&kind));
        match (has(Signed), has(Unsigned)) {
            (true, true) => Self::Both,
            (true, false) => Self::Signed,
            (false, true) => Self::Unsigned,
            (false, false) => Self::Neither,
        }
    }
}

/// The sign the body's operations seed on an integer `bits` wide; both kinds disagree.
fn sign_seed(signs: Signs, bits: u32) -> Option<Seed> {
    let ty = match signs {
        Signs::Both => None,
        Signs::Signed => Some(CTypeLike::int(bits)),
        Signs::Unsigned => Some(CTypeLike::uint(bits)),
        Signs::Neither => return None,
    };
    let origin = Origin::Body(Basis::Decoded);
    CTypeLike::is_integer_width(bits).then_some(Seed {
        ty,
        origin,
        own: None,
    })
}

/// The solve's pointer, where no stated seed reached the value (the solve read it from that).
fn pointer_seed(ty: &CTypeLike) -> Option<Seed> {
    matches!(ty.unaliased(), CTypeLike::Pointer(_)).then(|| Seed {
        ty: Some(ty.clone()),
        origin: Origin::Body(Basis::Solved),
        own: None,
    })
}

/// Whether a seed's type says more than a width: the unproven carrier, `Unknown`, `void` and an
/// unnamed integer of no sign say nothing.
fn states_a_type(ty: &CTypeLike) -> bool {
    let signless = matches!(
        ty,
        CTypeLike::Int {
            signedness: Signedness::Unknown,
            ..
        }
    );
    !signless && !crate::is_width_only(ty) && !matches!(ty, CTypeLike::Unknown | CTypeLike::Void)
}

/// The class at its C class: an integer's sign and an address's provenance erased.
fn c_class(class: MachineType) -> MachineType {
    match class {
        MachineType::Integer { width_bits, .. } | MachineType::Address { width_bits, .. } => {
            MachineType::Integer {
                width_bits,
                signedness: MachineSignedness::Unsigned,
            }
        }
        other => other,
    }
}

/// The class's own C type: `float` or `double`, the carrier past every C integer, else the
/// unsigned integer of the width; `None` where C has none.
pub fn class_type(class: &MachineType) -> Option<CTypeLike> {
    let bits = class.width_bits();
    match class {
        MachineType::Float { .. } => {
            r2ssa::float_width_is_supported(bits).then_some(CTypeLike::Float(bits))
        }
        _ if r2ssa::carrier_width_is_supported(bits) => Some(CTypeLike::BitVector(bits)),
        _ => CTypeLike::is_integer_width(bits).then_some(CTypeLike::uint(bits)),
    }
}

/// What a class nothing types is declared at: an integer as the carrier that claims no C type,
/// any other class its own type.
fn unstated_type(class: &MachineType) -> Option<CTypeLike> {
    class_type(class).map(|ty| PrintedType::undeclared(&ty).into_ty())
}

/// Whether `ty` holds `class` (OR23): every bit pattern of the class is exactly one value of the
/// type, and C's conversions to and from the class's unsigned integer carry it unchanged.
fn holds(ty: &CTypeLike, class: &MachineType, ptr_bits: u32) -> bool {
    let bits = class.width_bits();
    match class_type(class) {
        Some(CTypeLike::Float(_)) => *ty.unaliased() == CTypeLike::Float(bits),
        Some(CTypeLike::Int { .. }) => match ty.unaliased() {
            CTypeLike::Int { bits: width, .. } => *width == bits,
            CTypeLike::Pointer(_) => bits == ptr_bits,
            // `_Bool` converts by `!= 0` (C17 6.3.1.2); an enum states no underlying type.
            _ => false,
        },
        _ => false,
    }
}

/// [`same`], or `Less` where `a` is a `void *` that is no declaration of the variable and `b` points at an
/// object, and the reverse: C converts the two (C17 6.3.2.3p1) at the outermost level alone.
fn agree(a: &Seed, b: &Seed) -> Option<Ordering> {
    let (x, y) = a.ty.as_ref().zip(b.ty.as_ref())?;
    if a.own.is_none() && void_pointer(x) && object_pointer(y) {
        Some(Ordering::Less)
    } else if b.own.is_none() && void_pointer(y) && object_pointer(x) {
        Some(Ordering::Greater)
    } else {
        same(x, y)
    }
}

/// Whether `ty` is a pointer that states no pointee: `void *`, or the unproven carrier's (D884).
fn void_pointer(ty: &CTypeLike) -> bool {
    matches!(ty.unaliased(), CTypeLike::Pointer(to)
        if crate::is_width_only(to) || *to.unaliased() == CTypeLike::Void)
}

/// Whether `ty` points at a stated object type: a target nothing resolves may be a function.
fn object_pointer(ty: &CTypeLike) -> bool {
    let CTypeLike::Pointer(to) = ty.unaliased() else {
        return false;
    };
    !crate::is_width_only(to)
        && !matches!(
            to.unaliased(),
            CTypeLike::Void | CTypeLike::Unknown | CTypeLike::Typedef { .. }
        )
}

/// Whether two sources give one type (through names, an unstated sign, pointer targets), and
/// which states more: `Greater` where `a` states a sign `b` leaves unstated; `None` disagrees.
fn same(a: &CTypeLike, b: &CTypeLike) -> Option<Ordering> {
    match (a.unaliased(), b.unaliased()) {
        (CTypeLike::Pointer(a), CTypeLike::Pointer(b)) => same(a, b),
        (
            CTypeLike::Int {
                bits: a,
                signedness: sa,
            },
            CTypeLike::Int {
                bits: b,
                signedness: sb,
            },
        ) if a == b => match (*sa, *sb) {
            (sa, sb) if sa == sb => Some(Ordering::Equal),
            (Signedness::Unknown, _) => Some(Ordering::Less),
            (_, Signedness::Unknown) => Some(Ordering::Greater),
            _ => None,
        },
        (a, b) => (a == b).then_some(Ordering::Equal),
    }
}

/// The meet of the strongest grade's seeds, or a disagreeing one (`ty` `None`) where two of them
/// disagree; `None` where there is no seed. Independent of the seeds' order. `O(seeds)`.
fn strongest(seeds: Vec<Seed>) -> Option<Seed> {
    let grade = seeds.iter().map(|seed| seed.origin.basis().grade()).min()?;
    (seeds.into_iter())
        .filter(|seed| seed.origin.basis().grade() == grade)
        .reduce(meet)
}

/// Two seeds as one, commutative and associative, so the order of seeds is not the answer's
/// (doc/adr-typed-spelling.md, "S0 as built", Meet).
fn meet(a: Seed, b: Seed) -> Seed {
    let order = agree(&a, &b);
    // The declaration stays only with the type it states.
    let own = match order {
        Some(Ordering::Greater) => a.own,
        Some(Ordering::Less) => b.own,
        Some(Ordering::Equal) | None => a.own.or(b.own),
    };
    let key = |seed: &Seed| (seed.ty.clone(), Reverse((seed.origin.basis(), seed.origin)));
    let tie = |a: &Seed, b: &Seed| key(a).cmp(&key(b));
    let met = match order {
        Some(Ordering::Equal) => std::cmp::max_by(a, b, tie),
        Some(Ordering::Greater) => a,
        Some(Ordering::Less) => b,
        None => Seed {
            ty: None,
            origin: a.origin.min(b.origin),
            own,
        },
    };
    Seed { own, ..met }
}

/// The entry of one class from its seeds: the strongest grade, unless its sources disagree,
/// and only where the type holds the class. `O(seeds)`.
fn decide(class: MachineType, seeds: Vec<Seed>, ptr_bits: u32) -> CTypeEntry {
    let fallback = |cause| CTypeEntry {
        class,
        spelled: unstated_type(&class),
        basis: CTypeBasis::ClassAtWidth(cause),
        own: None,
    };
    let (chosen, origin, own) = match strongest(seeds) {
        None => return fallback(ClassAtWidthCause::Unstated),
        Some(Seed { ty: None, .. }) => return fallback(ClassAtWidthCause::Conflict),
        Some(Seed {
            ty: Some(chosen),
            origin,
            own,
        }) => (chosen, origin, own),
    };
    if !holds(&chosen, &class, ptr_bits) {
        return fallback(ClassAtWidthCause::NotHeld {
            refused: chosen,
            basis: origin.basis(),
        });
    }
    CTypeEntry {
        class,
        spelled: Some(chosen),
        basis: origin.stated(),
        own,
    }
}

#[cfg(test)]
mod tests;
