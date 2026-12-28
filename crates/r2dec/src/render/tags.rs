//! D4: each struct and union tag a staged rendering spells, defined once at the layout the declared
//! graph states, else declared incomplete behind a pointer (doc/adr-decompiler-rewrite.md).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use super::{RenderInput, calls, globals::c_identifier_for_data_symbol};
use r2ssa::AggregateName;

use crate::ast::{CAggregateDef, CFunction, CType};

/// Each record the unit defines: whether it is a union, and its members as spelled.
type Defined = BTreeMap<AggregateName, (bool, Vec<(CType, String)>)>;

/// The tags one function's declared types let the unit define, with each one's members as spelled.
pub(super) struct Tags {
    /// Each definable tag as r2types states it, which a callee's own graph must state alike.
    stated: BTreeMap<AggregateName, r2types::AggregateDefinition>,
    defined: Defined,
    /// Each tag the declared graph states, laid out or not, as a union or not: a pointer may name it.
    declarable: BTreeMap<AggregateName, bool>,
    /// Each tag any graph of the unit states, as a union or not; `None` where two disagree.
    kinds: BTreeMap<AggregateName, Option<bool>>,
    /// The names the unit's functions and objects take, which no typedef may (C17 6.2.3).
    ordinary: BTreeSet<String>,
    /// The tags a pointer asked for whose kinds disagree, so it was spelled at its class.
    refused: RefCell<BTreeSet<String>>,
    /// The pointer width a callee graph's layouts are read at.
    ptr_bits: u32,
}

impl Tags {
    /// Still reconciled here: members are spelled by `calls::spellable`, a type choice that moves to
    /// r2types with D779's S2 and D713, and this layout fact with it (ROADMAP D780).
    pub(super) fn of(input: &RenderInput<'_>) -> Self {
        let callees = input.callee_type_graphs().collect::<Vec<_>>();
        let (graph, inferred) = (input.type_graph(), &input.records().definitions);
        let own = super::rendered_name_of(input.name(), input.function().cfg().entered_at());
        let resolution = input.callee_resolution();
        let named = resolution.map(|resolution| resolution.by_key.values());
        let ordinary = ordinary_names(own, named, input.data_symbols().values());
        Self::of_parts(graph, inferred, &callees, ordinary, input.ptr_bits())
    }

    #[cfg(test)]
    fn of_graph(graph: Option<&r2ssa::SourceTypeGraph>) -> Self {
        Self::of_parts(graph, &BTreeMap::new(), &[], BTreeSet::new(), 64)
    }

    /// The greatest set of laid-out aggregates whose members name only tags in the set or, behind a
    /// pointer, tags the graph states (doc/adr-aggregates.md); one round per aggregate at most.
    fn of_parts(
        graph: Option<&r2ssa::SourceTypeGraph>,
        inferred: &BTreeMap<String, r2types::AggregateDefinition>,
        callees: &[&r2ssa::SourceTypeGraph],
        ordinary: BTreeSet<String>,
        ptr_bits: u32,
    ) -> Self {
        let declared = (graph.iter())
            .flat_map(|graph| r2types::AggregateDefinitions::of(graph, ptr_bits).into_iter());
        // A declared tag of the same name wins: it comes last.
        let stated = (inferred.iter())
            .map(|(tag, definition)| (AggregateName::Tag(tag.clone()), definition.clone()))
            .chain(declared)
            .collect::<BTreeMap<_, _>>();
        let laid = (stated.iter()).map(|(name, definition)| (name, definition.is_union));
        let kinds = unit_kinds(
            (graph.iter().chain(callees))
                .flat_map(|graph| stated_tags(graph))
                .chain(laid),
        );
        // A pointer may name a tag any graph of the unit states: a callee's extern declares it.
        let declarable = (graph
            .iter()
            .chain(callees)
            .flat_map(|graph| stated_tags(graph)))
        .filter(|(name, is_union)| {
            spells(name, &ordinary) && kinds.get(*name) == Some(&Some(*is_union))
        })
        .map(|(name, is_union)| (name.clone(), is_union))
        .collect::<BTreeMap<_, _>>();
        let mut candidates = (stated.iter())
            .filter(|(name, _)| spells(name, &ordinary))
            .map(|(name, definition)| (name.clone(), definition.is_union))
            .collect::<BTreeMap<_, _>>();
        let defined = loop {
            let mut defined = (stated.iter())
                .filter(|(name, _)| candidates.contains_key(*name))
                .filter_map(|(name, definition)| {
                    let spelled = (&candidates, &declarable);
                    let members = spelled_members(&definition.members, spelled)?;
                    Some((name.clone(), (definition.is_union, members)))
                })
                .collect::<BTreeMap<_, _>>();
            keep_orderable(&mut defined);
            if defined.len() == candidates.len() {
                break defined;
            }
            candidates = (defined.iter())
                .map(|(name, (is_union, _))| (name.clone(), *is_union))
                .collect();
        };
        for (name, definition) in undefined(&stated, &defined) {
            let members = &definition.members;
            r2il::refusal_evidence!(
                "tag-undefined",
                "{name:?}: a member is unspelled: {members:?}"
            );
        }
        Self {
            stated,
            defined,
            declarable,
            kinds,
            ordinary,
            refused: RefCell::default(),
            ptr_bits,
        }
    }

    /// Whether the unit defines tag `name` as a union (`is_union`) or a struct.
    pub(super) fn defines(&self, name: &AggregateName, is_union: bool) -> bool {
        (self.defined.get(name)).is_some_and(|(defined, _)| *defined == is_union)
    }

    /// Whether a pointer in this unit may name tag `name`: the unit defines it so, or defines no
    /// tag of that name and the declared graph states it, so [`Self::definitions`] declares it.
    pub(super) fn names(&self, name: &AggregateName, is_union: bool) -> bool {
        match self.defined.get(name) {
            Some((defined, _)) => *defined == is_union,
            None => self.one_kind(name, is_union) && self.declarable.get(name) == Some(&is_union),
        }
    }

    /// Whether a callee's declaration may name tag `name` behind a pointer: the unit lays it out
    /// as `graph` does, or defines no tag of that name and `graph` states it. O(`graph`'s tags).
    pub(super) fn declares(
        &self,
        name: &AggregateName,
        is_union: bool,
        graph: Option<&r2ssa::SourceTypeGraph>,
    ) -> bool {
        self.agrees(name, is_union, graph)
            || (self.may_declare(name, is_union)
                && graph.is_some_and(|graph| {
                    stated_tags(graph).any(|stated| stated == (name, is_union))
                }))
    }

    /// Whether a callee's projection may name tag `name` behind a pointer: the unit lays it out as
    /// `graph` does, or defines no tag of that name, so a declaration of it names the callee's (W46).
    pub(super) fn admits(
        &self,
        name: &AggregateName,
        is_union: bool,
        graph: Option<&r2ssa::SourceTypeGraph>,
    ) -> bool {
        self.agrees(name, is_union, graph) || self.may_declare(name, is_union)
    }

    /// Whether the unit may declare `name` incomplete: a record it does not define, of one kind.
    fn may_declare(&self, name: &AggregateName, is_union: bool) -> bool {
        spells(name, &self.ordinary)
            && !self.defined.contains_key(name)
            && self.one_kind(name, is_union)
    }

    /// Whether every graph of the unit that states tag `name` states it as `is_union`; a tag two
    /// state as different kinds is recorded, since no one declaration of it is C.
    fn one_kind(&self, name: &AggregateName, is_union: bool) -> bool {
        match self.kinds.get(name) {
            None => true,
            Some(Some(kind)) => *kind == is_union,
            Some(None) => {
                self.refused
                    .borrow_mut()
                    .insert(name.identifier().to_owned());
                false
            }
        }
    }

    /// The tags a pointer named whose kinds the unit's graphs disagree on, by name.
    pub(super) fn conflicting(&self) -> Vec<String> {
        self.refused.borrow().iter().cloned().collect()
    }

    /// Whether `graph`, a callee's own, lays tag `name` out as the unit defines it.
    fn agrees(
        &self,
        name: &AggregateName,
        is_union: bool,
        graph: Option<&r2ssa::SourceTypeGraph>,
    ) -> bool {
        self.defines(name, is_union)
            && graph.is_some_and(|graph| {
                r2types::AggregateDefinitions::one(graph, name, self.ptr_bits).as_ref()
                    == self.stated.get(name)
            })
    }

    /// The definitions `c` needs: every tag it spells and every tag those hold, each once; a tag
    /// a member holds by value stands before its holder, and ties go by name.
    pub(super) fn definitions(&self, c: &CFunction) -> Vec<CAggregateDef> {
        let mut spelled = BTreeMap::new();
        // A tag only a callee's projection names, behind a pointer: declared, never laid out.
        let mut declared = BTreeMap::new();
        let mut pending = Vec::new();
        c.visit_types(&mut |ty| pending.push(ty.clone()));
        pending.extend(
            c.extern_objects
                .iter()
                .filter_map(|object| (object.type_fact.as_ref()).map(|fact| fact.ty.clone())),
        );
        while let Some(ty) = pending.pop() {
            let Some((name, is_union)) = tag_of(&ty, &mut pending) else {
                continue;
            };
            if self.defines(&name, is_union)
                && let Some((_, members)) = self.defined.get(&name)
                && spelled.insert(name.clone(), is_union).is_none()
            {
                pending.extend(members.iter().map(|(ty, _)| ty.clone()));
            } else if !self.defined.contains_key(&name) {
                declared.insert(name, is_union);
            }
        }
        let mut placed = BTreeSet::new();
        let mut ordered = (declared.into_iter())
            .map(|(name, is_union)| CAggregateDef {
                is_union,
                name,
                members: Vec::new(),
            })
            .collect::<Vec<_>>();
        for name in spelled.keys() {
            self.place(name, &spelled, &mut placed, &mut ordered);
        }
        ordered
    }

    /// `name` after every record its members need complete or declared by a typedef; `of_parts` left
    /// no cycle of those, and a by-value cycle has no layout, so the walk ends.
    fn place(
        &self,
        name: &AggregateName,
        spelled: &BTreeMap<AggregateName, bool>,
        placed: &mut BTreeSet<AggregateName>,
        ordered: &mut Vec<CAggregateDef>,
    ) {
        // One the unit only declares stands ahead of every definition already.
        let Some((_, members)) = self.defined.get(name) else {
            return;
        };
        if !placed.insert(name.clone()) {
            return;
        }
        for (ty, _) in members {
            let mut before = Vec::new();
            needed_before(ty, true, &mut before);
            for needed in before {
                self.place(needed, spelled, placed, ordered);
            }
        }
        ordered.push(CAggregateDef {
            is_union: spelled[name],
            name: name.clone(),
            members: members.clone(),
        });
    }
}

/// Each of `members` as the definition spells it, where every one is spelled.
fn spelled_members(
    members: &[(r2types::PrintedType, String)],
    (defined, declarable): (
        &BTreeMap<AggregateName, bool>,
        &BTreeMap<AggregateName, bool>,
    ),
) -> Option<Vec<(CType, String)>> {
    (members.iter())
        .map(|(ty, member)| {
            let spelled = spelled_member(ty.ty(), defined, declarable)?;
            Some((spelled, member.clone()))
        })
        .collect()
}

/// A member's type as the definition spells it: a spelled array, a defined tag by value, a pointer
/// to tags defined or `declarable`, or `void *` for one to an opaque name (D332, D256).
fn spelled_member(
    ty: &CType,
    defined: &BTreeMap<AggregateName, bool>,
    declarable: &BTreeMap<AggregateName, bool>,
) -> Option<CType> {
    match ty {
        CType::Array(element, Some(length)) => Some(CType::Array(
            Box::new(spelled_member(element, defined, declarable)?),
            Some(*length),
        )),
        CType::Struct(tag) => (defined.get(tag) == Some(&false)).then(|| ty.clone()),
        CType::Union(tag) => (defined.get(tag) == Some(&true)).then(|| ty.clone()),
        _ => calls::spellable(ty, &|tag, is_union| match defined.get(tag) {
            Some(defined) => *defined == is_union,
            None => declarable.get(tag) == Some(&is_union),
        })
        .or_else(|| calls::undefined_record_pointer(ty))
        .or_else(|| calls::untagged_pointer(ty)),
    }
}

/// Each laid-out record the unit cannot define: a member is unspelled, or needs one with no order.
fn undefined<'s, T>(
    stated: &'s BTreeMap<AggregateName, r2types::AggregateDefinition>,
    defined: &'s BTreeMap<AggregateName, T>,
) -> impl Iterator<Item = (&'s AggregateName, &'s r2types::AggregateDefinition)> {
    (stated.iter()).filter(|(name, _)| !defined.contains_key(*name))
}

/// The struct and union tags `graph` states, laid out or not, whose name C spells, each as a union
/// or not. O(types + tags).
fn stated_tags(graph: &r2ssa::SourceTypeGraph) -> impl Iterator<Item = (&AggregateName, bool)> {
    let laid_out = graph.aggregates().iter().filter_map(|layout| {
        let ty = (graph.types().get(usize::try_from(layout.type_id()).ok()?))
            .filter(|ty| ty.id() == layout.type_id())?;
        match ty.kind() {
            r2ssa::SourceTypeKind::Struct { .. } => Some((layout.name(), false)),
            r2ssa::SourceTypeKind::Union { .. } => Some((layout.name(), true)),
            _ => None,
        }
    });
    let opaque = (graph.opaque_tags().iter()).filter_map(|tag| match tag.keyword() {
        r2ssa::SourceTagKeyword::Struct => Some((tag.name(), false)),
        r2ssa::SourceTagKeyword::Union => Some((tag.name(), true)),
        _ => None,
    });
    (laid_out.chain(opaque)).filter(|(name, _)| is_identifier(name.identifier()))
}

/// Each tag `stated` names, as a union or not; `None` where two statements disagree.
fn unit_kinds<'g>(
    stated: impl Iterator<Item = (&'g AggregateName, bool)>,
) -> BTreeMap<AggregateName, Option<bool>> {
    let mut kinds = BTreeMap::<AggregateName, Option<bool>>::new();
    for (name, is_union) in stated {
        let kind = kinds.entry(name.clone()).or_insert(Some(is_union));
        if *kind != Some(is_union) {
            *kind = None;
        }
    }
    kinds
}

/// The names the unit's functions and objects take, as each prints: `tab.0` is `tab_0`.
fn ordinary_names<'n>(
    own: String,
    callees: Option<impl Iterator<Item = &'n r2types::CalleeIdentity>>,
    objects: impl Iterator<Item = &'n String>,
) -> BTreeSet<String> {
    std::iter::once(own)
        .chain((callees.into_iter().flatten()).filter_map(calls::printed_name))
        .chain(objects.map(|symbol| c_identifier_for_data_symbol(symbol)))
        .collect()
}

/// Whether the unit can declare `name`: an identifier, and for a typedef one that no header, no
/// keyword and none of the unit's `ordinary` names takes.
fn spells(name: &AggregateName, ordinary: &BTreeSet<String>) -> bool {
    let free = |name: &String| {
        !r2types::spells_its_structure(name)
            && super::values::spells_an_identifier(name)
            && !ordinary.contains(name)
    };
    match name {
        AggregateName::Tag(tag) => is_identifier(tag),
        AggregateName::Typedef(name) => is_identifier(name) && free(name),
    }
}

/// Whether `name` is a C identifier: letters, digits and `_`, not led by a digit.
fn is_identifier(name: &str) -> bool {
    !name.starts_with(|c: char| c.is_ascii_digit())
        && !name.is_empty()
        && (name.chars()).all(|c| c.is_ascii_alphanumeric() || c == '_')
}

/// The tag `ty` names, if it is one; a type around one queues what it wraps.
pub(super) fn tag_of(ty: &CType, pending: &mut Vec<CType>) -> Option<(AggregateName, bool)> {
    match ty {
        CType::Struct(name) => Some((name.clone(), false)),
        CType::Union(name) => Some((name.clone(), true)),
        CType::Array(inner, _)
        | CType::Pointer(inner)
        | CType::Const(inner)
        | CType::UnprototypedFunction(inner)
        | CType::Typedef { ty: inner, .. } => {
            pending.push(inner.as_ref().clone());
            None
        }
        CType::Function { ret, params } => {
            pending.push(ret.as_ref().clone());
            pending.extend(params.iter().cloned());
            None
        }
        _ => None,
    }
}

/// The records `ty` needs placed before it: one held by value, and one a typedef names anywhere,
/// since the name is undeclared until its definition.
fn needed_before<'t>(ty: &'t CType, by_value: bool, out: &mut Vec<&'t AggregateName>) {
    match ty {
        CType::Struct(name) | CType::Union(name) => {
            if by_value || matches!(name, AggregateName::Typedef(_)) {
                out.push(name);
            }
        }
        CType::Array(inner, _) | CType::Const(inner) => needed_before(inner, by_value, out),
        CType::Pointer(inner) | CType::UnprototypedFunction(inner) => {
            needed_before(inner, false, out)
        }
        CType::Function { ret, params } => {
            needed_before(ret, false, out);
            (params.iter()).for_each(|param| needed_before(param, false, out));
        }
        _ => {}
    }
}

/// Keeps the definitions that have an order, each after the ones it needs: two units' records can
/// need each other first, and no such name is laid out.
fn keep_orderable(defined: &mut Defined) {
    // `retain` visits in key order, as `orderable` indexes.
    let mut kept = orderable(defined, needed_by).into_iter();
    defined.retain(|_, _| kept.next() == Some(true));
}

/// The records `members` need placed before their holder, one per mention.
fn needed_by(members: &[(CType, String)]) -> Vec<&AggregateName> {
    let mut before = Vec::new();
    (members.iter()).for_each(|(ty, _)| needed_before(ty, true, &mut before));
    before
}

/// Whether each of `defined`, in key order, can follow all `needed` names of it (Kahn): a record in
/// or behind a cycle never becomes ready. O((definitions + dependencies) log definitions).
fn orderable<'d>(
    defined: &'d Defined,
    mut needed: impl FnMut(&'d [(CType, String)]) -> Vec<&'d AggregateName>,
) -> Vec<bool> {
    let at = (defined.keys().zip(0..)).collect::<BTreeMap<_, usize>>();
    let mut waits = vec![0_usize; defined.len()];
    let mut holders = vec![Vec::new(); defined.len()];
    for (holder, (_, members)) in defined.values().enumerate() {
        // A name the unit does not define stands ahead of every definition.
        for record in (needed(members).into_iter()).filter_map(|name| at.get(name)) {
            waits[holder] += 1;
            holders[*record].push(holder);
        }
    }
    let mut kept = waits.iter().map(|waits| *waits == 0).collect::<Vec<_>>();
    let mut ready = (0..kept.len()).filter(|at| kept[*at]).collect::<Vec<_>>();
    // Ends: a record is pushed once, when its last dependency is placed.
    while let Some(record) = ready.pop() {
        for holder in std::mem::take(&mut holders[record]) {
            waits[holder] -= 1;
            if waits[holder] == 0 {
                kept[holder] = true;
                ready.push(holder);
            }
        }
    }
    kept
}

#[cfg(test)]
mod tests {
    use super::{Defined, Tags, keep_orderable, needed_by, orderable, spells, undefined};
    use crate::ast::CType;
    use r2ssa::AggregateName;
    use std::collections::BTreeSet;

    /// `struct node` laid out as `{int32_t a; int32_t b;}` and, where `twice`, also as `{int64_t x;}`.
    fn nodes(twice: bool) -> r2ssa::SourceTypeGraph {
        let node = |id| r2ssa::SourceTypeKind::Struct { aggregate_id: id };
        let mut types = vec![
            r2ssa::SourceType::new(0, node(0), 64, 32),
            r2ssa::SourceType::new(1, r2ssa::SourceTypeKind::SignedInteger, 32, 32),
            r2ssa::SourceType::new(2, r2ssa::SourceTypeKind::SignedInteger, 64, 64),
        ];
        let mut layouts = vec![r2ssa::SourceAggregateLayout::new(
            0,
            0,
            64,
            32,
            AggregateName::tag("node"),
            [
                r2ssa::SourceAggregateMember::new(0, 1, 0, 32, "a"),
                r2ssa::SourceAggregateMember::new(1, 1, 32, 32, "b"),
            ],
        )];
        if twice {
            types.push(r2ssa::SourceType::new(3, node(1), 64, 64));
            layouts.push(r2ssa::SourceAggregateLayout::new(
                1,
                3,
                64,
                64,
                AggregateName::tag("node"),
                [r2ssa::SourceAggregateMember::new(0, 2, 0, 64, "x")],
            ));
        }
        r2ssa::SourceTypeGraph::new(types, layouts).expect("a node graph")
    }

    /// One spelling naming two layouts names no one layout: the tag is neither defined nor spelled.
    #[test]
    fn a_tag_two_layouts_share_is_not_defined() {
        let once = nodes(false);
        assert!(Tags::of_graph(Some(&once)).defines(&AggregateName::tag("node"), false));
        let twice = nodes(true);
        let tags = Tags::of_graph(Some(&twice));
        assert!(!tags.defines(&AggregateName::tag("node"), false));
        assert!(!tags.agrees(&AggregateName::tag("node"), false, Some(&twice)));
        // A callee's graph agrees only where it lays the tag out alike.
        let own = Tags::of_graph(Some(&once));
        assert!(own.agrees(&AggregateName::tag("node"), false, Some(&once)));
        assert!(!own.agrees(&AggregateName::tag("node"), false, Some(&twice)));
        assert!(!own.agrees(&AggregateName::tag("node"), false, None));
    }

    /// `typedef struct pool { lock *made; int32_t size; } pool;` where `lock` names `struct lock_s`,
    /// which the graph states and never lays out (pigz's `free_pool`).
    fn pool() -> r2ssa::SourceTypeGraph {
        let parts = r2ssa::SourceTypeGraphParts {
            types: vec![
                r2ssa::SourceType::new(
                    0,
                    r2ssa::SourceTypeKind::Struct { aggregate_id: 0 },
                    128,
                    64,
                ),
                r2ssa::SourceType::new(1, r2ssa::SourceTypeKind::Opaque { tag_id: 0 }, 0, 0),
                r2ssa::SourceType::new(
                    2,
                    r2ssa::SourceTypeKind::Pointer {
                        target_type_id: 1,
                        const_target: false,
                    },
                    64,
                    64,
                ),
                r2ssa::SourceType::new(3, r2ssa::SourceTypeKind::SignedInteger, 32, 32),
            ],
            aggregates: vec![r2ssa::SourceAggregateLayout::new(
                0,
                0,
                128,
                64,
                AggregateName::tag("pool"),
                [
                    r2ssa::SourceAggregateMember::new(0, 2, 0, 64, "made"),
                    r2ssa::SourceAggregateMember::new(1, 3, 64, 32, "size"),
                ],
            )],
            opaque_tags: vec![r2ssa::SourceOpaqueTag::new(
                0,
                r2ssa::SourceTagKeyword::Struct,
                AggregateName::tag("lock_s"),
            )],
            aliases: vec![
                r2ssa::SourceTypeAlias::new("lock".to_owned(), 1),
                r2ssa::SourceTypeAlias::new("pool".to_owned(), 0),
            ],
            ..r2ssa::SourceTypeGraphParts::default()
        };
        r2ssa::SourceTypeGraph::from_parts(parts).expect("a pool graph")
    }

    /// `left` points at `right` and `right` at `left`, each named only by a typedef, as a shadowed
    /// name can make them: neither can be defined first, so both are declared and not laid out.
    #[test]
    fn two_typedef_records_that_need_each_other_first_are_declared_only() {
        let record = |id| r2ssa::SourceTypeKind::Struct { aggregate_id: id };
        let pointer = |to| r2ssa::SourceTypeKind::Pointer {
            target_type_id: to,
            const_target: false,
        };
        let types = [record(0), record(1), pointer(1), pointer(0)];
        let types = (0..)
            .zip(types)
            .map(|(id, kind)| r2ssa::SourceType::new(id, kind, 64, 64));
        let name = |name: &str| AggregateName::Typedef(name.to_owned());
        let layout = |id, called: &str, to| {
            let member = r2ssa::SourceAggregateMember::new(0, to, 0, 64, "other");
            r2ssa::SourceAggregateLayout::new(id, id, 64, 64, name(called), [member])
        };
        let layouts = [layout(0, "left", 2), layout(1, "right", 3)];
        let graph = r2ssa::SourceTypeGraph::new(types, layouts).expect("a graph");
        let tags = Tags::of_graph(Some(&graph));
        for name in [name("left"), name("right")] {
            assert!(!tags.defines(&name, false), "{name:?}");
            assert!(tags.names(&name, false), "{name:?}");
        }
    }

    /// Records named only by typedefs, each holding a pointer to every one it needs.
    fn needing(records: &[(usize, &[usize])]) -> Defined {
        let name = |id: &usize| AggregateName::Typedef(format!("r{id:04}"));
        let member = |id| {
            let pointee = CType::Struct(name(id));
            (CType::Pointer(Box::new(pointee)), format!("m{id}"))
        };
        (records.iter())
            .map(|(id, needs)| (name(id), (false, needs.iter().map(member).collect())))
            .collect()
    }

    /// The ids of the records `keep_orderable` leaves defined.
    fn kept(records: &[(usize, &[usize])]) -> Vec<usize> {
        let mut defined = needing(records);
        keep_orderable(&mut defined);
        (records.iter().map(|(id, _)| *id))
            .filter(|id| defined.contains_key(&AggregateName::Typedef(format!("r{id:04}"))))
            .collect()
    }

    /// A record is laid out where all it needs can stand first: one that needs itself, one of a
    /// cycle, and one behind a cycle cannot; a name the unit does not define is no obstacle.
    #[test]
    fn a_record_in_or_behind_a_cycle_has_no_order() {
        assert_eq!(kept(&[(0, &[0]), (1, &[])]), [1]);
        assert_eq!(kept(&[(0, &[1]), (1, &[0]), (2, &[0, 3]), (3, &[])]), [3]);
        // `1` and `2` need `3`, `0` needs both, `4` names `3` twice and `9` is not defined.
        let diamond: [(usize, &[usize]); 5] =
            [(0, &[1, 2]), (1, &[3]), (2, &[3]), (3, &[9]), (4, &[3, 3])];
        assert_eq!(kept(&diamond), [0, 1, 2, 3, 4]);
    }

    /// C needs a record complete where a member holds it, and a typedef's name declared wherever a
    /// member spells it; a tag behind a pointer or in a function's type is declared by its use.
    #[test]
    fn a_member_needs_the_records_it_holds_and_the_typedefs_it_spells() {
        let tag = || CType::Struct(AggregateName::tag("tag"));
        let typedef = || CType::Union(AggregateName::Typedef("typedef".to_owned()));
        let pointer = |ty| CType::Pointer(Box::new(ty));
        let function = |ret, param| CType::Function {
            ret: Box::new(ret),
            params: vec![CType::u64(), param].into(),
        };
        let needs = |ty| {
            let members = [(ty, "m".to_owned())];
            let names = needed_by(&members);
            names
                .iter()
                .map(|name| name.identifier().to_owned())
                .collect::<Vec<_>>()
        };
        for held in [
            CType::Array(Box::new(tag()), Some(2)),
            CType::Const(Box::new(tag())),
        ] {
            assert_eq!(needs(held), ["tag"]);
        }
        for spelled in [
            pointer(CType::Array(Box::new(typedef()), Some(2))),
            pointer(CType::Const(Box::new(typedef()))),
            pointer(CType::UnprototypedFunction(Box::new(typedef()))),
        ] {
            assert_eq!(needs(spelled), ["typedef"]);
        }
        let both = function(pointer(typedef()), pointer(typedef()));
        assert_eq!(needs(pointer(both)), ["typedef", "typedef"]);
        assert!(needs(pointer(function(pointer(tag()), pointer(tag())))).is_empty());
        assert!(needs(CType::u64()).is_empty());
    }

    /// Each record of a chain is needed by the one before it, one nesting level each: its members
    /// are read once whatever the depth, where a round per level read them all each time.
    #[test]
    fn a_chain_reads_each_record_once() {
        const LENGTH: usize = 2000;
        let next = (1..=LENGTH).map(|id| [id]).collect::<Vec<_>>();
        let chain = (next.iter().enumerate())
            .map(|(id, next)| (id, next.as_slice()))
            .collect::<Vec<_>>();
        let defined = needing(&chain);
        let mut reads = 0;
        let kept = orderable(&defined, |members| {
            reads += 1;
            needed_by(members)
        });
        assert_eq!(kept, [true; LENGTH]);
        assert_eq!(reads, LENGTH);
    }

    /// The trace of what is not laid out names each stated record the unit leaves undefined, alone.
    #[test]
    fn the_records_left_undefined_are_the_stated_ones_not_defined() {
        let definition = r2types::AggregateDefinition {
            is_union: false,
            members: Vec::new(),
        };
        let name = AggregateName::tag;
        let stated = [name("a"), name("b"), name("c")].map(|name| (name, definition.clone()));
        let defined = std::collections::BTreeMap::from([(name("b"), ())]);
        let stated = std::collections::BTreeMap::from(stated);
        let left = undefined(&stated, &defined).map(|(name, _)| name.identifier());
        assert_eq!(left.collect::<Vec<_>>(), ["a", "c"]);
    }

    /// The unit declares a record by an identifier; a typedef shares its name space with keywords,
    /// headers and the unit's own functions and objects, where a tag has one of its own.
    #[test]
    fn a_typedef_name_must_be_free_where_a_tag_need_not() {
        let ordinary = BTreeSet::from(["taken".to_owned()]);
        let tag = |name: &str| spells(&AggregateName::tag(name), &ordinary);
        let typedef = |name: &str| spells(&AggregateName::Typedef(name.to_owned()), &ordinary);
        for name in ["", "1tem", "it em", "it-em"] {
            assert!(!tag(name) && !typedef(name), "{name:?}");
        }
        assert!(tag("item") && typedef("item"));
        for name in ["taken", "while", "uint32_t"] {
            assert!(tag(name) && !typedef(name), "{name:?}");
        }
    }

    /// A name is taken as it prints, whatever the binary's spelling of it.
    #[test]
    fn a_function_or_an_object_takes_the_name_it_prints() {
        let callees = ["pick.isra.0", "sym.imp.item"].map(r2types::CalleeIdentity::from_name);
        let objects = ["tab.0".to_owned(), "obj.tally".to_owned()];
        let taken = super::ordinary_names("f".to_owned(), Some(callees.iter()), objects.iter());
        let taken = taken.iter().map(String::as_str).collect::<Vec<_>>();
        assert_eq!(taken, ["f", "item", "pick_isra_0", "tab_0", "tally"]);
    }

    /// A typedef name one of the unit's functions or objects takes is not declared, so no pointer
    /// names it (C17 6.2.3).
    #[test]
    fn a_typedef_an_ordinary_name_takes_is_not_named() {
        let name = AggregateName::Typedef("item".to_owned());
        let graph = opaque(r2ssa::SourceTagKeyword::Struct, name.clone());
        let named = |ordinary| {
            let inferred = std::collections::BTreeMap::new();
            Tags::of_parts(Some(&graph), &inferred, &[], ordinary, 64).names(&name, false)
        };
        assert!(named(BTreeSet::new()));
        assert!(!named(BTreeSet::from(["item".to_owned()])));
    }

    /// A struct holding a pointer to a tag the graph states and does not lay out is defined, and
    /// the tag is declared incomplete before it; a tag the graph never states is not named.
    #[test]
    fn a_pointer_to_an_incomplete_tag_the_graph_states_is_named() {
        let graph = pool();
        let tags = Tags::of_graph(Some(&graph));
        assert!(tags.defines(&AggregateName::tag("pool"), false));
        assert!(tags.names(&AggregateName::tag("lock_s"), false));
        assert!(!tags.names(&AggregateName::tag("lock_s"), true));
        assert!(!tags.names(&AggregateName::tag("fcn_401000_arg0"), false));
        assert!(tags.declares(&AggregateName::tag("lock_s"), false, Some(&graph)));
        assert!(!tags.declares(&AggregateName::tag("lock_s"), false, None));
        let mut c = crate::ast::CFunction::new("free_pool", CType::Void);
        c.externs.push(crate::ast::CExternDecl {
            name: "drop".to_owned(),
            ret_type: CType::Void,
            params: Some(vec![CType::Pointer(Box::new(CType::Struct(
                AggregateName::tag("pool"),
            )))]),
            variadic: false,
            noreturn: false,
            address: None,
        });
        let order = (tags.definitions(&c).into_iter())
            .map(|tag| (tag.name, tag.members.len()))
            .collect::<Vec<_>>();
        assert_eq!(
            order,
            [
                (AggregateName::tag("lock_s"), 0),
                (AggregateName::tag("pool"), 2)
            ]
        );
    }

    /// i386 `struct node { int val; struct node *next; }`: `next` is 4 bytes at offset 4.
    fn node_32() -> r2ssa::SourceTypeGraph {
        let parts = r2ssa::SourceTypeGraphParts {
            types: vec![
                r2ssa::SourceType::new(
                    0,
                    r2ssa::SourceTypeKind::Struct { aggregate_id: 0 },
                    64,
                    32,
                ),
                r2ssa::SourceType::new(
                    1,
                    r2ssa::SourceTypeKind::Pointer {
                        target_type_id: 0,
                        const_target: false,
                    },
                    32,
                    32,
                ),
                r2ssa::SourceType::new(2, r2ssa::SourceTypeKind::SignedInteger, 32, 32),
            ],
            aggregates: vec![r2ssa::SourceAggregateLayout::new(
                0,
                0,
                64,
                32,
                AggregateName::tag("node"),
                [
                    r2ssa::SourceAggregateMember::new(0, 2, 0, 32, "val"),
                    r2ssa::SourceAggregateMember::new(1, 1, 32, 32, "next"),
                ],
            )],
            ..r2ssa::SourceTypeGraphParts::default()
        };
        r2ssa::SourceTypeGraph::from_parts(parts).expect("a 32-bit node graph")
    }

    /// D387: a 32-bit struct holding a pointer is laid out at the program's pointer width, so the
    /// unit defines it; read at 64 bits its 4-byte pointer member refuses the layout.
    #[test]
    fn a_struct_holding_a_pointer_is_laid_out_at_the_programs_width() {
        let graph = node_32();
        let at = |bits| {
            Tags::of_parts(
                Some(&graph),
                &std::collections::BTreeMap::new(),
                &[],
                BTreeSet::new(),
                bits,
            )
        };
        assert!(at(32).defines(&AggregateName::tag("node"), false));
        assert!(!at(64).defines(&AggregateName::tag("node"), false));
    }

    /// A graph stating only an opaque tag `item` of `keyword`, behind a pointer.
    fn opaque_item(keyword: r2ssa::SourceTagKeyword) -> r2ssa::SourceTypeGraph {
        opaque(keyword, AggregateName::tag("item"))
    }

    /// A graph stating only an opaque record `name` of `keyword`, behind a pointer.
    fn opaque(keyword: r2ssa::SourceTagKeyword, name: AggregateName) -> r2ssa::SourceTypeGraph {
        let parts = r2ssa::SourceTypeGraphParts {
            types: vec![
                r2ssa::SourceType::new(0, r2ssa::SourceTypeKind::Opaque { tag_id: 0 }, 0, 0),
                r2ssa::SourceType::new(
                    1,
                    r2ssa::SourceTypeKind::Pointer {
                        target_type_id: 0,
                        const_target: false,
                    },
                    64,
                    64,
                ),
            ],
            opaque_tags: vec![r2ssa::SourceOpaqueTag::new(0, keyword, name)],
            ..r2ssa::SourceTypeGraphParts::default()
        };
        r2ssa::SourceTypeGraph::from_parts(parts).expect("an item graph")
    }

    /// A caller's `struct item*` and a callee's `union item*` have no one declaration: neither is
    /// named, both fall to their class, and the proof line names the tag (Codex on #383).
    #[test]
    fn a_tag_two_graphs_state_as_different_kinds_is_not_named() {
        let own = opaque_item(r2ssa::SourceTagKeyword::Struct);
        let callee = opaque_item(r2ssa::SourceTagKeyword::Union);
        let alone = Tags::of_parts(
            Some(&own),
            &std::collections::BTreeMap::new(),
            &[],
            BTreeSet::new(),
            64,
        );
        assert!(alone.names(&AggregateName::tag("item"), false));
        assert!(alone.conflicting().is_empty());
        let tags = Tags::of_parts(
            Some(&own),
            &std::collections::BTreeMap::new(),
            &[&callee],
            BTreeSet::new(),
            64,
        );
        assert!(!tags.names(&AggregateName::tag("item"), false));
        assert!(!tags.declares(&AggregateName::tag("item"), true, Some(&callee)));
        assert!(!tags.admits(&AggregateName::tag("item"), true, Some(&callee)));
        assert_eq!(tags.conflicting(), ["item".to_owned()]);
    }

    /// `_M_apply`'s layout (0pack `0x48776a`): the body reads `f_8` as `const locale *`, which no
    /// declaration of this member states, so it claims no pointee and the record stays defined (D884).
    #[test]
    fn a_recovered_member_pointing_to_an_opaque_name_claims_no_pointee() {
        let locale = CType::Pointer(Box::new(CType::Const(Box::new(CType::Typedef {
            prelude: None,
            name: "locale".to_owned(),
            ty: Box::new(CType::Unknown),
        }))));
        let definition = r2types::AggregateDefinition {
            is_union: false,
            members: vec![
                (
                    r2types::PrintedType::undeclared(&CType::u8()),
                    "f_0".to_owned(),
                ),
                (r2types::PrintedType::undeclared(&locale), "f_8".to_owned()),
            ],
        };
        let inferred =
            std::collections::BTreeMap::from([("fcn_48776a_arg0".to_owned(), definition)]);
        let tags = Tags::of_parts(None, &inferred, &[], BTreeSet::new(), 64);
        assert!(tags.defines(&AggregateName::tag("fcn_48776a_arg0"), false));
        let members = &tags.defined[&AggregateName::tag("fcn_48776a_arg0")].1;
        assert_eq!(members[0].0, r2types::unproven_parameter(8));
        assert_eq!(members[1].0, r2types::unproven_pointer());
    }
}
