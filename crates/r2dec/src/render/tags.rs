//! D4: each struct and union tag a staged rendering spells, defined once at the layout the declared
//! graph states, else declared incomplete behind a pointer (doc/adr-decompiler-rewrite.md).

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};

use super::{RenderInput, calls};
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
        let ordinary = (input.name().into_iter())
            .chain(input.function_names().values().map(String::as_str))
            .chain(input.data_symbols().values().map(String::as_str))
            .map(str::to_owned)
            .collect();
        Self::of_parts(graph, inferred, &callees, (ordinary, input.ptr_bits()))
    }

    #[cfg(test)]
    fn of_graph(graph: Option<&r2ssa::SourceTypeGraph>) -> Self {
        Self::of_parts(graph, &BTreeMap::new(), &[], (BTreeSet::new(), 64))
    }

    /// The greatest set of laid-out aggregates whose members name only tags in the set or, behind a
    /// pointer, tags the graph states (doc/adr-aggregates.md); one round per aggregate at most.
    fn of_parts(
        graph: Option<&r2ssa::SourceTypeGraph>,
        inferred: &BTreeMap<String, r2types::AggregateDefinition>,
        callees: &[&r2ssa::SourceTypeGraph],
        (ordinary, ptr_bits): (BTreeSet<String>, u32),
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
        loop {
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
                trace_undefined(&stated, &defined);
                return Self {
                    stated,
                    defined,
                    declarable,
                    kinds,
                    ordinary,
                    refused: RefCell::default(),
                    ptr_bits,
                };
            }
            candidates = (defined.iter())
                .map(|(name, (is_union, _))| (name.clone(), *is_union))
                .collect();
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

/// Evidence for each laid-out tag the unit cannot define, a member of it being unspelled.
fn trace_undefined<T>(
    stated: &BTreeMap<AggregateName, r2types::AggregateDefinition>,
    defined: &BTreeMap<AggregateName, T>,
) {
    for (name, definition) in stated
        .iter()
        .filter(|(name, _)| !defined.contains_key(*name))
    {
        let members = &definition.members;
        r2il::refusal_evidence!(
            "tag-undefined",
            "{name:?}: a member is unspelled: {members:?}"
        );
    }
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
/// need each other first, and no such name is laid out. O(members) a round, one per nesting level.
fn keep_orderable(defined: &mut Defined) {
    let mut ordered = BTreeSet::new();
    loop {
        let next = (defined.iter())
            .filter(|(name, (_, members))| {
                let mut before = Vec::new();
                (members.iter()).for_each(|(ty, _)| needed_before(ty, true, &mut before));
                !ordered.contains(*name)
                    && (before.iter())
                        .all(|name| ordered.contains(*name) || !defined.contains_key(*name))
            })
            .map(|(name, _)| name.clone())
            .collect::<Vec<_>>();
        if next.is_empty() {
            break;
        }
        ordered.extend(next);
    }
    defined.retain(|name, _| ordered.contains(name));
}

#[cfg(test)]
mod tests {
    use super::Tags;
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
                (BTreeSet::new(), bits),
            )
        };
        assert!(at(32).defines(&AggregateName::tag("node"), false));
        assert!(!at(64).defines(&AggregateName::tag("node"), false));
    }

    /// A graph stating only an opaque tag `item` of `keyword`, behind a pointer.
    fn opaque_item(keyword: r2ssa::SourceTagKeyword) -> r2ssa::SourceTypeGraph {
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
            opaque_tags: vec![r2ssa::SourceOpaqueTag::new(
                0,
                keyword,
                AggregateName::tag("item"),
            )],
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
            (BTreeSet::new(), 64),
        );
        assert!(alone.names(&AggregateName::tag("item"), false));
        assert!(alone.conflicting().is_empty());
        let tags = Tags::of_parts(
            Some(&own),
            &std::collections::BTreeMap::new(),
            &[&callee],
            (BTreeSet::new(), 64),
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
        let tags = Tags::of_parts(None, &inferred, &[], (BTreeSet::new(), 64));
        assert!(tags.defines(&AggregateName::tag("fcn_48776a_arg0"), false));
        let members = &tags.defined[&AggregateName::tag("fcn_48776a_arg0")].1;
        assert_eq!(members[0].0, r2types::unproven_parameter(8));
        assert_eq!(members[1].0, r2types::unproven_pointer());
    }
}
