//! What one rendering declares and names, read off the tree it was written from.
//!
//! The emitter writes the C; this says, from the same final tree, which object
//! each declared name is and where in the program each outside name resolves.
//! Nothing here is derived a second time: a variable is a declaration the
//! emitted text contains, its kind and location are the symbol table's role
//! for it, and a link is a declaration or a program object the body names,
//! with the address the lowering resolved it to.

use std::collections::BTreeMap;

use crate::ast::{CExpr, CFunction, CStmt, CType, CalleeAddress};
use crate::symbol::{ExternalKind, SymbolId, SymbolRole};

/// Which kind of object a declared name is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VariableKind {
    /// A parameter of the function.
    Param,
    /// An object the function declares in its body, and where it comes from.
    Local(LocalOrigin),
    /// An object outside every frame the function names.
    Global,
}

/// Where a declaration in the body comes from (doc/adr-dwarf-truth.md, "A local's origin").
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LocalOrigin {
    /// A name the rendering gives a value, or a cursor it steps.
    Temporary,
    /// Bytes of the function's frame, which may hold any number of the source's locals.
    FrameRegion,
    /// A local the source declares. Only debug information states one, and no role carries it yet.
    Declared,
}

impl LocalOrigin {
    /// The origin a declaration's role proves: `O(1)`. A value promotion took out of its slot is a name
    /// like any carrier, and a parameter's role is declared by the signature, never by the body.
    const fn of(role: SymbolRole) -> Self {
        match role {
            SymbolRole::StackLocal(_) => Self::FrameRegion,
            SymbolRole::Carrier
            | SymbolRole::FrameValue(_)
            | SymbolRole::RenderCursor
            | SymbolRole::Parameter(_) => Self::Temporary,
        }
    }

    /// The label `pddj` states.
    pub const fn spelled(self) -> &'static str {
        match self {
            Self::Temporary => "temporary",
            Self::FrameRegion => "frame-region",
            Self::Declared => "declared",
        }
    }
}

/// Where a declared object lives, as far as the rendering knows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum VariableLocation {
    /// The parameter in this position of the convention's argument slots.
    Argument { slot: u32 },
    /// A frame slot at this offset from the frame base.
    Frame { offset: i64 },
    /// A program object at this address.
    Address(u64),
    /// A value the function computes, held wherever the compiler puts it.
    Carrier,
}

/// One name the rendering declares.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedVariable {
    pub name: String,
    /// The type it is declared at, as C spells it.
    pub ty: String,
    pub kind: VariableKind,
    pub location: VariableLocation,
}

/// Which kind of thing outside the function a name is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum LinkKind {
    /// A function the program defines.
    Function,
    /// A function the program imports; its address is the stub a call reaches.
    Import,
    /// A data object.
    Object,
    /// A machine operation the specification names, which C cannot state and
    /// no address in the program holds.
    Machine,
}

/// One name outside the function that the rendering refers to.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedLink {
    pub ident: String,
    pub kind: LinkKind,
    /// Where the name resolves in the program, where anything states it.
    pub addr: Option<u64>,
    /// How many bytes the object spans, where its declared type says.
    pub size: Option<u64>,
}

/// What a rendered call calls.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum CallKind {
    /// A function the program defines, by name.
    Function,
    /// A function the program imports, by name.
    Import,
    /// The function being rendered.
    Itself,
    /// Whatever a computed pointer holds.
    Pointer,
}

/// One call the rendering spells, as a linker reads it: who, and with how many arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedCall {
    pub kind: CallKind,
    pub callee: Option<String>,
    /// Where the callee resolves in the program, where a declaration states it.
    pub addr: Option<u64>,
    pub arguments: usize,
    /// How many arguments are slots the callee ignores, each its typed residual (D165).
    pub ignored: usize,
    /// Whether the declaration the call is checked against takes a variadic tail.
    pub variadic: bool,
    /// The call instruction, in the source graph.
    pub site: Option<r2ssa::InstId>,
}

/// Every call to a function the rendering spells, in the order the tree holds them; a machine
/// operation and a residual are no call.
pub(crate) fn calls(func: &CFunction) -> Vec<RenderedCall> {
    let mut found = Vec::new();
    func.visit_body_exprs(&mut |expr| {
        let CExpr::Call {
            func: callee,
            args,
            site,
        } = expr
        else {
            return;
        };
        let call =
            |kind, callee: Option<&str>, declared: Option<&crate::ast::CExternDecl>| RenderedCall {
                kind,
                callee: callee.map(str::to_owned),
                addr: declared.and_then(|declaration| declaration.address.map(CalleeAddress::get)),
                arguments: args.len(),
                ignored: args.iter().filter(|arg| is_ignored_slot(arg)).count(),
                variadic: declared.is_some_and(|declaration| declaration.variadic),
                site: *site,
            };
        match callee.unobserved() {
            CExpr::External { name, kind } => {
                let declared = func.externs.iter().find(|decl| decl.name == *name);
                let kind = match kind {
                    ExternalKind::Itself => CallKind::Itself,
                    ExternalKind::Import => CallKind::Import,
                    ExternalKind::Function => CallKind::Function,
                    _ => return,
                };
                found.push(call(kind, Some(name), declared));
            }
            _ => found.push(call(CallKind::Pointer, None, None)),
        }
    });
    found
}

/// Whether an argument is the typed residual of a slot its callee ignores.
fn is_ignored_slot(arg: &CExpr) -> bool {
    matches!(arg.unobserved(), CExpr::Cast { ty, .. } if crate::prelude::is_unread_slot(ty))
}

/// Every name the function declares: its parameters in order, then each
/// declaration in the body in the order the text writes it.
pub(crate) fn variables(func: &CFunction) -> Vec<RenderedVariable> {
    let symbols = func.symbols.borrow();
    let entry = |id: SymbolId, ty: &CType, kind: VariableKind| {
        let location = match symbols.get(id).role {
            SymbolRole::Parameter(slot) => VariableLocation::Argument { slot },
            SymbolRole::StackLocal(offset) | SymbolRole::FrameValue(offset) => {
                VariableLocation::Frame { offset }
            }
            SymbolRole::Carrier | SymbolRole::RenderCursor => VariableLocation::Carrier,
        };
        RenderedVariable {
            name: symbols.name(id).to_string(),
            ty: ty.to_string(),
            kind,
            location,
        }
    };
    let mut found = func
        .params
        .iter()
        .map(|param| entry(param.name, &param.ty, VariableKind::Param))
        .collect::<Vec<_>>();
    found.extend(locals(func).into_iter().map(|(id, ty)| {
        let origin = LocalOrigin::of(symbols.get(id).role);
        entry(id, ty, VariableKind::Local(origin))
    }));
    found.extend(
        declared_objects(func).map(|(name, address, ty)| RenderedVariable {
            name: name.to_owned(),
            ty: ty.map_or_else(|| "char[]".to_owned(), ToString::to_string),
            kind: VariableKind::Global,
            location: VariableLocation::Address(address),
        }),
    );
    found
}

/// Whether the source's local count is unknown: some local is not one the source declares.
pub(crate) fn source_local_count_unknown(func: &CFunction) -> bool {
    let symbols = func.symbols.borrow();
    (locals(func).into_iter())
        .any(|(id, _)| LocalOrigin::of(symbols.get(id).role) != LocalOrigin::Declared)
}

/// Every local the function declares, in the order the text writes them: `O(statements)`.
fn locals(func: &CFunction) -> Vec<(SymbolId, &CType)> {
    let mut found = (func.locals.iter())
        .map(|local| (local.name, &local.ty))
        .collect();
    for stmt in &func.body {
        declarations(stmt, &mut found);
    }
    found
}

/// The declarations in a statement and the statements inside it, in the
/// order the emitter writes them.
fn declarations<'f>(stmt: &'f CStmt, found: &mut Vec<(SymbolId, &'f CType)>) {
    match stmt.unobserved() {
        CStmt::Decl { ty, name, .. } => found.push((*name, ty)),
        CStmt::Block(body) => body.iter().for_each(|stmt| declarations(stmt, found)),
        CStmt::If {
            then_body,
            else_body,
            ..
        } => {
            declarations(then_body, found);
            if let Some(body) = else_body {
                declarations(body, found);
            }
        }
        CStmt::While { body, .. } | CStmt::DoWhile { body, .. } => declarations(body, found),
        CStmt::For { init, body, .. } => {
            if let Some(init) = init {
                declarations(init, found);
            }
            declarations(body, found);
        }
        CStmt::Switch { cases, default, .. } => {
            for case in cases {
                case.body.iter().for_each(|stmt| declarations(stmt, found));
            }
            for stmt in default.iter().flatten() {
                declarations(stmt, found);
            }
        }
        _ => {}
    }
}

/// The data objects the rendering declares, as the emitter declares them: a
/// name also declared as a function is that function and not an object.
fn declared_objects(func: &CFunction) -> impl Iterator<Item = (&str, u64, Option<&CType>)> {
    func.extern_objects
        .iter()
        .filter(|object| {
            !func
                .externs
                .iter()
                .any(|declaration| declaration.name == object.name)
        })
        .map(|object| {
            (
                object.name.as_str(),
                object.address,
                object.type_fact.as_ref().map(|fact| &fact.ty),
            )
        })
}

/// Every name outside the function the rendering refers to, by name.
///
/// A declared callee is a function or an import as the calls through it say,
/// and a machine operation when no call names it as either; a declared object
/// and an object the body names by address are objects, sized by their
/// declared type where it has a width.
pub(crate) fn links(func: &CFunction, pointer_bits: u32) -> Vec<RenderedLink> {
    let mut called = BTreeMap::<String, ExternalKind>::new();
    let mut objects = BTreeMap::<String, u64>::new();
    func.visit_body_exprs(&mut |expr| match expr {
        CExpr::External { name, kind } => {
            called.entry(name.clone()).or_insert(*kind);
        }
        CExpr::DataObject { address, name } => {
            objects.entry(name.clone()).or_insert(*address);
        }
        _ => {}
    });
    let mut found = BTreeMap::<String, RenderedLink>::new();
    for declaration in &func.externs {
        let kind = match called.get(&declaration.name) {
            Some(ExternalKind::Import) => LinkKind::Import,
            Some(ExternalKind::Function | ExternalKind::Global) => LinkKind::Function,
            _ if declaration.address.is_some() => LinkKind::Function,
            _ => LinkKind::Machine,
        };
        found.insert(
            declaration.name.clone(),
            RenderedLink {
                ident: declaration.name.clone(),
                kind,
                addr: declaration.address.map(CalleeAddress::get),
                size: None,
            },
        );
    }
    for (name, address, ty) in declared_objects(func) {
        found
            .entry(name.to_owned())
            .or_insert_with(|| RenderedLink {
                ident: name.to_owned(),
                kind: LinkKind::Object,
                addr: Some(address),
                size: ty
                    .and_then(|ty| r2types::declaration_type_width_bits(ty, pointer_bits))
                    .filter(|bits| bits % 8 == 0 && *bits > 0)
                    .map(|bits| u64::from(bits / 8)),
            });
    }
    for (name, address) in objects {
        found.entry(name.clone()).or_insert(RenderedLink {
            ident: name,
            kind: LinkKind::Object,
            addr: Some(address),
            size: None,
        });
    }
    found.into_values().collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A function declaring one local of `role`, in its body or in its list of locals.
    fn declaring(role: SymbolRole, in_body: bool) -> CFunction {
        let mut func = CFunction::new("f", CType::Void);
        let ty = CType::uint(32);
        let name = (func.symbols.borrow_mut()).declare("held", ty.clone(), role);
        if in_body {
            let init = None;
            func.body.push(CStmt::Decl { ty, name, init });
        } else {
            let (stack_offset, align) = (None, None);
            func.locals.push(crate::ast::CLocal {
                ty,
                name,
                stack_offset,
                align,
            });
        }
        func
    }

    /// Each local is labelled by its role, wherever it is declared, and one undeclared local leaves
    /// the source's count unknown; a parameter and an object are no local (D886).
    #[test]
    fn a_locals_origin_is_its_roles_and_one_undeclared_local_leaves_the_count_unknown() {
        let cases = [
            (SymbolRole::Carrier, LocalOrigin::Temporary),
            (SymbolRole::RenderCursor, LocalOrigin::Temporary),
            (SymbolRole::FrameValue(-8), LocalOrigin::Temporary),
            (SymbolRole::StackLocal(-8), LocalOrigin::FrameRegion),
        ];
        for (role, origin) in cases {
            for func in [declaring(role, false), declaring(role, true)] {
                let kinds: Vec<_> = variables(&func).iter().map(|held| held.kind).collect();
                assert_eq!(kinds, [VariableKind::Local(origin)], "{role:?}");
                assert!(source_local_count_unknown(&func), "{role:?}");
            }
        }

        let mut func = CFunction::new("f", CType::Void);
        assert!(!source_local_count_unknown(&func));
        let role = SymbolRole::Parameter(0);
        let name = (func.symbols.borrow_mut()).declare("arg0", CType::uint(32), role);
        func.params.push(crate::ast::CParam {
            ty: CType::uint(32),
            name,
        });
        let kinds: Vec<_> = variables(&func).iter().map(|held| held.kind).collect();
        assert_eq!(kinds, [VariableKind::Param]);
        assert!(!source_local_count_unknown(&func));
    }

    #[test]
    fn each_origin_has_its_own_label() {
        let origins = [
            LocalOrigin::Temporary,
            LocalOrigin::FrameRegion,
            LocalOrigin::Declared,
        ];
        let labels = origins.map(LocalOrigin::spelled);
        assert_eq!(labels, ["temporary", "frame-region", "declared"]);
    }
}
