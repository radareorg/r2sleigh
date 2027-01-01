//! D2's calls: one written from its callsite certificate, to the callee r2types resolved or
//! through the value an indirect call reaches (doc/adr-decompiler-rewrite.md); any other is a gap.

use r2source::{AggregateName, SourceAbove, SourceResultWidth};
use r2ssa::{
    CallSiteTransfer, CanonicalStorageId, InstId, InstPayload, MachineType, SSAOp,
    SemanticObligationInventory, SemanticObligationKind, SsaArtifact, ValueId,
};
use r2types::{CalleeClass, CalleeResolutionFacts};

use crate::ast::{BinaryOp, CExpr, CType, CallGap, CallRefusal, GapCallee};
use crate::prelude::ResidualCause;
use crate::symbol::ExternalKind;

/// Who a call reaches: a callee by name, or the function an indirect call's target value holds.
#[derive(Debug, Clone)]
pub(super) enum Callee {
    Named {
        name: String,
        kind: ExternalKind,
        address: Option<crate::ast::CalleeAddress>,
    },
    Through(ValueId),
}

/// What one call is written from.
#[derive(Debug, Clone)]
pub(super) struct CallPlan {
    pub(super) callee: Callee,
    /// Each argument and the class the callee's signature passes it in.
    pub(super) arguments: Vec<(ValueId, MachineType)>,
    /// Whether each argument is passed in the outgoing stack area, where only integer bits travel.
    pub(super) stacked: Vec<bool>,
    /// How many leading arguments the prototype names; the rest are its variadic tail.
    pub(super) fixed: usize,
    pub(super) variadic: bool,
    /// What the call leaves its caller: one value, or a pair's halves.
    pub(super) result: Option<CallResult>,
    /// How many low bytes of its one result register r2ssa states the callee's value fills.
    pub(super) width: Option<SourceResultWidth>,
    /// How many low bytes of that register r2ssa states the callee's own header fills (D1007).
    pub(super) fills: Option<u32>,
    /// The carrier's bits where the call reads no result and its boundary does not state `void`:
    /// a result no contract states is still one (S36), so its extern is never `void`.
    pub(super) unread: Option<u32>,
    /// The carrier's bits where the callee's declaration states no result: every call declares
    /// it, read or not (D330).
    pub(super) carrier: Option<u32>,
    /// Whether a statement or a composition proves this call never comes back (D379, D384).
    pub(super) ends: bool,
    /// Whether that proof is the callee's own, which its declaration states as `noreturn`; a
    /// halting argument ends only this call.
    pub(super) noreturn: bool,
    /// For a tail transfer, the register and class its callee returns in; `Some(None)` where the
    /// facts state no result.
    pub(super) tail: Option<Option<(CanonicalStorageId, MachineType)>>,
    /// The callee's declared prototype, where it states the call's fixed arity.
    pub(super) declared: Option<Prototype>,
    /// Each argument the callee's interface states it ignores: a hole below a read slot (D165).
    pub(super) holes: Vec<bool>,
}

/// What a call's extern declaration is written from besides its callee's name (`extern_decl`):
/// calls of one name with equal spellings declare it alike.
#[derive(Debug, PartialEq)]
pub(super) struct Spelling<'p> {
    address: Option<crate::ast::CalleeAddress>,
    variadic: bool,
    noreturn: bool,
    carrier: Option<u32>,
    declared: &'p Prototype,
    /// The class each ignored fixed slot passes at, whose typed residual the declaration spells.
    holes: Vec<Option<&'p MachineType>>,
}

impl CallPlan {
    /// The call's [`Spelling`]: none for a call through a value or one without a prototype.
    pub(super) fn spelling(&self) -> Option<Spelling<'_>> {
        let Callee::Named { address, .. } = &self.callee else {
            return None;
        };
        let holes = (self.arguments.iter().enumerate().take(self.fixed))
            .map(|(position, (_, class))| self.ignored(position).then_some(class))
            .collect();
        Some(Spelling {
            address: *address,
            variadic: self.variadic,
            noreturn: self.noreturn,
            carrier: self.carrier,
            declared: self.declared.as_ref()?,
            holes,
        })
    }

    /// Whether the argument at `position` is a slot the callee ignores.
    pub(super) fn ignored(&self, position: usize) -> bool {
        self.holes.get(position).copied().unwrap_or(false)
    }

    /// The values the call reads: every argument but the slots its callee ignores.
    pub(super) fn passed_values(&self) -> impl Iterator<Item = ValueId> + '_ {
        (self.arguments.iter().enumerate())
            .filter(|(position, _)| !self.ignored(*position))
            .map(|(_, (value, _))| *value)
    }

    /// The class the call returns in: its callee's for a tail transfer, else the result it leaves.
    pub(super) fn returns(&self) -> Option<&MachineType> {
        match &self.tail {
            Some(tail) => tail.as_ref().map(|(_, class)| class),
            None => self.result.as_ref().map(CallResult::class),
        }
    }
}

/// What a call leaves its caller.
#[derive(Debug, Clone)]
pub(super) enum CallResult {
    /// The value in its result register and the class it is returned in.
    One(ValueId, MachineType),
    /// One value in two registers (doc/adr-language-profile.md, item 1): the halves the boundary
    /// defines after the call, each where something reads it, and the class of both together.
    Pair {
        low: Option<ValueId>,
        high: Option<ValueId>,
        class: MachineType,
    },
}

impl CallResult {
    /// The class the call returns in.
    pub(super) const fn class(&self) -> &MachineType {
        match self {
            Self::One(_, class) | Self::Pair { class, .. } => class,
        }
    }

    /// The values the call defines.
    pub(super) fn values(&self) -> Vec<ValueId> {
        match self {
            Self::One(value, _) => vec![*value],
            Self::Pair { low, high, .. } => low.iter().chain(high).copied().collect(),
        }
    }
}

/// A callee's fixed parameters and result at the types its declaration states, each where C
/// spells it; a `None` passes or returns at its class, as the callee's header falls back.
#[derive(Debug, Clone, PartialEq)]
pub(super) struct Prototype {
    pub(super) params: Vec<Option<CType>>,
    pub(super) ret: Option<CType>,
}

impl Prototype {
    /// `signature` as C spells it, where it names `fixed` parameters.
    pub(super) fn of(
        signature: &r2types::FunctionType,
        fixed: usize,
        names: &dyn Fn(&AggregateName, bool) -> bool,
    ) -> Option<Self> {
        if signature.params.len() != fixed {
            return None;
        }
        let params = (signature.params.iter())
            .map(|ty| {
                (spellable(ty, names).or_else(|| untagged_pointer(ty)))
                    .filter(|ty| *ty != CType::Void)
            })
            .collect();
        let ret = spellable(&signature.return_type, names);
        Some(Self { params, ret })
    }

    /// The callee's projection as its own header spells it: its types, its unproven result as the
    /// carrier typedef.
    pub(super) fn of_projection(
        signature: &r2types::FunctionType,
        fixed: usize,
        unproven: Option<u32>,
        names: &dyn Fn(&AggregateName, bool) -> bool,
    ) -> Option<Self> {
        let mut prototype = Self::of(signature, fixed, names)?;
        // A body-proven pointer whose pointee the unit cannot spell is `void *`, as its header says.
        for (param, ty) in prototype.params.iter_mut().zip(&signature.params) {
            if param.is_none() {
                *param = analysed_pointer(ty);
            }
        }
        if let Some(bits) = unproven.filter(|bits| crate::prelude::carrier(*bits).is_some()) {
            prototype.ret = Some(r2types::unproven_result(bits));
        }
        Some(prototype)
    }
}

/// A pointer r2types reads from the body, claiming no pointee where its own is not spellable here.
pub(super) fn analysed_pointer(ty: &CType) -> Option<CType> {
    matches!(ty.unaliased(), CType::Pointer(_)).then(r2types::unproven_pointer)
}

/// An argument of type `from` passed as the declared `to`: the cast C performs at a prototype.
pub(super) fn to_declared(argument: CExpr, from: &CType, to: &CType) -> CExpr {
    // A prelude typedef is its integer: the conversion is to that integer (D265).
    let to = match to {
        CType::Typedef { ty, .. } if to.prelude().is_some() => ty.as_ref(),
        to => to,
    };
    if from == to {
        return argument;
    }
    let argument = super::terms::low_lane(to, argument);
    // A literal the declared type holds is that number: C converts it there unchanged.
    match super::terms::at_sink(to, argument) {
        literal @ CExpr::IntLit(_) => literal,
        CExpr::Observed { ids, expr } if matches!(*expr, CExpr::IntLit(_)) => {
            CExpr::Observed { ids, expr }
        }
        other => CExpr::cast(to.clone(), other),
    }
}

/// The literals among `arguments`: a constant a fixed, prototyped parameter holds passes as
/// itself (a variadic one is not converted), and proven text as its string or its note.
pub(super) fn literals_passed(
    arguments: &mut [CExpr],
    types: &[CType],
    texts: Vec<Option<&str>>,
    fixed: usize,
    ptr_bits: u32,
) {
    let passed = arguments.iter_mut().zip(types).take(fixed);
    for (argument, ty) in passed.filter(|(_, ty)| !crate::prelude::is_unread_slot(ty)) {
        *argument = super::terms::at_sink(ty, std::mem::replace(argument, CExpr::IntLit(0)));
    }
    for ((argument, ty), text) in arguments.iter_mut().zip(types).zip(texts) {
        let Some(text) = text else {
            continue;
        };
        if super::globals::string_literal_serves(ty, ptr_bits) {
            *argument = text_as(text, ty);
        } else if *ty == r2types::unproven_pointer() {
            // The callee declares no `char` there: the address passes, its text beside it.
            *argument = CExpr::Noted {
                expr: Box::new(std::mem::replace(argument, CExpr::IntLit(0))),
                note: format!("{text:?}"),
            };
        }
    }
}

/// The literal `text` passed as `to`: C converts a `char*` to a pointer to `const char` or to
/// `void` with no cast, and any other type takes one.
pub(super) fn text_as(text: &str, to: &CType) -> CExpr {
    let literal = CExpr::StringLit(text.to_owned());
    let implicit = match to {
        CType::Pointer(pointee) => {
            let pointee = match &**pointee {
                CType::Const(inner) => &**inner,
                other => other,
            };
            matches!(pointee, CType::Void)
                || matches!(pointee, CType::Typedef { name, .. } if name == "char")
        }
        _ => false,
    };
    match implicit {
        true => literal,
        false => CExpr::cast(to.clone(), literal),
    }
}

/// What the call `plan` describes returns, read at `class`, of which the program reads the bytes
/// in `demanded`: the low bytes r2ssa states the callee's value fills, spelled at the declared type.
pub(super) fn read_result(
    plan: &CallPlan,
    call: CExpr,
    class: &MachineType,
    demanded: u64,
) -> Option<CExpr> {
    let ty = plan
        .declared
        .as_ref()
        .and_then(|declared| declared.ret.as_ref());
    let width = plan.width.unwrap_or(SourceResultWidth {
        logical: u8::try_from(class.width_bits() / 8).ok()?,
        above: SourceAbove::Undefined,
    });
    at_width(call, ty, width, class, demanded)
}

/// A value of the declared type read at `class`. The ABI leaves the bits above a narrower declared
/// integer undefined: unread (r2ssa's `demanded`), any extension is unobservable; read, a residual.
pub(super) fn from_declared(
    value: CExpr,
    declared: &CType,
    class: &MachineType,
    demanded: u64,
) -> Option<CExpr> {
    let width = SourceResultWidth {
        logical: u8::try_from(class.width_bits() / 8).ok()?,
        above: SourceAbove::Undefined,
    };
    at_width(value, Some(declared), width, class, demanded)
}

/// `value`, of C type `ty` (the class's where none), read at `class`: the low `width.logical` bytes
/// are the value, as far as `ty` holds them, and the bytes above hold what `width.above` states.
fn at_width(
    value: CExpr,
    ty: Option<&CType>,
    width: SourceResultWidth,
    class: &MachineType,
    demanded: u64,
) -> Option<CExpr> {
    let target = super::terms::c_type(class)?;
    // The unstated word is read as its integer (D265).
    let ty = ty.map_or(&target, super::terms::word_free);
    // A float register an integer carrier states is its bits: C's cast would convert the number.
    if let (MachineType::Float { width_bits }, CType::Int { .. }) = (class, ty.unaliased()) {
        let bits = MachineType::Integer {
            width_bits: *width_bits,
            signedness: r2ssa::MachineSignedness::Unsigned,
        };
        let held = at_width(value, Some(ty), width, &bits, demanded)?;
        return Some(crate::prelude::Helper::float_from_bits(*width_bits)?.call(vec![held]));
    }
    // An unproven result's carrier typedef is its integer: assigning it converts nothing.
    let same = *ty == target
        || (crate::prelude::result_typedef(ty).is_some() && *ty.unaliased() == target);
    let (held, signed) = match ty.unaliased() {
        CType::Int { bits, signedness } => (*bits, *signedness == r2types::Signedness::Signed),
        CType::Bool => (8, false),
        _ if same => return Some(value),
        _ => return Some(CExpr::cast(target, value)),
    };
    // C computes no bit past its type, so a declaration narrower than the width holds the rest.
    let stated = u32::from(width.logical).saturating_mul(8);
    let bits = stated.min(held);
    if bits >= class.width_bits() {
        return Some(match same {
            true => value,
            false => CExpr::cast(target, value),
        });
    }
    let above = match held < stated {
        true => SourceAbove::Undefined,
        false => width.above,
    };
    // C widens a signed value by its sign: through the unsigned type of its low bits, those alone.
    let low = match signed || held > bits {
        true => CExpr::cast(target.clone(), CExpr::cast(CType::uint(bits), value)),
        false => CExpr::cast(target.clone(), value),
    };
    if demanded >> (bits / 8) == 0 {
        return Some(low);
    }
    match above {
        SourceAbove::Zero => return Some(low),
        SourceAbove::Sign => {
            let low = CExpr::cast(CType::int(bits), CExpr::cast(CType::uint(bits), low));
            return Some(CExpr::cast(target, low));
        }
        SourceAbove::Undefined => {}
    }
    if super::terms::wide(class.width_bits()) {
        return None;
    }
    let above = crate::prelude::residual(&target, ResidualCause::UnspecifiedAbove)?;
    let above = CExpr::binary(BinaryOp::Shl, above, CExpr::IntLit(i64::from(bits)));
    Some(CExpr::binary(BinaryOp::BitOr, low, above))
}

/// `value`, a call's unproven place of `bits` held in the wider register `held`: a residual above
/// the bytes the place fills (doc/adr-result-side.md, "The place of a result").
pub(super) fn unfilled_above(value: CExpr, bits: u32, held: &MachineType) -> Option<CExpr> {
    if held.width_bits() <= bits {
        return Some(value);
    }
    if super::terms::wide(held.width_bits()) {
        return None;
    }
    let above = crate::prelude::residual(
        &super::terms::c_type(held)?,
        ResidualCause::UnspecifiedAbove,
    )?;
    let above = CExpr::binary(BinaryOp::Shl, above, CExpr::IntLit(i64::from(bits)));
    Some(CExpr::binary(BinaryOp::BitOr, value, above))
}

/// `ty` as C spells it: a scalar, `void`, a tag `names` admits, or a pointer to or function of such;
/// a typedef is its target, `char` and the prelude's own excepted.
pub(super) fn spellable(ty: &CType, names: &dyn Fn(&AggregateName, bool) -> bool) -> Option<CType> {
    match ty {
        CType::Void | CType::Bool | CType::Float(32 | 64) => Some(ty.clone()),
        CType::Int {
            bits: 8 | 16 | 32 | 64 | 128,
            signedness: r2types::Signedness::Signed | r2types::Signedness::Unsigned,
        } => Some(ty.clone()),
        CType::Typedef { name, .. } if name == "char" || ty.prelude().is_some() => Some(ty.clone()),
        CType::Typedef { ty, .. } => spellable(ty, names),
        CType::Pointer(pointee) => {
            Some(CType::Pointer(Box::new(pointee_spelling(pointee, names)?)))
        }
        CType::Const(inner) => Some(CType::Const(Box::new(spellable(inner, names)?))),
        CType::Function { ret, params } => Some(CType::Function {
            ret: Box::new(spellable(ret, names)?),
            params: (params.iter())
                .map(|ty| spellable(ty, names).filter(|ty| *ty != CType::Void))
                .collect::<Option<_>>()?,
        }),
        CType::UnprototypedFunction(ret) => Some(CType::UnprototypedFunction(Box::new(spellable(
            ret, names,
        )?))),
        _ => None,
    }
}

/// A declared pointer to an opaque name (a mangled row's `this`) as `void *`: the pointer, and
/// nothing of the pointee (D332); any other unspelled pointee keeps its class.
pub(super) fn untagged_pointer(ty: &CType) -> Option<CType> {
    let CType::Pointer(pointee) = ty.unaliased() else {
        return None;
    };
    let mut pointee = pointee.as_ref();
    while let CType::Const(inner) | CType::Typedef { ty: inner, .. } = pointee {
        pointee = inner;
    }
    (*pointee == CType::Unknown).then(|| {
        r2il::refusal_evidence!("pointee-unspelled", "{ty:?} passes as void*");
        CType::Pointer(Box::new(CType::Void))
    })
}

/// A pointer to a record only a typedef names, where the unit can declare no such name: C takes no
/// undeclared typedef name, so the pointee is marked unproven (doc/adr-declared-types.md).
pub(super) fn undefined_record_pointer(ty: &CType) -> Option<CType> {
    fn names_one(ty: &CType) -> bool {
        match ty {
            CType::Struct(name) | CType::Union(name) => matches!(name, AggregateName::Typedef(_)),
            CType::Pointer(inner)
            | CType::Array(inner, _)
            | CType::Const(inner)
            | CType::UnprototypedFunction(inner)
            | CType::Typedef { ty: inner, .. } => names_one(inner),
            CType::Function { ret, params } => names_one(ret) || params.iter().any(names_one),
            _ => false,
        }
    }
    let pointer = matches!(
        ty.unaliased(),
        CType::Pointer(_) | CType::Function { .. } | CType::UnprototypedFunction(_)
    );
    (pointer && names_one(ty)).then(|| {
        r2il::refusal_evidence!("pointee-undefined", "{ty:?} is a pointer to no stated type");
        r2types::unproven_pointer()
    })
}

/// What a pointer points at, as C spells it: a tag `names` admits behind a pointer, qualified,
/// typedef'd or neither, or any spellable type.
fn pointee_spelling(ty: &CType, names: &dyn Fn(&AggregateName, bool) -> bool) -> Option<CType> {
    match ty {
        CType::Struct(tag) => names(tag, false).then(|| ty.clone()),
        CType::Union(tag) => names(tag, true).then(|| ty.clone()),
        CType::Const(inner) => Some(CType::Const(Box::new(pointee_spelling(inner, names)?))),
        CType::Typedef {
            name, ty: inner, ..
        } if name != "char" && ty.prelude().is_none() => pointee_spelling(inner, names),
        ty => spellable(ty, names),
    }
}

/// The plan for the call at `inst`, where the facts state every argument, the result and the
/// callee, else the gap it leaves; `None` where r2ssa finds no call there.
pub(super) fn plan(
    artifact: &SsaArtifact,
    resolution: Option<&CalleeResolutionFacts>,
    inventory: &SemanticObligationInventory,
    inst: InstId,
) -> Option<Result<CallPlan, CallGap>> {
    let site = *artifact.facts().call_sites.by_inst.get(inst)?;
    Some(
        planned(artifact, resolution, inventory, (site, inst)).map_err(|reason| {
            r2il::refusal_evidence!("staged-call-plan", "{inst:?}: {reason:?}");
            CallGap {
                callee: gap_callee(artifact, resolution, inst),
                reason,
            }
        }),
    )
}

/// The call site r2ssa states at `inst`.
pub(super) fn call_site(artifact: &SsaArtifact, inst: InstId) -> Option<&r2ssa::CallSiteFact> {
    let calls = &artifact.facts().call_sites;
    calls.by_id.get(calls.by_inst.get(inst)?)
}

/// What a call r2ssa refuses still provably passes, position by position, as its boundary states it.
pub(super) fn refused_passed(artifact: &SsaArtifact, inst: InstId) -> Vec<r2ssa::PassedSlot> {
    let boundary = (artifact.facts().call_sites.by_inst.get(inst))
        .and_then(|site| artifact.facts().boundaries.calls.get(site))
        .filter(|boundary| boundary.refusal.is_some());
    boundary.map_or_else(Vec::new, |boundary| boundary.passed_slots().collect())
}

/// Why nothing decides the call at `inst` comes back, as r2ssa states it (D797); a call a proof
/// closes is never one.
pub(super) fn may_not_return(
    artifact: &SsaArtifact,
    inst: InstId,
) -> Option<r2source::ReturnUnknown> {
    let site = artifact.facts().call_sites.by_inst.get(inst)?;
    let boundary = artifact.facts().boundaries.calls.get(site)?;
    boundary.may_not_return.filter(|_| boundary.never.is_none())
}

/// Who the call at `inst` reaches, for the gap it leaves: the name r2types resolves, else its
/// direct target, else a target computed at run time.
pub(super) fn gap_callee(
    artifact: &SsaArtifact,
    resolution: Option<&CalleeResolutionFacts>,
    inst: InstId,
) -> GapCallee {
    let site = call_site(artifact, inst);
    let direct = site.and_then(|site| site.direct_target);
    let identity = resolution.and_then(|resolution| resolution.identity_for_callsite(inst));
    match identity.and_then(|identity| named(identity, direct)) {
        Some((name, _)) => GapCallee::Named(name),
        None => match direct.or_else(|| identity.and_then(|identity| identity.target_addr)) {
            Some(address) => GapCallee::Address(address),
            None => resolution
                .and_then(|resolution| resolution.targets_for_callsite(inst))
                .map_or(
                    GapCallee::Through(site.and_then(|site| site.target_slot)),
                    |targets| GapCallee::OneOf(targets.to_vec()),
                ),
        },
    }
}

fn planned(
    artifact: &SsaArtifact,
    resolution: Option<&CalleeResolutionFacts>,
    inventory: &SemanticObligationInventory,
    (site, inst): (r2ssa::CallSiteId, InstId),
) -> Result<CallPlan, CallRefusal> {
    let site = &site;
    let certificate =
        (artifact.certificates().callsites.get(site)).ok_or(CallRefusal::NoCertificate)?;
    // r2ssa's one verdict says the arguments are the callee's, and its refusal why not (D3, M3).
    let boundary = artifact.facts().boundaries.calls.get(site);
    let Some(boundary) =
        boundary.filter(|boundary| boundary.arguments_proven && boundary.results_complete)
    else {
        let why = boundary.and_then(|boundary| boundary.refusal);
        return Err(CallRefusal::Boundary(
            why.unwrap_or(r2ssa::CallBoundaryRefusal::NoConvention),
        ));
    };
    // A tail no statement names is no tail: only a stated variadic callee takes one (D776).
    let variadic = boundary.variadic == Some(true);
    let graph = artifact.graph();
    let identity = resolution.and_then(|resolution| resolution.identity_for_callsite(inst));
    let reaches = call_site(artifact, inst).and_then(|site| site.reaches);
    let callee =
        callee((certificate, reaches), identity, graph, inst).ok_or(CallRefusal::NoCallee)?;
    let result_kind = boundary.result_kind;
    let pair = match result_kind {
        Some(r2source::SourceCallResult::Pair { low, high }) => Some((low, high)),
        _ => None,
    };
    let width = match result_kind {
        Some(r2source::SourceCallResult::Register { width, .. }) => Some(width),
        _ => None,
    };
    let pair = match pair {
        Some(registers) => {
            Some(pair_values(inventory, graph, inst, registers).ok_or(CallRefusal::ResultUnclear)?)
        }
        None => None,
    };
    let result = match pair {
        Some(_) => None,
        None => result_value(inventory, graph, inst).ok_or(CallRefusal::ResultUnclear)?,
    };
    // Each argument passes in the class its register says, which a signature, where there is one,
    // must agree with; C passes a float in the variadic tail as a double.
    let signature = identity.and_then(|identity| identity.signature.as_ref());
    let fixed = match (variadic, boundary.fixed_argument_count) {
        (false, _) => certificate.argument_values.len(),
        (true, Some(fixed)) if fixed <= certificate.argument_values.len() => fixed,
        (true, _) => return Err(CallRefusal::VariadicWithoutFixedCount),
    };
    check(
        !signature.is_some_and(|signature| {
            signature.variadic != variadic || signature.params.len() != fixed
        }),
        CallRefusal::SignatureArity,
    )?;
    let arguments =
        arguments(artifact, certificate, signature, fixed).ok_or(CallRefusal::ArgumentClass)?;
    let result = match (pair, result) {
        (Some((low, high, bits)), _) => Some(CallResult::Pair {
            low,
            high,
            class: MachineType::Integer {
                width_bits: bits,
                signedness: r2ssa::MachineSignedness::Unsigned,
            },
        }),
        (None, None) => None,
        (None, Some(value)) => Some(CallResult::One(
            value,
            result_class(artifact, (*site, inst), signature, value)
                .ok_or(CallRefusal::ResultClass)?,
        )),
    };
    check(
        !(matches!(callee, Callee::Through(_)) && variadic),
        CallRefusal::IndirectVariadic,
    )?;
    let tail = (certificate.transfer == CallSiteTransfer::TailCall).then(|| {
        tail_result(
            artifact,
            *site,
            signature.map(|signature| signature.return_type.unaliased()),
        )
    });
    let stacked = (arguments.iter())
        .map(|(value, _)| {
            !matches!(
                location(certificate, *value),
                Some(r2ssa::CallArgumentLocation::Register { .. })
            )
        })
        .collect();
    // The boundary says which slots the callee ignores, whichever statement of it said so.
    let holes = (0..arguments.len())
        .map(|position| u32::try_from(position).is_ok_and(|at| boundary.ignored.contains(&at)))
        .collect();
    // The walk's closed call, where a statement or a composition proves it never comes back: a
    // bound ends no C (D379).
    let never = (boundary.never.as_ref()).filter(|closed| closed.never.proves().is_some());
    Ok(CallPlan {
        holes,
        callee,
        arguments,
        stacked,
        fixed,
        variadic,
        unread: unread_result(artifact, *site, result.is_none()),
        result,
        width,
        fills: boundary.callee_fills,
        // C may drop what follows a call it believes never returns, so only a proof says so.
        ends: never.is_some(),
        noreturn: never.is_some_and(|never| never.callee),
        tail,
        declared: None,
        carrier: None,
    })
}

/// The carrier bits of a result nothing reads: the stated register's width, or the carrier r2ssa
/// states where no contract states the result (D307); none where r2ssa states `void`.
fn unread_result(artifact: &SsaArtifact, site: r2ssa::CallSiteId, unread: bool) -> Option<u32> {
    let boundary = artifact.facts().boundaries.calls.get(&site)?;
    let bits = match boundary.result_kind {
        Some(r2source::SourceCallResult::Register { width, .. }) => u32::from(width.logical) * 8,
        _ => boundary.unstated_carrier?.bits,
    };
    (unread && crate::prelude::carrier(bits).is_some()).then_some(bits)
}

/// The last call a block makes.
pub(super) fn last_call(graph: &r2ssa::SsaGraph, block: &r2ssa::GraphBlock) -> Option<InstId> {
    (block.insts.iter().rev().copied()).find(|id| graph.op(*id).is_some_and(SSAOp::is_call))
}

/// Whether an operation may carry a call plan: a call, or the jump a tail call is.
pub(super) fn plans_a_call(op: &SSAOp<ValueId>) -> bool {
    op.is_call() || op.jump().is_some()
}

fn check(holds: bool, otherwise: CallRefusal) -> Result<(), CallRefusal> {
    if holds { Ok(()) } else { Err(otherwise) }
}

/// The register a tail transfer's callee returns in and its class, as the boundary states it and a
/// signature, where there is one, agrees.
fn tail_result(
    artifact: &SsaArtifact,
    site: r2ssa::CallSiteId,
    declared: Option<&r2types::CTypeLike>,
) -> Option<(CanonicalStorageId, MachineType)> {
    let boundary = artifact.facts().boundaries.calls.get(&site)?;
    let Some(r2source::SourceCallResult::Register { storage, .. }) = boundary.result_kind else {
        return None;
    };
    let carrier = r2types::result_class(artifact, storage);
    let declared = match declared {
        Some(r2types::CTypeLike::Void) => return None,
        Some(ty) => Some(r2types::passed_class(ty, storage.size * 8)?),
        None => None,
    };
    Some((storage, r2types::agreed_class(declared, carrier)?))
}

/// Where the certificate places the argument `value`.
fn location(
    certificate: &r2ssa::CallsiteCertificate,
    value: ValueId,
) -> Option<&r2ssa::CallArgumentLocation> {
    (certificate.argument_certificates.iter())
        .find(|argument| argument.value == value)
        .map(|argument| &argument.location)
}

/// The C name and kind of the callee `identity` names, a function no symbol names only at the
/// `direct` address the call reaches.
fn named(
    identity: &r2types::CalleeIdentity,
    direct: Option<u64>,
) -> Option<(String, ExternalKind)> {
    let kind = match identity.class {
        CalleeClass::Imported | CalleeClass::ExternalSymbol => ExternalKind::Import,
        CalleeClass::Internal => ExternalKind::Function,
        CalleeClass::RawAddress
            if identity.target_addr.is_some() && identity.target_addr == direct =>
        {
            ExternalKind::Function
        }
        _ => return None,
    };
    Some((printed_name(identity)?, kind))
}

/// The C name `identity` prints by, where anything names it.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(name_decides_fact, reason = "printed")
)]
pub(super) fn printed_name(identity: &r2types::CalleeIdentity) -> Option<String> {
    let name = (identity.display_name.as_ref()).or(identity.raw_name.as_ref())?;
    Some(crate::ast::c_identifier(name.text()))
}

/// Who the call at `inst` reaches: the callee r2types names, or the value an indirect call's
/// target holds where no identity names it. `reaches` is where r2ssa proves the transfer goes.
fn callee(
    (certificate, reaches): (&r2ssa::CallsiteCertificate, Option<r2ssa::CallReach>),
    identity: Option<&r2types::CalleeIdentity>,
    graph: &r2ssa::SsaGraph,
    inst: InstId,
) -> Option<Callee> {
    use crate::ast::CalleeAddress;
    let transfer = graph.op(inst).and_then(SSAOp::transfer);
    // An entry where the transfer enters the callee's address, a sealed import slot where the
    // source states the call goes through one; else only what the call goes through (D751).
    let through = (certificate.direct_target).or(identity.and_then(|i| i.target_addr));
    let address = match reaches {
        Some(r2ssa::CallReach::Entry(entry)) if through == Some(entry) => {
            Some(CalleeAddress::Entry(entry))
        }
        Some(r2ssa::CallReach::SealedImportSlot(slot)) => Some(CalleeAddress::Slot(slot)),
        _ => through.map(CalleeAddress::Indirect),
    };
    match identity.and_then(|identity| named(identity, certificate.direct_target)) {
        Some((name, kind)) => Some(Callee::Named {
            name,
            kind,
            address,
        }),
        // An indirect call no identity names goes where its target value points.
        _ => transfer
            .filter(|transfer| !transfer.direct)
            .map(|transfer| Callee::Through(*transfer.target)),
    }
}

/// The value the call at `inst` assigns its result to: `Some(None)` where it has none, `None` where
/// the obligations name more than the one value the boundary defines after the call.
fn result_value(
    inventory: &SemanticObligationInventory,
    graph: &r2ssa::SsaGraph,
    inst: InstId,
) -> Option<Option<ValueId>> {
    let mut results = inventory
        .obligations_for_inst(inst)
        .filter(|o| o.id.kind == SemanticObligationKind::CallResult)
        .flat_map(|o| o.inputs.iter().copied())
        .collect::<Vec<_>>();
    results.sort_unstable();
    results.dedup();
    match results.as_slice() {
        [] => Some(None),
        // The result is what the boundary defines after the call, so the call is what assigns it.
        [one]
            if matches!(
                graph
                    .def_inst(*one)
                    .and_then(|def| graph.inst(def))
                    .map(|i| &i.payload),
                Some(InstPayload::Op(SSAOp::CallDefine { .. }))
            ) =>
        {
            Some(Some(*one))
        }
        _ => None,
    }
}

/// A pair call's halves: each value a call result obligation names is the `CallDefine` of the low or
/// the high register, and anything else leaves the result unclear. Each half is absent where
/// nothing reads it; the width is both registers'.
fn pair_values(
    inventory: &SemanticObligationInventory,
    graph: &r2ssa::SsaGraph,
    inst: InstId,
    (low, high): (CanonicalStorageId, CanonicalStorageId),
) -> Option<(Option<ValueId>, Option<ValueId>, u32)> {
    let mut halves = (None, None);
    for value in (inventory.obligations_for_inst(inst))
        .filter(|o| o.id.kind == SemanticObligationKind::CallResult)
        .flat_map(|o| o.inputs.iter().copied())
    {
        let def = graph.def_inst(value).and_then(|def| graph.inst(def))?;
        if !matches!(def.payload, InstPayload::Op(SSAOp::CallDefine { .. })) {
            return None;
        }
        let half = match graph.written_storage(def)? {
            storage if storage == low => &mut halves.0,
            storage if storage == high => &mut halves.1,
            _ => return None,
        };
        if half.is_some_and(|held| held != value) {
            return None;
        }
        *half = Some(value);
    }
    Some((halves.0, halves.1, (low.size + high.size).checked_mul(8)?))
}

/// Each argument and the class it passes in: its register's, which a signature, where there is
/// one, must agree with; C passes a float in the variadic tail as a double.
fn arguments(
    artifact: &SsaArtifact,
    certificate: &r2ssa::CallsiteCertificate,
    signature: Option<&r2types::FunctionType>,
    fixed: usize,
) -> Option<Vec<(ValueId, MachineType)>> {
    let width = |value: ValueId| artifact.graph().var(value).size * 8;
    let located = |value| r2types::argument_class(artifact, certificate, value);
    certificate
        .argument_values
        .iter()
        .enumerate()
        .map(|(position, value)| {
            let declared = signature
                .and_then(|signature| signature.params.get(position))
                .map(|ty| r2types::passed_class(ty, width(*value)));
            let class = match declared {
                Some(None) => return None,
                Some(declared) => r2types::agreed_class(declared, located(*value))?,
                None => located(*value)?,
            };
            let promoted =
                position >= fixed && matches!(class, MachineType::Float { width_bits: 32 });
            (!promoted).then_some((*value, class))
        })
        .collect::<Option<Vec<_>>>()
}

/// The class the call's result `value` is returned in: the boundary's carrier, a declared type
/// agreeing; `None` where a signature declares `void` or the two disagree.
fn result_class(
    artifact: &SsaArtifact,
    (site, inst): (r2ssa::CallSiteId, InstId),
    signature: Option<&r2types::FunctionType>,
    value: ValueId,
) -> Option<MachineType> {
    let inventory = artifact.obligations();
    let width = |value: ValueId| artifact.graph().var(value).size * 8;
    // The boundary's result storage is the carrier's own: a double's lane of a vector register.
    let carrier = match artifact
        .facts()
        .boundaries
        .calls
        .get(&site)
        .and_then(|boundary| boundary.result_kind)
    {
        Some(r2source::SourceCallResult::Register { storage, .. }) => {
            r2types::result_class(artifact, storage)
        }
        // Undescribed: the slot the result obligation names, at its own width.
        _ => inventory
            .obligations_for_inst(inst)
            .find_map(|o| match o.id.component {
                r2ssa::SemanticObligationComponent::RegisterSlot { storage, .. }
                    if o.id.kind == SemanticObligationKind::CallResult =>
                {
                    r2types::result_class(artifact, storage)
                }
                _ => None,
            }),
    };
    let declared = match signature.map(|signature| signature.return_type.unaliased()) {
        Some(r2types::CTypeLike::Void) => return None,
        Some(ty) => Some(r2types::passed_class(ty, width(value))?),
        None => None,
    };
    r2types::agreed_class(declared, carrier)
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A pointer's pointee typedef is its target, except `char` and a prelude typedef, kept by name.
    #[test]
    fn a_pointee_typedef_is_its_target_but_char_and_the_prelude_keep_their_names() {
        let names = |_: &AggregateName, _: bool| false;
        let pointer = |ty: CType| CType::Pointer(Box::new(ty));
        let size = CType::named("size_t", CType::u64());
        assert_eq!(
            spellable(&pointer(size), &names),
            Some(pointer(CType::u64()))
        );
        let char_ = CType::named("char", CType::i8());
        assert_eq!(
            spellable(&pointer(char_.clone()), &names),
            Some(pointer(char_))
        );
        let word = r2types::unproven_parameter(32);
        assert_eq!(
            spellable(&pointer(word.clone()), &names),
            Some(pointer(word))
        );
    }

    /// A place narrower than the register holding it has a residual above its bits, and none where it
    /// fills the register; no C integer shifts one wider than 128 bits (D1007).
    #[test]
    fn a_place_is_unproven_above_the_bits_it_fills() {
        let held = |width_bits| MachineType::Integer {
            width_bits,
            signedness: r2ssa::MachineSignedness::Unsigned,
        };
        let value = || CExpr::StringLit("result".to_owned());
        assert_eq!(unfilled_above(value(), 64, &held(64)), Some(value()));
        let above = unfilled_above(value(), 32, &held(64)).expect("a residual above");
        let CExpr::Binary { op, left, right } = above else {
            panic!("the place or'ed with what is above it: {above:?}")
        };
        assert_eq!((op, *left), (BinaryOp::BitOr, value()));
        let CExpr::Binary { op, right, .. } = *right else {
            panic!("a residual moved up")
        };
        assert_eq!((op, *right), (BinaryOp::Shl, CExpr::IntLit(32)));
    }

    /// A callee's hole stays the hole its own header prints, and a value passed there is converted
    /// to the hole's integer, so only an ignored slot is cast to the hole's typedef.
    #[test]
    fn a_hole_is_declared_as_its_header_prints_it() {
        let class = r2source::convention::SlotClass::Integer;
        let hole = r2types::unread_slot(class, 64).expect("a hole");
        assert_eq!(spellable(&hole, &|_, _| false), Some(hole.clone()));
        let passed = to_declared(CExpr::IntLit(1), &CType::u32(), &hole);
        assert_eq!(passed, CExpr::IntLit(1));
        let passed = to_declared(CExpr::StringLit(String::new()), &CType::u32(), &hole);
        assert!(matches!(passed, CExpr::Cast { ty, .. } if ty == CType::u64()));
        let size = CType::named("size_t", CType::u64());
        let passed = to_declared(CExpr::StringLit(String::new()), &CType::u32(), &size);
        assert!(matches!(passed, CExpr::Cast { ty, .. } if ty == size));
    }

    /// A pointer that names a record only a typedef names, at any depth, claims no pointee; a tag, a
    /// scalar and a record held by value are not such pointers.
    #[test]
    fn a_pointer_to_a_record_no_typedef_declares_claims_no_pointee() {
        let pointer = |ty: CType| CType::Pointer(Box::new(ty));
        let record = CType::Struct(AggregateName::Typedef("item".to_owned()));
        let function = |ret: CType, params: Vec<CType>| CType::Function {
            ret: Box::new(ret),
            params: params.into(),
        };
        let marked = Some(r2types::unproven_pointer());
        for ty in [
            pointer(record.clone()),
            pointer(CType::Const(Box::new(pointer(record.clone())))),
            function(pointer(record.clone()), Vec::new()),
            function(CType::Void, vec![CType::u64(), pointer(record.clone())]),
        ] {
            assert_eq!(undefined_record_pointer(&ty), marked, "{ty:?}");
        }
        for ty in [
            record,
            pointer(CType::Struct(AggregateName::tag("item"))),
            pointer(CType::u64()),
            function(CType::Void, vec![CType::u64()]),
        ] {
            assert_eq!(undefined_record_pointer(&ty), None, "{ty:?}");
        }
    }

    /// Only a pointer r2types reads from the body prints as the one claiming no pointee.
    #[test]
    fn an_unspellable_analysed_pointer_claims_no_pointee() {
        let tagged = CType::Pointer(Box::new(CType::Struct(AggregateName::tag("s"))));
        assert_eq!(analysed_pointer(&tagged), Some(r2types::unproven_pointer()));
        assert_eq!(analysed_pointer(&CType::u64()), None);
    }

    /// Proven text passes as its literal where the callee declares `char*`, beside the address where
    /// it declares no pointee, and not at all to an integer.
    #[test]
    fn proven_text_passes_as_the_parameter_declares_it() {
        let char_ = CType::named("char", CType::i8());
        let types = [
            CType::Pointer(Box::new(char_)),
            r2types::unproven_pointer(),
            CType::u64(),
        ];
        let address = || CExpr::IntLit(0x3000);
        let mut arguments = [address(), address(), address()];
        literals_passed(&mut arguments, &types, vec![Some("hi"); 3], 3, 64);
        let [literal, noted, integer] = arguments;
        assert_eq!(literal, CExpr::StringLit("hi".to_owned()));
        assert!(matches!(noted, CExpr::Noted { note, .. } if note == "\"hi\""));
        assert_eq!(integer, address());
    }

    /// A literal drops its cast at a fixed parameter; a hole keeps the one its typedef needs.
    #[test]
    fn a_literal_drops_its_cast_except_at_a_hole() {
        let hole = r2types::unread_slot(r2source::convention::SlotClass::Integer, 64);
        let types = [CType::u64(), hole.expect("a hole"), CType::u64()];
        let cast = || CExpr::cast(CType::u64(), CExpr::IntLit(1));
        let mut arguments = [cast(), cast(), cast()];
        literals_passed(&mut arguments, &types, vec![None; 3], 2, 64);
        assert_eq!(arguments, [CExpr::IntLit(1), cast(), cast()]);
    }

    /// A variadic call to `logf(int64_t, ...)` passing `passed` words, `holes` its ignored slots.
    fn calling_logf(passed: usize, holes: Vec<bool>) -> CallPlan {
        let word = MachineType::Integer {
            width_bits: 64,
            signedness: r2ssa::MachineSignedness::Unsigned,
        };
        CallPlan {
            callee: Callee::Named {
                name: "logf".to_owned(),
                kind: ExternalKind::Function,
                address: None,
            },
            arguments: (0..passed as u32).map(|at| (ValueId(at), word)).collect(),
            stacked: vec![false; passed],
            fixed: 1,
            variadic: true,
            result: None,
            width: None,
            fills: None,
            unread: None,
            carrier: None,
            ends: false,
            noreturn: false,
            tail: None,
            declared: Some(Prototype {
                params: vec![Some(CType::i64())],
                ret: Some(CType::i64()),
            }),
            holes,
        }
    }

    /// A call's spelling is its fixed parameters': variadic tails of any length spell one
    /// declaration, an ignored fixed slot another (`plan_calls` joins on it).
    #[test]
    fn a_spelling_is_its_fixed_parameters_whatever_the_tail() {
        let (one, three) = (
            calling_logf(1, vec![false]),
            calling_logf(3, vec![false; 3]),
        );
        assert_eq!(one.spelling(), three.spelling());
        assert!(one.spelling().is_some());
        let ignored = calling_logf(1, vec![true]);
        assert_ne!(one.spelling(), ignored.spelling());
        let mut through = calling_logf(1, vec![false]);
        through.callee = Callee::Through(ValueId(0));
        assert_eq!(through.spelling(), None);
    }

    fn spelled(expr: &CExpr) -> String {
        crate::codegen::CodeGenerator::new(crate::codegen::CodeGenConfig::default())
            .generate_expr(expr)
    }

    /// A declared `int` read through the 64-bit register: the ABI leaves the half above undefined.
    /// Unread, it is unobservable; read, a residual, neither a zero nor a sign extension.
    #[test]
    fn a_declared_result_read_wider_holds_a_residual_above_it() {
        let call = CExpr::call(
            CExpr::External {
                name: "f".to_string(),
                kind: ExternalKind::Import,
            },
            Vec::new(),
        );
        let int32 = CType::Int {
            bits: 32,
            signedness: r2types::Signedness::Signed,
        };
        let wide = MachineType::Integer {
            width_bits: 64,
            signedness: r2ssa::MachineSignedness::Unsigned,
        };
        let read = from_declared(call.clone(), &int32, &wide, 0x0f).expect("an integer class");
        assert_eq!(spelled(&read), "(uint64_t)(uint32_t)f()");
        let read = from_declared(call.clone(), &int32, &wide, 0xff).expect("an integer class");
        assert_eq!(
            spelled(&read),
            "(uint64_t)(uint32_t)f() | r2sleigh_residual_u64(1) << 32"
        );
        let same = MachineType::Integer {
            width_bits: 32,
            signedness: r2ssa::MachineSignedness::Unsigned,
        };
        let read = from_declared(call, &int32, &same, 0xff).expect("an integer class");
        assert_eq!(spelled(&read), "(uint32_t)f()");
    }

    /// A literal passed at a declared signed type is the number where the type holds it, and a cast
    /// of its bits where it does not.
    #[test]
    fn a_literal_the_declared_type_holds_is_passed_as_the_number() {
        let int32 = CType::Int {
            bits: 32,
            signedness: r2types::Signedness::Signed,
        };
        let uint32 = CType::uint(32);
        let one = to_declared(CExpr::UIntLit(1), &uint32, &int32);
        assert_eq!(spelled(&one), "1");
        let high = to_declared(CExpr::UIntLit(0x8000_0000), &uint32, &int32);
        assert_eq!(spelled(&high), "(int32_t)0x80000000U");
        // C converts the `int` constant 1 to any integer type that holds it unchanged.
        let unsigned = to_declared(CExpr::UIntLit(1), &CType::uint(64), &uint32);
        assert_eq!(spelled(&unsigned), "1");
        // Past `INT_MAX` the constant is no `int`, so the conversion stays written.
        let wide = to_declared(CExpr::UIntLit(0x8000_0000), &uint32, &CType::uint(64));
        assert_eq!(spelled(&wide), "(uint64_t)0x80000000U");
        // `_Bool` holds 0 and 1; any other value converts from its byte alone (C17 6.3.1.2).
        let held = |value| {
            let passed = to_declared(CExpr::UIntLit(value), &uint32, &CType::Bool);
            spelled(&passed)
        };
        assert_eq!(held(1), "1");
        assert_eq!(held(2), "(_Bool)(uint8_t)2U");
        // A cast that truncates is no literal of the number it casts.
        let truncated = CExpr::cast(CType::uint(8), CExpr::UIntLit(0x101));
        let truncated = to_declared(truncated, &CType::uint(8), &int32);
        assert_eq!(spelled(&truncated), "(int32_t)(uint8_t)0x101U");
        let widened = CExpr::cast(CType::uint(32), CExpr::UIntLit(7));
        assert_eq!(spelled(&to_declared(widened, &uint32, &int32)), "7");
    }

    /// A callee body's prototype is its header's projection (W46): its types, an unproven result's
    /// carrier typedef, and no prototype where a `void` header meets a call defining a result.
    #[test]
    fn a_prototype_from_a_callee_body_is_its_header() {
        let int32 = CType::Int {
            bits: 32,
            signedness: r2types::Signedness::Signed,
        };
        let signature = r2types::FunctionType {
            return_type: CType::uint(64),
            params: vec![int32.clone(), CType::Float(64)],
            result_basis: r2source::Basis::Declared,
            bases: vec![r2source::Basis::Declared; 2],
            variadic: false,
        };
        let none = |_: &AggregateName, _: bool| false;
        let header = Prototype::of_projection(&signature, 2, None, &none).expect("spelled");
        assert_eq!(header.params, vec![Some(int32), Some(CType::Float(64))]);
        assert_eq!(header.ret, Some(CType::uint(64)));
        let unproven = Prototype::of_projection(&signature, 2, Some(64), &none);
        let unproven = unproven.expect("spelled");
        assert_eq!(unproven.ret, Some(r2types::unproven_result(64)));
        assert_eq!(Prototype::of_projection(&signature, 1, None, &none), None);
        // A `void` callee declares `void` at every call; a call reading a result refuses (D350).
        let void = r2types::FunctionType {
            return_type: CType::Void,
            ..signature
        };
        let void = Prototype::of_projection(&void, 2, None, &none).expect("spelled");
        assert_eq!(void.ret, Some(CType::Void));
    }

    /// A tag is spelled behind a pointer only where the unit names it, through a typedef too, and
    /// a function pointer only where each of its types is spelled; the rest pass at their class.
    #[test]
    fn a_prototype_names_a_struct_only_where_the_unit_names_it() {
        let node = CType::Pointer(Box::new(CType::Const(Box::new(CType::Struct(
            AggregateName::tag("node"),
        )))));
        let int32 = CType::Int {
            bits: 32,
            signedness: r2types::Signedness::Signed,
        };
        let binary = CType::Function {
            ret: Box::new(int32.clone()),
            params: vec![int32.clone(), int32].into_boxed_slice(),
        };
        let signature = r2types::FunctionType {
            return_type: CType::Void,
            params: vec![node.clone(), binary.clone()],
            result_basis: r2source::Basis::Declared,
            bases: vec![r2source::Basis::Declared; 2],
            variadic: false,
        };
        let unnamed = Prototype::of(&signature, 2, &|_, _| false).map(|p| p.params);
        assert_eq!(unnamed, Some(vec![None, Some(binary.clone())]));
        let named = Prototype::of(&signature, 2, &|tag, union| {
            *tag == AggregateName::tag("node") && !union
        });
        assert_eq!(
            named.map(|p| p.params),
            Some(vec![Some(node), Some(binary)])
        );
        // `Node *` where `typedef struct Node Node`: the pointer names the struct.
        let typedefed = CType::Pointer(Box::new(CType::named(
            "Node",
            CType::Struct(AggregateName::tag("Node")),
        )));
        let spelled = spellable(&typedefed, &|tag, union| {
            *tag == AggregateName::tag("Node") && !union
        });
        assert_eq!(
            spelled,
            Some(CType::Pointer(Box::new(CType::Struct(AggregateName::tag(
                "Node"
            )))))
        );
        let by_value = r2types::FunctionType {
            params: vec![CType::Struct(AggregateName::tag("node"))],
            result_basis: r2source::Basis::Declared,
            bases: vec![r2source::Basis::Declared],
            ..signature
        };
        let by_value = Prototype::of(&by_value, 1, &|_, _| true).map(|p| p.params);
        assert_eq!(by_value, Some(vec![None]));
        assert_eq!(
            spellable(
                &CType::named("Node", CType::Struct(AggregateName::tag("Node"))),
                &|_, _| true
            ),
            None
        );
    }

    const CALL: u64 = 0x401000;
    const CALLEE: u64 = 0x402000;

    fn register(offset: u64) -> CanonicalStorageId {
        CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset,
            size: 8,
        }
    }

    /// x86-64 `call target; ret`, the call's interface stating no fixed argument and a `void`
    /// result, a variadic tail where `variadic`: the boundary is the arity's one owner (D776).
    fn call_artifact(
        target: r2il::Varnode,
        through: CanonicalStorageId,
        variadic: bool,
    ) -> SsaArtifact {
        let mut arch = r2il::ArchSpec::new("x86-64");
        for (name, offset) in [("rax", 0x00), ("rdi", 0x10), ("rsp", 0x28), ("rip", 0x30)] {
            arch.add_register(r2il::RegisterDef::new(name, offset, 8));
        }
        let mut block = r2il::R2ILBlock::new(CALL, 4);
        block.stamp_instruction(0, CALL);
        block.push(match target.is_const() {
            true => r2il::R2ILOp::Call { target },
            false => r2il::R2ILOp::CallInd { target },
        });
        block.push(r2il::R2ILOp::Return {
            target: r2il::Varnode::register(0x30, 8),
        });
        let interface = r2ssa::SourceCallSiteInterface::new(
            b"d776-call".to_vec(),
            r2ssa::SourceCallSiteIdentity::new(CALL, through),
            true,
            r2source::ConventionId::SysVAmd64,
            [],
            variadic,
            r2ssa::SourceCallResult::Void,
        )
        .expect("an exact call-site interface");
        let conventions = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
            .killed([register(0x00), register(0x10)])
            .preserved([register(0x28), register(0x30)])
            .conventions();
        SsaArtifact::for_decompile_with(
            &[block],
            r2ssa::DecompileInputs {
                arch: Some(&r2ssa::Arch::new(arch)),
                conventions: Some(conventions),
                call_site_interfaces: vec![interface],
                ..Default::default()
            },
        )
        .expect("prepared")
    }

    fn direct_call(variadic: bool) -> SsaArtifact {
        let target = CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Constant,
            offset: CALLEE,
            size: 8,
        };
        call_artifact(r2il::Varnode::constant(CALLEE, 8), target, variadic)
    }

    /// The call's plan, its callee named `callee` with `signature` where one is given.
    fn plan_of(
        artifact: &SsaArtifact,
        signature: Option<r2types::FunctionType>,
    ) -> Result<CallPlan, CallRefusal> {
        let (&site, call) = (artifact.facts().call_sites.by_id.iter())
            .next()
            .expect("the one call");
        let names = std::iter::once((CALLEE, "callee".to_string())).collect();
        let context = r2types::CalleeIdentityContext {
            function_names: &names,
            symbols: &Default::default(),
            callee_facts: &Default::default(),
        };
        let mut resolution = CalleeResolutionFacts::from_direct_call_targets(
            call.direct_target.map(|target| (call.at, target)),
            &context,
        );
        for identity in resolution.by_key.values_mut() {
            identity.class = CalleeClass::Internal;
            identity.signature = signature.clone();
        }
        planned(
            artifact,
            Some(&resolution),
            artifact.obligations(),
            (site, call.at),
        )
    }

    fn signature(params: usize, variadic: bool) -> r2types::FunctionType {
        let long = CType::Int {
            bits: 64,
            signedness: r2types::Signedness::Signed,
        };
        r2types::FunctionType {
            return_type: CType::Void,
            params: vec![long; params],
            result_basis: r2source::Basis::Solved,
            bases: vec![r2source::Basis::Solved; params],
            variadic,
        }
    }

    /// A call its boundary states fixed plans fixed, and a declaration that disagrees with the
    /// boundary's arity or variadic state is refused, never spelled.
    #[test]
    fn a_stated_fixed_call_plans_as_its_boundary_states() {
        let artifact = direct_call(false);
        let boundary = artifact
            .facts()
            .boundaries
            .calls
            .values()
            .next()
            .expect("a boundary");
        assert_eq!(boundary.variadic, Some(false));
        let plan = plan_of(&artifact, None).expect("a plan");
        assert!(!plan.variadic && plan.fixed == 0);
        let plan = plan_of(&artifact, Some(signature(0, false))).expect("the declaration agrees");
        assert!(!plan.variadic && plan.fixed == 0);
        for (params, variadic) in [(1, false), (0, true)] {
            let refused = plan_of(&artifact, Some(signature(params, variadic)));
            assert_eq!(
                refused.err(),
                Some(CallRefusal::SignatureArity),
                "{params} {variadic}"
            );
        }
    }

    /// A variadic call whose tail no count states: the boundary refuses its arguments, and the
    /// plan is that refusal, whatever else the boundary proves.
    #[test]
    fn a_variadic_call_no_count_states_is_the_boundary_s_refusal() {
        let artifact = direct_call(true);
        let boundary = artifact
            .facts()
            .boundaries
            .calls
            .values()
            .next()
            .expect("a boundary");
        assert_eq!(boundary.variadic, Some(true));
        assert!(
            !boundary.arguments_proven && boundary.results_complete,
            "{boundary:#?}"
        );
        let refused = plan_of(&artifact, None).err();
        assert!(
            matches!(refused, Some(CallRefusal::Boundary(_))),
            "{refused:?}"
        );
    }

    /// An indirect call no identity names goes through its target value, fixed as stated.
    #[test]
    fn an_indirect_fixed_call_plans_through_its_target() {
        let artifact = call_artifact(r2il::Varnode::register(0x00, 8), register(0x00), false);
        let plan = plan_of(&artifact, None).expect("a plan");
        assert!(matches!(plan.callee, Callee::Through(_)) && !plan.variadic);
    }
}
