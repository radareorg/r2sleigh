//! What a function hands back, decided once from the strongest evidence that answers.

use std::collections::BTreeMap;

use crate::{CTypeLike, EvidenceTypes, FunctionType};

/// The type a function returns, or why none may be claimed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReturnTypeFact {
    Decided {
        ty: CTypeLike,
        by: ReturnTypeEvidence,
    },
    /// No exit hands back a value, and the boundary does not prove there is
    /// none.
    ///
    /// No type is claimed for what the function returns. A caller still reads
    /// the convention's result carrier after the call, so a definition declares
    /// that carrier at its storage word and hands back a residual of it at
    /// every return: the header states only where the machine leaves a result,
    /// and the value is marked unproven where it is returned. `None` where no
    /// convention names a carrier C can declare.
    Unproven {
        carrier: Option<CTypeLike>,
        cause: Option<UnprovenCause>,
        /// Whether the returns spell their values through the carrier: r2ssa states a register.
        spelled: bool,
    },
    /// No type may be claimed (D833): the header declares the convention's carrier, as for an
    /// unproven result, and no reader takes it for a decided type.
    Refused {
        refusal: ReturnTypeRefusal,
        carrier: Option<CTypeLike>,
    },
}

/// Why a result is unproven, as the proof line and `afi` name it (doc/adr-scratch-result.md,
/// "Rendering of Unproven"); `None` where no return is reached.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum UnprovenCause {
    /// A defined value reaches a return, and no declaration and no reading caller decide it.
    Written,
    /// The body writes two result registers, and no caller's read chooses between them.
    Ambiguous,
    /// A return hands back the entry byte of an input location.
    EntryInput,
    /// No call reads the result, under the closed world.
    Unread,
    /// The result forwards through a cycle of callees that state none.
    ForwardCycle,
    /// The convention states no complete set of result lanes, so none is proven empty.
    LanesUnbounded,
}

impl UnprovenCause {
    /// The cause as the proof line and `afi` spell it.
    pub const fn name(self) -> &'static str {
        match self {
            Self::Written => "Written",
            Self::Ambiguous => "Ambiguous",
            Self::EntryInput => "EntryInput",
            Self::Unread => "Unread",
            Self::ForwardCycle => "ForwardCycle",
            Self::LanesUnbounded => "LanesUnbounded",
        }
    }

    /// The cause r2ssa's evidence names: the closed world's decision outranks the body's evidence,
    /// and a value reaching a return outranks a handed-back input.
    fn of(causes: &[r2ssa::SourceResultCause]) -> Option<Self> {
        use r2ssa::SourceResultCause as Cause;
        if causes.contains(&Cause::ForwardCycle) {
            return Some(Self::ForwardCycle);
        }
        if causes.contains(&Cause::Unread) {
            return Some(Self::Unread);
        }
        if causes.contains(&Cause::Ambiguous) {
            return Some(Self::Ambiguous);
        }
        let written = causes.iter().any(|cause| {
            !matches!(
                cause,
                Cause::HandedBack | Cause::NoReturn | Cause::LanesUnbounded
            )
        });
        if written {
            return Some(Self::Written);
        }
        if causes.contains(&Cause::HandedBack) {
            return Some(Self::EntryInput);
        }
        (causes.contains(&Cause::LanesUnbounded)).then_some(Self::LanesUnbounded)
    }
}

/// What decided a return type.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnTypeEvidence {
    /// The declaration's type graph states it, and every return certifies the carrier.
    ExactSource,
    /// The program's own declaration of this function states it.
    Declared,
    /// The recovered interface's storage word for the carrier every return certifies, as its parameters have.
    Carrier,
    /// Every returned value and every tail-called result has it.
    Exits,
    /// No exit hands back a value, and the boundary proves no result carrier is filled.
    VoidBoundary,
}

/// Why no return type may be claimed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ReturnTypeRefusal {
    /// A return hands back a value the evidence leaves untyped.
    UntypedReturn,
    /// A tail call whose site states no interface.
    UnreadTailCall,
    /// A tail call whose callee declares no result type.
    UntypedTailCall,
    /// Two exits hand back different types.
    Disagreement,
}

/// What one exit says about the returned type.
enum Exit {
    Typed(CTypeLike),
    /// A constant carries no type, only a value any type wide enough can hold.
    Constant(u64),
}

/// The result's standing as the sealed return fact states it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ResultStanding {
    /// A type is decided, on this confidence.
    Decided(r2source::Confidence),
    /// No exit is proven to hand a value back, and why, as `afi` names it.
    Unproven(Option<UnprovenCause>),
    /// No type may be claimed.
    Refused(ReturnTypeRefusal),
}

impl ResultStanding {
    /// How strongly the result's type is known: a decided one's confidence, else unknown.
    pub fn grade(&self) -> r2source::Grade {
        match self {
            Self::Decided(confidence) => confidence.ungranted_grade(),
            Self::Unproven(_) | Self::Refused(_) => r2source::Grade::Unknown,
        }
    }

    /// What a decided result takes for granted (D592); nothing for any other standing.
    pub fn premises(&self) -> Vec<r2source::Premise> {
        match self {
            Self::Decided(confidence) => confidence.premises.iter().collect(),
            Self::Unproven(_) | Self::Refused(_) => Vec::new(),
        }
    }

    /// Why the result is unproven, in `afi`'s words.
    pub fn cause_name(cause: Option<UnprovenCause>) -> &'static str {
        cause.map_or("no return reached", UnprovenCause::name)
    }

    /// Why no type may be claimed.
    pub const fn refusal_name(refusal: ReturnTypeRefusal) -> &'static str {
        match refusal {
            ReturnTypeRefusal::UntypedReturn => "UntypedReturn",
            ReturnTypeRefusal::UnreadTailCall => "UnreadTailCall",
            ReturnTypeRefusal::UntypedTailCall => "UntypedTailCall",
            ReturnTypeRefusal::Disagreement => "Disagreement",
        }
    }
}

/// The unsigned integer `bits` wide, else the convention's result storage word, where C has one.
fn carrier_word(source: &r2ssa::SsaArtifact, bits: Option<u32>) -> Option<CTypeLike> {
    let context = source.machine_context();
    bits.or_else(|| (context.return_value_carrier()).map(|storage| storage.size.saturating_mul(8)))
        .filter(|bits| CTypeLike::is_integer_width(*bits))
        .map(CTypeLike::uint)
}

impl ReturnTypeFact {
    /// The type, where one is decided.
    pub const fn decided(&self) -> Option<&CTypeLike> {
        match self {
            Self::Decided { ty, .. } => Some(ty),
            Self::Unproven { .. } | Self::Refused { .. } => None,
        }
    }

    /// The type a definition declares it returns: the decided type, or where
    /// the value is unproven, the result carrier a caller reads.
    ///
    /// The one answer every view of the function reads -- the rendered header
    /// and the function's own description -- so they cannot state two types.
    pub const fn declared(&self) -> Option<&CTypeLike> {
        match self {
            Self::Decided { ty, .. } => Some(ty),
            Self::Unproven { carrier, .. } | Self::Refused { carrier, .. } => carrier.as_ref(),
        }
    }

    /// Whether the boundary leaves what the function returns unproven.
    pub const fn is_unproven(&self) -> bool {
        matches!(self, Self::Unproven { .. })
    }

    /// The result type a caller's declaration states: the decided type, or a spelled unproven
    /// result's carrier, the typedef's target (doc/adr-scratch-result.md, "S1 and S2 as built").
    pub fn signature_type(&self) -> Option<&CTypeLike> {
        match self {
            Self::Decided { ty, .. } => Some(ty),
            Self::Unproven {
                carrier,
                spelled: true,
                ..
            } => carrier.as_ref(),
            Self::Unproven { .. } | Self::Refused { .. } => None,
        }
    }

    /// Why the result is unproven, where it is and a cause is named.
    pub const fn unproven_cause(&self) -> Option<UnprovenCause> {
        match self {
            Self::Unproven { cause, .. } => *cause,
            Self::Decided { .. } | Self::Refused { .. } => None,
        }
    }

    /// An unproven result, declared at the width the body's own returns write (r2ssa's seed), else
    /// at the convention's result slot's storage word, where C has an integer that wide.
    fn unproven(source: &r2ssa::SsaArtifact) -> Self {
        let context = source.machine_context();
        let unproven = (context.function_interface())
            .and_then(r2ssa::SourceFunctionInterface::unproven_result);
        let seed = unproven
            .and_then(r2ssa::SourceUnprovenResult::seed)
            .map(|seed| seed.bits);
        let cause = unproven.and_then(|result| UnprovenCause::of(result.causes()));
        Self::unproven_at(source, seed, cause, false)
    }

    /// An unproven result at `bits`, else at the convention's storage word.
    fn unproven_at(
        source: &r2ssa::SsaArtifact,
        bits: Option<u32>,
        cause: Option<UnprovenCause>,
        spelled: bool,
    ) -> Self {
        Self::Unproven {
            carrier: carrier_word(source, bits),
            cause,
            spelled,
        }
    }

    /// How the fact stands, the one reading `afi` and the verdict share: decided on its confidence,
    /// unproven, or refused; `None` where a decided type states no basis (D584, D833).
    pub fn standing(&self, artifact: &r2ssa::SsaArtifact) -> Option<ResultStanding> {
        Some(match self {
            // A decision the closed world made rests on its premises, as the result's own (D592).
            Self::Decided { .. } => {
                let premises = artifact.function().result_premises().iter().copied();
                ResultStanding::Decided(r2source::Confidence {
                    basis: self.basis(artifact)?,
                    premises: premises.collect(),
                })
            }
            Self::Unproven { cause, .. } => ResultStanding::Unproven(*cause),
            Self::Refused { refusal, .. } => ResultStanding::Refused(*refusal),
        })
    }

    /// What this return type rests on (doc/adr-provenance.md, C2); none where it is refused. A type
    /// the interface's graph states rests on what the interface's types are read from.
    pub fn basis(&self, source: &r2ssa::SsaArtifact) -> Option<r2source::confidence::Basis> {
        use r2source::confidence::Basis;
        Some(match self {
            Self::Decided { by, .. } => match by {
                ReturnTypeEvidence::ExactSource => {
                    source.machine_context().function_interface()?.types().basis
                }
                // The function's own prototype, as its debug information spells it.
                ReturnTypeEvidence::Declared => Basis::DebugInfo,
                // Every exit proven to hand back no value.
                ReturnTypeEvidence::VoidBoundary => Basis::Certified,
                // One type agreed by every exit: true of each, exact of none.
                ReturnTypeEvidence::Exits => Basis::Solved,
                // Only the width of the storage word every return certifies.
                ReturnTypeEvidence::Carrier => Basis::CarrierWidth,
            },
            // The convention's result slot, which no exit is proven to fill.
            Self::Unproven { .. } => Basis::Convention,
            Self::Refused { .. } => return None,
        })
    }

    /// Decide in order: the declared graph, the declaration, a void boundary, the recovered carrier, what every exit agrees on.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
        )
    )]
    pub(crate) fn decide(
        source: &r2ssa::SsaArtifact,
        signatures: &BTreeMap<r2ssa::CallSiteId, FunctionType>,
        evidence: &EvidenceTypes,
    ) -> Self {
        let fact = Self::decided_from(source, signatures, evidence);
        r2il::refusal_evidence!("return-type", "{:#x}: {fact:?}", source.function().entry);
        fact
    }

    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            entity_keyed_map,
            reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
        )
    )]
    fn decided_from(
        source: &r2ssa::SsaArtifact,
        signatures: &BTreeMap<r2ssa::CallSiteId, FunctionType>,
        evidence: &EvidenceTypes,
    ) -> Self {
        let interface = source.machine_context().function_interface();
        // A recovered interface's graph states the carrier the body fills, not a declaration.
        let read = interface.is_some_and(r2ssa::SourceFunctionInterface::types_are_declared);
        let graph = crate::exact_source_return_type(source);
        if let Some(ty) = graph.clone().filter(|_| read) {
            return Self::decided_by(ty, ReturnTypeEvidence::ExactSource);
        }
        if let Some(ty) = declared(source) {
            return Self::decided_by(ty, ReturnTypeEvidence::Declared);
        }
        // No return path is reached: nothing proves `void` (doc/adr-result-side.md, section 3).
        if interface.is_some_and(r2ssa::SourceFunctionInterface::no_return_reached) {
            let word = source.machine_context().result_slot();
            let bits = word.map(|slot| slot.size.saturating_mul(8));
            return Self::unproven_at(source, bits, None, true);
        }
        // r2ssa owns the result boundary: one it proved void leaves no type to agree on.
        if interface.map(r2ssa::SourceFunctionInterface::return_kind)
            == Some(r2ssa::SourceFunctionReturn::Void)
        {
            return Self::decided_by(CTypeLike::Void, ReturnTypeEvidence::VoidBoundary);
        }
        // A body's integer result no declaration and no reading call decides is written, not proven;
        // the closed world names why where it decided (D202, D166).
        if let Some(bits) = interface.and_then(written_bits) {
            let cause = interface.map(r2ssa::SourceFunctionInterface::written_cause);
            let cause = cause.and_then(|cause| UnprovenCause::of(&[cause]));
            return Self::unproven_at(source, Some(bits), cause, true);
        }
        // A return whose result r2ssa left unproven hands back something no exit can type.
        let unproven = interface.map(r2ssa::SourceFunctionInterface::return_kind)
            == Some(r2ssa::SourceFunctionReturn::Unproven);
        if unproven
            || (source.facts().boundaries.returns.values()).any(|boundary| boundary.result_unproven)
        {
            return Self::unproven(source);
        }
        // An integer register result a call reads is decided at the width the body writes (R3, D721).
        if let Some(bits) = interface.and_then(read_width) {
            let ty = graph.unwrap_or_else(|| CTypeLike::uint(bits));
            return Self::decided_by(ty, ReturnTypeEvidence::Carrier);
        }
        if let Some(ty) = graph {
            return Self::decided_by(ty, ReturnTypeEvidence::Carrier);
        }
        match agreed(exits(source, signatures, evidence)) {
            Ok(Some(ty)) => Self::decided_by(ty, ReturnTypeEvidence::Exits),
            Ok(None) => Self::unproven(source),
            Err(refusal) => Self::Refused {
                refusal,
                carrier: carrier_word(source, None),
            },
        }
    }

    const fn decided_by(ty: CTypeLike, by: ReturnTypeEvidence) -> Self {
        Self::Decided { ty, by }
    }

    /// A carrier's integer, signed as every returned value's seeds state at its width, else the
    /// unstated word; a sign fill is signed and a zero fill never is (R3, D721). O(returns).
    pub(crate) fn signed_by(
        self,
        source: &r2ssa::SsaArtifact,
        uses: &crate::class_evidence::ClassEvidence,
    ) -> Self {
        use crate::class_evidence::Evidence;
        let Self::Decided {
            ty: CTypeLike::Int { bits, .. },
            by: ReturnTypeEvidence::Carrier,
        } = self
        else {
            return self;
        };
        let graph = source.graph();
        let at_width = |value: r2ssa::ValueId| graph.var(value).size.saturating_mul(8) == bits;
        // The value itself, or the lane a conventional zero extension widened into the carrier.
        let lane = |value: r2ssa::ValueId| {
            let widened =
                (graph.def_inst(value).and_then(|inst| graph.op(inst))).and_then(|op| match op {
                    r2ssa::SSAOp::IntZExt { src, .. } => Some(*src),
                    _ => None,
                });
            Some(value)
                .filter(|value| at_width(*value))
                .or(widened.filter(|src| at_width(*src)))
        };
        let stated = (source.certificates().returns.iter())
            .filter_map(|certificate| lane(certificate.value))
            .fold(Evidence::NONE, |met, value| met.join(uses.at(value)));
        let Ok(width) = u8::try_from(bits) else {
            return self;
        };
        let interface = source.machine_context().function_interface();
        let fill = interface.and_then(|interface| fill(interface, bits));
        let sign = filled_sign(fill, stated);
        let integer = crate::IntegerDecl {
            bits: width,
            width: r2source::Basis::CarrierWidth,
            sign,
        };
        Self::decided_by(integer.spelled(), ReturnTypeEvidence::Carrier)
    }
}

/// A returned value's sign: its fill's, else what its uses state. A zero fill leaves out the signed
/// one, so only a proven unsigned one is left to type it, never a weak one.
fn filled_sign(fill: Option<Fill>, stated: crate::class_evidence::Evidence) -> crate::SignFact {
    let unsigned = stated.has(crate::class_evidence::Evidence::UNSIGNED);
    match fill {
        Some(Fill::Sign) => crate::SignFact::Signed(r2source::Basis::Decoded),
        Some(Fill::Zero) => crate::SignFact::of(false, unsigned),
        Some(Fill::Whole) | None => stated.sign(),
    }
}

/// The return type the program's declaration of this function states, from its interface's graph.
fn declared(source: &r2ssa::SsaArtifact) -> Option<CTypeLike> {
    let interface = source.machine_context().function_interface()?;
    if !interface.types_are_declared() {
        return None;
    }
    match interface.return_kind() {
        r2ssa::SourceFunctionReturn::Void => Some(CTypeLike::Void),
        _ => crate::convert::source_type_like(
            interface.type_graph()?,
            interface.return_logical_value()?.type_id(),
        ),
    }
}

/// The width a body's own integer result is written at, where nothing else states it: a float or a
/// pair a reading call decided stays a value (doc/adr-scratch-result.md, "Rendering of Unproven").
fn written_bits(interface: &r2ssa::SourceFunctionInterface) -> Option<u32> {
    (!interface.result_read_by_callers())
        .then(|| written_width(interface))
        .flatten()
}

/// The width a register result's returns write: its logical value's, within the storage word.
fn written_width(interface: &r2ssa::SourceFunctionInterface) -> Option<u32> {
    let r2ssa::SourceFunctionReturn::Register { storage } = interface.return_kind() else {
        return None;
    };
    let whole = storage.size.saturating_mul(8);
    let logical = (interface.return_logical_value())
        .and_then(|value| u32::try_from(value.carrier().size_bits()).ok());
    Some(logical.map_or(whole, |bits| bits.min(whole)))
}

/// The width a read integer result is decided at (R3, D721): the body's written width, exact for a
/// reader of any width (doc/adr-result-side.md, "D721 as built"). O(1).
fn read_width(interface: &r2ssa::SourceFunctionInterface) -> Option<u32> {
    let r2source::SourceClosedResult::Read(r2source::SourceReadLanes::Integer) =
        interface.closed_result()?
    else {
        return None;
    };
    written_width(interface)
}

/// What a register result leaves above its low `bits` on every path (doc/adr-result-side.md, "D721").
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Fill {
    /// Nothing: the value is the whole register.
    Whole,
    /// Zero: the value lies in `[0, 2^bits)`, so an unsigned type is exact for every reader.
    Zero,
    /// The value's sign: it lies in the signed range, so a signed type is exact for every reader.
    Sign,
}

/// The fill r2ssa states above a register result's low `bits`; none where it is the caller's, which
/// no reader of the source's type reads (psABI 3.2.3, AAPCS64 6.9).
fn fill(interface: &r2ssa::SourceFunctionInterface, bits: u32) -> Option<Fill> {
    let r2ssa::SourceFunctionReturn::Register { storage } = interface.return_kind() else {
        return None;
    };
    if bits >= storage.size.saturating_mul(8) {
        return Some(Fill::Whole);
    }
    let width = interface.result_width()?;
    if u32::from(width.logical).saturating_mul(8) != bits {
        return None;
    }
    match width.above {
        r2source::SourceAbove::Zero => Some(Fill::Zero),
        r2source::SourceAbove::Sign => Some(Fill::Sign),
        r2source::SourceAbove::Undefined => None,
    }
}

/// What each value-carrying return hands back, then each tail call's result.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
fn exits<'a>(
    source: &'a r2ssa::SsaArtifact,
    signatures: &'a BTreeMap<r2ssa::CallSiteId, FunctionType>,
    evidence: &'a EvidenceTypes,
) -> impl Iterator<Item = Result<Exit, ReturnTypeRefusal>> + 'a {
    let certificates = source.certificates();
    let returned = certificates.returns.iter().map(|certificate| {
        if let Some(ty) = evidence.value_type(certificate.value) {
            return Ok(Exit::Typed(ty.clone()));
        }
        source
            .value_var(certificate.value)
            .and_then(r2ssa::SSAVar::constant_bits)
            .map(Exit::Constant)
            .ok_or(ReturnTypeRefusal::UntypedReturn)
    });
    let tails = certificates
        .callsites
        .values()
        .filter(|certificate| certificate.transfer == r2ssa::CallSiteTransfer::TailCall)
        .map(|certificate| tail_result(source, signatures, certificate.call_site));
    returned.chain(tails)
}

/// What a tail call hands back on this function's behalf: nothing, or its callee's declared result.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "debt: keyed by a function's entity, to become an index over dense ids (ROADMAP LX2)"
    )
)]
fn tail_result(
    source: &r2ssa::SsaArtifact,
    signatures: &BTreeMap<r2ssa::CallSiteId, FunctionType>,
    call_site: r2ssa::CallSiteId,
) -> Result<Exit, ReturnTypeRefusal> {
    let interface = source
        .call_site_interface(call_site)
        .ok_or(ReturnTypeRefusal::UnreadTailCall)?;
    match interface.result() {
        r2ssa::SourceCallResult::Void => Ok(Exit::Typed(CTypeLike::Void)),
        r2ssa::SourceCallResult::Register { .. }
        | r2ssa::SourceCallResult::Pair { .. }
        | r2ssa::SourceCallResult::Unproven { .. }
        | r2ssa::SourceCallResult::Unstated { .. } => signatures
            .get(&call_site)
            .map(|signature| signature.return_type.clone())
            .filter(|ty| *ty != CTypeLike::Unknown)
            .map(Exit::Typed)
            .ok_or(ReturnTypeRefusal::UntypedTailCall),
    }
}

/// The one type every exit has, none where no exit hands back a value.
fn agreed(
    exits: impl Iterator<Item = Result<Exit, ReturnTypeRefusal>>,
) -> Result<Option<CTypeLike>, ReturnTypeRefusal> {
    let mut agreed: Option<CTypeLike> = None;
    let mut constants = Vec::new();
    for exit in exits {
        match exit? {
            Exit::Constant(value) => constants.push(value),
            Exit::Typed(ty) => match &agreed {
                Some(existing) if *existing != ty => return Err(ReturnTypeRefusal::Disagreement),
                Some(_) => {}
                None => agreed = Some(ty),
            },
        }
    }
    match agreed {
        None if constants.is_empty() => Ok(None),
        None => Err(ReturnTypeRefusal::UntypedReturn),
        Some(ty) if constants.iter().all(|value| holds(&ty, *value)) => Ok(Some(ty)),
        Some(_) => Err(ReturnTypeRefusal::Disagreement),
    }
}

/// Whether a returned constant is a value of this type: an integer wide enough, or a null pointer.
fn holds(ty: &CTypeLike, value: u64) -> bool {
    match ty {
        CTypeLike::Int { bits, .. } => *bits >= 64 || value >> bits == 0,
        CTypeLike::Bool => value <= 1,
        CTypeLike::Pointer(_) => value == 0,
        CTypeLike::Typedef { ty, .. } | CTypeLike::Const(ty) => holds(ty, value),
        _ => false,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A body with one `ret`.
    fn returning() -> r2ssa::SsaArtifact {
        let mut block = r2il::R2ILBlock::new(0x1000, 1);
        block.push(r2il::R2ILOp::Return {
            target: r2il::Varnode::register(0x40, 8),
        });
        r2ssa::SsaArtifact::raw(&[block], None).expect("an artifact")
    }

    /// The one standing `afi` and the verdict read: a decided result on its basis and its premises,
    /// an unproven or refused one on neither, so no refusal reads as proven (D584, D833).
    #[test]
    fn a_standing_carries_a_decided_results_premises_and_nothing_else() {
        let premised = returning();
        let solved = ReturnTypeFact::Decided {
            ty: int(64),
            by: ReturnTypeEvidence::Exits,
        };
        let standing = solved.standing(&premised).expect("a decided basis");
        let confidence = r2source::Confidence::of(r2source::Basis::Solved);
        assert_eq!(standing, ResultStanding::Decided(confidence.clone()));
        let closed = r2source::Premise::ClosedWorld;
        let assumed = ResultStanding::Decided(confidence.assuming(closed));
        assert_eq!(assumed.grade(), r2source::Grade::Assumed);
        assert_eq!(assumed.premises(), [closed]);
        let cause = Some(UnprovenCause::Written);
        let unproven = ReturnTypeFact::Unproven {
            carrier: Some(int(64)),
            cause,
            spelled: true,
        };
        assert_eq!(unproven.unproven_cause(), cause);
        let unproven = unproven.standing(&premised).expect("an unproven standing");
        assert_eq!(unproven, ResultStanding::Unproven(cause));
        let refusal = ReturnTypeRefusal::UnreadTailCall;
        let refused = ReturnTypeFact::Refused {
            refusal,
            carrier: Some(int(64)),
        };
        assert_eq!(refused.unproven_cause(), None);
        let refused = refused.standing(&premised).expect("a refused standing");
        assert_eq!(refused, ResultStanding::Refused(refusal));
        for standing in [unproven, refused] {
            assert!(standing.premises().is_empty(), "{standing:?}");
            assert_eq!(standing.grade(), r2source::Grade::Unknown, "{standing:?}");
        }
    }

    /// `afi` and the listing spell a standing in these words (D584).
    #[test]
    fn a_standing_is_spelled_in_afis_words() {
        assert_eq!(ResultStanding::cause_name(None), "no return reached");
        let written = Some(UnprovenCause::Written);
        assert_eq!(
            ResultStanding::cause_name(written),
            UnprovenCause::Written.name()
        );
        let names = [
            ReturnTypeRefusal::UntypedReturn,
            ReturnTypeRefusal::UnreadTailCall,
            ReturnTypeRefusal::UntypedTailCall,
            ReturnTypeRefusal::Disagreement,
        ]
        .map(ResultStanding::refusal_name);
        let spelled = [
            "UntypedReturn",
            "UnreadTailCall",
            "UntypedTailCall",
            "Disagreement",
        ];
        assert_eq!(names, spelled);
    }

    fn int(bits: u32) -> CTypeLike {
        CTypeLike::uint(bits)
    }

    fn agree(
        exits: Vec<Result<Exit, ReturnTypeRefusal>>,
    ) -> Result<Option<CTypeLike>, ReturnTypeRefusal> {
        agreed(exits.into_iter())
    }

    /// A register result of `logical` bits in RAX, read by a call, its bytes above left `above`.
    fn read_at(logical: u64, above: r2source::SourceAbove) -> r2ssa::SourceFunctionInterface {
        let rax = r2ssa::CanonicalStorageId {
            space: r2ssa::CanonicalStorageSpace::Register,
            offset: 0,
            size: 8,
        };
        let carrier = match logical {
            64 => r2ssa::SourceCarrierKind::Full,
            _ => r2ssa::SourceCarrierKind::LowBits,
        };
        let value = r2ssa::SourceLogicalValue::new(
            0,
            r2ssa::SourceCarrierProjection::new(carrier, 0, logical),
        );
        let kind = r2ssa::SourceTypeKind::SignedInteger;
        let graph =
            r2ssa::SourceTypeGraph::new([r2ssa::SourceType::new(0, kind, logical, logical)], [])
                .expect("a type graph");
        let interface = r2ssa::SourceFunctionInterface::new_exact_with_logical_types(
            b"read-width".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [],
            r2ssa::SourceFunctionReturn::Register { storage: rax },
            [],
            [],
            Some(value),
            Some(graph),
        )
        .expect("an interface");
        let read = r2source::SourceClosedResult::Read(r2source::SourceReadLanes::Integer);
        interface
            .with_closed_result(r2source::SourceClosedDecision {
                result: Some(read),
                integer_unread: false,
                through_slot: false,
            })
            .with_result_above(above)
    }

    /// R3 (D721): a read result is decided at the width the body writes, whatever lies above it;
    /// the fill states the sign a wider reader extends by, and nothing where it is the caller's.
    #[test]
    fn a_read_result_is_decided_at_the_written_width_and_its_fill_states_the_sign() {
        use r2source::SourceAbove::{Sign, Undefined, Zero};
        for above in [Zero, Sign, Undefined] {
            assert_eq!(read_width(&read_at(32, above)), Some(32));
        }
        assert_eq!(fill(&read_at(32, Zero), 32), Some(Fill::Zero));
        assert_eq!(fill(&read_at(32, Sign), 32), Some(Fill::Sign));
        assert_eq!(fill(&read_at(32, Undefined), 32), None);
        assert_eq!(fill(&read_at(64, Undefined), 64), Some(Fill::Whole));
    }

    /// A weak sign is no proof under any fill, and contradicts one only where the fill says nothing.
    #[test]
    fn a_weak_sign_types_no_result() {
        use crate::SignFact;
        use crate::class_evidence::Evidence as E;
        let proven = r2source::Basis::Decoded;
        for (stated, zero, whole) in [
            (
                E::UNSIGNED,
                SignFact::Unsigned(proven),
                SignFact::Unsigned(proven),
            ),
            (E::SIGNED, SignFact::Unstated, SignFact::Signed(proven)),
            (E::WEAK_UNSIGNED, SignFact::Unstated, SignFact::Unstated),
            (
                E::SIGNED.join(E::WEAK_UNSIGNED),
                SignFact::Unstated,
                SignFact::Conflict,
            ),
        ] {
            assert_eq!(filled_sign(Some(Fill::Zero), stated), zero, "{stated:?}");
            assert_eq!(filled_sign(Some(Fill::Whole), stated), whole, "{stated:?}");
            assert_eq!(filled_sign(None, stated), whole, "{stated:?}");
            let sign = filled_sign(Some(Fill::Sign), stated);
            assert_eq!(sign, SignFact::Signed(proven), "{stated:?}");
        }
    }

    /// The proof line and `afi` spell each cause by its own name.
    #[test]
    fn each_unproven_cause_is_spelled_by_its_name() {
        use UnprovenCause::*;
        let causes = [
            Written,
            Ambiguous,
            EntryInput,
            Unread,
            ForwardCycle,
            LanesUnbounded,
        ];
        let names = causes.map(UnprovenCause::name);
        let spelled = [
            "Written",
            "Ambiguous",
            "EntryInput",
            "Unread",
            "ForwardCycle",
            "LanesUnbounded",
        ];
        assert_eq!(names, spelled);
    }

    #[test]
    fn a_value_return_and_a_tail_to_a_void_callee_disagree() {
        let exits = vec![Ok(Exit::Typed(int(32))), Ok(Exit::Typed(CTypeLike::Void))];
        assert_eq!(agree(exits), Err(ReturnTypeRefusal::Disagreement));
    }

    #[test]
    fn a_constant_agrees_with_any_type_that_holds_it() {
        let fits = vec![Ok(Exit::Constant(0xffff_ffff)), Ok(Exit::Typed(int(32)))];
        assert_eq!(agree(fits), Ok(Some(int(32))));
        let wide = vec![Ok(Exit::Constant(1 << 32)), Ok(Exit::Typed(int(32)))];
        assert_eq!(agree(wide), Err(ReturnTypeRefusal::Disagreement));
        let null = vec![
            Ok(Exit::Constant(0)),
            Ok(Exit::Typed(CTypeLike::ptr(CTypeLike::Void))),
        ];
        assert_eq!(agree(null), Ok(Some(CTypeLike::ptr(CTypeLike::Void))));
    }

    #[test]
    fn untyped_exits_refuse_rather_than_guess() {
        assert_eq!(
            agree(vec![Ok(Exit::Constant(1))]),
            Err(ReturnTypeRefusal::UntypedReturn)
        );
        let untyped_tail = vec![
            Ok(Exit::Typed(int(64))),
            Err(ReturnTypeRefusal::UntypedTailCall),
        ];
        assert_eq!(agree(untyped_tail), Err(ReturnTypeRefusal::UntypedTailCall));
        assert_eq!(agree(Vec::new()), Ok(None));
    }
}
