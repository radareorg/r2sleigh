//! What crosses a call or a return, and on whose authority.

use super::*;

/// Prove the count of one variadic call from its own literal format.
///
/// The rule naming the format parameter comes from the exact radare2
/// prototype already correlated with this callsite. The literal contents come
/// from the same immutable source snapshot. Register liveness is intentionally
/// absent from this decision: it can prove a requested carrier's value after
/// the count is known, but it cannot decide how many arguments the call made.
pub(crate) fn variadic_callsite_argument_count(
    function: &SSAFunction,
    prep: Option<&crate::DecompilePrepFacts>,
    graph: &SsaGraph,
    machine_context: &SourceMachineContext,
    interface: &r2source::SourceCallSiteInterface,
    fixed_arguments: &[Option<SourceCallArgumentFact>],
    forwarding: &FormatForwardingLookup<'_>,
) -> Result<VariadicCallsiteArgumentCountEvidence, VariadicCallsiteArgumentCountRefusal> {
    let Some(parameter_rule) = interface.format_parameter_rule() else {
        let bound = (interface.exact_callee_interface())
            .and_then(r2source::SourceFunctionInterface::tail_count)
            .ok_or(VariadicCallsiteArgumentCountRefusal::MissingFormatParameter)?;
        return counted_tail_argument_count(graph, prep, interface, fixed_arguments, bound);
    };
    let parameter_index = parameter_rule.parameter_index();
    let format_argument_index = usize::try_from(parameter_index)
        .map_err(|_| VariadicCallsiteArgumentCountRefusal::FormatArgumentUnavailable)?;
    let format_value = fixed_arguments
        .get(format_argument_index)
        .and_then(Option::as_ref)
        .ok_or(VariadicCallsiteArgumentCountRefusal::FormatArgumentUnavailable)?;
    let SourceCallArgumentValue::Value(format_value) = format_value.value else {
        r2il::refusal_evidence!(
            "variadic-format-literal",
            "format argument {format_argument_index} is the entry carrier, not a value this function defines"
        );
        return Err(VariadicCallsiteArgumentCountRefusal::FormatArgumentNotLiteral);
    };
    let format_var = graph
        .value(format_value)
        .map(|value| &value.var)
        .ok_or(VariadicCallsiteArgumentCountRefusal::FormatArgumentUnavailable)?;
    // A compiler that merges two `fprintf` calls leaves one call site whose
    // format argument is a phi of two literals. The count is a property of the
    // format, so formats that agree prove it exactly as a single one does.
    if resolve_const_value(graph, prep, format_value).is_none() {
        return merged_format_literal_argument_count(
            FormatLiteralContext {
                function,
                prep,
                graph,
                machine_context,
                forwarding,
            },
            interface,
            parameter_rule,
            format_value,
            format_argument_index,
        );
    }
    let format_literal_address =
        resolve_const_value(graph, prep, format_value).ok_or_else(|| {
            r2il::refusal_evidence!(
                "variadic-format-literal",
                "format argument {format_argument_index} at {:?} is {:?} (root {:?}), \
                 graph literal {:?}, defined by {:?}",
                interface
                    .arguments()
                    .get(format_argument_index)
                    .map(|argument| argument.location()),
                format_var,
                prep.map(|prep| prep.canonical_root(format_value)),
                resolve_graph_literal_value(graph, prep, format_value),
                graph
                    .value(format_value)
                    .and_then(|value| graph.def_inst(value.id))
                    .and_then(|id| graph.inst(id))
                    .map(|inst| format!("{:?}", inst.payload)
                        .chars()
                        .take(80)
                        .collect::<String>())
            );
            VariadicCallsiteArgumentCountRefusal::FormatArgumentNotLiteral
        })?;
    let format = machine_context
        .source_string_literal(format_literal_address)
        .ok_or_else(|| {
            r2il::refusal_evidence!(
                "variadic-format-literal",
                "format argument {format_argument_index} points at {format_literal_address:#x}, where the source carries no string literal; the table holds {} literals",
                machine_context.source_string_literal_count()
            );
            VariadicCallsiteArgumentCountRefusal::FormatArgumentNotLiteral
        })?;
    let consumed = r2abi::format::printf_consumed_arguments(format)
        .map_err(|_| VariadicCallsiteArgumentCountRefusal::InvalidFormatString)?;
    // The block's fold that bounds the call's stack read the same format (D409).
    debug_assert!(
        (machine_context.format_tail(interface.identity().instruction()))
            .is_none_or(|early| *early == consumed),
        "the call's block and its values fold its format to different texts"
    );
    unclassed(&consumed, format_argument_index)?;
    // A floating operand travels in the floating sequence, which this recovery walks only where
    // it shares positions with the integer one (Microsoft x64) or the tail is on the stack.
    if consumed.any_floating && !floating_tail_placed(machine_context) {
        r2il::refusal_evidence!(
            "variadic-format-literal",
            "format argument {format_argument_index} at {format_literal_address:#x} consumes a floating operand, which this recovery cannot place"
        );
        return Err(VariadicCallsiteArgumentCountRefusal::FloatingVariadicArgument);
    }
    let format_consumed_argument_count = consumed.count;
    let floating_operands = consumed.floating;
    let total_argument_count = interface
        .arguments()
        .len()
        .checked_add(format_consumed_argument_count)
        .ok_or(VariadicCallsiteArgumentCountRefusal::ArgumentCountOverflow)?;
    Ok(VariadicCallsiteArgumentCountEvidence {
        basis: VariadicCountBasis::Format(FormatCountEvidence {
            parameter_rule,
            merged_literals: false,
            format_argument_index,
            format_literal_address,
            format_consumed_argument_count,
            floating_operands,
        }),
        total_argument_count,
    })
}

/// A variadic call's count from the constant it passes for the parameter its callee's loop bounds
/// its tail by (ADR "Count-driven tail"); any other count stays a counted residual.
fn counted_tail_argument_count(
    graph: &SsaGraph,
    prep: Option<&crate::DecompilePrepFacts>,
    interface: &r2source::SourceCallSiteInterface,
    fixed_arguments: &[Option<SourceCallArgumentFact>],
    bound: r2source::SourceTailCount,
) -> Result<VariadicCallsiteArgumentCountEvidence, VariadicCallsiteArgumentCountRefusal> {
    // A tail this long is no call a count of constants places; the carriers would not be there.
    const LONGEST_TAIL: usize = 1024;
    let index = usize::try_from(bound.parameter_index)
        .map_err(|_| VariadicCallsiteArgumentCountRefusal::CountArgumentUnavailable)?;
    let argument = fixed_arguments
        .get(index)
        .and_then(Option::as_ref)
        .ok_or(VariadicCallsiteArgumentCountRefusal::CountArgumentUnavailable)?;
    let not_constant = match bound.is_flagged() {
        true => VariadicCallsiteArgumentCountRefusal::FlagNotConstant,
        false => VariadicCallsiteArgumentCountRefusal::CountArgumentNotConstant,
    };
    let SourceCallArgumentValue::Value(value) = argument.value else {
        return Err(not_constant);
    };
    let bits = resolve_const_value(graph, prep, value).ok_or(not_constant)?;
    let tail_arguments = bound
        .bound(bits)
        .filter(|tail| *tail <= LONGEST_TAIL)
        .ok_or(VariadicCallsiteArgumentCountRefusal::ArgumentCountOverflow)?;
    let total_argument_count = interface
        .arguments()
        .len()
        .checked_add(tail_arguments)
        .ok_or(VariadicCallsiteArgumentCountRefusal::ArgumentCountOverflow)?;
    Ok(VariadicCallsiteArgumentCountEvidence {
        basis: VariadicCountBasis::Count(TailCountEvidence {
            bound,
            tail_arguments,
        }),
        total_argument_count,
    })
}

/// Every format literal that can reach one merged format argument.
///
/// `None` as soon as a reaching definition is something other than a merge, a
/// copy, or a constant: a count proved from some of the formats would be a
/// count proved from none of them.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(
        entity_keyed_map,
        reason = "a walk guard of one query: the few ids one walk visits, where a bitset would cost O(values) per query"
    )
)]
pub(crate) fn reaching_format_literals(
    context: FormatLiteralContext<'_>,
    value: ValueId,
    seen: &mut BTreeSet<ValueId>,
    found: &mut BTreeSet<u64>,
) -> bool {
    let FormatLiteralContext {
        prep,
        graph,
        forwarding,
        ..
    } = context;
    if !seen.insert(value) {
        return true;
    }
    if graph.value(value).is_none() {
        return false;
    }
    if let Some(address) = resolve_const_value(graph, prep, value) {
        found.insert(address);
        return true;
    }
    let Some(definition) = graph.def_inst(value).and_then(|inst| graph.inst(inst)) else {
        r2il::refusal_evidence!(
            "variadic-format-literal",
            "reaching format walk stops at {value:?} ({}), which nothing in this function defines",
            graph.var(value).display_name()
        );
        return false;
    };
    match &definition.payload {
        InstPayload::Phi { .. } | InstPayload::Op(SSAOp::Copy { .. }) => graph
            .inputs(definition.id)
            .iter()
            .all(|input| reaching_format_literals(context, *input, seen, found)),
        // A conditional move selects the format the same way a merge does, and
        // `cmov` is how a compiler spells the choice when it does not branch.
        // Only the two results can be the format; the condition is not one.
        InstPayload::Op(SSAOp::Select { .. }) => graph
            .inputs(definition.id)
            .iter()
            .skip(1)
            .all(|input| reaching_format_literals(context, *input, seen, found)),
        InstPayload::Op(op) => {
            // An address the code computes from constants -- a page and an
            // offset, the way arm64 spells one -- is the literal it names.
            if let Some(address) = crate::constant::prepared_folded_value(graph, prep, value) {
                found.insert(address);
                return true;
            }
            // A translation of a msgid consumes what the msgid consumes, so
            // the literal handed to the translator is the one that counts.
            if let Some(msgid) = forwarding.translated_msgid(context, value) {
                return reaching_format_literals(context, msgid, seen, found);
            }
            // Which operation the walk cannot see through is the fact that
            // decides whether the count is unprovable or merely unproven here.
            r2il::refusal_evidence!(
                "variadic-format-literal",
                "reaching format walk stops at {value:?} ({}), defined by {}",
                graph.var(value).display_name(),
                format!("{op:?}").chars().take(60).collect::<String>()
            );
            false
        }
    }
}

/// What a format value resolves through beyond copies and merges.
///
/// `printf(_("..."), ...)` hands `printf` whatever `gettext` returned, so the
/// walk over reaching literals meets a call result and stops. The call that
/// produced it carries the rule saying it returns a translation of its own
/// argument, and that argument's literal is the one whose conversions count.
pub(crate) struct FormatForwardingLookup<'a> {
    pub(crate) call_sites: &'a CallSiteFacts,
    pub(crate) entry_values: &'a BTreeMap<CanonicalStorageId, Option<ValueId>>,
}

/// Why an instruction names no call whose result it defines.
enum DefineMiss {
    Unplaced,
    NotADefine { block_addr: u64, op_index: usize },
    NoSite { block_addr: u64 },
}

/// The call whose result `definition` defines: `CallDefine`s follow their call in a run, so the
/// walk back over the run reaches it; a call answers for itself. O(run).
fn call_of_define(
    call_sites: &CallSiteFacts,
    graph: &SsaGraph,
    definition: InstId,
) -> Result<CallSiteId, DefineMiss> {
    if let Some(call_site) = call_sites.by_inst.get(definition) {
        return Ok(*call_site);
    }
    let (block_addr, op_index) = graph.walk_start(definition).ok_or(DefineMiss::Unplaced)?;
    let block = graph.inst(definition).ok_or(DefineMiss::Unplaced)?.block;
    let insts = graph.op_insts(block);
    let defines = |inst: &InstId| matches!(graph.op(*inst), Some(SSAOp::CallDefine { .. }));
    if !insts.get(op_index).is_some_and(defines) {
        return Err(DefineMiss::NotADefine {
            block_addr,
            op_index,
        });
    }
    let call = (insts[..op_index].iter().rev()).find(|inst| !defines(inst));
    let call = call.ok_or(DefineMiss::Unplaced)?;
    (call_sites.by_inst.get(*call).copied()).ok_or(DefineMiss::NoSite { block_addr })
}

/// What every step of the format-literal question needs, in one place.
///
/// The walk and the merge take the same four invariants, and threading them
/// one by one had grown the signatures past the point where the varying
/// arguments were visible. `VariadicCallsiteRecovery` is the same shape for
/// the carrier question.
#[derive(Copy, Clone)]
pub(crate) struct FormatLiteralContext<'a> {
    pub(crate) function: &'a SSAFunction,
    pub(crate) prep: Option<&'a crate::DecompilePrepFacts>,
    pub(crate) graph: &'a SsaGraph,
    pub(crate) machine_context: &'a SourceMachineContext,
    pub(crate) forwarding: &'a FormatForwardingLookup<'a>,
}

impl FormatForwardingLookup<'_> {
    /// The call whose result this instruction defines, with the evidence of a miss.
    fn call_of_result(&self, graph: &SsaGraph, definition: InstId) -> Option<CallSiteId> {
        match call_of_define(self.call_sites, graph, definition) {
            Ok(site) => Some(site),
            Err(DefineMiss::NotADefine {
                block_addr,
                op_index,
            }) => {
                r2il::refusal_evidence!(
                    "variadic-format-literal",
                    "{definition:?} at {block_addr:#x}:{op_index} defines the format but the graph spells it {}",
                    graph
                        .inst(definition)
                        .map_or("nothing".to_string(), |inst| format!("{:?}", inst.payload)
                            .chars()
                            .take(28)
                            .collect::<String>())
                );
                None
            }
            Err(DefineMiss::NoSite { block_addr }) => {
                r2il::refusal_evidence!(
                    "variadic-format-literal",
                    "the call at {block_addr:#x} defining the format correlates to no call site"
                );
                None
            }
            Err(DefineMiss::Unplaced) => None,
        }
    }

    /// The msgid a translation call was handed, when `value` is its result.
    fn translated_msgid(
        &self,
        context: FormatLiteralContext<'_>,
        value: ValueId,
    ) -> Option<ValueId> {
        let FormatLiteralContext {
            function,
            prep,
            graph,
            machine_context,
            ..
        } = context;
        let definition = graph.def_inst(value)?;
        // A call's results are `CallDefine` operations that follow it, so the
        // value's own definition is not the call; the call is the operation
        // the run of defines began after.
        let Some(call_site) = self.call_of_result(graph, definition) else {
            r2il::refusal_evidence!(
                "variadic-format-literal",
                "{value:?} is defined by {definition:?}, which no call of this function results in"
            );
            return None;
        };
        let call_site = &call_site;
        let fact = self.call_sites.by_id.get(call_site)?;
        let interface = machine_context.call_site_interface(fact.raw_identity?)?;
        let Some(rule) = interface.format_forwarding() else {
            r2il::refusal_evidence!(
                "variadic-format-literal",
                "{value:?} came from the call at {:#x}, which returns no translation",
                fact.direct_target.unwrap_or_default()
            );
            return None;
        };
        let index = usize::try_from(rule.msgid_argument_index()).ok()?;
        let storage = interface.arguments().get(index)?.register_storage()?;
        let (block_addr, op_index) = graph.walk_start(fact.at)?;
        let at = CallPosition {
            function,
            prep,
            graph,
            block_addr,
            op_index,
            walks: None,
        };
        match reaching_abi_argument_in_block(&at, machine_context, self.entry_values, storage)? {
            SourceCallArgumentValue::Value(msgid) => {
                r2il::refusal_evidence!(
                    "variadic-format-literal",
                    "{value:?} is a translation of argument {index}, {msgid:?}"
                );
                Some(msgid)
            }
            SourceCallArgumentValue::PreservedEntry => None,
        }
    }
}

/// Whether the convention puts every variadic operand on the stack, where a floating one is placed
/// like any other.
fn variadic_tail_on_stack(machine_context: &SourceMachineContext) -> bool {
    machine_context
        .convention()
        .is_some_and(|model| model.forms.variadic_on_stack)
}

/// A tail whose operands' classes the format does not all state refuses its count, as the
/// counted read does (D826): one predicate, `PrintfConsumedArguments::classable`.
fn unclassed(
    consumed: &r2abi::format::PrintfConsumedArguments,
    format_argument_index: usize,
) -> Result<(), VariadicCallsiteArgumentCountRefusal> {
    if consumed.classable() {
        return Ok(());
    }
    r2il::refusal_evidence!(
        "variadic-format-literal",
        "format argument {format_argument_index} leaves a tail operand's class unstated (long double {}, gapped {}, {} operands)",
        consumed.long_double,
        consumed.gapped,
        consumed.count
    );
    Err(VariadicCallsiteArgumentCountRefusal::UnclassedOperand)
}

/// Whether the convention places a floating tail operand: on the stack, or at a shared position.
fn floating_tail_placed(machine_context: &SourceMachineContext) -> bool {
    variadic_tail_on_stack(machine_context)
        || (machine_context.convention()).is_some_and(|model| model.shares_positions())
}

/// Prove a merged variadic count from formats that agree.
pub(crate) fn merged_format_literal_argument_count(
    context: FormatLiteralContext<'_>,
    interface: &r2source::SourceCallSiteInterface,
    parameter_rule: r2source::SourceFormatParameterRule,
    format_value: ValueId,
    format_argument_index: usize,
) -> Result<VariadicCallsiteArgumentCountEvidence, VariadicCallsiteArgumentCountRefusal> {
    let machine_context = context.machine_context;
    let mut addresses = BTreeSet::new();
    if !reaching_format_literals(context, format_value, &mut BTreeSet::new(), &mut addresses)
        || addresses.is_empty()
    {
        r2il::refusal_evidence!(
            "variadic-format-literal",
            "format argument {format_argument_index} reaches {} literals and at least one value that is not one",
            addresses.len()
        );
        return Err(VariadicCallsiteArgumentCountRefusal::FormatArgumentNotLiteral);
    }
    let mut agreed: Option<usize> = None;
    let mut classes: Option<u64> = None;
    for address in &addresses {
        let Some(format) = machine_context.source_string_literal(*address) else {
            r2il::refusal_evidence!(
                "variadic-format-literal",
                "merged format argument {format_argument_index} reaches {address:#x}, where the source carries no string literal; the table holds {} literals",
                machine_context.source_string_literal_count()
            );
            return Err(VariadicCallsiteArgumentCountRefusal::FormatArgumentNotLiteral);
        };
        let consumed = r2abi::format::printf_consumed_arguments(format)
            .map_err(|_| VariadicCallsiteArgumentCountRefusal::InvalidFormatString)?;
        unclassed(&consumed, format_argument_index)?;
        if consumed.any_floating && !floating_tail_placed(machine_context) {
            r2il::refusal_evidence!(
                "variadic-format-literal",
                "merged format argument {format_argument_index} reaches {address:#x}, which consumes a floating operand"
            );
            return Err(VariadicCallsiteArgumentCountRefusal::FloatingVariadicArgument);
        }
        // Formats whose floating operands differ pass different carriers on their paths.
        if *classes.get_or_insert(consumed.floating) != consumed.floating {
            r2il::refusal_evidence!(
                "variadic-format-literal",
                "merged format argument {format_argument_index} reaches formats whose floating operands differ"
            );
            return Err(VariadicCallsiteArgumentCountRefusal::FloatingVariadicArgument);
        }
        // A call two paths share passes the same carriers on both, so the
        // call passes as many operands as the format that consumes most; on
        // the other path the surplus is what the machine passed too.
        let count = consumed.count;
        match agreed {
            None => agreed = Some(count),
            Some(existing) if existing == count => {}
            Some(existing) => {
                r2il::refusal_evidence!(
                    "variadic-format-literal",
                    "merged format argument {format_argument_index} reaches formats consuming {existing} and {count} arguments; the call passes {}",
                    existing.max(count)
                );
                agreed = Some(existing.max(count));
            }
        }
    }
    let format_consumed_argument_count =
        agreed.ok_or(VariadicCallsiteArgumentCountRefusal::FormatArgumentNotLiteral)?;
    let total_argument_count = interface
        .arguments()
        .len()
        .checked_add(format_consumed_argument_count)
        .ok_or(VariadicCallsiteArgumentCountRefusal::ArgumentCountOverflow)?;
    let format_literal_address = *addresses
        .first()
        .ok_or(VariadicCallsiteArgumentCountRefusal::FormatArgumentNotLiteral)?;
    r2il::refusal_evidence!(
        "variadic-format-literal",
        "merged format argument {format_argument_index} agrees on {format_consumed_argument_count} arguments across {addresses:?}"
    );
    // One literal reached through copies is one literal, and saying it was a
    // merge would claim a proof this call did not need.
    Ok(VariadicCallsiteArgumentCountEvidence {
        basis: VariadicCountBasis::Format(FormatCountEvidence {
            parameter_rule,
            merged_literals: addresses.len() > 1,
            format_argument_index,
            format_literal_address,
            format_consumed_argument_count,
            floating_operands: classes.unwrap_or(0),
        }),
        total_argument_count,
    })
}

/// Recover exactly the carriers requested by a proven format count.
pub(crate) struct VariadicCallsiteRecovery<'a> {
    pub(crate) function: &'a SSAFunction,
    pub(crate) prep: Option<&'a crate::DecompilePrepFacts>,
    pub(crate) graph: &'a SsaGraph,
    pub(crate) machine_context: &'a SourceMachineContext,
    pub(crate) entry_values: &'a BTreeMap<CanonicalStorageId, Option<ValueId>>,
    pub(crate) block_addr: u64,
    pub(crate) op_index: usize,
}

pub(crate) fn variadic_callsite_arguments(
    recovery: VariadicCallsiteRecovery<'_>,
    interface: &r2source::SourceCallSiteInterface,
    fixed_arguments: &[Option<SourceCallArgumentFact>],
    evidence: VariadicCallsiteArgumentCountEvidence,
    mut stack_pointer: Option<&mut ReachingStorage<'_>>,
) -> Result<Vec<SourceCallArgumentFact>, VariadicCallsiteArgumentCountRefusal> {
    let convention = recovery
        .machine_context
        .convention()
        .ok_or(VariadicCallsiteArgumentCountRefusal::CallingConventionMismatch)?;
    let slots = convention.arguments(r2source::convention::SlotClass::Integer);
    if convention.id != interface.convention()
        || interface.arguments().len() > slots.len()
        || interface
            .arguments()
            .iter()
            .zip(slots)
            .any(|(argument, slot)| argument.register_storage() != Some(*slot))
    {
        return Err(VariadicCallsiteArgumentCountRefusal::CallingConventionMismatch);
    }
    // Arguments past the register carriers go in the outgoing argument area,
    // and the convention says where. Without that placement the register
    // prefix is all there is, and calling it the complete call would be a
    // false claim about a call that passes more.
    let stack_placement = convention.stack_arguments();
    // Where a position past the fixed prefix sits: the next register, or the
    // stack. Apple's arm64 ABI puts the whole variadic tail on the stack from
    // its first slot, whatever registers the prefix left free.
    let fixed = interface.arguments().len();
    let tail_on_stack = convention.forms.variadic_on_stack;
    let stack_index_of = |position: usize| -> Option<usize> {
        if tail_on_stack && position >= fixed {
            Some(position - fixed)
        } else if position >= slots.len() {
            Some(position - slots.len())
        } else {
            None
        }
    };
    if (0..evidence.total_argument_count).any(|position| stack_index_of(position).is_some())
        && stack_placement.is_none()
    {
        return Err(VariadicCallsiteArgumentCountRefusal::InsufficientRegisterArgumentCarriers);
    }

    let mut arguments = Vec::with_capacity(evidence.total_argument_count);
    for position in 0..evidence.total_argument_count {
        if let Some(stack_index) = stack_index_of(position) {
            let placement = stack_placement
                .ok_or(VariadicCallsiteArgumentCountRefusal::UnresolvedArgumentCarrier)?;
            let spent =
                r2source::SourceReturnMechanism::spent(recovery.machine_context.return_mechanism());
            let argument = (placement.offset_of(stack_index))
                .and_then(|offset| StackArgument::of(offset, placement.stride_bytes(), spent))
                .ok_or(VariadicCallsiteArgumentCountRefusal::ArgumentCountOverflow)?;
            let (value, entry_offset) = reaching_stack_argument_before_call(
                CallPosition {
                    function: recovery.function,
                    prep: recovery.prep,
                    graph: recovery.graph,
                    block_addr: recovery.block_addr,
                    op_index: recovery.op_index,
                    walks: None,
                },
                argument,
                stack_pointer.as_deref_mut(),
            )
            .ok_or(VariadicCallsiteArgumentCountRefusal::UnresolvedArgumentCarrier)?;
            arguments.push(SourceCallArgumentFact {
                slot: CallBoundarySlot::Stack(entry_offset),
                value: SourceCallArgumentValue::Value(value),
                lane_of: None,
            });
            continue;
        }
        let slot = *slots
            .get(position)
            .ok_or(VariadicCallsiteArgumentCountRefusal::UnresolvedArgumentCarrier)?;
        if let Some(argument) = fixed_arguments.get(position).and_then(|fact| *fact) {
            arguments.push(argument);
            continue;
        }
        let at = CallPosition {
            function: recovery.function,
            prep: recovery.prep,
            graph: recovery.graph,
            block_addr: recovery.block_addr,
            op_index: recovery.op_index,
            walks: None,
        };
        let reaching = |storage| {
            reaching_abi_argument_in_block(
                &at,
                recovery.machine_context,
                recovery.entry_values,
                storage,
            )
            .ok_or(VariadicCallsiteArgumentCountRefusal::UnresolvedArgumentCarrier)
        };
        let index = u32::try_from(position)
            .map_err(|_| VariadicCallsiteArgumentCountRefusal::ArgumentCountOverflow)?;
        let floating = position.checked_sub(fixed).is_some_and(|operand| {
            (evidence.format()).is_some_and(|format| format.is_floating(operand))
        });
        let (storage, value) = match floating {
            true => {
                let float = shared_float_slot(recovery.machine_context, position)?;
                let value = reaching(float)?;
                let same = same_bits(recovery.graph, recovery.prep, reaching(slot)?, value);
                if !same {
                    r2il::refusal_evidence!(
                        "variadic-callsite-arguments",
                        "floating operand at position {position}: {slot:?} and {float:?} are not proven equal"
                    );
                    return Err(VariadicCallsiteArgumentCountRefusal::FloatingVariadicArgument);
                }
                (float, value)
            }
            false => (slot, reaching(slot)?),
        };
        arguments.push(SourceCallArgumentFact {
            slot: CallBoundarySlot::Register { index, storage },
            value,
            lane_of: None,
        });
    }
    Ok(arguments)
}

/// The float alternative of a shared position (Microsoft x64), whose low lane C's operand is.
fn shared_float_slot(
    machine_context: &SourceMachineContext,
    position: usize,
) -> Result<CanonicalStorageId, VariadicCallsiteArgumentCountRefusal> {
    (machine_context.convention())
        .filter(|model| model.shares_positions())
        .and_then(|model| model.argument(r2source::convention::SlotClass::Float, position))
        .ok_or(VariadicCallsiteArgumentCountRefusal::FloatingVariadicArgument)
}

/// Whether two carriers hold the same bits in the narrower width: one root through copies, low
/// pieces and zero extensions, or one constant (a variadic callee reads the integer register).
fn same_bits(
    graph: &SsaGraph,
    prep: Option<&crate::DecompilePrepFacts>,
    left: SourceCallArgumentValue,
    right: SourceCallArgumentValue,
) -> bool {
    let (SourceCallArgumentValue::Value(left), SourceCallArgumentValue::Value(right)) =
        (left, right)
    else {
        return false;
    };
    let size = |value: ValueId| graph.value(value).map_or(0, |value| value.var.size);
    let width = size(left).min(size(right));
    let (left, right) = (low_root(graph, left, width), low_root(graph, right, width));
    if left == right {
        return true;
    }
    let mask = u64::MAX >> (64 - 8 * width.clamp(1, 8));
    let constant = |value| resolve_const_value(graph, prep, value).map(|bits| bits & mask);
    width <= 8 && constant(left).is_some_and(|bits| constant(right) == Some(bits))
}

/// The value whose low `width` bytes `value`'s low `width` bytes are, through copies, low pieces
/// and zero extensions of at least that width. O(`tail_count::COPIES`).
fn low_root(graph: &SsaGraph, mut value: ValueId, width: u32) -> ValueId {
    let size = |value: ValueId| graph.value(value).map_or(0, |value| value.var.size);
    for _ in 0..crate::tail_count::COPIES {
        let op = graph.def_inst(value).and_then(|inst| graph.inst(inst));
        let next = match op.map(|inst| &inst.payload) {
            Some(InstPayload::Op(SSAOp::Copy { src, .. }))
            | Some(InstPayload::Op(SSAOp::Subpiece { src, offset: 0, .. }))
            | Some(InstPayload::Op(SSAOp::IntZExt { src, .. })) => *src,
            _ => break,
        };
        if size(next) < width {
            break;
        }
        value = next;
    }
    value
}

/// What a call boundary carries when nothing knows the callee's signature.
pub(crate) struct ConventionCallBoundary {
    pub(crate) convention: r2source::ConventionId,
    pub(crate) arguments: Vec<SourceCallArgumentFact>,
    /// Why the registers do not prove how many arguments the call takes; the results stand either way.
    pub(crate) unproven: Option<CallBoundaryRefusal>,
    /// How many leading `arguments` are proven passed (`SourceCallBoundaryFact::passed`).
    pub(crate) passed: usize,
    pub(crate) results: Vec<CallBoundaryValueFact>,
}

/// The value a call reads from one slot of its outgoing argument area.
///
/// `offset` names the slot from the stack pointer as the call instruction
/// finds it, before the instruction's own p-code spends the return-address
/// slot. Construction records exactly that carrier as the source of the
/// `CallRestore` it emits after the call, so the slot's entry-relative
/// coordinate is that carrier's entry-relative position plus the offset. The
/// value is the last store to exactly that coordinate at exactly that width in
/// the run of operations since the previous call, which is where a compiler
/// materialises the arguments it cannot pass in registers. Returns the value
/// and the slot's entry-relative coordinate.
/// Where a call sits, for the searches that look backwards from it.
#[derive(Clone, Copy)]
pub(crate) struct CallPosition<'a> {
    pub(crate) function: &'a SSAFunction,
    pub(crate) prep: Option<&'a crate::DecompilePrepFacts>,
    pub(crate) graph: &'a SsaGraph,
    pub(crate) block_addr: u64,
    pub(crate) op_index: usize,
    /// The batch of reaching walks this position's walks join (`ReachingWalks`), where one is open.
    pub(crate) walks: Option<&'a std::cell::RefCell<super::ReachingWalks>>,
}

/// One stack argument: where the caller writes it, where the callee reads it,
/// and how wide it is.
#[derive(Clone, Copy)]
pub(crate) struct StackArgument {
    pub(crate) offset: i64,
    pub(crate) callee_offset: i64,
    pub(crate) size_bytes: u32,
}

impl StackArgument {
    /// A convention's slot `offset` above the pointer before a transfer spending `spent`, in
    /// r2source's one coordinate rule (D386); none on overflow.
    fn of(offset: i64, size_bytes: u32, spent: i64) -> Option<Self> {
        match r2source::SourceParameterLocation::before_transfer(offset, size_bytes, spent)? {
            r2source::SourceParameterLocation::Stack {
                offset,
                size_bytes,
                callee_offset,
            } => Some(Self {
                offset,
                callee_offset,
                size_bytes,
            }),
            r2source::SourceParameterLocation::Register(_) => None,
        }
    }
}

/// The merges that hand a call what the function was handed (`merges_of_arrivals`), found once
/// for every call [`written_value`] asks of.
pub(crate) fn arrival_merges(graph: &SsaGraph) -> crate::dense::IdSet<ValueId> {
    merges_of_arrivals(graph)
}

/// Whether a slot's value at a call (`reaching`, merges unresolved) counts toward the convention's
/// count with no statement: a value the body wrote, merging no arrival nor earlier call's clobber.
pub(crate) fn written_value(
    graph: &SsaGraph,
    reaching: Option<ReachingAbiState>,
    arrivals: &crate::dense::IdSet<ValueId>,
) -> bool {
    matches!(reaching, Some(ReachingAbiState::Value(value))
        if graph.written_by_body(value)
            && !arrivals.contains(value)
            && !value_is_call_clobber(graph, value))
}

/// One solver of where the stack pointer stands at each call, which every call that asks shares.
pub(crate) fn stack_pointer_reaching<'a>(
    function: &'a SSAFunction,
    graph: &'a SsaGraph,
) -> Option<ReachingStorage<'a>> {
    (function.stack_pointer_carrier()).map(|carrier| ReachingStorage::new(function, graph, carrier))
}

/// The argument-area slots stored before a call, from the first to one holding none (offset,
/// widths, values), past the `spent` bytes a transfer spends. `O(slots × widths)` stack walks.
pub(crate) fn stored_stack_homes(
    body: Body<'_>,
    (at, spent): (InstId, i64),
    mut stack_pointer: Option<&mut ReachingStorage<'_>>,
) -> Vec<(i64, Vec<u32>, Vec<ValueId>)> {
    let Body {
        function,
        prep,
        graph,
        machine_context,
    } = body;
    let mut homes = Vec::new();
    let (Some(machine_context), Some((block_addr, op_index))) =
        (machine_context, graph.walk_start(at))
    else {
        return homes;
    };
    let Some(placement) = (machine_context.convention()).and_then(|model| model.stack_arguments())
    else {
        return homes;
    };
    let stride = placement.stride_bytes();
    let mut widths = [stride, 8, 4, 2, 1]
        .into_iter()
        .filter(|width| *width <= stride)
        .collect::<Vec<_>>();
    widths.dedup();
    for position in 0.. {
        let Some(offset) = placement.offset_of(position) else {
            break;
        };
        let (mut stored, mut values) = (Vec::new(), Vec::new());
        for width in widths.iter().copied() {
            let Some(argument) = StackArgument::of(offset, width, spent) else {
                continue;
            };
            let at = CallPosition {
                function,
                prep,
                graph,
                block_addr,
                op_index,
                walks: None,
            };
            if let Some((value, _)) =
                reaching_stack_argument_before_call(at, argument, stack_pointer.as_deref_mut())
            {
                stored.push(width);
                values.push(value);
            }
        }
        if stored.is_empty() {
            break;
        }
        values.sort_unstable();
        values.dedup();
        homes.push((offset, stored, values));
    }
    homes
}

pub(crate) fn reaching_stack_argument_before_call(
    at: CallPosition<'_>,
    argument: StackArgument,
    stack_pointer: Option<&mut ReachingStorage<'_>>,
) -> Option<(ValueId, i64)> {
    let CallPosition {
        function,
        prep,
        graph,
        block_addr,
        op_index: call_op_index,
        ..
    } = at;
    let StackArgument {
        offset,
        callee_offset,
        size_bytes,
    } = argument;
    let Some((entering, transfer_moved_carrier)) =
        call_entering_stack_pointer_offset(prep, graph, block_addr, call_op_index, stack_pointer)
    else {
        r2il::refusal_evidence!(
            "call-argument-stack-store",
            "callsite ({block_addr:#x}, {call_op_index}) has no frame position for the stack pointer entering the call"
        );
        return None;
    };
    let offset = if transfer_moved_carrier {
        offset
    } else {
        callee_offset
    };
    let entry_offset = entering.offset.checked_add(offset)?;
    let slot_name = crate::naming::frame_slot_name(entry_offset);
    // Promotion records the places it took out of memory by entry offset (D389); the name carries
    // no frame, so only the entry frame may be asked for one.
    let promoted = entering.base == StackAddressBase::StackPointer
        && (function.frame_points()).is_some_and(|points| points.promoted(entry_offset));
    let mut visited = BTreeSet::new();
    reaching_stack_slot_value(
        function,
        prep,
        graph,
        block_addr,
        call_op_index,
        StackSlotQuery {
            base: entering.base,
            entry_offset,
            slot_name: &slot_name,
            size_bytes,
            promoted,
        },
        &mut visited,
    )
    .map(|value| (value, entry_offset))
}

/// The outgoing slot an argument walk looks for.
#[derive(Clone, Copy)]
pub(crate) struct StackSlotQuery<'a> {
    /// The frame the offset is in: the entry one, or a realigned origin.
    pub(crate) base: StackAddressBase,
    pub(crate) entry_offset: i64,
    pub(crate) slot_name: &'a str,
    pub(crate) size_bytes: u32,
    /// The slot is a promoted variable: its store is a copy into the slot's
    /// variable, its merge is a phi, and a call does not disturb it.
    pub(crate) promoted: bool,
}

/// The value held by an outgoing stack slot at `boundary` in `block_addr`:
/// the last store to it in the block, or the slot variable's reaching version
/// when the slot was promoted. A shared call tail has its arguments stored in
/// each predecessor, so a block that says nothing asks its predecessors, which
/// must agree -- for a promoted slot the renamer put a phi where they differ.
pub(crate) fn reaching_stack_slot_value(
    function: &SSAFunction,
    prep: Option<&crate::DecompilePrepFacts>,
    graph: &SsaGraph,
    block_addr: u64,
    boundary: usize,
    query: StackSlotQuery<'_>,
    visited: &mut BTreeSet<u64>,
) -> Option<ValueId> {
    if !visited.insert(block_addr) {
        return None;
    }
    let block = graph.block_id_for_addr(block_addr)?;
    let var = |id: ValueId| graph.var(id);
    let ops = graph.op_insts(block).get(..boundary)?;
    for op in ops.iter().rev().filter_map(|inst| graph.op(*inst)) {
        match *op {
            SSAOp::Copy { dst, src } if query.promoted && var(dst).name() == query.slot_name => {
                if var(dst).size != query.size_bytes {
                    r2il::refusal_evidence!(
                        "call-argument-stack-store",
                        "({block_addr:#x}) promoted slot {} is {} bytes, the argument is {}",
                        query.slot_name,
                        var(dst).size,
                        query.size_bytes
                    );
                    return None;
                }
                return Some(src);
            }
            _ if op.memory_effect().stated().is_none() && !query.promoted => {
                r2il::refusal_evidence!(
                    "call-argument-stack-store",
                    "({block_addr:#x}) an earlier unplaced effect stands between the argument slot at {} and the call",
                    query.entry_offset
                );
                return None;
            }
            SSAOp::Store {
                space: SpaceId::Ram,
                addr,
                val,
                ..
            } if !query.promoted => {
                let Some(root) = resolve_entry_stack_root(prep, addr) else {
                    r2il::refusal_evidence!(
                        "call-argument-stack-store",
                        "({block_addr:#x}) store through {} has no root (wanted {:?} {})",
                        var(addr),
                        query.base,
                        query.entry_offset
                    );
                    continue;
                };
                if root.base != query.base || root.offset != query.entry_offset {
                    continue;
                }
                if var(val).size != query.size_bytes {
                    r2il::refusal_evidence!(
                        "call-argument-stack-store",
                        "({block_addr:#x}) store at entry offset {} is {} bytes, slot is {}",
                        query.entry_offset,
                        var(val).size,
                        query.size_bytes
                    );
                    return None;
                }
                return Some(val);
            }
            _ => {}
        }
    }
    if query.promoted
        && let Some(phi) = (graph.phi_insts(block).iter())
            .filter_map(|inst| graph.inst(*inst)?.output)
            .find(|phi| var(*phi).name() == query.slot_name && var(*phi).size == query.size_bytes)
    {
        return Some(phi);
    }
    let predecessors = function.predecessors(block_addr);
    if predecessors.is_empty() {
        r2il::refusal_evidence!(
            "call-argument-stack-store",
            "({block_addr:#x}) no store reaches the argument slot at {} (promoted={})",
            query.entry_offset,
            query.promoted
        );
        return None;
    }
    let mut agreed = None;
    for predecessor in predecessors {
        let boundary = graph.op_insts(graph.block_id_for_addr(predecessor)?).len();
        let value = reaching_stack_slot_value(
            function,
            prep,
            graph,
            predecessor,
            boundary,
            query,
            visited,
        )?;
        match agreed {
            None => agreed = Some(value),
            Some(existing) if existing == value => {}
            Some(existing) => {
                r2il::refusal_evidence!(
                    "call-argument-stack-store",
                    "({block_addr:#x}) predecessors leave {existing:?} and {value:?} in the argument slot at {}",
                    query.entry_offset
                );
                return None;
            }
        }
    }
    agreed
}

/// The registers the body writes other than as a call's clobber, indexed at the first question in
/// `O(values log values)`; each `writes` then costs `O(log values)` plus the overlaps.
#[derive(Default)]
pub(crate) struct BodyWrites(std::cell::OnceCell<(BTreeSet<CanonicalStorageId>, u64)>);

impl BodyWrites {
    fn index(graph: &SsaGraph) -> (BTreeSet<CanonicalStorageId>, u64) {
        let written = (graph.values.iter())
            .filter(|value| {
                graph.written_by_body(value.id) && !value_is_call_clobber(graph, value.id)
            })
            .filter_map(|value| value.canonical_storage)
            .filter(|storage| storage.space == CanonicalStorageSpace::Register)
            .collect::<BTreeSet<_>>();
        let widest = (written.iter())
            .map(|storage| u64::from(storage.size))
            .max();
        (written, widest.unwrap_or(0))
    }

    /// Whether the body of `graph` writes a byte of `slot` anywhere other than as a call's clobber.
    fn writes(&self, graph: &SsaGraph, slot: CanonicalStorageId) -> bool {
        let (written, widest) = self.0.get_or_init(|| Self::index(graph));
        // Only a write starting at most `widest` below the slot and before its end shares a byte.
        let at = |offset| CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size: 0,
        };
        let below = at(slot.offset.saturating_sub(*widest));
        let end = at(slot.offset.saturating_add(u64::from(slot.size)));
        (written.range(below..end)).any(|written| register_storages_overlap(*written, slot))
    }
}

/// The merges that can hand a call what this function was handed: the phis an arrival reaches
/// through merges alone. Such a value is no write the body made. `O(values + merge inputs)`.
fn merges_of_arrivals(graph: &SsaGraph) -> crate::dense::IdSet<ValueId> {
    let mut merges = crate::dense::IdSet::new(graph.values.len());
    let mut pending = (graph.values.iter())
        .map(|value| value.id)
        .filter(|value| !graph.written_by_body(*value))
        .collect::<Vec<_>>();
    while let Some(value) = pending.pop() {
        for site in graph.use_sites(value) {
            let Some(merge) = graph.inst(site.inst) else {
                continue;
            };
            if matches!(merge.payload, crate::graph::InstPayload::Phi { .. })
                && let Some(output) = merge.output
                && merges.insert(output)
            {
                pending.push(output);
            }
        }
    }
    merges
}

/// The arity a call takes from the convention when no prototype describes it: exactly what its
/// callee's body states, or else the argument registers this body provably wrote before the call,
/// never proven past a floor (ROADMAP P7); and the result register where it is read.
pub(crate) fn convention_call_boundary(
    function: &SSAFunction,
    prep: Option<&crate::DecompilePrepFacts>,
    graph: &SsaGraph,
    machine_context: &SourceMachineContext,
    live_out: &crate::liveout::FunctionLiveOut,
    block_addr: u64,
    op_index: usize,
    stated: Option<&crate::machine_context::CalleeStatement>,
    call_sites: &CallSiteFacts,
    entry_values: &BTreeMap<CanonicalStorageId, Option<ValueId>>,
    body_writes: &BodyWrites,
    arrival_merges: &crate::dense::IdSet<ValueId>,
    mut stack_pointer: Option<&mut ReachingStorage<'_>>,
    walks: Option<&std::cell::RefCell<super::ReachingWalks>>,
) -> Result<ConventionCallBoundary, CallBoundaryRefusal> {
    let convention = (machine_context.convention()).ok_or(CallBoundaryRefusal::NoConvention)?;
    let at = CallPosition {
        function,
        prep,
        graph,
        block_addr,
        op_index,
        walks,
    };
    let arity = stated.map(|statement| statement.arity);
    let homes = stated.and_then(|statement| statement.homes.as_deref());
    if let Some(crate::SourceArity::Exact(count)) = arity {
        let (arguments, arguments_proven) = stated_call_arguments(
            at,
            machine_context,
            (homes, count),
            entry_values,
            stack_pointer,
        );
        return Ok(ConventionCallBoundary {
            convention: convention.id,
            passed: if arguments_proven { arguments.len() } else { 0 },
            arguments,
            unproven: (!arguments_proven).then_some(CallBoundaryRefusal::StatedArgumentUnreached {
                count: position(count),
            }),
            results: call_results(&at, live_out, convention),
        });
    }
    let at_least = arity.map_or(0, crate::SourceArity::floor);
    let slots = call_slots_at(convention, homes, at_least, (block_addr, op_index))?;
    // Whether a call returns its result in `slot`: what a call leaves there is a value, elsewhere garbage.
    let result_slot = |slot: CanonicalStorageId| {
        (machine_context.function_interface().into_iter())
            .flat_map(|interface| interface.return_kind().storages())
            .any(|storage| storage.space == slot.space && storage.offset == slot.offset)
    };
    // Whether this function itself may take `slot` as a parameter: its interface says, and while
    // recovery has none yet, any slot the body did not write may be one it hands on.
    let own_parameter = |slot: CanonicalStorageId| {
        machine_context
            .function_interface()
            .is_none_or(|interface| {
                interface
                    .parameters()
                    .iter()
                    .filter_map(|parameter| parameter.register_storage())
                    .any(|storage| storage.space == slot.space && storage.offset == slot.offset)
            })
    };
    // A slot past `position` the body writes, reached through slots that could each be an
    // argument too. Arguments fill in order, so an untouched slot that is no parameter of this
    // function, which nothing could pass, proves the count ends below it.
    let written_later = |position: usize| {
        for slot in slots.iter().skip(position + 1).copied() {
            match reaching_abi_value_at(&at, machine_context, slot, false) {
                Some(ReachingAbiState::Value(value))
                    if graph.written_by_body(value) && !value_is_call_clobber(graph, value) =>
                {
                    return Some(slot);
                }
                Some(ReachingAbiState::PreservedEntry) if !own_parameter(slot) => return None,
                // What a call left outside its result is garbage: nothing a callee could take.
                Some(ReachingAbiState::Value(value))
                    if value_is_call_clobber(graph, value) && !result_slot(slot) =>
                {
                    return None;
                }
                Some(ReachingAbiState::Value(value))
                    if !graph.written_by_body(value) && !own_parameter(slot) =>
                {
                    return None;
                }
                _ => {}
            }
        }
        None
    };
    // A call's result in an argument slot, with a later slot written: the result may be passed on
    // (an accumulator), so the count is unproven.
    let passes_result_on = |slot: CanonicalStorageId, position: usize| {
        let written = result_slot(slot).then(|| written_later(position)).flatten();
        if let Some(written) = written {
            r2il::refusal_evidence!(
                "convention-arity-unproven",
                "callsite ({block_addr:#x}, {op_index}) holds a call's result in argument slot {position}, yet the body writes {written:?}"
            );
        }
        written.is_some()
    };
    let mut unscanned = Unscanned {
        slots: &slots,
        past: stated.and_then(|statement| statement.past.as_deref()),
        own_parameter: &own_parameter,
        call_sites,
    };
    let mut arguments = Vec::new();
    let mut unproven = None;
    // A result an earlier call left in the slot that ended the count, which a floor callee may read.
    let mut left_result = 0;
    // The slots the count examined, the one that ended it included: `handed` tests the rest.
    let mut visited = 0;
    for (position, slot) in slots.iter().enumerate() {
        let Ok(index) = u32::try_from(position) else {
            break;
        };
        visited = position + 1;
        // A call whose signature nothing knows takes its arity from the registers this body provably
        // wrote before it, and at least the `at_least` its callee's own body reads, whoever wrote them.
        let reaching = reaching_abi_value_at(
            &at,
            machine_context,
            *slot,
            // Below the floor the callee reads the slot whatever merges into it.
            position < at_least,
        );
        let value = match reaching {
            // What an earlier call left ends the count, unless the body writes a later slot: then the
            // result may be passed on (an accumulator) and the count is unproven.
            Some(ReachingAbiState::Value(value))
                if value_is_call_clobber(graph, value) && position >= at_least =>
            {
                if passes_result_on(*slot, position) {
                    unproven = Some(CallBoundaryRefusal::ResultPassedOn { slot: index });
                } else if arity.is_some()
                    && unscanned.hands_result(&at, machine_context, value, *slot)
                {
                    left_result = 1;
                }
                break;
            }
            // A merge of the arrival with a write is not provably written before the call.
            Some(ReachingAbiState::Value(value))
                if graph.written_by_body(value) && !arrival_merges.contains(value) =>
            {
                SourceCallArgumentValue::Value(value)
            }
            // What this body arrived with: the call may read it, and only its callee says whether.
            Some(ReachingAbiState::Value(value)) if position < at_least => {
                SourceCallArgumentValue::Value(value)
            }
            // The arrival is named where the body has a value for it, which a rendering can account.
            Some(ReachingAbiState::PreservedEntry) if position < at_least => {
                match entry_values.get(slot).copied().flatten() {
                    Some(value) => SourceCallArgumentValue::Value(value),
                    None => SourceCallArgumentValue::PreservedEntry,
                }
            }
            // A slot the body did not write (an untouched or caller-supplied entry value, or one
            // it cannot see) ends the count unless the body writes a later one, or the slot holds
            // this function's own parameter: either way the call may be passed it.
            Some(_) | None => {
                // A merge the walk cannot resolve may hold an argument where the body writes the
                // register at all; a merge of arrivals and call clobbers holds none.
                let unseen_write = reaching.is_none() && body_writes.writes(graph, *slot);
                if unseen_write || own_parameter(*slot) {
                    r2il::refusal_evidence!(
                        "convention-arity-unproven",
                        "callsite ({block_addr:#x}, {op_index}) may hand on parameter slot {position}"
                    );
                    unproven = Some(CallBoundaryRefusal::MayHandOn { slot: index });
                    break;
                }
                if let Some(written) = written_later(position) {
                    r2il::refusal_evidence!(
                        "convention-arity-unproven",
                        "callsite ({block_addr:#x}, {op_index}) did not write argument slot {position}, yet the body writes {written:?}"
                    );
                    unproven = Some(CallBoundaryRefusal::SlotSkipped { slot: index });
                    break;
                }
                // A home below the floor the callee reads and no walk reaches: never dropped.
                let unreached = (position < at_least).then(|| {
                    r2il::refusal_evidence!(
                        "call-argument",
                        "callsite ({block_addr:#x}, {op_index}) reaches no value in formal {position}'s home {slot:?}"
                    );
                    CallBoundaryRefusal::DeclaredArgumentUnreached { index }
                });
                unproven = unreached.or(unproven);
                break;
            }
        };
        let (value, lane_of) = super::shared::narrowed_argument(&at, value, *slot);
        arguments.push(SourceCallArgumentFact {
            slot: CallBoundarySlot::Register {
                index,
                storage: *slot,
            },
            value,
            lane_of,
        });
    }
    // A variadic or unprototyped call counts no argument past its callee's floor from registers.
    if count_register_set(at, machine_context) {
        arguments.truncate(at_least);
        unproven = Some(CallBoundaryRefusal::CountRegisterSet);
    }
    // The convention fills every register slot before the argument area, and a
    // convention with none starts there: x86 cdecl passes everything on the
    // stack. A slot this function stored into before the call is one the call
    // reads, which is the same evidence the register scan takes, and the first
    // slot with no store ends the count exactly as an untouched register does.
    if arguments.len() == slots.len()
        && let Some(placement) = convention.stack_arguments()
    {
        // Where the area is depends on where the stack pointer stands. Without
        // that, an empty scan says nothing was looked at rather than that
        // nothing is there, and a call that passes arguments would be spelled
        // as one that passes none.
        (graph.block_id_for_addr(block_addr)).ok_or(CallBoundaryRefusal::ArgumentAreaUnseen)?;
        if call_entering_stack_pointer_offset(
            at.prep,
            at.graph,
            block_addr,
            op_index,
            stack_pointer.as_deref_mut(),
        )
        .is_none()
        {
            r2il::refusal_evidence!(
                "convention-argument-area",
                "callsite ({block_addr:#x}, {op_index}) cannot see the argument area its convention passes on"
            );
            return Err(CallBoundaryRefusal::ArgumentAreaUnseen);
        }
        let spent = r2source::SourceReturnMechanism::spent(machine_context.return_mechanism());
        for position in 0.. {
            let Some(argument) = (placement.offset_of(position))
                .and_then(|offset| StackArgument::of(offset, placement.stride_bytes(), spent))
            else {
                break;
            };
            let Some((value, entry_offset)) =
                reaching_stack_argument_before_call(at, argument, stack_pointer.as_deref_mut())
            else {
                break;
            };
            arguments.push(SourceCallArgumentFact {
                slot: CallBoundarySlot::Stack(entry_offset),
                value: SourceCallArgumentValue::Value(value),
                lane_of: None,
            });
        }
    }

    // A floor is no call's contract: a slot the count found past it is shown, never proven (W7),
    // unless the callee may read none of them, nor a register the count never looked at (D669).
    if arity.is_some() && unproven.is_none() {
        // TEMPORARY HACK: a slot past where the count stopped is tested, not taken as scanned (D669,
        // #520). Proper fix: L18 BOUNDARY's per-slot readout (shared-analyses.md §6.3).
        unscanned.slots = slots.get(..visited).unwrap_or(&slots);
        let handed = unscanned.handed(&at, machine_context, convention, body_writes) + left_result;
        unproven = unscanned.floor(&mut arguments, at_least, handed, &at);
    }
    // What the scan found under a convention that assigns by type is shown, never proven (D744).
    unproven = assigned_by_type(convention, (block_addr, op_index)).or(unproven);
    Ok(ConventionCallBoundary {
        convention: convention.id,
        passed: passed_prefix(&arguments, at_least, unproven),
        arguments,
        unproven,
        results: call_results(&at, live_out, convention),
    })
}

/// How many leading `arguments` a call passes: all where nothing refused the count, else each
/// register home below the floor, whatever reached it (shared-analyses §6.3).
fn passed_prefix(
    arguments: &[SourceCallArgumentFact],
    at_least: usize,
    unproven: Option<CallBoundaryRefusal>,
) -> usize {
    let register = |argument: &&SourceCallArgumentFact| {
        matches!(argument.slot, CallBoundarySlot::Register { .. })
    };
    match unproven {
        None => arguments.len(),
        Some(CallBoundaryRefusal::AssignedByType) => 0,
        Some(_) => (arguments.iter().take(at_least))
            .take_while(register)
            .count(),
    }
}

/// Why no call under `convention` has a counted arity: it assigns registers by each argument's
/// type, so no register run (an untouched slot, a forwarded result) ends a count (D744).
fn assigned_by_type(
    convention: &r2source::ConventionModel,
    (block_addr, op_index): (u64, usize),
) -> Option<CallBoundaryRefusal> {
    convention.assigned_by_type?;
    r2il::refusal_evidence!(
        "convention-arity-unproven",
        "callsite ({block_addr:#x}, {op_index}): {:?} assigns registers by type",
        convention.id
    );
    Some(CallBoundaryRefusal::AssignedByType)
}

/// Whether the call that left `value` in `register` may have left its result there: a lane its
/// stated result occupies, any result lane where its result is unproven or unstated. O(run + log n).
fn left_result_in(
    call_sites: &CallSiteFacts,
    graph: &SsaGraph,
    machine_context: &SourceMachineContext,
    value: ValueId,
    register: CanonicalStorageId,
) -> bool {
    let site = (graph.def_inst(value)).and_then(|at| call_of_define(call_sites, graph, at).ok());
    let fact = site.and_then(|site| call_sites.by_id.get(&site));
    let result = match fact.and_then(|fact| machine_context.call_site_interface(fact.raw_identity?))
    {
        Some(interface) => Some(interface.result()),
        None => (fact.and_then(|fact| machine_context.callee_statement(fact.direct_target?)))
            .and_then(|statement| statement.result),
    };
    match result {
        Some(SourceCallResult::Void) => false,
        Some(result @ (SourceCallResult::Register { .. } | SourceCallResult::Pair { .. })) => {
            result.storages().any(|lane| lane.overlaps(register))
        }
        _ => true,
    }
}

/// Whether a floor callee that may read only `past` beyond its parameters reads none of `extra`, the
/// slots a call wrote past them: a register outside the list, never a stack slot. O(extra × past).
fn unread_past(extra: &[SourceCallArgumentFact], past: Option<&[CanonicalStorageId]>) -> bool {
    let Some(past) = past else {
        return false;
    };
    let listed = |slot: &CanonicalStorageId| past.iter().any(|read| read.overlaps(*slot));
    extra.iter().all(|argument| match &argument.slot {
        CallBoundarySlot::Register { storage, .. } => !listed(storage),
        CallBoundarySlot::Stack(_) => false,
    })
}

/// What a call to a floor leaves unscanned: the `slots` the count read, the registers the callee
/// may read past its floor (`None`: any), and the count's own tests of a slot (D669).
struct Unscanned<'a> {
    slots: &'a [CanonicalStorageId],
    past: Option<&'a [CanonicalStorageId]>,
    own_parameter: &'a dyn Fn(CanonicalStorageId) -> bool,
    call_sites: &'a CallSiteFacts,
}

impl Unscanned<'_> {
    /// How many registers the callee may read outside the scanned slots (every argument register
    /// where `past` is `None`) may hold an argument, by the count's own tests. O(registers) walks.
    fn handed(
        &self,
        at: &CallPosition<'_>,
        machine_context: &SourceMachineContext,
        convention: &r2source::ConventionModel,
        body_writes: &BodyWrites,
    ) -> usize {
        use r2source::convention::SlotClass;
        let any = (self.past.is_none())
            .then_some([SlotClass::Integer, SlotClass::Float])
            .into_iter()
            .flatten()
            .flat_map(|class| convention.arguments(class));
        let may_read = self.past.into_iter().flatten().chain(any);
        let scanned = |register: &CanonicalStorageId| {
            (self.slots.iter()).any(|slot| slot.overlaps(*register))
        };
        let mut handed = 0;
        for register in may_read.filter(|register| !scanned(register)).copied() {
            let reaching = reaching_abi_value_at(at, machine_context, register, false);
            // As the count reads a slot: a call's leftover is an argument only as its result, an
            // arrival a parameter's, any other value (or none resolved) one where the body writes it.
            let may = match reaching {
                Some(ReachingAbiState::Value(value)) if value_is_call_clobber(at.graph, value) => {
                    self.hands_result(at, machine_context, value, register)
                }
                Some(ReachingAbiState::PreservedEntry) => (self.own_parameter)(register),
                Some(ReachingAbiState::Value(_)) | None => {
                    body_writes.writes(at.graph, register) || (self.own_parameter)(register)
                }
            };
            if may {
                r2il::refusal_evidence!(
                    "convention-arity-floor",
                    "callsite ({:#x}, {}) may hand {register:?} past the scan: {reaching:?}",
                    at.block_addr,
                    at.op_index
                );
                handed += 1;
            }
        }
        handed
    }

    /// Whether a call's leftover `value` in `register` may be the callee's argument: a lane the
    /// convention returns in that the earlier call's result may occupy, which the callee may read.
    fn hands_result(
        &self,
        at: &CallPosition<'_>,
        machine_context: &SourceMachineContext,
        value: ValueId,
        register: CanonicalStorageId,
    ) -> bool {
        let lanes = machine_context
            .convention()
            .map(|convention| &convention.results[..]);
        let result = (lanes.into_iter().flatten()).any(|lane| lane.storage.overlaps(register));
        let read = self
            .past
            .is_none_or(|past| past.iter().any(|read| read.overlaps(register)));
        result
            && read
            && left_result_in(self.call_sites, at.graph, machine_context, value, register)
    }

    /// The call takes exactly the floor where it hands nothing unscanned and wrote no slot past the
    /// floor the callee may read; else the floor is its refusal, counting both. O(extra × listed).
    fn floor(
        &self,
        arguments: &mut Vec<SourceCallArgumentFact>,
        at_least: usize,
        handed: usize,
        at: &CallPosition<'_>,
    ) -> Option<CallBoundaryRefusal> {
        let extra = arguments.get(at_least..).unwrap_or_default();
        if handed == 0 && unread_past(extra, self.past) {
            arguments.truncate(at_least);
            return None;
        }
        if handed == 0 && extra.is_empty() {
            return None;
        }
        let written = arguments.len() + handed;
        r2il::refusal_evidence!(
            "convention-arity-floor",
            "callsite ({:#x}, {}) calls a callee that takes at least {at_least} arguments; this body wrote {written}",
            at.block_addr,
            at.op_index
        );
        Some(CallBoundaryRefusal::Floor {
            floor: position(at_least),
            written: position(written),
        })
    }
}

/// A count or slot position as a refusal states it.
fn position(count: usize) -> u32 {
    u32::try_from(count).unwrap_or(u32::MAX)
}

/// The convention's result register where the code after the call reads it.
fn call_results(
    at: &CallPosition<'_>,
    live_out: &crate::liveout::FunctionLiveOut,
    convention: &r2source::ConventionModel,
) -> Vec<CallBoundaryValueFact> {
    let observed = |storage| {
        observed_convention_call_result_after_call(
            at.graph,
            live_out,
            at.block_addr,
            at.op_index,
            storage,
        )
    };
    convention.result().and_then(observed).into_iter().collect()
}

/// The slots a call at `(block_addr, op_index)` fills: the callee's homes below its floor, then
/// the integer slots past them; a formal no slot reads refuses the call.
fn call_slots_at(
    convention: &r2source::ConventionModel,
    homes: Option<&[r2source::SourceParameterLocation]>,
    at_least: usize,
    (block_addr, op_index): (u64, usize),
) -> Result<Vec<CanonicalStorageId>, CallBoundaryRefusal> {
    let integer = convention.arguments(r2source::convention::SlotClass::Integer);
    call_slots(integer, homes, at_least).map_err(|index| {
        r2il::refusal_evidence!(
            "call-argument",
            "callsite ({block_addr:#x}, {op_index}) reads no slot at formal {index}'s home {:?}",
            homes.and_then(|homes| homes.get(index))
        );
        CallBoundaryRefusal::DeclaredArgumentUnreached {
            index: position(index),
        }
    })
}

/// The slots a call fills: the callee's homes below `at_least`, then integer slots past them
/// (psABI 3.2.3); a stack home only once every slot is filled, else `Err(first unread formal)`.
fn call_slots(
    integer: &[CanonicalStorageId],
    homes: Option<&[r2source::SourceParameterLocation]>,
    at_least: usize,
) -> Result<Vec<CanonicalStorageId>, usize> {
    let Some(homes) = homes else {
        return Ok(integer.to_vec());
    };
    let below = homes.get(..at_least).ok_or(homes.len())?;
    let stated = (below.iter().map_while(|home| home.register())).collect::<Vec<_>>();
    let past = (stated.iter())
        .filter_map(|home| integer.iter().position(|slot| slot == home))
        .max()
        .map_or(0, |last| last + 1);
    let stacked = below.len() > stated.len();
    let misplaced = below[stated.len()..]
        .iter()
        .any(|home| home.register().is_some());
    if misplaced || (stacked && integer.len() > past) {
        return Err(stated.len());
    }
    Ok(stated
        .into_iter()
        .chain(integer.iter().skip(past).copied())
        .collect())
}

/// The `count` arguments a callee's body states it takes, each read at its formal home as it
/// reaches the call; and whether each was found (none without `count` homes). O(homes) walks.
fn stated_call_arguments(
    at: CallPosition<'_>,
    machine_context: &SourceMachineContext,
    (homes, count): (Option<&[r2source::SourceParameterLocation]>, usize),
    entry_values: &BTreeMap<CanonicalStorageId, Option<ValueId>>,
    mut stack_pointer: Option<&mut ReachingStorage<'_>>,
) -> (Vec<SourceCallArgumentFact>, bool) {
    let Some(homes) = homes.filter(|homes| homes.len() == count) else {
        return (Vec::new(), false);
    };
    let mut arguments = Vec::with_capacity(homes.len());
    for (position, home) in homes.iter().enumerate() {
        let Ok(index) = u32::try_from(position) else {
            return (arguments, false);
        };
        match *home {
            r2source::SourceParameterLocation::Register(slot) => {
                // The callee reads the slot whatever merges into it.
                let reaching = reaching_abi_value_at(&at, machine_context, slot, true);
                let value = match reaching {
                    Some(ReachingAbiState::Value(value)) => SourceCallArgumentValue::Value(value),
                    Some(ReachingAbiState::PreservedEntry) => {
                        entry_values.get(&slot).copied().flatten().map_or(
                            SourceCallArgumentValue::PreservedEntry,
                            SourceCallArgumentValue::Value,
                        )
                    }
                    None => return (arguments, false),
                };
                let (value, lane_of) = super::shared::narrowed_argument(&at, value, slot);
                arguments.push(SourceCallArgumentFact {
                    slot: CallBoundarySlot::Register {
                        index,
                        storage: slot,
                    },
                    value,
                    lane_of,
                });
            }
            r2source::SourceParameterLocation::Stack {
                offset,
                size_bytes,
                callee_offset,
            } => {
                let argument = StackArgument {
                    offset,
                    callee_offset,
                    size_bytes,
                };
                let Some((value, entry_offset)) =
                    reaching_stack_argument_before_call(at, argument, stack_pointer.as_deref_mut())
                else {
                    return (arguments, false);
                };
                arguments.push(SourceCallArgumentFact {
                    slot: CallBoundarySlot::Stack(entry_offset),
                    value: SourceCallArgumentValue::Value(value),
                    lane_of: None,
                });
            }
        }
    }
    (arguments, true)
}

/// Where the callee states no result, every result lane the call kills is unstated, carried as the
/// callee's header carries it, else in the integer lane (D201, D307; doc/adr-result-side.md).
fn state_unstated_result(
    boundary: &mut SourceCallBoundaryFact,
    machine_context: &SourceMachineContext,
    stated: Option<&crate::machine_context::CalleeStatement>,
) {
    if stated.is_some_and(|statement| statement.result.is_some()) {
        return;
    }
    let Some(model) = machine_context.convention() else {
        return;
    };
    let clobbered = machine_context.call_clobbered_carriers();
    let shares = |one: CanonicalStorageId, other: CanonicalStorageId| {
        one.space == other.space
            && one.offset < other.offset + u64::from(other.size)
            && other.offset < one.offset + u64::from(one.size)
    };
    boundary.unstated_lanes = (model.results.iter())
        .map(|lane| lane.storage)
        .filter(|lane| clobbered.iter().any(|killed| shares(*killed, *lane)))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let integer = model
        .typed_results()
        .integer
        .map(|slot| r2source::ResultPlace {
            slot,
            bits: slot.size.saturating_mul(8),
            above: r2source::SourceAbove::Undefined,
        });
    boundary.unstated_carrier = (!boundary.unstated_lanes.is_empty())
        .then(|| stated.and_then(|statement| statement.seed).or(integer))
        .flatten();
}

/// The lanes a call to an unproven callee leaves `Unproven` (`recover_interface::call_lanes`).
fn unproven_lanes(
    machine_context: &SourceMachineContext,
    call_site: &CallSiteFact,
    interface: &r2source::SourceCallSiteInterface,
) -> Box<[crate::CanonicalStorageId]> {
    let Some(callee) = interface.exact_callee_interface() else {
        return Box::default();
    };
    if callee.return_kind() != r2source::SourceFunctionReturn::Unproven {
        return Box::default();
    }
    let passes =
        (call_site.direct_target).and_then(|target| machine_context.callee_preserved(target));
    let results = crate::recover_interface::convention_results(machine_context.convention());
    let lanes = crate::recover_interface::call_lanes(callee, passes, &results);
    lanes.map_or_else(Box::default, |lanes| lanes.unproven.into())
}

/// The boundary a convention built for a callee that mints no contract, beside what the callee's
/// body `stated`, where it states anything (CalleeStatement), or why an import states nothing.
fn adopt_convention(
    boundary: &mut SourceCallBoundaryFact,
    convention: ConventionCallBoundary,
    stated: Option<&crate::machine_context::CalleeStatement>,
    unstated: Option<crate::UnstatedImport>,
) {
    boundary.convention = Some(convention.convention);
    // Nothing said this callee is variadic, and the count came from the machine rather than from a
    // prototype, so every argument found is a fixed one as far as anything here can tell.
    boundary.variadic = Some(false);
    let arguments_proven = convention.unproven.is_none();
    boundary.fixed_argument_count = arguments_proven.then_some(convention.arguments.len());
    boundary.arguments = convention.arguments;
    boundary.ignored = stated.map_or_else(Box::default, |statement| statement.ignored.clone());
    // The convention's result is a guess about the caller's side; the callee's own proven
    // result, where its statement carries one, is the callee's fact (CalleeStatement).
    boundary.result_kind = stated
        .and_then(|statement| statement.result)
        .filter(|result| {
            !matches!(result, SourceCallResult::Void) || convention.results.is_empty()
        });
    boundary.results = convention.results;
    boundary.arguments_complete = arguments_proven;
    // A count no callee statement bounds is the caller's registers, not the callee's arity.
    boundary.arguments_proven = arguments_proven && stated.is_some();
    // Only a callee's statement makes a position its argument; an import's count is moot.
    boundary.passed = match (unstated, stated) {
        (None, Some(_)) => convention.passed,
        _ => 0,
    };
    boundary.results_complete = true;
    boundary.complete = arguments_proven;
    // An import states its arguments only through a declaration; a count read for it is moot.
    boundary.refusal = match (unstated, convention.unproven, stated) {
        (Some(import), _, None) => Some(CallBoundaryRefusal::ImportUnstated(import)),
        (_, Some(refusal), _) => Some(refusal),
        (_, None, None) => Some(CallBoundaryRefusal::CountFromRegisters),
        (_, None, Some(_)) => None,
    };
}

pub(crate) fn collect_source_boundary_facts(
    body: Body<'_>,
    call_sites: &CallSiteFacts,
    live_out: &crate::liveout::FunctionLiveOut,
    objects: &ObjectModel,
) -> SourceBoundaryFacts {
    let Body {
        function,
        prep,
        graph,
        machine_context,
    } = body;
    // Calls read register arguments implicitly, so a preserved entry carrier
    // has no graph use at the call instruction. Index exact entry values once
    // for the whole boundary pass and attach that identity when the reaching
    // proof says the carrier was untouched.
    let entry_values = unique_entry_values_by_storage(graph);
    // The calls' walks share what no path changes (doc/adr-cold-closure.md, Reaching walks).
    let walks = std::cell::RefCell::new(super::ReachingWalks::default());
    // One reaching solve of the stack pointer for every call that asks where it stands.
    let mut stack_pointer_states = function
        .stack_pointer_carrier()
        .map(|stack_pointer| ReachingStorage::new(function, graph, stack_pointer));
    let mut facts = SourceBoundaryFacts {
        parameters: machine_context
            .map(|machine_context| {
                collect_source_formal_parameter_facts(graph, machine_context, Some(objects))
            })
            .unwrap_or_default(),
        ..SourceBoundaryFacts::default()
    };

    let formals = (facts.parameters.values())
        .filter_map(SourceFormalParameterFact::value)
        .collect::<Vec<_>>();
    // Which registers the body writes, indexed once for every slot a count cannot see (D669).
    let body_writes = BodyWrites::default();
    let arrival_merges = merges_of_arrivals(graph);
    // Each entry carrier's widest read, found once for every boundary that asks (D105).
    let held_widths = std::cell::OnceCell::new();
    let inserted = function.compiler_inserted();
    for call_site in call_sites.by_id.values() {
        // A call the compiler inserted (a `/GS` check) is no C call: it has no boundary to render.
        if graph
            .op_for_inst(call_site.at)
            .is_some_and(|op| inserted.contains(op))
        {
            continue;
        }
        let mut boundary = SourceCallBoundaryFact {
            call_site: call_site.id,
            at: call_site.at,
            convention: None,
            variadic: None,
            never: closed_site(function, graph, call_site.at),
            may_not_return: (call_site.raw_identity)
                .and_then(|identity| function.assumed_exits().unknown_at(identity.instruction())),
            result_kind: None,
            unstated_lanes: Box::default(),
            callee_fills: None,
            unstated_carrier: None,
            arguments: Vec::new(),
            ignored: Box::default(),
            reads_bound: None,
            fixed_argument_count: None,
            variadic_argument_count_evidence: None,
            variadic_argument_count_refusal: None,
            results: Vec::new(),
            // Calls carry implicit machine state. Only an exact source-owned
            // callsite interface may change this state to complete.
            complete: false,
            arguments_complete: false,
            results_complete: false,
            arguments_proven: false,
            passed: 0,
            refusal: Some(CallBoundaryRefusal::NoConvention),
        };
        if let Some((machine_context, interface)) = machine_context.and_then(|context| {
            call_site
                .raw_identity
                .and_then(|identity| context.call_site_interface(identity))
                .map(|interface| (context, interface))
        }) {
            boundary.convention = Some(interface.convention());
            boundary.variadic = Some(interface.is_variadic());
            boundary.result_kind = Some(interface.result());
            // In the integer register a narrower result is C's own conversion (D161).
            let integer = (machine_context.convention()).and_then(|model| model.result());
            boundary.callee_fills = match interface.result() {
                SourceCallResult::Register { storage, .. } => interface
                    .exact_callee_interface()
                    .and_then(|callee| callee.fills(storage))
                    .filter(|bytes| {
                        *bytes == 0
                            || integer.is_none_or(|slot| slot.location() != storage.location())
                    }),
                _ => None,
            };
            boundary.unstated_lanes = unproven_lanes(machine_context, call_site, interface);
            // The contract states no result: none here, and every killed lane unstated (D330).
            if let SourceCallResult::Unstated { carrier } = interface.result() {
                boundary.result_kind = None;
                state_unstated_result(&mut boundary, machine_context, None);
                let seeded = |seed: r2source::ResultPlace| r2source::ResultPlace {
                    slot: carrier,
                    bits: carrier.size.saturating_mul(8),
                    ..seed
                };
                boundary.unstated_carrier = boundary.unstated_carrier.map(seeded);
            }
            boundary.refusal = Some(CallBoundaryRefusal::InterfaceIncomplete);
            boundary.ignored = (interface.exact_callee_interface().into_iter())
                .flat_map(|callee| callee.parameters())
                .filter(|parameter| parameter.is_hole())
                .map(r2source::SourceAbiParameterSpec::index)
                .collect();
            if interface.is_complete()
                && let Some((block_addr, op_index)) = graph.walk_start(call_site.at)
            {
                let fixed_arguments = interface
                    .arguments()
                    .iter()
                    .map(|argument| match argument.location() {
                        r2source::SourceParameterLocation::Register(storage) => {
                            // An argument the function passes straight through
                            // from its own entry has no definition here and is
                            // never read explicitly, so no SSA value names it.
                            // That is a description of where the value comes
                            // from, not a failure to find it.
                            let found = reaching_abi_argument_in_block(
                                &CallPosition {
                                    function,
                                    prep,
                                    graph,
                                    block_addr,
                                    op_index,
                                    walks: Some(&walks),
                                },
                                machine_context,
                                &entry_values,
                                storage,
                            );
                            if found.is_none() {
                                r2il::refusal_evidence!(
                                    "call-argument",
                                    "callsite ({block_addr:#x}, {op_index}) argument {} in {:?} has no reaching value",
                                    argument.index(),
                                    storage
                                );
                            }
                            // A callee holding only a low lane reads that lane of the carrier.
                            let held = super::shared::callee_held_lane(
                                interface,
                                argument.index(),
                                storage,
                            );
                            found.map(|value| {
                                // A lane that is this function's formal is admitted; else default-deny.
                                let formal = |lane: &CanonicalStorageId| {
                                    entry_values.get(lane).copied().flatten()
                                        .is_some_and(|own| formals.contains(&own))
                                };
                                let held = held.filter(|lane| match value {
                                    _ if formal(lane) => true,
                                    SourceCallArgumentValue::Value(carrier) => {
                                        held_widths
                                            .get_or_init(|| {
                                                super::shared::HeldLaneWidths::of(
                                                    graph,
                                                    machine_context,
                                                )
                                            })
                                            .admits(
                                                prep.map(|prep| &prep.views),
                                                carrier,
                                                lane.size,
                                            )
                                    }
                                    SourceCallArgumentValue::PreservedEntry => true,
                                });
                                let (mut value, mut lane_of) = super::shared::narrowed_argument(
                                    &CallPosition {
                                        function,
                                        prep,
                                        graph,
                                        block_addr,
                                        op_index,
                                        walks: None,
                                    },
                                    value,
                                    held.unwrap_or(storage),
                                );
                                // The entry carrier handed on whole passes the formal of that lane.
                                if let (None, Some(lane), SourceCallArgumentValue::Value(carrier)) =
                                    (lane_of, held, value)
                                    && let Some(own) = entry_values.get(&lane).copied().flatten()
                                    && formals.contains(&own)
                                    && super::shared::is_entry_lane_of(graph, own, carrier)
                                {
                                    (value, lane_of) =
                                        (SourceCallArgumentValue::Value(own), Some(carrier));
                                }
                                SourceCallArgumentFact {
                                    slot: CallBoundarySlot::Register {
                                        index: argument.index(),
                                        storage,
                                    },
                                    value,
                                    lane_of,
                                }
                            })
                        }
                        r2source::SourceParameterLocation::Stack {
                            offset,
                            size_bytes,
                            callee_offset,
                        } => {
                            let found = reaching_stack_argument_before_call(
                                CallPosition {
                                    function,
                                    prep,
                                    graph,
                                    block_addr,
                                    op_index,
                                    walks: None,
                                },
                                StackArgument {
                                    offset,
                                    callee_offset,
                                    size_bytes,
                                },
                                stack_pointer_states.as_mut(),
                            );
                            if found.is_none() {
                                r2il::refusal_evidence!(
                                    "call-argument",
                                    "callsite ({block_addr:#x}, {op_index}) argument {} at stack +{offset} ({size_bytes} bytes) has no reaching store",
                                    argument.index()
                                );
                            }
                            found.map(|(value, entry_offset)| SourceCallArgumentFact {
                                slot: CallBoundarySlot::Stack(entry_offset),
                                value: SourceCallArgumentValue::Value(value),
                                lane_of: None,
                            })
                        }
                    })
                    .collect::<Vec<_>>();
                // A callee whose lanes hold no value leaves none at the carrier (D458).
                let holds_none = (interface.exact_callee_interface())
                    .and_then(r2source::SourceFunctionInterface::result_carriers)
                    .is_some_and(|carriers| carriers.hold_no_value());
                let results = match (call_site.transfer, interface.result()) {
                    (CallSiteTransfer::TailCall, _) | (_, SourceCallResult::Void) => {
                        Some(Vec::new())
                    }
                    (_, SourceCallResult::Unstated { .. }) if holds_none => Some(Vec::new()),
                    // A group's value is its integer carrier, as the callee's header spells it (D201).
                    (
                        CallSiteTransfer::Call,
                        SourceCallResult::Register { storage, .. }
                        | SourceCallResult::Unproven {
                            integer: storage, ..
                        }
                        | SourceCallResult::Unstated { carrier: storage },
                    ) => call_result_values_after_call(
                        graph,
                        machine_context,
                        block_addr,
                        op_index,
                        storage,
                    ),
                    // Each half is the value the call leaves in its register, low first.
                    (CallSiteTransfer::Call, SourceCallResult::Pair { low, high }) => [low, high]
                        .into_iter()
                        .map(|storage| {
                            call_result_values_after_call(
                                graph,
                                machine_context,
                                block_addr,
                                op_index,
                                storage,
                            )
                        })
                        .collect::<Option<Vec<_>>>()
                        .map(|halves| halves.concat()),
                };
                boundary.fixed_argument_count = Some(interface.arguments().len());
                let arguments_complete = if interface.is_variadic() {
                    match variadic_callsite_argument_count(
                        function,
                        prep,
                        graph,
                        machine_context,
                        interface,
                        &fixed_arguments,
                        &FormatForwardingLookup {
                            call_sites,
                            entry_values: &entry_values,
                        },
                    ) {
                        Ok(evidence) => {
                            boundary.variadic_argument_count_evidence = Some(evidence);
                            match variadic_callsite_arguments(
                                VariadicCallsiteRecovery {
                                    function,
                                    prep,
                                    graph,
                                    machine_context,
                                    entry_values: &entry_values,
                                    block_addr,
                                    op_index,
                                },
                                interface,
                                &fixed_arguments,
                                evidence,
                                stack_pointer_states.as_mut(),
                            ) {
                                Ok(arguments) => {
                                    boundary.arguments = arguments;
                                    true
                                }
                                Err(refusal) => {
                                    // The count was proved and the carriers
                                    // were not, which is a different failure
                                    // from not knowing how many there are.
                                    r2il::refusal_evidence!(
                                        "variadic-callsite-arguments",
                                        "callsite ({block_addr:#x}, {op_index}) proved {} arguments and refused their carriers: {refusal:?}",
                                        evidence.total_argument_count
                                    );
                                    boundary.variadic_argument_count_refusal = Some(refusal);
                                    false
                                }
                            }
                        }
                        Err(refusal) => {
                            r2il::refusal_evidence!(
                                "variadic-callsite-arguments",
                                "callsite ({block_addr:#x}, {op_index}) could not prove its argument count: {refusal:?}"
                            );
                            boundary.variadic_argument_count_refusal = Some(refusal);
                            // The fixed prefix is the prototype's and is read
                            // whether or not the tail is counted: an import
                            // thunk forwarding its own tail still reads every
                            // fixed carrier, and that is what names its parameters.
                            if fixed_arguments.iter().all(Option::is_some) {
                                boundary.arguments =
                                    fixed_arguments.iter().flatten().copied().collect();
                            }
                            false
                        }
                    }
                } else if fixed_arguments.iter().all(Option::is_some) {
                    boundary.arguments = fixed_arguments.iter().flatten().copied().collect();
                    true
                } else {
                    false
                };
                let results_complete = results.is_some();
                if let Some(found) = results.as_ref()
                    && found.is_empty()
                    && !matches!(interface.result(), SourceCallResult::Void)
                {
                    // A register result the walk found no value for is not the
                    // same as a void one, and only this says which happened.
                    r2il::refusal_evidence!(
                        "call-result-empty",
                        "callsite ({block_addr:#x}, {op_index}) declares {:?} and no value reaches it",
                        interface.result()
                    );
                }
                if !arguments_complete || !results_complete {
                    r2il::refusal_evidence!(
                        "call-boundary-incomplete",
                        "callsite ({block_addr:#x}, {op_index}) declares {} arguments: arguments_complete={arguments_complete} results_complete={results_complete}",
                        interface.arguments().len()
                    );
                }
                if let Some(results) = results {
                    boundary.results = results;
                }
                let unreached = (interface.arguments().iter().zip(&fixed_arguments))
                    .find(|(_, found)| found.is_none())
                    .map(|(argument, _)| argument.index());
                boundary.refusal = match (boundary.variadic_argument_count_refusal, unreached) {
                    _ if arguments_complete && results_complete => None,
                    _ if arguments_complete => Some(CallBoundaryRefusal::ResultUnreached),
                    (Some(refusal), _) => Some(CallBoundaryRefusal::VariadicCount(refusal)),
                    (None, Some(index)) => {
                        Some(CallBoundaryRefusal::DeclaredArgumentUnreached { index })
                    }
                    (None, None) => Some(CallBoundaryRefusal::InterfaceIncomplete),
                };
                boundary.arguments_complete = arguments_complete;
                boundary.arguments_proven = arguments_complete;
                boundary.results_complete = results_complete;
                boundary.complete = arguments_complete && results_complete;
            }
        }
        // A callee that mints no contract (a floor of parameters, or an unproven result) is called
        // with what this body provably wrote, at least what the callee reads (CalleeStatement).
        if !boundary.complete
            && boundary.convention.is_none()
            && let Some(machine_context) = machine_context
            && let Some((block_addr, op_index)) = graph.walk_start(call_site.at)
        {
            let stated = call_site
                .direct_target
                .and_then(|target| machine_context.callee_statement(target));
            let convention = convention_call_boundary(
                function,
                prep,
                graph,
                machine_context,
                live_out,
                block_addr,
                op_index,
                stated,
                call_sites,
                &entry_values,
                &body_writes,
                &arrival_merges,
                stack_pointer_states.as_mut(),
                Some(&walks),
            );
            // One record of what the fallback was asked and what it answered.
            r2il::refusal_evidence!(
                "call-boundary-fallback",
                "callsite ({block_addr:#x}, {op_index}) raw_identity={:?} target={:?} arity={:?} interface={} built={} arguments={} results={}",
                call_site.raw_identity,
                call_site.direct_target,
                stated.map(|statement| statement.arity),
                call_site
                    .raw_identity
                    .is_some_and(|identity| machine_context
                        .call_site_interface(identity)
                        .is_some()),
                convention.is_ok(),
                convention.as_ref().map_or(0, |found| found.arguments.len()),
                convention.as_ref().map_or(0, |found| found.results.len())
            );
            match convention {
                Err(refusal) => boundary.refusal = Some(refusal),
                Ok(convention) => {
                    let unstated = call_site
                        .direct_target
                        .and_then(|target| machine_context.unstated_import(target));
                    adopt_convention(&mut boundary, convention, stated, unstated);
                    state_unstated_result(&mut boundary, machine_context, stated);
                }
            }
        }
        if boundary.arguments_proven {
            boundary.passed = boundary.arguments.len();
        }
        debug_assert_eq!(
            boundary.refusal.is_none(),
            boundary.complete && boundary.arguments_proven,
            "{boundary:?}"
        );
        debug_assert!(boundary.passed <= boundary.arguments.len(), "{boundary:?}");
        boundary.reads_bound = (machine_context.zip(call_site.raw_identity))
            .and_then(|(context, identity)| context.call_reads(Some(identity.instruction())))
            .and_then(|reads| reads.bound);
        facts.calls.insert(call_site.id, boundary);
    }

    let call_results = (facts.calls.values())
        .flat_map(|call| call.results.iter().map(|result| result.value))
        .collect::<crate::dense::IdSet<ValueId>>();
    let mut register_walk = None::<RegisterWalk<'_>>;
    for inst in &graph.insts {
        if matches!(inst.payload, InstPayload::Op(SSAOp::Return { .. })) {
            let mut values = Vec::new();
            let mut return_address = None;
            let mut exit_stack_pointer = None;
            let mut complete = false;
            let mut machine_state_complete = false;
            let mut undefined = false;
            // Machine exit state and return values are separate questions. The
            // carriers holding the return address and the stack pointer come
            // from the machine, so they are recoverable for any function; the
            // values a return carries are an ABI question and stay gated on a
            // coherent ABI. Gating both on the ABI is what previously left a
            // function without debug information with no exit facts at all.
            if let Some(machine_context) = machine_context {
                // The return carrier only. Frame attribution and the machine
                // carriers are separate questions and cannot invalidate it.
                let abi_is_coherent = machine_context.abi_model().is_available()
                    && machine_context.abi_model().return_boundary_is_coherent();
                let stack_pointer_storage = machine_context.stack_pointer_carrier();
                let return_address_storage = machine_context.return_address_carrier();
                let return_slots = (machine_context.function_interface().into_iter())
                    .flat_map(|interface| interface.return_kind().storages())
                    .zip(0u32..)
                    .collect::<Vec<_>>();
                // A void return carries no values, so nothing about it is an
                // ABI question: there is no carrier to resolve and no
                // convention to be coherent about. Only a returned value is.
                use SourceFunctionReturn::{Unproven, Void};
                match machine_context
                    .function_interface()
                    .map(|interface| interface.return_kind())
                {
                    // An unproven result claims no value, so the return is as complete as a void one.
                    Some(Void | Unproven) => complete = true,
                    // A pair's two registers are the return slots, low first.
                    Some(
                        SourceFunctionReturn::Register { .. } | SourceFunctionReturn::Pair { .. },
                    ) if abi_is_coherent => {
                        if let Some((block_addr, op_index)) = graph.walk_start(inst.id) {
                            for &(storage, index) in &return_slots {
                                let reached = reaching_source_return_register_in_block(
                                    (function, prep, graph, machine_context),
                                    (block_addr, op_index),
                                    storage,
                                    &walks,
                                );
                                let input = carries_input(machine_context, storage);
                                match reached {
                                    Some(value) if input || !entry_of(graph, value, storage) => {
                                        values.push(CallBoundaryValueFact {
                                            slot: CallBoundarySlot::Register { index, storage },
                                            value,
                                        });
                                    }
                                    // A non-input carrier's entry byte defines no result
                                    // (doc/adr-scratch-result.md, case 1): this return hands back none.
                                    Some(_) => undefined = true,
                                    None => {
                                        undefined |= !input
                                            && left_undefined(
                                                (function, prep, graph, machine_context),
                                                (block_addr, op_index),
                                                storage,
                                            );
                                    }
                                }
                            }
                            complete = undefined
                                || (!return_slots.is_empty() && values.len() == return_slots.len());
                        }
                    }
                    _ => {}
                }
                if let Some(storage) = stack_pointer_storage {
                    exit_stack_pointer = graph
                        .walk_start(inst.id)
                        .and_then(|(block_addr, op_index)| {
                            preserved_in_batch(
                                (function, prep, graph, machine_context),
                                (block_addr, op_index),
                                storage,
                                &walks,
                            )
                        })
                        .map(|state| match state {
                            ReachingAbiState::PreservedEntry => {
                                SourceReturnStackPointerFact::PreservedEntry { storage }
                            }
                            ReachingAbiState::Value(value) => {
                                SourceReturnStackPointerFact::ReachingValue { storage, value }
                            }
                        });
                    complete &= exit_stack_pointer.is_some();
                }
                if let Some(storage) = return_address_storage {
                    return_address = exact_return_address_fact(graph, inst, storage);
                    complete &= return_address.is_some();
                }
                machine_state_complete = return_address.is_some() && exit_stack_pointer.is_some();
                if !complete {
                    r2il::refusal_evidence!(
                        "return-boundary-completeness",
                        "coherent={abi_is_coherent} kind={:?} slots={} values={} \
                         exit_sp={} return_address={}",
                        machine_context
                            .function_interface()
                            .map(|interface| interface.return_kind()),
                        return_slots.len(),
                        values.len(),
                        exit_stack_pointer.is_some(),
                        return_address.is_some()
                    );
                }
            }
            let result_unproven = undefined
                || machine_context
                    .and_then(SourceMachineContext::function_interface)
                    .is_some_and(|interface| {
                        interface.return_kind() == SourceFunctionReturn::Unproven
                    });
            // A proven machine return whose values are unproven hands the caller every register.
            let unproven = machine_context.filter(|_| !complete && machine_state_complete);
            let reads = (graph, &call_results);
            let live_registers = live_registers(&mut register_walk, reads, unproven, inst.id);
            facts.returns.insert(
                inst.id,
                SourceReturnBoundaryFact {
                    at: inst.id,
                    values,
                    return_address,
                    exit_stack_pointer,
                    complete,
                    machine_state_complete,
                    result_unproven,
                    live_registers,
                },
            );
        }
    }
    facts
}

/// The walk's closed call ending the block of the call at `at`, where it is that block's last call.
/// `O(log sites)`, then one scan of a closed block.
fn closed_site(function: &SSAFunction, graph: &SsaGraph, at: InstId) -> Option<crate::ExitSite> {
    let block = graph.block(graph.inst(at)?.block)?;
    let site = function.assumed_exits().site(block.addr)?;
    let is_call = |id: &InstId| graph.op(*id).is_some_and(SSAOp::is_call);
    let last = block.insts.iter().rev().find(|id| is_call(id))?;
    (*last == at).then(|| site.clone())
}

#[cfg(test)]
thread_local! {
    /// How many register walks this thread built: one per function with an unproven machine return.
    pub(crate) static REGISTER_WALKS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
    /// The register classes the walks visited, one per class a block is walked through.
    pub(crate) static REGISTER_CLASS_VISITS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
    /// The buffers the walks allocated for instructions' written classes: one per walk.
    pub(crate) static REGISTER_CLASS_LISTS: std::cell::Cell<usize> =
        const { std::cell::Cell::new(0) };
}

/// A register byte no instruction writes, or a carrier the walk leaves out.
const UNWRITTEN: u32 = u32::MAX;

/// Split off a new class for each covered class a write leaves bytes of.
fn split(size: &mut Vec<u32>, moved: &mut [(u32, u32, u32)]) {
    for entry in moved.iter_mut() {
        if entry.2 < size[entry.0 as usize] {
            entry.1 = u32::try_from(size.len()).unwrap_or(u32::MAX);
            size[entry.0 as usize] -= entry.2;
            size.push(entry.2);
        }
    }
}

/// The set bits of a word, lowest first.
struct BitsSet(u64);

impl Iterator for BitsSet {
    type Item = u32;

    fn next(&mut self) -> Option<u32> {
        let bit = (self.0 != 0).then(|| self.0.trailing_zeros())?;
        self.0 &= self.0 - 1;
        Some(bit)
    }
}

/// A set of register classes, one bit each.
type Classes = Vec<u64>;

/// `id` writes `class` in a block: its last writer there, where no later one was seen.
fn first_write((written, last): (&mut Classes, &mut Vec<(u32, InstId)>), class: u32, id: InstId) {
    let (word, bit) = (class as usize / 64, 1u64 << (class % 64));
    if written[word] & bit == 0 {
        written[word] |= bit;
        last.push((class, id));
    }
}

/// A function's written register bytes cut into classes no instruction splits, each block's last
/// writer per class (D254; doc/adr-one-ir.md, "Register classes").
struct RegisterWalk<'g> {
    graph: &'g SsaGraph,
    call_results: &'g crate::dense::IdSet<ValueId>,
    /// Each register byte's class, indexed from the lowest written byte `base`.
    base: u64,
    class_of: Vec<u32>,
    classes: usize,
    /// Each instruction's written classes, each once: one buffer, dense over `InstId`.
    writes: crate::dense::Csr<InstId, u32>,
    /// Per block: the classes it writes, and each one's last writer there, by class.
    written: Vec<Classes>,
    last: Vec<Vec<(u32, InstId)>>,
    walked: Vec<Classes>,
    touched: Vec<usize>,
}

impl<'g> RegisterWalk<'g> {
    /// Passes over the instructions to place bytes, cut classes, list each one's classes and find
    /// each block's last writers: `O(I x w + span)` for writes of at most `w` bytes.
    fn of<'a>(
        graph: &'g SsaGraph,
        call_results: &'g crate::dense::IdSet<ValueId>,
        state: impl Iterator<Item = &'a CanonicalStorageId>,
    ) -> Self {
        #[cfg(test)]
        REGISTER_WALKS.with(|walks| walks.set(walks.get() + 1));
        let ranges = || (graph.insts.iter()).filter_map(|inst| register_bytes(graph, inst));
        let base = ranges().map(|range| range.start).min().unwrap_or(0);
        let end = ranges().map(|range| range.end).max().unwrap_or(0);
        let mut class_of = vec![UNWRITTEN; usize::try_from(end - base).unwrap_or(0)];
        for range in ranges() {
            class_of[(range.start - base) as usize..(range.end - base) as usize].fill(0);
        }
        for carrier in state {
            let (low, high) = (carrier.offset, carrier.offset + u64::from(carrier.size));
            let (low, high) = (low.clamp(base, end), high.clamp(base, end));
            class_of[(low - base) as usize..(high - base) as usize].fill(UNWRITTEN);
        }
        let mut walk = Self {
            graph,
            call_results,
            base,
            class_of,
            classes: 0,
            writes: crate::dense::Csr::with_capacity(0, 0),
            written: Vec::new(),
            last: Vec::new(),
            walked: Vec::new(),
            touched: Vec::new(),
        };
        walk.refine();
        walk.list_writes();
        let words = walk.classes.div_ceil(64);
        walk.written = vec![vec![0; words]; graph.blocks.len()];
        walk.last = vec![Vec::new(); graph.blocks.len()];
        walk.walked = vec![vec![0; words]; graph.blocks.len()];
        for (at, block) in graph.blocks.iter().enumerate() {
            let (written, last) = (&mut walk.written[at], &mut walk.last[at]);
            let writes = (block.insts.iter().rev())
                .flat_map(|id| walk.writes.get(*id).iter().map(move |class| (*class, *id)));
            writes.for_each(|(class, id)| first_write((written, last), class, id));
            last.sort_unstable();
        }
        walk
    }

    /// Cut the bytes into classes, one write at a time, each costing its width; classes are then
    /// numbered by their first byte.
    fn refine(&mut self) {
        let placed = self
            .class_of
            .iter()
            .filter(|class| **class != UNWRITTEN)
            .count();
        if placed == 0 {
            return;
        }
        let mut size = vec![u32::try_from(placed).unwrap_or(u32::MAX)];
        let mut moved: Vec<(u32, u32, u32)> = Vec::new();
        for inst in self.graph.insts.iter() {
            let range = self.span(inst.id);
            moved.clear();
            for class in self.class_of[range.clone()]
                .iter()
                .filter(|c| **c != UNWRITTEN)
            {
                match moved.iter_mut().find(|(from, _, _)| from == class) {
                    Some(entry) => entry.2 += 1,
                    None => moved.push((*class, u32::MAX, 1)),
                }
            }
            split(&mut size, &mut moved);
            for class in self.class_of[range].iter_mut().filter(|c| **c != UNWRITTEN) {
                let to = moved.iter().find(|(from, _, _)| from == class);
                *class = (to.filter(|(_, to, _)| *to != u32::MAX)).map_or(*class, |(_, to, _)| *to);
            }
        }
        let mut number = vec![u32::MAX; size.len()];
        for class in self.class_of.iter_mut().filter(|c| **c != UNWRITTEN) {
            if number[*class as usize] == u32::MAX {
                number[*class as usize] = u32::try_from(self.classes).unwrap_or(u32::MAX);
                self.classes += 1;
            }
            *class = number[*class as usize];
        }
    }

    /// Each instruction's classes, each once, in one buffer: `O(I x w)`.
    fn list_writes(&mut self) {
        #[cfg(test)]
        REGISTER_CLASS_LISTS.with(|lists| lists.set(lists.get() + 1));
        let insts = self.graph.insts.len();
        let room = (self.graph.insts.iter())
            .map(|inst| self.span(inst.id).len())
            .sum();
        let mut writes = crate::dense::Csr::<InstId, u32>::with_capacity(insts, room);
        // The last instruction that listed each class.
        let mut listed = vec![u32::MAX; self.classes];
        for inst in self.graph.insts.iter() {
            let classes = self.class_of[self.span(inst.id)].iter();
            writes.push_row(
                classes
                    .filter(|class| **class != UNWRITTEN)
                    .filter(|class| {
                        let fresh = listed[**class as usize] != inst.id.0;
                        listed[**class as usize] = inst.id.0;
                        fresh
                    })
                    .copied(),
            );
        }
        self.writes = writes;
    }

    /// The bytes an instruction writes, as a span of `class_of`; empty where it writes none.
    fn span(&self, id: InstId) -> std::ops::Range<usize> {
        let held = self
            .graph
            .inst(id)
            .and_then(|inst| register_bytes(self.graph, inst));
        held.map_or(0..0, |range| {
            (range.start - self.base) as usize..(range.end - self.base) as usize
        })
    }

    /// Every register definition that may reach `at`, a call's clobber left out:
    /// `O(E x R' x R'/64 + |live| log R')` for `R'` classes (doc/adr-one-ir.md, "Register classes").
    fn reaching(&mut self, at: InstId) -> Vec<ValueId> {
        let Some(exit) = self.graph.inst(at) else {
            return Vec::new();
        };
        let mut live = Vec::new();
        let mut pending = vec![0u64; self.classes.div_ceil(64)];
        for class in 0..self.classes {
            pending[class / 64] |= 1 << (class % 64);
        }
        // The exit's own block is scanned back from the return.
        let held = self.graph.block(exit.block);
        let insts = held.map_or(&[][..], |held| &held.insts[..]);
        let end = (insts.iter().position(|inst| *inst == at)).unwrap_or(insts.len());
        for id in insts[..end].iter().rev() {
            let wrote = (self.writes.get(*id).iter()).fold(false, |wrote, class| {
                let (word, bit) = (*class as usize / 64, 1u64 << (class % 64));
                let pending_bit = pending[word] & bit != 0;
                pending[word] &= !bit;
                wrote | pending_bit
            });
            if wrote && !self.killed(*id) {
                live.extend(self.graph.inst(*id).and_then(|inst| inst.output));
            }
        }
        let mut work = Vec::new();
        self.spread(exit.block, &pending, &mut work);
        while let Some((block, fresh)) = work.pop() {
            let at = block.0 as usize;
            #[cfg(test)]
            REGISTER_CLASS_VISITS.with(|visits| {
                let classes = fresh
                    .iter()
                    .map(|word| word.count_ones() as usize)
                    .sum::<usize>();
                visits.set(visits.get() + classes);
            });
            let pass = self.through(at, &fresh, &mut live);
            self.spread(block, &pass, &mut work);
        }
        for at in self.touched.drain(..) {
            self.walked[at].fill(0);
        }
        live.sort_unstable();
        live.dedup();
        live
    }

    /// The classes of `fresh` block `at` does not write, its last writer of each other one live.
    fn through(&self, at: usize, fresh: &Classes, live: &mut Vec<ValueId>) -> Classes {
        let mut pass = fresh.clone();
        for (word, bits) in fresh.iter().enumerate() {
            let hit = bits & self.written[at][word];
            pass[word] &= !self.written[at][word];
            let classes = BitsSet(hit).map(|bit| (word * 64) as u32 + bit);
            let last = &self.last[at];
            let found = classes
                .filter_map(|class| last.binary_search_by_key(&class, |(class, _)| *class).ok());
            let writers = found
                .map(|found| last[found].1)
                .filter(|id| !self.killed(*id));
            live.extend(writers.filter_map(|id| self.graph.inst(id).and_then(|inst| inst.output)));
        }
        pass
    }

    /// Whether `inst` is a call's clobber: a `CallDefine` no boundary states as a result.
    fn killed(&self, id: InstId) -> bool {
        self.graph.inst(id).is_some_and(|inst| {
            matches!(inst.payload, InstPayload::Op(SSAOp::CallDefine { .. }))
                && inst
                    .output
                    .is_none_or(|value| !self.call_results.contains(value))
        })
    }

    /// Hand each predecessor of `block` the pending classes not yet walked through it.
    fn spread(
        &mut self,
        block: crate::graph::BlockId,
        pending: &Classes,
        work: &mut Vec<(crate::graph::BlockId, Classes)>,
    ) {
        let Some(held) = self.graph.block(block) else {
            return;
        };
        for predecessor in &held.predecessors {
            let at = predecessor.0 as usize;
            let seen = &mut self.walked[at];
            let fresh = (pending.iter().zip(seen.iter()))
                .map(|(pending, seen)| pending & !seen)
                .collect::<Classes>();
            if fresh.iter().all(|word| *word == 0) {
                continue;
            }
            if seen.iter().all(|word| *word == 0) {
                self.touched.push(at);
            }
            for (seen, fresh) in seen.iter_mut().zip(&fresh) {
                *seen |= fresh;
            }
            work.push((*predecessor, fresh));
        }
    }
}

/// The registers reaching unproven machine return `at`, from the function's one walk (D254).
fn live_registers<'g>(
    walk: &mut Option<RegisterWalk<'g>>,
    (graph, call_results): (&'g SsaGraph, &'g crate::dense::IdSet<ValueId>),
    machine: Option<&SourceMachineContext>,
    at: InstId,
) -> Vec<ValueId> {
    let Some(machine) = machine else {
        return Vec::new();
    };
    let state = [
        machine.stack_pointer_carrier(),
        machine.return_address_carrier(),
    ];
    let of = || RegisterWalk::of(graph, call_results, state.iter().flatten());
    walk.get_or_insert_with(of).reaching(at)
}

/// The register bytes `inst` writes.
fn register_bytes(
    graph: &SsaGraph,
    inst: &crate::graph::GraphInst,
) -> Option<std::ops::Range<u64>> {
    (graph.written_storage(inst))
        .filter(|storage| storage.space == CanonicalStorageSpace::Register)
        .map(|storage| storage.offset..storage.offset + u64::from(storage.size))
}

/// Whether `storage` still holds its entry byte at a return, on every path that reaches it.
fn left_undefined(
    (function, prep, graph, machine_context): (
        &SSAFunction,
        Option<&crate::DecompilePrepFacts>,
        &SsaGraph,
        &SourceMachineContext,
    ),
    (block_addr, op_index): (u64, usize),
    storage: CanonicalStorageId,
) -> bool {
    matches!(
        reaching_preserved_abi_value_in_block(
            function,
            prep,
            graph,
            machine_context,
            block_addr,
            op_index,
            storage,
        ),
        Some(ReachingAbiState::PreservedEntry)
    )
}

/// Whether the convention passes an argument in `storage`, or states no convention.
fn carries_input(machine_context: &SourceMachineContext, storage: CanonicalStorageId) -> bool {
    (machine_context.convention()).is_none_or(|slots| {
        (slots
            .arguments(r2source::convention::SlotClass::Integer)
            .iter())
        .any(|slot| slot.location() == storage.location())
    })
}

/// Whether `value` is `storage`'s own entry value, any width; a declared lane is a passed argument,
/// so it is not one (D774).
fn entry_of(graph: &SsaGraph, value: ValueId, storage: CanonicalStorageId) -> bool {
    (graph.entry_storage_unprojected(value))
        .is_some_and(|held| held.location() == storage.location())
}

/// Where a projected formal arrives: a register lane, or an argument-area slot.
#[derive(Debug, Clone, Copy)]
pub(crate) enum ProjectedHome {
    Register {
        abi_storage: CanonicalStorageId,
        graph_storage: CanonicalStorageId,
    },
    Stack {
        offset: i64,
        bytes: u32,
    },
}

#[derive(Debug, Clone, Copy)]
pub(crate) struct SourceFormalParameterProjection {
    pub(crate) index: u32,
    pub(crate) home: ProjectedHome,
    pub(crate) logical_value: Option<SourceLogicalValue>,
}

impl SourceFormalParameterProjection {
    /// The convention's carrier and the declared lane, for a register formal.
    pub(crate) const fn register(&self) -> Option<(CanonicalStorageId, CanonicalStorageId)> {
        match self.home {
            ProjectedHome::Register {
                abi_storage,
                graph_storage,
            } => Some((abi_storage, graph_storage)),
            ProjectedHome::Stack { .. } => None,
        }
    }
}

/// Validate and project the source's ABI parameter slots once.
pub(crate) fn source_formal_parameter_projections(
    machine_context: &SourceMachineContext,
) -> Vec<SourceFormalParameterProjection> {
    // Whole-ABI coherence also covers return and stack roles. Those unrelated
    // roles cannot invalidate an exact parameter/type projection; each slot is
    // checked against the interface and graph below before it becomes a fact.
    if !machine_context.abi_model().is_available() {
        return Vec::new();
    }
    let Some(interface) = machine_context.function_interface() else {
        return Vec::new();
    };
    if interface.schema_version() != SOURCE_FUNCTION_INTERFACE_SCHEMA_VERSION
        || match interface.type_graph() {
            Some(type_graph) => {
                type_graph.schema_version() != SOURCE_TYPE_GRAPH_SCHEMA_VERSION
                    || interface.parameters().len() != interface.parameter_logical_values().len()
            }
            None => !interface.parameter_logical_values().is_empty(),
        }
    {
        r2il::refusal_evidence!(
            "formal-projections",
            "interface schema {} graph {:?} parameters {} logical values {}",
            interface.schema_version(),
            interface.type_graph().map(|graph| graph.schema_version()),
            interface.parameters().len(),
            interface.parameter_logical_values().len()
        );
        return Vec::new();
    }

    interface
        .parameters()
        .iter()
        .enumerate()
        .filter_map(|(parameter_position, parameter)| {
            let logical_value = interface.parameter_logical_value(parameter_position);
            let abi_storage = match parameter.location() {
                r2source::SourceParameterLocation::Register(storage) => storage,
                r2source::SourceParameterLocation::Stack {
                    offset, size_bytes, ..
                } => {
                    let bytes = logical_value
                        .and_then(|logical| low_stack_lane(machine_context, logical, size_bytes))
                        .unwrap_or(size_bytes);
                    return Some(SourceFormalParameterProjection {
                        index: parameter.index(),
                        home: ProjectedHome::Stack { offset, bytes },
                        logical_value,
                    });
                }
            };
            // A parameter the capture could not place keeps its ABI storage
            // and no exact type, which is what a function with no graph at all
            // already gets. It is not a reason to refuse the parameter.
            let graph_storage = match (logical_value, interface.type_graph()) {
                (Some(logical_value), Some(type_graph)) => {
                    projected_logical_register_storage(abi_storage, logical_value, type_graph)?
                }
                (None, _) => abi_storage,
                (Some(_), None) => return None,
            };
            Some(SourceFormalParameterProjection {
                index: parameter.index(),
                home: ProjectedHome::Register {
                    abi_storage,
                    graph_storage,
                },
                logical_value,
            })
        })
        .collect()
}

/// The low lane of a stack slot a logical value states, at the slot's own address where memory
/// is little-endian.
fn low_stack_lane(
    machine_context: &SourceMachineContext,
    logical: SourceLogicalValue,
    size_bytes: u32,
) -> Option<u32> {
    let carrier = logical.carrier();
    let little = machine_context.memory_model().default_endianness()
        == crate::MachineMemoryEndianness::Little;
    let bytes = u32::try_from(carrier.size_bits() / 8).ok()?;
    (little
        && carrier.kind() == SourceCarrierKind::LowBits
        && carrier.offset_bits() == 0
        && carrier.size_bits().is_multiple_of(8)
        && bytes > 0
        && bytes < size_bytes)
        .then_some(bytes)
}

/// The entry values by storage (`SsaGraph::entry_values`), one pass over the index.
///
/// `None` records ambiguity and is deliberately sticky: materialization must
/// never turn two existing answers into a third one that merely looks exact.
pub(crate) fn unique_entry_values_by_storage(
    graph: &SsaGraph,
) -> BTreeMap<CanonicalStorageId, Option<ValueId>> {
    let mut values = BTreeMap::new();
    for (storage, value) in graph.entry_values() {
        values
            .entry(*storage)
            .and_modify(|existing| *existing = None)
            .or_insert(Some(*value));
    }
    values
}

/// Each formal at its home: a register's entry value, a stack slot's argument-area object (the
/// latter only with `objects`, which preparation does not pass).
pub(crate) fn collect_source_formal_parameter_facts(
    graph: &SsaGraph,
    machine_context: &SourceMachineContext,
    objects: Option<&ObjectModel>,
) -> BTreeMap<u32, SourceFormalParameterFact> {
    let entry_values = unique_entry_values_by_storage(graph);
    let mut facts = BTreeMap::new();
    for parameter in source_formal_parameter_projections(machine_context) {
        let home = match parameter.home {
            ProjectedHome::Register {
                abi_storage,
                graph_storage,
            } => {
                let Some(value) = entry_values.get(&graph_storage).copied().flatten() else {
                    continue;
                };
                FormalHome::Register {
                    abi_storage,
                    graph_storage,
                    value,
                }
            }
            ProjectedHome::Stack { offset, bytes } => {
                let Some(object) = objects.and_then(|objects| objects.argument_object(offset))
                else {
                    continue;
                };
                FormalHome::Frame {
                    object,
                    offset,
                    bytes,
                }
            }
        };
        facts.insert(
            parameter.index,
            SourceFormalParameterFact {
                index: parameter.index,
                logical_value: parameter.logical_value,
                home,
            },
        );
    }
    facts
}

pub(crate) fn exact_return_address_fact(
    graph: &SsaGraph,
    return_inst: &crate::graph::GraphInst,
    storage: CanonicalStorageId,
) -> Option<SourceReturnAddressFact> {
    let [target_id] = graph.inputs(return_inst.id) else {
        r2il::refusal_evidence!(
            "return-address",
            "return has {} inputs, not one",
            graph.inputs(return_inst.id).len()
        );
        return None;
    };
    let target = graph.value(*target_id)?;
    if target.var.size == storage.size && target.canonical_storage == Some(storage) {
        return Some(SourceReturnAddressFact {
            storage,
            value: target.id,
        });
    }

    // Some exact instruction semantics transport a declared return-address
    // carrier into the architectural control target immediately before the
    // return. Admit only that one-hop, full-width terminal transport. Broader
    // copy chains, casts, phis, partial aliases, and cross-block/non-terminal
    // definitions need distinct proofs.
    if let Some(producer) = graph.def_inst(target.id).and_then(|id| graph.inst(id))
        && let [source_id] = graph.inputs(producer.id)
        && let Some(source) = graph.value(*source_id)
        && let InstPayload::Op(SSAOp::Copy { dst, src }) = &producer.payload
        && producer.block == return_inst.block
        && producer.ordinal.checked_add(1) == Some(return_inst.ordinal)
        && producer.output == Some(target.id)
        && target.id == *dst
        && *source_id == *src
        && target.var.size == storage.size
        && source.var.size == storage.size
        && source.canonical_storage == Some(storage)
    {
        return Some(SourceReturnAddressFact {
            storage,
            value: target.id,
        });
    }

    // A machine transports the address into its control value immediately
    // before the transfer: a full-width copy, or ARM's mask of the low bit,
    // which selects the instruction set rather than naming the address. Walk
    // that transport back -- the steps it admits are the only ones a machine
    // uses to reach its control value -- and the address is whatever it began
    // at: the declared carrier,
    // or the frame word an epilogue popped into the program counter.
    let mut carried = target;
    let mut consumer = return_inst.ordinal;
    while let Some(producer) = graph.def_inst(carried.id).and_then(|id| graph.inst(id))
        && producer.block == return_inst.block
        && producer.ordinal < consumer
        && producer.output == Some(carried.id)
        && carried.var.size == storage.size
    {
        let source = match &producer.payload {
            InstPayload::Op(SSAOp::Copy { dst, .. }) if carried.id == *dst => {
                graph.inputs(producer.id).first()
            }
            InstPayload::Op(SSAOp::IntAnd { dst, b, .. })
                if carried.id == *dst
                    && graph.var(*b).is_const()
                    && graph
                        .var(*b)
                        .constant_bits()
                        .is_some_and(|mask| mask & 1 == 0) =>
            {
                graph.inputs(producer.id).first()
            }
            // The word an epilogue reloaded is the address the call pushed.
            InstPayload::Op(SSAOp::Load {
                space: r2il::SpaceId::Ram,
                dst,
                ..
            }) if carried.id == *dst => {
                return Some(SourceReturnAddressFact {
                    storage,
                    value: target.id,
                });
            }
            _ => None,
        };
        let Some(source) = source.and_then(|id| graph.value(*id)) else {
            break;
        };
        if source.canonical_storage == Some(storage) && source.var.size == storage.size {
            return Some(SourceReturnAddressFact {
                storage,
                value: target.id,
            });
        }
        carried = source;
        consumer = producer.ordinal;
    }

    // Once copies are forwarded the return names the value itself -- the word
    // reloaded from the frame -- and the copy that put it in the return-address
    // register stands beside it, read by nothing. That copy is the proof: the
    // machine returned through the register holding exactly this value.
    let block = graph.block(return_inst.block)?;
    block
        .insts
        .iter()
        .filter_map(|inst| graph.inst(*inst))
        .filter(|inst| inst.ordinal < return_inst.ordinal)
        .any(|inst| {
            matches!(inst.payload, InstPayload::Op(SSAOp::Copy { .. }))
                && graph.inputs(inst.id) == [target.id]
                && inst
                    .output
                    .and_then(|output| graph.value(output))
                    .is_some_and(|carrier| {
                        carrier.canonical_storage == Some(storage)
                            && carrier.var.size == storage.size
                            && target.var.size == storage.size
                    })
        })
        .then_some(SourceReturnAddressFact {
            storage,
            value: target.id,
        })
}

/// The value the source says a return exposes in one ABI register.
///
/// Every write to a register defines its root, so the return's value is the
/// root's reaching definition; the declared logical width narrows it in the
/// certificate (doc/adr-register-identity.md).
pub(crate) fn reaching_source_return_register_in_block(
    body: WalkBody<'_>,
    at: (u64, usize),
    storage: CanonicalStorageId,
    walks: &std::cell::RefCell<super::ReachingWalks>,
) -> Option<ValueId> {
    let found = reaching_abi_value_from(body, at, storage, (true, Some(&mut walks.borrow_mut())))
        .and_then(|state| match state {
            ReachingAbiState::PreservedEntry => None,
            ReachingAbiState::Value(value) => Some(value),
        });
    if found.is_none() {
        r2il::refusal_evidence!("return-register-unreachable", "carrier={storage:?}");
    }
    found
}

/// Whether the body alone sets the vector count for the call at `(block_addr, op_index)`, to a
/// constant ≤ 8 only it reads: variadic evidence; [`count_register_bound`] bounds it (D715).
fn count_register_set(at: CallPosition<'_>, machine_context: &SourceMachineContext) -> bool {
    let CallPosition {
        prep,
        graph,
        block_addr,
        op_index,
        ..
    } = at;
    let (Some(prep), Some(count)) = (
        prep,
        (machine_context.convention()).and_then(|slots| slots.forms.count_register),
    ) else {
        return false;
    };
    let reads = graph.boundary_reads_spelled_at(block_addr, op_index);
    let Some(value) = count_register_value(graph, reads, count) else {
        return false;
    };
    let Some((constant, _)) = prep.views.representative_constant(value) else {
        return false;
    };
    let set = constant <= 8
        && graph.written_by_body(value)
        && !value_is_call_clobber(graph, value)
        && (graph.use_sites(value).iter()).all(|site| reads.contains(&site.inst))
        && !(constant == 0 && scrubs_the_guard(at, machine_context, value, count));
    r2il::refusal_evidence!(
        "convention-arity-unproven",
        "callsite ({block_addr:#x}, {op_index}) count register {value:?} set for it alone: {set}"
    );
    set
}

/// The bound on the count register at the call reading `reads` (psABI 3.2.3), from its value or
/// the one its view says holds its low bytes (clang's `mov al, 1`): its SSA owner (D715). O(reads).
pub(crate) fn count_register_bound(
    (graph, prep, values): (
        &SsaGraph,
        Option<&crate::DecompilePrepFacts>,
        &crate::values::ValueRanges,
    ),
    reads: &[InstId],
    count: CanonicalStorageId,
) -> Option<u64> {
    let value = count_register_value(graph, reads, count)?;
    let bits = count.size.saturating_mul(8);
    let root = prep
        .map(|prep| prep.view(value))
        .filter(|view| view.prefix_bits >= bits)
        .map(|view| view.root);
    [Some(value), root]
        .into_iter()
        .flatten()
        .filter_map(|value| values.upper_bound(value))
        .min()
}

/// The value a call whose reads are `reads` takes in the count register `count`: the call's own
/// `CallUse` of a register holding it in its low bytes names the value that reaches it. O(reads).
pub(crate) fn count_register_value(
    graph: &SsaGraph,
    reads: &[InstId],
    count: CanonicalStorageId,
) -> Option<ValueId> {
    reads.iter().find_map(|read| match graph.op(*read) {
        Some(SSAOp::CallUse { src, storage })
            if storage.space == count.space
                && storage.offset == count.offset
                && storage.size >= count.size =>
        {
            Some(*src)
        }
        _ => None,
    })
}

/// Whether zero `value` overwrites the stack guard the protector loaded into the count register
/// (gcc's `xor eax, eax` after the guard's store): the protector's, not a count. One reaching search.
fn scrubs_the_guard(
    at: CallPosition<'_>,
    machine_context: &SourceMachineContext,
    value: ValueId,
    count: CanonicalStorageId,
) -> bool {
    let CallPosition {
        function, graph, ..
    } = at;
    let Some((block_addr, op_index)) = graph.def_inst(value).and_then(|def| graph.walk_start(def))
    else {
        return false;
    };
    let from = CallPosition {
        block_addr,
        op_index,
        ..at
    };
    let previous = reaching_abi_value_at(&from, machine_context, count, false);
    let Some(ReachingAbiState::Value(previous)) = previous else {
        return false;
    };
    let inserted = function.compiler_inserted();
    let mut current = previous;
    // Through the lanes and copies the guard reached the register by, to the protector's read. It
    // ends: each step is to a non-phi op's source, whose def dominates it, so the chain is acyclic.
    loop {
        let Some(def) = graph.def_inst(current) else {
            return false;
        };
        if graph
            .op_for_inst(def)
            .is_some_and(|op| inserted.contains(op))
        {
            return true;
        }
        match graph.op(def) {
            Some(
                SSAOp::Copy { src, .. } | SSAOp::IntZExt { src, .. } | SSAOp::Subpiece { src, .. },
            ) => {
                current = *src;
            }
            _ => return false,
        }
    }
}

/// Whether a value is the fresh definition a call leaves in a register it may
/// have clobbered, rather than anything this function computed.
pub(crate) fn value_is_call_clobber(graph: &SsaGraph, value: ValueId) -> bool {
    graph
        .def_inst(value)
        .and_then(|inst| graph.inst(inst))
        .is_some_and(|inst| matches!(inst.payload, InstPayload::Op(SSAOp::CallDefine { .. })))
}

/// Resolve one call argument carrier, keeping the preserved-entry case.
pub(crate) fn reaching_abi_argument_in_block(
    at: &CallPosition<'_>,
    machine_context: &SourceMachineContext,
    entry_values: &BTreeMap<CanonicalStorageId, Option<ValueId>>,
    storage: CanonicalStorageId,
) -> Option<SourceCallArgumentValue> {
    reaching_abi_value_at(at, machine_context, storage, true).map(|state| match state {
        ReachingAbiState::PreservedEntry => entry_values
            .get(&storage)
            .copied()
            .flatten()
            .map(SourceCallArgumentValue::Value)
            .unwrap_or_else(|| {
                r2il::refusal_evidence!(
                    "entry-value-lookup",
                    "{:?} reaches a call unchanged from entry; entry value {}",
                    storage,
                    match entry_values.get(&storage) {
                        None => "absent".to_string(),
                        Some(None) => "ambiguous".to_string(),
                        Some(Some(value)) => format!("{value:?}"),
                    }
                );
                SourceCallArgumentValue::PreservedEntry
            }),
        ReachingAbiState::Value(value) => SourceCallArgumentValue::Value(value),
    })
}

pub(crate) fn reaching_preserved_abi_value_in_block(
    function: &SSAFunction,
    prep: Option<&crate::DecompilePrepFacts>,
    graph: &SsaGraph,
    machine_context: &SourceMachineContext,
    block_addr: u64,
    boundary_op_index: usize,
    storage: CanonicalStorageId,
) -> Option<ReachingAbiState> {
    reaching_abi_value_in_block_with_policy(
        function,
        prep,
        graph,
        machine_context,
        block_addr,
        boundary_op_index,
        storage,
        false,
    )
    .or_else(|| {
        storage_is_untouched_on_all_predecessor_paths(
            function,
            graph,
            block_addr,
            boundary_op_index,
            storage,
            machine_context.stack_pointer_carrier(),
        )
        .then_some(ReachingAbiState::PreservedEntry)
    })
}

/// `reaching_preserved_abi_value_in_block` with the walk joining the returns' batch `walks`.
fn preserved_in_batch(
    body: WalkBody<'_>,
    at: (u64, usize),
    storage: CanonicalStorageId,
    walks: &std::cell::RefCell<super::ReachingWalks>,
) -> Option<ReachingAbiState> {
    let (function, _, graph, machine_context) = body;
    reaching_abi_value_from(body, at, storage, (false, Some(&mut walks.borrow_mut()))).or_else(
        || {
            storage_is_untouched_on_all_predecessor_paths(
                function,
                graph,
                at.0,
                at.1,
                storage,
                machine_context.stack_pointer_carrier(),
            )
            .then_some(ReachingAbiState::PreservedEntry)
        },
    )
}

pub(crate) fn storage_is_untouched_on_all_predecessor_paths(
    function: &SSAFunction,
    graph: &SsaGraph,
    block_addr: u64,
    boundary_op_index: usize,
    storage: CanonicalStorageId,
    transfer_carrier: Option<CanonicalStorageId>,
) -> bool {
    let mut pending = vec![(block_addr, boundary_op_index)];
    let mut visited = BTreeSet::new();
    let mut reached_entry = false;
    while let Some((candidate_addr, end_op_index)) = pending.pop() {
        if !visited.insert(candidate_addr) {
            continue;
        }
        let Some(block) = graph.block_id_for_addr(candidate_addr) else {
            return false;
        };
        let Some(insts) = graph.op_insts(block).get(..end_op_index) else {
            return false;
        };
        for &inst in insts {
            let Some(op) = graph.op(inst) else {
                return false;
            };
            // A call's clobbers are the `CallDefine`s that follow it, each a
            // definition checked for overlap below; the call itself touches
            // only the carrier the transfer moves. A user operation writes only its named output.
            if matches!(op, SSAOp::Return { .. })
                || (op.is_call()
                    && transfer_carrier
                        .is_some_and(|carrier| register_storages_overlap(carrier, storage)))
            {
                return false;
            }
            if op.dst().is_none() {
                continue;
            }
            let Some(inst) = graph.inst(inst) else {
                return false;
            };
            if graph
                .written_storage(inst)
                .is_some_and(|written| register_storages_overlap(written, storage))
            {
                return false;
            }
        }
        if candidate_addr == function.root() {
            reached_entry = true;
            continue;
        }
        let predecessors = function.predecessors(candidate_addr);
        if predecessors.is_empty() {
            return false;
        }
        pending.extend(predecessors.into_iter().filter_map(|predecessor| {
            let block = graph.block_id_for_addr(predecessor)?;
            Some((predecessor, graph.op_insts(block).len()))
        }));
    }
    reached_entry
}

/// Values this function observes from an exact non-void call result.
///
/// No `CallDefine` means the result is intentionally discarded, which is a
/// complete answer: C renders the non-void call as an expression statement.
/// Once any result definition exists, exactly one definition of the declared
/// carrier must be present; zero or several are an ambiguous boundary.
pub(crate) fn call_result_values_after_call(
    graph: &SsaGraph,
    machine_context: &SourceMachineContext,
    block_addr: u64,
    call_op_index: usize,
    storage: CanonicalStorageId,
) -> Option<Vec<CallBoundaryValueFact>> {
    let block = graph.block_id_for_addr(block_addr)?;
    let call_defines = (graph.op_insts(block))
        .get(call_op_index.checked_add(1)?..)?
        .iter()
        .map_while(|&inst| match graph.op(inst)? {
            SSAOp::CallDefine { dst } => Some((inst, *dst)),
            _ => None,
        })
        .collect::<Vec<_>>();
    if call_defines.is_empty() {
        return Some(Vec::new());
    }
    // A call that defines no part of the result register leaves the caller's value there, as
    // one to a body that never writes its argument-slot result does: no value, and complete.
    let defines_storage = call_defines.iter().any(|(inst, _)| {
        (graph.inst(*inst))
            .and_then(|inst| graph.written_storage(inst))
            .is_some_and(|defined| register_storages_overlap(defined, storage))
    });
    if !defines_storage {
        return Some(Vec::new());
    }
    let candidates = call_defines
        .into_iter()
        .filter_map(|(inst, dst)| {
            // The definition of the slot itself, or of the program root whose
            // low lane the slot is (doc/adr-byte-relation.md, B3).
            let graph_inst = graph.inst(inst)?;
            let defined = graph.written_storage(graph_inst)?;
            let exact = defined == storage && graph.var(dst).size == storage.size;
            let rooted = defined.space == storage.space
                && graph.var(dst).size == defined.size
                && machine_context.is_low_lane_of(storage, defined);
            (exact || rooted)
                .then_some(graph_inst.output?)
                .map(|value| (value, defined))
        })
        .collect::<Vec<_>>();
    match candidates.as_slice() {
        [(value, defined)] => Some(vec![CallBoundaryValueFact {
            slot: CallBoundarySlot::Register {
                index: 0,
                storage: *defined,
            },
            value: *value,
        }]),
        _ => None,
    }
}

#[cfg(test)]
mod tests {
    use r2il::{R2ILBlock, R2ILOp, SpaceId, Varnode};

    use super::*;

    /// The count refuses a tail the format leaves unclassed, by the one predicate (D826).
    #[test]
    fn a_count_refuses_a_tail_the_format_leaves_unclassed() {
        let check = |format| {
            unclassed(
                &r2abi::format::printf_consumed_arguments(format).expect("a format"),
                0,
            )
        };
        assert_eq!(check("%d"), Ok(()));
        let refusal = check("%2$d").expect_err("gapped");
        assert_eq!(
            refusal,
            VariadicCallsiteArgumentCountRefusal::UnclassedOperand
        );
        assert_eq!(
            (refusal.kind(), refusal.spelled()),
            ("unclassed_operand", "a tail operand's class is unstated")
        );
    }

    /// A floor callee's `double` sixth formal is read at XMM0, and R9 comes after it (D546).
    #[test]
    fn a_floor_call_fills_its_homes_then_the_integer_slots_past_them() {
        let register = |offset| CanonicalStorageId::from_varnode(&Varnode::register(offset, 8));
        let integer = [0x38, 0x30, 0x10, 0x08, 0x80, 0x88].map(register);
        let xmm0 = register(0x1200);
        let mut homes = integer[..5]
            .iter()
            .map(|slot| r2source::SourceParameterLocation::Register(*slot))
            .collect::<Vec<_>>();
        homes.push(r2source::SourceParameterLocation::Register(xmm0));
        let slots = call_slots(&integer, Some(&homes), 6).expect("every home is a register");
        assert_eq!(slots[5], xmm0);
        assert_eq!(slots[6..], integer[5..]);
        // A stack home while R9 is unfilled is no slot the argument area scan reaches.
        homes[5] = r2source::SourceParameterLocation::Stack {
            offset: 0,
            size_bytes: 8,
            callee_offset: 8,
        };
        assert_eq!(call_slots(&integer, Some(&homes), 6), Err(5));
    }

    /// Toy SysV registers: four integer and two float argument slots, `rax` and `xmm0` results.
    const RAX: u64 = 0;
    const RDI: u64 = 8;
    const RSI: u64 = 16;
    const RDX: u64 = 24;
    const RCX: u64 = 32;
    const XMM0: u64 = 64;
    const XMM1: u64 = 72;
    const COND: u64 = 80;

    fn reg(offset: u64) -> CanonicalStorageId {
        CanonicalStorageId::from_varnode(&Varnode::register(offset, 8))
    }

    fn copy(offset: u64, value: u64) -> R2ILOp {
        R2ILOp::Copy {
            dst: Varnode::register(offset, 8),
            src: Varnode::constant(value, 8),
        }
    }

    fn call(target: u64) -> R2ILOp {
        R2ILOp::Call {
            target: Varnode {
                space: SpaceId::Ram,
                offset: target,
                size: 8,
            },
        }
    }

    /// The boundary of the last call in `blocks` (to `0x2000`, a floor of `rdi` and `rsi` listing
    /// `past`, where `floor` holds), in a caller that takes no parameter.
    fn floor_call(
        blocks: Vec<(u64, Vec<R2ILOp>)>,
        floor: bool,
        past: Option<&[u64]>,
    ) -> SourceCallBoundaryFact {
        floor_call_of(blocks, floor, past, 2, &[RAX])
    }

    /// `floor_call` with a callee of `parameters` integer parameters, under a convention returning
    /// integers in `integer_results` (`rdi` stands for AArch64's `x0`, both at once).
    fn floor_call_of(
        blocks: Vec<(u64, Vec<R2ILOp>)>,
        floor: bool,
        past: Option<&[u64]>,
        parameters: usize,
        integer_results: &[u64],
    ) -> SourceCallBoundaryFact {
        let case = FloorCase {
            floor,
            past,
            parameters,
            integer_results,
            earlier: None,
        };
        let artifact = floor_artifact(blocks, case);
        let calls = artifact.facts().boundaries.calls.values();
        calls.last().expect("a call").clone()
    }

    /// The artifact `floor_call_of` reads its boundary from.
    fn floor_artifact(blocks: Vec<(u64, Vec<R2ILOp>)>, case: FloorCase<'_>) -> crate::SsaArtifact {
        use r2source::convention::SlotClass;
        let FloorCase {
            floor,
            past,
            parameters,
            integer_results,
            earlier,
        } = case;
        let mut arch = r2il::ArchSpec::new("x86-64");
        arch.addr_size = 8;
        let names = ["rax", "rdi", "rsi", "rdx", "rcx", "xmm0", "xmm1", "cond"];
        let offsets = [RAX, RDI, RSI, RDX, RCX, XMM0, XMM1, COND];
        for (name, offset) in names.into_iter().zip(offsets) {
            arch.add_register(r2il::RegisterDef::new(name, offset, 8));
        }
        let blocks = (blocks.into_iter())
            .map(|(addr, ops)| {
                let mut block = R2ILBlock::new(addr, 4 * ops.len() as u32);
                for (at, op) in (addr..).step_by(4).zip(ops) {
                    block.push_from(op, at);
                }
                block
            })
            .collect::<Vec<_>>();
        let integer = [RDI, RSI, RDX, RCX].map(reg);
        let model = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
            .arguments(SlotClass::Integer, integer)
            .arguments(SlotClass::Float, [XMM0, XMM1].map(reg));
        let model = (integer_results.iter()).fold(model, |model, result| {
            model.result(SlotClass::Integer, reg(*result))
        });
        let conventions = model
            .result(SlotClass::Float, reg(XMM0))
            .killed([RAX, RDI, RSI, RDX, RCX, XMM0, XMM1].map(reg))
            .conventions();
        let interface = |name: &[u8], parameters: &[CanonicalStorageId]| {
            let parameters = (parameters.iter().enumerate()).map(|(index, storage)| {
                let slot = r2source::SourceSlot {
                    id: index as u32,
                    class: SlotClass::Integer,
                    basis: r2source::Basis::Decoded,
                };
                r2source::SourceAbiParameterSpec::new(index as u32, *storage, slot)
            });
            r2source::SourceFunctionInterface::new(
                name.to_vec(),
                r2source::ConventionId::SysVAmd64,
                parameters.collect::<Vec<_>>(),
                r2source::SourceFunctionReturn::Void,
                Vec::<r2source::SourceStackSlotSpec>::new(),
            )
            .expect("an interface")
        };
        let callee = interface(b"callee", &integer[..parameters]);
        let callee = floor.then(|| callee.with_arity_floor(handed_floor(past)));
        let caller = interface(b"caller", &[]);
        let earlier = earlier.map(|result| earlier_call(&caller, result));
        crate::SsaArtifact::for_decompile_with(
            &blocks,
            crate::DecompileInputs {
                arch: Some(&crate::Arch::from(arch)),
                function_interface: Some(caller),
                conventions: Some(conventions),
                call_site_interfaces: earlier.into_iter().collect(),
                callee_interfaces: callee.into_iter().map(|callee| (0x2000, callee)).collect(),
                ..Default::default()
            },
        )
        .expect("an artifact")
    }

    /// A callee nothing states leaves every result lane the call kills unstated, carried in the
    /// integer register at its whole width.
    #[test]
    fn a_call_nothing_states_leaves_its_result_lanes_unstated() {
        let ops = vec![
            call(0x2000),
            R2ILOp::Return {
                target: Varnode::constant(0, 8),
            },
        ];
        let boundary = floor_call(vec![(0x1000, ops)], false, None);
        let lanes = boundary.unstated_lanes.iter().copied();
        assert_eq!(
            lanes.collect::<BTreeSet<_>>(),
            BTreeSet::from([reg(RAX), reg(XMM0)])
        );
        let carrier = boundary.unstated_carrier.expect("a carrier");
        assert_eq!((carrier.slot, carrier.bits), (reg(RAX), 64));
        assert_eq!(carrier.above, r2source::SourceAbove::Undefined);
    }

    /// A floor handed on through an indirect call, reading `past` beyond it where it is given.
    fn handed_floor(past: Option<&[u64]>) -> r2source::SourceArityFloor {
        let handed = r2source::SourceFloorCause::HandedOn(r2source::SourceUnprovenCall::Indirect);
        let floor = r2source::SourceArityFloor::of([handed]).expect("a floor");
        match past {
            None => floor,
            Some(past) => floor.reading_past(past.iter().map(|offset| reg(*offset))),
        }
    }

    /// The call at 0x1000 to 0x3000, stating `result`.
    fn earlier_call(
        caller: &r2source::SourceFunctionInterface,
        result: SourceCallResult,
    ) -> r2source::SourceCallSiteInterface {
        let target = CanonicalStorageId::from_varnode(&Varnode::ram(0x3000, 8));
        let at = r2source::SourceCallSiteIdentity::new(0x1000, target);
        let model = r2source::ConventionId::SysVAmd64;
        let revision = caller.revision_identity().to_vec();
        r2source::SourceCallSiteInterface::new(revision, at, true, model, [], true, result)
            .expect("the earlier call's interface")
    }

    /// What `floor_artifact` builds: the callee's floor and what it may read past it, its integer
    /// parameters, the convention's integer result lanes, and the earlier call's stated result.
    struct FloorCase<'a> {
        floor: bool,
        past: Option<&'a [u64]>,
        parameters: usize,
        integer_results: &'a [u64],
        earlier: Option<SourceCallResult>,
    }

    /// A refused floor call still passes the floor: its count is refused, never its prefix (§6.3).
    #[test]
    fn a_refused_floor_call_passes_the_values_below_its_floor() {
        let ops = vec![copy(RDI, 5), copy(RSI, 7), copy(XMM1, 0), call(0x2000)];
        let boundary = floor_call(vec![(0x1000, ops)], true, Some(&[XMM1]));
        let floor = Some(CallBoundaryRefusal::Floor {
            floor: 2,
            written: 3,
        });
        assert_eq!(
            (boundary.refusal, boundary.arguments_proven),
            (floor, false)
        );
        let slots = (boundary.passed_arguments().iter()).map(|argument| argument.slot);
        let registers = [RDI, RSI].map(|offset| CallBoundarySlot::Register {
            index: u32::from(offset == RSI),
            storage: reg(offset),
        });
        assert_eq!(slots.collect::<Vec<_>>(), registers);
        let passed = boundary.passed_slots().collect::<Vec<_>>();
        assert!(
            matches!(passed[..], [PassedSlot::Value(_), PassedSlot::Value(_)]),
            "{boundary:?}"
        );
        let values = passed.iter().map(|slot| slot.value());
        assert!(values.clone().all(|value| value.is_some()), "{passed:?}");
        // A register the callee ignores is a hole, whatever value is in it (D165).
        let mut holed = boundary.clone();
        holed.ignored = [0].into_iter().collect();
        let with_hole = holed.passed_slots().collect::<Vec<_>>();
        assert_eq!(with_hole, [PassedSlot::Hole(reg(RDI)), passed[1]]);
        assert_eq!(with_hole[0].value(), None);
        // No statement of the callee: no position is its argument, whatever the body wrote.
        let ops = vec![copy(RDI, 5), copy(RSI, 7), call(0x2000)];
        let unstated = floor_call(vec![(0x1000, ops)], false, None);
        assert!(unstated.passed_arguments().is_empty(), "{unstated:?}");
    }

    /// A register a floor may read outside the integer slots the count scans is an argument where
    /// the body leaves a value in it: written, a result, or an unresolved merge it writes (D669).
    #[test]
    fn a_register_a_floor_may_read_past_the_scanned_slots_keeps_the_floor_gap() {
        let floor = |written| Some(CallBoundaryRefusal::Floor { floor: 2, written });
        let two = || vec![copy(RDI, 5), copy(RSI, 7)];
        let gap = |ops: Vec<R2ILOp>, past: Option<&[u64]>| {
            let ops = ops.into_iter().chain([call(0x2000)]).collect();
            floor_call(vec![(0x1000, ops)], true, past).refusal
        };
        let rendered = |ops: Vec<R2ILOp>, past: Option<&[u64]>| {
            let ops = ops.into_iter().chain([call(0x2000)]).collect();
            let boundary = floor_call(vec![(0x1000, ops)], true, past);
            (boundary.refusal, boundary.arguments.len())
        };
        let with = |extra: &[R2ILOp]| two().into_iter().chain(extra.iter().cloned()).collect();
        // A listed float register written: the call writes three, whatever the integers say.
        assert_eq!(gap(with(&[copy(XMM1, 0)]), Some(&[XMM1])), floor(3));
        assert_eq!(gap(with(&[copy(XMM1, 0)]), None), floor(3));
        assert_eq!(
            gap(with(&[copy(RDX, 9), copy(XMM1, 0)]), Some(&[XMM1])),
            floor(4)
        );
        // A listed integer written past the floor is one argument, counted once.
        assert_eq!(gap(with(&[copy(RDX, 9)]), Some(&[RDX])), floor(3));
        // A listed register at offset zero the body writes is one too, its write found by its bytes.
        assert_eq!(gap(with(&[copy(RAX, 1)]), Some(&[RAX])), floor(3));
        // Unlisted, unwritten or no floor at all: the call passes exactly the floor, or its count.
        assert_eq!(rendered(with(&[copy(RDX, 9)]), Some(&[RCX])), (None, 2));
        assert_eq!(rendered(two(), None), (None, 2));
        assert_eq!(rendered(with(&[copy(XMM1, 0)]), Some(&[XMM0])), (None, 2));
        let unstated = with(&[copy(XMM1, 0), call(0x2000)]);
        let unstated = floor_call(vec![(0x1000, unstated)], false, None).refusal;
        assert!(
            !matches!(unstated, Some(CallBoundaryRefusal::Floor { .. })),
            "{unstated:?}"
        );
        // What an earlier call left is an argument only in a result register, written before or not.
        let after = |past: &[u64]| {
            let ops = [copy(XMM1, 0), call(0x3000)]
                .into_iter()
                .chain(two())
                .chain([call(0x2000)]);
            floor_call(vec![(0x1000, ops.collect())], true, Some(past)).refusal
        };
        assert_eq!(after(&[XMM0, XMM1]), floor(3));
        assert_eq!(after(&[XMM0]), floor(3));
        assert_eq!(after(&[XMM1]), None);
        // A merge of the arrival with a write the walk cannot resolve is the write's.
        let branch = R2ILOp::CBranch {
            target: Varnode::constant(0x1008, 8),
            cond: Varnode::register(COND, 1),
        };
        let merged = vec![
            (0x1000, vec![branch]),
            (0x1004, vec![copy(XMM1, 0)]),
            (0x1008, with(&[call(0x2000)])),
        ];
        assert_eq!(floor_call(merged, true, Some(&[XMM1])).refusal, floor(3));
        // A merge of the arrival with a call's leftover, the body writing the register nowhere, is none.
        let branch = R2ILOp::CBranch {
            target: Varnode::constant(0x1008, 8),
            cond: Varnode::register(COND, 1),
        };
        let left = vec![
            (0x1000, vec![branch]),
            (0x1004, vec![call(0x3000)]),
            (0x1008, with(&[call(0x2000)])),
        ];
        assert_eq!(floor_call(left, true, Some(&[XMM1])).refusal, None);
        // Such a merge in a register whose neighbour the body writes is still none: no byte is shared.
        let adjacent = |past: u64, written: u64| {
            let branch = R2ILOp::CBranch {
                target: Varnode::constant(0x100c, 8),
                cond: Varnode::register(COND, 1),
            };
            let blocks = vec![
                (0x1000, vec![copy(written, 0), branch]),
                (0x1008, vec![call(0x3000)]),
                (0x100c, with(&[call(0x2000)])),
            ];
            floor_call(blocks, true, Some(&[past])).refusal
        };
        assert_eq!(adjacent(XMM0, XMM1), None);
        assert_eq!(adjacent(XMM1, XMM0), None);
    }

    /// A call's integer result left in the slot a floor-0 count starts at is an argument the callee
    /// may read, counted once; a leftover the callee reads nowhere is none (AArch64's `x0`, D669).
    #[test]
    fn an_integer_result_left_in_an_argument_slot_keeps_a_floor_0_gap() {
        let left = |past: &[u64]| {
            let ops = vec![call(0x3000), call(0x2000)];
            floor_call_of(vec![(0x1000, ops)], true, Some(past), 0, &[RDI])
        };
        let read = left(&[RDI]);
        let written = Some(CallBoundaryRefusal::Floor {
            floor: 0,
            written: 1,
        });
        assert_eq!(read.refusal, written);
        let unread = left(&[RSI]);
        assert_eq!((unread.refusal, unread.arguments.len()), (None, 0));
        // Under a convention whose integer result is no argument slot, the leftover ends the count.
        let ops = vec![call(0x3000), call(0x2000)];
        let rax = floor_call_of(vec![(0x1000, ops)], true, Some(&[RDI]), 0, &[RAX]);
        assert_eq!((rax.refusal, rax.arguments.len()), (None, 0));
        // A second result lane is a result too: SysV's `rdx` left where a floor of 2 may read it.
        let second = |results: &[u64]| {
            let ops = [call(0x3000), copy(RDI, 5), copy(RSI, 7), call(0x2000)];
            let boundary =
                floor_call_of(vec![(0x1000, ops.into())], true, Some(&[RDX]), 2, results);
            (boundary.refusal, boundary.arguments.len())
        };
        let floor = Some(CallBoundaryRefusal::Floor {
            floor: 2,
            written: 3,
        });
        assert_eq!(second(&[RAX, RDX]), (floor, 2));
        assert_eq!(second(&[RAX]), (None, 2));
    }

    /// Every define of a call's run names that call, past the defines before it, and the format
    /// lookup reads the same call; a non-define names none, even where a call precedes it.
    #[test]
    fn each_define_of_a_run_names_its_call_and_nothing_else_does() {
        let ops = vec![call(0x3000), copy(RDI, 5), call(0x2000)];
        let case = FloorCase {
            floor: true,
            past: None,
            parameters: 2,
            integer_results: &[RAX, RDX],
            earlier: None,
        };
        let artifact = floor_artifact(vec![(0x1000, ops)], case);
        let (graph, sites) = (artifact.graph(), artifact.call_sites());
        let entry_values = BTreeMap::new();
        let lookup = FormatForwardingLookup {
            call_sites: sites,
            entry_values: &entry_values,
        };
        let block = graph.block_id_for_addr(0x1000).expect("a block");
        let insts = graph.op_insts(block);
        let is_define = |inst: &InstId| matches!(graph.op(*inst), Some(SSAOp::CallDefine { .. }));
        let mut call = None;
        let mut defines = 0;
        for inst in insts {
            if let Some(site) = sites.by_inst.get(*inst) {
                call = Some(*site);
            } else if is_define(inst) {
                defines += 1;
                assert_eq!(call_of_define(sites, graph, *inst).ok(), call);
                assert_eq!(lookup.call_of_result(graph, *inst), call);
            } else {
                let miss = call_of_define(sites, graph, *inst);
                assert!(matches!(miss, Err(DefineMiss::NotADefine { .. })));
            }
        }
        assert!(
            defines >= 4,
            "two calls, each defining more than one lane: {defines}"
        );
    }

    /// A leftover is an argument only in a lane the earlier call's stated result may occupy: `rdx`
    /// after a void call or one returning `rax` alone is a clobber, after a pair or no statement not.
    #[test]
    fn a_leftover_outside_the_earlier_calls_stated_result_is_no_argument() {
        let after = |earlier: Option<SourceCallResult>| {
            let ops = vec![call(0x3000), copy(RDI, 5), copy(RSI, 7), call(0x2000)];
            let case = FloorCase {
                floor: true,
                past: Some(&[RDX]),
                parameters: 2,
                integer_results: &[RAX, RDX],
                earlier,
            };
            let artifact = floor_artifact(vec![(0x1000, ops)], case);
            let calls = artifact.facts().boundaries.calls.values();
            let boundary = calls.last().expect("a call");
            (boundary.refusal, boundary.arguments.len())
        };
        let gap = Some(CallBoundaryRefusal::Floor {
            floor: 2,
            written: 3,
        });
        assert_eq!(after(Some(SourceCallResult::Void)), (None, 2));
        assert_eq!(after(Some(SourceCallResult::register(reg(RAX)))), (None, 2));
        let pair = SourceCallResult::Pair {
            low: reg(RAX),
            high: reg(RDX),
        };
        assert_eq!(after(Some(pair)), (gap, 2));
        assert_eq!(after(None), (gap, 2));
    }

    /// A register the count stopped before, which a floor may read past it, is examined as one
    /// outside the slots: `rdx` holding an earlier pair's high half keeps the gap (D669, L0).
    #[test]
    fn a_slot_past_where_the_count_stopped_that_a_floor_may_read_keeps_the_gap() {
        let after = |earlier: SourceCallResult| {
            let ops = vec![call(0x3000), copy(RDI, 5), call(0x2000)];
            let case = FloorCase {
                floor: true,
                past: Some(&[RDX]),
                parameters: 0,
                integer_results: &[RAX, RDX],
                earlier: Some(earlier),
            };
            let artifact = floor_artifact(vec![(0x1000, ops)], case);
            let calls = artifact.facts().boundaries.calls.values();
            let boundary = calls.last().expect("a call");
            (boundary.refusal, boundary.arguments.len())
        };
        // `rsi` is the pair's leftover and ends the count; `rdx`, never reached, holds its result.
        let pair = SourceCallResult::Pair {
            low: reg(RAX),
            high: reg(RDX),
        };
        let gap = Some(CallBoundaryRefusal::Floor {
            floor: 0,
            written: 2,
        });
        assert_eq!(after(pair), (gap, 1));
        // The positive twin: an earlier result in `rax` alone leaves `rdx` a clobber, so exactly 0.
        assert_eq!(after(SourceCallResult::register(reg(RAX))), (None, 0));
    }

    /// A slot written past a floor is unread only where no listed register overlaps it, and a
    /// stack slot or an unlisted floor may always be read (D669).
    #[test]
    fn a_slot_past_a_floor_is_unread_only_outside_what_the_floor_lists() {
        let register = |offset, size| CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size,
        };
        let written = |storage| SourceCallArgumentFact {
            slot: CallBoundarySlot::Register { index: 2, storage },
            value: SourceCallArgumentValue::PreservedEntry,
            lane_of: None,
        };
        let (rdx, rcx) = (register(0x10, 8), register(0x08, 8));
        let edx = written(register(0x10, 4));
        assert!(unread_past(&[], Some(&[])));
        assert!(unread_past(std::slice::from_ref(&edx), Some(&[rcx])));
        assert!(!unread_past(std::slice::from_ref(&edx), Some(&[rdx])));
        // The byte just past the slot, and the byte just below it, are other registers' bytes.
        assert!(unread_past(
            &[written(register(0x10, 8))],
            Some(&[register(0x18, 1)])
        ));
        assert!(unread_past(
            &[written(register(0x10, 8))],
            Some(&[register(0x0f, 1)])
        ));
        assert!(!unread_past(
            &[written(register(0x10, 8))],
            Some(&[register(0x17, 1)])
        ));
        assert!(!unread_past(
            &[written(register(0x17, 1))],
            Some(&[register(0x10, 8)])
        ));
        assert!(!unread_past(std::slice::from_ref(&edx), None));
        let stacked = SourceCallArgumentFact {
            slot: CallBoundarySlot::Stack(8),
            value: SourceCallArgumentValue::PreservedEntry,
            lane_of: None,
        };
        assert!(!unread_past(&[stacked], Some(&[rcx])));
    }

    /// The guard's read reaches the count register through six lanes and zero-extensions, past
    /// any fixed depth, and the zero written over it is still the protector's scrub.
    #[test]
    fn the_scrub_is_found_at_the_end_of_a_long_lane_chain() {
        let (rax, mut block) = (Varnode::register(0, 8), R2ILBlock::new(0x1000, 4));
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x10, 8),
            space: SpaceId::Ram,
            addr: Varnode::constant(0x9000, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        let mut from = Varnode::unique(0x10, 8);
        for step in 1..=5_u64 {
            let (dst, op) = if step % 2 == 1 {
                let dst = Varnode::unique(0x10 + 0x10 * step, 4);
                let op = R2ILOp::Subpiece {
                    dst: dst.clone(),
                    src: from,
                    offset: 0,
                };
                (dst, op)
            } else {
                let dst = Varnode::unique(0x10 + 0x10 * step, 8);
                let op = R2ILOp::IntZExt {
                    dst: dst.clone(),
                    src: from,
                };
                (dst, op)
            };
            block.push(op);
            from = dst;
        }
        block.push(R2ILOp::IntZExt {
            dst: rax.clone(),
            src: from,
        });
        block.push(R2ILOp::IntXor {
            dst: rax.clone(),
            a: rax.clone(),
            b: rax,
        });
        block.push(R2ILOp::Call {
            target: Varnode::constant(0x2000, 8),
        });
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let context = SourceMachineContext::from_blocks(&[block.clone()], None);
        let mut function = SSAFunction::from_blocks_raw(&[block], None).expect("a function");
        let load = function
            .get_block(0x1000)
            .and_then(|block| {
                (block.sited()).find_map(|(id, op)| matches!(op, SSAOp::Load { .. }).then_some(id))
            })
            .expect("the guard's read");
        let mut inserted = crate::dense::IdSet::default();
        inserted.insert(load);
        function.record_compiler_inserted(inserted, BTreeMap::new(), None);
        let sealed = crate::function::Lifted::new(function)
            .validate()
            .expect("it validates")
            .seal(&context)
            .expect("it seals");
        let graph = sealed.graph();
        let scrub = (graph.insts.iter())
            .find(|inst| matches!(&inst.payload, InstPayload::Op(SSAOp::IntXor { .. })))
            .and_then(|inst| inst.output)
            .expect("the scrub");
        let at = CallPosition {
            function: sealed.function(),
            prep: Some(sealed.decompile_prep_facts()),
            graph,
            block_addr: 0x1000,
            op_index: 0,
            walks: None,
        };
        let count = CanonicalStorageId {
            space: r2source::CanonicalStorageSpace::Register,
            offset: 0,
            size: 8,
        };
        assert!(scrubs_the_guard(at, &context, scrub, count));
    }
}
