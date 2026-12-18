//! D2 to D1: what the values stage spells for every block, once, in the CFG's reverse postorder and
//! before any block is placed (ROADMAP D58), so no write order can reach a verdict.

use r2ssa::cfg::BlockTerminator;
use rustc_hash::FxHashMap;

use super::RenderInput;
use super::values::Values;
use crate::ast::{CExpr, CStmt, CType, GapKind, GapMarker};
use crate::control::{DecompileExecutionStop, DecompileWorkControl};
use crate::ledger::AssumedSite;
use crate::prelude::ResidualCause;

/// Every placed block's text, taken once by the control that writes it.
pub(super) struct Spelled {
    blocks: FxHashMap<u64, BlockText>,
}

/// One statement: the instruction it stands at, its text, and the frame extents its accesses assume.
pub(super) type Said = (u64, CStmt, AssumedSite);

/// What one block says: its statements, how it ends, and the text on each edge it leaves by.
pub(super) struct BlockText {
    pub(super) statements: Vec<Said>,
    pub(super) edges: Edges,
    pub(super) end: End,
}

/// The text on each distinct successor's edge, by target address, each taken once.
pub(super) struct Edges(Vec<(u64, Option<EdgeText>)>);

/// The text an edge carries before the target is written.
pub(super) enum EdgeText {
    /// The parallel copy of the target's merges.
    Copies(Vec<(CStmt, AssumedSite)>),
    /// An edge out of the function: a tail call, or the gap that stands for it.
    Leaves(Vec<(CStmt, AssumedSite)>),
}

/// How a block ends, with the operand or statement D2 spelled for it.
pub(super) enum End {
    /// Plain flow to the one successor, or none.
    Flow,
    Test((CExpr, AssumedSite)),
    Selector((CExpr, AssumedSite)),
    Return {
        stmt: CStmt,
        at: u64,
        assumed: AssumedSite,
    },
    /// A call declared never to return: C ends control there.
    NoReturn,
    /// A transfer the text cannot make: a gap, which traps.
    Trap(CStmt),
    /// A tail transfer through a loaded slot: its call and return, or the gap standing for them.
    Leaves(Vec<(CStmt, AssumedSite)>),
}

impl Spelled {
    /// The block's text, once.
    pub(super) fn take(&mut self, addr: u64) -> Option<BlockText> {
        self.blocks.remove(&addr)
    }

    /// Whether every block's text was taken.
    pub(super) fn is_empty(&self) -> bool {
        self.blocks.is_empty()
    }
}

impl Edges {
    /// The text on the edge `from -> to`, once; a missing edge is a gap, never a panic.
    pub(super) fn take(&mut self, from: u64, to: u64) -> EdgeText {
        let taken = (self.0.binary_search_by_key(&to, |(target, _)| *target))
            .ok()
            .and_then(|at| self.0[at].1.take());
        debug_assert!(
            taken.is_some(),
            "the edge {from:#x} -> {to:#x} was spelled once"
        );
        let gap = (values_not_rendered(from, 0), AssumedSite::default());
        taken.unwrap_or_else(|| EdgeText::Copies(vec![gap]))
    }
}

impl BlockText {
    /// A block nothing spelled, which is one gap.
    pub(super) fn gap(addr: u64) -> Self {
        Self {
            statements: vec![(addr, values_not_rendered(addr, 0), AssumedSite::default())],
            edges: Edges(Vec::new()),
            end: End::Flow,
        }
    }
}

/// Spell every block of `order` (the placed blocks in reverse postorder) in one pass, `O(B + E +
/// statements + phi inputs)`: a block follows its dominators and forward predecessors.
pub(super) fn spell(
    input: &RenderInput<'_>,
    tags: &super::tags::Tags,
    values: Option<&Values<'_>>,
    order: &[u64],
    work: &DecompileWorkControl<'_>,
) -> Result<Spelled, DecompileExecutionStop> {
    // The returns convert to the unstated word's integer; only the header spells the word (D265).
    let ty = super::terms::word_free(&super::result_type(input, tags)).clone();
    // A decided result is the declared one, spelled alike.
    let decided = (input.return_type())
        .and_then(r2types::ReturnTypeFact::decided)
        .map(|_| ty.clone());
    let spelling = Spelling {
        input,
        values,
        ty,
        decided,
        carried: super::unproven_carrier_bits(input),
    };
    let mut blocks = FxHashMap::with_capacity_and_hasher(order.len(), Default::default());
    for addr in order.iter().copied() {
        work.poll()?;
        blocks.insert(addr, spelling.block(addr));
    }
    Ok(Spelled { blocks })
}

struct Spelling<'s, 'i> {
    input: &'s RenderInput<'i>,
    values: Option<&'s Values<'i>>,
    /// The function's result type, and the one the analysis decided, if it did.
    ty: CType,
    decided: Option<CType>,
    /// An unproven result's carrier width: a spelled return hands its value through the identity.
    carried: Option<u32>,
}

impl<'i> Spelling<'_, 'i> {
    /// A block's statements, then each edge, then the operand it branches on: the order the Writer
    /// used. No verdict depends on it; a test reads no merge its own forward edges pay (ROADMAP D68).
    fn block(&self, addr: u64) -> BlockText {
        if let Some(values) = self.values {
            values.enter(addr);
        }
        let statements = self.statements(addr);
        let Some(terminator) = self
            .input
            .function()
            .cfg()
            .get_block(addr)
            .map(|block| block.terminator.clone())
        else {
            return BlockText {
                statements,
                edges: Edges(Vec::new()),
                end: End::Flow,
            };
        };
        let (edges, end) = self.ending(addr, &terminator);
        let mut edges = edges
            .into_iter()
            .map(|(to, text)| (to, Some(text)))
            .collect::<Vec<_>>();
        edges.sort_by_key(|(to, _)| *to);
        BlockText {
            statements,
            edges: Edges(edges),
            end,
        }
    }

    /// A block's operations as D2 spelled them, or as one gap where D2 rendered no values.
    fn statements(&self, addr: u64) -> Vec<Said> {
        if let Some(values) = self.values {
            return values.statements(addr);
        }
        let graph = self.input.graph();
        let ops = (graph.block_id_for_addr(addr)).map_or(0, |block| graph.op_insts(block).len());
        match ops {
            0 => Vec::new(),
            ops => vec![(addr, values_not_rendered(addr, ops), AssumedSite::default())],
        }
    }

    /// The edges of `addr` in the order they are spelled, and how the block ends.
    fn ending(&self, addr: u64, terminator: &BlockTerminator) -> (Vec<(u64, EdgeText)>, End) {
        match terminator {
            BlockTerminator::Fallthrough { next: target }
            | BlockTerminator::Branch { target }
            | BlockTerminator::Call {
                fallthrough: Some(target),
                ..
            }
            | BlockTerminator::IndirectCall {
                fallthrough: Some(target),
            }
            | BlockTerminator::ConditionalExit { next: target } => {
                (vec![self.along(addr, *target)], End::Flow)
            }
            // Both arms to one block are one edge, which is how the CFG holds it.
            BlockTerminator::ConditionalBranch {
                true_target,
                false_target,
            } if true_target == false_target => (vec![self.along(addr, *true_target)], End::Flow),
            BlockTerminator::ConditionalBranch {
                true_target,
                false_target,
            } => {
                let edges = vec![
                    self.along(addr, *true_target),
                    self.along(addr, *false_target),
                ];
                let (test, assumed) = self.operand(addr, Values::condition, &CType::Bool);
                (edges, End::Test((test, assumed)))
            }
            BlockTerminator::Switch { cases, default } => {
                let (selector, assumed) =
                    self.operand(addr, Values::selector, &super::word(self.input));
                let targets = cases.iter().map(|(_, target)| *target);
                let edges = self.edges(addr, *default, targets);
                (edges, End::Selector((selector, assumed)))
            }
            BlockTerminator::IndirectBranch => {
                let targets = self.input.function().successors(addr);
                if targets.is_empty() {
                    return (Vec::new(), self.untargeted(addr));
                }
                self.residual_terminator(addr);
                let selector = self.residual(&super::word(self.input));
                let edges = self.edges(addr, None, targets.into_iter());
                (edges, End::Selector((selector, AssumedSite::default())))
            }
            BlockTerminator::Return => {
                let stmt = self.return_stmt(addr);
                let assumed = self.took();
                // The line accounts for the return instruction, wherever in the block it sits.
                let at = (self.values)
                    .and_then(|values| values.terminator_address(addr))
                    .unwrap_or(addr);
                (Vec::new(), End::Return { stmt, at, assumed })
            }
            BlockTerminator::Call {
                fallthrough: None, ..
            }
            | BlockTerminator::IndirectCall { fallthrough: None }
                if self
                    .values
                    .is_some_and(|values| values.ends_never_returning(addr)) =>
            {
                // The call written above is declared never to return, which C ends control at.
                (Vec::new(), End::NoReturn)
            }
            // Control never comes back: a void residual traps, so the text ends here as the machine does.
            BlockTerminator::Call {
                fallthrough: None, ..
            }
            | BlockTerminator::IndirectCall { fallthrough: None }
            | BlockTerminator::None => {
                let trap = self.trap(addr, GapKind::TransferNotFollowed);
                (Vec::new(), End::Trap(trap))
            }
        }
    }

    /// An indirect branch with no stated target: a tail whose target r2ssa states leaves by the path
    /// a direct tail takes (D705); any other goes where the facts do not say, so the text traps.
    fn untargeted(&self, addr: u64) -> End {
        if self.values.is_some_and(|values| values.tail_site(addr)) {
            return End::Leaves(self.leaves(addr));
        }
        End::Trap(self.trap(addr, GapKind::UnresolvedIndirectBranch))
    }

    /// The edges of a multiway block: the default first, then the other distinct targets in reverse
    /// postorder, which is the order the cases are written in.
    fn edges(
        &self,
        addr: u64,
        default: Option<u64>,
        targets: impl Iterator<Item = u64>,
    ) -> Vec<(u64, EdgeText)> {
        let mut others = targets
            .filter(|target| Some(*target) != default)
            .collect::<Vec<_>>();
        let graph = self.input.graph();
        others.sort_by_key(|target| (graph.block_id_for_addr(*target), *target));
        others.dedup();
        default
            .into_iter()
            .chain(others)
            .map(|target| self.along(addr, target))
            .collect()
    }

    /// One edge: its merge copies where it enters a block, a tail call or the gap that stands for it
    /// where it leaves the function.
    fn along(&self, from: u64, to: u64) -> (u64, EdgeText) {
        if self.input.function().cfg().get_block(to).is_some() {
            let copies = (self.values)
                .map(|values| values.copies(from, to))
                .unwrap_or_default();
            if let Some(values) = self.values {
                values.transferred(from);
            }
            return (to, EdgeText::Copies(copies));
        }
        (to, EdgeText::Leaves(self.leaves(from)))
    }

    /// A transfer out of the function at `from`: the tail call D2 writes from its certificate, or
    /// the gap that stands for one the text cannot make, which traps rather than return.
    fn leaves(&self, from: u64) -> Vec<(CStmt, AssumedSite)> {
        let tail = (self.values)
            .and_then(|values| values.tail_call(from, &self.ty, self.decided.as_ref()));
        if let Some(stmts) = tail {
            // The call's line, the first even as `return f(..)`, marks what the transfer assumes.
            let mut assumed = Some(self.took());
            let stmts = stmts.into_iter().map(|stmt| {
                let stmt = match stmt {
                    CStmt::Return(value) => CStmt::Return(self.carry(value)),
                    stmt => stmt,
                };
                (stmt, assumed.take().unwrap_or_default())
            });
            return stmts.collect();
        }
        let resolution = self.input.callee_resolution();
        let call = (self.values).and_then(|values| values.tail_gap(from, resolution));
        let trap = self.trap(from, GapKind::TailTransferNotRendered(call));
        vec![(trap, AssumedSite::default())]
    }

    /// The frame extents the text D2 kept since it was last asked assumes.
    fn took(&self) -> AssumedSite {
        self.values.map(Values::take_assumed).unwrap_or_default()
    }

    /// A return hands back what D2 spelled, else a residual of the result type, or nothing for `void`.
    fn return_stmt(&self, addr: u64) -> CStmt {
        let carried = self.carried.map(|_| &self.ty);
        let spelled = self.values.and_then(|values| {
            Some((
                values.returned(addr, self.decided.as_ref().or(carried))?,
                values,
            ))
        });
        if let Some((value, values)) = spelled {
            let stmt = CStmt::Return(self.carry(value));
            values.spelled_terminator(addr, &stmt);
            return stmt;
        }
        // The interface proves no result: what this return hands back is unproven, not a gap.
        let unproven = self
            .input
            .return_type()
            .is_some_and(r2types::ReturnTypeFact::is_unproven);
        if self.ty != CType::Void {
            self.residual_terminator(addr);
        }
        match &self.ty {
            CType::Void => CStmt::Return(None),
            ty if unproven => CStmt::Return(Some(
                crate::prelude::residual(ty, ResidualCause::UnprovenReturn)
                    .unwrap_or_else(|| self.residual(ty)),
            )),
            ty => CStmt::Return(Some(self.residual(ty))),
        }
    }

    /// An unproven result's returned value through the carrier identity, which claims no type; a
    /// value spelled as a residual traps already and is no carried value.
    fn carry(&self, value: Option<CExpr>) -> Option<CExpr> {
        let helper = self.carried.and_then(crate::prelude::carrier);
        match (value, helper) {
            (Some(value), Some(helper)) if !crate::prelude::holds_residual(&value) => {
                Some(helper.call(vec![value]))
            }
            (value, _) => value,
        }
    }

    /// The terminator's operand as D2 spelled it, else a residual of `ty`.
    fn operand(
        &self,
        addr: u64,
        read: fn(&Values<'i>, u64) -> Option<CExpr>,
        ty: &CType,
    ) -> (CExpr, AssumedSite) {
        match self
            .values
            .and_then(|values| Some((read(values, addr)?, values)))
        {
            Some((expr, values)) => {
                values.spelled_terminator(addr, &CStmt::Expr(expr.clone()));
                (expr, values.take_assumed())
            }
            None => {
                self.residual_terminator(addr);
                (self.residual(ty), AssumedSite::default())
            }
        }
    }

    /// The terminator of the block at `addr` is a residual the text spells, which the ledger reads.
    fn residual_terminator(&self, addr: u64) {
        if let Some(values) = self.values {
            values.residual_terminator(addr);
        }
    }

    /// A transfer the text cannot make, as a gap whose marker names it: running it traps.
    fn trap(&self, addr: u64, kind: GapKind) -> CStmt {
        self.residual_terminator(addr);
        CStmt::Gap(GapMarker {
            kind,
            origin: "render::control".to_owned(),
            block_addr: addr,
            op_idx: 0,
            ops: 0,
        })
    }

    /// A residual of `ty`, or of the machine word where C has no residual of `ty`.
    fn residual(&self, ty: &CType) -> CExpr {
        crate::prelude::residual(ty, ResidualCause::Gap)
            .or_else(|| crate::prelude::residual(&super::word(self.input), ResidualCause::Gap))
            .expect("a machine word has a residual")
    }
}

/// A block's operations, or an edge's copies, that D2 spelled no values for: one gap.
pub(super) fn values_not_rendered(addr: u64, ops: usize) -> CStmt {
    CStmt::Gap(GapMarker {
        kind: GapKind::ValuesNotRendered,
        origin: "render::control".to_owned(),
        block_addr: addr,
        op_idx: 0,
        ops,
    })
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeMap;
    use std::sync::Arc;

    use r2il::{R2ILBlock, R2ILOp, Varnode};
    use r2ssa::{CanonicalStorageId, CanonicalStorageSpace};

    const SLOT: u64 = 0x403ff0;

    fn register(offset: u64) -> CanonicalStorageId {
        CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size: 8,
        }
    }

    /// `void f(void)`: `jmp [SLOT]`, certified a tail call, the slot a sealed import's where
    /// `sealed`; its C as r2dec renders it.
    fn tail_through_a_slot(sealed: bool) -> String {
        slot_tail(sealed, false).into_text()
    }

    /// [`tail_through_a_slot`]'s rendering, after `sub rsp, 8` where `pushed`.
    fn slot_tail(sealed: bool, pushed: bool) -> crate::codegen::RenderedFunction {
        let mut arch = r2il::ArchSpec::new("x86-64");
        arch.addr_size = 8;
        for (name, offset) in [("rax", 0x00), ("rsp", 0x28), ("rip", 0x30)] {
            arch.add_register(r2il::RegisterDef::new(name, offset, 8));
        }
        let mut block = R2ILBlock::new(0x401000, 10);
        let rsp = Varnode::register(0x28, 8);
        if pushed {
            let (a, b) = (rsp.clone(), Varnode::constant(8, 8));
            block.push_from(R2ILOp::IntSub { dst: rsp, a, b }, 0x401000);
        }
        let jump = 0x401000 + if pushed { 4 } else { 0 };
        block.push_from(
            R2ILOp::BranchInd {
                target: Varnode::ram(SLOT, 8),
            },
            jump,
        );
        let target = CanonicalStorageId::from_varnode(&Varnode::ram(SLOT, 8));
        let identity = r2ssa::SourceCallSiteIdentity::new(jump, target);
        let revision = b"slot-tail".to_vec();
        let interface = r2ssa::SourceFunctionInterface::new_exact(
            revision.clone(),
            r2source::ConventionId::SysVAmd64,
            [],
            r2ssa::SourceFunctionReturn::Void,
            [],
        )
        .and_then(|interface| interface.with_return_address_storage(register(0x30)))
        .and_then(|interface| interface.with_stack_pointer_storage(register(0x28)))
        .expect("an exact void interface");
        let call = r2ssa::SourceCallSiteInterface::new(
            revision,
            identity,
            true,
            r2source::ConventionId::SysVAmd64,
            [],
            false,
            r2ssa::SourceCallResult::Void,
        )
        .expect("an exact call-site interface");
        let conventions = r2source::convention::testing::model(r2ssa::ConventionId::SysVAmd64)
            .killed([register(0x00)])
            .preserved([register(0x28), register(0x30)])
            .conventions();
        let inputs = r2ssa::DecompileInputs {
            arch: Some(&r2ssa::Arch::new(arch)),
            function_interface: Some(interface),
            conventions: Some(conventions),
            call_site_interfaces: vec![call],
            tail_call_identities: vec![identity],
            ..Default::default()
        };
        let sealed = BTreeMap::from_iter(sealed.then_some((identity, SLOT)));
        let prepared =
            r2ssa::SsaArtifact::for_decompile_with_sealed_slots(&[block], inputs, sealed)
                .expect("prepared")
                .with_name("f");
        let request = r2types::TypeAnalysisRequest::new(
            Arc::new(prepared),
            r2types::ParsedExternalContext::default(),
        )
        .expect("a coherent request");
        let facts = r2types::build_source_owned_type_analysis(request)
            .expect("facts")
            .finalize_for_decompile()
            .expect("sealed facts");
        let input = super::super::RenderInput::new(&facts, 64);
        let rendered = super::super::render(&input, &r2ssa::SsaExecutionControl::default())
            .unwrap_or_else(|stop| panic!("it renders: {stop:?}"));
        rendered.into_parts().0
    }

    /// A jump through a slot r2ssa states a sealed import's leaves by the tail path: its call and
    /// return, no trap. The same jump through a slot it states nothing of traps (D705).
    #[test]
    fn a_tail_through_a_sealed_slot_leaves_by_the_tail_path_and_any_other_traps() {
        let text = tail_through_a_slot(true);
        assert!(!text.contains("UnresolvedIndirectBranch"), "{text}");
        assert!(text.contains("return;"), "{text}");
        let text = tail_through_a_slot(false);
        assert!(text.contains("UnresolvedIndirectBranch"), "{text}");
        assert!(!text.contains("return;"), "{text}");
    }

    /// A sealed slot's jump with the stack pointer off its entry value is no tail call: its gap
    /// states the frame refusal r2ssa recorded, and no call is written (D796).
    #[test]
    fn a_tail_off_the_entry_frame_states_its_refusal() {
        let rendered = slot_tail(true, true);
        let text = rendered.text();
        let refusal = crate::ast::CallRefusal::TailOffEntryFrame;
        assert!(
            text.contains("the stack pointer is off its entry value"),
            "{text}"
        );
        assert!(!text.contains("return;"), "{text}");
        let reasons = (rendered.emission().residuals().iter())
            .filter_map(|site| match &site.gap {
                Some(crate::ast::GapKind::TailTransferNotRendered(Some(call))) => Some(call.reason),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(reasons, [refusal], "{text}");
        assert_eq!(refusal.tag(), "tail-off-entry-frame");
    }
}
