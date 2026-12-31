//! SSA (Static Single Assignment) form for r2il.
//!
//! This crate provides SSA transformation for r2il blocks, enabling
//! dataflow analysis and optimizations.
//!
//! ## Modules
//!
//! - [`block`]: Single-block SSA conversion
//! - [`cfg`](mod@cfg): Control flow graph representation
//! - [`defuse`]: Def-use chain analysis
//! - [`domtree`]: Dominator tree computation
//! - [`function`]: Function-level SSA with phi nodes
//! - [`op`]: SSA operation types
//! - [`phi`]: Phi-node placement algorithm
//! - [`rename`]: SSA renaming algorithm
//! - [`var`]: SSA variable representation

// A fact about a function's values, instructions or blocks is an index over
// their dense ids (doc/adr-one-ir.md, ROADMAP D11). The exceptions say why
// at the item that keeps one.
#![cfg_attr(dylint_lib = "r2sleigh_lints", deny(entity_keyed_map))]
#![cfg_attr(dylint_lib = "r2sleigh_lints", deny(scan_in_loop))]

pub(crate) mod abi;
pub(crate) mod address;
pub(crate) mod aggregate_access;
mod arch;
pub mod arena;
pub mod arity;
pub(crate) mod assumption;
pub mod block;
pub mod body_boundary;
pub(crate) mod bytes;
pub mod call_reads;
mod call_writes;
pub mod cfg;
pub(crate) mod constant;
pub(crate) mod control;
pub(crate) mod deadphi;
pub(crate) mod defuse;
pub(crate) mod demand;
pub mod dense;
pub(crate) mod division;
pub mod domtree;
pub(crate) mod edge_fold;
pub mod fact_mutants;
pub mod fixpoint;
pub(crate) mod frame_address;
pub mod function;
pub mod graph;
pub mod indirect;
pub(crate) mod integrity;
pub mod interproc;
pub mod lanes;
pub mod liveness;
pub mod local_classes;
pub mod member_call;
pub mod memory_places;
pub use member_call::{MemberCall, MemberCallRefusal, MemberCalls};
pub(crate) mod liveout;
pub(crate) mod machine;
pub mod site_boundary;
pub use arch::Arch;
pub(crate) mod machine_context;
pub use machine_context::{CallReadsMeter, call_reads_built};
pub(crate) mod mirror;
pub mod name;
mod naming;
pub use naming::frame_object_name;
mod frame_layout;
pub mod natural_loops;
pub(crate) mod obligation;
pub(crate) mod op;
pub(crate) mod optimize;
pub mod origin;
pub(crate) mod phi;
pub mod place;
pub mod reaching_constant;
pub(crate) mod reaching_rules;
pub(crate) mod read_only;
pub mod recover_interface;
mod reload;
pub(crate) mod rename;
#[cfg(debug_assertions)]
mod rename_check;
pub(crate) mod save_area;
pub(crate) mod saved_register;
pub(crate) mod security_cookie;
pub(crate) mod semantic;
mod slice;
pub(crate) mod slot_promotion;
mod slot_set;
pub mod span;
pub(crate) mod stack_bound;
pub(crate) mod stack_protector;
mod strided;
pub(crate) mod tail_count;
pub(crate) mod tail_cursors;
pub(crate) mod tail_offsets;
#[cfg(test)]
pub(crate) mod testing;
mod value_flow;
pub mod value_table;
mod values;
pub(crate) mod var;
pub mod view;

pub use abi::Formals;
pub use address::{
    AddressProvenanceFacts, AffineAddressTerm, FrameAddressExpression, ParameterAddressExpression,
    PointeeAddressExpression, PointeeStep,
};
pub use aggregate_access::{
    AGGREGATE_ACCESS_PROJECTION_SCHEMA_VERSION, AggregateAccessBinding, AggregateAccessProjection,
    AggregateAccessProjectionFacts, AggregateElementIndexProjection, AggregateRoot, GraphOf,
    PathStep,
};
pub use arena::{OpArena, OpId, OpOrigin, OpSlot, Pass};
pub use assumption::{
    AnalysisAssumption, AnalysisAssumptionConflict, AssumptionProvenance, AssumptionScope,
    AssumptionSet, AssumptionSubject, AssumptionUsageReport, AssumptionValue,
};
pub use block::{BlockMut, SSABlock, branch_condition, branch_condition_in};
pub use cfg::account::{CallContinuation, ControlAccount, ControlFacts, OpenEdge, OpenEdges};
pub use cfg::{BasicBlock, BlockTerminator, CFG, CFGEdge, DeclaredSuccessors};
pub use control::{
    SsaCancellationToken, SsaExecutionControl, SsaExecutionStopReason, SsaPrepareError,
    SsaWorkControl, SsaWorkMeter,
};
pub use defuse::{DefUseInfo, def_use};
pub use demand::DemandedBytes;
pub use frame_layout::{FrameLayout, PromotedSlot, SlotFate};
pub use function::{
    AssumedExits, CalleeEvidence, CalleeImports, CalleeLaneReads, CalleePreservedCarriers,
    CalleeWidths, DecompileInputs, DecompilePrepFacts, DefRef, DefSite, ExitSite,
    GenuineNativeInstructionSpan, Lifted, NamedBlockMut, PhiNode, Prepared, RegisterFamilyInfo,
    RegisterFamilySlot, RewrittenFunction, SSABlock as FunctionSSABlock, SSAFunction, Sealed,
    SealedBoundary, SiteConventions, SourceRef, SourceSite, SsaArtifact, SsaArtifactAuthority,
    SsaArtifactProvenanceKind, StackAddressBase, StackAddressRoot, TrustedConstruction,
    TrustedSeal, TrustedSsaArtifact, UnknownReturnSite, def_use_graph,
};
pub use graph::{
    BlockId, GraphBlock, GraphInst, GraphValue, InstId, InstPayload, SsaGraph, UseSite, ValueId,
};
pub use integrity::{
    BoundarySite, IntegrityRule, ScalarWidthRule, SsaIntegrityError, SsaValueSite,
    validate_ssa_function,
};
pub use interproc::{
    AccessWidths, ArgumentReach, ArgumentWidths, CallArgObservation, FunctionSemanticLinkage,
    FunctionSemanticSummary, InterprocFunctionId, InterprocFunctionInput,
    InterprocSummaryDiagnostics, InterprocSummarySet, PreparedCalleeSummary,
    PreparedInterprocFunctionInput, PreparedInterprocSummaryError, PreparedInterprocSummarySet,
    SummaryAllocationEffect, SummaryArgEffect, SummaryArgumentReach, SummaryAtomicEffect,
    SummaryAtomicOp, SummaryAtomicOrdering, SummaryLifetimeEffect, SummaryLifetimeOp,
    SummaryMemoryEffect, SummaryMemoryEffectKind, SummaryMemoryLocation, SummaryMemoryRange,
    SummaryMemoryRegion, SummaryReturnRelation, SummarySyncEffect, SummarySyncOp,
    SummaryTransferEffect, SummaryTransferLength, names_formal, observe_call_arguments,
    own_unstated_access_formals, solve_interproc_summary_set, solve_prepared_interproc_summary_set,
    solve_prepared_interproc_summary_set_from_callee_summaries,
};
pub use interproc::{CalleeSummary, EffectRefusal, SummaryGap};
pub use machine::{
    MachineAddressProvenance, MachineAddressSpace, MachineArithmeticFlagOp, MachineArithmeticMode,
    MachineArithmeticOp, MachineBitVector, MachineBitwiseOp, MachineBooleanOp, MachineBuildError,
    MachineCastKind, MachineComparisonOp, MachineDirectValueGeometry, MachineEntity, MachineExpr,
    MachineExprArena, MachineExprId, MachineExprKind, MachineFloatOp, MachineFloatUnaryOp,
    MachineFunction, MachineOvershiftBehavior, MachineProjection, MachineProjectionFailure,
    MachineRegisterValueGeometry, MachineShiftKind, MachineSignedness, MachineStackBase,
    MachineType, MachineUseConversion, MachineUseDisposition, MachineUseRefusal, MachineUseSlice,
    MachineValueBinding, MachineValueGeometryDisposition, MachineValueGeometryRefusal,
    MachineValueUse, MachineWriteDisposition, MachineWriteProjection, MachineWriteRefusal,
    MachineZeroDivisorBehavior, carrier_width_is_supported, float_width_is_supported,
    machine_address_provenance,
};
pub use machine_context::{
    DataStructs, MACHINE_CONTEXT_SCHEMA_VERSION, MachineAbiModel, MachineMemoryEndianness,
    MachineMemoryModel, MachineMemorySpace, MachineRegisterGeometryState,
    SOURCE_CALL_SITE_INTERFACE_SCHEMA_VERSION, SOURCE_FUNCTION_INTERFACE_SCHEMA_VERSION,
    SOURCE_TYPE_GRAPH_SCHEMA_VERSION, SourceAbiParameterSpec, SourceAggregateLayout,
    SourceAggregateMember, SourceArity, SourceArityFloor, SourceCallArgumentSpec, SourceCallResult,
    SourceCallSiteIdentity, SourceCallSiteInterface, SourceCallSiteInterfaceError,
    SourceCarrierKind, SourceCarrierProjection, SourceCodeSignature, SourceFloorCause,
    SourceFormatParameterRule, SourceFunctionInterface, SourceFunctionInterfaceError,
    SourceFunctionReturn, SourceLogicalValue, SourceMachineContext, SourceMachineRoles,
    SourceMachineRolesError, SourceOpaqueTag, SourceParameterLocation, SourceResultCause,
    SourceResultSeed, SourceResultWidth, SourceSlot, SourceStackAllocationContract,
    SourceStackGrowth, SourceStackSlotRole, SourceStackSlotSpec, SourceTagKeyword, SourceType,
    SourceTypeAlias, SourceTypeClosure, SourceTypeGraph, SourceTypeGraphError,
    SourceTypeGraphParts, SourceTypeKind, SourceTypeLoss, SourceUnprovenCall, SourceUnprovenResult,
    SourceUnstatedCall, loaded_target_slot, terminal_indirect_loaded_slot,
};
pub use memory_places::{AccessPlace, MemoryPlaces, Place, PlaceBase, Unplaced};
pub use obligation::{
    CanonicalInstructionId, CanonicalInstructionSite, NamedObligation, ObligationInventoryFailure,
    ObligationInventoryFailureKind, SEMANTIC_OBLIGATION_SCHEMA_VERSION, SeedReason,
    SemanticInstructionDisposition, SemanticInstructionState, SemanticMemoryOrdering,
    SemanticObligation, SemanticObligationComponent, SemanticObligationId,
    SemanticObligationInventory, SemanticObligationKind, SemanticSourceSite, SpelledInstruction,
    SpelledObligation, ValueReaders,
};
pub use op::{
    AtomicOp, AtomicUpdateOp, BlockTransferOp, ControlEffect, Faults, InsertOp, OpSemantics,
    OpTransfer, RegisterEffect, RegisterReads, SSAOp, SelectOp,
};
pub(crate) use op::{
    CellAccess, Discipline, MemoryEffect, OrderEffect, RegisterWrites, UnplacedEffect,
};
pub use optimize::{DecompilePrepConfig, OptimizationConfig, OptimizationStats, SccpMode};
pub use r2sleigh_lift::{
    GENUINE_LIFT_PROVENANCE_SCHEMA_VERSION, GenuineLiftedFunction, GenuineLiftedFunctionAuthority,
    TrustedLiftedFunction,
};
pub use r2source::{
    AggregateName, CallRegisterEffect, ConventionId, ConventionModel, Conventions,
    OwnedFunctionSnapshot,
};
pub use semantic::{
    BlockAssumption, ByDirection, CallArgumentCertificate, CallArgumentLocation,
    CallBoundaryRefusal, CallBoundarySlot, CallBoundaryValueFact, CallFrameReach, CallMemoryEffect,
    CallReach, CallResultCertificate, CallResultValueRelation, CallSiteFact, CallSiteFacts,
    CallSiteId, CallSiteTransfer, CalleeStackAllocationCertificate, CallerSlotSupply,
    CallerStackSlotCertificate, CallsiteCertificate, CompareKind, CompareProvenance,
    ControlDomainFacts, DynamicFrame, EntryAffineForm, EntryRegisterSupply, ExtentAssumption,
    ForLoopCertificate, FormalHome, FrameReach, GlobalObjectKey, InductionFact, InductionStep,
    LoopCarrierEdgeValue, LoopCarrierFact, LoopCarrierMemberFact, LoopCarrierMemberRole,
    LoopCarrierUpdateFact, LoopCertificate, LoopId, LoopTrips, MachineReturnControlCertificate,
    MemberRunPlace, MemberRunSource, MemberRunStoreCertificate, MemberRunStoreMember,
    MemoryAccessCertificate, MemoryDefFact, MemoryLocation, MemoryObjectKey, MemoryPhiFact,
    MemorySSAFacts, MemoryUseFact, MemoryVersion, ObjectFact, ObjectId, ObjectKind, ObjectModel,
    ObjectSpaceId, ObjectTable, ParameterObjectKey, PassedSlot, PredicateFact, PredicateFacts,
    PredicateId, PreparedAssumptionBinding, PreparedAssumptionBindingKind,
    PreparedFunctionCertificates, PreparedFunctionFacts, ProofNodeId, RelativeMemoryAddress,
    ReturnCarrier, ReturnValueCertificate, SemanticId, SourceBoundaryFacts, SourceCallArgumentFact,
    SourceCallArgumentValue, SourceCallBoundaryFact, SourceFormalParameterFact,
    SourceReturnAddressFact, SourceReturnBoundaryFact, SourceReturnStackPointerFact,
    StackArrayElementCertificate, StackArrayElementIndex, StackArrayLayoutCertificate,
    StackArrayLayoutDisposition, StackArrayLayoutRefusal, StackFrameRoundTripCertificate,
    StackGeometryCertificate, StackObjectKey, StackSlotCertificate, StructuredAccessId,
    StructuredDataflowFacts, StructuredLoopFact, StructuredLoopKind, StructuredMemoryAccessFact,
    StructuredRecursiveCallFact, SupervisorCall, SwitchCertificate, SwitchGuardCertificate,
    SwitchPredicateFact, TripCount, TripGuard, TripRefusal, TripTest, UnstatedImport, ValueOwner,
    VariadicCallsiteArgumentCountEvidence, VariadicCallsiteArgumentCountRefusal, returned_bytes,
};
pub use semantic::{
    BoundaryRefusal, CallBoundaries, CallBoundary, LocationVersion, MemoryVersionFacts, OpenSpan,
    VersionRefusal, VersionedLocation,
};
pub use slice::{Slice, SliceError, SliceSeed, backward_slice, resolve_slice_seed};
pub use slot_promotion::promoted_slot_offset;
pub use slot_set::SlotSet;
pub use strided::StridedInterval;
pub use value_flow::{
    EntryReads, EscapeRefusal, Origin, OriginKind, OriginSet, ReadGap, ReadRefusal, ValueFlowFacts,
    ValueLane, ValueRefusal,
};
pub use value_table::{ValueTable, VarId};
pub use values::{
    InstructionBound, RangeRefusal, ValueRanges, instruction_bound, solve_value_ranges,
};
pub use var::{CanonicalStorageId, CanonicalStorageSpace, SSAVar};
pub use view::{Representative, ValueView, ValueViews, ViewExtension, ViewRelation};
