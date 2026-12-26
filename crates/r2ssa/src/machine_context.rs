//! Immutable machine context captured with an SSA artifact.
//!
//! Legacy `SSAOp` memory-space strings are presentation data and cannot serve
//! as proof. This snapshot retains the typed r2il address space at each source
//! operation site together with the architecture memory model used to lift it.

use std::collections::{BTreeMap, BTreeSet};

use r2il::{
    ArchSpec, Endianness, R2ILBlock, R2ILOp, RegisterProjection, RegisterStorage, SpaceId,
    effective_arch_address_size,
};
use serde::Serialize;

use crate::arch::Arch;
use crate::origin::BlockOrigins;
pub use r2source::{
    CanonicalStorageId, CanonicalStorageSpace, SOURCE_CALL_SITE_INTERFACE_SCHEMA_VERSION,
    SOURCE_FUNCTION_INTERFACE_SCHEMA_VERSION, SOURCE_TYPE_GRAPH_SCHEMA_VERSION,
    SourceAbiParameterSpec, SourceAggregateLayout, SourceAggregateMember, SourceArity,
    SourceArityFloor, SourceCallArgumentSpec, SourceCallPreservedCarriers, SourceCallResult,
    SourceCallSiteIdentity, SourceCallSiteInterface, SourceCallSiteInterfaceError,
    SourceCarrierKind, SourceCarrierProjection, SourceCodeSignature, SourceFloorCause,
    SourceFormatParameterRule, SourceFunctionInterface, SourceFunctionInterfaceError,
    SourceFunctionReturn, SourceLogicalValue, SourceMachineRoles, SourceMachineRolesError,
    SourceOpaqueTag, SourceParameterLocation, SourceResultCause, SourceResultSeed,
    SourceResultWidth, SourceSlot, SourceStackAllocationContract, SourceStackGrowth,
    SourceStackSlotRole, SourceStackSlotSpec, SourceTagKeyword, SourceType, SourceTypeAlias,
    SourceTypeClosure, SourceTypeGraph, SourceTypeGraphError, SourceTypeGraphParts, SourceTypeKind,
    SourceUnprovenCall, SourceUnprovenResult, SourceUnstatedCall, StackAddressBase,
};

pub const MACHINE_CONTEXT_SCHEMA_VERSION: u32 = 28;

/// Typed calling-convention carrier snapshot injected with the function.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MachineAbiModel {
    schema_version: u32,
    available: bool,
    /// Whether the return carrier is a real register no other role aliases.
    return_boundary_coherent: bool,
    /// Whether every declared parameter register is real and unaliased.
    argument_placement_coherent: bool,
    /// Whether the frame slots are attributed and their bases resolved.
    frame_geometry_coherent: bool,
    /// Whether the return-address, stack- and frame-pointer carriers hold.
    machine_carriers_coherent: bool,
    frame_pointer_storage: Option<CanonicalStorageId>,
}

impl MachineAbiModel {
    fn unavailable() -> Self {
        Self {
            schema_version: MACHINE_CONTEXT_SCHEMA_VERSION,
            available: false,
            return_boundary_coherent: false,
            argument_placement_coherent: false,
            frame_geometry_coherent: false,
            machine_carriers_coherent: false,
            frame_pointer_storage: None,
        }
    }

    fn from_interface(
        interface: Option<&SourceFunctionInterface>,
        frame_pointer_storage: Option<CanonicalStorageId>,
    ) -> Self {
        if interface.is_none() {
            return Self::unavailable();
        }
        Self {
            schema_version: MACHINE_CONTEXT_SCHEMA_VERSION,
            available: true,
            return_boundary_coherent: true,
            argument_placement_coherent: true,
            frame_geometry_coherent: true,
            machine_carriers_coherent: true,
            frame_pointer_storage,
        }
    }

    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub const fn is_available(&self) -> bool {
        self.available
    }

    /// Whether the values a `Return` carries can be read off this model.
    ///
    /// Asks only about the return register: that the architecture has it and
    /// that no machine carrier aliases it. Frame attribution is a different
    /// question and cannot invalidate this one.
    pub const fn return_boundary_is_coherent(&self) -> bool {
        self.return_boundary_coherent
    }

    /// Whether a declared parameter's register placement can be trusted.
    pub const fn argument_placement_is_coherent(&self) -> bool {
        self.argument_placement_coherent
    }

    /// Whether every frame slot is attributed and its base register resolved.
    pub const fn frame_geometry_is_coherent(&self) -> bool {
        self.frame_geometry_coherent
    }

    /// Whether the return-address, stack- and frame-pointer carriers hold.
    pub const fn machine_carriers_are_coherent(&self) -> bool {
        self.machine_carriers_coherent
    }

    pub const fn frame_pointer_storage(&self) -> Option<CanonicalStorageId> {
        self.frame_pointer_storage
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum MachineMemoryEndianness {
    Little,
    Big,
    Mixed,
    Custom,
    Unknown,
}

impl From<Endianness> for MachineMemoryEndianness {
    fn from(endianness: Endianness) -> Self {
        match endianness {
            Endianness::Little => Self::Little,
            Endianness::Big => Self::Big,
            Endianness::Mixed => Self::Mixed,
            Endianness::Custom => Self::Custom,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MachineMemorySpace {
    space: SpaceId,
    address_bits: u32,
    word_size_bytes: u32,
    endianness: MachineMemoryEndianness,
}

impl MachineMemorySpace {
    pub const fn space(&self) -> SpaceId {
        self.space
    }

    pub const fn address_bits(&self) -> u32 {
        self.address_bits
    }

    pub const fn word_size_bytes(&self) -> u32 {
        self.word_size_bytes
    }

    pub const fn endianness(&self) -> MachineMemoryEndianness {
        self.endianness
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct MachineMemoryModel {
    schema_version: u32,
    available: bool,
    coherent: bool,
    default_address_bits: u32,
    alignment_bytes: u32,
    default_endianness: MachineMemoryEndianness,
    spaces: Box<[MachineMemorySpace]>,
}

impl MachineMemoryModel {
    fn unavailable() -> Self {
        Self {
            schema_version: MACHINE_CONTEXT_SCHEMA_VERSION,
            available: false,
            coherent: false,
            default_address_bits: 0,
            alignment_bytes: 0,
            default_endianness: MachineMemoryEndianness::Unknown,
            spaces: Box::new([]),
        }
    }

    pub(crate) fn from_arch(arch: Option<&ArchSpec>) -> Self {
        let Some(arch) = arch else {
            return Self::unavailable();
        };
        let effective_address_size = effective_arch_address_size(arch);
        let default_address_bits = effective_address_size.checked_mul(8).unwrap_or(0);
        let mut coherent = default_address_bits > 0 && arch.alignment > 0;
        let default_endianness = MachineMemoryEndianness::from(arch.memory_endianness);
        let mut spaces = Vec::with_capacity(arch.spaces.len() + 1);

        for source in &arch.spaces {
            if spaces
                .iter()
                .any(|space: &MachineMemorySpace| space.space == source.id)
            {
                coherent = false;
                continue;
            }
            let address_size = if source.addr_size > 1 {
                source.addr_size
            } else {
                effective_address_size
            };
            let address_bits = address_size.checked_mul(8).unwrap_or(0);
            if address_bits == 0 || source.word_size == 0 {
                coherent = false;
            }
            spaces.push(MachineMemorySpace {
                space: source.id,
                address_bits,
                word_size_bytes: source.word_size,
                endianness: MachineMemoryEndianness::from(arch.space_endianness(source.id)),
            });
        }
        if !spaces.iter().any(|space| space.space == SpaceId::Ram) {
            spaces.push(MachineMemorySpace {
                space: SpaceId::Ram,
                address_bits: default_address_bits,
                word_size_bytes: 1,
                endianness: default_endianness,
            });
        }
        spaces.sort_by_key(|space| crate::semantic::memory_space_order(space.space));

        Self {
            schema_version: MACHINE_CONTEXT_SCHEMA_VERSION,
            available: true,
            coherent,
            default_address_bits,
            alignment_bytes: arch.alignment,
            default_endianness,
            spaces: spaces.into_boxed_slice(),
        }
    }

    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    pub const fn is_available(&self) -> bool {
        self.available
    }

    pub const fn is_coherent(&self) -> bool {
        self.coherent
    }

    pub const fn default_address_bits(&self) -> u32 {
        self.default_address_bits
    }

    pub const fn default_endianness(&self) -> MachineMemoryEndianness {
        self.default_endianness
    }

    /// The register file's byte order: the register space's entry (`ArchSpec::space_endianness`).
    pub fn register_endianness(&self) -> MachineMemoryEndianness {
        self.space(SpaceId::Register)
            .map_or(self.default_endianness, |space| space.endianness)
    }

    pub const fn spaces(&self) -> &[MachineMemorySpace] {
        &self.spaces
    }

    pub fn space(&self, space: SpaceId) -> Option<&MachineMemorySpace> {
        self.spaces
            .iter()
            .find(|candidate| candidate.space == space)
    }
}

fn is_exact_top_level_address_register(
    arch: &crate::Arch,
    storage: CanonicalStorageId,
    address_size: u32,
) -> bool {
    storage.space == CanonicalStorageSpace::Register
        && storage.size == address_size
        && arch.registers.iter().any(|register| {
            register.parent.is_none()
                && register.offset == storage.offset
                && register.size == storage.size
        })
        && !arch.registers.iter().any(|register| {
            register.size > storage.size
                && register.offset <= storage.offset
                && register
                    .offset
                    .checked_add(u64::from(register.size))
                    .zip(storage.offset.checked_add(u64::from(storage.size)))
                    .is_some_and(|(register_end, storage_end)| register_end >= storage_end)
        })
}

fn register_storages_are_disjoint(first: CanonicalStorageId, second: CanonicalStorageId) -> bool {
    if first.space != second.space {
        return true;
    }
    first
        .offset
        .checked_add(u64::from(first.size))
        .zip(second.offset.checked_add(u64::from(second.size)))
        .is_some_and(|(first_end, second_end)| {
            first_end <= second.offset || second_end <= first.offset
        })
}

fn frame_pointer_storage_matches_machine(
    interface: &SourceFunctionInterface,
    frame_pointer_storage: Option<CanonicalStorageId>,
    arch: Option<&Arch>,
) -> bool {
    let Some(frame_pointer) = frame_pointer_storage else {
        return true;
    };
    let Some(arch) = arch else {
        return false;
    };
    let Some(return_address) = interface.return_address_storage() else {
        return false;
    };
    let Some(stack_pointer) = interface.stack_pointer_storage() else {
        return false;
    };
    let address_size = effective_arch_address_size(arch);
    interface.frame_pointer_storage_is_valid(frame_pointer)
        && interface.return_address_storage_is_valid(return_address)
        && interface.stack_pointer_storage_is_valid(stack_pointer)
        && is_exact_top_level_address_register(arch, frame_pointer, address_size)
        && is_exact_top_level_address_register(arch, return_address, address_size)
        && is_exact_top_level_address_register(arch, stack_pointer, address_size)
        && register_storages_are_disjoint(frame_pointer, return_address)
        && register_storages_are_disjoint(frame_pointer, stack_pointer)
        && register_storages_are_disjoint(return_address, stack_pointer)
}

fn return_mechanism_matches_machine(
    interface: &SourceFunctionInterface,
    arch: Option<&Arch>,
    memory_model: &MachineMemoryModel,
) -> bool {
    let Some(mechanism) = interface.return_mechanism() else {
        return true;
    };
    let Some(arch) = arch else {
        return false;
    };
    let address_size = mechanism.address_size_bytes();
    let Some(address_bits) = address_size.checked_mul(8) else {
        return false;
    };
    if address_size <= 1
        || arch.addr_size != address_size
        || mechanism.stack_offset() != 0
        || mechanism.slot_size_bytes() != address_size
        || mechanism.stack_pointer_delta_bytes() != address_size
        || memory_model.default_address_bits() != address_bits
    {
        return false;
    }
    let Some(ram) = memory_model.space(SpaceId::Ram) else {
        return false;
    };
    if ram.word_size_bytes() != 1 || ram.address_bits() != address_bits {
        return false;
    }
    let mut explicit_ram_spaces = arch.spaces.iter().filter(|space| space.id == SpaceId::Ram);
    let Some(explicit_ram) = explicit_ram_spaces.next() else {
        return false;
    };
    if explicit_ram_spaces.next().is_some()
        || explicit_ram.word_size != 1
        || explicit_ram.addr_size != address_size
    {
        return false;
    }
    let Some(return_address) = interface.return_address_storage() else {
        return false;
    };
    let Some(stack_pointer) = interface.stack_pointer_storage() else {
        return false;
    };
    is_exact_top_level_address_register(arch, return_address, address_size)
        && is_exact_top_level_address_register(arch, stack_pointer, address_size)
}

/// Ingress disposition of the source-owned register geometry contract.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
pub enum MachineRegisterGeometryState {
    Unavailable,
    Available,
    Malformed,
}

/// The process's call-read work, in a `work-meter` build (D436, D432).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CallReadsMeter {
    /// `CallReads` built for the column.
    pub built: u64,
    /// Raw call sites stated by contexts made, and one unsited row each.
    pub rows: u64,
    /// Rows built for a reloaded format.
    pub reloaded: u64,
    /// What `reloaded` may reach: each walk round's reloads and each settle's formats.
    pub reload_bound: u64,
}

/// The process's [`CallReadsMeter`]; `None` outside a `work-meter` build.
pub fn call_reads_built() -> Option<CallReadsMeter> {
    #[cfg(feature = "work-meter")]
    return Some(meter::counts());
    #[cfg(not(feature = "work-meter"))]
    None
}

pub(crate) mod meter {
    #[cfg(feature = "work-meter")]
    use std::sync::atomic::{AtomicU64, Ordering};

    #[cfg(feature = "work-meter")]
    static BUILT: AtomicU64 = AtomicU64::new(0);
    #[cfg(feature = "work-meter")]
    static SITES: AtomicU64 = AtomicU64::new(0);
    #[cfg(feature = "work-meter")]
    static RELOADED: AtomicU64 = AtomicU64::new(0);
    #[cfg(feature = "work-meter")]
    static RELOAD_BOUND: AtomicU64 = AtomicU64::new(0);

    /// Each meter read after the one it bounds, so a concurrent build never reads past its bound.
    #[cfg(feature = "work-meter")]
    pub(super) fn counts() -> super::CallReadsMeter {
        let count = |meter: &AtomicU64| meter.load(Ordering::SeqCst);
        let (built, reloaded) = (count(&BUILT), count(&RELOADED));
        let (rows, reload_bound) = (count(&SITES), count(&RELOAD_BOUND));
        super::CallReadsMeter {
            built,
            rows,
            reloaded,
            reload_bound,
        }
    }

    /// `reloads` more rows a walk round or a settle may build for reloaded formats, counted first.
    #[inline]
    pub(crate) fn reloads_allowed(_reloads: usize) {
        #[cfg(feature = "work-meter")]
        RELOAD_BOUND.fetch_add(_reloads as u64, Ordering::SeqCst);
    }

    /// A row stated for a reloaded format: one per reload a walk round decides, one per settle.
    #[inline]
    pub(super) fn reloaded() {
        #[cfg(feature = "work-meter")]
        RELOADED.fetch_add(1, Ordering::SeqCst);
    }

    #[inline]
    pub(super) fn built() {
        #[cfg(feature = "work-meter")]
        BUILT.fetch_add(1, Ordering::SeqCst);
    }

    /// A context's rows: each raw call site and the unsited one.
    #[inline]
    pub(super) fn made(_sites: usize) {
        #[cfg(feature = "work-meter")]
        SITES.fetch_add(_sites as u64 + 1, Ordering::SeqCst);
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SourceMachineContext {
    schema_version: u32,
    /// The architecture the lift was made under, with its tables.
    arch: Option<Arch>,
    memory_model: MachineMemoryModel,
    function_interface: Option<SourceFunctionInterface>,
    machine_roles: SourceMachineRoles,
    /// The function's convention and its calls'; none only off the native path, where a call
    /// reads and clobbers every outermost register (RULING 2.1).
    conventions: Option<r2source::Conventions>,
    abi_model: MachineAbiModel,
    /// What a call in this body may leave changed: the set construction defines after every call.
    call_clobbered_carriers: Box<[CanonicalStorageId]>,
    /// What each direct callee's own body proves it leaves alone, by entry.
    callee_preserved: crate::function::CalleePreservedCarriers,
    /// The registers this body restores, which a call to it keeps (D758).
    own_restored: Option<BTreeSet<CanonicalStorageId>>,
    /// How many arguments each callee whose result is unproven reads at least.
    callee_statements: BTreeMap<u64, CalleeStatement>,
    /// Each walked direct body callee, whose kept set the program states (the one call model, OR5),
    /// and the interface it states here, if any: what `settle` reads (doc/adr-cold-closure.md, §1).
    walked_callees: BTreeMap<u64, Option<SourceFunctionInterface>>,
    /// The projections of what this body writes that the register file does not declare, sorted.
    observed_projections: Box<[RegisterProjection]>,
    /// Every call site the raw lifted input has, by the instruction it was
    /// lifted from.
    raw_call_sites: BTreeMap<u64, RawCallSite>,
    tail_call_sites: BTreeSet<SourceCallSiteIdentity>,
    /// Who each raw call site calls, where the source knew.
    callee_linkages: BTreeMap<SourceCallSiteIdentity, r2source::AdvisoryCalleeLinkage>,
    /// The sealed import slot each `CallSlot` or `TailSealedSlot` site goes through (W8, D751).
    slot_targets: BTreeMap<SourceCallSiteIdentity, u64>,
    /// The sites whose contract an earlier seal minted from a member's type (S32).
    member_call_sites: BTreeSet<SourceCallSiteIdentity>,
    /// The name the source gave each raw call site's callee.
    callee_names: BTreeMap<SourceCallSiteIdentity, String>,
    /// How far each callee is proven to touch through each pointer argument,
    /// by the callee's own entry address. What a callee reaches through one
    /// address is one object in this frame, and the object model is built
    /// before the interprocedural solve exists, so the fact arrives with the
    /// bodies the capture took rather than from that solve.
    callee_argument_reach: BTreeMap<u64, BTreeMap<usize, crate::interproc::ArgumentReach>>,
    callee_dereferenced: crate::CalleeWidths,
    /// What each stated callee may write of its caller's stack, by entry (D377).
    callee_writes: BTreeMap<u64, crate::call_reads::StackWrites>,
    /// The low bytes each walked callee may read of each result register, by entry (D372).
    callee_lane_reads: crate::function::CalleeLaneReads,
    /// The imports this body calls directly, each with its witness, by entry (D431).
    callee_imports: crate::function::CalleeImports,
    /// The convention each call runs under (D390); any other call runs under `calls`.
    sites: std::sync::Arc<crate::function::SiteModels>,
    /// The library models of the imports this body calls, by entry.
    callee_library: BTreeMap<u64, crate::interproc::FunctionSemanticSummary>,
    /// The callees a runtime model says re-enter their caller at its entry.
    reentering_callees: BTreeSet<u64>,
    /// The imports this body calls whose declaration states no interface, and why.
    unstated_imports: BTreeMap<u64, crate::UnstatedImport>,
    /// The register saves the container's call-frame information states.
    frame_saves: Vec<r2source::SourceFrameSave>,
    /// The premises the engine grants its derivations (`r2engine::premises`).
    accepted_premises: BTreeSet<r2source::Premise>,
    /// The function each captured code pointer table entry names, by the
    /// address of the entry. A slot a relocation fills holds no address the
    /// file states, so what it becomes is a fact about the program rather
    /// than bytes a reader could fetch.
    code_pointer_entries: BTreeMap<u64, u64>,
    /// The tables the capture fetched, by the indirect transfer that reads each: what a dispatch
    /// states is what its own table gave it, however another table covers the same slots.
    code_pointer_tables: BTreeMap<u64, r2source::SourceCodePointerTable>,
    call_site_interfaces: BTreeMap<SourceCallSiteIdentity, SourceCallSiteInterface>,
    /// Literal bytes captured by the same immutable source transaction as the
    /// callsite interfaces. Unlike display strings, these are semantic
    /// evidence, because a variadic format literal is count evidence.
    source_string_literals: BTreeMap<u64, String>,
    /// Bytes the program never writes, by the address a body loads from: what a load there reads.
    read_only: BTreeMap<u64, Box<[u8]>>,
    /// Where the loader places the image, as the capture states it.
    load_base: r2abi::statement::LoadBase,
    /// The address ranges the program's static data occupies, half-open and ascending.
    static_data: Box<[(u64, u64)]>,
    /// The literals the lifted instructions themselves add to a value, ascending: displacements.
    displacements: Box<[u64]>,
    /// What the read-only format each printf call's own block passes consumes, by the call's
    /// instruction (D409).
    format_tails: BTreeMap<u64, r2abi::format::PrintfConsumedArguments>,
    /// The literal addresses the program never writes, ascending: a format there is read-only.
    immutable_literals: Box<[u64]>,
    /// The image's data objects whose type is a laid-out struct, with that graph (D348).
    data_structs: Option<std::sync::Arc<DataStructs>>,
    /// What each raw call site reads, stated once the facts it reads are bound (D436).
    call_reads: CallReadsColumn,
}

/// One call's reads, and the index of its model's every-location row.
type CallReadsRow = (Option<crate::call_reads::CallReads>, Option<usize>);

/// Each raw call site's `CallReads` and the index of its model's every-location row (D436).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
struct CallReadsColumn {
    /// By instruction, ascending.
    sites: Box<[(u64, CallReadsRow)]>,
    /// What a call at no raw site reads, under the calls' model.
    unsited: CallReadsRow,
    /// Every location of each distinct model a site runs under.
    every: Box<[crate::call_reads::CallReads]>,
    /// The calls' model's row in `every`.
    calls: Option<usize>,
    bound: bool,
    /// The rows of the sites whose reloaded format the frame walk bound are restated (D432).
    settled: bool,
}

/// Data objects the image graph types as a struct of known size, by address.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DataStructs {
    pub graph: r2source::SourceTypeGraph,
    /// Start address to `(type id, size in bytes)`.
    by_address: BTreeMap<u64, (u32, u64)>,
}

impl DataStructs {
    /// The struct object holding `address`, as its start, type id and the offset into it. O(log n).
    pub fn containing(&self, address: u64) -> Option<(u64, u32, u64)> {
        let (&start, &(type_id, size)) = self.by_address.range(..=address).next_back()?;
        let offset = address - start;
        (offset < size).then_some((start, type_id, offset))
    }
}

/// Unique register-space ranges the lifted body actually reads or writes.
///
/// The architecture query owns projection policy. This pass only supplies the
/// exact observed ranges once so the immutable function context can retain a
/// sorted `O(log n)` lookup table for every later consumer.
fn observed_register_storages(blocks: &[R2ILBlock]) -> BTreeSet<RegisterStorage> {
    blocks
        .iter()
        .flat_map(|block| &block.ops)
        .flat_map(|op| op.inputs().chain(op.output()))
        .filter(|varnode| varnode.space == SpaceId::Register)
        .map(|varnode| RegisterStorage {
            offset: varnode.offset,
            size: varnode.size,
        })
        .collect()
}

/// What a call in this body may leave changed: what the model names clobbered and every register
/// the body touches that the call neither keeps nor finds reserved; under no model, every one.
fn clobbered_by_a_call(
    calls: Option<&r2source::ConventionModel>,
    arch: Option<&Arch>,
    observed: &BTreeSet<RegisterStorage>,
) -> Box<[CanonicalStorageId]> {
    let named = match arch {
        Some(arch) => arch.call_clobbered(calls),
        None => calls
            .and_then(r2source::ConventionModel::clobbered)
            .unwrap_or(&[]),
    };
    let touched = (observed.iter())
        .map(|storage| CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset: storage.offset,
            size: storage.size,
        })
        .filter(|storage| calls.is_none_or(|model| model.clobbers(*storage)));
    (named.iter().copied().chain(touched))
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

/// What a typed indirect call writes: its argument area.
static ARGUMENT_AREA: crate::call_reads::StackWrites = crate::call_reads::StackWrites::arguments();

impl SourceMachineContext {
    pub(crate) fn from_blocks(blocks: &[R2ILBlock], arch: Option<&Arch>) -> Self {
        Self::from_blocks_with_interfaces(
            blocks,
            arch,
            None,
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        )
    }

    pub(crate) fn from_blocks_with_interfaces(
        blocks: &[R2ILBlock],
        arch: Option<&Arch>,
        function_interface: Option<SourceFunctionInterface>,
        machine_roles: SourceMachineRoles,
        conventions: Option<r2source::Conventions>,
        call_site_interfaces: Vec<SourceCallSiteInterface>,
    ) -> Self {
        Self::from_blocks_with_interfaces_and_tail_calls(
            blocks,
            arch,
            function_interface,
            machine_roles,
            conventions,
            call_site_interfaces,
            Vec::new(),
        )
    }

    pub(crate) fn from_blocks_with_interfaces_and_tail_calls(
        blocks: &[R2ILBlock],
        arch: Option<&Arch>,
        function_interface: Option<SourceFunctionInterface>,
        machine_roles: SourceMachineRoles,
        conventions: Option<r2source::Conventions>,
        call_site_interfaces: Vec<SourceCallSiteInterface>,
        tail_call_identities: Vec<SourceCallSiteIdentity>,
    ) -> Self {
        let mut context = Self::from_blocks_with_interfaces_tail_calls_and_terminals(
            blocks,
            arch,
            function_interface,
            machine_roles,
            conventions,
            call_site_interfaces,
            tail_call_identities,
            &BTreeSet::new(),
        );
        context.bind_call_reads();
        context
    }

    /// Unbound until [`Self::bind_call_reads`] (D436). A transfer ending a `terminal_blocks` block
    /// (no successor, as the source states) is a tail call, whatever it transfers through.
    #[allow(
        clippy::too_many_arguments,
        reason = "standing structure debt from before D769, not counted by structure-report.sh"
    )]
    pub(crate) fn from_blocks_with_interfaces_tail_calls_and_terminals(
        blocks: &[R2ILBlock],
        arch: Option<&Arch>,
        function_interface: Option<SourceFunctionInterface>,
        machine_roles: SourceMachineRoles,
        conventions: Option<r2source::Conventions>,
        call_site_interfaces: Vec<SourceCallSiteInterface>,
        tail_call_identities: Vec<SourceCallSiteIdentity>,
        terminal_blocks: &BTreeSet<u64>,
    ) -> Self {
        // One walk over the body names every register it touches, for the projections and the clobbers alike.
        let observed = observed_register_storages(blocks);
        let calls = conventions.as_ref().map(|it| &*it.calls);
        let observed_projections = arch
            .filter(|machine| machine.geometry() == MachineRegisterGeometryState::Available)
            .map(|machine| {
                observed
                    .iter()
                    .filter(|storage| machine.declared_projection(**storage).is_none())
                    .filter_map(|storage| machine.project(*storage))
                    .collect::<Vec<_>>()
                    .into_boxed_slice()
            })
            .unwrap_or_default();
        let storage_exists = |storage: CanonicalStorageId| {
            arch.is_some_and(|machine| machine.names_register(storage))
        };
        let memory_model = arch.map_or_else(MachineMemoryModel::unavailable, |machine| {
            machine.memory_model().clone()
        });
        let frame_pointer_storage = function_interface
            .as_ref()
            .and_then(SourceFunctionInterface::exact_frame_pointer_storage);
        let mut abi_model =
            MachineAbiModel::from_interface(function_interface.as_ref(), frame_pointer_storage);
        if let Some(interface) = function_interface.as_ref() {
            let has_frame_pointer_slots = interface
                .stack_slots()
                .iter()
                .any(|slot| slot.base() == StackAddressBase::FramePointer);
            let machine_carrier_roles_exist = interface.return_address_storage().is_some()
                && interface.stack_pointer_storage().is_some();
            // Where the frame's slots are, not what they hold. A slot whose
            // role the analysis could not attribute still has a base register
            // and an offset, and one such slot used to switch off the stack
            // address analysis for every other slot in the frame.
            let frame_roles_exist = !has_frame_pointer_slots || frame_pointer_storage.is_some();
            // Every machine carrier, the frame pointer included: a frame
            // pointer that aliases a parameter makes that parameter's
            // placement wrong, not just the frame's geometry.
            let carrier_storages_are_disjoint = interface
                .return_address_storage()
                .is_none_or(|storage| interface.return_address_storage_is_valid(storage))
                && interface
                    .stack_pointer_storage()
                    .is_none_or(|storage| interface.stack_pointer_storage_is_valid(storage))
                && frame_pointer_storage
                    .is_none_or(|storage| interface.frame_pointer_storage_is_valid(storage));
            // Asked per role rather than over the whole chain: a slot base the
            // architecture does not have says nothing about the return register.
            let parameter_storages_exist = interface
                .parameters()
                .iter()
                .filter_map(SourceAbiParameterSpec::register_storage)
                .all(storage_exists);
            let return_storage_exists = interface.return_kind().storages().all(storage_exists);
            let slot_base_storages_exist = interface
                .stack_slots()
                .iter()
                .map(SourceStackSlotSpec::base_storage)
                .all(storage_exists);
            let machine_carrier_storages_exist = interface
                .return_address_storage()
                .into_iter()
                .chain(interface.stack_pointer_storage())
                .chain(frame_pointer_storage)
                .all(storage_exists);
            let is_exact_address_register = |storage: CanonicalStorageId| {
                arch.is_some_and(|arch| {
                    is_exact_top_level_address_register(
                        arch,
                        storage,
                        effective_arch_address_size(arch),
                    )
                })
            };
            let machine_carriers_are_exact_address_registers = interface
                .return_address_storage()
                .is_none_or(is_exact_address_register)
                && interface
                    .stack_pointer_storage()
                    .is_none_or(is_exact_address_register)
                && frame_pointer_storage.is_none_or(is_exact_address_register);
            let frame_pointer_matches =
                frame_pointer_storage_matches_machine(interface, frame_pointer_storage, arch);
            let return_mechanism_matches =
                return_mechanism_matches_machine(interface, arch, &memory_model);
            // Four questions, each conjoining only the terms that bear on it.
            // Whole-model coherence made a frame-attribution gap silence the
            // return boundary, which asks nothing about frames.
            let return_boundary_coherent = return_storage_exists && carrier_storages_are_disjoint;
            let argument_placement_coherent =
                parameter_storages_exist && carrier_storages_are_disjoint;
            let frame_geometry_coherent =
                frame_roles_exist && slot_base_storages_exist && frame_pointer_matches;
            let machine_carriers_coherent = machine_carrier_roles_exist
                && machine_carrier_storages_exist
                && carrier_storages_are_disjoint
                && machine_carriers_are_exact_address_registers
                && return_mechanism_matches;
            if !(return_boundary_coherent
                && argument_placement_coherent
                && frame_geometry_coherent
                && machine_carriers_coherent)
            {
                // Which question failed, and on which term. An interface that
                // carries the frame-pointer homes DWARF declared but no
                // frame-pointer storage fails frame geometry alone, which is a
                // different repair from a carrier that is not an address
                // register -- and neither touches the return boundary.
                r2il::refusal_evidence!(
                    "abi-model-incoherent",
                    "return_boundary={return_boundary_coherent} \
                     argument_placement={argument_placement_coherent} \
                     frame_geometry={frame_geometry_coherent} \
                     machine_carriers={machine_carriers_coherent} \
                     slot_roles_complete={} return_address={} stack_pointer={} \
                     frame_pointer_slots={has_frame_pointer_slots} \
                     frame_pointer_storage={} carriers_disjoint={carrier_storages_are_disjoint} \
                     parameter_storages={parameter_storages_exist} \
                     return_storage={return_storage_exists} \
                     slot_base_storages={slot_base_storages_exist} \
                     carrier_storages={machine_carrier_storages_exist} \
                     carriers_are_addresses={machine_carriers_are_exact_address_registers} \
                     frame_pointer_matches={frame_pointer_matches} \
                     return_mechanism_matches={return_mechanism_matches} \
                     stack_slots={} unclassified_slots={} parameters={}",
                    interface.stack_slot_roles_complete(),
                    interface.return_address_storage().is_some(),
                    interface.stack_pointer_storage().is_some(),
                    frame_pointer_storage.is_some(),
                    interface.stack_slots().len(),
                    interface
                        .stack_slots()
                        .iter()
                        .filter(|slot| {
                            slot.role() == r2source::SourceStackSlotRole::UnclassifiedResource
                        })
                        .count(),
                    interface.parameters().len()
                );
            }
            abi_model.return_boundary_coherent &= return_boundary_coherent;
            abi_model.argument_placement_coherent &= argument_placement_coherent;
            abi_model.frame_geometry_coherent &= frame_geometry_coherent;
            abi_model.machine_carriers_coherent &= machine_carriers_coherent;
        }
        let (raw_call_sites, tail_call_sites) =
            collect_raw_call_site_identities(blocks, &tail_call_identities, terminal_blocks);
        let expected_call_site_revision = function_interface
            .as_ref()
            .map(|interface| interface.revision_identity().to_vec().into_boxed_slice())
            .or_else(|| {
                call_site_interfaces
                    .first()
                    .map(|interface| interface.revision_identity().to_vec().into_boxed_slice())
            });
        let mut call_site_interfaces_by_identity = BTreeMap::new();
        let mut claimed_sites = BTreeSet::new();
        for interface in call_site_interfaces {
            let identity = interface.identity();
            let site = identity.instruction();
            let carriers_exist = interface
                .arguments()
                .iter()
                .filter_map(|argument| argument.register_storage())
                .chain(interface.result().storages())
                .all(storage_exists);
            // A call site the source described badly says nothing about the
            // other call sites in this function. Drop the one that does not
            // hold up and keep the rest, rather than withholding every
            // interface because one of them was wrong: interfaces are already
            // stored per identity, so there is nothing shared to protect.
            let schema_ok = interface.schema_version() == SOURCE_CALL_SITE_INTERFACE_SCHEMA_VERSION;
            let revision_ok =
                expected_call_site_revision.as_deref() == Some(interface.revision_identity());
            let site_known = raw_call_sites
                .get(&identity.instruction())
                .is_some_and(|site| site.identity == identity);
            let site_unclaimed = claimed_sites.insert(site);
            if !schema_ok || !revision_ok || !site_known || !site_unclaimed || !carriers_exist {
                r2il::refusal_evidence!(
                    "call-site-interface-dropped",
                    "site {:#x} target {:?}: schema={schema_ok} revision={revision_ok} known={site_known} unclaimed={site_unclaimed} carriers={carriers_exist} arguments={:?}",
                    identity.instruction(),
                    identity.target(),
                    interface
                        .arguments()
                        .iter()
                        .map(|argument| argument.location())
                        .collect::<Vec<_>>()
                );
                call_site_interfaces_by_identity.remove(&identity);
                continue;
            }
            if call_site_interfaces_by_identity
                .insert(identity, interface)
                .is_some()
            {
                // Two interfaces claiming one identity leave no way to tell
                // which describes the call, so neither is kept.
                call_site_interfaces_by_identity.remove(&identity);
            }
        }
        meter::made(raw_call_sites.len());
        Self {
            schema_version: MACHINE_CONTEXT_SCHEMA_VERSION,
            arch: arch.cloned(),
            memory_model,
            function_interface,
            machine_roles,
            call_clobbered_carriers: clobbered_by_a_call(calls, arch, &observed),
            conventions,
            abi_model,
            callee_preserved: BTreeMap::new(),
            own_restored: None,
            callee_statements: BTreeMap::new(),
            walked_callees: BTreeMap::new(),
            observed_projections,
            raw_call_sites,
            tail_call_sites,
            callee_linkages: BTreeMap::new(),
            slot_targets: BTreeMap::new(),
            member_call_sites: BTreeSet::new(),
            callee_names: BTreeMap::new(),
            callee_argument_reach: BTreeMap::new(),
            callee_dereferenced: crate::CalleeWidths::default(),
            callee_writes: BTreeMap::new(),
            callee_lane_reads: BTreeMap::new(),
            callee_imports: BTreeMap::new(),
            sites: std::sync::Arc::default(),
            callee_library: BTreeMap::new(),
            reentering_callees: BTreeSet::new(),
            unstated_imports: BTreeMap::new(),
            frame_saves: Vec::new(),
            accepted_premises: BTreeSet::new(),
            code_pointer_entries: BTreeMap::new(),
            code_pointer_tables: BTreeMap::new(),
            call_site_interfaces: call_site_interfaces_by_identity,
            source_string_literals: BTreeMap::new(),
            read_only: BTreeMap::new(),
            load_base: r2abi::statement::LoadBase::Unstated,
            static_data: Box::default(),
            displacements: displacements(blocks),
            format_tails: BTreeMap::new(),
            immutable_literals: Box::default(),
            data_structs: None,
            call_reads: CallReadsColumn::default(),
        }
    }

    pub const fn schema_version(&self) -> u32 {
        self.schema_version
    }

    /// The lifted machine's identity; empty when no architecture was given.
    pub fn architecture(&self) -> &str {
        self.arch
            .as_ref()
            .map_or("", |machine| machine.name.as_str())
    }

    /// The architecture the lift was made under, with its tables.
    pub const fn arch(&self) -> Option<&Arch> {
        self.arch.as_ref()
    }

    pub const fn memory_model(&self) -> &MachineMemoryModel {
        &self.memory_model
    }

    pub const fn abi_model(&self) -> &MachineAbiModel {
        &self.abi_model
    }

    pub const fn function_interface(&self) -> Option<&SourceFunctionInterface> {
        self.function_interface.as_ref()
    }

    /// Replace the function interface with the one the body has been read
    /// into. Identity is computed on demand, so it follows the replacement.
    pub(crate) fn seal_function_interface(&mut self, interface: SourceFunctionInterface) {
        self.function_interface = Some(interface);
    }

    /// Borrow the machine carriers the source resolved from its register
    /// profile. These are available whether or not an ABI was recovered.
    pub const fn machine_roles(&self) -> &SourceMachineRoles {
        &self.machine_roles
    }

    /// The integer result register of the function's convention; none without a model.
    pub fn result_slot(&self) -> Option<CanonicalStorageId> {
        self.convention()
            .and_then(r2source::ConventionModel::result)
    }

    /// The location this function returns a value in, and whether it returns
    /// one at all.
    ///
    /// The interface states both, so a function declared to return nothing
    /// answers `None` rather than the location a result would have gone in.
    /// The convention answers only where a caller *would* leave a value, which
    /// is not the same claim, so it is the fallback for a function whose
    /// interface was never recovered.
    pub fn return_value_carrier(&self) -> Option<CanonicalStorageId> {
        match self.function_interface.as_ref().map(|i| i.return_kind()) {
            Some(r2source::SourceFunctionReturn::Void) => None,
            Some(r2source::SourceFunctionReturn::Register { storage }) => Some(storage),
            // Two registers are no one carrier.
            Some(r2source::SourceFunctionReturn::Pair { .. }) => None,
            // An unproven result claims nothing, so the convention answers.
            Some(r2source::SourceFunctionReturn::Unproven) | None => self.result_slot(),
        }
    }

    /// The carrier holding the return address, preferring the ABI's own
    /// declaration and falling back to the machine's.
    ///
    /// Both name the same register when both exist, which the source enforces
    /// when it captures them; the fallback is what keeps this answerable for a
    /// function whose ABI was never recovered.
    pub fn return_address_carrier(&self) -> Option<CanonicalStorageId> {
        self.function_interface
            .as_ref()
            .and_then(|interface| interface.return_address_storage())
            .or_else(|| self.machine_roles.return_address_storage())
    }

    /// The carrier holding the stack pointer, resolved like
    /// [`Self::return_address_carrier`].
    pub fn stack_pointer_carrier(&self) -> Option<CanonicalStorageId> {
        self.function_interface
            .as_ref()
            .and_then(|interface| interface.stack_pointer_storage())
            .or_else(|| self.machine_roles.stack_pointer_storage())
    }

    /// Whether a call pushes its return address, moving the stack pointer;
    /// unstated, the cautious answer is yes.
    pub fn call_moves_stack_pointer(&self) -> bool {
        match self.return_mechanism() {
            Some(r2source::SourceReturnMechanism::Stacked { .. }) => true,
            None => self
                .machine_roles
                .call_pushes_return_address()
                .unwrap_or(true),
        }
    }

    pub const fn return_mechanism(&self) -> Option<r2source::SourceReturnMechanism> {
        match self.function_interface.as_ref() {
            Some(interface) => interface.return_mechanism(),
            None => None,
        }
    }

    pub fn register_storage(&self, name: &str) -> Option<CanonicalStorageId> {
        self.register_storages_by_name()
            .get(&name.trim().to_ascii_lowercase())
            .copied()
    }

    /// The variable holding what `storage` holds at entry, named as every version of it is.
    pub fn entry_variable(&self, storage: CanonicalStorageId) -> crate::SSAVar {
        let name = self.register_name(storage);
        let name = name.unwrap_or_else(|| format!("reg:{:x}", storage.offset));
        crate::SSAVar::initial(name, storage.size)
    }

    /// The name the architecture gives this storage, when it names it exactly.
    pub fn register_name(&self, storage: CanonicalStorageId) -> Option<String> {
        self.arch
            .as_ref()?
            .register_name(storage)
            .map(str::to_owned)
    }

    /// The registers a call in this body may leave changed; every one without a model.
    pub const fn call_clobbered_carriers(&self) -> &[CanonicalStorageId] {
        &self.call_clobbered_carriers
    }

    /// What the direct callee at `target` proves it leaves alone, where its
    /// body was read.
    pub(crate) fn callee_preserved(&self, target: u64) -> Option<&BTreeSet<CanonicalStorageId>> {
        self.callee_preserved.get(&target)
    }

    /// Whether this body restores `storage`, so a call to it keeps it: OR22's copy back is no read
    /// only into such a register (D758). None stated restores nothing.
    pub(crate) fn restores(&self, storage: CanonicalStorageId) -> bool {
        (self.own_restored.as_ref()).is_some_and(|kept| crate::semantic::covers(kept, storage))
    }

    pub(crate) fn set_own_restored(&mut self, restored: Option<BTreeSet<CanonicalStorageId>>) {
        self.own_restored = restored;
    }

    pub(crate) fn set_callee_preserved(
        &mut self,
        preserved: crate::function::CalleePreservedCarriers,
    ) {
        self.callee_preserved = preserved;
    }

    /// What the callee at `target` states, where its unproven result mints no call contract.
    pub(crate) fn callee_statement(&self, target: u64) -> Option<&CalleeStatement> {
        self.callee_statements.get(&target)
    }

    /// Whether the call target `target` is a walked body, whose statement decides what a call reads.
    pub(crate) fn walks(&self, target: u64) -> bool {
        self.walked_callees.contains_key(&target)
    }

    /// The interface the walked body at `target` states here; `None` where it states none.
    pub(crate) fn body_statement(&self, target: u64) -> Option<&SourceFunctionInterface> {
        self.walked_callees.get(&target)?.as_ref()
    }

    pub(crate) fn set_walked_callees(
        &mut self,
        walked: BTreeMap<u64, Option<SourceFunctionInterface>>,
    ) {
        self.walked_callees = walked;
    }

    pub(crate) fn set_callee_statements(&mut self, statements: &BTreeMap<u64, CalleeStatement>) {
        self.feeding_call_reads();
        self.callee_statements.clone_from(statements);
    }

    /// What a call does to `storage` under the calls' model; clobbered under none.
    pub fn call_effect_on(&self, storage: CanonicalStorageId) -> r2source::CallRegisterEffect {
        match self.calls() {
            Some(model) => model.effect_on(storage),
            None => r2source::CallRegisterEffect::Clobbered,
        }
    }

    pub fn call_preserves(&self, storage: CanonicalStorageId) -> bool {
        self.call_effect_on(storage) == r2source::CallRegisterEffect::Preserved
    }

    pub fn call_reserves(&self, storage: CanonicalStorageId) -> bool {
        self.call_effect_on(storage) == r2source::CallRegisterEffect::SystemReserved
    }

    pub fn call_clobbers(&self, storage: CanonicalStorageId) -> bool {
        self.call_effect_on(storage) == r2source::CallRegisterEffect::Clobbered
    }

    /// Whether a call leaves the frame carriers where they were, per the calls' model.
    pub fn call_preserved_carriers(&self) -> Option<SourceCallPreservedCarriers> {
        let effect = self.calls()?;
        let frame_pointer = self
            .function_interface
            .as_ref()
            .and_then(SourceFunctionInterface::frame_pointer_storage);
        Some(SourceCallPreservedCarriers::new(
            self.stack_pointer_carrier()
                .is_some_and(|storage| effect.preserves(storage)),
            frame_pointer.is_none_or(|storage| effect.preserves(storage)),
        ))
    }

    pub fn register_storages_by_name(&self) -> &BTreeMap<String, CanonicalStorageId> {
        static NONE: BTreeMap<String, CanonicalStorageId> = BTreeMap::new();
        self.arch
            .as_ref()
            .map_or(&NONE, |machine| machine.registers_by_name())
    }

    /// The registers the processor specification says hold a value on entry, with that value.
    pub fn tracked_entry_values(&self) -> &[(CanonicalStorageId, u64)] {
        self.arch
            .as_ref()
            .map_or(&[], |machine| machine.tracked_entry_values())
    }

    pub fn register_geometry_state(&self) -> MachineRegisterGeometryState {
        self.arch
            .as_ref()
            .map_or(MachineRegisterGeometryState::Unavailable, Arch::geometry)
    }

    /// Resolve one exact written storage without consulting register spellings.
    pub fn register_projection(
        &self,
        written_storage: CanonicalStorageId,
    ) -> Option<&RegisterProjection> {
        if written_storage.space != CanonicalStorageSpace::Register {
            return None;
        }
        let written = RegisterStorage {
            offset: written_storage.offset,
            size: written_storage.size,
        };
        let machine = self.arch.as_ref()?;
        machine.declared_projection(written).or_else(|| {
            self.observed_projections
                .binary_search_by_key(&written, |projection| projection.written)
                .ok()
                .map(|index| &self.observed_projections[index])
        })
    }

    /// Whether `lane` is the least significant bytes of `root` by the register
    /// geometry, so a slot naming the lane is a slot of the root's low bytes.
    pub(crate) fn is_low_lane_of(
        &self,
        lane: CanonicalStorageId,
        root: CanonicalStorageId,
    ) -> bool {
        let bound = |storage| match self.register_projection(storage)?.disposition {
            r2il::RegisterProjectionDisposition::Bound { carrier, slice } => Some((carrier, slice)),
            r2il::RegisterProjectionDisposition::Refused { .. } => None,
        };
        lane.size <= root.size
            && matches!(
                (bound(lane), bound(root)),
                (Some((a, lane)), Some((b, root))) if a == b && lane.lsb_bit_offset == root.lsb_bit_offset
            )
    }

    /// The least significant byte `storage` occupies of its register carrier, by the geometry.
    fn carrier_byte(&self, storage: CanonicalStorageId) -> Option<(RegisterStorage, u64)> {
        match self.register_projection(storage)?.disposition {
            r2il::RegisterProjectionDisposition::Bound { carrier, slice }
                if slice.lsb_bit_offset % 8 == 0 =>
            {
                Some((carrier, slice.lsb_bit_offset / 8))
            }
            _ => None,
        }
    }

    /// Every call site of the raw lifted input, by instruction.
    pub(crate) const fn raw_call_sites(&self) -> &BTreeMap<u64, RawCallSite> {
        &self.raw_call_sites
    }

    /// The call site lifted from `instruction`, if that instruction is one.
    pub fn raw_call_site_at(&self, instruction: u64) -> Option<SourceCallSiteIdentity> {
        self.raw_call_sites
            .get(&instruction)
            .map(|site| site.identity)
    }

    /// The RAM slot the indirect call lifted from `instruction` loads its target from (D521).
    pub fn raw_call_slot_at(&self, instruction: u64) -> Option<u64> {
        self.raw_call_sites.get(&instruction)?.slot
    }

    pub fn is_tail_call_site(&self, identity: SourceCallSiteIdentity) -> bool {
        self.tail_call_sites.contains(&identity)
    }

    pub(crate) fn set_callee_linkages(
        &mut self,
        callee_linkages: BTreeMap<SourceCallSiteIdentity, r2source::AdvisoryCalleeLinkage>,
    ) {
        self.callee_linkages = callee_linkages;
    }

    pub(crate) fn set_callee_names(
        &mut self,
        callee_names: BTreeMap<SourceCallSiteIdentity, String>,
    ) {
        self.callee_names = callee_names;
    }

    pub(crate) fn set_callee_library(
        &mut self,
        library: BTreeMap<u64, crate::interproc::FunctionSemanticSummary>,
    ) {
        self.callee_library = library;
    }

    pub(crate) fn set_reentering_callees(&mut self, reentering: BTreeSet<u64>) {
        self.reentering_callees = reentering;
    }

    /// Whether a call to `target` re-enters its caller at the caller's entry, by a runtime model.
    pub(crate) fn reenters_caller(&self, target: u64) -> bool {
        self.reentering_callees.contains(&target)
    }

    pub(crate) fn set_unstated_imports(&mut self, imports: BTreeMap<u64, crate::UnstatedImport>) {
        self.unstated_imports = imports;
    }

    /// Why the import at `target` states no interface, where it is one that states none.
    pub(crate) fn unstated_import(&self, target: u64) -> Option<crate::UnstatedImport> {
        self.unstated_imports.get(&target).copied()
    }

    /// The library model of the import at `target`, where the engine named one.
    pub(crate) fn callee_library(
        &self,
        target: u64,
    ) -> Option<&crate::interproc::FunctionSemanticSummary> {
        self.callee_library.get(&target)
    }

    /// Every import this body calls that has a library model, by entry.
    pub(crate) const fn callee_libraries(
        &self,
    ) -> &BTreeMap<u64, crate::interproc::FunctionSemanticSummary> {
        &self.callee_library
    }

    pub(crate) fn set_callee_argument_reach(
        &mut self,
        callee_argument_reach: BTreeMap<u64, BTreeMap<usize, crate::interproc::ArgumentReach>>,
    ) {
        self.callee_argument_reach = callee_argument_reach;
    }

    pub(crate) fn set_callee_dereferenced(&mut self, dereferenced: crate::CalleeWidths) {
        self.callee_dereferenced = dereferenced;
    }

    pub(crate) fn set_callee_writes(
        &mut self,
        writes: BTreeMap<u64, crate::call_reads::StackWrites>,
    ) {
        self.feeding_call_reads();
        self.callee_writes = writes;
    }

    pub(crate) fn set_callee_lane_reads(&mut self, reads: crate::function::CalleeLaneReads) {
        self.feeding_call_reads();
        self.callee_lane_reads = reads;
    }

    pub(crate) fn set_callee_imports(&mut self, imports: crate::function::CalleeImports) {
        self.feeding_call_reads();
        self.callee_imports = imports;
    }

    pub(crate) fn set_site_models(&mut self, sites: std::sync::Arc<crate::function::SiteModels>) {
        self.feeding_call_reads();
        self.sites = sites;
    }

    /// What the call at `instruction` to `direct` runs under: its stated model, else `calls`.
    pub fn site_model(
        &self,
        instruction: Option<u64>,
        direct: Option<u64>,
    ) -> Option<&r2source::ConventionModel> {
        (self.sites.stated(instruction, direct)).or_else(|| self.calls())
    }

    /// The integer argument registers the call at `instruction` to `direct` hands, in the order
    /// the callee's own summary numbers its reach (D365); none where no model states them.
    pub fn site_integer_arguments(
        &self,
        instruction: Option<u64>,
        direct: Option<u64>,
    ) -> &[CanonicalStorageId] {
        self.site_model(instruction, direct)
            .map(|model| model.arguments(r2source::convention::SlotClass::Integer))
            .unwrap_or_default()
    }

    /// How far `target` reaches through what it is handed at `position`.
    pub fn callee_reach_at(
        &self,
        target: u64,
        position: usize,
    ) -> Option<&crate::interproc::ArgumentReach> {
        self.callee_argument_reach.get(&target)?.get(&position)
    }

    /// The access widths of each argument of `target`, where its body is read (D610).
    pub fn callee_dereferenced(&self, target: u64) -> Option<&crate::ArgumentWidths> {
        self.callee_dereferenced.get(&target)
    }

    pub(crate) fn set_frame_saves(&mut self, saves: &[r2source::SourceFrameSave]) {
        self.frame_saves = saves.to_vec();
    }

    pub(crate) fn set_accepted_premises(&mut self, premises: BTreeSet<r2source::Premise>) {
        self.accepted_premises = premises;
    }

    /// The function's convention and its calls', where the capture holds them.
    pub const fn conventions(&self) -> Option<&r2source::Conventions> {
        self.conventions.as_ref()
    }

    /// The function's own convention: where its arguments and result lie.
    pub fn convention(&self) -> Option<&r2source::ConventionModel> {
        self.conventions.as_ref().map(|it| &*it.own)
    }

    /// What a call this function makes runs under, where no site states its callee's.
    pub fn calls(&self) -> Option<&r2source::ConventionModel> {
        self.conventions.as_ref().map(|it| &*it.calls)
    }

    /// Who owns the stack byte at an entry-relative offset: the model's rule, else growing down.
    pub(crate) fn stack_owner(&self, offset: i64) -> r2source::convention::StackOwner {
        self.convention().map_or(
            r2source::convention::StackOwner::growing_down(offset),
            |model| model.owner(offset),
        )
    }

    /// Whether the engine grants this premise to what it derives here.
    pub fn accepts(&self, premise: r2source::Premise) -> bool {
        self.accepted_premises.contains(&premise)
    }

    /// Where the call-frame information says the function saves each register
    /// it preserves, from the stack pointer on entry; sorted by offset.
    pub fn frame_saves(&self) -> &[r2source::SourceFrameSave] {
        &self.frame_saves
    }

    pub(crate) fn set_code_pointer_entries(&mut self, entries: BTreeMap<u64, u64>) {
        self.code_pointer_entries = entries;
    }

    pub(crate) fn set_code_pointer_tables(
        &mut self,
        tables: BTreeMap<u64, r2source::SourceCodePointerTable>,
    ) {
        self.code_pointer_tables = tables;
    }

    /// The table the capture fetched for the indirect transfer at this instruction.
    pub fn code_pointer_table_at(
        &self,
        instruction: u64,
    ) -> Option<&r2source::SourceCodePointerTable> {
        self.code_pointer_tables.get(&instruction)
    }

    /// The function the code pointer slot at this address names.
    pub fn code_pointer_entry(&self, address: u64) -> Option<u64> {
        self.code_pointer_entries.get(&address).copied()
    }

    /// Every captured code pointer slot and the function it names.
    pub fn code_pointer_entries(&self) -> impl Iterator<Item = (u64, u64)> + '_ {
        self.code_pointer_entries
            .iter()
            .map(|(address, target)| (*address, *target))
    }

    /// How far the callee at this address is proven to touch through each of
    /// its pointer arguments.
    pub fn callee_argument_reach(
        &self,
        address: u64,
    ) -> Option<&BTreeMap<usize, crate::interproc::ArgumentReach>> {
        self.callee_argument_reach.get(&address)
    }

    /// The name the source gave the site's callee, where it gave one.
    pub fn callee_name(&self, identity: SourceCallSiteIdentity) -> Option<&str> {
        self.callee_names.get(&identity).map(String::as_str)
    }

    pub(crate) fn set_slot_targets(&mut self, slots: BTreeMap<SourceCallSiteIdentity, u64>) {
        self.slot_targets = slots;
    }

    pub(crate) fn set_member_call_sites(&mut self, sites: BTreeSet<SourceCallSiteIdentity>) {
        self.member_call_sites = sites;
    }

    /// Whether the site's contract is a member's, minted from an earlier seal's `MemberCalls`.
    pub fn is_member_call_site(&self, identity: SourceCallSiteIdentity) -> bool {
        self.member_call_sites.contains(&identity)
    }

    /// The sealed import slot a call or tail jump through memory reaches, where the source states one.
    pub(crate) fn slot_target(&self, identity: SourceCallSiteIdentity) -> Option<u64> {
        self.slot_targets.get(&identity).copied()
    }

    /// Who the site calls, as the source's symbol or relocation said; unknown where it said nothing.
    pub fn callee_linkage(
        &self,
        identity: SourceCallSiteIdentity,
    ) -> r2source::AdvisoryCalleeLinkage {
        self.callee_linkages
            .get(&identity)
            .copied()
            .unwrap_or(r2source::AdvisoryCalleeLinkage::Unknown)
    }

    pub const fn call_site_interfaces(
        &self,
    ) -> &BTreeMap<SourceCallSiteIdentity, SourceCallSiteInterface> {
        &self.call_site_interfaces
    }

    /// A fact `call_reads` reads changes only before the column is bound (D436).
    fn feeding_call_reads(&self) {
        debug_assert!(
            !self.call_reads.bound,
            "a call-read fact set after the bind"
        );
    }

    /// State each raw call site's reads once, after the last fact they read (D436). O(C x R) for C
    /// sites of R locations, plus every location once per distinct model.
    pub(crate) fn bind_call_reads(&mut self) {
        let (mut models, mut every) = (Vec::<*const r2source::ConventionModel>::new(), Vec::new());
        let mut row = |model: Option<&r2source::ConventionModel>| {
            let model = model?;
            let seen = models.iter().position(|seen| std::ptr::eq(*seen, model));
            Some(seen.unwrap_or_else(|| {
                models.push(model);
                every.push(crate::call_reads::CallReads::every_location(model));
                models.len() - 1
            }))
        };
        let sites = (self.raw_call_sites.iter()).map(|(instruction, site)| {
            let direct = crate::semantic::direct_target_from_raw_identity(site.identity);
            let model = row(self.site_model(Some(*instruction), direct));
            let reads = self.stated_call_reads(Some(*instruction));
            (*instruction, (reads, model))
        });
        let sites = sites.collect();
        let unsited = (
            self.stated_call_reads(None),
            row(self.site_model(None, None)),
        );
        let calls = row(self.calls());
        self.call_reads = CallReadsColumn {
            sites,
            unsited,
            every: every.into(),
            calls,
            bound: true,
            settled: false,
        };
    }

    /// Whether the rows of reloaded formats are restated: no frame walk reads them after (D432).
    pub(crate) const fn reloads_settled(&self) -> bool {
        self.call_reads.settled
    }

    /// Bind each site's format the frame walk proved its reloaded place holds, and restate those
    /// rows (D432). O(R x (log C + reads)) for R reloads.
    pub(crate) fn settle_reloaded_formats(&mut self, formats: &BTreeMap<u64, u64>) {
        debug_assert!(
            self.call_reads.bound && !self.call_reads.settled,
            "reloads settled before the bind or twice"
        );
        self.call_reads.settled = true;
        meter::reloads_allowed(formats.len());
        for (instruction, literal) in formats {
            let Some(tail) = self.literal_tail(*literal) else {
                continue;
            };
            let column = &self.call_reads.sites;
            let at = column.binary_search_by_key(instruction, |row| row.0);
            meter::reloaded();
            let reads = self.stated_call_reads_with(Some(*instruction), Some(&tail));
            self.format_tails.insert(*instruction, tail);
            if let Ok(at) = at {
                self.call_reads.sites[at].1.0 = reads;
            }
        }
    }

    /// The column's row of the call at `instruction`; the unsited row for no raw site. O(log C).
    fn call_reads_row(
        &self,
        instruction: Option<u64>,
    ) -> (Option<&crate::call_reads::CallReads>, Option<usize>) {
        debug_assert!(
            self.call_reads.bound,
            "a call's reads asked before the bind"
        );
        let column = &self.call_reads;
        let at =
            instruction.and_then(|at| column.sites.binary_search_by_key(&at, |row| row.0).ok());
        let (reads, every) = at.map_or(&column.unsited, |at| &column.sites[at].1);
        (reads.as_ref(), *every)
    }

    /// What the call at `instruction` may read, as the bind stated it (D436). O(log C).
    pub fn call_reads(&self, instruction: Option<u64>) -> Option<&crate::call_reads::CallReads> {
        self.call_reads_row(instruction).0
    }

    /// Every location a call at `instruction` may read under its own model (D390). O(log C).
    pub fn every_location_at(
        &self,
        instruction: Option<u64>,
    ) -> Option<&crate::call_reads::CallReads> {
        let at = self.call_reads_row(instruction).1?;
        self.call_reads.every.get(at)
    }

    /// Every location a call may read under the calls' model. O(1).
    pub fn every_location(&self) -> Option<&crate::call_reads::CallReads> {
        self.call_reads.every.get(self.call_reads.calls?)
    }

    /// What the call at `instruction` may read (`CallReads`): the locations of its complete, fixed
    /// interface, else every location; none where the machine names no convention.
    fn stated_call_reads(&self, instruction: Option<u64>) -> Option<crate::call_reads::CallReads> {
        meter::built();
        let tail = instruction.and_then(|at| self.format_tails.get(&at));
        self.stated_call_reads_with(instruction, tail)
    }

    /// What the call at `instruction` reads were its printf format the literal at `literal` (D432):
    /// the row `settle_reloaded_formats` states. O(reads).
    pub(crate) fn reloaded_call_reads(
        &self,
        instruction: u64,
        literal: u64,
    ) -> Option<crate::call_reads::CallReads> {
        meter::reloaded();
        let tail = self.literal_tail(literal)?;
        self.stated_call_reads_with(Some(instruction), Some(&tail))
    }

    /// [`Self::stated_call_reads`] under the printf format `tail` consumes.
    fn stated_call_reads_with(
        &self,
        instruction: Option<u64>,
        tail: Option<&r2abi::format::PrintfConsumedArguments>,
    ) -> Option<crate::call_reads::CallReads> {
        let identity = instruction.and_then(|instruction| self.raw_call_site_at(instruction));
        let target = identity
            .map(SourceCallSiteIdentity::target)
            .filter(|target| target.space == CanonicalStorageSpace::Ram);
        // A direct callee writes the stack its entry states; a typed indirect call, its arguments.
        let writes = match target {
            Some(target) => self.callee_writes.get(&target.offset),
            None => Some(&ARGUMENT_AREA),
        };
        let interface = (identity.and_then(|identity| self.call_site_interface(identity)))
            .filter(|interface| interface.is_complete());
        // The site's own model, by the one lookup rename and the frame walk ask (D390).
        let model = self.site_model(instruction, target.map(|target| target.offset));
        let import = target.and_then(|target| self.callee_imports.get(&target.offset).copied());
        if let Some(interface) = interface.filter(|interface| !interface.is_variadic()) {
            let reads = crate::call_reads::CallReads::exact(interface, model);
            return Some(reads.writing(writes).importing(import));
        }
        // A printf reads its fixed parameters, the operands its own format counts and the count
        // register, in registers and on the stack (D409, D433).
        let counted = (interface.zip(model))
            .zip(tail)
            .and_then(|((interface, model), tail)| counted_reads(interface, model, tail));
        if let Some(reads) = counted {
            return Some(reads.writing(writes).importing(import));
        }
        // A walked callee that mints no contract still states its reads where its arity is exact.
        let stated = target
            .and_then(|target| self.callee_statement(target.offset))
            .and_then(|statement| statement.reads.as_deref());
        // A walked callee's register effect bounds its result registers; any other reads them whole.
        let lanes = target.and_then(|target| self.callee_lane_reads.get(&target.offset));
        let reads = match stated {
            Some(read) => Some(crate::call_reads::CallReads::of_locations(
                read.iter().copied(),
                model,
            )),
            None => model
                .map(crate::call_reads::CallReads::every_location)
                .map(|reads| reads.reading_lanes(lanes)),
        };
        reads.map(|reads| reads.writing(writes).importing(import))
    }

    pub fn call_site_interface(
        &self,
        identity: SourceCallSiteIdentity,
    ) -> Option<&SourceCallSiteInterface> {
        self.call_site_interfaces.get(&identity)
    }

    /// Retain literal contents from the exact source snapshot before semantic
    /// preparation. Duplicate addresses with different contents are omitted;
    /// ambiguity is not literal evidence.
    /// Bind the image's struct-typed data objects (D348). Two objects at one address bind neither.
    pub(crate) fn bind_data_structs(&mut self, image: &r2source::OwnedFunctionImage) {
        use r2source::SourceTypeKind;
        let Some(graph) = image.data_types() else {
            return;
        };
        let mut by_address = BTreeMap::new();
        let mut doubled = std::collections::BTreeSet::new();
        for object in image.data_symbols() {
            let Some(node) =
                (object.type_id()).and_then(|id| graph.types().get(usize::try_from(id).ok()?))
            else {
                continue;
            };
            let SourceTypeKind::Struct { .. } = node.kind() else {
                continue;
            };
            let size = node.size_bits() / 8;
            if size == 0 || !node.size_bits().is_multiple_of(8) {
                continue;
            }
            if by_address
                .insert(object.address(), (node.id(), size))
                .is_some()
            {
                doubled.insert(object.address());
            }
        }
        by_address.retain(|address, _| !doubled.contains(address));
        if !by_address.is_empty() {
            self.data_structs = Some(std::sync::Arc::new(DataStructs {
                graph: graph.clone(),
                by_address,
            }));
        }
    }

    pub fn data_structs(&self) -> Option<&DataStructs> {
        self.data_structs.as_deref()
    }

    /// Bind the read-only bytes the capture took at each address the body loads from.
    pub(crate) fn bind_read_only(&mut self, windows: &[(u64, Vec<u8>)]) {
        self.read_only = windows
            .iter()
            .map(|(address, bytes)| (*address, bytes.clone().into_boxed_slice()))
            .collect();
    }

    /// Bind where the loader places the image, as the capture states it.
    pub(crate) fn bind_load_base(&mut self, load: r2abi::statement::LoadBase) {
        self.load_base = load;
    }

    /// Where the loader places the image: a constant is an absolute address only under `Linked`
    /// (gABI chapter 5, "Base Address").
    pub const fn load_base(&self) -> r2abi::statement::LoadBase {
        self.load_base
    }

    /// Bind the address ranges the program's static data occupies, as the capture states them.
    pub(crate) fn bind_static_data(&mut self, ranges: &[(u64, u64)]) {
        self.static_data = ranges.into();
    }

    /// Whether the literal `address` may name an object of static data. One an instruction adds
    /// itself does only in an image the loader does not move; elsewhere it is an offset. O(log n).
    pub(crate) fn may_name_static_data(&self, address: u64) -> bool {
        let after = (self.static_data).partition_point(|(start, _)| *start <= address);
        (self.static_data[..after].last()).is_some_and(|(_, end)| address < *end)
            && (self.load_base == r2abi::statement::LoadBase::Linked
                || self.displacements.binary_search(&address).is_err())
    }

    /// What a `size`-byte load at `address` reads, where the capture holds those bytes read-only
    /// and they fit a constant: one search, in the memory's byte order.
    pub fn read_only_bits(&self, address: u64, size: u32) -> Option<u64> {
        let endian = self.memory_model.default_endianness();
        crate::read_only::bits_in(&self.read_only, address, size, endian)
    }

    pub(crate) fn bind_source_string_literals(&mut self, literals: &[(u64, String)]) {
        let mut ambiguous = BTreeSet::new();
        for (address, text) in literals {
            if self
                .source_string_literals
                .insert(*address, text.clone())
                .is_some_and(|previous| previous != *text)
            {
                ambiguous.insert(*address);
            }
        }
        for address in ambiguous {
            self.source_string_literals.remove(&address);
        }
    }

    /// The arguments the read-only format a call at `instruction` passes consumes, where its
    /// format register holds a literal no write reaches.
    fn folded_format_tail(
        &self,
        instruction: u64,
        origins: &BlockOrigins,
    ) -> Option<r2abi::format::PrintfConsumedArguments> {
        let register = self.format_register(instruction)?;
        let varnode = r2il::Varnode::register(register.offset, register.size);
        self.literal_tail(origins.of(&varnode)?.constant()?)
    }

    /// What the format at `at` consumes, where the program never writes it. O(log L + format).
    fn literal_tail(&self, at: u64) -> Option<r2abi::format::PrintfConsumedArguments> {
        self.immutable_literals.binary_search(&at).ok()?;
        let text = self.source_string_literal(at)?;
        r2abi::format::printf_consumed_arguments(text).ok()
    }

    /// The register a cited printf at `instruction` takes its format in, where its own block folds
    /// no literal there: the frame walk's reload candidate (D432). O(log sites).
    pub(crate) fn reloaded_format_register(&self, instruction: u64) -> Option<CanonicalStorageId> {
        (!self.format_tails.contains_key(&instruction))
            .then(|| self.format_register(instruction))
            .flatten()
    }

    /// Fold each cited printf's format in its own block and keep what a read-only one consumes (D409),
    /// stepping a block only up to its last site: O(C log C + those operations) (D437).
    pub(crate) fn bind_format_tails(&mut self, blocks: &[R2ILBlock], immutable: &[u64]) {
        self.feeding_call_reads();
        self.immutable_literals = immutable.into();
        let mut sites = (self.raw_call_sites.iter())
            .filter(|(instruction, _)| self.format_register(**instruction).is_some())
            .map(|(instruction, site)| (site.block, site.op, *instruction))
            .collect::<Vec<_>>();
        sites.sort_unstable();
        let mut tails = BTreeMap::new();
        for in_block in sites.chunk_by(|left, right| left.0 == right.0) {
            let Some(block) = blocks.get(in_block[0].0 as usize) else {
                continue;
            };
            let (mut origins, mut folded) = (BlockOrigins::default(), 0);
            for &(_, at, instruction) in in_block {
                let at = at as usize;
                fold_format_origins(&mut origins, block.ops.get(folded..at).unwrap_or_default());
                folded = folded.max(at);
                // A site is the one call its instruction lifts to (`collect_raw_call_site_identities`).
                let call = block.ops.get(at).is_some_and(R2ILOp::is_call)
                    && block.instruction_of(at) == Some(instruction);
                let consumed = || self.folded_format_tail(instruction, &origins);
                tails.extend(
                    call.then(consumed)
                        .flatten()
                        .map(|tail| (instruction, tail)),
                );
            }
        }
        self.format_tails = tails;
    }

    /// What the read-only format the call at `instruction` passes consumes, where its block folds it.
    pub(crate) fn format_tail(
        &self,
        instruction: u64,
    ) -> Option<&r2abi::format::PrintfConsumedArguments> {
        self.format_tails.get(&instruction)
    }

    /// The register a call at `instruction` passes a cited printf `...`'s format in: the
    /// declaration's format of a variadic site (a body-proven one is no citation). O(log sites).
    fn format_register(&self, instruction: u64) -> Option<CanonicalStorageId> {
        let interface = self.call_site_interface(self.raw_call_site_at(instruction)?)?;
        let index = match interface.format_parameter_rule()? {
            r2source::SourceFormatParameterRule::Radare2FormatString { parameter_index } => {
                parameter_index
            }
            r2source::SourceFormatParameterRule::BodyProvenFormatString { .. } => return None,
        };
        let argument = interface.arguments().get(usize::try_from(index).ok()?)?;
        match (interface.is_variadic(), argument.location()) {
            (true, SourceParameterLocation::Register(storage)) => Some(storage),
            _ => None,
        }
    }

    pub fn source_string_literal(&self, address: u64) -> Option<&str> {
        self.source_string_literals
            .get(&address)
            .map(String::as_str)
    }

    /// How many string literals the capture delivered. A refusal to read one
    /// means something different when the table is empty than when it is full.
    pub fn source_string_literal_count(&self) -> usize {
        self.source_string_literals.len()
    }
}

/// The bytes of `slot` that `bytes` of an entry `root` cover, placed by the register geometry, else
/// every byte of a slot it overlaps: recovery's and A1's one placement (OR30, D760). O(log n).
pub(crate) fn slot_bytes_read(
    machine_context: Option<&SourceMachineContext>,
    root: CanonicalStorageId,
    bytes: crate::bytes::ByteMask,
    slot: CanonicalStorageId,
) -> crate::bytes::ByteMask {
    use crate::bytes::ByteMask;
    let bytes = bytes.intersection(ByteMask::whole(root.size));
    if bytes.is_empty() || !root.overlaps(slot) {
        return ByteMask::NONE;
    }
    let whole = ByteMask::whole(slot.size);
    if root == slot {
        return bytes.intersection(whole);
    }
    let placed = machine_context.and_then(|context| {
        let ((carrier, at), (slot_carrier, from)) =
            (context.carrier_byte(root)?, context.carrier_byte(slot)?);
        let shift = |by: u64| u32::try_from(by).ok();
        (carrier == slot_carrier).then_some(())?;
        match at >= from {
            true => Some(bytes.shifted_up(shift(at - from)?)),
            false => Some(bytes.shifted_down(shift(from - at)?)),
        }
    });
    placed.unwrap_or(whole).intersection(whole)
}

/// The literal of every sum of one literal and one other value, ascending. O(n log n) in the sums.
fn displacements(blocks: &[R2ILBlock]) -> Box<[u64]> {
    let mut literals = (blocks.iter().flat_map(|block| &block.ops))
        .filter_map(|op| match op {
            R2ILOp::IntAdd { a, b, .. } => match (a.is_const(), b.is_const()) {
                (true, false) => Some(a.offset),
                (false, true) => Some(b.offset),
                _ => None,
            },
            _ => None,
        })
        .collect::<Vec<_>>();
    literals.sort_unstable();
    literals.dedup();
    literals.into_boxed_slice()
}

/// Every transfer in the raw lifted input that can be a call site, keyed by
/// the instruction it was lifted from, with the subset the source proved to be
/// a tail transfer.
///
/// A call or indirect call is a site by itself. A branch is one only where
/// the source correlated it with a tail transfer, and then only when the
/// lifted operation at that instruction is the terminal branch the identity
/// names. Two transfers lifted from one instruction leave that instruction
/// with no identity at all: nothing downstream could tell which one a fact
/// was recorded against.
fn collect_raw_call_site_identities(
    blocks: &[R2ILBlock],
    tail_call_identities: &[SourceCallSiteIdentity],
    terminal_blocks: &BTreeSet<u64>,
) -> (BTreeMap<u64, RawCallSite>, BTreeSet<SourceCallSiteIdentity>) {
    let authorized_tail_calls = tail_call_identities
        .iter()
        .copied()
        .collect::<BTreeSet<_>>();
    let mut by_instruction: BTreeMap<u64, Option<RawCallSite>> = BTreeMap::new();
    let mut tails = BTreeSet::new();
    for (block_index, block) in blocks.iter().enumerate() {
        let mut origins = SteppedOrigins::default();
        for (op_index, op) in block.ops.iter().enumerate() {
            let Some(instruction) = block.instruction_of(op_index) else {
                continue;
            };
            let identity = match op {
                R2ILOp::Call { target } | R2ILOp::CallInd { target } => {
                    SourceCallSiteIdentity::new(
                        instruction,
                        CanonicalStorageId::from_varnode(target),
                    )
                }
                R2ILOp::Branch { target } if op_index + 1 == block.ops.len() => {
                    let identity = SourceCallSiteIdentity::new(
                        instruction,
                        CanonicalStorageId::from_varnode(target),
                    );
                    if !authorized_tail_calls.contains(&identity) {
                        continue;
                    }
                    tails.insert(identity);
                    identity
                }
                R2ILOp::BranchInd { target } if op_index + 1 == block.ops.len() => {
                    match terminal_indirect_loaded_slot(block, op_index) {
                        Some(slot) => {
                            let identity = SourceCallSiteIdentity::new(instruction, slot);
                            if !authorized_tail_calls.contains(&identity) {
                                continue;
                            }
                            tails.insert(identity);
                            identity
                        }
                        // The jump goes through a register and the source says
                        // this block has no successor, so control leaves the
                        // function here: it is a tail call through whatever the
                        // register holds. This rests wholly on the source's
                        // statement. A block whose transfer the source could
                        // not follow is not terminal (`transfer_unresolved`
                        // keeps it out of `terminal_blocks`), and the native
                        // capture marks every register jump its walk did not
                        // resolve, so no native capture reaches this arm: it
                        // serves only a source that states it followed the
                        // transfer out of the function. The arity of such a
                        // call is still unproven until tail transfers are
                        // proved from machine state.
                        None if terminal_blocks.contains(&block.addr) => {
                            let identity = SourceCallSiteIdentity::new(
                                instruction,
                                CanonicalStorageId::from_varnode(target),
                            );
                            r2il::refusal_evidence!(
                                "call-site-identity",
                                "terminal indirect transfer at {instruction:#x} in block \
                                 {:#x}, which the source declares has no successor, is a tail \
                                 call through {:?}",
                                block.addr,
                                identity.target()
                            );
                            tails.insert(identity);
                            identity
                        }
                        None => {
                            r2il::refusal_evidence!(
                                "call-site-identity",
                                "terminal indirect transfer at {instruction:#x} in block {:#x} \
                                 loads no slot and the source does not declare the block \
                                 terminal, so it names no call site",
                                block.addr
                            );
                            continue;
                        }
                    }
                }
                _ => continue,
            };
            let slot = match op {
                R2ILOp::CallInd { target } => origins.slot_at(&block.ops, op_index, target),
                _ => None,
            };
            let site = RawCallSite {
                identity,
                block: u32::try_from(block_index).expect("fewer than 2^32 blocks"),
                op: u32::try_from(op_index).expect("fewer than 2^32 operations in a block"),
                slot,
            };
            match by_instruction.entry(instruction) {
                std::collections::btree_map::Entry::Vacant(slot) => {
                    slot.insert(Some(site));
                }
                std::collections::btree_map::Entry::Occupied(mut slot) => {
                    r2il::refusal_evidence!(
                        "call-site-identity",
                        "instruction {instruction:#x} lifts to more than one transfer; none of them is a call site"
                    );
                    slot.insert(None);
                }
            }
        }
    }
    let by_instruction = by_instruction
        .into_iter()
        .filter_map(|(instruction, site)| site.map(|site| (instruction, site)))
        .collect::<BTreeMap<_, _>>();
    tails.retain(|identity| {
        (by_instruction.get(&identity.instruction())).is_some_and(|site| site.identity == *identity)
    });
    (by_instruction, tails)
}

/// A raw call site and where it was lifted: the one transfer its instruction lifts to.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct RawCallSite {
    pub(crate) identity: SourceCallSiteIdentity,
    /// Index of the block in the lifted input, and of the transfer in its operations.
    pub(crate) block: u32,
    pub(crate) op: u32,
    /// The RAM slot an indirect call loads its target from in its own block (D521).
    pub(crate) slot: Option<u64>,
}

/// A block's origins, stepped forward once to each indirect call: O(ops) a block (D521).
#[derive(Default)]
struct SteppedOrigins {
    origins: BlockOrigins,
    stepped: usize,
}

impl SteppedOrigins {
    /// The RAM slot the indirect call at `op_index` loads `target` from in its block.
    fn slot_at(&mut self, ops: &[R2ILOp], op_index: usize, target: &r2il::Varnode) -> Option<u64> {
        // A call clears every origin (`BlockOrigins::step`), so the fold starts past the last.
        if let Some(at) = ops[self.stepped..op_index]
            .iter()
            .rposition(R2ILOp::is_call)
        {
            *self = Self {
                origins: BlockOrigins::default(),
                stepped: self.stepped + at + 1,
            };
        }
        (ops[self.stepped..op_index].iter()).for_each(|op| self.origins.step(op));
        self.stepped = op_index;
        let slot = self.origins.of(target);
        slot.and_then(crate::origin::ValueOrigin::loaded_slot)
            .map(|slot| slot.offset)
    }
}

/// Step a block's origins over `ops`, the operations before its next format site (D437).
fn fold_format_origins(origins: &mut BlockOrigins, ops: &[R2ILOp]) {
    for op in ops {
        #[cfg(test)]
        FORMAT_FOLD_STEPS.with(|steps| steps.set(steps.get() + 1));
        origins.step(op);
    }
}

#[cfg(test)]
thread_local! {
    /// How many operations `bind_format_tails` folded on this thread (D437).
    pub(crate) static FORMAT_FOLD_STEPS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// The canonical RAM slot whose loaded value a terminal indirect branch reads.
///
/// This is one fact with two lifted representations. x86-64 may put the RAM
/// varnode directly on `BranchInd`, leaving it undefined in SSA. AArch64 loads
/// the slot through an exactly folded address and copies the result through a
/// register into the program counter. Reading the block's own origins forward
/// recognizes both without depending on a variable name or architecture.
pub fn terminal_indirect_loaded_slot(
    block: &R2ILBlock,
    branch_op_index: usize,
) -> Option<CanonicalStorageId> {
    if branch_op_index + 1 != block.ops.len() {
        return None;
    }
    let R2ILOp::BranchInd { .. } = block.ops.get(branch_op_index)? else {
        return None;
    };
    loaded_target_slot(block, branch_op_index)
}

/// The canonical RAM slot an indirect call or branch at `op_index` loads its target from, as the
/// block's own origins show it: the one reader of `call [slot]` and `jmp [slot]` (audit W8, D3).
pub fn loaded_target_slot(block: &R2ILBlock, op_index: usize) -> Option<CanonicalStorageId> {
    let (R2ILOp::CallInd { target } | R2ILOp::BranchInd { target }) = block.ops.get(op_index)?
    else {
        return None;
    };
    BlockOrigins::upto(block, op_index)
        .of(target)?
        .loaded_slot()
}

/// What a counted printf reads: its fixed parameters, a promoted slot per `tail` operand (C17
/// 6.5.2.2p7) and the count register (D433); refusals in adr-call-boundary "D409 as built".
fn counted_reads(
    interface: &SourceCallSiteInterface,
    model: &r2source::ConventionModel,
    tail: &r2abi::format::PrintfConsumedArguments,
) -> Option<crate::call_reads::CallReads> {
    use r2source::convention::SlotClass;
    let callee = interface.exact_callee_interface()?;
    let integers = model.arguments(SlotClass::Integer);
    let wide = integers.first().is_some_and(|first| first.size == 8);
    if !wide || model.forms.variadic_on_stack || !tail.classable() {
        return None;
    }
    let floats = model.arguments(SlotClass::Float);
    let fixed = (callee.parameters().iter()).map(|parameter| match parameter.location() {
        SourceParameterLocation::Register(storage)
            if floats
                .iter()
                .any(|float| crate::semantic::register_storages_overlap(*float, storage)) =>
        {
            Some(crate::place::ParamClass::Float(
                u8::try_from(storage.size).ok()?,
            ))
        }
        SourceParameterLocation::Register(storage) => Some(crate::place::ParamClass::Integer(
            u8::try_from(storage.size).ok()?,
        )),
        SourceParameterLocation::Stack { size_bytes, .. } => Some(
            crate::place::ParamClass::Integer(u8::try_from(size_bytes).ok()?),
        ),
    });
    let operands = (0..tail.count).map(|at| match (tail.floating >> at) & 1 {
        1 => Some(crate::place::ParamClass::Float(8)),
        _ => Some(crate::place::ParamClass::Integer(8)),
    });
    let classes = fixed.chain(operands).collect::<Option<Vec<_>>>()?;
    let placement = crate::place::place(model, &classes);
    let declared = callee
        .parameters()
        .iter()
        .map(|parameter| parameter.location());
    let placed_as_declared = placement
        .locations
        .iter()
        .copied()
        .take(callee.parameters().len());
    if !placement.is_whole() || !placed_as_declared.eq(declared) {
        return None;
    }
    let at_call = (placement.locations.into_iter()).map(|location| callee.at_call_site(location));
    let at_call = at_call.collect::<Option<Vec<_>>>()?;
    let reads = crate::call_reads::CallReads::of_locations(at_call.into_iter(), Some(model));
    Some(reads.counting(model.forms.count_register))
}

#[cfg(test)]
mod tests {

    /// Every ABI question answered, for the cases that used to assert the
    /// single whole-model boolean.
    fn all_abi_questions_coherent(abi: &MachineAbiModel) -> bool {
        abi.return_boundary_is_coherent()
            && abi.argument_placement_is_coherent()
            && abi.frame_geometry_is_coherent()
            && abi.machine_carriers_are_coherent()
    }
    use super::*;
    use r2il::{
        AddressSpace, RegisterDef, RegisterProjectionDisposition, RegisterProjectionRefusal,
        Varnode,
    };

    fn register_storage(offset: u64, size: u32) -> CanonicalStorageId {
        CanonicalStorageId {
            space: CanonicalStorageSpace::Register,
            offset,
            size,
        }
    }

    /// Static data occupies each half-open range the capture states, and nothing between two.
    #[test]
    fn static_data_is_named_inside_its_ranges_alone() {
        let mut machine = context_of(&ArchSpec::new("x86-64"));
        assert!(!machine.may_name_static_data(0));
        machine.bind_static_data(&[(0x10, 0x20), (0x30, 0x40)]);
        let named = [0xf, 0x10, 0x1f, 0x20, 0x2f, 0x30, 0x3f, 0x40]
            .map(|address| machine.may_name_static_data(address));
        assert_eq!(named, [false, true, true, false, false, true, true, false]);
    }

    /// A literal an instruction adds is an offset, unless the image stays where it was linked. A
    /// literal copied, or added to another literal, is no displacement.
    #[test]
    fn an_added_literal_may_name_static_data_only_in_a_linked_image() {
        use r2abi::statement::LoadBase;
        let word = |bits| Varnode::constant(bits, 8);
        let sum = |a, b| R2ILOp::IntAdd {
            dst: Varnode::unique(0, 8),
            a,
            b,
        };
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(sum(Varnode::register(0, 8), word(0x10)));
        block.push(sum(word(0x11), Varnode::register(0, 8)));
        block.push(sum(word(0x12), word(0x13)));
        block.push(R2ILOp::Copy {
            dst: Varnode::unique(8, 8),
            src: word(0x14),
        });
        let mut machine = SourceMachineContext::from_blocks(&[block], None);
        machine.bind_static_data(&[(0x10, 0x20)]);
        for (load, added) in [
            (LoadBase::Slid, false),
            (LoadBase::Unstated, false),
            (LoadBase::Linked, true),
        ] {
            machine.bind_load_base(load);
            let named = [0x10, 0x11, 0x12, 0x13, 0x14].map(|at| machine.may_name_static_data(at));
            assert_eq!(named, [added, added, true, true, true], "{load:?}");
        }
    }

    /// A floor callee's statement carries the registers its floor lists past the parameters; a
    /// variadic one's carries none, since its tail may read any (D669).
    #[test]
    fn a_floor_statement_carries_the_registers_its_floor_lists() {
        use r2source::convention::SlotClass;
        let slot = r2source::SourceSlot {
            id: 0,
            class: SlotClass::Integer,
            basis: r2source::Basis::Decoded,
        };
        let rdi = register_storage(0x38, 8);
        let rdx = register_storage(0x10, 8);
        let interface = r2source::SourceFunctionInterface::new(
            b"callee".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [r2source::SourceAbiParameterSpec::new(0, rdi, slot)],
            r2source::SourceFunctionReturn::Void,
            Vec::<r2source::SourceStackSlotSpec>::new(),
        )
        .expect("an interface");
        let floor = r2source::SourceArityFloor::of([r2source::SourceFloorCause::HandedOn(
            r2source::SourceUnprovenCall::Indirect,
        )])
        .expect("a floor")
        .reading_past([rdx]);
        let floored = interface.with_arity_floor(floor);
        let variadic = floored.clone().with_variadic_tail();
        // A hole is ignored where the floor lists what it reads; a pinned floor may read it too.
        let hole = r2source::SourceSlot {
            basis: r2source::Basis::Convention,
            ..slot
        };
        let holed = |floor| {
            let parameters = [
                r2source::SourceAbiParameterSpec::new(0, rdi, hole),
                r2source::SourceAbiParameterSpec::new(
                    1,
                    rdx,
                    r2source::SourceSlot { id: 2, ..slot },
                ),
            ];
            r2source::SourceFunctionInterface::new(
                b"holed".to_vec(),
                r2source::ConventionId::SysVAmd64,
                parameters,
                r2source::SourceFunctionReturn::Void,
                Vec::<r2source::SourceStackSlotSpec>::new(),
            )
            .expect("an interface")
            .with_arity_floor(floor)
        };
        let pin = r2source::SourceFloorCause::UnresolvedTransfer;
        let pinned = r2source::SourceArityFloor::of([pin]).expect("a floor");
        let statements = CalleeStatement::of(&BTreeMap::from([
            (1, floored),
            (2, variadic),
            (3, holed(pinned.clone().reading_past([]))),
            (4, holed(pinned)),
        ]));
        assert_eq!(statements[&3].ignored[..], [0]);
        assert!(statements[&4].ignored.is_empty());
        assert_eq!(statements[&1].arity, crate::SourceArity::AtLeast(1));
        assert_eq!(statements[&1].past.as_deref(), Some(&[rdx][..]));
        assert_eq!(statements[&2].past, None);
    }

    /// `printf(format, ...)` under SysV x64: a classable tail reads its operands and AL; a tail
    /// the format leaves unclassed, or a convention whose tail is on the stack, reads none (D826).
    #[test]
    fn a_counted_printf_reads_only_a_classable_tail_in_registers() {
        use r2source::convention::SlotClass;
        let ints = [0x38, 0x30, 0x10, 0x8, 0x80, 0x88].map(|offset| register_storage(offset, 8));
        let floats = [0x1200, 0x1240].map(|offset| register_storage(offset, 16));
        let al = register_storage(0, 1);
        let model = |on_stack: bool| {
            r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
                .arguments(SlotClass::Integer, ints)
                .arguments(SlotClass::Float, floats)
                .stack(8, 8)
                .forms(|forms| {
                    forms.count_register = Some(al);
                    forms.variadic_on_stack = on_stack;
                })
                .build()
        };
        let slot = r2source::SourceSlot {
            id: 0,
            class: SlotClass::Integer,
            basis: r2source::Basis::Decoded,
        };
        let callee = r2source::SourceFunctionInterface::new(
            b"printf".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [r2source::SourceAbiParameterSpec::new(0, ints[0], slot)],
            r2source::SourceFunctionReturn::Void,
            Vec::<r2source::SourceStackSlotSpec>::new(),
        )
        .expect("an interface")
        .with_variadic_tail();
        let target = CanonicalStorageId {
            space: CanonicalStorageSpace::Ram,
            offset: 0x2000,
            size: 8,
        };
        let site = SourceCallSiteInterface::new(
            b"caller".to_vec(),
            SourceCallSiteIdentity::new(0x1000, target),
            true,
            r2source::ConventionId::SysVAmd64,
            [r2source::SourceCallArgumentSpec::new(0, ints[0])],
            true,
            r2source::SourceCallResult::Void,
        )
        .and_then(|site| site.with_exact_callee_interface(callee))
        .expect("a call site");
        let reads = |format, on_stack| {
            let tail = r2abi::format::printf_consumed_arguments(format).expect("a format");
            counted_reads(&site, &model(on_stack), &tail)
        };
        let counted = reads("%d %d", false).expect("a classable tail is counted");
        assert_eq!(counted.registers(), &ints[..3]);
        assert_eq!(counted.count_register(), Some(al));
        assert!(reads("%2$d", false).is_none());
        assert!(reads("%d %d", true).is_none());
    }

    /// The context of an empty body under `arch`.
    fn context_of(arch: &ArchSpec) -> SourceMachineContext {
        SourceMachineContext::from_blocks(&[], Some(&crate::Arch::from(arch.clone())))
    }

    /// Both readers of a register's byte order take `ArchSpec::register_endianness` through the
    /// context: a BE8 spec (code little, data big, no register order declared) is big to both.
    #[test]
    fn register_byte_views_read_the_one_register_order() {
        let mut arch = ArchSpec::new("be8");
        arch.add_space(AddressSpace::register());
        arch.set_instruction_endianness(Endianness::Little);
        arch.set_memory_endianness(Endianness::Big);
        let context = context_of(&arch);
        let order = context.memory_model().register_endianness();
        assert_eq!(order, MachineMemoryEndianness::Big);
        let homes = crate::arity::Homes::of_registers(Some(&context));
        assert_eq!(homes, crate::arity::Homes::Refused);
        let families = crate::function::RegisterFamilyInfo::from_arch(&arch);
        let root = crate::function::RegisterFamilySlot {
            family_id: 0,
            offset: 0,
            width: 8,
        };
        assert_eq!(
            families.lane_lsb_byte(root, 0, 4),
            4,
            "byte 0 is the most significant"
        );
    }

    /// D521: each indirect call's slot is `loaded_target_slot`'s, though the fold restarts past calls.
    #[test]
    fn each_indirect_calls_slot_is_the_one_its_block_loads() {
        let (rax, rdx) = (Varnode::register(0, 8), Varnode::register(0x10, 8));
        let load = |dst: &Varnode, at| R2ILOp::Load {
            dst: dst.clone(),
            space: SpaceId::Ram,
            addr: Varnode::constant(at, 8),
            ordering: r2il::AccessOrdering::Plain,
        };
        let mut block = R2ILBlock::new(0x1000, 0x20);
        block.push_from(load(&rax, 0x4000), 0x1000);
        block.push_from(
            R2ILOp::CallInd {
                target: rax.clone(),
            },
            0x1000,
        );
        let direct = Varnode::ram(0x2000, 8);
        block.push_from(R2ILOp::Call { target: direct }, 0x1006);
        block.push_from(load(&rdx, 0x4008), 0x100b);
        block.push_from(R2ILOp::CallInd { target: rdx }, 0x100b);
        block.push_from(R2ILOp::CallInd { target: rax }, 0x1011);
        let blocks = [block];
        let (sites, _) = collect_raw_call_site_identities(&blocks, &[], &BTreeSet::new());
        for (op, instruction, slot) in [(1, 0x1000, Some(0x4000)), (4, 0x100b, Some(0x4008))] {
            let folded = loaded_target_slot(&blocks[0], op).map(|slot| slot.offset);
            assert_eq!((sites[&instruction].slot, folded), (slot, slot));
        }
        let after_calls = loaded_target_slot(&blocks[0], 5).map(|slot| slot.offset);
        assert_eq!((sites[&0x1011].slot, after_calls), (None, None));
    }

    #[test]
    fn source_register_geometry_is_copied_without_downstream_reconstruction() {
        let eax = RegisterStorage { offset: 0, size: 4 };
        let rax = RegisterStorage { offset: 0, size: 8 };
        let mut arch = ArchSpec::new("x86-64");
        arch.add_register(RegisterDef::sub(" EAX ", 0, 4, "RAX"));
        arch.add_register(RegisterDef::new("RAX", 0, 8));

        let absent = context_of(&arch);
        assert!(absent.register_projection(register_storage(0, 4)).is_none());
        assert_eq!(
            absent.register_geometry_state(),
            MachineRegisterGeometryState::Unavailable
        );
        assert_eq!(
            absent.register_storage(" eax "),
            Some(register_storage(0, 4))
        );

        let mut invalid_empty = ArchSpec::new("invalid-empty-geometry");
        invalid_empty.add_register(RegisterDef::new("broken", 0, 0));
        let invalid_empty = context_of(&invalid_empty);
        assert_eq!(
            invalid_empty.register_geometry_state(),
            MachineRegisterGeometryState::Malformed
        );

        arch.register_projections = vec![
            RegisterProjection {
                written: eax,
                disposition: RegisterProjectionDisposition::Bound {
                    carrier: rax,
                    slice: r2il::RegisterBitSlice {
                        lsb_bit_offset: 0,
                        size_bits: 32,
                    },
                },
            },
            RegisterProjection {
                written: rax,
                disposition: RegisterProjectionDisposition::Bound {
                    carrier: rax,
                    slice: r2il::RegisterBitSlice {
                        lsb_bit_offset: 0,
                        size_bits: 64,
                    },
                },
            },
        ];
        let bound = context_of(&arch);
        assert_eq!(
            bound.register_geometry_state(),
            MachineRegisterGeometryState::Available
        );
        for projection in &arch.register_projections {
            let written = register_storage(projection.written.offset, projection.written.size);
            assert_eq!(bound.register_projection(written), Some(projection));
        }

        for projection in &mut arch.register_projections {
            projection.disposition = RegisterProjectionDisposition::Refused {
                reason: RegisterProjectionRefusal::MissingRegisterEndianness,
            };
        }
        let refused = context_of(&arch);
        assert_eq!(
            refused.register_geometry_state(),
            MachineRegisterGeometryState::Available
        );

        arch.register_projections[1].disposition = RegisterProjectionDisposition::Bound {
            carrier: rax,
            slice: r2il::RegisterBitSlice {
                lsb_bit_offset: 0,
                size_bits: 64,
            },
        };
        let malformed = context_of(&arch);
        assert_eq!(
            malformed.register_geometry_state(),
            MachineRegisterGeometryState::Malformed
        );
        assert_eq!(malformed.register_projection(register_storage(0, 4)), None);
    }

    #[test]
    fn source_register_geometry_caches_canonical_observed_lane_projections() {
        let q0 = RegisterStorage {
            offset: 0x5000,
            size: 16,
        };
        let s0 = RegisterStorage {
            offset: 0x5000,
            size: 4,
        };
        let q4 = RegisterStorage {
            offset: 0x5040,
            size: 16,
        };
        let b4 = RegisterStorage {
            offset: 0x5040,
            size: 1,
        };
        let mut arch = ArchSpec::new("aarch64-vector-lanes");
        for (name, storage) in [("q0", q0), ("s0", s0), ("q4", q4), ("b4", b4)] {
            arch.add_register(RegisterDef::new(name, storage.offset, storage.size));
        }
        arch.register_projections = vec![
            RegisterProjection {
                written: s0,
                disposition: RegisterProjectionDisposition::Bound {
                    carrier: q0,
                    slice: r2il::RegisterBitSlice {
                        lsb_bit_offset: 0,
                        size_bits: 32,
                    },
                },
            },
            RegisterProjection {
                written: q0,
                disposition: RegisterProjectionDisposition::Bound {
                    carrier: q0,
                    slice: r2il::RegisterBitSlice {
                        lsb_bit_offset: 0,
                        size_bits: 128,
                    },
                },
            },
            RegisterProjection {
                written: b4,
                disposition: RegisterProjectionDisposition::Bound {
                    carrier: q4,
                    slice: r2il::RegisterBitSlice {
                        lsb_bit_offset: 0,
                        size_bits: 8,
                    },
                },
            },
            RegisterProjection {
                written: q4,
                disposition: RegisterProjectionDisposition::Bound {
                    carrier: q4,
                    slice: r2il::RegisterBitSlice {
                        lsb_bit_offset: 0,
                        size_bits: 128,
                    },
                },
            },
        ];
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Copy {
            dst: Varnode::register(0x5004, 4),
            src: Varnode::constant(1, 4),
        });
        block.push(R2ILOp::Copy {
            dst: Varnode::register(0x5041, 1),
            src: Varnode::constant(1, 1),
        });

        let context =
            SourceMachineContext::from_blocks(&[block], Some(&crate::Arch::from(arch.clone())));
        assert_eq!(
            context
                .register_projection(register_storage(0x5004, 4))
                .map(|projection| projection.disposition),
            Some(RegisterProjectionDisposition::Bound {
                carrier: q0,
                slice: r2il::RegisterBitSlice {
                    lsb_bit_offset: 32,
                    size_bits: 32,
                },
            })
        );
        assert_eq!(
            context
                .register_projection(register_storage(0x5041, 1))
                .map(|projection| projection.disposition),
            Some(RegisterProjectionDisposition::Bound {
                carrier: q4,
                slice: r2il::RegisterBitSlice {
                    lsb_bit_offset: 8,
                    size_bits: 8,
                },
            })
        );
    }

    /// The architecture's return registers name no result: under no model the result is
    /// unproven, never carried (S34).
    #[test]
    fn no_model_names_no_result_carrier() {
        let mut arch = ArchSpec::new("x");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("r0", 0, 8));
        arch.return_registers = vec![RegisterDef::new("r0", 0, 8)];
        let context = SourceMachineContext::from_blocks(&[], Some(&crate::Arch::from(arch)));
        assert_eq!(context.result_slot(), None);
        assert_eq!(context.return_value_carrier(), None);
        assert!(
            context
                .call_clobbered_carriers()
                .contains(&register_storage(0, 8))
        );
    }

    #[test]
    fn a_register_is_named_by_its_storage() {
        let mut arch = ArchSpec::new("AARCH64:LE:64:v8A");
        arch.addr_size = 8;
        arch.add_space(AddressSpace::ram(8));
        for (index, name) in ["x0", "x1", "x2"].into_iter().enumerate() {
            arch.add_register(RegisterDef::new(name, index as u64 * 8, 8));
        }
        let slots = r2source::convention::testing::model(r2source::ConventionId::Aapcs64)
            .arguments(
                r2source::convention::SlotClass::Integer,
                [
                    register_storage(0, 8),
                    register_storage(8, 8),
                    register_storage(16, 8),
                ],
            )
            .result(
                r2source::convention::SlotClass::Integer,
                register_storage(0, 8),
            )
            .conventions();

        let context = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            None,
            SourceMachineRoles::default(),
            Some(slots),
            Vec::new(),
        );

        assert_eq!(
            context.register_name(register_storage(8, 8)).as_deref(),
            Some("x1")
        );
    }

    #[test]
    fn function_interface_rejects_overlapping_parameter_aliases() {
        assert_eq!(
            SourceFunctionInterface::new(
                b"overlapping-register-interface".to_vec(),
                r2source::ConventionId::SysVAmd64,
                [
                    SourceAbiParameterSpec::new(
                        0,
                        register_storage(0, 8),
                        r2source::SourceSlot::integer(0)
                    ),
                    SourceAbiParameterSpec::new(
                        1,
                        register_storage(4, 4),
                        r2source::SourceSlot::integer(1)
                    ),
                ],
                SourceFunctionReturn::Void,
                [],
            ),
            Err(SourceFunctionInterfaceError::OverlappingRegisterStorages)
        );
    }

    #[test]
    fn exact_function_interface_retains_local_and_parameter_home_roles() {
        let parameter_storage = register_storage(0, 8);
        let base_storage = register_storage(64, 8);
        let interface = SourceFunctionInterface::new_exact(
            b"exact-stack-slot-roles".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [SourceAbiParameterSpec::new(
                0,
                parameter_storage,
                r2source::SourceSlot::integer(0),
            )],
            SourceFunctionReturn::Void,
            [
                SourceStackSlotSpec::new_local(
                    StackAddressBase::FramePointer,
                    base_storage,
                    -16,
                    8,
                ),
                SourceStackSlotSpec::new_parameter_home(
                    StackAddressBase::FramePointer,
                    base_storage,
                    -8,
                    8,
                    0,
                    parameter_storage,
                ),
            ],
        )
        .expect("classified stack-slot roles are exact");

        assert!(interface.stack_slot_roles_complete());
        assert_eq!(
            interface.stack_slots()[0].role(),
            SourceStackSlotRole::Local
        );
        assert_eq!(
            interface.stack_slots()[1].role(),
            SourceStackSlotRole::ParameterHome {
                parameter_index: 0,
                home_storage: parameter_storage,
            }
        );
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Return {
            target: Varnode::constant(0, 8),
        });
        let artifact =
            crate::SsaArtifact::for_decompile_with_interface(&[block], None, interface.clone())
                .expect("SSA artifact retains the exact source interface");
        assert_eq!(
            artifact.machine_context().function_interface(),
            Some(&interface)
        );

        let compatibility = SourceFunctionInterface::new(
            b"compatibility-stack-slot".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [SourceAbiParameterSpec::new(
                0,
                parameter_storage,
                r2source::SourceSlot::integer(0),
            )],
            SourceFunctionReturn::Void,
            [SourceStackSlotSpec::new(
                StackAddressBase::FramePointer,
                base_storage,
                -8,
                8,
            )],
        )
        .expect("unclassified compatibility resource remains representable");
        assert!(!compatibility.stack_slot_roles_complete());
        assert_eq!(
            compatibility.stack_slots()[0].role(),
            SourceStackSlotRole::UnclassifiedResource
        );
    }

    #[test]
    fn stack_pointer_binding_is_explicit_disjoint_and_matches_stack_resources() {
        let parameter = register_storage(0, 8);
        let result = register_storage(8, 8);
        let stack_pointer = register_storage(64, 8);
        let frame_pointer = register_storage(72, 8);
        let return_address = register_storage(80, 8);
        let unbound = |slots| {
            SourceFunctionInterface::new_exact(
                b"typed-stack-pointer".to_vec(),
                r2source::ConventionId::SysVAmd64,
                [SourceAbiParameterSpec::new(
                    0,
                    parameter,
                    r2source::SourceSlot::integer(0),
                )],
                SourceFunctionReturn::Register { storage: result },
                slots,
            )
        };
        let build = |slots| {
            unbound(slots)
                .and_then(|interface| interface.with_return_address_storage(return_address))
        };

        assert_eq!(
            unbound(Vec::new())
                .and_then(|interface| interface.with_return_address_storage(parameter)),
            Err(SourceFunctionInterfaceError::InvalidReturnAddressStorage)
        );
        assert_eq!(
            unbound(Vec::new()).and_then(|interface| interface.with_return_address_storage(result)),
            Err(SourceFunctionInterfaceError::InvalidReturnAddressStorage)
        );
        assert_eq!(
            unbound(vec![SourceStackSlotSpec::new_local(
                StackAddressBase::FramePointer,
                frame_pointer,
                -8,
                8,
            )])
            .and_then(|interface| interface.with_return_address_storage(frame_pointer)),
            Err(SourceFunctionInterfaceError::InvalidReturnAddressStorage)
        );
        assert_eq!(
            unbound(vec![SourceStackSlotSpec::new_local(
                StackAddressBase::StackPointer,
                stack_pointer,
                0,
                8,
            )])
            .and_then(|interface| interface.with_return_address_storage(stack_pointer)),
            Err(SourceFunctionInterfaceError::InvalidReturnAddressStorage)
        );

        let slotless = build(Vec::new())
            .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
            .expect("slotless interfaces still carry exit machine state");
        assert_eq!(slotless.stack_pointer_storage(), Some(stack_pointer));

        let frame_only = build(vec![SourceStackSlotSpec::new_local(
            StackAddressBase::FramePointer,
            frame_pointer,
            -8,
            8,
        )])
        .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
        .expect("frame-pointer resources are disjoint from the stack pointer");
        assert_eq!(frame_only.stack_pointer_storage(), Some(stack_pointer));

        let mixed = build(vec![
            SourceStackSlotSpec::new_local(StackAddressBase::FramePointer, frame_pointer, -8, 8),
            SourceStackSlotSpec::new_local(StackAddressBase::StackPointer, stack_pointer, 0, 8),
        ])
        .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
        .expect("mixed bases retain the exact stack-pointer carrier");
        assert_eq!(mixed.stack_pointer_storage(), Some(stack_pointer));

        assert_eq!(
            build(vec![SourceStackSlotSpec::new_local(
                StackAddressBase::StackPointer,
                stack_pointer,
                0,
                8,
            )])
            .and_then(|interface| {
                interface.with_stack_pointer_storage(register_storage(88, 8))
            }),
            Err(SourceFunctionInterfaceError::InvalidStackPointerStorage)
        );
        assert_eq!(
            build(Vec::new()).and_then(|interface| interface.with_stack_pointer_storage(parameter)),
            Err(SourceFunctionInterfaceError::InvalidStackPointerStorage)
        );
        assert_eq!(
            build(vec![SourceStackSlotSpec::new_local(
                StackAddressBase::FramePointer,
                frame_pointer,
                -8,
                8,
            )])
            .and_then(|interface| interface.with_stack_pointer_storage(frame_pointer)),
            Err(SourceFunctionInterfaceError::InvalidStackPointerStorage)
        );
    }

    #[test]
    fn exact_machine_interface_requires_declared_full_width_ra_and_sp() {
        let stack_pointer = register_storage(64, 8);
        let return_address = register_storage(80, 8);
        let make = || {
            SourceFunctionInterface::new_exact(
                b"exact-machine-roles".to_vec(),
                r2source::ConventionId::SysVAmd64,
                [],
                SourceFunctionReturn::Void,
                [],
            )
            .expect("exact interface")
        };
        let mut arch = ArchSpec::new("exact-machine-roles");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("sp", stack_pointer.offset, 8));
        arch.add_register(RegisterDef::new("lr", return_address.offset, 8));

        let without_roles = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(make()),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(!without_roles.abi_model().machine_carriers_are_coherent());

        let return_only = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(
                make()
                    .with_return_address_storage(return_address)
                    .expect("return-address role"),
            ),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(!return_only.abi_model().machine_carriers_are_coherent());

        let complete = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(
                make()
                    .with_return_address_storage(return_address)
                    .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
                    .expect("exact machine roles"),
            ),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(all_abi_questions_coherent(complete.abi_model()));

        let compatibility = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(
                SourceFunctionInterface::new(
                    b"compatibility-machine-roles".to_vec(),
                    r2source::ConventionId::SysVAmd64,
                    [],
                    SourceFunctionReturn::Void,
                    [],
                )
                .and_then(|interface| interface.with_return_address_storage(return_address))
                .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
                .expect("compatibility interface remains representable for refusal diagnostics"),
            ),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        // A plain interface names its return-address and stack-pointer
        // carriers truthfully, and it declares no stack slots at all, so there
        // is no frame geometry for it to be wrong about either.
        assert!(all_abi_questions_coherent(compatibility.abi_model()));

        let narrow_stack_pointer = register_storage(96, 4);
        arch.add_register(RegisterDef::new("narrow_sp", 96, 4));
        let narrow = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(
                make()
                    .with_return_address_storage(return_address)
                    .and_then(|interface| {
                        interface.with_stack_pointer_storage(narrow_stack_pointer)
                    })
                    .expect("standalone binding is architecture-independent"),
            ),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(!narrow.abi_model().machine_carriers_are_coherent());

        let subregister_stack_pointer = register_storage(104, 8);
        arch.add_register(RegisterDef::sub("sp_alias", 104, 8, "missing_sp_parent"));
        let subregister_sp = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(
                make()
                    .with_return_address_storage(return_address)
                    .and_then(|interface| {
                        interface.with_stack_pointer_storage(subregister_stack_pointer)
                    })
                    .expect("standalone binding cannot inspect ArchSpec parentage"),
            ),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(!subregister_sp.abi_model().machine_carriers_are_coherent());

        let subregister_return_address = register_storage(112, 8);
        arch.add_register(RegisterDef::sub("lr_alias", 112, 8, "missing_lr_parent"));
        let subregister_ra = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(
                make()
                    .with_return_address_storage(subregister_return_address)
                    .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
                    .expect("standalone binding cannot inspect ArchSpec parentage"),
            ),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(!subregister_ra.abi_model().machine_carriers_are_coherent());
    }

    #[test]
    fn exact_stacked_return_requires_matching_registers_and_byte_ram() {
        let stack_pointer = register_storage(64, 8);
        let return_address = register_storage(80, 8);
        let make = || {
            SourceFunctionInterface::new_exact(
                b"exact-stacked-return".to_vec(),
                r2source::ConventionId::SysVAmd64,
                [],
                SourceFunctionReturn::Void,
                [],
            )
            .and_then(|interface| interface.with_return_address_storage(return_address))
            .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
            .expect("exact machine roles")
        };
        let exact = make()
            .with_exact_stacked_return(0, 8, 8, 8)
            .expect("canonical stacked return");
        let mut arch = ArchSpec::new("exact-stacked-return");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("source-ra", return_address.offset, 8));
        arch.add_register(RegisterDef::new("source-sp", stack_pointer.offset, 8));
        arch.add_space(AddressSpace::ram(8));

        let coherent = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(exact.clone()),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(all_abi_questions_coherent(coherent.abi_model()));
        assert_eq!(coherent.return_mechanism(), exact.return_mechanism());

        let absent = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(make()),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(all_abi_questions_coherent(absent.abi_model()));
        assert_eq!(absent.return_mechanism(), None);

        let mut subregister = arch.clone();
        subregister.registers.clear();
        subregister.add_register(RegisterDef::sub(
            "source-ra-alias",
            return_address.offset,
            8,
            "untrusted-parent",
        ));
        subregister.add_register(RegisterDef::new("source-sp", stack_pointer.offset, 8));
        let context = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(subregister.clone())),
            Some(exact.clone()),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(!context.abi_model().machine_carriers_are_coherent());

        let mut wrong_machine_width = arch.clone();
        wrong_machine_width.addr_size = 4;
        wrong_machine_width.spaces.clear();
        wrong_machine_width.add_space(AddressSpace::ram(4));
        let context = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(wrong_machine_width.clone())),
            Some(exact.clone()),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(!context.abi_model().machine_carriers_are_coherent());

        let mut word_addressed = arch.clone();
        word_addressed.spaces[0].word_size = 2;
        let context = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(word_addressed.clone())),
            Some(exact.clone()),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(!context.abi_model().machine_carriers_are_coherent());

        let mut wrong_ram_width = arch;
        wrong_ram_width.spaces[0].addr_size = 4;
        let context = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(wrong_ram_width.clone())),
            Some(exact),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(!context.abi_model().machine_carriers_are_coherent());
    }

    #[test]
    fn exact_machine_interface_requires_top_level_address_width_frame_pointer() {
        let stack_pointer = register_storage(64, 8);
        let frame_pointer = register_storage(72, 8);
        let return_address = register_storage(80, 8);
        let make_explicit = |frame_pointer| {
            SourceFunctionInterface::new_exact(
                b"exact-machine-frame-pointer".to_vec(),
                r2source::ConventionId::SysVAmd64,
                [],
                SourceFunctionReturn::Void,
                [],
            )
            .and_then(|interface| interface.with_return_address_storage(return_address))
            .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
            .and_then(|interface| interface.with_frame_pointer_storage(frame_pointer))
            .expect("exact disjoint frame carriers")
        };
        let make_slot_derived = |frame_pointer, stack_pointer, return_address| {
            SourceFunctionInterface::new_exact(
                b"slot-derived-machine-frame-pointer".to_vec(),
                r2source::ConventionId::SysVAmd64,
                [],
                SourceFunctionReturn::Void,
                [SourceStackSlotSpec::new_local(
                    StackAddressBase::FramePointer,
                    frame_pointer,
                    -8,
                    8,
                )],
            )
            .and_then(|interface| interface.with_return_address_storage(return_address))
            .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
            .expect("exact slot-derived frame carriers")
        };
        let mut arch = ArchSpec::new("exact-machine-frame-pointer");
        arch.addr_size = 8;
        arch.add_register(RegisterDef::new("sp", stack_pointer.offset, 8));
        arch.add_register(RegisterDef::new("fp", frame_pointer.offset, 8));
        arch.add_register(RegisterDef::new("lr", return_address.offset, 8));

        let coherent = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(make_explicit(frame_pointer)),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(all_abi_questions_coherent(coherent.abi_model()));
        assert_eq!(
            coherent.abi_model().frame_pointer_storage(),
            Some(frame_pointer)
        );

        let slot_derived = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(make_slot_derived(
                frame_pointer,
                stack_pointer,
                return_address,
            )),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(all_abi_questions_coherent(slot_derived.abi_model()));
        assert_eq!(
            slot_derived.abi_model().frame_pointer_storage(),
            Some(frame_pointer)
        );

        let absent = SourceFunctionInterface::new_exact(
            b"absent-machine-frame-pointer".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            [],
        )
        .and_then(|interface| interface.with_return_address_storage(return_address))
        .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
        .expect("frame-pointer absence remains representable");
        let absent = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(absent),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(all_abi_questions_coherent(absent.abi_model()));
        assert_eq!(absent.abi_model().frame_pointer_storage(), None);

        let narrow_stack_pointer = register_storage(88, 4);
        let narrow_frame_pointer = register_storage(92, 4);
        let narrow_return_address = register_storage(96, 4);
        arch.add_register(RegisterDef::new(
            "narrow_fp",
            narrow_frame_pointer.offset,
            narrow_frame_pointer.size,
        ));
        arch.add_register(RegisterDef::new(
            "narrow_sp",
            narrow_stack_pointer.offset,
            narrow_stack_pointer.size,
        ));
        arch.add_register(RegisterDef::new(
            "narrow_lr",
            narrow_return_address.offset,
            narrow_return_address.size,
        ));
        let narrow_interface = SourceFunctionInterface::new_exact(
            b"narrow-machine-frame-pointer".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            [SourceStackSlotSpec::new_local(
                StackAddressBase::FramePointer,
                narrow_frame_pointer,
                -8,
                4,
            )],
        )
        .and_then(|interface| interface.with_return_address_storage(narrow_return_address))
        .and_then(|interface| interface.with_stack_pointer_storage(narrow_stack_pointer))
        .expect("source-width-coherent narrow carriers remain representable");
        let narrow = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(narrow_interface),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(!narrow.abi_model().machine_carriers_are_coherent());
        assert!(!narrow.abi_model().frame_geometry_is_coherent());

        let subregister_frame_pointer = register_storage(104, 8);
        arch.add_register(RegisterDef::sub(
            "fp_alias",
            subregister_frame_pointer.offset,
            subregister_frame_pointer.size,
            "missing_fp_parent",
        ));
        let subregister = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(make_slot_derived(
                subregister_frame_pointer,
                stack_pointer,
                return_address,
            )),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(!subregister.abi_model().machine_carriers_are_coherent());
        assert!(!subregister.abi_model().frame_geometry_is_coherent());

        assert!(!is_exact_top_level_address_register(
            &crate::Arch::from(arch.clone()),
            CanonicalStorageId {
                space: CanonicalStorageSpace::Ram,
                offset: frame_pointer.offset,
                size: frame_pointer.size,
            },
            8,
        ));

        let overlapping = SourceFunctionInterface::new_exact(
            b"overlapping-machine-frame-pointer".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [SourceAbiParameterSpec::new(
                0,
                frame_pointer,
                r2source::SourceSlot::integer(0),
            )],
            SourceFunctionReturn::Void,
            [SourceStackSlotSpec::new_local(
                StackAddressBase::FramePointer,
                frame_pointer,
                -8,
                8,
            )],
        )
        .and_then(|interface| interface.with_return_address_storage(return_address))
        .and_then(|interface| interface.with_stack_pointer_storage(stack_pointer))
        .expect("representable overlapping source carrier");
        let overlapping = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(overlapping),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        // The frame-pointer slots name a base the interface cannot resolve to
        // a carrier, so the frame's geometry is unknown. Parameter 0 still
        // arrives in a real register, which is a different question.
        assert!(!overlapping.abi_model().frame_geometry_is_coherent());
    }

    #[test]
    fn exact_function_interface_rejects_malformed_parameter_homes() {
        let parameter_storage = register_storage(0, 8);
        let base_storage = register_storage(64, 8);
        let build = |slots| {
            SourceFunctionInterface::new_exact(
                b"malformed-stack-slot-role".to_vec(),
                r2source::ConventionId::SysVAmd64,
                [SourceAbiParameterSpec::new(
                    0,
                    parameter_storage,
                    r2source::SourceSlot::integer(0),
                )],
                SourceFunctionReturn::Void,
                slots,
            )
        };

        assert_eq!(
            build(vec![SourceStackSlotSpec::new(
                StackAddressBase::FramePointer,
                base_storage,
                -8,
                8,
            )]),
            Err(SourceFunctionInterfaceError::InvalidStackSlotRole)
        );
        assert_eq!(
            build(vec![SourceStackSlotSpec::new_parameter_home(
                StackAddressBase::FramePointer,
                base_storage,
                -8,
                8,
                1,
                parameter_storage,
            )]),
            Err(SourceFunctionInterfaceError::InvalidStackSlotRole)
        );
        assert_eq!(
            build(vec![SourceStackSlotSpec::new_parameter_home(
                StackAddressBase::FramePointer,
                base_storage,
                -8,
                8,
                0,
                register_storage(8, 8),
            )]),
            Err(SourceFunctionInterfaceError::InvalidStackSlotRole)
        );
        assert_eq!(
            build(vec![
                SourceStackSlotSpec::new_parameter_home(
                    StackAddressBase::FramePointer,
                    base_storage,
                    -8,
                    8,
                    0,
                    parameter_storage,
                ),
                SourceStackSlotSpec::new_parameter_home(
                    StackAddressBase::StackPointer,
                    register_storage(72, 8),
                    -8,
                    8,
                    0,
                    parameter_storage,
                ),
            ]),
            Err(SourceFunctionInterfaceError::InvalidStackSlotRole)
        );
    }

    fn demo_struct_type_graph() -> SourceTypeGraph {
        let members = (0..14).map(|index| {
            SourceAggregateMember::new(
                index,
                1,
                u64::from(index) * 32,
                32,
                format!("member_{index}"),
            )
        });
        SourceTypeGraph::new(
            [
                SourceType::new(0, SourceTypeKind::Struct { aggregate_id: 0 }, 56 * 8, 32),
                SourceType::new(1, SourceTypeKind::SignedInteger, 32, 32),
                SourceType::new(
                    2,
                    SourceTypeKind::Pointer {
                        target_type_id: 0,
                        const_target: false,
                    },
                    64,
                    64,
                ),
            ],
            [SourceAggregateLayout::new(
                0,
                0,
                56 * 8,
                32,
                "DemoStruct",
                members,
            )],
        )
        .expect("valid exact DemoStruct graph")
    }

    #[test]
    fn function_interface_retains_exact_logical_type_graph() {
        // An `int` aligned to two bytes is m68k's; one aligned to eight, in
        // four bytes, is no C object anywhere.
        assert!(
            SourceTypeGraph::new(
                [SourceType::new(0, SourceTypeKind::SignedInteger, 32, 16)],
                [],
            )
            .is_ok()
        );
        assert_eq!(
            SourceTypeGraph::new(
                [SourceType::new(0, SourceTypeKind::SignedInteger, 32, 64)],
                [],
            ),
            Err(SourceTypeGraphError::InvalidType)
        );
        let pointer32 = SourceTypeGraph::new(
            [
                SourceType::new(0, SourceTypeKind::Struct { aggregate_id: 0 }, 32, 32),
                SourceType::new(1, SourceTypeKind::SignedInteger, 32, 32),
                SourceType::new(
                    2,
                    SourceTypeKind::Pointer {
                        target_type_id: 0,
                        const_target: false,
                    },
                    32,
                    32,
                ),
            ],
            [SourceAggregateLayout::new(
                0,
                0,
                32,
                32,
                "OneField",
                [SourceAggregateMember::new(0, 1, 0, 32, "value")],
            )],
        )
        .expect("valid 32-bit pointer graph");
        assert!(pointer32.validates_pointer_width(32));
        assert!(!pointer32.validates_pointer_width(64));
        let parameters = [
            SourceAbiParameterSpec::new(
                0,
                register_storage(0, 8),
                r2source::SourceSlot::integer(0),
            ),
            SourceAbiParameterSpec::new(
                1,
                register_storage(8, 8),
                r2source::SourceSlot::integer(1),
            ),
            SourceAbiParameterSpec::new(
                2,
                register_storage(16, 8),
                r2source::SourceSlot::integer(2),
            ),
        ];
        let low_i32 = SourceCarrierProjection::new(SourceCarrierKind::LowBits, 0, 32);
        let interface = SourceFunctionInterface::new_with_logical_types(
            b"exact-type-layout".to_vec(),
            r2source::ConventionId::SysVAmd64,
            parameters,
            SourceFunctionReturn::Register {
                storage: register_storage(24, 8),
            },
            [],
            [
                Some(SourceLogicalValue::new(
                    2,
                    SourceCarrierProjection::new(SourceCarrierKind::Full, 0, 64),
                )),
                Some(SourceLogicalValue::new(1, low_i32)),
                Some(SourceLogicalValue::new(1, low_i32)),
            ],
            Some(SourceLogicalValue::new(1, low_i32)),
            Some(demo_struct_type_graph()),
        )
        .expect("valid exact logical interface");

        assert_eq!(
            interface.schema_version(),
            SOURCE_FUNCTION_INTERFACE_SCHEMA_VERSION
        );
        assert_eq!(
            interface
                .parameter_logical_value(0)
                .expect("placed")
                .type_id(),
            2
        );
        assert_eq!(
            interface
                .parameter_logical_value(1)
                .expect("placed")
                .carrier()
                .kind(),
            SourceCarrierKind::LowBits
        );
        let graph = interface.type_graph().expect("retained exact graph");
        assert_eq!(graph.schema_version(), SOURCE_TYPE_GRAPH_SCHEMA_VERSION);
        assert_eq!(graph.types().len(), 3);
        assert_eq!(graph.aggregates()[0].name(), "DemoStruct");
        assert_eq!(graph.aggregates()[0].members()[2].offset_bits(), 8 * 8);
        assert_eq!(graph.aggregates()[0].members()[13].offset_bits(), 52 * 8);

        let invalid = SourceFunctionInterface::new_with_logical_types(
            b"exact-type-layout".to_vec(),
            r2source::ConventionId::SysVAmd64,
            parameters,
            SourceFunctionReturn::Register {
                storage: register_storage(24, 8),
            },
            [],
            [
                Some(SourceLogicalValue::new(
                    2,
                    SourceCarrierProjection::new(SourceCarrierKind::Full, 0, 64),
                )),
                Some(SourceLogicalValue::new(
                    1,
                    SourceCarrierProjection::new(SourceCarrierKind::Full, 0, 32),
                )),
                Some(SourceLogicalValue::new(1, low_i32)),
            ],
            Some(SourceLogicalValue::new(1, low_i32)),
            Some(demo_struct_type_graph()),
        );
        assert!(matches!(
            invalid,
            Err(SourceFunctionInterfaceError::InvalidLogicalTypes { .. })
        ));
    }

    #[test]
    fn function_interface_accepts_exact_unsigned_byte_pointee() {
        let graph = SourceTypeGraph::new(
            [
                SourceType::new(0, SourceTypeKind::UnsignedInteger, 8, 8),
                SourceType::new(
                    1,
                    SourceTypeKind::Pointer {
                        target_type_id: 0,
                        const_target: false,
                    },
                    64,
                    64,
                ),
                SourceType::new(2, SourceTypeKind::UnsignedInteger, 64, 64),
            ],
            [],
        )
        .expect("unsigned-byte pointer graph");
        let full64 = SourceCarrierProjection::new(SourceCarrierKind::Full, 0, 64);
        let interface = SourceFunctionInterface::new_exact_with_logical_types(
            b"fnv-u8-pointer-revision".to_vec(),
            r2source::ConventionId::Aapcs64,
            [
                SourceAbiParameterSpec::new(
                    0,
                    register_storage(0, 8),
                    r2source::SourceSlot::integer(0),
                ),
                SourceAbiParameterSpec::new(
                    1,
                    register_storage(8, 8),
                    r2source::SourceSlot::integer(1),
                ),
            ],
            SourceFunctionReturn::Register {
                storage: register_storage(0, 8),
            },
            [],
            [
                Some(SourceLogicalValue::new(1, full64)),
                Some(SourceLogicalValue::new(2, full64)),
            ],
            Some(SourceLogicalValue::new(2, full64)),
            Some(graph),
        )
        .expect("exact FNV logical interface");

        let graph = interface.type_graph().expect("logical graph");
        assert_eq!(
            graph.types()[1].kind(),
            SourceTypeKind::Pointer {
                target_type_id: 0,
                const_target: false
            }
        );
        assert_eq!(graph.types()[0].kind(), SourceTypeKind::UnsignedInteger);
    }

    #[test]
    fn source_type_graph_accepts_pointer_to_pointer() {
        let graph = SourceTypeGraph::new(
            [
                SourceType::new(0, SourceTypeKind::SignedInteger, 8, 8),
                SourceType::new(
                    1,
                    SourceTypeKind::Pointer {
                        target_type_id: 0,
                        const_target: false,
                    },
                    64,
                    64,
                ),
                SourceType::new(
                    2,
                    SourceTypeKind::Pointer {
                        target_type_id: 1,
                        const_target: false,
                    },
                    64,
                    64,
                ),
            ],
            [],
        )
        .expect("char ** is a well formed source type");
        assert_eq!(
            graph.types()[2].kind(),
            SourceTypeKind::Pointer {
                target_type_id: 1,
                const_target: false
            }
        );
        assert!(graph.validates_pointer_width(64));
    }

    #[test]
    fn source_type_graph_rejects_pointer_to_absent_target() {
        assert_eq!(
            SourceTypeGraph::new(
                [SourceType::new(
                    0,
                    SourceTypeKind::Pointer {
                        target_type_id: 1,
                        const_target: false
                    },
                    64,
                    64,
                )],
                [],
            ),
            Err(SourceTypeGraphError::InvalidType)
        );
    }

    #[test]
    fn callsite_interface_rejects_bad_order_and_overlap() {
        let identity = SourceCallSiteIdentity::new(
            0x1000,
            CanonicalStorageId {
                space: CanonicalStorageSpace::Ram,
                offset: 0x2000,
                size: 8,
            },
        );
        assert_eq!(
            SourceCallSiteInterface::new(
                b"call-revision".to_vec(),
                identity,
                true,
                r2source::ConventionId::SysVAmd64,
                [SourceCallArgumentSpec::new(1, register_storage(0, 8))],
                false,
                SourceCallResult::Void,
            ),
            Err(SourceCallSiteInterfaceError::InvalidArgumentOrder)
        );
        assert_eq!(
            SourceCallSiteInterface::new(
                b"call-revision".to_vec(),
                identity,
                true,
                r2source::ConventionId::SysVAmd64,
                [
                    SourceCallArgumentSpec::new(0, register_storage(0, 8)),
                    SourceCallArgumentSpec::new(1, register_storage(4, 8)),
                ],
                false,
                SourceCallResult::Void,
            ),
            Err(SourceCallSiteInterfaceError::OverlappingRegisterStorages)
        );
    }

    #[test]
    fn raw_call_sites_are_keyed_by_the_instruction_they_were_lifted_from() {
        let low_target = Varnode::ram(0x3000, 8);
        let high_target = Varnode::ram(0x4000, 8);
        let indirect_target = Varnode::register(0x18, 8);
        let mut high = R2ILBlock::new(0x2000, 4);
        high.push(R2ILOp::Call {
            target: high_target.clone(),
        });
        high.stamp_instruction(0, 0x2000);
        high.push(R2ILOp::CallInd {
            target: indirect_target.clone(),
        });
        high.stamp_instruction(1, 0x2002);
        let mut low = R2ILBlock::new(0x1000, 4);
        low.push(R2ILOp::Call {
            target: low_target.clone(),
        });
        low.stamp_instruction(0, 0x1000);
        // A transfer nothing lifted from an instruction is nobody's call site.
        low.push(R2ILOp::Call {
            target: low_target.clone(),
        });

        let context = SourceMachineContext::from_blocks(&[high, low], None);
        assert_eq!(
            context.raw_call_site_at(0x1000),
            Some(SourceCallSiteIdentity::new(
                0x1000,
                CanonicalStorageId::from_varnode(&low_target),
            ))
        );
        assert_eq!(
            context.raw_call_site_at(0x2000),
            Some(SourceCallSiteIdentity::new(
                0x2000,
                CanonicalStorageId::from_varnode(&high_target),
            ))
        );
        assert_eq!(
            context.raw_call_site_at(0x2002),
            Some(SourceCallSiteIdentity::new(
                0x2002,
                CanonicalStorageId::from_varnode(&indirect_target),
            ))
        );
        assert_eq!(context.raw_call_sites().len(), 3);
    }

    #[test]
    fn an_instruction_lifting_to_two_transfers_is_no_call_site() {
        let target = Varnode::ram(0x3000, 8);
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Call {
            target: target.clone(),
        });
        block.stamp_instruction(0, 0x1000);
        block.push(R2ILOp::Call { target });
        block.stamp_instruction(1, 0x1000);
        let context = SourceMachineContext::from_blocks(&[block], None);
        assert_eq!(context.raw_call_site_at(0x1000), None);
    }

    #[test]
    fn only_an_exact_source_correlated_branch_is_a_tail_call_site() {
        let target = Varnode::constant(0x5000, 8);
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Branch {
            target: target.clone(),
        });
        block.stamp_instruction(0, 0x1000);
        let identity =
            SourceCallSiteIdentity::new(0x1000, CanonicalStorageId::from_varnode(&target));
        let context = SourceMachineContext::from_blocks_with_interfaces_and_tail_calls(
            &[block.clone()],
            None,
            None,
            SourceMachineRoles::default(),
            None,
            Vec::new(),
            vec![identity],
        );
        assert_eq!(context.raw_call_site_at(0x1000), Some(identity));
        assert!(context.is_tail_call_site(identity));

        let wrong_target = SourceCallSiteIdentity::new(
            0x1000,
            CanonicalStorageId {
                offset: 0x5004,
                ..identity.target()
            },
        );
        let unproved = SourceMachineContext::from_blocks_with_interfaces_and_tail_calls(
            &[block],
            None,
            None,
            SourceMachineRoles::default(),
            None,
            Vec::new(),
            vec![wrong_target],
        );
        assert!(unproved.raw_call_sites().is_empty());
        assert!(!unproved.is_tail_call_site(wrong_target));
    }

    #[test]
    fn interface_registers_missing_from_architecture_are_incoherent() {
        let interface = SourceFunctionInterface::new(
            b"missing-register-interface".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [SourceAbiParameterSpec::new(
                0,
                register_storage(0, 8),
                r2source::SourceSlot::integer(0),
            )],
            SourceFunctionReturn::Void,
            [],
        )
        .expect("valid standalone interface");
        let context = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            None,
            Some(interface),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );
        assert!(context.abi_model().is_available());
        assert!(!all_abi_questions_coherent(context.abi_model()));
    }

    #[test]
    fn stack_base_storage_missing_from_architecture_is_incoherent() {
        let interface = SourceFunctionInterface::new(
            b"missing-stack-base-interface".to_vec(),
            r2source::ConventionId::SysVAmd64,
            [],
            SourceFunctionReturn::Void,
            [SourceStackSlotSpec::new(
                StackAddressBase::StackPointer,
                register_storage(52, 4),
                -16,
                4,
            )],
        )
        .expect("valid standalone stack interface");
        let mut arch = ArchSpec::new("stack-base-mismatch-test");
        arch.addr_size = 4;
        arch.add_register(RegisterDef::new("r0", 0, 4));
        let context = SourceMachineContext::from_blocks_with_interfaces(
            &[],
            Some(&crate::Arch::from(arch.clone())),
            Some(interface),
            SourceMachineRoles::default(),
            None,
            Vec::new(),
        );

        assert!(context.abi_model().is_available());
        assert!(!context.abi_model().frame_geometry_is_coherent());
    }

    #[test]
    fn missing_architecture_keeps_typed_sites_but_marks_model_unavailable() {
        let mut block = R2ILBlock::new(0x1000, 4);
        block.push(R2ILOp::Load {
            dst: Varnode::unique(0x10, 4),
            space: SpaceId::Custom(7),
            addr: Varnode::register(0, 8),
            ordering: r2il::AccessOrdering::Plain,
        });
        let context = SourceMachineContext::from_blocks(&[block], None);

        assert!(!context.memory_model().is_available());
        assert!(!context.memory_model().is_coherent());
    }

    #[test]
    fn architecture_snapshot_applies_per_space_endianness() {
        let mut arch = ArchSpec::new("test-be");
        arch.addr_size = 8;
        arch.alignment = 4;
        arch.set_memory_endianness(Endianness::Big);
        let mut custom = AddressSpace::new(SpaceId::Custom(3), "little-data", 4);
        custom.word_size = 2;
        custom.endianness = Some(Endianness::Little);
        arch.add_space(custom);
        let context = context_of(&arch);
        let model = context.memory_model();

        assert!(model.is_available());
        assert!(model.is_coherent());
        assert_eq!(model.default_address_bits(), 64);
        assert_eq!(model.default_endianness(), MachineMemoryEndianness::Big);
        assert_eq!(
            model
                .space(SpaceId::Ram)
                .map(MachineMemorySpace::endianness),
            Some(MachineMemoryEndianness::Big)
        );
        let custom = model.space(SpaceId::Custom(3)).expect("custom space");
        assert_eq!(custom.address_bits(), 32);
        assert_eq!(custom.word_size_bytes(), 2);
        assert_eq!(custom.endianness(), MachineMemoryEndianness::Little);
    }

    #[test]
    fn architecture_snapshot_takes_its_width_from_the_default_space() {
        let mut arch = ArchSpec::new("fallback-address-size");
        arch.addr_size = 1;
        arch.add_register(RegisterDef::new("pc", 0, 8));
        arch.add_space(AddressSpace::new(SpaceId::Custom(9), "fallback", 1));
        arch.add_space(AddressSpace::ram(8));
        let context = context_of(&arch);
        let model = context.memory_model();

        assert_eq!(model.default_address_bits(), 64);
        assert_eq!(
            model
                .space(SpaceId::Custom(9))
                .map(MachineMemorySpace::address_bits),
            Some(64)
        );
        assert_eq!(
            model
                .space(SpaceId::Ram)
                .map(MachineMemorySpace::address_bits),
            Some(64)
        );
    }

    /// Blocks `0x1000` (a call to no printf, then a copy) and `0x1010` (rsi = format, a printf
    /// at `0x1014` when `cited`, then two copies). Returns the context and the blocks.
    fn format_fold_body(cited: bool) -> (SourceMachineContext, Vec<R2ILBlock>) {
        let mut arch = ArchSpec::new("x86-64");
        arch.addr_size = 8;
        for (index, name) in ["rdi", "rsi", "rdx", "rcx"].iter().enumerate() {
            arch.add_register(RegisterDef::new(*name, index as u64 * 8, 8));
        }
        let slot = |index: u64| register_storage(index * 8, 8);
        let copy = |register: u64, value: u64| R2ILOp::Copy {
            dst: Varnode::register(register * 8, 8),
            src: Varnode::constant(value, 8),
        };
        let mut other = R2ILBlock::new(0x1000, 8);
        let target = Varnode::constant(0x2100, 8);
        other.push(R2ILOp::Call { target });
        other.stamp_instruction(0, 0x1000);
        other.push(copy(0, 1));
        other.stamp_instruction(1, 0x1004);
        let mut site = R2ILBlock::new(0x1010, 12);
        let target = Varnode::constant(0x2000, 8);
        for (at, (op, instruction)) in [
            (copy(1, 0x3000), 0x1010),
            (R2ILOp::Call { target }, 0x1014),
            (copy(0, 0), 0x1018),
            (copy(2, 0), 0x1018),
        ]
        .into_iter()
        .enumerate()
        {
            site.push(op);
            site.stamp_instruction(at, instruction);
        }
        let printf = CanonicalStorageId {
            space: CanonicalStorageSpace::Constant,
            offset: 0x2000,
            size: 8,
        };
        let interface = SourceCallSiteInterface::new(
            b"format-fold".to_vec(),
            SourceCallSiteIdentity::new(0x1014, printf),
            true,
            r2source::ConventionId::SysVAmd64,
            [
                SourceCallArgumentSpec::new(0, slot(0)),
                SourceCallArgumentSpec::new(1, slot(1)),
            ],
            true,
            SourceCallResult::Void,
        )
        .expect("exact callsite interface")
        .with_radare2_format_parameter(1)
        .expect("format parameter belongs to the fixed prefix");
        let convention = r2source::convention::testing::model(r2source::ConventionId::SysVAmd64)
            .arguments(r2source::convention::SlotClass::Integer, (0..4).map(slot));
        let blocks = vec![other, site];
        // Unbound, as the function builders fold formats before `bind_call_reads` (D436).
        let mut context =
            SourceMachineContext::from_blocks_with_interfaces_tail_calls_and_terminals(
                &blocks,
                Some(&crate::Arch::from(arch)),
                None,
                SourceMachineRoles::default(),
                Some(convention.killed((0..4).map(slot)).conventions()),
                cited.then_some(interface).into_iter().collect(),
                Vec::new(),
                &BTreeSet::new(),
            );
        context.bind_source_string_literals(&[(0x3000, "%d\n".to_string())]);
        (context, blocks)
    }

    fn format_fold_steps(context: &mut SourceMachineContext, blocks: &[R2ILBlock]) -> usize {
        FORMAT_FOLD_STEPS.with(|steps| steps.set(0));
        context.bind_format_tails(blocks, &[0x3000]);
        FORMAT_FOLD_STEPS.with(std::cell::Cell::get)
    }

    /// D437: a body with no cited printf site folds no operation.
    #[test]
    fn a_body_with_no_format_site_folds_no_operation() {
        let (mut context, blocks) = format_fold_body(false);
        assert_eq!(format_fold_steps(&mut context, &blocks), 0);
        assert_eq!(context.format_tail(0x1014), None);
    }

    /// D437: only the site's block is folded, up to the site, and the site's format is still bound.
    #[test]
    fn the_format_fold_stops_at_the_last_site_of_its_block() {
        let (mut context, blocks) = format_fold_body(true);
        assert_eq!(format_fold_steps(&mut context, &blocks), 1);
        let tail = context
            .format_tail(0x1014)
            .expect("the literal format is folded");
        assert_eq!(tail.count, 1);
    }
}

/// What a callee's body states when it mints no call contract (doc/adr-resolved-bodies.md).
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub(crate) struct CalleeStatement {
    /// The arguments its body proves it takes, a floor where a slot past them may be read.
    pub(crate) arity: crate::SourceArity,
    /// Its result, where the body proves it: an unproven result leaves an exact arity exact.
    pub(crate) result: Option<crate::SourceCallResult>,
    /// The carrier its header spells an unproven result in.
    pub(crate) seed: Option<r2source::SourceResultSeed>,
    /// The typed lanes its body writes a result byte in, where its result is unproven.
    pub(crate) carriers: Option<r2source::SourceResultCarriers>,
    /// What a call reads where the arity is exact and fixed: its parameters' locations (D283).
    pub(crate) reads: Option<Vec<crate::SourceParameterLocation>>,
    /// Each formal's home at the call, holes included, in parameter order (psABI 3.2.3, D546).
    pub(crate) homes: Option<Box<[crate::SourceParameterLocation]>>,
    /// The formals it never reads (D165); none where it may read any register, which bounds no hole.
    pub(crate) ignored: Box<[u32]>,
    /// Past a floor, the argument registers a call may read; `None` where any may be (D669).
    pub(crate) past: Option<Box<[CanonicalStorageId]>>,
}

impl CalleeStatement {
    /// Each callee interface that mints no call contract (an unproven result, or parameters that are
    /// a floor), as a statement.
    pub(crate) fn of(
        interfaces: &BTreeMap<u64, crate::SourceFunctionInterface>,
    ) -> BTreeMap<u64, Self> {
        let unproven = interfaces.iter().filter(|(_, interface)| {
            interface.return_kind() == crate::SourceFunctionReturn::Unproven
                || !interface.arity().is_exact()
        });
        let statements = unproven.map(|(address, interface)| {
            // A statement counts no call's variadic tail, so its parameters are only a floor.
            let arity = match interface.is_variadic() {
                true => crate::SourceArity::AtLeast(interface.parameters().len()),
                false
                    if !interface
                        .arity_floor()
                        .is_some_and(|floor| floor.reads_past()) =>
                {
                    crate::SourceArity::Exact(interface.parameters().len())
                }
                false => interface.arity(),
            };
            let past = interface.may_read_past_with(interface.arity_floor());
            // A pinned floor lists nothing past it, and its unseen reads may be of a hole (D694).
            let unread = |parameter: &&r2source::SourceAbiParameterSpec| {
                past.is_some() && parameter.is_hole()
            };
            (
                *address,
                Self {
                    ignored: (interface.parameters().iter().filter(unread))
                        .map(r2source::SourceAbiParameterSpec::index)
                        .collect(),
                    reads: (interface.bounds_call_reads())
                        .then(|| crate::call_reads::CallReads::callee_locations(interface))
                        .flatten(),
                    homes: (interface.parameters().iter())
                        .map(|parameter| interface.at_call_site(parameter.location()))
                        .collect(),
                    arity,
                    result: match interface.return_kind() {
                        crate::SourceFunctionReturn::Void => Some(crate::SourceCallResult::Void),
                        crate::SourceFunctionReturn::Register { storage } => {
                            Some(crate::SourceCallResult::Register {
                                storage,
                                width: (interface.result_width())
                                    .unwrap_or(crate::SourceResultWidth::whole(storage)),
                            })
                        }
                        crate::SourceFunctionReturn::Pair { low, high } => {
                            Some(crate::SourceCallResult::Pair { low, high })
                        }
                        crate::SourceFunctionReturn::Unproven => None,
                    },
                    seed: interface
                        .unproven_result()
                        .and_then(r2source::SourceUnprovenResult::seed),
                    carriers: interface.result_carriers(),
                    past: past.map(Box::from),
                },
            )
        });
        statements.collect()
    }
}
