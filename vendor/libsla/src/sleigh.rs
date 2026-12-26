use std::borrow::Cow;
use std::collections::BTreeMap;
use std::sync::Once;

use libsla_sys::cxx::{CxxVector, UniquePtr, let_cxx_string};

use crate::opcodes::OpCode;
use libsla_sys::api;
use libsla_sys::rust;
use libsla_sys::sys;

/// Tracks whether the one-time initialization required for libsla has been performed
static LIBSLA_INIT: Once = Once::new();

/// Errors returned by this crate. Note that APIs that may pass through FFI boundaries return
/// [String] since those errors are ultimately serialized anyway.
#[derive(thiserror::Error, Debug)]
pub enum Error {
    #[error("input invalid: {message}")]
    InvalidInput { message: Cow<'static, str> },

    #[error("insufficient data at varnode {0}")]
    InsufficientData(VarnodeData),

    #[error("dependency error: {message} caused by {source}")]
    DependencyError {
        message: Cow<'static, str>,
        source: Box<dyn std::error::Error + Send + Sync>,
    },

    #[error("internal error: {0}")]
    InternalError(String),
}

/// Result returned by Sleigh APIs
pub type Result<T> = std::result::Result<T, Error>;

/// Interface for the Sleigh API. See [GhidraSleigh] for the Ghidra implementation.
pub trait Sleigh {
    /// Get the default address space for code execution
    #[must_use]
    fn default_code_space(&self) -> AddressSpace;

    /// List all available address spaces
    #[must_use]
    fn address_spaces(&self) -> Vec<AddressSpace>;

    /// Get an address space by name (if it exists)
    #[must_use]
    fn address_space_by_name(&self, name: impl AsRef<str>) -> Option<AddressSpace> {
        let name = name.as_ref();
        self.address_spaces()
            .into_iter()
            .find(|addr_space| addr_space.name == name)
    }

    /// Get the [VarnodeData] that represents the named register.
    fn register_from_name(&self, name: impl AsRef<str>) -> Result<VarnodeData>;

    /// Disassemble the instruction at `address` into pcode, in `context`. A decode reads only its
    /// arguments: no earlier decode's context or parse reaches it.
    fn disassemble_pcode(
        &mut self,
        loader: &dyn InstructionLoader,
        address: Address,
        context: &DecodeContext,
    ) -> Result<PcodeDisassembly>;

    /// Disassemble the instruction at `address` into native assembly, in `context`, as
    /// [`Sleigh::disassemble_pcode`] does.
    fn disassemble_native(
        &mut self,
        loader: &dyn InstructionLoader,
        address: Address,
        context: &DecodeContext,
    ) -> Result<NativeDisassembly>;

    /// The instruction at `address` in `context`, spelled and then lifted from the one parse.
    fn disassemble(
        &mut self,
        loader: &dyn InstructionLoader,
        address: Address,
        context: &DecodeContext,
    ) -> Result<(NativeDisassembly, Result<PcodeDisassembly>)>;

    /// Get the register name for a varnode targeting a register. This will return `None` if the
    /// target is not a valid register.
    fn register_name(&self, target: &VarnodeData) -> Option<String>;

    /// Get a sorted map of registers to register names.
    fn register_name_map(&self) -> BTreeMap<VarnodeData, String>;

    /// The names of the language's user-defined p-code operations, in the order
    /// the specification declares them.
    ///
    /// A [`PseudoOp::CallOther`](crate::PseudoOp::CallOther) carries the index
    /// of the operation it invokes and nothing else, so without this list a
    /// consumer cannot say which operation it is looking at. The index is
    /// assigned by the compiled specification and moves with it, which is why
    /// it cannot be hardcoded.
    #[must_use]
    fn user_op_names(&self) -> Vec<String>;

    /// The byte modulo every instruction begins on, as the specification's
    /// `define alignment` states it; 1 where it states none.
    #[must_use]
    fn instruction_alignment(&self) -> u32;

    /// The name of the user-defined p-code operation at `index`, or `None` when
    /// the language declares no operation there.
    #[must_use]
    fn user_op_name(&self, index: usize) -> Option<String> {
        self.user_op_names().into_iter().nth(index)
    }
}

/// The most context words a decode carries; a specification declaring more is refused.
pub const MAX_CONTEXT_WORDS: usize = 4;

/// Context bits a run carries: each word's value, in place, and the bits of it that are set.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ContextBits {
    value: [u32; MAX_CONTEXT_WORDS],
    mask: [u32; MAX_CONTEXT_WORDS],
}

impl ContextBits {
    /// Set `mask`'s bits of `word` to `value`'s, as a later commit overrides an earlier one.
    fn set(&mut self, word: usize, mask: u32, value: u32) {
        self.value[word] = (self.value[word] & !mask) | (value & mask);
        self.mask[word] |= mask;
    }

    /// Unset `mask`'s bits of `word`: a flowing commit over a fixed one leaves only the flowing value.
    fn clear(&mut self, word: usize, mask: u32) {
        self.value[word] &= !mask;
        self.mask[word] &= !mask;
    }

    /// The value of `mask`'s bits of `word` these set, where they set all of them.
    #[must_use]
    pub fn get(&self, word: usize, mask: u32) -> Option<u32> {
        let set = self.mask.get(word)?;
        (set & mask == mask).then(|| self.value[word] & mask)
    }
}

/// The context one decode starts from, as a value: the processor specification's, under the
/// bits a run carries. `flowing` bits hold from the address on, `fixed` ones at it alone.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct DecodeContext {
    /// The bits the run's commits set that flow on.
    pub flowing: ContextBits,
    /// The bits the last instruction committed at this address alone (Sleigh's `noflow`).
    pub fixed: ContextBits,
}

impl DecodeContext {
    /// The processor specification's own context: no run carries any bit.
    pub const SPECIFICATION: Self = Self {
        flowing: ContextBits {
            value: [0; MAX_CONTEXT_WORDS],
            mask: [0; MAX_CONTEXT_WORDS],
        },
        fixed: ContextBits {
            value: [0; MAX_CONTEXT_WORDS],
            mask: [0; MAX_CONTEXT_WORDS],
        },
    };

    /// Whether a run carries any bit over the specification's context.
    pub fn carries(&self) -> bool {
        (self.flowing.mask.iter().chain(&self.fixed.mask)).any(|mask| *mask != 0)
    }

    /// The context an instruction that commits nothing leaves: only the flowing bits go on.
    fn flowed(&self) -> Self {
        Self {
            flowing: self.flowing,
            fixed: ContextBits::default(),
        }
    }

    /// The context an instruction decoded in `self` leaves at `fall_through`, from the commits it
    /// wrote there in order. `O(commits)`.
    #[must_use]
    pub fn after(&self, commits: &[ContextTarget], fall_through: &Address) -> Self {
        let mut next = self.flowed();
        for commit in commits {
            let Ok(word) = usize::try_from(commit.word) else {
                continue;
            };
            if word >= MAX_CONTEXT_WORDS {
                continue;
            }
            if commit.flow {
                next.flowing.set(word, commit.mask, commit.value);
                next.fixed.clear(word, commit.mask);
            } else if commit.address == *fall_through {
                next.fixed.set(word, commit.mask, commit.value);
            }
        }
        next
    }
}

/// An address is represented by an offset into an address space
#[derive(Ord, PartialOrd, PartialEq, Eq, Clone)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct Address {
    /// The standard interpretation of the offset is an index into the associated address space.
    /// However, when used in conjunction with the constant address space, the offset is the actual
    /// value. In some contexts this value may be signed, in which case the offset should be
    /// considered an [i64] value.
    pub offset: u64,
    pub address_space: AddressSpace,
}

impl Address {
    pub fn new(address_space: AddressSpace, offset: u64) -> Self {
        Self {
            address_space,
            offset,
        }
    }
}

impl std::fmt::Debug for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("Address")
            .field("offset", &format!("{offset:#016x}", offset = &self.offset))
            .field("address_space", &self.address_space)
            .finish()
    }
}

impl std::fmt::Display for Address {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{}:{:0width$x}",
            self.address_space,
            self.offset,
            // Each byte is represented by 2 hex characters
            width = 2 * self.address_space.address_size
        )
    }
}

impl Address {
    /// The address `bytes` on, wrapping at the end of its space as Ghidra's `Address::operator+`.
    #[must_use]
    pub fn advanced(&self, bytes: u64) -> Self {
        let space = &self.address_space;
        let span = (1u128 << (8 * space.address_size.min(8))) * (space.word_size.max(1) as u128);
        let offset = (u128::from(self.offset) + u128::from(bytes)) % span;
        Self {
            offset: u64::try_from(offset).unwrap_or(u64::MAX),
            address_space: space.clone(),
        }
    }
}

impl From<&sys::Address> for Address {
    fn from(address: &sys::Address) -> Self {
        Self {
            offset: address.offset(),
            address_space: unsafe { &*address.address_space() }.into(),
        }
    }
}

/// A VarnodeData represents the address and size of data.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct VarnodeData {
    pub address: Address,
    pub size: usize,
}

impl Ord for VarnodeData {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        match self.address.cmp(&other.address) {
            std::cmp::Ordering::Equal => (),
            ord => return ord,
        }

        // Larger size should come first
        other.size.cmp(&self.size)
    }
}

impl PartialOrd for VarnodeData {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl std::fmt::Display for VarnodeData {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}]#{}", self.address, self.size)
    }
}

impl VarnodeData {
    pub fn new(address: Address, size: usize) -> Self {
        Self { address, size }
    }

    pub fn range(&self) -> std::ops::Range<u64> {
        let offset = self.address.offset * self.address.address_space.word_size as u64;
        let size: u64 = self
            .size
            .try_into()
            .unwrap_or_else(|err| panic!("invalid varnode size {size}: {err}", size = self.size));

        offset..offset + size
    }
}

impl From<&sys::VarnodeData> for VarnodeData {
    fn from(varnode: &sys::VarnodeData) -> Self {
        let size = sys::varnode_size(varnode);
        Self {
            address: sys::varnode_address(varnode).as_ref().unwrap().into(),
            size: size.try_into().unwrap_or_else(|err| {
                panic!("unable to convert Ghidra varnode size: {size}. {err}")
            }),
        }
    }
}

/// Address space identifier for an address space. While this value is unique, it is **NOT**
/// guaranteed to be deterministically constructed. This means different instances of Sleigh may
/// identify the same address space with _different_ identifiers.
#[derive(Copy, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AddressSpaceId(usize);

impl std::fmt::Debug for AddressSpaceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_tuple("AddressSpaceId")
            .field(&format!(
                "{id:#0width$x}",
                id = &self.0,
                width = 2 * std::mem::size_of::<usize>()
            ))
            .finish()
    }
}

impl std::fmt::Display for AddressSpaceId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "{:#0width$x}",
            self.0,
            // Each byte is represented by 2 hex characters
            width = 2 * std::mem::size_of::<usize>()
        )
    }
}

impl AddressSpaceId {
    /// Construct a new address space id
    pub const fn new(id: usize) -> Self {
        Self(id)
    }

    /// Get the raw identifier representing this address space id. This identifier should be
    /// treated as an opaque value.
    pub const fn raw_id(self) -> usize {
        self.0
    }
}

/// Information about an address space
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AddressSpace {
    pub id: AddressSpaceId,
    pub name: Cow<'static, str>,
    pub word_size: usize,
    pub address_size: usize,
    pub space_type: AddressSpaceType,
    pub big_endian: bool,
}

impl AddressSpace {
    pub fn is_constant(&self) -> bool {
        self.space_type == AddressSpaceType::Constant
    }

    /// Creates an address space from a Ghidra address space id.
    ///
    /// # Safety
    ///
    /// The address space id must have originated from the Ghidra library in the current process.
    pub unsafe fn from_ghidra_id(id: AddressSpaceId) -> AddressSpace {
        AddressSpace::from(unsafe { &*(id.0 as *const sys::AddrSpace) })
    }
}

impl std::fmt::Display for AddressSpace {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}", self.name)
    }
}

/// One spelling per address-space name for the process: a specification has a handful, and a
/// borrowed name makes every [`AddressSpace`] clone a copy.
fn interned_space_name(name: &str) -> &'static str {
    static NAMES: std::sync::Mutex<Vec<&'static str>> = std::sync::Mutex::new(Vec::new());
    let mut names = NAMES.lock().unwrap_or_else(|poisoned| poisoned.into_inner());
    if let Some(found) = names.iter().find(|known| **known == name) {
        return found;
    }
    let leaked: &'static str = Box::leak(name.to_owned().into_boxed_str());
    names.push(leaked);
    leaked
}

impl From<&sys::AddrSpace> for AddressSpace {
    fn from(address_space: &sys::AddrSpace) -> Self {
        Self {
            id: address_space.into(),
            name: Cow::Borrowed(interned_space_name(&address_space.name().to_string_lossy())),
            word_size: address_space.word_size().try_into().unwrap(),
            address_size: address_space.address_size().try_into().unwrap(),
            space_type: address_space.space_type().into(),
            big_endian: address_space.big_endian(),
        }
    }
}

impl From<&sys::AddrSpace> for AddressSpaceId {
    fn from(address_space: &sys::AddrSpace) -> Self {
        Self::new((address_space as *const _) as usize)
    }
}

/// Types for an [AddressSpace].
#[derive(Copy, Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub enum AddressSpaceType {
    /// Special space to represent constants
    Constant,
    /// Normal spaces modelled by processor
    Processor,
    /// addresses = offsets off of base register
    BaseRegister,
    /// Internally managed temporary space
    Internal,
    /// Special internal FuncCallSpecs reference
    FuncCallSpecs,
    /// Special internal PcodeOp reference
    PcodeOp,
    /// Special virtual space to represent split variables
    Join,
}

impl From<sys::spacetype> for AddressSpaceType {
    fn from(space_type: sys::spacetype) -> Self {
        match space_type {
            sys::spacetype::IPTR_CONSTANT => Self::Constant,
            sys::spacetype::IPTR_PROCESSOR => Self::Processor,
            sys::spacetype::IPTR_SPACEBASE => Self::BaseRegister,
            sys::spacetype::IPTR_INTERNAL => Self::Internal,
            sys::spacetype::IPTR_FSPEC => Self::FuncCallSpecs,
            sys::spacetype::IPTR_IOP => Self::PcodeOp,
            sys::spacetype::IPTR_JOIN => Self::Join,
            _ => panic!("Unknown address space type: {space_type:?}"),
        }
    }
}

/// A pcode instruction. Interpreting the pcode instruction can require additional context in some
/// cases. For example, the [OpCode::Load] operation encodes the [AddressSpace] using the
/// [AddressSpaceId]. This identifier in particular may differ across Sleigh instances.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PcodeInstruction {
    /// The originating address for this instruction. This information is necessary to include for
    /// the [OpCode::BranchIndirect] operation, which determines the destination address space from
    /// the instruction address space.
    pub address: Address,

    /// The operation this pcode performs. The operation defines the semantics for the inputs and
    /// optional output of this instruction.
    pub op_code: OpCode,

    /// The inputs this pcode operation requires. The semantics for the inputs is determined by
    /// the [OpCode]. For example, the [OpCode::Load] operation requires the first input has an
    /// address in the [AddressSpaceType::Constant] address space, and is interpreted as an address
    /// space identifier for the ultimate address to load. The second input is interpreted as a
    /// pointer to the offset of the address to load, meaning its size must match the target
    /// address space.
    pub inputs: Vec<VarnodeData>,

    /// The output for the pcode operation. The semantics of the output and whether it is expected
    /// is determined by the [OpCode].
    pub output: Option<VarnodeData>,
}

impl std::fmt::Display for PcodeInstruction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "[{}] {:?} ", self.address, self.op_code)?;
        if let Some(output) = &self.output {
            write!(f, "{output} <- ")?;
        }

        for input in self.inputs.iter() {
            write!(f, "{input} ")?;
        }

        Ok(())
    }
}

/// A disassembled native assembly instruction
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct AssemblyInstruction {
    /// The origin of the assembly instruction
    pub address: Address,

    /// The instruction mnemonic
    pub mnemonic: String,

    /// The body of the instruction
    pub body: String,
}

impl std::fmt::Display for AssemblyInstruction {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(
            f,
            "[{address}] {mnemonic} {body}",
            address = self.address,
            mnemonic = self.mnemonic,
            body = self.body
        )?;
        Ok(())
    }
}

/// Disassembly of an instruction into pcode
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct PcodeDisassembly {
    /// The disassembled instructions
    pub instructions: Vec<PcodeInstruction>,

    /// The origin of the instructions
    pub origin: VarnodeData,

    /// The context the instruction sets at addresses other than its fall-through, which Sleigh
    /// keeps out of its own context: `blx`'s instruction set at its target.
    #[cfg_attr(feature = "serde", serde(default))]
    pub context_targets: Vec<ContextTarget>,

    /// Whether the instruction committed context at its fall-through.
    #[cfg_attr(feature = "serde", serde(default))]
    pub context_committed: bool,

    /// The context the instruction's fall-through decodes in, given the one it decoded in.
    #[cfg_attr(feature = "serde", serde(default))]
    pub context_after: DecodeContext,
}

/// A global context value an instruction commits at another address than its fall-through.
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct ContextTarget {
    /// Where the value takes effect.
    pub address: Address,
    /// The index of the context word it sets.
    pub word: u32,
    /// The bits of that word it sets.
    pub mask: u32,
    /// The value of those bits, in place.
    pub value: u32,
    /// The value of those bits the decoder's context holds at the address.
    pub held: u32,
    /// Whether the value flows on from the address rather than holding at it alone.
    pub flow: bool,
}

impl ContextTarget {
    /// Whether the address decodes in another context than the one the decoder holds there.
    pub fn differs(&self) -> bool {
        self.held != self.value
    }
}

/// Disassembly of an instruction into its native assembly
#[derive(Clone, Debug, PartialEq, Eq)]
#[cfg_attr(feature = "serde", derive(serde::Serialize, serde::Deserialize))]
pub struct NativeDisassembly {
    /// The disassembled instruction
    pub instruction: AssemblyInstruction,

    /// The origin of the instructions
    pub origin: VarnodeData,
}

impl std::fmt::Display for NativeDisassembly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "[{origin}]: {instruction}",
            origin = self.origin,
            instruction = self.instruction,
        )?;

        Ok(())
    }
}

impl std::fmt::Display for PcodeDisassembly {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        writeln!(
            f,
            "[{origin}]: {count} instructions",
            origin = self.origin,
            count = self.instructions.len()
        )?;

        for instr in &self.instructions {
            writeln!(f, "{instr}")?;
        }

        Ok(())
    }
}

#[derive(Default)]
struct NativeDisassemblyOutput {
    instruction: Option<AssemblyInstruction>,
}

impl api::AssemblyEmit for NativeDisassemblyOutput {
    fn dump(
        &mut self,
        address: &sys::Address,
        mnemonic: &libsla_sys::cxx::CxxString,
        body: &libsla_sys::cxx::CxxString,
    ) {
        assert!(
            self.instruction.is_none(),
            "native disassembly should dump 1 instruction"
        );

        self.instruction = Some(AssemblyInstruction {
            address: address.into(),
            mnemonic: mnemonic.to_string(),
            body: body.to_string(),
        });
    }
}

/// The p-code of one decode, its spaces read from the specification's list (each
/// varnode once cost an allocated `Address`, four calls and a copy of its space's name).
struct PcodeDisassemblyOutput<'a> {
    spaces: &'a [AddressSpace],
    instructions: Vec<PcodeInstruction>,
}

impl PcodeDisassemblyOutput<'_> {
    fn space(&self, space: *mut sys::AddrSpace) -> AddressSpace {
        let id = space as usize;
        match self.spaces.iter().find(|known| known.id.raw_id() == id) {
            Some(known) => known.clone(),
            // SAFETY: Sleigh hands out only spaces it owns, which outlive the decode.
            None => unsafe { &*space }.into(),
        }
    }

    fn varnode(&self, varnode: &sys::VarnodeData) -> VarnodeData {
        let size = sys::varnode_size(varnode);
        VarnodeData {
            address: Address {
                offset: sys::varnode_offset(varnode),
                address_space: self.space(sys::varnode_space(varnode)),
            },
            size: size.try_into().unwrap_or_else(|err| {
                panic!("unable to convert Ghidra varnode size: {size}. {err}")
            }),
        }
    }
}

impl api::PcodeEmit for PcodeDisassemblyOutput<'_> {
    fn dump(
        &mut self,
        address: &sys::Address,
        op_code: sys::OpCode,
        output_variable: Option<&sys::VarnodeData>,
        input_variables: &CxxVector<sys::VarnodeData>,
    ) {
        let instruction = PcodeInstruction {
            address: Address {
                offset: address.offset(),
                address_space: self.space(address.address_space()),
            },
            op_code: op_code.into(),
            inputs: input_variables
                .into_iter()
                .map(|input| self.varnode(input))
                .collect(),
            output: output_variable.map(|output| self.varnode(output)),
        };
        self.instructions.push(instruction);
    }
}

/// A sequence of instruction bytes which can be used by Sleigh for disassembly.
pub struct InstructionBytes(Vec<u8>);

impl InstructionBytes {
    /// Create a new instance for the provided sequence of instruction bytes
    pub fn new(bytes: Vec<u8>) -> Self {
        Self(bytes)
    }
}

impl FromIterator<u8> for InstructionBytes {
    fn from_iter<T: IntoIterator<Item = u8>>(iter: T) -> Self {
        Self(iter.into_iter().collect())
    }
}

impl InstructionLoader for InstructionBytes {
    fn load_instruction_bytes(&self, data: &VarnodeData) -> std::result::Result<Vec<u8>, String> {
        let start = usize::try_from(data.address.offset)
            .map_err(|err| format!("offset should convert to usize: {err:?}"))?;
        if start >= self.0.len() {
            return Err(format!(
                "Offset {start} exceeds count of instruction bytes {len}",
                len = self.0.len()
            ));
        }

        // Do not overflow
        let end = start.saturating_add(data.size);

        // Do not exceed the capacity of the instruction byte vec
        let end = usize::min(end, self.0.len());

        Ok(self.0[start..end].to_vec())
    }
}

/// Wrapper around the public load image API so that it can be converted to the native API.
/// This is required in order to pass a trait object reference down into the native API.
struct InstructionLoaderWrapper<'a>(&'a dyn InstructionLoader);

impl InstructionLoaderWrapper<'_> {
    /// Returns true only if the requested number of instruction bytes are read.
    fn is_readable(&self, varnode: &VarnodeData) -> bool {
        self.0
            .load_instruction_bytes(varnode)
            .is_ok_and(|data| data.len() == varnode.size)
    }
}

impl api::LoadImage for InstructionLoaderWrapper<'_> {
    fn load_fill(
        &self,
        data: &mut [u8],
        address: &sys::Address,
    ) -> std::result::Result<(), String> {
        let varnode = VarnodeData {
            size: data.len(),
            address: address.into(),
        };

        let loaded_data = self.0.load_instruction_bytes(&varnode)?;
        data[..loaded_data.len()].copy_from_slice(&loaded_data);

        Ok(())
    }
}

/// Interface for loading instruction bytes to be disassembled.
pub trait InstructionLoader {
    /// Load instruction bytes from the requested source. If not all of the requested bytes are
    /// available, then the initial sequence of bytes which are available should be returned. For
    /// example, if the caller requests 30 bytes but only the first 10 are available, only those 10
    /// should be returned.
    fn load_instruction_bytes(&self, source: &VarnodeData) -> std::result::Result<Vec<u8>, String>;
}

/// The encoding of the compiled sleigh specification (.slaspec).
#[derive(Copy, Clone, Debug, Default, PartialEq, Eq, Hash)]
pub enum SlaDataEncoding {
    /// Standard .sla encoding. Includes header with appropriate version and zlib compressed data.
    #[default]
    Sla,

    /// Raw encoding. Does not include a header and the data is uncompressed.
    Raw,
}

/// The sleigh or processor specification has not yet been provided
pub enum MissingSpec {}

/// The sleigh or processor specification has been provided
pub enum HasSpec {}

/// Builder for [GhidraSleigh]. The parameter `P` tracks whether the processor specification has
/// been provided.
pub struct GhidraSleighBuilder<P> {
    /// Document store for sleigh and processor specifications
    store: UniquePtr<sys::DocumentStorage>,

    /// The data encoding for the sla specification
    sla_encoding: SlaDataEncoding,

    /// Phantom data for type tracking whether processor specification has been provided
    processor_spec: std::marker::PhantomData<P>,
}

impl Default for GhidraSleighBuilder<MissingSpec> {
    fn default() -> Self {
        // This global libsla initialization is required for parsing sleigh document
        LIBSLA_INIT.call_once(|| {
            sys::initialize_element_id();
            sys::initialize_attribute_id();
        });

        Self {
            store: sys::new_document_storage(),
            sla_encoding: Default::default(),
            processor_spec: Default::default(),
        }
    }
}

impl GhidraSleighBuilder<MissingSpec> {
    /// Use this processor specification for this sleigh instance.
    pub fn processor_spec(mut self, processor_spec: &str) -> Result<GhidraSleighBuilder<HasSpec>> {
        let_cxx_string!(processor_spec = processor_spec);
        sys::parse_document_and_register_root(self.store.pin_mut(), &processor_spec).map_err(
            |err| Error::DependencyError {
                message: Cow::Borrowed("failed to parse processor specification"),
                source: Box::new(err),
            },
        )?;

        Ok(GhidraSleighBuilder::<HasSpec> {
            store: self.store,
            sla_encoding: self.sla_encoding,
            processor_spec: std::marker::PhantomData,
        })
    }
}

impl GhidraSleighBuilder<HasSpec> {
    /// Set the encoding of the sla data. This setting has no effect if building with an XML sleigh
    /// specification file.
    pub fn sla_encoding(self, encoding: SlaDataEncoding) -> Self {
        Self {
            store: self.store,
            sla_encoding: encoding,
            processor_spec: std::marker::PhantomData,
        }
    }

    /// Build the specification and one decoder of it.
    pub fn build(self, sla: impl AsRef<[u8]>) -> Result<GhidraSleigh> {
        GhidraSleigh::new(std::sync::Arc::new(self.specification(sla)?))
    }

    /// Build the specification alone, for every thread to decode with ([`GhidraSleigh::new`]).
    pub fn specification(self, sla: impl AsRef<[u8]>) -> Result<GhidraSpecification> {
        let_cxx_string!(sla = sla);
        let mut sleigh = sys::new_sleigh(sys::new_context_internal());

        let pin = sleigh.pin_mut();

        let init_result = match self.sla_encoding {
            SlaDataEncoding::Sla => pin.initialize_from_sla(&sla),
            SlaDataEncoding::Raw => pin.initialize_from_raw_sla(&sla),
        };

        init_result.map_err(|err| Error::DependencyError {
            message: Cow::Borrowed("failed to initialize Ghidra sleigh"),
            source: Box::new(err),
        })?;

        sleigh
            .pin_mut()
            .parse_processor_config(&self.store)
            .map_err(|err| Error::DependencyError {
                message: Cow::Borrowed("failed to import processor config"),
                source: Box::new(err),
            })?;

        let spaces = (0..sleigh.num_spaces())
            // SAFETY: Address spaces returned from sleigh are safe to dereference
            .map(|i| AddressSpace::from(unsafe { &*sleigh.address_space(i) }))
            .collect();
        Ok(GhidraSpecification {
            sleigh,
            processor_spec: self.store,
            spaces,
        })
    }
}

/// A compiled Sleigh specification with its processor specification: the symbol table, constructors,
/// decision trees, address spaces and registers every decode reads and none writes. One is shared by
/// every thread that decodes with it, each through its own [`GhidraSleigh`].
pub struct GhidraSpecification {
    /// The specification. Its own decoder, which Ghidra's `Translate` methods use, is never asked to decode.
    sleigh: UniquePtr<sys::SleighProxy>,
    /// The processor context defaults each decoder takes, and takes again after a reset.
    processor_spec: UniquePtr<sys::DocumentStorage>,
    /// The specification's address spaces, read once.
    spaces: Vec<AddressSpace>,
}

// SAFETY: once built, `&self` reaches only const C++ methods (the getters below and a decoder's
// construction) that read tables no decode writes: libsla-sys's `SleighDecoder` holds everything a
// decode writes, and every method a decode calls on the tables is const (vendor/README.md, D719).
unsafe impl Send for GhidraSpecification {}
unsafe impl Sync for GhidraSpecification {}

impl GhidraSpecification {
    /// Convert an address to a system address. Returns `None` if the provided address space cannot
    /// be mapped to a system address space.
    fn sys_address(&self, address: &Address) -> Option<UniquePtr<sys::Address>> {
        let sys_addr_space = self.sys_address_space(&address.address_space)?;

        // SAFETY: The provided address space has been verified to be safe
        Some(unsafe { sys::new_address(sys_addr_space, address.offset) })
    }

    /// Converts an address space to a system address space. Returns `None` if the provided address
    /// space cannot be mapped to a system address space.
    fn sys_address_space(&self, address_space: &AddressSpace) -> Option<*mut sys::AddrSpace> {
        // One of this specification's own spaces is its id; another is matched by name.
        if self.spaces.iter().any(|known| known == address_space) {
            return Some(address_space.id.raw_id() as *mut sys::AddrSpace);
        }
        for i in 0..self.sleigh.num_spaces() {
            let sys_addr_space = self.sleigh.address_space(i);

            // SAFETY: The address space is safe to dereference
            if unsafe { (&*sys_addr_space).name() } == address_space.name.as_ref() {
                return Some(sys_addr_space);
            }
        }

        None
    }

    /// Get the default address space for code execution
    pub fn default_code_space(&self) -> AddressSpace {
        unsafe { &*self.sleigh.default_code_space() }.into()
    }

    /// List all available address spaces
    pub fn address_spaces(&self) -> Vec<AddressSpace> {
        self.spaces.clone()
    }

    /// Get the register name for a varnode targeting a register. This will return `None` if the
    /// target is not a valid register.
    pub fn register_name(&self, target: &VarnodeData) -> Option<String> {
        let base = self.sys_address_space(&target.address.address_space)?;

        // If offset + size overflows then Ghidra can accidentally match a register
        //
        // See getRegisterName in ghidra/Ghidra/Features/Decompiler/src/decompile/cpp/sleighbase.cc
        let _ = target.address.offset.checked_add(target.size as u64)?;

        let register_name = unsafe {
            self.sleigh
                .register_name(base, target.address.offset, target.size as i32)
        };
        let register_name = register_name.to_string();

        if register_name.is_empty() {
            None
        } else {
            Some(register_name)
        }
    }

    /// Get the [VarnodeData] that represents the named register.
    pub fn register_from_name(&self, name: impl AsRef<str>) -> Result<VarnodeData> {
        let_cxx_string!(name = name.as_ref());
        self.sleigh
            .register_from_name(&name)
            .map(VarnodeData::from)
            .map_err(|err| Error::DependencyError {
                message: Cow::Owned(format!("failed to get register {name}")),
                source: Box::new(err),
            })
    }

    /// Get a sorted map of registers to register names.
    pub fn register_name_map(&self) -> BTreeMap<VarnodeData, String> {
        self.sleigh
            .all_register_names()
            .into_iter()
            .map(|data| (data.register().into(), data.name().to_string()))
            .collect()
    }

    /// The byte modulo every instruction begins on, as the specification's `define alignment`
    /// states it; 1 where it states none.
    pub fn instruction_alignment(&self) -> u32 {
        // Ghidra stores a positive modulo; anything else states no alignment.
        u32::try_from(self.sleigh.alignment())
            .ok()
            .filter(|alignment| *alignment > 0)
            .unwrap_or(1)
    }

    /// The names of the language's user-defined p-code operations, in the order the
    /// specification declares them.
    pub fn user_op_names(&self) -> Vec<String> {
        self.sleigh
            .user_op_names()
            .into_iter()
            .map(|name| name.to_string())
            .collect()
    }
}

/// One thread's decoding with a shared [`GhidraSpecification`]: the scratch a decode writes, its
/// context database, cached parses and commit record, which each decode starts afresh from its
/// [`DecodeContext`]. It is neither `Send` nor `Sync`.
pub struct GhidraSleigh {
    /// The decoder, which reads `specification`: declared first, so it is dropped first.
    decoder: UniquePtr<sys::DecoderProxy>,
    specification: std::sync::Arc<GhidraSpecification>,
}

impl GhidraSleigh {
    /// Create a new sleigh builder. Use this to construct a sleigh instance.
    pub fn builder() -> GhidraSleighBuilder<MissingSpec> {
        Default::default()
    }

    /// A decoder of `specification`, in its processor specification's context.
    pub fn new(specification: std::sync::Arc<GhidraSpecification>) -> Result<Self> {
        let processor_spec = specification
            .processor_spec
            .as_ref()
            .expect("a built specification retains its processor specification");
        // SAFETY: both live on the C++ heap behind the `Arc` this decoder holds, which nothing
        // mutates; `decoder` is declared before `specification`, so it is dropped first.
        let decoder = unsafe { sys::new_decoder(&specification.sleigh, processor_spec) }
            .map_err(|err| Error::DependencyError {
                message: Cow::Borrowed("failed to make a Ghidra sleigh decoder"),
                source: Box::new(err),
            })?;
        let words = usize::try_from(decoder.context_size()).unwrap_or(usize::MAX);
        if words > MAX_CONTEXT_WORDS {
            return Err(Error::InternalError(format!(
                "the specification's context has {words} words, more than {MAX_CONTEXT_WORDS}"
            )));
        }
        Ok(Self {
            decoder,
            specification,
        })
    }

    /// Ready the decoder for one decode at `address` in `context`.
    fn begin(&mut self, address: &sys::Address, context: &DecodeContext) -> Result<()> {
        let mut readied = self.decoder.pin_mut().begin();
        if readied.is_ok() && context.carries() {
            readied = self.decoder.pin_mut().carry(
                address,
                &context.flowing.value,
                &context.flowing.mask,
                &context.fixed.value,
                &context.fixed.mask,
            );
        }
        readied.map_err(|err| Error::DependencyError {
                message: Cow::Borrowed("failed to set Ghidra sleigh's decode context"),
                source: Box::new(err),
            })
    }

    /// The p-code of the instruction `begin` readied at `address`.
    fn pcode_here(
        &mut self,
        loader: &dyn InstructionLoader,
        address: Address,
        sys_address: &sys::Address,
        context: &DecodeContext,
    ) -> Result<PcodeDisassembly> {
        let loader = InstructionLoaderWrapper(loader);
        let rust_loader = rust::RustLoadImage(&loader);
        let mut output = PcodeDisassemblyOutput {
            spaces: &self.specification.spaces,
            instructions: Vec::new(),
        };
        let mut emitter = rust::RustPcodeEmit(&mut output);
        let response =
            self.decoder
                .pin_mut()
                .disassemble_pcode(&rust_loader, &mut emitter, sys_address);

        let origin = handle_disassembly_response(response, loader, address)?;
        let targets = |list: &CxxVector<sys::ContextTargetProxy>| -> Vec<ContextTarget> {
            list.iter()
                .map(|target| ContextTarget {
                    address: target.address().into(),
                    word: u32::try_from(target.word()).unwrap_or_default(),
                    mask: target.mask(),
                    value: target.value(),
                    held: target.held(),
                    flow: target.flow(),
                })
                .collect()
        };
        let context_targets = targets(&self.decoder.context_targets());
        let context_committed = self.decoder.context_committed();
        let context_after = if context_committed {
            let fall_through = origin.address.advanced(origin.size as u64);
            context.after(&targets(&self.decoder.context_commits()), &fall_through)
        } else {
            context.flowed()
        };
        Ok(PcodeDisassembly {
            context_after,
            origin,
            instructions: output.instructions,
            context_targets,
            context_committed,
        })
    }

    /// The spelling of the instruction `begin` readied at `address`.
    fn native_here(
        &mut self,
        loader: &dyn InstructionLoader,
        address: Address,
        sys_address: &sys::Address,
    ) -> Result<NativeDisassembly> {
        let loader = InstructionLoaderWrapper(loader);
        let rust_loader = rust::RustLoadImage(&loader);
        let mut output = NativeDisassemblyOutput::default();
        let mut emitter = rust::RustAssemblyEmit(&mut output);
        let response =
            self.decoder
                .pin_mut()
                .disassemble_native(&rust_loader, &mut emitter, sys_address);

        Ok(NativeDisassembly {
            origin: handle_disassembly_response(response, loader, address)?,
            instruction: output.instruction.ok_or_else(|| {
                Error::InternalError("ghidra did not disassemble an instruction".to_owned())
            })?,
        })
    }

    /// The specification this decodes with.
    pub fn specification(&self) -> &std::sync::Arc<GhidraSpecification> {
        &self.specification
    }
}

impl Sleigh for GhidraSleigh {
    fn default_code_space(&self) -> AddressSpace {
        self.specification.default_code_space()
    }

    fn address_spaces(&self) -> Vec<AddressSpace> {
        self.specification.address_spaces()
    }

    /// Get the register name for a varnode targeting a register. This will return `None` if the
    /// target is not a valid register.
    fn register_name(&self, target: &VarnodeData) -> Option<String> {
        self.specification.register_name(target)
    }

    fn register_from_name(&self, name: impl AsRef<str>) -> Result<VarnodeData> {
        self.specification.register_from_name(name)
    }

    fn disassemble_pcode(
        &mut self,
        loader: &dyn InstructionLoader,
        address: Address,
        context: &DecodeContext,
    ) -> Result<PcodeDisassembly> {
        let sys_address = self
            .specification
            .sys_address(&address)
            .expect("invalid address");
        let sys_address = sys_address.as_ref().unwrap();
        self.begin(sys_address, context)?;
        self.pcode_here(loader, address, sys_address, context)
    }

    fn disassemble_native(
        &mut self,
        loader: &dyn InstructionLoader,
        address: Address,
        context: &DecodeContext,
    ) -> Result<NativeDisassembly> {
        let sys_address = self
            .specification
            .sys_address(&address)
            .expect("invalid address");
        let sys_address = sys_address.as_ref().unwrap();
        self.begin(sys_address, context)?;
        self.native_here(loader, address, sys_address)
    }

    fn disassemble(
        &mut self,
        loader: &dyn InstructionLoader,
        address: Address,
        context: &DecodeContext,
    ) -> Result<(NativeDisassembly, Result<PcodeDisassembly>)> {
        let sys_address = self
            .specification
            .sys_address(&address)
            .expect("invalid address");
        let sys_address = sys_address.as_ref().unwrap();
        self.begin(sys_address, context)?;
        let native = self.native_here(loader, address.clone(), sys_address)?;
        let pcode = self.pcode_here(loader, address, sys_address, context);
        Ok((native, pcode))
    }

    fn register_name_map(&self) -> BTreeMap<VarnodeData, String> {
        self.specification.register_name_map()
    }

    fn instruction_alignment(&self) -> u32 {
        self.specification.instruction_alignment()
    }

    fn user_op_names(&self) -> Vec<String> {
        self.specification.user_op_names()
    }
}

/// Construct the origin of the disassembly. This can fail if the disassembly is determined to
/// have originated from invalid data.
fn handle_disassembly_response(
    response: std::result::Result<i32, libsla_sys::cxx::Exception>,
    loader: InstructionLoaderWrapper,
    address: Address,
) -> Result<VarnodeData> {
    let source = VarnodeData {
        address,
        size: num_bytes_disassembled(response)?,
    };

    // Sleigh may attempt to read more bytes than are available to read.
    // Unfortuantely the callback API does not provide any mechanism to
    // inform the caller that only a subset of the requested bytes are valid.
    // Since many ISAs are variable-length instructions, it is possible the
    // valid subset will decode to a valid instruction, and the requested length
    // was an over-estimation.
    //
    // This is a sanity check to determine if the bytes Sleigh used for decoding
    // are all valid.
    if !loader.is_readable(&source) {
        return Err(Error::InsufficientData(source));
    }

    Ok(source)
}

fn num_bytes_disassembled(
    response: std::result::Result<i32, libsla_sys::cxx::Exception>,
) -> Result<usize> {
    let bytes_consumed = response
        .map_err(|err| Error::DependencyError {
            message: Cow::Borrowed("failed to decode instruction"),
            source: Box::new(err),
        })?
        .try_into()
        .map_err(|err| {
            Error::InternalError(format!("instruction origin size is too large: {err}"))
        })?;
    Ok(bytes_consumed)
}
