//! What a listing is made of, before anything formats it.
//!
//! One record per line, and one annotation per thing the engine can say about
//! it. The shell used to build each line by rewriting the decoder's prose
//! seven times and then substituting a name wherever a hexadecimal run
//! happened to equal an address it knew; these are the answers it needs
//! instead, and what is left for it is column layout.

use crate::machine::Decoder;
use r2il::Endianness;
use r2sleigh_lift::{NumberSpan, Syntax};

use super::references::Role;
use crate::native::Walkable;
use r2source::confidence::{Basis, Confidence, Fact, Mark};

/// Which decoder the code at an address is written in.
///
/// ARM states the instruction set per function, in the low bit of the symbol
/// that names it, so a program has no one decoder and a listing that crosses a
/// boundary decodes the rest of itself wrongly unless it asks again at every
/// line.
pub trait Decoders {
    fn at(&self, vaddr: u64) -> Option<Decoder<'_>>;
}

/// A call's callee, as the call names it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Callee {
    /// A direct call to this address.
    At(u64),
    /// A call through the word at this address, which names a callee only where the loader fills it with an import.
    ThroughSlot(u64),
}

/// Which parameters of a callee take an address, and what shows it.
///
/// One owner answers for every listing: a declaration for an import, the
/// callee's own prepared body otherwise, each read once per callee.
pub trait Parameters {
    /// How well a call is shown to hand an address in one of the `held` storages, where it is.
    ///
    /// The callee is read only when one of them is a register its convention passes an argument in.
    fn pointer_use(
        &self,
        callee: Callee,
        held: &dyn Fn(&r2ssa::CanonicalStorageId) -> bool,
    ) -> Option<Basis>;
}

/// The program's own memory, and how it spells a word in it.
///
/// The endianness is the container's and not the decoder's. ARM BE8 is the
/// case that forces them apart: instructions are little-endian there while
/// data is big, so asking the Sleigh specification which way a pool word reads
/// gives the wrong answer on exactly the binaries that have pool words.
pub struct Memory<'a> {
    pub program: &'a dyn Walkable,
    pub endian: Endianness,
}

impl Memory<'_> {
    /// Whether the program maps this address at all.
    pub(super) fn maps(&self, address: u64) -> bool {
        self.program.read(address, 1).is_some()
    }

    /// Whether a section the program loads holds this address.
    pub(super) fn declares(&self, address: u64) -> bool {
        self.program.extents().holds(address)
    }

    /// The text this revision holds at an address in a section of static data, where it holds text the loader leaves alone.
    pub(super) fn text(&self, address: u64) -> Option<String> {
        crate::native::text_at(self.program, address)
    }

    /// The value the word at an address holds when the program starts: this
    /// revision's bytes where the loader leaves them alone, or the address
    /// the container states the loader writes there.
    pub(super) fn word(&self, address: u64, width: u32) -> Option<crate::stated::StatedWord> {
        crate::stated::stated_word(self.program, address, width, self.endian)
    }
}

/// What a listing is answered from.
///
/// The decoder, the bytes, and -- where the request paid for it -- what the
/// engine proved about the function the run is inside. The three travel
/// together from the request down into every line.
pub struct Answered<'a> {
    pub decoders: &'a dyn Decoders,
    pub memory: Memory<'a>,
    /// What a call runs under, where the program's convention was read; none clobbers every register.
    pub calls: Option<std::sync::Arc<r2ssa::ConventionModel>>,
    /// The function's analysis and what its certificates say of each line; absent below `Work::Function`, which is what keeps a listing cheap.
    pub proved: Option<&'a super::proved::Proved<'a>>,
    /// The walked body the run is in: its blocks, and the def-use that says whether a number a line computes is a step.
    pub body: Option<&'a WalkedBody<'a>>,
    /// Whether a line states what this revision holds where its claims use an address as data, never at a transfer's target; the reference index reads only the claims.
    pub holdings: bool,
    /// Which parameters of each callee take an address, where the listing can ask.
    pub parameters: Option<&'a dyn Parameters>,
}

/// One walked body's blocks, in address order as the walk leaves them, and its def-use, built the first time a line needs them.
pub struct WalkedBody<'a> {
    /// Built inside the one answer that holds the body, never across answers.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            cache_outside_query_database,
            reason = "built inside the one answer that holds the body"
        )
    )]
    built: std::cell::OnceCell<Result<r2ssa::SsaGraph, r2ssa::SsaPrepareError>>,
    entry: u64,
    blocks: &'a [r2il::R2ILBlock],
    arch: &'a r2ssa::Arch,
}

impl<'a> WalkedBody<'a> {
    pub fn new(entry: u64, blocks: &'a [r2il::R2ILBlock], arch: &'a r2ssa::Arch) -> Self {
        debug_assert!(
            blocks.is_sorted_by_key(|block| block.addr),
            "a walk leaves its blocks in address order"
        );
        Self {
            built: std::cell::OnceCell::new(),
            entry,
            blocks,
            arch,
        }
    }

    /// The distinct targets of the arms the dispatch at this instruction follows, ascending: the cases its block carries.
    pub fn arms_at(&self, instruction: u64) -> Vec<u64> {
        let after = self
            .blocks
            .partition_point(|block| block.addr <= instruction);
        let held = after.checked_sub(1);
        let switch = held.and_then(|at| self.blocks[at].switch_info.as_ref());
        let switch = switch.filter(|switch| switch.switch_addr == instruction);
        let mut arms = switch
            .into_iter()
            .flat_map(|switch| switch.cases.iter().map(|case| case.target))
            .collect::<Vec<_>>();
        arms.sort_unstable();
        arms.dedup();
        arms
    }

    /// Where the block holding this address begins: the last block starting at or before it, where it runs past it.
    pub fn block_of(&self, address: u64) -> Option<u64> {
        let after = self.blocks.partition_point(|block| block.addr <= address);
        let block = self.blocks.get(after.checked_sub(1)?)?;
        (address - block.addr < u64::from(block.size)).then_some(block.addr)
    }

    /// What one instruction alone makes of the value it leaves in a storage, read off the lift's own operations.
    pub fn own_bound(
        &self,
        instruction: u64,
        storage: r2ssa::CanonicalStorageId,
    ) -> Option<r2ssa::InstructionBound> {
        let graph = self.settled()?;
        r2ssa::instruction_bound(graph, instruction, storage)
    }

    /// The graph, built now if nothing has asked for it yet.
    fn settled(&self) -> Option<&r2ssa::SsaGraph> {
        self.built
            .get_or_init(|| r2ssa::def_use_graph(self.blocks, Some(self.arch), self.entry))
            .as_ref()
            .ok()
    }

    /// Why the graph did not build, where a line needed it and it did not.
    pub fn failure(&self) -> Option<r2ssa::SsaPrepareError> {
        self.built.get()?.as_ref().err().copied()
    }
}

/// A run of instructions: where it starts, and where it stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Listing {
    pub start: u64,
    pub stop: Stop,
}

/// Where a listing stops.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Stop {
    /// After this many lines, which is what `pd N` asks for.
    After(usize),
    /// At this address, which is what a block's extent says. Asking for a
    /// count and discarding what ran past the end decoded, lifted and read the
    /// bytes of whatever came next.
    At(u64),
}

/// One line of a listing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Line {
    pub address: u64,
    /// The bytes this line accounts for: the whole instruction, or where none
    /// began, one instruction alignment's worth (one byte on x86).
    pub bytes: Vec<u8>,
    /// How the decoder spells it. Absent where the bytes are not an instruction.
    pub syntax: Option<Syntax>,
    /// Where control goes after it, read from its lift. Absent where it did
    /// not lift, or was only spelled.
    pub flow: Option<r2sleigh_lift::flow::Flow>,
    pub annotations: Vec<Annotation>,
}

impl Line {
    /// Whether the bytes decoded at all.
    pub fn decoded(&self) -> bool {
        self.syntax.is_some()
    }
}

/// One instruction as its lift states it: the line, and what its operations read, write and are.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Instruction {
    pub line: Line,
    pub semantics: Result<Semantics, Unlifted>,
}

/// Why an instruction states no operations (ROADMAP D29).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unlifted {
    /// The bytes are not an instruction.
    Undecoded,
    /// It holds a field whose value the container does not state (audit W5).
    UnstatedField,
    /// The specification spells it and lifts no operations for it.
    NotLifted,
}

impl std::fmt::Display for Unlifted {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Undecoded => "the bytes are not an instruction",
            Self::UnstatedField => "it holds a field whose value the container does not state",
            Self::NotLifted => "the specification spells it and lifts no operations for it",
        })
    }
}

/// What one instruction's lifted operations state ([`r2il::register_accesses`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Semantics {
    pub registers: Result<Registers, Unexpressed>,
    /// Each operation as the low tier (`pdil`) prints it.
    pub operations: Vec<String>,
}

/// Why a lifted instruction states no registers it reads and writes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Unexpressed {
    /// An operation is `Unimplemented`: the lift could not express it, so what it touches is not stated.
    Unimplemented,
}

impl std::fmt::Display for Unexpressed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(match self {
            Self::Unimplemented => {
                "an operation is unimplemented, so what it touches is not stated"
            }
        })
    }
}

/// The registers one instruction reads and writes, each list with whether it is all of them.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Registers {
    /// Those whose value on entry it reads, in the order its operations first read them.
    pub reads: Vec<Register>,
    /// Those it writes, in the order its operations first write them.
    pub writes: Vec<Register>,
    /// Sealed where every operation names what it reads; open where one reads registers it does not name.
    pub(crate) reads_account: r2source::Account<UnstatedOperands>,
    /// Sealed where every operation names what it writes; open where one writes registers it does not name.
    pub(crate) writes_account: r2source::Account<UnstatedOperands>,
}

impl Registers {
    /// The sides whose list may miss a register, `reads` then `writes`, as `ao` names them.
    pub fn unlisted(&self) -> impl Iterator<Item = &'static str> + '_ {
        [
            ("reads", &self.reads_account),
            ("writes", &self.writes_account),
        ]
        .into_iter()
        .filter(|(_, account)| matches!(account.absent(), r2source::Absence::Unknown(_)))
        .map(|(side, _)| side)
    }
}

/// Why an instruction's register list may miss a register: an operation touches registers its
/// operands do not name (`syscall`, `cpuid`), [`r2il::Listed::Unlisted`] (D834).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
pub(crate) struct UnstatedOperands;

impl UnstatedOperands {
    /// The account one side's [`r2il::Listed`] states.
    pub(crate) const fn account(listed: r2il::Listed) -> r2source::Account<Self> {
        match listed {
            r2il::Listed::Operands => r2source::Account::sealed(r2source::Owner::LiftedOperands),
            r2il::Listed::Unlisted => r2source::Account::open(Self),
        }
    }
}

/// A register-space range, and its name as the listing spells it where the specification names it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Register {
    pub storage: r2il::Varnode,
    pub name: Option<String>,
}

/// Something the engine can say about one instruction.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Annotation {
    pub kind: AnnotationKind,
    /// Why the claim is believed and what it assumes; a refusal or an unknown shows its kind's mark.
    pub confidence: Confidence,
    /// Which number in the operand body this is about, where exactly one of
    /// them spells it. Two operands holding the same value leave this empty
    /// rather than guessing which was meant.
    pub operand: Option<NumberSpan>,
    /// Whether the claim names an address this program maps; the reference index is these.
    pub reference: bool,
}

impl Annotation {
    /// How the instruction uses the address, where the claim is a reference.
    pub fn role(&self) -> Option<Role> {
        self.reference.then(|| self.kind.role()).flatten()
    }

    /// The cell a reader sees: the kind's for a refusal or an unknown, else the confidence's (D580).
    pub fn mark(&self) -> Mark {
        match self.kind.standing() {
            Standing::Fact => self.confidence.mark(),
            Standing::Refused => Mark::Refused,
            Standing::Unknown => Mark::Unknown,
        }
    }

    /// The order a line's notes take, weakest first: by mark, then the weaker confidence first.
    pub fn weakest_first(&self, other: &Self) -> std::cmp::Ordering {
        Mark::weakest_first(
            (self.mark(), &self.confidence),
            (other.mark(), &other.confidence),
        )
    }
}

/// Whether a claim states a fact, refuses one with a typed reason, or asked and holds no answer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Standing {
    Fact,
    Refused,
    Unknown,
}

/// What one annotation claims.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AnnotationKind {
    /// The instruction encodes a transfer of control to this address.
    Target { address: u64, call: bool },
    /// The instruction reads this many bytes at this address.
    Reads { address: u64, width: u32 },
    /// The instruction writes this many bytes at this address.
    Writes { address: u64, width: u32 },
    /// The instruction forms this address, whatever the next instruction does with it.
    ///
    /// A number that moves a page when the instruction does, or an absolute one handed to a pointer parameter (doc/adr-query-database.md, "Formed addresses").
    Computes { value: u64 },
    /// The value this instruction defines lies in this range wherever it is
    /// live.
    ///
    /// Not refined to this point. The range is narrowed where the value is
    /// defined, because every execution that defines it passes there, so
    /// reading it as what the storage holds *here* would claim more than was
    /// proved.
    Bounds {
        storage: r2ssa::CanonicalStorageId,
        low: u64,
        high: u64,
        stride: u64,
    },
    /// The revision this answer names holds this value at that address, and the loader leaves it there.
    ///
    /// Not "the load returns it". Nothing here says the bytes will still be
    /// these when the instruction runs, and saying so would be the one claim
    /// a listing cannot support.
    Holds {
        address: u64,
        width: u32,
        value: u64,
    },
    /// The loader writes this address into the word at that address before
    /// the program runs, as the container states it; like `Holds`, not that
    /// the load returns it, only what the word starts as.
    Loaded {
        address: u64,
        width: u32,
        value: u64,
    },
    /// Once the loader is done, the word this line is holds this address of
    /// the program: the container states the loader writes it there.
    ///
    /// The claim of a word rather than an instruction, which is how a
    /// pointer in data refers to what it points at.
    Points { value: u64 },
    /// The revision holds this text where a claim on the line uses the address as data; like `Holds`, never that the line reads it.
    ///
    /// Never at a transfer's target: a call or a jump there executes the bytes.
    Text { address: u64, text: String },
    /// The text the revision holds where this line moves a constant whole and no owner states a
    /// use of it: what the bytes would read if it were an address, which nothing claims (D571).
    TextIfAddress { address: u64, text: String },
    /// The call this line makes: what its boundary proved it hands the callee, or why it proved no mapping.
    Call {
        callee: Option<u64>,
        arguments: Result<Vec<CallArgument>, r2ssa::CallBoundaryRefusal>,
        /// That the call never comes back, where the callee's or the site's `Never` proves it.
        noreturn: Option<Fact<bool>>,
    },
    /// This line sets the argument `index` of the call at `call`.
    ArgumentOf { call: u64, index: usize },
    /// This line transfers through a table to one arm per case.
    Switch {
        /// Each case value and the arm it reaches.
        arms: Vec<(u64, u64)>,
        default: Option<u64>,
        table: Option<crate::native::DispatchTable>,
    },
    /// The dispatch at `dispatch` reaches this line for these selector values.
    Case { values: Vec<u64>, dispatch: u64 },
    /// The dispatch at `dispatch` sends here every selector value that is no case, by the guard ending at `guard`.
    Default { dispatch: u64, guard: u64 },
    /// An indirect transfer the walk could not follow, so nothing is said of where it goes.
    Unresolved,
    /// This line begins a loop's header: the blocks that return to it and those control leaves it for.
    Loop { latches: Vec<u64>, exits: Vec<u64> },
    /// A value this header carries moves by `step` on every trip round the latch, at `width_bits`.
    Induction {
        storage: r2ssa::CanonicalStorageId,
        init: Option<Operand>,
        step: r2ssa::InductionStep,
        width_bits: u32,
    },
    /// How many times this header runs when control leaves through the loop's one exit.
    Trips(Trips),
    /// This line returns the function's result in this storage, standing as `afi` states it (D584).
    Returns {
        storage: Option<r2ssa::CanonicalStorageId>,
        standing: super::ResultStanding,
    },
}

/// One argument a call hands on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CallArgument {
    pub index: usize,
    pub slot: ArgumentSlot,
    /// The one value it is, where that is exact.
    pub value: Option<u64>,
}

/// Where an argument is passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ArgumentSlot {
    Register(r2ssa::CanonicalStorageId),
    /// At this offset from the stack pointer the callee is entered with.
    Stack(i64),
}

/// A value a claim names: one exact number, or what a storage held when the function was entered.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Operand {
    Exact(u64),
    Entry(r2ssa::CanonicalStorageId),
}

/// A loop's trip count, exact or an affine form over what the function was entered with.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Trips {
    Exact(u64),
    /// `Σ coefficient·storage@entry + constant`, read unsigned modulo `2^width_bits`.
    Affine {
        terms: Vec<(r2ssa::CanonicalStorageId, u64)>,
        constant: u64,
        width_bits: u32,
    },
}

impl AnnotationKind {
    /// Whether the claim is a fact, a refusal or an unknown; every kind is named, so a new one decides.
    pub const fn standing(&self) -> Standing {
        match self {
            Self::Call {
                arguments: Err(_), ..
            } => Standing::Refused,
            Self::Unresolved | Self::TextIfAddress { .. } => Standing::Unknown,
            // An unproven or refused result is a refusal with `afi`'s cause (D584, adr-display rule 7).
            Self::Returns {
                standing: super::ResultStanding::Decided(_),
                ..
            } => Standing::Fact,
            Self::Returns { .. } => Standing::Refused,
            Self::Target { .. }
            | Self::Reads { .. }
            | Self::Writes { .. }
            | Self::Computes { .. }
            | Self::Bounds { .. }
            | Self::Holds { .. }
            | Self::Loaded { .. }
            | Self::Points { .. }
            | Self::Text { .. }
            | Self::Call { .. }
            | Self::ArgumentOf { .. }
            | Self::Switch { .. }
            | Self::Case { .. }
            | Self::Default { .. }
            | Self::Loop { .. }
            | Self::Induction { .. }
            | Self::Trips(_) => Standing::Fact,
        }
    }
}

impl AnnotationKind {
    /// What the instruction does with the address, where the claim is about its use of one.
    pub fn role(&self) -> Option<Role> {
        match *self {
            Self::Target { call: true, .. } => Some(Role::Call),
            Self::Target { call: false, .. } => Some(Role::Jump),
            Self::Reads { width, .. } => Some(Role::Read { width }),
            Self::Writes { width, .. } => Some(Role::Write { width }),
            Self::Computes { .. } | Self::Points { .. } => Some(Role::Value),
            // A range, what the revision holds, and what a certificate says are no use of an address.
            _ => None,
        }
    }

    /// The address in the program this claim is about, where it is about one.
    pub fn address(&self) -> Option<u64> {
        match *self {
            Self::Target { address, .. }
            | Self::Reads { address, .. }
            | Self::Writes { address, .. }
            | Self::Holds { address, .. }
            | Self::Loaded { address, .. }
            | Self::Text { address, .. }
            | Self::TextIfAddress { address, .. } => Some(address),
            Self::Computes { value } | Self::Points { value } => Some(value),
            _ => None,
        }
    }
}
