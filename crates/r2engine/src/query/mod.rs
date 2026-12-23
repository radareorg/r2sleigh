//! One typed surface every command answers from.
//!
//! The engine owns its facts, and until now the only consumer that read them
//! was the decompiler. A listing built its lines by rewriting the decoder's
//! prose and guessing which numbers were addresses, so it could neither say
//! what it had proved nor say what it had merely noticed. This module is the
//! request and the answer: a caller says what it wants and how much work it is
//! willing to pay for, and gets records rather than text.
//!
//! Two rules hold everything else up. Cost is a work-admission policy and
//! never a precision knob, so allowing more work can only decide whether a
//! fact could be established, never what the fact means. And every answer
//! names the state of the program it was computed against, so no two answers
//! in one view can describe different programs.

pub mod annotate;
pub mod db;
pub mod decode;
pub mod proved;
pub mod records;
pub mod references;
pub mod replay;

pub use decode::{instructions, listing};

/// What the analysis queries have computed and served.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct AnalysisStats {
    /// Discovery over the whole program, `aa`: every function's walk and returns, asked once.
    pub survey: db::QueryStats,
    pub analysed: db::QueryStats,
    pub sealed: db::QueryStats,
    pub callee_reads: db::QueryStats,
    /// Callees resolved against the owners of their result, which every caller asks.
    pub resolved: db::QueryStats,
    /// Arities settled over the hand-on graph, each body's once (D694).
    pub arity: db::QueryStats,
    pub rendered: db::QueryStats,
    /// The program's reference index, built on first demand (`ax`, the closed world's every way in).
    pub references: db::QueryStats,
    /// The closed world's boundaries, one per callee, each decided once.
    pub call_boundaries: db::QueryStats,
    /// The calls to one function joined, one per node of the forwarder graph.
    pub direct_sites: db::QueryStats,
    /// Bodies walked, a body lifted again counted again (D354).
    pub walked: db::QueryStats,
    /// Take owners read for their takes' fates, each once for all its takes (D400).
    pub owner_takes: db::QueryStats,
    /// Dependencies the query graph forbids that a computation reached; zero in a sound engine.
    pub defects: u64,
    /// Builds made anew against their owners' statements (D365).
    pub rebuilt: u64,
    /// Frame object models built, one `FrameReach` each (D403).
    pub frames_built: u64,
    /// Static prefixes collected, one per build recovery read (D289).
    pub static_prefixes: u64,
    /// Value visits the frame walks propagated (D365).
    pub frame_walk_steps: u64,
    /// Sink points and candidate places the frame walks' decisions read (D365).
    pub frame_decision_steps: u64,
    /// Convention seals made to read dispatch tables, every round (D403).
    pub table_seals: u64,
    /// Captures decoded again because their walk's lift held no genuine block; 0 on x86 and
    /// AArch64, which commit no decoder context (D716).
    pub relifted: u64,
    /// Captures a walk said it held the lift of and did not: a defect, held at 0 (D716).
    pub unwalked: u64,
    /// Nodes entered plus edges followed by the program's condensations, `V + E` each (D412).
    pub condensed: u64,
    /// Site fates `DirectSites` computed itself; 0 where the callers-first read held `N ⊆ N⁺` (D354).
    pub site_fates_in_direct_sites: u64,
    /// Site fates the callers-first read asked that no `DirectSites` joined, `|A⁺ \ A|` (D354).
    pub site_fates_never_joined: u64,
    /// Site fates the callers-first read asked of a body a deep read had lifted first (D354).
    pub site_fates_relifted: u64,
    /// Resolved answers whose arity is not the one `Arity` settles; 0 (D694).
    pub arity_unwitnessed: u64,
    /// Settled bodies A1's containment was checked on (D730); `None` where the witness does not
    /// run, a release build (`r2ssa::arity::WITNESS`, D743).
    pub arity_contained: Option<u64>,
    /// Of those, the bodies whose may-read set misses a slot they read raw: 0 (D730).
    pub arity_uncontained: Option<u64>,
    /// Of those, the checks with no slot witnessed or every slot readable (D768).
    pub arity_vacuous: Option<u64>,
    /// Settled bodies A1 could not check, having no recovered skeleton (D768).
    pub arity_unchecked: Option<u64>,
}
pub use proved::Proved;
pub use r2source::confidence::{Confidence, Fact, Mark};
pub use r2ssa::InductionStep;
/// The process's element visits, in all and by call site, in a `work-meter` build (D417): a count
/// of the process, not of one program, so it stays out of [`AnalysisStats`].
pub use r2ssa::dense::{element_visits as scans, element_visits_by_site as scan_sites};
pub use r2ssa::{CallBoundaryRefusal, UnstatedImport, VariadicCallsiteArgumentCountRefusal};
/// The call-read work counted in a `work-meter` build (D436, D432).
pub use r2ssa::{CallReadsMeter, call_reads_built};
/// What a `ret` line says of the result: the one standing `afi` reads, r2types' (D584).
pub use r2types::ResultStanding;
pub use records::{
    Annotation, AnnotationKind, Answered, ArgumentSlot, CallArgument, Callee, Decoders,
    Instruction, Line, Listing, Memory, Operand, Parameters, Register, Registers, Semantics,
    Standing, Stop, Trips, Unexpressed, Unlifted, WalkedBody,
};
pub use references::{
    Claim, Coverage, Gap, Reference, References, ReferencesTo, Referring, Role, Unread,
};

/// How much work a request permits.
///
/// A ladder of scheduling, not of truth: allowing more work decides whether a
/// fact could be established, never what the fact means. Each rung admits
/// everything below it, and a rung is added when something asks for it rather
/// than because a plan named it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Work {
    /// Spell the instruction; its P-code is built only to commit the decoder context, and not returned.
    Decode,
    /// Lift one instruction and fold within it.
    InstructionLocal,
    /// Follow the run after each instruction, which says whether a number one
    /// instruction computes is an address or a step towards one. A run may be
    /// entered anywhere, so nothing is folded across its instructions.
    BlockLocal,
    /// List inside the walked body: the fold starts afresh at each of its blocks, its def-use settles what the run cannot, and a prepared function adds what was proved.
    Function,
}

/// Why an answer stopped where it did.
///
/// Kept apart from the facts on purpose: a deadline is a fact about this
/// request, not about the program, and a consumer that cannot tell them apart
/// will eventually print one as the other.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Completion {
    /// Everything asked for was answered.
    Complete,
    /// The program maps nothing at this address, so there was nothing to read.
    Unmapped { at: u64 },
}

/// One answer, and how far it got.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Answer<T> {
    pub value: T,
    pub completion: Completion,
}

impl<T> Answer<T> {
    pub const fn complete(value: T) -> Self {
        Self {
            value,
            completion: Completion::Complete,
        }
    }

    /// Whether everything asked for was answered.
    pub fn is_complete(&self) -> bool {
        self.completion == Completion::Complete
    }
}
