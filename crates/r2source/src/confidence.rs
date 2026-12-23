//! How far a fact the engine derives about a program can be trusted, and what it assumes.
//!
//! A fact the container states is as good as the file. Everything else is a
//! reading of the bytes, and a reading is only as good as what it rests on:
//! the instruction it decoded, the declaration it believed, and the premises
//! it took for granted about the world the program runs in. A consumer that
//! cannot tell a stated fact from a read one, or a read one from one that
//! assumes nobody outside the image calls in, has to treat all of them as the
//! weakest. So the fact carries both, and this is the one type that says it.

use std::collections::BTreeSet;

mod evidence;

pub use evidence::{Evidence, EvidenceClass, NoClass, Statement};

/// How strongly a fact is known, strongest first.
///
/// One scale for every fact, so a consumer states the least grade it acts on
/// rather than testing how one producer happened to flag its output. Derived
/// from the [`Basis`], never stored beside it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub enum Grade {
    /// The file says so, in its tables or its debug information.
    Stated,
    /// Exact: the bytes were read and the reading proves it.
    Proven,
    /// Proven true everywhere and exact nowhere: a bound.
    Bounded,
    /// A declaration says so, found for this program by a name.
    Declared,
    /// A reading of the bytes that nothing proves.
    Read,
    /// A convention's default, with no evidence about this program at all.
    Assumed,
    /// Asked, and nothing answers: only a [`Known::Unknown`] grades so, never a basis.
    Unknown,
}

impl Grade {
    /// The grade as answers spell it.
    pub const fn spelled(self) -> &'static str {
        match self {
            Self::Stated => "stated",
            Self::Proven => "proven",
            Self::Bounded => "bounded",
            Self::Declared => "declared",
            Self::Read => "read",
            Self::Assumed => "assumed",
            Self::Unknown => "unknown",
        }
    }
}

/// What a derived fact is read from, strongest first.
///
/// Ordered by how much is being claimed, so a consumer may take everything at
/// or above the level it is willing to act on, and a fact found twice keeps
/// the stronger reason: a symbol that is also called is stated, not inferred.
/// The order refines [`Grade`]'s: every basis sorts with its grade.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub enum Basis {
    /// The image says so. An entry point, an initialiser or finaliser array
    /// slot, a symbol typed as a function, a linkage stub the format declares.
    /// Nothing is inferred and nothing can be wrong here that is not wrong in
    /// the file.
    Stated,
    /// The image's debug information says so: what the compiler wrote down
    /// about the source it compiled.
    DebugInfo,
    /// The instruction alone says so: where it transfers, what it accesses,
    /// or the bound its own operations put on what it writes.
    Decoded,
    /// A walked body calls it. One decoded call instruction with a constant
    /// target, which is a reading of bytes this engine did itself.
    Called,
    /// Evaluated over the run of instructions around it in its block.
    Folded,
    /// Exact over the whole function: its def-use, or a certificate `r2ssa`
    /// issued.
    Certified,
    /// A bound an analysis over the whole function proved.
    Solved,
    /// A walked body hands it to a function whose declaration says that
    /// parameter is a function.
    ///
    /// `entry0` never calls `main`: it passes it to `__libc_start_main`, whose
    /// prototype spells the first parameter `func`. The address is a function
    /// on the declaration's authority plus a constant this engine folded, so
    /// it is weaker than a call the machine makes and stronger than a
    /// transfer that may be a jump inside one function.
    Handed,
    /// A library's prototype, found by the name of an import: true of this
    /// program only if the import is the library's function.
    Declared,
    /// A callee's own body loads or stores through the parameter the value
    /// arrives in.
    Dereferenced,
    /// A walked body leaves for it without returning. The same reading, over
    /// an instruction that is a jump: whether the target is a function of its
    /// own or a continuation of this one is exactly what a tail call makes
    /// ambiguous.
    Reached,
    /// A type that is only the width of the carrier the value travels in:
    /// what the body was read to use, saying nothing of pointer, sign or name.
    CarrierWidth,
    /// What the calling convention does by default, read from no byte.
    Convention,
}

impl Basis {
    /// Every basis, strongest first.
    pub const ALL: [Self; 13] = [
        Self::Stated,
        Self::DebugInfo,
        Self::Decoded,
        Self::Called,
        Self::Folded,
        Self::Certified,
        Self::Solved,
        Self::Handed,
        Self::Declared,
        Self::Dereferenced,
        Self::Reached,
        Self::CarrierWidth,
        Self::Convention,
    ];

    /// Whether a type on this basis states the C type, where every other basis states only a
    /// width: debug information or a library's declaration (D261).
    pub const fn states_type(self) -> bool {
        matches!(self, Self::DebugInfo | Self::Declared)
    }

    /// How strongly a fact on this basis is known.
    pub const fn grade(self) -> Grade {
        match self {
            Self::Stated | Self::DebugInfo => Grade::Stated,
            Self::Decoded | Self::Called | Self::Folded | Self::Certified => Grade::Proven,
            Self::Solved => Grade::Bounded,
            Self::Handed | Self::Declared => Grade::Declared,
            Self::Dereferenced | Self::Reached | Self::CarrierWidth => Grade::Read,
            Self::Convention => Grade::Assumed,
        }
    }

    /// The basis as answers spell it.
    pub const fn spelled(self) -> &'static str {
        match self {
            Self::Stated => "stated",
            Self::DebugInfo => "debug-info",
            Self::Decoded => "decoded",
            Self::Called => "called",
            Self::Folded => "folded",
            Self::Certified => "certified",
            Self::Solved => "solved",
            Self::Handed => "handed",
            Self::Declared => "declared",
            Self::Dereferenced => "dereferenced",
            Self::Reached => "reached",
            Self::CarrierWidth => "carrier-width",
            Self::Convention => "convention",
        }
    }
}

/// Something a derived fact takes for granted that no byte of the image states.
///
/// A premise is not evidence. It is the condition under which the evidence
/// means what the fact says, and a consumer that cannot grant it must not
/// act on the fact.
#[derive(
    Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize, serde::Deserialize,
)]
pub enum Premise {
    /// Every transfer into the code is one the image shows: no caller outside
    /// it -- another image, a callback registered at run time, generated
    /// code -- reaches a function other than the ways this image reaches it.
    /// What a function's callers all pass, or that it has no caller, holds
    /// only under this.
    ClosedWorld,
    /// The source the program was compiled from has no undefined behaviour,
    /// so what the compiler was entitled to assume of it holds of the machine
    /// code too: a signed add does not wrap, an access stays in its object.
    UbFreeSource,
    /// The routine the container names `runtime.morestack` keeps the Go runtime's contract: it
    /// grows the stack and resumes the caller after the call, which then re-enters. A name states
    /// the routine; only this premise says it behaves as the runtime does.
    GoRuntime,
    /// The code is compiler output: a callee writes its caller's frame only through an address
    /// the caller exposed, and no caller reads a stack parameter home back (D471, a ruling).
    FrameIsolation,
    /// An unversioned ELF import is defined by the one `DT_NEEDED` library whose cited headers
    /// declare it: no other library the program needs exports that name (D701, a ruling).
    HeaderLinkage,
    /// The program runs on Linux, though no note or interpreter in the container says so (D829).
    LinuxKernel,
    /// `long` and pointers are 64 bits wide, though no row states the target's data model (D832).
    LP64DataModel,
    /// The program was compiled from C, though nothing in the container names its language (D837).
    SourceLanguageC,
    /// Accesses by different agents to overlapping bytes, one a write and one plain, are ordered by
    /// the program's lifted synchronising operations (ruling R1, formal-evidence-opsem.md).
    DataRaceFree,
    /// The binary was compiled from a typed source whose uses determine its types: the type
    /// solver's premise (ruling R4, formal-evidence-opsem.md).
    TypedSource,
}

impl Premise {
    /// Every premise, in order.
    pub const ALL: [Self; 10] = [
        Self::ClosedWorld,
        Self::UbFreeSource,
        Self::GoRuntime,
        Self::FrameIsolation,
        Self::HeaderLinkage,
        Self::LinuxKernel,
        Self::LP64DataModel,
        Self::SourceLanguageC,
        Self::DataRaceFree,
        Self::TypedSource,
    ];

    /// The premise as answers spell it.
    pub const fn spelled(self) -> &'static str {
        match self {
            Self::ClosedWorld => "closed-world",
            Self::UbFreeSource => "ub-free",
            Self::GoRuntime => "go-runtime",
            Self::FrameIsolation => "frame-isolation",
            Self::HeaderLinkage => "header-linkage",
            Self::LinuxKernel => "linux-kernel",
            Self::LP64DataModel => "lp64",
            Self::SourceLanguageC => "c-source",
            Self::DataRaceFree => "data-race-free",
            Self::TypedSource => "typed-source",
        }
    }
}

/// A set of premises: one bit per [`Premise`], so a set stays `Copy` and compares in `O(1)`,
/// ordered as the sorted sequence it holds.
#[derive(Clone, Copy, Default, PartialEq, Eq, Hash)]
pub struct Premises(u16);

// Sixteen premises fill the word: a seventeenth widens `Premises` before it compiles.
const _: () = assert!(Premise::ALL.len() <= u16::BITS as usize);

impl Premises {
    pub const fn new() -> Self {
        Self(0)
    }

    const fn bit(premise: Premise) -> u16 {
        1 << premise as u16
    }

    /// Whether `premise` was not already held.
    pub fn insert(&mut self, premise: Premise) -> bool {
        let fresh = !self.contains(&premise);
        self.0 |= Self::bit(premise);
        fresh
    }

    pub const fn contains(&self, premise: &Premise) -> bool {
        self.0 & Self::bit(*premise) != 0
    }

    pub const fn is_empty(&self) -> bool {
        self.0 == 0
    }

    pub const fn len(&self) -> usize {
        self.0.count_ones() as usize
    }

    pub const fn is_subset(&self, other: &Self) -> bool {
        self.0 & !other.0 == 0
    }

    pub const fn is_superset(&self, other: &Self) -> bool {
        other.is_subset(self)
    }

    /// The premises held, in [`Premise`]'s order.
    pub fn iter(&self) -> impl Iterator<Item = Premise> + Clone + '_ {
        Premise::ALL
            .into_iter()
            .filter(|premise| self.contains(premise))
    }
}

impl Ord for Premises {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.iter().cmp(other.iter())
    }
}

impl PartialOrd for Premises {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Premises {
    /// Every premise either set holds: one `or`, so `Confidence::and` is `O(1)`.
    const fn union(self, other: Self) -> Self {
        Self(self.0 | other.0)
    }
}

impl Extend<Premise> for Premises {
    fn extend<I: IntoIterator<Item = Premise>>(&mut self, premises: I) {
        for premise in premises {
            self.insert(premise);
        }
    }
}

impl FromIterator<Premise> for Premises {
    fn from_iter<I: IntoIterator<Item = Premise>>(premises: I) -> Self {
        let mut set = Self::new();
        set.extend(premises);
        set
    }
}

impl std::fmt::Debug for Premises {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_set().entries(self.iter()).finish()
    }
}

impl serde::Serialize for Premises {
    fn serialize<S: serde::Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(self.iter())
    }
}

/// A source that states a fact (D410): a cited row, debug information, a kernel's document or a
/// runtime model, minted only from that owner's statement.
#[doc = "```compile_fail,E0423\nlet forged = r2source::Citation(());\n```"]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Citation(Cited);

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
enum Cited {
    Row,
    /// A row an unversioned import binds under [`Premise::HeaderLinkage`].
    LinkedRow,
    DebugInfo,
    Kernel,
    /// A kernel document read under [`Premise::LinuxKernel`]: no note names the system (D829).
    AssumedKernel,
    Runtime,
}

impl Citation {
    /// A row that cites its source; radare2's uncited rows mint none (D395).
    pub fn of(row: &r2abi::LibraryRow) -> Option<Self> {
        row.cited().then_some(Self(Cited::Row))
    }

    /// A cited row the import binds only under [`Premise::HeaderLinkage`] (D701).
    pub fn linked(row: &r2abi::LibraryRow) -> Option<Self> {
        row.cited().then_some(Self(Cited::LinkedRow))
    }

    /// The debug information's declaration of the function at `entry`, where no other contests it.
    pub fn debug_info(declarations: &r2abi::Declarations, entry: u64) -> Option<Self> {
        let stated = declarations.function_at(entry).is_some();
        (stated && !declarations.is_contested(entry)).then_some(Self(Cited::DebugInfo))
    }

    /// The document stating that interrupt `vector` never comes back under `kernel` (D229).
    pub fn interrupt<R>(kernel: &Known<r2abi::Kernel, R>, arch: &str, vector: u64) -> Option<Self> {
        let (kernel, cited) = Self::kernel(kernel)?;
        r2abi::syscalls::interrupt_never_returns(kernel, arch, vector).map(|_| Self(cited))
    }

    /// The kernel source stating system call `number` never comes back under `kernel` (D505).
    pub fn syscall<R>(
        kernel: &Known<r2abi::Kernel, R>,
        arch: &str,
        bits: u32,
        number: u64,
    ) -> Option<Self> {
        let (kernel, cited) = Self::kernel(kernel)?;
        r2abi::syscalls::syscall_never_returns(kernel, arch, bits, number).map(|_| Self(cited))
    }

    /// A kernel the container states cites its document; one held only under
    /// [`Premise::LinuxKernel`] cites it under that premise, never as `Cited::Kernel` (D829).
    fn kernel<R>(kernel: &Known<r2abi::Kernel, R>) -> Option<(r2abi::Kernel, Cited)> {
        if let Some(stated) = kernel.value() {
            return Some((*stated, Cited::Kernel));
        }
        let assumed = Premises::from_iter([Premise::LinuxKernel]);
        (kernel.granted(&assumed)).map(|linux| (*linux, Cited::AssumedKernel))
    }

    /// The Go runtime model naming `name` among the routines its compiler ends a block at; what it
    /// states holds under [`Premise::GoRuntime`].
    pub fn runtime(name: &str) -> Option<Self> {
        r2abi::runtime::exits(name).then_some(Self(Cited::Runtime))
    }
}

/// What a "never comes back" rests on (doc/adr-call-boundary.md, "S30 as built"; RULING 1.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum NeverProof {
    /// A cited row, a runtime model or the binary's debug information states it.
    Declared,
    /// Every end of the body is a transfer a statement or a `Composed` callee proves halts (D229).
    Composed,
    /// No walk of the body reached a return: a lower bound on what it does, never proof.
    NoReturnReached,
}

impl NeverProof {
    /// The proof as answers spell it.
    pub const fn spelled(self) -> &'static str {
        match self {
            Self::Declared => "declared",
            Self::Composed => "composed",
            Self::NoReturnReached => "no return reached",
        }
    }
}

/// Why nothing decides whether a call comes back (D797): the code after it is kept and the call
/// carries a visible "may not return" marker, never a silent "comes back".
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum ReturnUnknown {
    /// The callee's body could not be read, so no walk of it decides.
    Unread,
    /// An import no library row states: nothing says whether it returns.
    Unstated,
    /// No walk reached the callee's entry, so the fixpoint holds no answer for it.
    Unwalked,
    /// The callee returns only by a tail into one nothing decides comes back.
    Through,
}

impl ReturnUnknown {
    /// Why, as the marker spells it.
    pub const fn spelled(self) -> &'static str {
        match self {
            Self::Unread => "its body could not be read",
            Self::Unstated => "no library row states it",
            Self::Unwalked => "no walk reached it",
            Self::Through => "it returns only through a tail call nothing decides",
        }
    }
}

/// A call that never comes back: what states it, and what it takes for granted. A proving one is
/// minted only from a [`Citation`] or from proving ends (D410).
#[doc = "```compile_fail,E0451\nlet never = r2source::Never { proof: r2source::NeverProof::Declared, premises: Default::default() };\n```"]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Never {
    proof: NeverProof,
    premises: BTreeSet<Premise>,
}

impl Never {
    /// What `citation` states, assuming what its source does: the runtime model its contract.
    pub fn cited(citation: Citation) -> Self {
        let premises = match citation.0 {
            Cited::Runtime => BTreeSet::from([Premise::GoRuntime]),
            Cited::LinkedRow => BTreeSet::from([Premise::HeaderLinkage]),
            Cited::AssumedKernel => BTreeSet::from([Premise::LinuxKernel]),
            Cited::Row | Cited::DebugInfo | Cited::Kernel => BTreeSet::new(),
        };
        Self {
            proof: NeverProof::Declared,
            premises,
        }
    }

    /// A body every one of whose `ends` proves it never comes back (D229), assuming what each
    /// does; `None` where there is no end or one is a bound.
    pub fn composed<'a>(ends: impl IntoIterator<Item = &'a Self>) -> Option<Self> {
        let mut premises = BTreeSet::new();
        let mut any = false;
        for end in ends {
            premises.extend(end.proves()?.iter().copied());
            any = true;
        }
        any.then_some(Self {
            proof: NeverProof::Composed,
            premises,
        })
    }

    /// No walk of the body reached a return: a bound, never proof.
    pub const fn unreached() -> Self {
        Self::bound(NeverProof::NoReturnReached)
    }

    const fn bound(proof: NeverProof) -> Self {
        Self {
            proof,
            premises: BTreeSet::new(),
        }
    }

    /// The same claim, also taking `premises` for granted: only ever weaker.
    #[must_use]
    pub fn assuming(mut self, premises: impl IntoIterator<Item = Premise>) -> Self {
        self.premises.extend(premises);
        self
    }

    /// What the proof takes for granted where it proves the call never comes back; `None` for a
    /// bound. The one predicate: a consumer that cannot carry a premise demands none.
    pub const fn proves(&self) -> Option<&BTreeSet<Premise>> {
        match self.proof {
            NeverProof::Declared | NeverProof::Composed => Some(&self.premises),
            NeverProof::NoReturnReached => None,
        }
    }

    pub const fn proof(&self) -> NeverProof {
        self.proof
    }

    pub const fn premises(&self) -> &BTreeSet<Premise> {
        &self.premises
    }
}

/// A fact's standing as a reader sees it: one ASCII cell after a note's `;`, weakest first
/// (doc/adr-display.md, D580). `Refused` and `Unknown` come from a fact's kind, never a confidence.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub enum Mark {
    /// A refusal, whose reason follows.
    Refused,
    /// Asked, and no answer or reason.
    Unknown,
    /// A convention's default.
    Assumed,
    /// A reading nothing proves.
    Read,
    /// A declaration found by a name.
    Declared,
    /// A bound.
    Bound,
    /// Stated or proven under a premise.
    Premise,
    /// Stated or proven, assuming nothing.
    Holds,
}

impl Mark {
    /// Every mark, weakest first.
    pub const ALL: [Self; 8] = [
        Self::Refused,
        Self::Unknown,
        Self::Assumed,
        Self::Read,
        Self::Declared,
        Self::Bound,
        Self::Premise,
        Self::Holds,
    ];

    /// The cell a listing writes after `;`.
    pub const fn cell(self) -> char {
        match self {
            Self::Refused => '!',
            Self::Unknown => '?',
            Self::Assumed => '_',
            Self::Read => '.',
            Self::Declared => '^',
            Self::Bound => '~',
            Self::Premise => '*',
            Self::Holds => ' ',
        }
    }

    /// What a reader takes the cell to say, as the legend, `ao` and the JSON spell it
    /// (doc/adr-display.md, "Visual grammar").
    pub const fn reads_as(self) -> &'static str {
        match self {
            Self::Holds => "holds",
            Self::Premise => "holds if the premise holds",
            Self::Bound => "holds as the bound the text spells",
            Self::Declared => "holds if the declaration is right",
            Self::Read => "a width or a use, no type",
            Self::Assumed => "the ABI default, no evidence",
            Self::Unknown => "asked, no answer, no reason",
            Self::Refused => "refused; the reason follows",
        }
    }

    /// The order a line's notes take, weakest first: by mark, then the weaker confidence first;
    /// `Confidence::cmp` is basis-first, so it cannot order marks (doc/adr-display.md).
    pub fn weakest_first(a: (Self, &Confidence), b: (Self, &Confidence)) -> std::cmp::Ordering {
        a.0.cmp(&b.0).then_with(|| b.1.cmp(a.1))
    }
}

/// Why a fact about a program is believed, and what that belief assumes.
///
/// Ordered strongest first: by basis, then by how many premises it takes for
/// granted, so the same basis with fewer premises is the stronger claim, then
/// by which, so the order is total.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize)]
pub struct Confidence {
    pub basis: Basis,
    /// What the fact takes for granted. Empty where it assumes nothing beyond its basis.
    pub premises: Premises,
}

impl Confidence {
    /// A belief on this basis that assumes nothing else.
    pub const fn of(basis: Basis) -> Self {
        Self {
            basis,
            premises: Premises::new(),
        }
    }

    /// The same belief, also resting on `premise`.
    pub fn assuming(mut self, premise: Premise) -> Self {
        self.premises.insert(premise);
        self
    }

    /// How strongly the fact is known.
    #[inline]
    pub const fn grade(&self) -> Grade {
        self.basis.grade()
    }

    /// How strongly the fact holds with no premise granted: a premise caps it at assumed (D836).
    #[inline]
    pub fn ungranted_grade(&self) -> Grade {
        if self.premises.is_empty() {
            self.grade()
        } else {
            self.grade().max(Grade::Assumed)
        }
    }

    /// The cell a reader sees: a premise marks a stated or proven fact, and a weaker grade
    /// keeps its own mark whatever it assumes.
    pub fn mark(&self) -> Mark {
        match self.grade() {
            Grade::Stated | Grade::Proven if self.premises.is_empty() => Mark::Holds,
            Grade::Stated | Grade::Proven => Mark::Premise,
            Grade::Bounded => Mark::Bound,
            Grade::Declared => Mark::Declared,
            Grade::Read => Mark::Read,
            Grade::Assumed => Mark::Assumed,
            Grade::Unknown => Mark::Unknown,
        }
    }

    /// What a fact derived from two others is believed on: the weaker basis,
    /// taking for granted everything either does.
    #[must_use]
    pub fn and(mut self, other: &Self) -> Self {
        self.basis = self.basis.max(other.basis);
        self.premises = self.premises.union(other.premises);
        self
    }
}

impl Ord for Confidence {
    fn cmp(&self, other: &Self) -> std::cmp::Ordering {
        self.basis
            .cmp(&other.basis)
            .then(self.premises.len().cmp(&other.premises.len()))
            .then_with(|| self.premises.cmp(&other.premises))
    }
}

impl PartialOrd for Confidence {
    fn partial_cmp(&self, other: &Self) -> Option<std::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

/// `called`, or `handed+closed-world+ub-free`: the basis, then each premise.
impl std::fmt::Display for Confidence {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.basis.spelled())?;
        for premise in self.premises.iter() {
            write!(f, "+{}", premise.spelled())?;
        }
        Ok(())
    }
}

/// A value the engine derived, with why it is believed.
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize)]
pub struct Fact<T> {
    pub value: T,
    pub confidence: Confidence,
}

impl<T> Fact<T> {
    pub fn new(value: T, confidence: impl Into<Confidence>) -> Self {
        Self {
            value,
            confidence: confidence.into(),
        }
    }

    pub const fn grade(&self) -> Grade {
        self.confidence.grade()
    }

    /// The value, where it is known at least as strongly as `least`.
    pub fn at_least(&self, least: Grade) -> Option<&T> {
        (self.grade() <= least).then_some(&self.value)
    }

    /// The same belief about a value computed from this one.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Fact<U> {
        Fact {
            value: f(self.value),
            confidence: self.confidence,
        }
    }

    /// A value computed from this one and `other`, believed as the weaker.
    pub fn with<U, V>(self, other: Fact<U>, f: impl FnOnce(T, U) -> V) -> Fact<V> {
        Fact {
            confidence: self.confidence.and(&other.confidence),
            value: f(self.value, other.value),
        }
    }
}

impl From<Basis> for Confidence {
    fn from(basis: Basis) -> Self {
        Self::of(basis)
    }
}

/// A basis that is evidence about this program: every [`Basis`] but `Convention`, so a value
/// [`Known::stated`] holds always answers [`Known::value`] (D836 G1).
#[doc = "```compile_fail,E0308\nlet _ = r2source::Known::<u8, ()>::stated(8, r2source::Basis::Convention);\n```"]
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub struct Evidenced(Basis);

impl Evidenced {
    /// Decoded from the instruction bytes alone, as the op-semantics table states its rows (D841).
    pub const DECODED: Self = Self(Basis::Decoded);

    /// `basis` as evidence, or `None` for a convention, which states nothing about the program.
    pub const fn of(basis: Basis) -> Option<Self> {
        match basis {
            Basis::Stated
            | Basis::DebugInfo
            | Basis::Decoded
            | Basis::Called
            | Basis::Folded
            | Basis::Certified
            | Basis::Solved
            | Basis::Handed
            | Basis::Declared
            | Basis::Dereferenced
            | Basis::Reached
            | Basis::CarrierWidth => Some(Self(basis)),
            Basis::Convention => None,
        }
    }

    pub const fn basis(self) -> Basis {
        self.0
    }

    pub const STATED: Self = Self(Basis::Stated);
    pub const CALLED: Self = Self(Basis::Called);
    pub const REACHED: Self = Self(Basis::Reached);
    pub const HANDED: Self = Self(Basis::Handed);
}

// `Convention` is last, so the evidenced bases are the slots `0..COUNT`.
const _: () = assert!(Basis::Convention as usize == Basis::ALL.len() - 1);

/// A statement slot per evidenced basis: what one kind of record says, overwritten only by
/// the same kind (Rule F).
impl EvidenceClass for Evidenced {
    type Slots<X> = [X; Basis::ALL.len() - 1];
    fn slots<X>(mut each: impl FnMut() -> X) -> Self::Slots<X> {
        std::array::from_fn(|_| each())
    }
    fn slot(self) -> usize {
        self.0 as usize
    }
}

/// A held value with its basis and premises. Private fields: the only reads of the value are
/// the gates [`Known::value`] and [`Known::granted`] (D836 G2).
#[doc = "```compile_fail,E0451\nlet _ = r2source::Held { value: 8u8, confidence: r2source::Basis::Stated.into() };\n```"]
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize)]
pub struct Held<T> {
    value: T,
    confidence: Confidence,
}

impl<T> Held<T> {
    /// Why the value is believed; never the bare convention (no premise on a `Convention` basis).
    pub const fn confidence(&self) -> &Confidence {
        &self.confidence
    }
}

/// A fact with its warrant, or its producer's reason it has none (D836): no `Default`, no `From`.
/// Ordered `Unknown` below every held fact, held ones by [`Confidence`], whose `and` is the meet.
#[doc = "```compile_fail,E0599\nlet _ = r2source::Known::<u8, ()>::default();\n```"]
#[doc = "```compile_fail,E0277\nlet _: r2source::Known<u8, ()> = 1u8.into();\n```"]
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize)]
pub enum Known<T, R> {
    /// A value with its warrant, read only through the gates.
    Held(Held<T>),
    /// No answer, and why.
    Unknown(R),
}

impl<T, R> Known<T, R> {
    /// Held on `basis` alone: the container, debug information, a cited row, a certificate.
    pub fn stated(value: T, basis: Evidenced) -> Self {
        Self::held(value, Confidence::of(basis.basis()))
    }

    /// Held on `basis` only where `premise` is granted, as a convention's default is.
    pub fn assumed(value: T, basis: Basis, premise: Premise) -> Self {
        Self::held(value, Confidence::of(basis).assuming(premise))
    }

    const fn held(value: T, confidence: Confidence) -> Self {
        Self::Held(Held { value, confidence })
    }

    /// The value, where it holds granting nothing: no premise, and a basis above a convention.
    #[inline]
    pub fn value(&self) -> Option<&T> {
        match self {
            Self::Held(held) if held.confidence.ungranted_grade() < Grade::Assumed => {
                Some(&held.value)
            }
            Self::Held(_) | Self::Unknown(_) => None,
        }
    }

    /// The value, where `granted` (r2engine grants them) covers its named premises; no held fact
    /// is the bare convention, so with no premise this is [`Known::value`].
    pub fn granted(&self, granted: &Premises) -> Option<&T> {
        match self {
            Self::Held(held) => held
                .confidence
                .premises
                .is_subset(granted)
                .then_some(&held.value),
            Self::Unknown(_) => None,
        }
    }

    /// How strongly the fact is known granting nothing: a premise grades it assumed at best.
    #[inline]
    pub fn grade(&self) -> Grade {
        match self {
            Self::Held(held) => held.confidence.ungranted_grade(),
            Self::Unknown(_) => Grade::Unknown,
        }
    }

    /// The cell a reader sees, an unknown fact's included.
    pub fn mark(&self) -> Mark {
        match self {
            Self::Held(held) => held.confidence.mark(),
            Self::Unknown(_) => Mark::Unknown,
        }
    }

    /// The same fact, also resting on `premise`.
    pub fn assuming(self, premise: Premise) -> Self {
        match self {
            Self::Held(held) => Self::held(held.value, held.confidence.assuming(premise)),
            Self::Unknown(reason) => Self::Unknown(reason),
        }
    }
}

/// Why a fact is unknown (spec §1.5, "Reasons"): `combine` is associative, commutative and
/// idempotent, so the order sources arrive in cannot show.
pub trait Reason: Clone + Eq {
    /// Two held sources disagree.
    fn conflict() -> Self;
    /// No source of a slot has spoken (Rule F).
    fn unread() -> Self;
    /// Why, where both operands are unknown.
    #[must_use]
    fn combine(self, other: Self) -> Self;
}

/// The combinators of ruling R2: each held result rests on the weakest basis and the union of
/// the premises of the inputs it read (law LU), and none chooses "the better" warrant.
impl<T, R> Known<T, R> {
    /// The same warrant on a value computed from this one.
    pub fn map<U>(self, f: impl FnOnce(T) -> U) -> Known<U, R> {
        match self {
            Self::Held(held) => Known::held(f(held.value), held.confidence),
            Self::Unknown(reason) => Known::Unknown(reason),
        }
    }

    /// A fact computed from this one, resting on both warrants: never on less than what
    /// selected it (LM2).
    pub fn and_then<U>(self, f: impl FnOnce(T) -> Known<U, R>) -> Known<U, R> {
        match self {
            Self::Held(held) => match f(held.value) {
                Known::Held(then) => Known::held(then.value, then.confidence.and(&held.confidence)),
                Known::Unknown(reason) => Known::Unknown(reason),
            },
            Self::Unknown(reason) => Known::Unknown(reason),
        }
    }

    /// Both facts on both warrants; the leftmost unknown's reason otherwise (LA1).
    pub fn zip<U>(self, other: Known<U, R>) -> Known<(T, U), R> {
        self.and_then(|value| other.map(|then| (value, then)))
    }
}

impl<T: Eq, R: Reason> Known<T, R> {
    /// Agreement: the value both hold, resting on both; a conflict where they differ, and
    /// strict in an unknown.
    pub fn meet(self, other: Self) -> Self {
        match (self, other) {
            (Self::Held(a), Self::Held(b)) if a.value != b.value => Self::Unknown(R::conflict()),
            (Self::Held(a), Self::Held(b)) => Self::held(a.value, a.confidence.and(&b.confidence)),
            (Self::Unknown(r), Self::Unknown(s)) => Self::Unknown(r.combine(s)),
            (Self::Unknown(r), Self::Held(_)) | (Self::Held(_), Self::Unknown(r)) => {
                Self::Unknown(r)
            }
        }
    }
}

/// Bochvar's strict connectives and McCarthy's left-sequential ones (spec §1.8): nothing
/// decides past an unknown operand it reads (law N8).
impl<R: Reason> Known<bool, R> {
    fn strict(self, other: Self, f: impl FnOnce(bool, bool) -> bool) -> Self {
        match (self, other) {
            (Self::Held(a), Self::Held(b)) => {
                Self::held(f(a.value, b.value), a.confidence.and(&b.confidence))
            }
            (Self::Unknown(r), Self::Unknown(s)) => Self::Unknown(r.combine(s)),
            (Self::Unknown(r), Self::Held(_)) | (Self::Held(_), Self::Unknown(r)) => {
                Self::Unknown(r)
            }
        }
    }

    /// Both held, `a && b` on both warrants.
    pub fn and(self, other: Self) -> Self {
        self.strict(other, |a, b| a && b)
    }

    /// Both held, `a || b` on both warrants.
    pub fn or(self, other: Self) -> Self {
        self.strict(other, |a, b| a || b)
    }

    /// A held `false` decides on its own warrant and `then` is not read; a held `true` is
    /// `then` on both warrants.
    pub fn and_seq(self, then: impl FnOnce() -> Self) -> Self {
        self.and_then(|value| {
            if value {
                then()
            } else {
                Self::stated_bool(false)
            }
        })
    }

    /// A held `true` decides on its own warrant and `then` is not read; a held `false` is
    /// `then` on both warrants.
    pub fn or_seq(self, then: impl FnOnce() -> Self) -> Self {
        self.and_then(|value| {
            if value {
                Self::stated_bool(true)
            } else {
                then()
            }
        })
    }

    /// The unit of `and_then`: a value on the top warrant, so it adds nothing (spec N1).
    fn stated_bool(value: bool) -> Self {
        Self::held(value, Confidence::of(Basis::Stated))
    }
}

/// The other value on the same warrant.
impl<R> std::ops::Not for Known<bool, R> {
    type Output = Self;

    fn not(self) -> Self {
        self.map(|value| !value)
    }
}

/// Who may seal an [`Account`]: one variant per index, added with the lemma that its producer
/// lists every entry of its kind (ROADMAP D836).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, serde::Serialize)]
pub enum Owner {
    /// One instruction's register reads or writes (`r2il::register_accesses`): every operation
    /// `r2il::Listed::Operands` marks names each register it touches in its operands (D834).
    LiftedOperands,
}

/// Whether an index lists every entry its producer could find (D836): opaque and no `Default`, so
/// only [`Account::sealed`] by an [`Owner`] makes a missing entry a proven absence (G3).
#[doc = "```compile_fail,E0599\nlet _ = r2source::Account::<()>::default();\n```"]
#[doc = "```compile_fail,E0599\nlet _ = r2source::Account::<()>::Complete;\n```"]
#[doc = "```compile_fail,E0423\nlet _ = r2source::ProvenAbsent(());\n```"]
#[must_use]
#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize)]
pub struct Account<C>(Repr<C>);

#[derive(Debug, Clone, PartialEq, Eq, Hash, serde::Serialize)]
enum Repr<C> {
    Sealed,
    Open(C),
}

impl<C> Account<C> {
    /// An index that may miss an entry, for `cause`.
    pub const fn open(cause: C) -> Self {
        Self(Repr::Open(cause))
    }

    /// An index `owner` proves complete; the proof is `owner`'s, stated where it seals.
    pub const fn sealed(owner: Owner) -> Self {
        let _: Owner = owner;
        Self(Repr::Sealed)
    }

    /// What an entry the index does not list means.
    pub const fn absent(&self) -> Absence<&C> {
        match &self.0 {
            Repr::Sealed => Absence::Proven(ProvenAbsent(())),
            Repr::Open(cause) => Absence::Unknown(cause),
        }
    }
}

/// A proof that an entry is absent: minted only by [`Account::absent`] on a sealed account.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
pub struct ProvenAbsent(());

/// What a missing entry means: absent, or unknown for the cause that left its index open.
#[must_use]
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, serde::Serialize)]
pub enum Absence<C> {
    Proven(ProvenAbsent),
    Unknown(C),
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A kernel the container states cites its document bare; one held under `LinuxKernel`
    /// cites it under that premise; none held cites nothing (D829).
    #[test]
    fn a_kernel_citation_carries_the_premise_its_kernel_is_held_under() {
        let premises =
            |citation: Option<Citation>| citation.map(|c| Never::cited(c).premises().clone());
        let stated = Known::<_, ()>::stated(r2abi::Kernel::Linux, Evidenced::STATED);
        let assumed =
            Known::<_, ()>::assumed(r2abi::Kernel::Linux, Basis::Stated, Premise::LinuxKernel);
        let unknown = Known::<r2abi::Kernel, ()>::Unknown(());
        let exit = |kernel| premises(Citation::syscall(kernel, "x86-64", 64, 60));
        assert_eq!(exit(&stated), Some(BTreeSet::new()));
        assert_eq!(exit(&assumed), Some(BTreeSet::from([Premise::LinuxKernel])));
        assert_eq!(exit(&unknown), None);
        let windows = Known::<_, ()>::stated(r2abi::Kernel::Windows, Evidenced::STATED);
        let fastfail = |kernel| premises(Citation::interrupt(kernel, "x86-64", 0x29));
        assert_eq!(fastfail(&windows), Some(BTreeSet::new()));
        assert_eq!(fastfail(&unknown), None);
    }

    /// Every confidence over every basis and set of premises: the domain is
    /// finite, so these laws are checked whole rather than sampled.
    fn every_confidence() -> Vec<Confidence> {
        let sets = [
            vec![],
            vec![Premise::ClosedWorld],
            vec![Premise::UbFreeSource],
            vec![Premise::ClosedWorld, Premise::UbFreeSource],
        ];
        let assuming = |basis: Basis, premises: &[Premise]| {
            premises
                .iter()
                .fold(Confidence::of(basis), |held, premise| {
                    held.assuming(*premise)
                })
        };
        Basis::ALL
            .iter()
            .flat_map(|basis| sets.iter().map(|premises| assuming(*basis, premises)))
            .collect()
    }

    /// Every pair of confidences, each pair once in each order.
    fn pairs(all: &[Confidence]) -> impl Iterator<Item = (&Confidence, &Confidence)> {
        all.iter().flat_map(|a| all.iter().map(move |b| (a, b)))
    }

    /// A "may not return" marker names its reason: each reason spells apart from every other.
    #[test]
    fn each_unknown_return_spells_its_own_reason() {
        let all = [
            ReturnUnknown::Unread,
            ReturnUnknown::Unstated,
            ReturnUnknown::Unwalked,
            ReturnUnknown::Through,
        ];
        let spelled = all.map(ReturnUnknown::spelled);
        assert!(spelled.iter().all(|why| why.contains(' ')), "{spelled:?}");
        assert_eq!(spelled.iter().collect::<BTreeSet<_>>().len(), all.len());
    }

    #[test]
    fn the_basis_order_refines_the_grade_order() {
        assert!(Basis::ALL.windows(2).all(|pair| pair[0] < pair[1]));
        assert!(
            Basis::ALL
                .windows(2)
                .all(|pair| pair[0].grade() <= pair[1].grade())
        );
    }

    #[test]
    fn fewer_premises_on_one_basis_are_the_stronger_claim() {
        let all = every_confidence();
        let comparable =
            pairs(&all).filter(|(a, b)| a.basis == b.basis && a.premises.is_subset(&b.premises));
        for (a, b) in comparable {
            assert!(a <= b, "{a} should be at least as strong as {b}");
        }
        // A fact found twice keeps the stronger of its two confidences whole.
        let called = Confidence::of(Basis::Called);
        let stated = Confidence::of(Basis::Stated).assuming(Premise::ClosedWorld);
        assert_eq!(called.min(stated.clone()), stated);
    }

    #[test]
    fn a_derived_fact_is_no_stronger_than_what_it_is_derived_from() {
        let all = every_confidence();
        for a in &all {
            assert_eq!(&a.clone().and(a), a, "and is idempotent");
        }
        for (a, b) in pairs(&all) {
            let both = a.clone().and(b);
            assert_eq!(both, b.clone().and(a), "and commutes");
            assert!(
                &both >= a && &both >= b,
                "{both} is stronger than {a} or {b}"
            );
            assert!(both.premises.is_superset(&a.premises));
            let associates = all
                .iter()
                .all(|c| both.clone().and(c) == a.clone().and(&b.clone().and(c)));
            assert!(associates, "and associates over {a} and {b}");
        }
    }

    #[test]
    fn a_fact_answers_only_a_consumer_that_accepts_its_grade() {
        let declared = Fact::new(4u32, Basis::Declared);
        assert_eq!(declared.at_least(Grade::Read), Some(&4));
        assert_eq!(declared.at_least(Grade::Declared), Some(&4));
        assert_eq!(declared.at_least(Grade::Proven), None);
        let sum = declared.with(Fact::new(1u32, Basis::Certified), |a, b| a + b);
        assert_eq!(sum.value, 5);
        assert_eq!(sum.grade(), Grade::Declared);
        assert_eq!(
            Confidence::of(Basis::Handed)
                .assuming(Premise::UbFreeSource)
                .assuming(Premise::ClosedWorld)
                .to_string(),
            "handed+closed-world+ub-free"
        );
    }

    /// A cited row bound under the header linkage states its "never" assuming it; an uncited row
    /// states none (D701).
    #[test]
    fn a_linked_row_s_never_assumes_the_header_linkage() {
        let rows = r2abi::LibraryRows::embedded(r2abi::CLibrary::Glibc);
        let abort = rows
            .row(r2abi::LibraryId::Portable, "abort")
            .expect("abort's cited row");
        let linked = Never::cited(Citation::linked(abort).expect("a cited row"));
        assert_eq!(
            linked.proves(),
            Some(&BTreeSet::from([Premise::HeaderLinkage]))
        );
        assert_eq!(
            Never::cited(Citation::of(abort).expect("cited")).proves(),
            Some(&BTreeSet::new())
        );
        let uncited =
            r2abi::LibraryRows::parse(r2abi::LibraryId::Glibc, "f=func\nfunc.f.ret=void\n");
        let f = uncited.row(r2abi::LibraryId::Glibc, "f").expect("f");
        assert!(Citation::linked(f).is_none());
        assert_eq!(Premise::HeaderLinkage.spelled(), "header-linkage");
    }

    /// Every set of premises: `Premise` has 10 variants, so 1024 sets.
    fn every_premise_set() -> Vec<Premises> {
        (0..1u16 << Premise::ALL.len())
            .map(|bits| {
                let held = Premise::ALL.iter().enumerate();
                let held = held.filter(|(index, _)| bits & (1 << index) != 0);
                held.map(|(_, premise)| *premise).collect()
            })
            .collect()
    }

    /// The mark over every basis and premise set (D580): a space only where nothing is assumed
    /// past a stated or proven basis, and a premise never hides behind a space.
    #[test]
    fn the_mark_is_a_space_only_for_a_stated_or_proven_fact_with_no_premise() {
        let sets = every_premise_set();
        assert_eq!(sets.len(), 1 << Premise::ALL.len());
        let strong = |grade| matches!(grade, Grade::Stated | Grade::Proven);
        for basis in Basis::ALL {
            for premises in &sets {
                let confidence = Confidence {
                    basis,
                    premises: *premises,
                };
                let cell = confidence.mark().cell();
                let exact = strong(basis.grade()) && premises.is_empty();
                let assumed = strong(basis.grade()) && !premises.is_empty();
                assert_eq!(cell == ' ', exact, "{confidence}");
                assert_eq!(cell == '*', assumed, "{confidence}");
                assert!(!matches!(confidence.mark(), Mark::Refused | Mark::Unknown));
            }
        }
        // Without premises the mark falls as the grade does.
        for (a, b) in Basis::ALL
            .iter()
            .flat_map(|a| Basis::ALL.iter().map(move |b| (a, b)))
        {
            if a.grade() <= b.grade() {
                assert!(
                    Confidence::of(*a).mark() >= Confidence::of(*b).mark(),
                    "{a:?} {b:?}"
                );
            }
        }
        let cells = Mark::ALL.map(Mark::cell);
        assert!(cells.iter().all(char::is_ascii));
        assert_eq!(BTreeSet::from(cells).len(), 8);
        assert!(Mark::ALL.windows(2).all(|pair| pair[0] < pair[1]));
    }

    /// Notes sort by mark first: `Confidence`'s own order is basis-first, so it puts
    /// `stated+closed-world` above `certified` while its mark is the weaker.
    #[test]
    fn notes_sort_by_mark_before_confidence() {
        let assumed = Confidence::of(Basis::Stated).assuming(Premise::ClosedWorld);
        let certified = Confidence::of(Basis::Certified);
        assert!(assumed < certified);
        assert!(assumed.mark() < certified.mark());
        let mut notes = vec![
            certified.clone(),
            Confidence::of(Basis::Solved),
            assumed.clone(),
        ];
        notes.sort_by(|a, b| Mark::weakest_first((a.mark(), a), (b.mark(), b)));
        assert_eq!(notes, [Confidence::of(Basis::Solved), assumed, certified]);
    }
}

#[cfg(test)]
mod never_tests {
    use super::{Citation, Never, NeverProof, Premise};

    /// A composition proves only from proving ends, at least one, assuming what each does (D410).
    #[test]
    fn a_composition_needs_an_end_and_proves_only_from_proofs() {
        let go = Never::cited(Citation::runtime("runtime.gopanic").expect("the model names it"));
        assert_eq!(go.premises(), &[Premise::GoRuntime].into());
        assert_eq!(Never::composed([]), None);
        assert_eq!(Never::composed([&go, &Never::unreached()]), None);
        assert_eq!(Never::composed([&Never::unreached()]), None);
        let composed = Never::composed([&go, &go]).expect("every end proves");
        assert_eq!(composed.proof(), NeverProof::Composed);
        assert_eq!(composed.proves(), Some(&[Premise::GoRuntime].into()));
        assert_eq!(
            Never::unreached().assuming([Premise::ClosedWorld]).proves(),
            None
        );
    }
}

#[cfg(test)]
mod known_tests {
    use super::{
        Absence, Account, Basis, Evidenced, Grade, Known, Mark, Premise, Premises, ProvenAbsent,
        Repr,
    };

    fn stated(basis: Basis) -> Evidenced {
        Evidenced::of(basis).expect("a basis above a convention")
    }

    /// A default is a fact only under a premise r2engine grants; unknown answers nothing (D836).
    #[test]
    fn an_assumed_fact_answers_only_under_its_granted_premises() {
        let stated = Known::<u8, ()>::stated(8, stated(Basis::Stated));
        let assumed = stated.clone().assuming(Premise::LP64DataModel);
        assert_eq!(stated.value(), Some(&8));
        assert_eq!(assumed.value(), None);
        assert_eq!(assumed.granted(&Premises::new()), None);
        let lp64 = Premises::from_iter([Premise::LP64DataModel]);
        assert_eq!(assumed.granted(&lp64), Some(&8));
        let both = assumed.assuming(Premise::LinuxKernel);
        assert_eq!(both.granted(&lp64), None);
        let unknown = Known::<u8, &str>::Unknown("no row");
        assert_eq!(unknown.value(), None);
        assert_eq!(unknown.granted(&Premises::from_iter(Premise::ALL)), None);
        assert_eq!(unknown.grade(), Grade::Unknown);
        assert!(
            Basis::ALL
                .iter()
                .all(|basis| basis.grade() < Grade::Unknown)
        );
    }

    /// A convention is no evidence, so it is held only under a premise it names (D836 G1).
    #[test]
    fn a_convention_basis_is_no_stated_value() {
        assert_eq!(Evidenced::of(Basis::Convention), None);
        for basis in Basis::ALL {
            let evidenced = Evidenced::of(basis).map(Evidenced::basis);
            assert_eq!(evidenced, (basis != Basis::Convention).then_some(basis));
        }
        let lp64 = Known::<u8, ()>::assumed(8, Basis::Convention, Premise::LP64DataModel);
        assert_eq!(lp64.value(), None);
        let granted = Premises::from_iter([Premise::LP64DataModel]);
        assert_eq!(lp64.granted(&granted), Some(&8));
    }

    /// A premise grades a fact assumed whatever its basis, so `grade() <= Declared` grants nothing.
    #[test]
    fn a_premise_grades_a_stated_basis_assumed() {
        let assumed = Known::<u8, ()>::assumed(8, Basis::Stated, Premise::LP64DataModel);
        assert_eq!(assumed.grade(), Grade::Assumed);
        assert!(assumed.grade() > Grade::Declared);
        assert_eq!(assumed.mark(), Mark::Premise);
        for basis in Basis::ALL.into_iter().filter_map(Evidenced::of) {
            let held = Known::<u8, ()>::stated(0, basis);
            assert!(held.value().is_some() && held.grade() < Grade::Assumed);
            assert_eq!(held.granted(&Premises::new()), held.value());
        }
    }

    /// No constructor holds the bare convention, and each held value is read only through a
    /// gate: every stated fact answers `value()`, every assumed one only `granted` (D836 G1, G2).
    #[test]
    fn every_held_fact_answers_exactly_its_gates() {
        let all = Premises::from_iter(Premise::ALL);
        let bare = |known: &Known<u8, ()>| {
            let Known::Held(held) = known else {
                return false;
            };
            held.confidence().basis == Basis::Convention && held.confidence().premises.is_empty()
        };
        let stated = |basis| Evidenced::of(basis).map(|basis| Known::<u8, ()>::stated(1, basis));
        for stated in Basis::ALL.into_iter().filter_map(stated) {
            assert!(!bare(&stated));
            assert_eq!((stated.value(), stated.granted(&all)), (Some(&1), Some(&1)));
        }
        let pairs = Basis::ALL
            .into_iter()
            .flat_map(|b| Premise::ALL.map(move |p| (b, p)));
        for (basis, premise) in pairs {
            let assumed = Known::<u8, ()>::assumed(1, basis, premise);
            let derived = stated(basis).map(|stated| stated.assuming(premise));
            let others: Premises = Premise::ALL.into_iter().filter(|p| *p != premise).collect();
            for known in [Some(assumed), derived].into_iter().flatten() {
                assert!(!bare(&known));
                let only = Premises::from_iter([premise]);
                assert_eq!((known.value(), known.granted(&only)), (None, Some(&1)));
                assert_eq!(known.granted(&others), None);
            }
        }
    }

    /// Each grade is spelled apart, an unknown one included (`afi`'s JSON reads it).
    #[test]
    fn each_grade_spells_its_own_word() {
        let grades = [
            Grade::Stated,
            Grade::Proven,
            Grade::Bounded,
            Grade::Declared,
            Grade::Read,
            Grade::Assumed,
            Grade::Unknown,
        ];
        let spelled = grades.map(Grade::spelled);
        assert_eq!(spelled.last(), Some(&"unknown"));
        let distinct: std::collections::BTreeSet<_> = spelled.iter().collect();
        assert_eq!(distinct.len(), spelled.len());
        assert!(spelled.iter().all(|word| !word.is_empty()));
    }

    /// A missing entry is a proven absence only in a sealed index (D836).
    #[test]
    fn an_open_index_proves_no_absence() {
        let sealed = Account::<&str>(Repr::Sealed);
        assert_eq!(sealed.absent(), Absence::Proven(ProvenAbsent(())));
        assert_eq!(
            Account::open("rep stos").absent(),
            Absence::Unknown(&"rep stos")
        );
    }
}

#[cfg(kani)]
#[cfg_attr(test, mutants::skip)] // Kani proves it; no `cargo test` build compiles it.
mod kani_proofs {
    use super::{Basis, Confidence, Evidenced, Grade, Known, Premise, Premises, Reason};

    pub(super) fn any_basis() -> Basis {
        let index: usize = kani::any();
        kani::assume(index < Basis::ALL.len());
        Basis::ALL[index]
    }

    /// Any of the `2^|Premise::ALL|` sets, over the whole `u16` word.
    pub(super) fn any_premises() -> Premises {
        let bits: u16 = kani::any();
        kani::assume(u32::from(bits) < 1 << Premise::ALL.len());
        Premises(bits)
    }

    pub(super) fn any_premise() -> Premise {
        let index: usize = kani::any();
        kani::assume(index < Premise::ALL.len());
        Premise::ALL[index]
    }

    pub(super) fn any_confidence() -> Confidence {
        Confidence {
            basis: any_basis(),
            premises: any_premises(),
        }
    }

    /// `grade()` falls as a fact weakens Stated -> Assumed -> Unknown, strictly where the basis
    /// is above a convention; a value answers granting nothing exactly above Assumed (D836).
    #[kani::proof]
    fn grade_is_monotone_as_a_fact_weakens() {
        let basis = any_basis();
        let assumed = Known::<u8, ()>::assumed(0, basis, any_premise());
        let unknown = Known::<u8, ()>::Unknown(());
        if let Some(evidenced) = Evidenced::of(basis) {
            let stated = Known::<u8, ()>::stated(0, evidenced);
            assert!(stated.grade() < assumed.grade());
            assert!(stated.value().is_some() && stated.grade() < Grade::Assumed);
        }
        assert!(assumed.grade() >= Grade::Assumed);
        assert!(assumed.grade() < unknown.grade());
        assert!(unknown.grade() == Grade::Unknown);
        assert!(assumed.value().is_none() && unknown.value().is_none());
        let (granted, more) = (any_premises(), any_premises());
        if granted.is_subset(&more) && assumed.granted(&granted).is_some() {
            assert!(assumed.granted(&more).is_some());
        }
    }

    /// Lemma 1: `Confidence::and` is the meet of the claim order, the weaker basis and the
    /// union of premises, over every basis and every set of premises.
    #[kani::proof]
    fn and_is_the_meet_of_the_claim_order() {
        let (a, b, c) = (any_confidence(), any_confidence(), any_confidence());
        let ab = a.clone().and(&b);
        assert!(ab == b.clone().and(&a));
        assert!(a.clone().and(&a) == a);
        assert!(ab.clone().and(&c) == a.clone().and(&b.clone().and(&c)));
        assert!(ab.basis == a.basis.max(b.basis));
        assert!(ab.premises.is_superset(&a.premises) && ab.premises.is_superset(&b.premises));
        let p = any_premise();
        assert!(ab.premises.contains(&p) == (a.premises.contains(&p) || b.premises.contains(&p)));
    }

    /// Lemma 3: no constructor or `assuming` holds the bare convention, and `and` keeps it out.
    #[kani::proof]
    fn only_the_bare_convention_is_no_warrant_and_and_keeps_it_out() {
        let bare = |known: &Known<u8, ()>| match known {
            Known::Held(held) => {
                let confidence = held.confidence();
                confidence.basis == Basis::Convention && confidence.premises.is_empty()
            }
            Known::Unknown(()) => false,
        };
        let basis = any_basis();
        let assumed = Known::<u8, ()>::assumed(0, basis, any_premise());
        assert!(!bare(&assumed) && !bare(&assumed.assuming(any_premise())));
        if let Some(evidenced) = Evidenced::of(basis) {
            assert!(!bare(&Known::<u8, ()>::stated(0, evidenced)));
        }
        let (a, b) = (any_confidence(), any_confidence());
        let warrant = |c: &Confidence| c.basis != Basis::Convention || !c.premises.is_empty();
        if warrant(&a) && warrant(&b) {
            assert!(warrant(&a.and(&b)));
        }
    }

    /// A reason monoid for the proofs: the least cause wins, so `combine` is a semilattice.
    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    pub(super) enum Why {
        Budget,
        Unreadable,
        Unread,
        Conflict,
    }

    impl Reason for Why {
        fn conflict() -> Self {
            Self::Conflict
        }
        fn unread() -> Self {
            Self::Unread
        }
        fn combine(self, other: Self) -> Self {
            self.min(other)
        }
    }

    fn any_why() -> Why {
        match kani::any::<u8>() % 4 {
            0 => Why::Budget,
            1 => Why::Unreadable,
            2 => Why::Unread,
            _ => Why::Conflict,
        }
    }

    /// Any fact the constructors can hold: every basis and premise set but the bare convention.
    pub(super) fn any_known() -> Known<bool, Why> {
        if kani::any() {
            let confidence = any_confidence();
            kani::assume(confidence.basis != Basis::Convention || !confidence.premises.is_empty());
            Known::held(kani::any(), confidence)
        } else {
            Known::Unknown(any_why())
        }
    }

    /// The claim order: unknown below every held fact; a held one below another of its value
    /// on a basis no stronger and on every premise the other rests on.
    pub(super) fn below(lo: &Known<bool, Why>, hi: &Known<bool, Why>) -> bool {
        match (lo, hi) {
            (Known::Unknown(_), _) => true,
            (Known::Held(_), Known::Unknown(_)) => false,
            (Known::Held(lo), Known::Held(hi)) => {
                lo.value == hi.value
                    && hi.confidence.basis <= lo.confidence.basis
                    && hi.confidence.premises.is_subset(&lo.confidence.premises)
            }
        }
    }

    pub(super) fn view(known: &Known<bool, Why>, granted: Premises) -> Option<bool> {
        known.granted(&granted).copied()
    }

    /// `lo`'s view is no stronger than `hi`'s: nothing, or the same value.
    pub(super) fn view_le(lo: Option<bool>, hi: Option<bool>) -> bool {
        lo.is_none() || lo == hi
    }

    pub(super) fn premises_of<T>(known: &Known<T, Why>) -> Option<Premises> {
        match known {
            Known::Held(held) => Some(held.confidence.premises),
            Known::Unknown(_) => None,
        }
    }

    /// R2's law LU: a held result rests on exactly the union of its inputs' premises.
    #[kani::proof]
    fn a_combined_fact_carries_the_union_of_its_inputs_premises() {
        let (a, b) = (any_known(), any_known());
        let both = premises_of(&a)
            .zip(premises_of(&b))
            .map(|(p, q)| p.union(q));
        let union =
            |combined: Known<bool, Why>| premises_of(&combined).is_none_or(|p| Some(p) == both);
        assert!(union(a.clone().and(b.clone())));
        assert!(union(a.clone().or(b.clone())));
        assert!(union(a.clone().meet(b.clone())));
        let zipped = a.clone().zip(b);
        assert!(premises_of(&zipped).is_none() || premises_of(&zipped) == both);
        assert!(premises_of(&!a.clone()) == premises_of(&a));
    }

    /// LU for the sequential connectives: the union is over the inputs actually read.
    #[kani::proof]
    fn a_sequential_fact_carries_the_union_of_the_inputs_it_read() {
        let (a, b) = (any_known(), any_known());
        let both = premises_of(&a)
            .zip(premises_of(&b))
            .map(|(p, q)| p.union(q));
        let decides = |value| matches!(&a, Known::Held(held) if held.value == value);
        if let Some(premises) = premises_of(&a.clone().and_seq(|| b.clone())) {
            let read = if decides(false) {
                premises_of(&a)
            } else {
                both
            };
            assert!(Some(premises) == read);
        }
        if let Some(premises) = premises_of(&a.clone().or_seq(|| b.clone())) {
            let read = if decides(true) { premises_of(&a) } else { both };
            assert!(Some(premises) == read);
        }
    }

    /// Mono-V: strengthening one input never takes a value away under any grant.
    #[kani::proof]
    fn every_combinator_is_monotone_in_every_granted_view() {
        let (lo, hi, b) = (any_known(), any_known(), any_known());
        kani::assume(below(&lo, &hi));
        let g = any_premises();
        let le = |f: &dyn Fn(Known<bool, Why>) -> Known<bool, Why>| {
            view_le(view(&f(lo.clone()), g), view(&f(hi.clone()), g))
        };
        assert!(le(&|k| k.and(b.clone())));
        assert!(le(&|k| b.clone().and(k)));
        assert!(le(&|k| k.or(b.clone())));
        assert!(le(&|k| b.clone().or(k)));
        assert!(le(&|k| k.meet(b.clone())));
        assert!(le(&|k| b.clone().meet(k)));
        assert!(le(&|k| !k));
    }

    /// The left-sequential connectives are monotone in each argument in every granted view.
    #[kani::proof]
    fn the_left_sequential_and_is_monotone_in_every_granted_view() {
        let (lo, hi, b) = (any_known(), any_known(), any_known());
        kani::assume(below(&lo, &hi));
        let g = any_premises();
        let le = |f: &dyn Fn(Known<bool, Why>) -> Known<bool, Why>| {
            view_le(view(&f(lo.clone()), g), view(&f(hi.clone()), g))
        };
        assert!(le(&|k| k.and_seq(|| b.clone())));
        assert!(le(&|k| b.clone().and_seq(|| k)));
        assert!(le(&|k| k.or_seq(|| b.clone())));
        assert!(le(&|k| b.clone().or_seq(|| k)));
    }

    /// Kleene's strong `and` with union where both are held: the shape R2 rules out (N8).
    fn and_short_circuit(a: Known<bool, Why>, b: Known<bool, Why>) -> Known<bool, Why> {
        match (&a, &b) {
            (Known::Held(held), Known::Unknown(_)) | (Known::Unknown(_), Known::Held(held))
                if !held.value =>
            {
                Known::held(false, held.confidence.clone())
            }
            _ => a.and(b),
        }
    }

    /// Why the connectives are strict: the short circuit is not monotone once premises union.
    #[kani::proof]
    #[kani::should_panic]
    fn a_short_circuit_over_an_unknown_is_not_monotone() {
        let (lo, hi, b) = (any_known(), any_known(), any_known());
        kani::assume(below(&lo, &hi));
        let g = any_premises();
        let lower = view(&and_short_circuit(b.clone(), lo), g);
        assert!(view_le(lower, view(&and_short_circuit(b, hi), g)));
    }

    /// LS: where every premise of the result is granted, so are the inputs', and the value is
    /// the connective of theirs.
    #[kani::proof]
    fn a_granted_result_has_granted_inputs() {
        let (a, b) = (any_known(), any_known());
        let g = any_premises();
        let inputs = view(&a, g).zip(view(&b, g));
        if let Some(value) = view(&a.clone().and(b.clone()), g) {
            assert!(Some(value) == inputs.map(|(x, y)| x && y));
        }
        if let Some(value) = view(&a.or(b), g) {
            assert!(Some(value) == inputs.map(|(x, y)| x || y));
        }
    }
}

#[cfg(test)]
mod combinator_tests {
    use super::{Basis, Known, Premise, Premises, Reason};

    #[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
    enum Why {
        Budget,
        Unread,
        Conflict,
    }

    impl Reason for Why {
        fn conflict() -> Self {
            Self::Conflict
        }
        fn unread() -> Self {
            Self::Unread
        }
        fn combine(self, other: Self) -> Self {
            self.min(other)
        }
    }

    fn assumed(value: bool, premise: Premise) -> Known<bool, Why> {
        Known::assumed(value, Basis::Stated, premise)
    }

    /// Law LU: a combined fact is read only under every premise of the inputs it read, and none
    /// decides past an unknown operand (N8).
    #[test]
    fn a_combined_fact_rests_on_the_union_of_what_it_read() {
        let (p, q) = (
            assumed(true, Premise::LP64DataModel),
            assumed(false, Premise::LinuxKernel),
        );
        let both = Premises::from_iter([Premise::LP64DataModel, Premise::LinuxKernel]);
        let one = Premises::from_iter([Premise::LP64DataModel]);
        assert_eq!(p.clone().or(q.clone()).granted(&both), Some(&true));
        assert_eq!(p.clone().or(q.clone()).granted(&one), None);
        assert_eq!(p.clone().and(q.clone()).granted(&both), Some(&false));
        assert_eq!(
            p.clone().zip(q.clone()).granted(&both),
            Some(&(true, false))
        );
        assert_eq!(p.clone().meet(q.clone()), Known::Unknown(Why::Conflict));
        assert_eq!((!p).granted(&one), Some(&false));
        let unknown = Known::<bool, Why>::Unknown(Why::Budget);
        assert_eq!(q.and(unknown), Known::Unknown(Why::Budget));
    }
}
