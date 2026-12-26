//! Which addresses in a program are functions, and why each one is believed to
//! be.
//!
//! A symbol table is not discovery. `r2s` listed what the image named and
//! nothing else, so a stripped binary offered no function at all while its
//! entry points, its initialiser arrays and its procedure-linkage stubs were
//! already computed and thrown away.
//!
//! Discovery is the least set of addresses closed under "walk it and take
//! where it transfers", started from what the image states. It is a fixed
//! point, so it terminates: the set only grows, every member is an address in
//! the image, and the image is finite.
//!
//! Every address carries why it is here. That is the first inferred fact this
//! engine produces, so it is the first one that needs saying how far it can be
//! trusted -- an entry point is the format's own statement and a tail jump's
//! target is this engine's reading of one instruction, and a consumer that
//! cannot tell them apart has to treat both as the weaker.
//!
//! Which functions can return is the least fixpoint over the same walks; a defined function's name is never proof.

use std::collections::{BTreeMap, BTreeSet};

use crate::native::Program;

/// Why an address is believed to begin a function, and what that assumes.
///
/// `r2source`'s, the one type every derived fact states its trust in; the
/// engine's answers carry it, so the shell reads it from here.
pub use r2source::confidence::{
    Basis, Citation, Confidence, Evidenced, Fact, Grade, Never, NeverProof, Premise, ReturnUnknown,
};
use r2source::confidence::{Evidence, Known, NoClass, Reason, Statement};

/// Every record that offers an address as a function: one statement slot per basis, each a
/// stated record, so it is held on the strongest and no record outranks another by `Ord` (D843).
type Offers = Evidence<Evidenced, NoClass, (), Unoffered>;

/// Why an address is not believed: nothing offered it. Offers state only that it is one, so they
/// never conflict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Unoffered {
    Unread,
    Conflict,
}

impl Reason for Unoffered {
    fn conflict() -> Self {
        Self::Conflict
    }
    fn unread() -> Self {
        Self::Unread
    }
    fn combine(self, other: Self) -> Self {
        self.max(other)
    }
}

/// What the offers rest on, where any offered the address.
fn believed(offers: &Offers) -> Option<Confidence> {
    match offers.known() {
        Known::Held(held) => Some(held.confidence().clone()),
        Known::Unknown(_) => None,
    }
}

/// Whether control comes back from a call to a function: a walk or a row decides it comes back,
/// something states it never does, or nothing decides (D797).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Return {
    Comes,
    Never(Never),
    Unknown(ReturnUnknown),
}

impl Return {
    /// Whether something decides the call comes back.
    pub const fn comes(&self) -> bool {
        matches!(self, Self::Comes)
    }

    /// Whether the code after a call is kept: everywhere but a "never" (D797).
    pub(crate) const fn kept_after(&self) -> bool {
        !matches!(self, Self::Never(_))
    }

    /// The "never", where a call does not come back.
    pub const fn never(&self) -> Option<&Never> {
        match self {
            Self::Never(never) => Some(never),
            Self::Comes | Self::Unknown(_) => None,
        }
    }

    /// Why nothing decides, where nothing does.
    pub const fn unknown(&self) -> Option<ReturnUnknown> {
        match self {
            Self::Unknown(why) => Some(*why),
            Self::Comes | Self::Never(_) => None,
        }
    }
}

/// One address discovery believes is a function.
#[derive(Debug, Clone)]
pub struct Discovered {
    pub address: u64,
    pub confidence: Confidence,
    /// Whether its code is Thumb rather than the image's own instruction set.
    pub thumb: bool,
    /// What the program calls it, where anything does. Presentation only.
    pub name: Option<String>,
}

/// What one stretch of a body's walk reached, which is the whole of what discovery reads from a body.
#[derive(Debug, Clone, Default)]
pub struct Transfers {
    pub calls: Vec<u64>,
    pub tail_calls: Vec<u64>,
    /// Callees a call to which holds a fallthrough closed until they are known to return.
    pub gated: Vec<u64>,
    /// Functions control runs on into from the end of this one, which then returns what they return.
    pub falls_into: Vec<u64>,
    /// Whether the walk reached a return, or a stop it cannot see past.
    pub leaves: bool,
    /// Whether each target is entered in Thumb, where the transfer states it.
    pub entered_in: BTreeMap<u64, bool>,
}

/// A body walked first, or continued past a call once known to come back: a step reads only its
/// walk and the returns it is told (doc/adr-cold-closure.md, "D696 and D717 as built").
pub trait Steps {
    type Walk;
    type Refusal;

    /// Walk the body at `address`, in Thumb where `thumb`, past every call `returns` says comes back
    /// (a callee's address, and whether it is entered in Thumb).
    fn walk(
        &self,
        address: u64,
        thumb: bool,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<(Self::Walk, Transfers), Self::Refusal>;

    /// Continue a walk past every call to `callee`, which is now known to come back. Each step on
    /// from a walk answers a refusal where reading the body failed, which refuses that walk (D587).
    fn open(
        &self,
        walk: &mut Self::Walk,
        callee: u64,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<Transfers, Self::Refusal>;
}

/// One body's step in a discovery round (D696).
pub enum Step<W> {
    /// Its first walk, in Thumb where `thumb`.
    Walk { thumb: bool },
    /// Its walk resumed past each callee shown to come back since, ascending.
    Open { walk: W, callees: Vec<u64> },
}

/// What one step came to.
pub enum Stepped<W, E> {
    /// The first walk and what it reached, or why the body could not be walked.
    Walked(Result<(W, Transfers), E>),
    /// What each resume reached, in order, and the walk, or the refusal that stopped it (D587).
    Opened(Vec<Transfers>, Result<W, E>),
}

/// Whether a call comes back, as one round reads it: an earlier run's answer or a declaration, else
/// whether the callee joined `returning` before the round began; no step moves it (D696).
pub struct Oracle<'a> {
    /// What an earlier run settled, where the fixpoint reads one: then it runs on the database's
    /// thread, which holds those answers.
    pub known: Option<&'a dyn Fn(u64, bool) -> Option<Return>>,
    pub returning: &'a BTreeSet<u64>,
}

impl Oracle<'_> {
    /// Whether a call to `address`, entered in Thumb where `thumb`, comes back; `declared` is the
    /// walker's own declaration of it.
    pub fn comes_back(
        &self,
        declared: impl FnOnce(u64) -> Option<Return>,
        address: u64,
        thumb: bool,
    ) -> bool {
        let known = self.known.and_then(|known| known(address, thumb));
        known.or_else(|| declared(address)).map_or_else(
            || self.returning.contains(&address),
            |answer| answer.kept_after(),
        )
    }
}

/// One step taken against `returns`: the first walk, or each resume in order until one is refused.
pub fn step<S: Steps + ?Sized>(
    steps: &S,
    address: u64,
    step: Step<S::Walk>,
    returns: &dyn Fn(u64, bool) -> bool,
) -> Stepped<S::Walk, S::Refusal> {
    match step {
        Step::Walk { thumb } => Stepped::Walked(steps.walk(address, thumb, returns)),
        Step::Open { mut walk, callees } => {
            let mut reached = Vec::with_capacity(callees.len());
            for callee in callees {
                match steps.open(&mut walk, callee, returns) {
                    Ok(transfers) => reached.push(transfers),
                    Err(refusal) => return Stepped::Opened(reached, Err(refusal)),
                }
            }
            Stepped::Opened(reached, Ok(walk))
        }
    }
}

/// Each step of one round taken on this thread, in address order, against `oracle`.
pub fn round_here<W: Walker + ?Sized>(
    walker: &W,
    steps: BTreeMap<u64, Step<W::Walk>>,
    oracle: &Oracle<'_>,
) -> BTreeMap<u64, Stepped<W::Walk, W::Refusal>> {
    let returns = |callee, thumb| oracle.comes_back(|at| walker.declared(at), callee, thumb);
    let mut stepped = BTreeMap::new();
    for (address, one) in steps {
        walker.poll();
        stepped.insert(address, step(walker, address, one, &returns));
    }
    stepped
}

/// How discovery reads bodies: walked once, and continued past a call once that call is known to come back.
pub trait Walker: Steps {
    /// Each step of one round against `oracle`, by address; steps may run in any order or at once,
    /// and here run in address order on this thread (D696).
    fn round(
        &self,
        steps: BTreeMap<u64, Step<Self::Walk>>,
        oracle: &Oracle<'_>,
    ) -> BTreeMap<u64, Stepped<Self::Walk, Self::Refusal>> {
        round_here(self, steps, oracle)
    }

    /// Leave the walk where its request was stopped (D689): asked once per fixpoint step.
    fn poll(&self) {}

    /// The answers the walks so far have settled, by address and instruction set, told before any
    /// dispatch is read, so that reading one finds its callees decided.
    fn answered(&self, _returns: &BTreeMap<(u64, bool), Return>) {}

    /// Read ahead the tables the dispatch round over `walks` asks, against `answers` just told and
    /// the round's `oracle`, each as the round would read it (D696); nothing by default.
    fn read_ahead(
        &self,
        _walks: &BTreeMap<u64, Result<Self::Walk, Self::Refusal>>,
        _answers: &BTreeMap<(u64, bool), Return>,
        _oracle: &Oracle<'_>,
    ) {
    }

    /// Walk a finished body on through the arms of its dispatch tables; what the arms reach, or
    /// `None` where there is nothing new to follow, which a walker says after finitely many reads.
    fn dispatch(
        &self,
        _walk: &mut Self::Walk,
        _returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<Option<Transfers>, Self::Refusal> {
        Ok(None)
    }

    /// Whether a finished body may end at a supervisor call its seal proves halting: it holds one,
    /// reads no table and is not yet ended at one. `O(1)`.
    fn may_halt(&self, _walk: &Self::Walk) -> bool {
        false
    }

    /// Walk again a finished body that reaches no return, ending it at each supervisor call its seal
    /// proves halting (D505); what the walk reaches, or `None` where nothing halts.
    fn halt(
        &self,
        _walk: &mut Self::Walk,
        _returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<Option<Transfers>, Self::Refusal> {
        Ok(None)
    }

    /// Where a finished body hands a function to a parameter declared to take one, and whether each is Thumb.
    fn handed(
        &self,
        walk: &Self::Walk,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<Vec<(u64, bool)>, Self::Refusal>;

    /// Whether control comes back from the routine at this address as a declaration or a runtime
    /// model says; `None` for anything else.
    fn declared(&self, address: u64) -> Option<Return>;

    /// The "never" of each end of a walked body a statement proves halts, and how many ends none
    /// does; a walker that cannot say reports one unproven end.
    fn ends<'a>(&self, _walk: &'a Self::Walk) -> (Vec<&'a Never>, usize) {
        (Vec::new(), 1)
    }

    /// The function whose stated extent holds `address` past its start, where the container sizes one.
    fn within(&self, _address: u64) -> Option<u64> {
        None
    }

    /// Whether the walk decoded an instruction that begins at `address`.
    fn begins(&self, _walk: &Self::Walk, _address: u64) -> bool {
        false
    }
}

/// Which believed bodies hold each address.
///
/// Bodies overlap where compilers share a tail, so the address space is cut
/// wherever the set of bodies covering it changes; each piece names every
/// entry whose walk decoded it. Built in one sweep over the bodies' spans,
/// O(S log S) for S spans, and asked in O(log S).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Holders {
    /// Each piece by its start: its end, and the entries holding it in
    /// address order.
    pieces: BTreeMap<u64, (u64, Vec<u64>)>,
}

impl Holders {
    /// The pieces of these bodies' spans, each span with the entry it is of.
    pub fn of(spans: impl IntoIterator<Item = (u64, std::ops::Range<u64>)>) -> Self {
        // Where each body starts and stops covering, by address.
        let mut edges = BTreeMap::<u64, Vec<(u64, isize)>>::new();
        for (entry, span) in spans.into_iter().filter(|(_, span)| span.start < span.end) {
            edges.entry(span.start).or_default().push((entry, 1));
            edges.entry(span.end).or_default().push((entry, -1));
        }
        // How many of each body's spans cover the address being swept.
        let mut covering = BTreeMap::<u64, isize>::new();
        let mut pieces = BTreeMap::new();
        let mut from = None;
        for (at, changes) in edges {
            if let Some(start) = from
                && !covering.is_empty()
            {
                pieces.insert(start, (at, covering.keys().copied().collect()));
            }
            for (entry, step) in changes {
                *covering.entry(entry).or_insert(0) += step;
            }
            covering.retain(|_, count| *count != 0);
            from = Some(at);
        }
        Self { pieces }
    }

    /// Every range some body holds, in address order.
    pub fn ranges(&self) -> impl Iterator<Item = std::ops::Range<u64>> + '_ {
        (self.pieces.iter()).map(|(start, (end, _))| *start..*end)
    }

    /// Every piece with the entries holding it, in address order.
    pub fn pieces(&self) -> impl Iterator<Item = (std::ops::Range<u64>, &[u64])> + '_ {
        (self.pieces.iter()).map(|(start, (end, entries))| (*start..*end, entries.as_slice()))
    }

    /// Whether some body holds any byte of `range`: the last piece starting before its end is
    /// the only one to read, `O(log S)`.
    pub fn holds_any(&self, range: std::ops::Range<u64>) -> bool {
        let last = self.pieces.range(..range.end).next_back();
        last.is_some_and(|(_, (end, _))| *end > range.start)
    }

    /// The entries whose bodies hold this address, in address order.
    pub fn at(&self, address: u64) -> &[u64] {
        self.pieces
            .range(..=address)
            .next_back()
            .filter(|(_, (end, _))| address < *end)
            .map_or(&[], |(_, (_, entries))| entries.as_slice())
    }
}

/// Every function in the program, whether control can come back from each, and each body as the fixpoint left it.
pub struct Discovery<T, E> {
    pub functions: Vec<Discovered>,
    /// Addresses offered as functions that hold no code the file backs, which begin none (audit W29).
    pub placeless: BTreeMap<u64, Confidence>,
    /// Whether each comes back, by address and the instruction set it is walked in.
    pub returns: BTreeMap<(u64, bool), Return>,
    pub walks: BTreeMap<u64, Result<T, E>>,
}

/// Every function in the program from the seeds the image states, each in its stated instruction set, and what their bodies reach.
#[cfg_attr(
    dylint_lib = "r2sleigh_lints",
    allow(name_decides_fact, reason = "handed to an output contract")
)]
pub fn functions<W: Walker>(
    program: &dyn Program,
    seeds: impl IntoIterator<Item = (u64, Evidenced, bool)>,
    walker: &W,
) -> Discovery<W::Walk, W::Refusal> {
    let places = |address| program.places_function(address);
    let mut fixpoint = Fixpoint::new(walker, None, &places, None);
    for (address, basis, thumb) in seeds {
        fixpoint.offer(address, basis, thumb);
    }
    fixpoint.run();
    // Each body is read through its dispatch tables once its callees are decided; the arms may reach more functions.
    loop {
        let decided = fixpoint.believed.keys().chain(fixpoint.placeless.keys());
        let answers = fixpoint.keyed(fixpoint.answers(decided.copied()));
        walker.answered(&answers);
        walker.read_ahead(&fixpoint.walks, &answers, &fixpoint.oracle());
        if !fixpoint.dispatch_on() {
            break;
        }
        fixpoint.run();
    }
    let returns = fixpoint.keyed(fixpoint.answers(fixpoint.believed.keys().copied()));
    // An entry inside a stated extent is its owner's: walked for its callers, listed as none (D506).
    let alternates = fixpoint.alternates();
    fixpoint
        .walks
        .retain(|entry, _| !alternates.contains(entry));
    Discovery {
        functions: fixpoint
            .believed
            .into_iter()
            .filter(|(address, _)| !alternates.contains(address))
            .filter_map(|(address, (offers, thumb))| Some((address, believed(&offers)?, thumb)))
            .map(|(address, confidence, thumb)| Discovered {
                address,
                confidence,
                thumb,
                name: (program.name_at(address)).map(|name| name.text().to_owned()),
            })
            .collect(),
        placeless: (fixpoint.placeless.iter())
            .filter_map(|(address, offers)| Some((*address, believed(offers)?)))
            .collect(),
        returns,
        walks: fixpoint.walks,
    }
}

/// Whether control comes back from `seed` (Thumb where `thumb`) and each function walked to decide
/// it, by address and set; a callee is walked only while an undecided caller waits on it.
pub fn returns<W: Walker>(
    seed: u64,
    thumb: bool,
    known: &dyn Fn(u64, bool) -> Option<Return>,
    walker: &W,
) -> BTreeMap<(u64, bool), Return> {
    // Asking whether one function returns lists no functions, so every address is placed.
    let anywhere = |_| true;
    let mut fixpoint = Fixpoint::new(walker, Some(known), &anywhere, Some(seed));
    fixpoint.offer(seed, Evidenced::CALLED, thumb);
    fixpoint.pending.push(seed);
    fixpoint.run();
    fixpoint.keyed(fixpoint.answers(fixpoint.walks.keys().copied()))
}

/// What a caller waits on a callee for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
enum Wait {
    /// The bytes after a call to it.
    Fallthrough,
    /// Whether the caller returns, which its tail call to it or running on into it decides.
    TailCall,
}

/// The joint least fixpoint of the believed functions and those that return, reached in rounds
/// over one snapshot of the returns each (doc/adr-cold-closure.md, "D696 and D717 as built").
struct Fixpoint<'w, W: Walker> {
    walker: &'w W,
    /// What an earlier run settled, by address and instruction set, which this one neither walks nor revises.
    known: Option<&'w dyn Fn(u64, bool) -> Option<Return>>,
    /// Whether a function can begin at an address.
    places: &'w dyn Fn(u64) -> bool,
    /// The one function whose return is asked, where discovery is not walking every believed body.
    seed: Option<u64>,
    believed: BTreeMap<u64, (Offers, bool)>,
    /// Addresses offered that `places` refuses, with every record that offered each.
    placeless: BTreeMap<u64, Offers>,
    pending: Vec<u64>,
    walks: BTreeMap<u64, Result<W::Walk, W::Refusal>>,
    /// The functions shown to return so far.
    returning: BTreeSet<u64>,
    /// Functions that joined `returning` whose waiters have not been told.
    joined: Vec<u64>,
    /// Each walk to resume next round, and the callees shown to come back that it waits on.
    resumes: BTreeMap<u64, BTreeSet<u64>>,
    /// Who waits on each callee, and for what.
    waiting: BTreeMap<u64, BTreeSet<(u64, Wait)>>,
    /// Bodies already read for the functions they hand on.
    read: BTreeSet<u64>,
    /// Bodies already read for the supervisor calls that halt them.
    halted: BTreeSet<u64>,
    /// Bodies whose own walk reached a return, not only a tail into another (D797).
    left: BTreeSet<u64>,
    /// Who returns what each callee returns: tail callers and bodies that fall into it.
    tails: BTreeMap<u64, BTreeSet<u64>>,
}

impl<'w, W: Walker> Fixpoint<'w, W> {
    fn new(
        walker: &'w W,
        known: Option<&'w dyn Fn(u64, bool) -> Option<Return>>,
        places: &'w dyn Fn(u64) -> bool,
        seed: Option<u64>,
    ) -> Self {
        Self {
            walker,
            known,
            places,
            seed,
            believed: BTreeMap::new(),
            placeless: BTreeMap::new(),
            pending: Vec::new(),
            walks: BTreeMap::new(),
            returning: BTreeSet::new(),
            joined: Vec::new(),
            resumes: BTreeMap::new(),
            waiting: BTreeMap::new(),
            read: BTreeSet::new(),
            halted: BTreeSet::new(),
            left: BTreeSet::new(),
            tails: BTreeMap::new(),
        }
    }

    /// Rounds until no body is left to walk or resume, then the reads at a still fixpoint; the
    /// returns and the believed only grow over finite sets, so it ends.
    fn run(&mut self) {
        loop {
            self.walker.poll();
            while let Some(callee) = self.joined.pop() {
                self.tell(callee);
            }
            let steps = self.steps();
            if !steps.is_empty() {
                self.take(steps);
                continue;
            }
            // Progress is read off the state, never off a pass's own answer: halting waits for a
            // still round, and the loop ends at the round whose halt asks no new body.
            self.hand_on();
            let still = self.pending.is_empty() && self.joined.is_empty();
            let mut asked = Vec::new();
            if still {
                self.halt_on(&mut asked);
            }
            if still && asked.is_empty() {
                return;
            }
        }
    }

    /// One round's steps, by address: each pending body demanded and not yet walked, walked first;
    /// each walk waiting on a callee that came back since, resumed past every such callee.
    fn steps(&mut self) -> BTreeMap<u64, Step<W::Walk>> {
        let mut steps = BTreeMap::new();
        for address in std::mem::take(&mut self.pending) {
            if !self.walks.contains_key(&address) && self.demanded(address) {
                let thumb = self.thumb(address);
                steps.insert(address, Step::Walk { thumb });
            }
        }
        for (caller, callees) in std::mem::take(&mut self.resumes) {
            match self.walks.remove(&caller) {
                Some(Ok(walk)) => {
                    let callees = callees.into_iter().collect();
                    steps.insert(caller, Step::Open { walk, callees });
                }
                // A refused walk states no call, so it is resumed past none (D587).
                Some(refused) => _ = self.walks.insert(caller, refused),
                None => {}
            }
        }
        steps
    }

    /// Take one round's steps against the returns as they stand, then merge what they reached in
    /// address order: every walk is back before any transfer is absorbed.
    fn take(&mut self, steps: BTreeMap<u64, Step<W::Walk>>) {
        let oracle = Oracle {
            known: self.known,
            returning: &self.returning,
        };
        let stepped = self.walker.round(steps, &oracle);
        let mut reached = Vec::with_capacity(stepped.len());
        for (address, one) in stepped {
            let (walk, transfers) = match one {
                Stepped::Walked(Ok((walk, transfers))) => (Ok(walk), vec![transfers]),
                Stepped::Walked(Err(refusal)) => (Err(refusal), Vec::new()),
                Stepped::Opened(transfers, walk) => (walk, transfers),
            };
            reached.push((address, walk.is_err(), transfers));
            self.walks.insert(address, walk);
        }
        for (address, refused, transfers) in reached {
            let thumb = self.thumb(address);
            for transfers in transfers {
                self.absorb(address, thumb, transfers);
            }
            // Nothing proves a body that cannot be walked, or read on, never returns.
            if refused {
                self.join(address);
            }
        }
    }

    /// Whether a body still needs walking: every one in discovery, else the seed and what an undecided caller waits on.
    fn demanded(&self, address: u64) -> bool {
        let undecided = |(caller, _): &(u64, Wait)| !self.returning.contains(caller);
        let waited = self.waiting.get(&address);
        self.seed.is_none_or(|seed| seed == address)
            || waited.is_some_and(|waiters| waiters.iter().any(undecided))
    }

    /// A status no walk here decides: an earlier run's, or a declaration's.
    fn settled(&self, address: u64) -> Option<Return> {
        settled(self.walker, self.known, address, self.thumb(address))
    }

    /// The returns as they stand, which a read at a still fixpoint takes.
    fn oracle(&self) -> Oracle<'_> {
        Oracle {
            known: self.known,
            returning: &self.returning,
        }
    }

    /// The instruction set a body is walked in: the one it is believed in, else the primary.
    fn thumb(&self, address: u64) -> bool {
        self.believed.get(&address).is_some_and(|(_, thumb)| *thumb)
    }

    /// Answers keyed by the instruction set each body is walked in.
    fn keyed(&self, answers: BTreeMap<u64, Return>) -> BTreeMap<(u64, bool), Return> {
        (answers.into_iter())
            .map(|(address, answer)| ((address, self.thumb(address)), answer))
            .collect()
    }

    /// Each address's answer once the fixpoint has run. One that never comes back takes for
    /// granted every premise of a settled callee it still waits on, through any chain of waits:
    /// a worklist over the wait edges whose sets only grow, `O((V + E) · P)`.
    fn answers(&self, addresses: impl Iterator<Item = u64>) -> BTreeMap<u64, Return> {
        let mut premises = BTreeMap::<u64, BTreeSet<Premise>>::new();
        let mut work = Vec::new();
        for callee in self.waiting.keys() {
            if let Some(Return::Never(never)) = self.settled(*callee)
                && !never.premises().is_empty()
            {
                premises.insert(*callee, never.premises().clone());
                work.push(*callee);
            }
        }
        while let Some(callee) = work.pop() {
            let assumed = premises.get(&callee).cloned().unwrap_or_default();
            for (caller, _) in self.waiting.get(&callee).into_iter().flatten() {
                if self.comes_back(*caller) || self.settled(*caller).is_some() {
                    continue;
                }
                let held = premises.entry(*caller).or_default();
                let before = held.len();
                held.extend(assumed.iter().copied());
                if held.len() > before {
                    work.push(*caller);
                }
            }
        }
        let mut composed = self.composed();
        let decided = self.decided();
        addresses
            .map(|address| {
                let answer = self.settled(address).unwrap_or_else(|| {
                    match self.returning.contains(&address) {
                        true if decided.contains(&address) => Return::Comes,
                        true => Return::Unknown(self.undecided(address)),
                        false => Return::Never(
                            (composed.remove(&address))
                                .unwrap_or_else(Never::unreached)
                                .assuming(premises.remove(&address).unwrap_or_default()),
                        ),
                    }
                });
                (address, answer)
            })
            .collect()
    }

    /// Bodies decided to come back (D797): a walk that reached a return, or a tail into one decided
    /// to; `answers` asks only unsettled returning bodies. Each body visited once: `O(V + E)`.
    fn decided(&self) -> BTreeSet<u64> {
        let comes = |callee: &u64| matches!(self.settled(*callee), Some(Return::Comes));
        let mut work = (self.left.iter().copied())
            .filter(|address| matches!(self.walks.get(address), Some(Ok(_))))
            .chain(self.tails.keys().copied().filter(comes))
            .collect::<Vec<_>>();
        let mut seen = BTreeSet::new();
        while let Some(callee) = work.pop() {
            if seen.insert(callee) {
                work.extend((self.tails.get(&callee).into_iter().flatten()).copied());
            }
        }
        seen
    }

    /// Why nothing decides a returning body comes back: a refused or unplaceable walk joins so its
    /// callers walk on but decides nothing (D587), and a tail returns what its callee returns.
    fn undecided(&self, address: u64) -> ReturnUnknown {
        match self.walks.get(&address) {
            Some(Ok(_)) => ReturnUnknown::Through,
            _ => ReturnUnknown::Unread,
        }
    }

    /// One wait of `caller` met: the caller, once none is left.
    fn settle_wait(open: &mut BTreeMap<u64, usize>, caller: u64) -> Option<u64> {
        let waits = open.get_mut(&caller).filter(|waits| **waits > 0)?;
        *waits -= 1;
        (*waits == 0).then_some(caller)
    }

    /// Bodies whose every end halts or waits on a callee declared or composed never; a trap or a
    /// wait cycle stays a bound. A least fixpoint over the wait edges, callee first: `O(V + E)`.
    fn composed(&self) -> BTreeMap<u64, Never> {
        let candidate = |address: u64| {
            !self.returning.contains(&address)
                && self.settled(address).is_none()
                && matches!(self.walks.get(&address), Some(Ok(walk)) if self.walker.ends(walk).1 == 0)
        };
        // Each candidate's waits on callees not yet proven never, and the callees it waits on.
        let mut open = BTreeMap::<u64, usize>::new();
        let mut callees = BTreeMap::<u64, BTreeSet<u64>>::new();
        let mut proven = Vec::new();
        for (callee, waiters) in &self.waiting {
            let settled = self.settled(*callee);
            // A bound composes nothing: only a declared or composed "never" does (D395).
            let declared = settled
                .as_ref()
                .and_then(Return::never)
                .is_some_and(|never| never.proves().is_some());
            for (caller, _) in waiters.iter().filter(|(caller, _)| candidate(*caller)) {
                *open.entry(*caller).or_default() += usize::from(!declared);
                callees.entry(*caller).or_default().insert(*callee);
            }
        }
        for (address, walk) in &self.walks {
            let halts = matches!(walk, Ok(walk) if !self.walker.ends(walk).0.is_empty());
            if candidate(*address) && (halts || open.contains_key(address)) {
                open.entry(*address).or_default();
            }
        }
        proven.extend(
            (open.iter())
                .filter(|(_, waits)| **waits == 0)
                .map(|(at, _)| *at),
        );
        let mut composed = BTreeMap::new();
        while let Some(body) = proven.pop() {
            if composed.contains_key(&body) {
                continue;
            }
            let Some(Ok(walk)) = self.walks.get(&body) else {
                continue;
            };
            let settled = (callees.get(&body).into_iter().flatten())
                .map(|callee| self.settled(*callee))
                .collect::<Vec<_>>();
            let waited = (callees.get(&body).into_iter().flatten()).zip(&settled);
            let ends = waited.map(|(callee, settled)| match settled {
                Some(Return::Never(never)) => Some(never),
                _ => composed.get(callee),
            });
            let ends = ends.collect::<Option<Vec<_>>>();
            let halts = self.walker.ends(walk).0;
            let Some(never) = ends.and_then(|ends| Never::composed(halts.into_iter().chain(ends)))
            else {
                continue;
            };
            composed.insert(body, never);
            let callers = self.waiting.get(&body).into_iter().flatten();
            for (caller, _) in callers {
                proven.extend(Self::settle_wait(&mut open, *caller));
            }
        }
        composed
    }

    /// Entries only a call or a jump offers that lie past the start of a stated extent, at an
    /// instruction its function's walk decoded. Read once the fixpoint is done, so in any order.
    fn alternates(&self) -> BTreeSet<u64> {
        let offered = (self.believed.iter()).filter(|(_, (offers, _))| {
            believed(offers)
                .is_some_and(|held| matches!(held.basis, Basis::Called | Basis::Reached))
        });
        let enters = |address: u64| {
            let owner = self.walker.within(address)?;
            let Some(Ok(walk)) = self.walks.get(&owner) else {
                return None;
            };
            self.walker.begins(walk, address).then_some(address)
        };
        offered
            .filter_map(|(address, _)| enters(*address))
            .collect()
    }

    fn comes_back(&self, address: u64) -> bool {
        let declared = |at| self.walker.declared(at);
        self.oracle()
            .comes_back(declared, address, self.thumb(address))
    }

    /// Believe an address on the record `basis` names, in that record's slot; the first offer
    /// decides the instruction set. `O(log n)`.
    fn offer(&mut self, address: u64, basis: Evidenced, thumb: bool) {
        let statement = Statement::Holds((), basis);
        if !(self.places)(address) {
            let offers = self
                .placeless
                .entry(address)
                .or_insert_with(Offers::of_classes);
            offers.state(basis, statement);
            // As with a body that cannot be walked, nothing proves a call to it never returns.
            self.join(address);
            return;
        }
        match self.believed.get_mut(&address) {
            Some((offers, _)) => offers.state(basis, statement),
            None => {
                let mut offers = Offers::of_classes();
                offers.state(basis, statement);
                self.believed.insert(address, (offers, thumb));
                if self.seed.is_none() {
                    self.pending.push(address);
                }
            }
        }
    }

    fn absorb(&mut self, address: u64, thumb: bool, transfers: Transfers) {
        // A transfer that states no instruction set keeps this body's.
        let entered = |target: u64| transfers.entered_in.get(&target).copied().unwrap_or(thumb);
        for &target in &transfers.calls {
            self.offer(target, Evidenced::CALLED, entered(target));
        }
        for &target in &transfers.tail_calls {
            self.offer(target, Evidenced::REACHED, entered(target));
            self.tails.entry(target).or_default().insert(address);
            self.wait(address, target, Wait::TailCall);
        }
        for &callee in &transfers.gated {
            self.wait(address, callee, Wait::Fallthrough);
        }
        for &next in &transfers.falls_into {
            self.tails.entry(next).or_default().insert(address);
            self.wait(address, next, Wait::TailCall);
        }
        if transfers.leaves {
            self.left.insert(address);
            self.join(address);
        }
    }

    /// Make `caller` wait on `callee`, told at once where the callee already returns.
    fn wait(&mut self, caller: u64, callee: u64, wait: Wait) {
        self.waiting
            .entry(callee)
            .or_default()
            .insert((caller, wait));
        let unwalked = !self.walks.contains_key(&callee) && self.settled(callee).is_none();
        if self.comes_back(callee) {
            self.joined.push(callee);
        } else if self.seed.is_some() && unwalked {
            self.pending.push(callee);
        }
    }

    fn join(&mut self, address: u64) {
        if self.settled(address).is_none() && self.returning.insert(address) {
            self.joined.push(address);
        }
    }

    /// A walk a defect stopped reading on: refused whole, so it states no call, and nothing proves
    /// it never returns (D587). What it reached before stands as offered.
    fn refuse(&mut self, address: u64, refusal: W::Refusal) {
        self.walks.insert(address, Err(refusal));
        self.join(address);
    }

    /// Tell everything waiting on `callee` that it returns: a tail caller joins now, a walk held at
    /// a call to it is resumed next round.
    fn tell(&mut self, callee: u64) {
        for (caller, wait) in self.waiting.remove(&callee).unwrap_or_default() {
            match wait {
                Wait::TailCall => self.join(caller),
                Wait::Fallthrough => _ = self.resumes.entry(caller).or_default().insert(callee),
            }
        }
    }

    /// Read the tables of each body, final once every callee is walked, and walk on through their arms; whether any body moved.
    /// A walker reads each walk finitely often, so this ends.
    fn dispatch_on(&mut self) -> bool {
        if self.seed.is_some() {
            return false;
        }
        let entries = self.walks.keys().copied().collect::<Vec<_>>();
        let mut moved = false;
        for address in entries {
            let Some(Ok(walk)) = self.walks.get_mut(&address) else {
                continue;
            };
            let walker = self.walker;
            let oracle = Oracle {
                known: self.known,
                returning: &self.returning,
            };
            let returns =
                |callee, thumb| oracle.comes_back(|at| walker.declared(at), callee, thumb);
            match walker.dispatch(walk, &returns) {
                Ok(Some(transfers)) => {
                    let thumb = self.believed.get(&address).is_some_and(|(_, thumb)| *thumb);
                    self.absorb(address, thumb, transfers);
                }
                Ok(None) => continue,
                Err(refusal) => self.refuse(address, refusal),
            }
            moved = true;
        }
        moved
    }

    /// Read each body not yet read, final once every callee is walked, for the functions it hands
    /// on; each one offered is pending, each refused one joined.
    fn hand_on(&mut self) {
        if self.seed.is_some() {
            return;
        }
        let (walker, oracle) = (self.walker, self.oracle());
        let returns = |callee, thumb| oracle.comes_back(|at| walker.declared(at), callee, thumb);
        let unread = self
            .walks
            .iter()
            .filter(|(address, _)| !self.read.contains(address))
            .filter_map(|(address, walk)| Some((*address, walk.as_ref().ok()?)))
            .map(|(address, walk)| (address, walker.handed(walk, &returns)))
            .collect::<Vec<_>>();
        self.read.extend(self.walks.keys().copied());
        for (address, handed) in unread {
            match handed {
                Ok(handed) => (handed.into_iter())
                    .for_each(|(target, thumb)| self.offer(target, Evidenced::HANDED, thumb)),
                Err(refusal) => self.refuse(address, refusal),
            }
        }
    }
}

impl<W: Walker> Fixpoint<'_, W> {
    /// Walk again, once each, the finished bodies that reach no return where a supervisor call
    /// halts them (D505), each one `record`ed. Each is asked once, into `halted`, so this ends.
    fn halt_on(&mut self, record: &mut Vec<u64>) {
        let candidates = (self.walks.iter())
            .filter(|(_, walk)| matches!(walk, Ok(walk) if self.walker.may_halt(walk)))
            .map(|(address, _)| *address)
            .filter(|address| !self.returning.contains(address) && !self.halted.contains(address))
            .collect::<Vec<_>>();
        if candidates.is_empty() {
            return;
        }
        // A body still waiting on a callee may grow past its seal once that callee comes back.
        let waiting = (self.waiting.values().flatten())
            .filter(|(_, wait)| *wait == Wait::Fallthrough)
            .map(|(caller, _)| *caller)
            .collect::<BTreeSet<_>>();
        let asked = (candidates.into_iter())
            .filter(|address| !waiting.contains(address) && self.settled(*address).is_none())
            .collect::<Vec<_>>();
        self.halted.extend(&asked);
        record.extend(&asked);
        for address in asked {
            let walker = self.walker;
            let oracle = Oracle {
                known: self.known,
                returning: &self.returning,
            };
            let returns =
                |callee, thumb| oracle.comes_back(|at| walker.declared(at), callee, thumb);
            let Some(Ok(walk)) = self.walks.get_mut(&address) else {
                continue;
            };
            match walker.halt(walk, &returns) {
                Ok(Some(transfers)) => {
                    let thumb = self.thumb(address);
                    self.absorb(address, thumb, transfers);
                }
                Ok(None) => {}
                Err(refusal) => self.refuse(address, refusal),
            }
        }
    }
}

fn settled<W: Walker>(
    walker: &W,
    known: Option<&dyn Fn(u64, bool) -> Option<Return>>,
    address: u64,
    thumb: bool,
) -> Option<Return> {
    let known = known.and_then(|known| known(address, thumb));
    known.or_else(|| walker.declared(address))
}

#[cfg(test)]
mod holders_tests {
    use super::Holders;

    /// A shared tail is held by both bodies, the bytes around it by one, and
    /// the gap between them by none.
    #[test]
    fn each_address_is_held_by_exactly_the_bodies_covering_it() {
        let holders = Holders::of([
            (0x100, 0x100..0x120),
            (0x100, 0x140..0x150),
            (0x200, 0x200..0x210),
            (0x200, 0x140..0x150),
        ]);
        assert_eq!(holders.at(0x100), [0x100]);
        assert_eq!(holders.at(0x11f), [0x100]);
        assert!(holders.at(0x120).is_empty());
        assert_eq!(holders.at(0x148), [0x100, 0x200]);
        assert!(holders.at(0x150).is_empty());
        assert_eq!(holders.at(0x200), [0x200]);
        assert!(holders.at(0x0).is_empty());
        assert!(holders.at(u64::MAX).is_empty());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Named;

    impl crate::body::Bytes for Named {
        fn read(&self, _vaddr: u64, _max: usize) -> Option<Vec<u8>> {
            None
        }

        fn region(&self, _vaddr: u64) -> Option<crate::body::Region> {
            None
        }
    }

    impl crate::body::Program for Named {
        fn is_entry(&self, _vaddr: u64) -> bool {
            false
        }
    }

    impl crate::native::AloneProgram for Named {
        fn name_at(&self, vaddr: u64) -> Option<r2abi::SymbolName> {
            (vaddr == 0x1000).then(|| r2abi::SymbolName::new("entry"))
        }

        fn import_at(&self, _vaddr: u64) -> Option<r2abi::SymbolName> {
            None
        }

        /// This program maps nothing, so every address is taken to hold code.
        fn places_function(&self, _vaddr: u64) -> bool {
            true
        }

        fn holds_static_data(&self, _vaddr: u64) -> bool {
            false
        }

        fn static_data(&self) -> &[(u64, u64)] {
            &[]
        }

        fn extents(&self) -> &r2types::ProgramExtents {
            const NONE: &r2types::ProgramExtents = &r2types::ProgramExtents::none();
            NONE
        }
    }

    impl Program for Named {}

    /// One thing a straight-line body does.
    #[derive(Debug, Clone, Copy)]
    enum Step {
        Call(u64),
        Tail(u64),
        Hand(u64),
        /// A dispatch whose table, once read, has an arm calling this.
        Table(u64),
        Return,
        /// Bytes whose reading is a defect: a walk resumed onto them is refused (D587).
        Defect,
    }

    /// Straight-line bodies by entry; an address with none cannot be walked.
    struct Bodies(BTreeMap<u64, Vec<Step>>);

    /// A body walked up to a step.
    struct At {
        address: u64,
        next: usize,
        tabled: bool,
    }

    impl Bodies {
        fn of(bodies: &[(u64, &[Step])]) -> Self {
            Self(
                bodies
                    .iter()
                    .map(|(address, steps)| (*address, steps.to_vec()))
                    .collect(),
            )
        }

        fn go(&self, at: &mut At, returns: &dyn Fn(u64, bool) -> bool) -> Transfers {
            let mut transfers = Transfers::default();
            let steps = &self.0[&at.address][at.next..];
            let stopped = steps
                .iter()
                .position(|step| !taken(*step, &mut transfers, returns));
            at.next += stopped.unwrap_or(steps.len());
            transfers
        }
    }

    /// Record one step, and answer whether the walk goes on past it.
    fn taken(step: Step, transfers: &mut Transfers, returns: &dyn Fn(u64, bool) -> bool) -> bool {
        match step {
            Step::Call(callee) => {
                transfers.calls.push(callee);
                let back = returns(callee, false);
                if !back {
                    transfers.gated.push(callee);
                }
                back
            }
            Step::Tail(target) => {
                transfers.tail_calls.push(target);
                false
            }
            Step::Hand(_) | Step::Table(_) => true,
            Step::Return => {
                transfers.leaves = true;
                false
            }
            Step::Defect => false,
        }
    }

    impl Steps for Bodies {
        type Walk = At;
        type Refusal = ();

        fn walk(
            &self,
            address: u64,
            _thumb: bool,
            returns: &dyn Fn(u64, bool) -> bool,
        ) -> Result<(At, Transfers), ()> {
            self.0.get(&address).ok_or(())?;
            let mut at = At {
                address,
                next: 0,
                tabled: false,
            };
            let transfers = self.go(&mut at, returns);
            Ok((at, transfers))
        }

        fn open(
            &self,
            walk: &mut At,
            _callee: u64,
            returns: &dyn Fn(u64, bool) -> bool,
        ) -> Result<Transfers, ()> {
            walk.next += 1;
            // A defect reading on past the call refuses the walk (D587).
            match self.0[&walk.address].get(walk.next) {
                Some(Step::Defect) => Err(()),
                _ => Ok(self.go(walk, returns)),
            }
        }
    }

    impl Walker for Bodies {
        fn dispatch(
            &self,
            walk: &mut At,
            _returns: &dyn Fn(u64, bool) -> bool,
        ) -> Result<Option<Transfers>, ()> {
            if std::mem::replace(&mut walk.tabled, true) {
                return Ok(None);
            }
            let arms = self.0[&walk.address].iter().filter_map(|step| match step {
                Step::Table(target) => Some(*target),
                _ => None,
            });
            let calls = arms.collect::<Vec<_>>();
            Ok((!calls.is_empty()).then(|| Transfers {
                calls,
                ..Transfers::default()
            }))
        }

        fn handed(
            &self,
            walk: &At,
            _returns: &dyn Fn(u64, bool) -> bool,
        ) -> Result<Vec<(u64, bool)>, ()> {
            let handed = self.0[&walk.address].iter().filter_map(|step| match step {
                Step::Hand(target) => Some((*target, false)),
                _ => None,
            });
            Ok(handed.collect())
        }

        fn declared(&self, address: u64) -> Option<Return> {
            (address == EXIT).then(model_exit)
        }
    }

    /// The same bodies, each round's steps taken in descending address order: the steps of one
    /// round read only their own walks and the round's returns, so no order moves a result (D696).
    struct Reversed(Bodies);

    impl Steps for Reversed {
        type Walk = At;
        type Refusal = ();

        fn walk(
            &self,
            address: u64,
            thumb: bool,
            returns: &dyn Fn(u64, bool) -> bool,
        ) -> Result<(At, Transfers), ()> {
            self.0.walk(address, thumb, returns)
        }

        fn open(
            &self,
            walk: &mut At,
            callee: u64,
            returns: &dyn Fn(u64, bool) -> bool,
        ) -> Result<Transfers, ()> {
            self.0.open(walk, callee, returns)
        }
    }

    impl Walker for Reversed {
        fn round(
            &self,
            steps: BTreeMap<u64, super::Step<At>>,
            oracle: &Oracle<'_>,
        ) -> BTreeMap<u64, Stepped<At, ()>> {
            let returns = |callee, thumb| oracle.comes_back(|at| self.declared(at), callee, thumb);
            let mut stepped = BTreeMap::new();
            for (address, one) in steps.into_iter().rev() {
                stepped.insert(address, step(self, address, one, &returns));
            }
            stepped
        }

        fn dispatch(
            &self,
            walk: &mut At,
            returns: &dyn Fn(u64, bool) -> bool,
        ) -> Result<Option<Transfers>, ()> {
            self.0.dispatch(walk, returns)
        }

        fn handed(
            &self,
            walk: &At,
            returns: &dyn Fn(u64, bool) -> bool,
        ) -> Result<Vec<(u64, bool)>, ()> {
            self.0.handed(walk, returns)
        }

        fn declared(&self, address: u64) -> Option<Return> {
            self.0.declared(address)
        }
    }

    /// What a discovery found, what it says returns, and where each walk stopped.
    type Outcome = (Vec<(u64, Basis)>, String, Vec<(u64, Option<usize>)>);

    /// Everything a round's order could move.
    fn outcome(found: &Discovery<At, ()>) -> Outcome {
        let walks = (found.walks.iter())
            .map(|(address, walk)| (*address, walk.as_ref().ok().map(|at| at.next)))
            .collect();
        (seen(found), format!("{:?}", found.returns), walks)
    }

    /// Walks held at calls until their callees come back a round later reach the fixpoint, whatever
    /// order a round's steps take (D696).
    #[test]
    fn rounds_resume_each_walk_to_the_fixpoint_whatever_order_their_steps_take() {
        let bodies: [(u64, &[Step]); 6] = [
            (
                0x1000,
                &[Step::Call(0x2000), Step::Call(0x5000), Step::Return],
            ),
            (0x2000, &[Step::Call(0x3000), Step::Return]),
            (0x3000, &[Step::Call(0x4000), Step::Tail(0x6000)]),
            (0x4000, &[Step::Table(0x5000), Step::Return]),
            (0x5000, &[Step::Call(EXIT), Step::Return]),
            (0x6000, &[Step::Hand(0x7000), Step::Return]),
        ];
        let seeds = [0x1000, 0x6000];
        let forward = found(&bodies, &seeds);
        let stated = seeds.map(|seed| (seed, Evidenced::STATED, false));
        let reversed = functions(&Named, stated, &Reversed(Bodies::of(&bodies)));
        assert_eq!(outcome(&reversed), outcome(&forward));
        // `0x2000` was resumed past `0x3000`, itself resumed past `0x4000`, to its return; `0x1000`
        // past `0x2000` to its call to `0x5000`, which never returns, so neither does it.
        let (_, _, walks) = outcome(&forward);
        assert!(walks.contains(&(0x1000, Some(1))), "{walks:?}");
        assert!(walks.contains(&(0x2000, Some(1))), "{walks:?}");
        assert!(!forward.returns[&(0x5000, false)].comes());
        assert!(!forward.returns[&(0x1000, false)].comes());
        assert!(forward.returns[&(0x2000, false)].comes());
        assert!(seen(&forward).contains(&(0x7000, Basis::Handed)));
    }

    /// A routine with no body here that a model says never returns, under the runtime's contract.
    const EXIT: u64 = 0x9000;

    /// The Go runtime model's `gopanic`, under its premise.
    fn model_exit() -> Return {
        let citation = Citation::runtime("runtime.gopanic").expect("the model names gopanic");
        Return::Never(Never::cited(citation))
    }

    fn never() -> Return {
        Return::Never(Never::unreached())
    }

    fn found(bodies: &[(u64, &[Step])], seeds: &[u64]) -> Discovery<At, ()> {
        let seeds = seeds.iter().map(|seed| (*seed, Evidenced::STATED, false));
        functions(&Named, seeds, &Bodies::of(bodies))
    }

    fn seen(discovery: &Discovery<At, ()>) -> Vec<(u64, Basis)> {
        let functions = discovery.functions.iter();
        functions
            .map(|one| (one.address, one.confidence.basis))
            .collect()
    }

    /// A walk resumed past a call onto bytes it cannot read is refused whole: it states no call,
    /// what it reached before stands (D587), and nothing decides whether it returns (D797).
    #[test]
    fn a_walk_a_defect_stops_reading_on_is_refused_and_its_return_unknown() {
        let found = found(
            &[
                (
                    0x1000,
                    &[Step::Call(0x2000), Step::Defect, Step::Call(0x3000)],
                ),
                (0x2000, &[Step::Return]),
                (0x3000, &[Step::Return]),
            ],
            &[0x1000],
        );
        assert!(matches!(found.walks.get(&0x1000), Some(Err(()))));
        let answer = &found.returns[&(0x1000, false)];
        assert_eq!(answer.unknown(), Some(ReturnUnknown::Unread));
        assert!(answer.kept_after());
        assert_eq!(
            seen(&found),
            [(0x1000, Basis::Stated), (0x2000, Basis::Called)]
        );
    }

    #[test]
    fn a_call_reaches_a_function_the_image_never_named() {
        let found = found(
            &[(0x1000, &[Step::Call(0x2000), Step::Tail(0x3000)])],
            &[0x1000],
        );
        assert_eq!(
            seen(&found),
            [
                (0x1000, Basis::Stated),
                (0x2000, Basis::Called),
                (0x3000, Basis::Reached),
            ]
        );
        assert_eq!(found.functions[0].name.as_deref(), Some("entry"));
    }

    #[test]
    fn a_call_made_only_in_a_dispatch_arm_reaches_a_function_the_image_never_named() {
        let found = found(
            &[
                (0x1000, &[Step::Table(0x2000), Step::Return]),
                (0x2000, &[Step::Return]),
            ],
            &[0x1000],
        );
        assert_eq!(
            seen(&found),
            [(0x1000, Basis::Stated), (0x2000, Basis::Called)]
        );
    }

    #[test]
    fn an_address_found_twice_keeps_the_stronger_reason() {
        // Reached first and stated second: the order a walk happens to take
        // must not decide how far a fact can be trusted.
        let found = found(&[(0x1000, &[Step::Tail(0x2000)])], &[0x2000, 0x1000]);
        assert!(seen(&found).contains(&(0x2000, Basis::Stated)));
    }

    #[test]
    fn an_address_handed_to_a_declared_function_parameter_is_believed() {
        // Nothing transfers to it: it was put in an argument register and the
        // callee's declaration says that parameter is a function.
        let found = found(&[(0x1000, &[Step::Hand(0x4000), Step::Return])], &[0x1000]);
        assert_eq!(
            seen(&found),
            [(0x1000, Basis::Stated), (0x4000, Basis::Handed)]
        );
    }

    /// A handoff read at a still round, with no body left to halt, is walked before discovery ends.
    #[test]
    fn a_function_handed_at_a_still_round_is_walked() {
        let found = found(
            &[
                (0x1000, &[Step::Hand(0x4000), Step::Return]),
                (0x4000, &[Step::Call(0x5000), Step::Return]),
            ],
            &[0x1000],
        );
        assert!(
            seen(&found).contains(&(0x5000, Basis::Called)),
            "{:?}",
            seen(&found)
        );
    }

    #[test]
    fn a_call_outranks_a_handoff_for_the_same_address() {
        let body = [Step::Hand(0x4000), Step::Call(0x4000), Step::Return];
        let found = found(&[(0x1000, &body), (0x4000, &[Step::Return])], &[0x1000]);
        assert!(seen(&found).contains(&(0x4000, Basis::Called)));
    }

    #[test]
    fn a_cycle_of_calls_that_never_reaches_a_return_never_returns() {
        // Each call's fallthrough waits on the other, and nothing else opens it.
        let found = found(
            &[
                (0x1000, &[Step::Call(0x2000), Step::Return]),
                (0x2000, &[Step::Call(0x1000), Step::Return]),
            ],
            &[0x1000],
        );
        assert_eq!(seen(&found).len(), 2);
        assert_eq!(
            found.returns,
            BTreeMap::from([((0x1000, false), never()), ((0x2000, false), never())])
        );
    }

    /// Its caller walks on past it, but nothing decides it returns (D797).
    #[test]
    fn a_body_that_cannot_be_walked_is_still_a_function_that_may_return() {
        let found = found(&[(0x1000, &[Step::Call(0x2000), Step::Return])], &[0x1000]);
        assert_eq!(seen(&found).len(), 2);
        assert_eq!(
            found.returns,
            BTreeMap::from([
                ((0x1000, false), Return::Comes),
                ((0x2000, false), Return::Unknown(ReturnUnknown::Unread))
            ])
        );
    }

    #[test]
    fn a_tail_call_returns_what_its_target_returns_whatever_the_order() {
        let bodies: [(u64, &[Step]); 3] = [
            (0x1000, &[Step::Tail(0x2000)]),
            (0x2000, &[Step::Call(0x3000), Step::Return]),
            (0x3000, &[Step::Tail(0x3000)]),
        ];
        let forward = found(&bodies, &[0x1000, 0x2000, 0x3000]);
        let backward = found(&bodies, &[0x3000, 0x2000, 0x1000]);
        assert_eq!(forward.returns, backward.returns);
        assert!(forward.returns.values().all(|returns| *returns == never()));
        // The same walks, asked of one function against what an earlier run settled.
        let settled = |address, _| (address == 0x3000).then_some(Return::Comes);
        let from = returns(0x1000, false, &settled, &Bodies::of(&bodies));
        assert_eq!(
            from,
            BTreeMap::from([
                ((0x1000, false), Return::Comes),
                ((0x2000, false), Return::Comes)
            ])
        );
    }

    /// Unknown composes as unknown (D797): a tail into a body nothing decides is undecided, in any
    /// order, while one that also reaches its own return, or tails into a decided one, comes back.
    #[test]
    fn a_tail_into_an_undecided_body_is_undecided() {
        let bodies: [(u64, &[Step]); 4] = [
            (0x1000, &[Step::Tail(0x2000)]),
            (0x3000, &[Step::Tail(0x1000)]),
            (0x4000, &[Step::Call(0x2000), Step::Tail(0x5000)]),
            (0x5000, &[Step::Return]),
        ];
        let through = Return::Unknown(ReturnUnknown::Through);
        for seeds in [[0x1000, 0x3000, 0x4000], [0x4000, 0x3000, 0x1000]] {
            let found = found(&bodies, &seeds);
            assert_eq!(found.returns[&(0x1000, false)], through);
            assert_eq!(found.returns[&(0x3000, false)], through);
            let unread = Return::Unknown(ReturnUnknown::Unread);
            assert_eq!(found.returns[&(0x2000, false)], unread);
            assert_eq!(found.returns[&(0x4000, false)], Return::Comes);
        }
    }

    /// Two bodies a declaration settles tail into each other, and one also reaches its return: the
    /// walk deciding which bodies come back visits each once and ends, the declarations standing.
    #[test]
    fn a_tail_cycle_among_settled_bodies_ends() {
        struct Cycle;
        impl Steps for Cycle {
            type Walk = ();
            type Refusal = ();
            fn walk(
                &self,
                address: u64,
                _thumb: bool,
                _returns: &dyn Fn(u64, bool) -> bool,
            ) -> Result<((), Transfers), ()> {
                let (target, leaves) = match address {
                    0xa000 => (0xb000, true),
                    0xb000 => (0xa000, false),
                    _ => return Err(()),
                };
                let tail_calls = vec![target];
                Ok((
                    (),
                    Transfers {
                        tail_calls,
                        leaves,
                        ..Transfers::default()
                    },
                ))
            }
            fn open(
                &self,
                _walk: &mut (),
                _callee: u64,
                _returns: &dyn Fn(u64, bool) -> bool,
            ) -> Result<Transfers, ()> {
                Ok(Transfers::default())
            }
        }
        impl Walker for Cycle {
            fn handed(
                &self,
                _walk: &(),
                _returns: &dyn Fn(u64, bool) -> bool,
            ) -> Result<Vec<(u64, bool)>, ()> {
                Ok(Vec::new())
            }
            fn declared(&self, address: u64) -> Option<Return> {
                matches!(address, 0xa000 | 0xb000).then(never)
            }
        }
        let (sent, received) = std::sync::mpsc::channel();
        std::thread::spawn(move || {
            let seeds = [(0xa000, Evidenced::STATED, false)];
            sent.send(functions(&Named, seeds, &Cycle).returns).ok();
        });
        let returns = received.recv_timeout(std::time::Duration::from_secs(30));
        let returns = returns.expect("deciding which bodies come back ends");
        assert_eq!(
            returns,
            BTreeMap::from([((0xa000, false), never()), ((0xb000, false), never())])
        );
    }

    /// A body that never returns only through a call a model settles takes the model's premise for
    /// granted, and so does each caller left waiting on it; one that loops proves its own.
    #[test]
    fn a_never_resting_on_a_model_carries_its_premise_to_each_waiting_caller() {
        let bodies: [(u64, &[Step]); 3] = [
            (0x1000, &[Step::Call(0x2000), Step::Return]),
            (0x2000, &[Step::Call(EXIT), Step::Return]),
            (0x3000, &[Step::Tail(0x3000)]),
        ];
        let found = found(&bodies, &[0x1000, 0x3000]);
        let assumed = Return::Never(Never::unreached().assuming([Premise::GoRuntime]));
        assert_eq!(found.returns[&(0x2000, false)], assumed);
        assert_eq!(found.returns[&(0x1000, false)], assumed);
        assert_eq!(found.returns[&(EXIT, false)], model_exit());
        assert_eq!(found.returns[&(0x3000, false)], never());
        let asked = returns(0x1000, false, &|_, _| None, &Bodies::of(&bodies));
        assert_eq!(asked[&(0x1000, false)], assumed);
    }
}
