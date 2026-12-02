//! Whether control comes back from a call to each function, for one state of the bytes.

use std::collections::BTreeMap;

use crate::body::{Body, BodyError, Trace};
use crate::machine::Machine;

use super::{ProgramInputs, Source, View};
use crate::discovery::{Oracle, Return, Step, Stepped, Steps, Transfers, Walker};
use crate::native::{NativeRefusal, NativeTarget};
use crate::query::db::{ByteReads, Db, Query, Retention};
use r2sleigh_lift::Disassembler;

/// One body being walked, and whether it is walked as Thumb.
#[derive(Clone)]
pub(super) struct BodyWalk {
    entry: u64,
    trace: Trace,
    pub(super) thumb: bool,
    /// How far the survey has read the body's tables.
    tables: Tabled,
    /// The supervisor calls its seal proves never come back, read once where it reaches no return.
    halts: Halts,
}

/// The supervisor calls of one body a kernel row proves halting, by instruction (D505).
type Halts = BTreeMap<u64, r2source::Citation>;

/// The tables a dispatch round asks of one body.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Asks {
    First,
    Later,
}

/// The tables a survey's walk followed: none asked yet, none to ask, or the read it followed.
#[derive(Clone)]
enum Tabled {
    Unread,
    Untabled,
    Read(super::analysis::Shared<crate::native::Tables>),
}

impl BodyWalk {
    /// The tables a dispatch round asks of this body: its first round, where it stops at a
    /// dispatch and has read none; its later rounds, where its walk through the first round's arms
    /// stops at a dispatch that round did not see.
    pub(super) fn asks(&self) -> Option<Asks> {
        match &self.tables {
            Tabled::Unread if self.trace.dispatches().next().is_some() => Some(Asks::First),
            Tabled::Read(first) if first.0.later_reached(self.trace.dispatches()) => {
                Some(Asks::Later)
            }
            _ => None,
        }
    }

    /// Whether following the arms of `first`, this body's first round, reaches a dispatch that round
    /// did not see: whether a dispatch round asks the later rounds, as `Walking::dispatched` follows
    /// them, against `returns`. `None` where reading on is a defect, which the round meets itself.
    pub(super) fn reaches_later(
        mut self,
        first: &crate::native::Tables,
        program: &dyn crate::body::Program,
        disasm: &Disassembler,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Option<bool> {
        let followed = crate::isolation::isolated(|| {
            let knowing = Knowing {
                program,
                thumb: self.thumb,
                returns,
                halts: &self.halts,
            };
            let arms = first.dispatched();
            if !arms.is_empty() {
                self.trace.dispatch(&arms, disasm, &knowing);
            }
            first.later_reached(self.trace.dispatches())
        });
        followed.ok()
    }

    /// The blocks the walk traced, and their bytes.
    pub(super) fn extent(&self) -> crate::body::TraceExtent {
        self.trace.extent()
    }

    /// The instructions the walk reached that enter the supervisor.
    pub(super) fn supervisor_calls(&self) -> &std::collections::BTreeSet<u64> {
        self.trace.supervisor_calls()
    }

    /// The address after each call the walk ended a block at because its callee never comes back.
    pub(super) fn exits_after(&self) -> impl Iterator<Item = u64> + '_ {
        self.trace.exits_after()
    }

    /// Each direct call as (target, instruction): the survey's caller sites (D566).
    pub(super) fn call_sites(&self) -> &[(u64, u64)] {
        self.trace.call_sites()
    }

    /// Each branch to another function's entry as (target, instruction).
    pub(super) fn tail_sites(&self) -> &[(u64, u64)] {
        self.trace.tail_sites()
    }

    /// Whether a call of the body unwinds to a landing pad (D570).
    pub(super) fn unwinds(&self) -> bool {
        self.trace.unwinds()
    }

    /// How many indirect transfers the walk went past or stopped at unresolved (D619).
    pub(super) fn unresolved_transfers(&self) -> usize {
        self.trace.unresolved_transfers()
    }

    /// The bytes the walk decoded as this body's instructions.
    pub(super) fn spans(&self) -> Vec<std::ops::Range<u64>> {
        self.trace.spans()
    }
}

/// Discovery's walker over one open program.
pub(super) struct Walking<'p, S: Source + Sync + 'static> {
    program: View<'p, S>,
    primary: NativeTarget<'p>,
    thumb: Option<NativeTarget<'p>>,
    /// Whether a body is walked in the instruction set its callers enter it in, rather than the one the program places there.
    entered: bool,
    /// Whether each walk records its calls' unwinds: the survey walks their pads, a return does not (D599).
    unwinds: bool,
    /// What a round's steps read on the pool, where the survey takes them there (D696).
    pooled: Option<Pooled<'p, S>>,
    /// The widest a round of this walker has spread: that many workers hold a specification.
    #[cfg_attr(
        dylint_lib = "r2sleigh_lints",
        allow(
            cache_outside_query_database,
            reason = "one survey's schedule, no program fact"
        )
    )]
    spread: std::cell::Cell<usize>,
}

/// What the survey's steps read on a worker: the batch's tables and the walk's facts, `Sync`.
struct Pooled<'p, S> {
    tables: super::snapshot::Tables<'p, S>,
    walks: super::snapshot::Walks<'p>,
}

/// A walk's steps over any program a walk reads, decoding with these decoders: the database
/// thread's view and its machines, or a worker's snapshot and its own loads (D696).
struct Reader<'r> {
    program: &'r dyn crate::body::Program,
    primary: &'r Disassembler,
    thumb: Option<&'r Disassembler>,
    /// Whether each walk records its calls' unwinds (D599).
    unwinds: bool,
}

impl Reader<'_> {
    /// The decoder a body is walked with.
    fn disasm(&self, thumb: bool) -> &Disassembler {
        match (thumb, self.thumb) {
            (true, Some(thumb)) => thumb,
            _ => self.primary,
        }
    }
}

/// What the walk reached since last asked; a target the lift states another context for is in the other set.
fn reached_since(trace: &mut Trace, thumb: bool) -> Transfers {
    let reached = trace.reached();
    let entered_in = reached
        .calls
        .iter()
        .chain(&reached.tail_calls)
        .filter_map(|target| Some((*target, thumb != *trace.target_contexts().get(target)?)))
        .collect();
    Transfers {
        calls: reached.calls,
        tail_calls: reached.tail_calls,
        gated: reached.gated,
        falls_into: reached.falls_into,
        leaves: reached.leaves,
        entered_in,
    }
}

impl Steps for Reader<'_> {
    type Walk = BodyWalk;
    type Refusal = NativeRefusal;

    fn walk(
        &self,
        address: u64,
        thumb: bool,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<(BodyWalk, Transfers), NativeRefusal> {
        let thumb = thumb && self.thumb.is_some();
        // A defect reading one body refuses that body's walk, never the survey (D587).
        let walked = crate::isolation::isolated(|| {
            let halts = Halts::default();
            let knowing = Knowing {
                program: self.program,
                thumb,
                returns,
                halts: &halts,
            };
            let trace = Trace::start(address, self.disasm(thumb), &knowing, self.unwinds);
            let mut trace = trace.map_err(NativeRefusal::Body)?;
            let transfers = reached_since(&mut trace, thumb);
            let walk = BodyWalk {
                entry: address,
                trace,
                thumb,
                tables: Tabled::Unread,
                halts,
            };
            Ok((walk, transfers))
        });
        walked.unwrap_or_else(|panicked| Err(NativeRefusal::from(panicked)))
    }

    /// Each step on from a walk is isolated as its first is: a defect reading on refuses that
    /// body's walk, never the survey (D587).
    fn open(
        &self,
        walk: &mut BodyWalk,
        callee: u64,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<Transfers, NativeRefusal> {
        let opened = crate::isolation::isolated(|| {
            let knowing = Knowing {
                program: self.program,
                thumb: walk.thumb,
                returns,
                halts: &walk.halts,
            };
            walk.trace.open(callee, self.disasm(walk.thumb), &knowing);
            reached_since(&mut walk.trace, walk.thumb)
        });
        opened.map_err(NativeRefusal::from)
    }
}

/// What one step came to on a worker: its result, the byte ranges it read and the work it counted,
/// which join the survey's on the database thread; or the step back, where this thread holds no
/// decoder; or the request's stop.
enum Taken {
    Stepped(
        u64,
        Stepped<BodyWalk, NativeRefusal>,
        ByteReads,
        crate::EngineExecutionControl,
    ),
    Here(u64, Step<BodyWalk>),
    Stopped,
}

/// The steps a worker takes per round: its first pays its specification load, about 0.13 s
/// (cold-closure "Step 0" (6)), the work of about 500 walks or resumes of 0.2 to 0.3 ms (vim,
/// pumasim, 0pack); a round spreads over no more workers than its steps repay (D696).
const STEPS_PER_WORKER: usize = 512;

/// The steps a worker that already holds its specification takes per round: what keeps a run's
/// scheduling (a gather, a send, a finish) below a tenth of its walks.
const STEPS_PER_WARM_WORKER: usize = 64;

/// One step taken on this thread against `pooled` and the round's returns, decoding with this
/// thread's own loads of the program's specifications: pure, it touches no database (D696).
fn step_apart<S: Source + Sync>(
    pooled: &Pooled<'_, S>,
    returning: &std::collections::BTreeSet<u64>,
    (address, step): (u64, Step<BodyWalk>),
) -> Taken {
    let load = Disassembler::shared_profile_for_analysis;
    let Ok(primary) = load(pooled.walks.primary) else {
        return Taken::Here(address, step);
    };
    let thumb = match pooled.walks.thumb.map(load).transpose() {
        Ok(thumb) => thumb,
        Err(_) => return Taken::Here(address, step),
    };
    let snapshot = super::snapshot::Snapshot::walking(&pooled.tables, &pooled.walks);
    let reader = Reader {
        program: &snapshot,
        primary: &primary,
        thumb: thumb.as_ref(),
        unwinds: true,
    };
    let rows = (
        pooled.walks.parts.declarations(),
        pooled.walks.parts.imports(),
    );
    let declared = |at| crate::native::declared_return(rows, &snapshot, at);
    let oracle = Oracle {
        known: None,
        returning,
    };
    let returns = |callee, thumb| oracle.comes_back(declared, callee, thumb);
    let stepped =
        crate::Stopped::caught(|| crate::discovery::step(&reader, address, step, &returns));
    let taken = snapshot.into_read();
    match stepped {
        Ok(stepped) => Taken::Stepped(address, stepped, taken.reads, taken.control),
        Err(crate::Stopped) => Taken::Stopped,
    }
}

/// The program as one walk in one instruction set reads it, told which callees are known to come back.
struct Knowing<'a> {
    program: &'a dyn crate::body::Program,
    thumb: bool,
    returns: &'a dyn Fn(u64, bool) -> bool,
    /// The body's supervisor calls its own seal proves halting (D505).
    halts: &'a BTreeMap<u64, r2source::Citation>,
}

impl crate::body::Bytes for Knowing<'_> {
    fn read(&self, vaddr: u64, max: usize) -> Option<Vec<u8>> {
        self.program.read(vaddr, max)
    }

    fn region(&self, vaddr: u64) -> Option<crate::body::Region> {
        self.program.region(vaddr)
    }

    fn poll(&self) {
        self.program.poll();
    }

    fn loader_writes(&self) -> &[crate::program::LoaderWrite] {
        self.program.loader_writes()
    }

    fn permanence(&self, range: &std::ops::Range<u64>) -> super::Permanence {
        self.program.permanence(range)
    }
}

impl crate::body::Program for Knowing<'_> {
    fn is_entry(&self, vaddr: u64) -> bool {
        self.program.is_entry(vaddr)
    }

    fn returns(&self, callee: u64, foreign: bool) -> bool {
        (self.returns)(callee, self.thumb != foreign)
    }

    fn exit_through(&self, slot: u64) -> Option<crate::discovery::Never> {
        self.program.exit_through(slot)
    }

    fn halts_on_through(&self, slot: u64) -> Option<crate::body::Halting> {
        self.program.halts_on_through(slot)
    }

    fn halts_on(&self, callee: u64) -> Option<crate::body::Halting> {
        self.program.halts_on(callee)
    }

    fn holds_values(&self) -> bool {
        self.program.holds_values()
    }

    fn interrupt_halts(&self, arch: &str, vector: u64) -> Option<r2source::Citation> {
        self.program.interrupt_halts(arch, vector)
    }

    fn supervisor_halts(&self, _entry: u64, instruction: u64) -> Option<r2source::Citation> {
        self.halts.get(&instruction).copied()
    }

    fn yields_through(&self, slot: u64) -> Option<(r2source::CanonicalStorageId, r2abi::Handle)> {
        self.program.yields_through(slot)
    }

    fn binds_handles(&self) -> bool {
        self.program.binds_handles()
    }

    fn return_address_register(&self) -> Option<r2il::Varnode> {
        self.program.return_address_register()
    }

    fn landing_pad(&self, last: u64) -> Option<u64> {
        self.program.landing_pad(last)
    }
}

impl<'p, S: Source + Sync + 'static> Walking<'p, S> {
    /// A walker over both instruction sets, entering each body in the set `entered` chooses.
    pub(super) fn new(program: View<'p, S>, entered: bool) -> Result<Self, String> {
        let decoder = |machine: Option<&'p Machine>| machine.map(|m| program.decoder_of(m));
        let primary = decoder(program.machine_in(false)).ok_or("no machine")??;
        let thumb = decoder(program.machine_in(true)).transpose()?;
        Ok(Self {
            program,
            primary,
            thumb,
            entered,
            unwinds: false,
            pooled: None,
            spread: std::cell::Cell::new(1),
        })
    }

    /// The same walker, each walk recording its calls' unwinds for `walk_pads` (D570).
    pub(super) fn recording_unwinds(mut self) -> Self {
        self.unwinds = true;
        self
    }

    /// The same walker, taking each round's steps on the pool against a snapshot of the program
    /// (D696); a decoder no worker can load leaves them on this thread, at every width alike.
    pub(super) fn pooled(mut self) -> Self {
        let walks = super::snapshot::Walks::of(&self.program, &self.primary);
        let tables = super::snapshot::Tables::of(self.program.db.inputs(), &self.program);
        self.pooled = walks.map(|walks| Pooled { tables, walks });
        self
    }

    /// Answers by the key `ComesBack` holds them under.
    fn keyed<'a>(
        &'a self,
        returns: &'a BTreeMap<(u64, bool), Return>,
    ) -> impl Iterator<Item = ((u64, bool), Return)> + 'a {
        (returns.iter()).map(|(&(address, thumb), answer)| {
            (self.program.returns_key(address, thumb), answer.clone())
        })
    }

    /// The steps of a walk read through the view, decoding with the program's own machines.
    fn reader(&self) -> Reader<'_> {
        Reader {
            program: &self.program,
            primary: self.primary.disasm,
            thumb: self.thumb.as_ref().map(|thumb| thumb.disasm),
            unwinds: self.unwinds,
        }
    }

    /// Walk the landing pads of a body the survey walked, its callees' returns as `returns` says
    /// (D570); a defect reading them refuses that body's walk (D587).
    ///
    /// A defect deciding a callee's return inside the step is charged to this walk too, as in every
    /// step: refused, the walk states no call, which proves less and never more.
    pub(super) fn walk_pads(
        &self,
        walk: &mut BodyWalk,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<(), NativeRefusal> {
        let walked = crate::isolation::isolated(|| {
            let knowing = Knowing {
                program: &self.program,
                thumb: walk.thumb,
                returns,
                halts: &walk.halts,
            };
            let disasm = self.target(walk.thumb).disasm;
            walk.trace.walk_pads(disasm, &knowing);
        });
        walked.map_err(NativeRefusal::from)
    }

    /// The decoder a body is walked with.
    pub(super) fn target(&self, thumb: bool) -> &NativeTarget<'p> {
        match (thumb, &self.thumb) {
            (true, Some(thumb)) => thumb,
            _ => &self.primary,
        }
    }

    pub(super) fn machine(&self, thumb: bool) -> Option<&'p Machine> {
        self.program.machine_in(thumb && self.thumb.is_some())
    }

    /// The whole body of `entry`, lifted, past every call `returns` says comes back.
    pub(super) fn lifted(
        &self,
        entry: u64,
        thumb: bool,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<Body, BodyError> {
        let none = BTreeMap::new();
        let knowing = Knowing {
            program: &self.program,
            thumb,
            returns,
            halts: &none,
        };
        let disasm = self.target(thumb).disasm;
        crate::body::lift_body(entry, disasm, &knowing, &BTreeMap::new())
    }
}

impl<S: Source + Sync + 'static> Steps for Walking<'_, S> {
    type Walk = BodyWalk;
    type Refusal = NativeRefusal;

    fn walk(
        &self,
        address: u64,
        thumb: bool,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<(BodyWalk, Transfers), NativeRefusal> {
        let thumb = match self.entered {
            true => thumb,
            false => self.program.thumb_at(address),
        };
        self.reader().walk(address, thumb, returns)
    }

    fn open(
        &self,
        walk: &mut BodyWalk,
        callee: u64,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<Transfers, NativeRefusal> {
        self.reader().open(walk, callee, returns)
    }
}

impl<S: Source + Sync + 'static> Walker for Walking<'_, S> {
    /// On the pool where the survey asked for it and no earlier run's answers are read; at W = 1
    /// the pool takes each step here in address order, through the same snapshot (D696).
    fn round(
        &self,
        steps: BTreeMap<u64, Step<BodyWalk>>,
        oracle: &Oracle<'_>,
    ) -> BTreeMap<u64, Stepped<BodyWalk, NativeRefusal>> {
        let db = self.program.db;
        let pool = db.inputs().pool();
        // Workers an earlier round spread over hold their specifications: a round takes up to as
        // many where each run still gets a worker's share of steps.
        let warm = self.spread.get().min(steps.len() / STEPS_PER_WARM_WORKER);
        let spread = pool.spread(steps.len(), STEPS_PER_WORKER).max(warm);
        self.spread.set(self.spread.get().max(spread));
        let (Some(pooled), None, 2..) = (&self.pooled, oracle.known, spread) else {
            return crate::discovery::round_here(self, steps, oracle);
        };
        let returning = oracle.returning;
        let returns = |callee, thumb| oracle.comes_back(|at| self.declared(at), callee, thumb);
        let mut parts = crate::pool::parts(steps, spread);
        let mut stepped = BTreeMap::new();
        pool.breadth_first(
            0..parts.len(),
            &crate::pool::Results::default(),
            |_, part| crate::pool::Step::Run(std::mem::take(&mut parts[*part])),
            |part| {
                let steps = part.into_iter();
                (steps.map(|task| step_apart(pooled, returning, task))).collect::<Vec<_>>()
            },
            |_, taken| {
                for taken in taken.expect("no step's result is taken early") {
                    let (address, one) = match taken {
                        Taken::Stepped(address, one, reads, control) => {
                            db.reads_all(reads);
                            db.inputs().control.absorb(&control);
                            (address, one)
                        }
                        // A decoder only this thread holds: the same step, through the view.
                        Taken::Here(address, step) => (
                            address,
                            crate::discovery::step(self, address, step, &returns),
                        ),
                        Taken::Stopped => crate::Stopped::throw(),
                    };
                    stepped.insert(address, one);
                }
                Vec::new()
            },
        );
        stepped
    }

    fn poll(&self) {
        self.program.db.poll();
    }

    fn answered(&self, returns: &BTreeMap<(u64, bool), Return>) {
        self.program.db.deposit::<ComesBack>(self.keyed(returns));
    }

    /// Each body's first round of tables the dispatch round asks, read on the pool against the
    /// answers just deposited (D696); a row a worker cannot read is left to the round.
    fn read_ahead(
        &self,
        walks: &BTreeMap<u64, Result<BodyWalk, NativeRefusal>>,
        answers: &BTreeMap<(u64, bool), Return>,
        oracle: &Oracle<'_>,
    ) {
        let (Some(pooled), None) = (&self.pooled, oracle.known) else {
            return;
        };
        let asked = (walks.values().filter_map(|walk| walk.as_ref().ok()))
            .filter_map(|walk| Some(((walk.entry, walk.thumb), (walk.asks()?, walk))));
        let answers = self.keyed(answers).collect::<BTreeMap<_, _>>();
        let ahead = super::ahead::Ahead {
            tables: &pooled.tables,
            walks: &pooled.walks,
            answers: &answers,
            returning: oracle.returning,
        };
        ahead.read(self.program.db, asked.collect());
    }

    fn dispatch(
        &self,
        walk: &mut BodyWalk,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<Option<Transfers>, NativeRefusal> {
        crate::isolation::isolated(|| self.dispatched(walk, returns)).map_err(NativeRefusal::from)
    }

    fn may_halt(&self, walk: &BodyWalk) -> bool {
        // A body still reading tables can grow past the seal, so only one with none is read.
        !walk.trace.supervisor_calls().is_empty()
            && walk.halts.is_empty()
            && walk.trace.dispatches().next().is_none()
    }

    fn halt(
        &self,
        walk: &mut BodyWalk,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<Option<Transfers>, NativeRefusal> {
        crate::isolation::isolated(|| self.halted(walk, returns)).map_err(NativeRefusal::from)
    }

    fn handed(
        &self,
        walk: &BodyWalk,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Result<Vec<(u64, bool)>, NativeRefusal> {
        crate::isolation::isolated(|| self.handed_on(walk, returns)).map_err(NativeRefusal::from)
    }

    fn declared(&self, address: u64) -> Option<crate::discovery::Return> {
        let rows = (self.primary.declarations, self.primary.imports);
        crate::native::declared_return(rows, &self.program, address)
    }

    fn ends<'a>(&self, walk: &'a BodyWalk) -> (Vec<&'a crate::discovery::Never>, usize) {
        walk.trace.ends()
    }

    fn within(&self, address: u64) -> Option<u64> {
        let extents = self
            .program
            .db
            .get::<super::starts::StatedExtents>(&())
            .ok()?;
        super::starts::within(&extents, address)
    }

    fn begins(&self, walk: &BodyWalk, address: u64) -> bool {
        walk.trace.begins(address)
    }
}

impl<S: Source + Sync + 'static> Walking<'_, S> {
    /// A finished body walked on through its dispatch tables' arms (`Walker::dispatch`).
    fn dispatched(
        &self,
        walk: &mut BodyWalk,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Option<Transfers> {
        // The first read is the first round; every round is asked only where the trace through the
        // first round's arms stops at a dispatch that round did not see. At most two reads per body.
        let key = (walk.entry, walk.thumb);
        let mut tables = match &walk.tables {
            Tabled::Unread if walk.trace.dispatches().next().is_none() => {
                walk.tables = Tabled::Untabled;
                return None;
            }
            Tabled::Unread => super::analysis::dispatch_tables(self.program.db, key),
            Tabled::Read(first) if first.0.later_reached(walk.trace.dispatches()) => {
                super::analysis::later_tables(self.program.db, key)
            }
            Tabled::Read(_) | Tabled::Untabled => return None,
        };
        let knowing = Knowing {
            program: &self.program,
            thumb: walk.thumb,
            returns,
            halts: &walk.halts,
        };
        let disasm = self.target(walk.thumb).disasm;
        let mut followed = false;
        loop {
            let arms = tables.0.dispatched();
            if !arms.is_empty() {
                walk.trace.dispatch(&arms, disasm, &knowing);
                followed = true;
            }
            let later = tables.0.later_reached(walk.trace.dispatches());
            walk.tables = Tabled::Read(tables);
            if !later {
                break;
            }
            tables = super::analysis::later_tables(self.program.db, key);
        }
        followed.then(|| reached_since(&mut walk.trace, walk.thumb))
    }

    /// A finished body walked again to end at each supervisor call that halts it (`Walker::halt`).
    fn halted(
        &self,
        walk: &mut BodyWalk,
        returns: &dyn Fn(u64, bool) -> bool,
    ) -> Option<Transfers> {
        if !Walker::may_halt(self, walk) {
            return None;
        }
        let container = self.program.source().container();
        let kernel = super::kernel(container);
        let target = self.target(walk.thumb);
        let arch = (container.arch.name.as_str(), container.arch.bits);
        // Sealed as the walk reads it: the same returns, so the seal's graph is the walk's.
        let body = self.lifted(walk.entry, walk.thumb, returns).ok()?;
        let halts = crate::native::supervisor_halts(target, &self.program, kernel, arch, body);
        if halts.is_empty() {
            return None;
        }
        // The seal read the body walked to here; the walk again is its subgraph, so each constant holds.
        let knowing = Knowing {
            program: &self.program,
            thumb: walk.thumb,
            returns,
            halts: &halts,
        };
        let mut trace = Trace::start(walk.entry, target.disasm, &knowing, self.unwinds).ok()?;
        let transfers = reached_since(&mut trace, walk.thumb);
        (walk.trace, walk.halts, walk.tables) = (trace, halts, Tabled::Unread);
        Some(transfers)
    }

    /// The functions a finished body hands to a parameter declared to take one (`Walker::handed`).
    fn handed_on(&self, walk: &BodyWalk, returns: &dyn Fn(u64, bool) -> bool) -> Vec<(u64, bool)> {
        let target = self.target(walk.thumb);
        let callees = walk.trace.calls().iter().chain(walk.trace.tail_calls());
        let loads = walk.trace.loads();
        // Lifting costs more than walking, so only a body that calls something declared to take a function is lifted and read.
        if !crate::native::hands_a_function(target, &self.program, callees.copied(), loads) {
            return Vec::new();
        }
        let Ok(body) = self.lifted(walk.entry, walk.thumb, returns) else {
            return Vec::new();
        };
        crate::native::handed(target, &self.program, &body)
            .into_iter()
            .map(|pointer| match self.thumb.is_some() {
                // A handed pointer states its instruction set in its low bit, as `bx` reads it.
                true => (pointer & !1, pointer & 1 == 1),
                false => (pointer, walk.thumb),
            })
            // A handed constant is a function only where it decodes, in the instruction set it is entered in.
            .filter(|(address, thumb)| {
                crate::native::decodes(self.target(*thumb).disasm, &self.program, *address)
            })
            .collect()
    }
}

/// Whether control comes back from a call to a function, by its entry and whether it is entered
/// in Thumb; the lazy least fixpoint, sharing answers (doc/adr-query-database.md, Q3).
pub(crate) struct ComesBack;

impl<S: Source + Sync + 'static> Query<ProgramInputs<S>> for ComesBack {
    type Key = (u64, bool);
    type Value = Return;
    const NAME: &'static str = "comes-back";
    const RETENTION: Retention = Retention::Held;

    fn compute(db: &Db<ProgramInputs<S>>, &(callee, thumb): &(u64, bool)) -> Return {
        // Each body is walked in the set its call enters it in, so no mode is read: the survey
        // reading a dispatch whose arm calls an undiscovered function asks this.
        let view = View::new(db, false);
        let Ok(walker) = Walking::new(view.clone(), true) else {
            return Return::Comes;
        };
        if let Some(declared) = walker.declared(callee) {
            return declared;
        }
        let known = |address, thumb| {
            db.held::<ComesBack>(&view.returns_key(address, thumb))
                .expect("a held lookup never computes")
                .map(|answer| (*answer).clone())
        };
        let found = crate::discovery::returns(callee, thumb, &known, &walker);
        let mut found = (found.into_iter())
            .map(|((address, thumb), answer)| (view.returns_key(address, thumb), answer))
            .collect::<BTreeMap<_, _>>();
        let answer = found.remove(&(callee, thumb)).unwrap_or(Return::Comes);
        db.deposit::<ComesBack>(found);
        answer
    }
}
