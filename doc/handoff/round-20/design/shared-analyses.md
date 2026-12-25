# ADR: four shared analyses for the confident-default rows (D823-D846)

Status: proposed, 2026-12-22. Inputs: `confident-defaults.md` (23 defects, rows D823-D840), `formal-evidence-opsem.md` Revision 4 (rows D841-D846, rulings R1-R4), `adr-type-inference.md`, `formal-type-solver.md`, `adr-performance.md`, AGENT-RULES.md "Principles bar (ruling 2026-12-22)". The two re-plans, A (four analyses) and B (six analyses), are judged in section 1. The plan in sections 2-6 is A's structure with B's grafts and fixes for the counterexamples in section 1.

Code read for this ADR: `origin/round-20` `crates/r2ssa/src/fixpoint.rs` (drivers `forward`, `forward_on_edges`, `sparse`, `wto_sparse`), `rename.rs:990-1016` (call defines), `machine_context.rs:1150-1175`; `4a41fa465` (r20-d669-r3) `semantic/boundaries.rs:1055-1530, 3239, 3520-3623`; `r20-opsem` `op/semantics.rs` (columns); `r20-d836` `r2source/src/confidence.rs` (`Known`, `Account`, `Premise`). Other line numbers come from the two plans and `confident-defaults.md` and were not re-read. Nothing was built or run.

## 1. Judgement

### 1.1 Scores

| criterion | A | B |
|---|---|---|
| analyses | 4: VALUE, MEMORY, CONTROL, BOUNDARY | 6: ADDR, CTRL, DEMAND, ARGS, EFFECTS, MEMVER |
| soundness | one fatal hole (1.2 a), two shared holes (1.2 c, d) | two holes of its own (1.2 b, e), the same shared holes |
| coverage | all 23 defects and D823-D846 mapped or put with a statement owner | the same |
| ownership | BOUNDARY is a readout with no loop of its own; the callee summary is a projection of the memory solve | EFFECTS and MEMVER share `place()` but are two analyses over one classification; ADDR is a clean owner (`address.rs`, absorbs D815) |
| principles bar | met, except that A's driver for EntryOwn reads a settled interface (a second pass) | CTRL says "no iteration" yet adds returns-twice edges that need reachability |
| cost | O((V+E)·h·log V) per solve, O(\|Slots\|) per call | the same, plus an extra fold for EFFECTS |

The winner is **A**. Its four domains fit the four OPSEM columns: VALUE reads registers, MEMORY reads memory, CONTROL reads control, and BOUNDARY is their product at a call. These grafts come from B:

- B's DEMAND rule: an entry arrival is an argument when the function's own may-demand reaches it. This replaces A's "settled interface" rule and closes hole (a).
- B's ARGS composition: `hi` is a maximum over all of R(callee), with a Kani harness that permutes R. An argument below the floor whose caller definition is indeterminate is refused.
- B's ADDR lattice, with a set of at most two bases. It becomes MEMORY's first stratum and keeps `address.rs` as its owner file.
- B's explicit stratification ADDR, then MEMVER, then stack arguments. It gains the escape rule from (e).
- B's statement-row ordering (D831 before CONTROL, D826/D832 before BOUNDARY, D827 before VALUE).
- B's fixture list for D842 (`ack`, `bar_xchg`, `acqrel_rt`, `swp_rt`, `xd_rt`, `fwd_rel_acq`, `plain_rt`).

### 1.2 Counterexamples

Each counterexample is a program shape where the plan as written turns missing evidence into a Stated fact.

**(a) A, fatal: the pass-through wrapper.** A classifies an entry value as EntryOwn or EntryForeign "by the stated/settled interface". `f: call g; ret`, where g is a floor with `AtLeast(0), past=[rdi]` and f never touches rdi. If f's settled interface is its floor (0), then rdi at the call is EntryForeign, BOUNDARY says NotArg, the call is exact `g()`, and f settles at 0 again. That fixpoint is self-consistent and wrong: whatever f's caller put in rdi reaches g. A Stated arity comes from absent evidence. B avoids this because its DEMAND marks rdi at f's entry as `HandedOn` when rdi is in R_may(g), so f's arrival is OwnArrival. **Fix (adopted):** EntryForeign(s) only when f's own interface is *Stated exact* (DWARF, a cited prototype or a certificate) and s lies past it. Otherwise an entry arrival in an argument slot is EntryArg, a value kind. VALUE's demand of f is a may-analysis over R_may, so there is no cycle through BOUNDARY.

**(b) B: returns-twice without reachability.** B's CTRL is "one O(I) read of ControlEffect, no iteration", yet a ReturnsTwice site adds "edges from every call reachable after it". Reachability in a CFG that gains edges is a fixpoint. A fold over ops in address order misses a call that is reached only through a loop back-edge before the setjmp block, as in `for(;;){ if(setjmp(b)) break; work(b); }` laid out with `work` above `setjmp`. That call gets no edge, so memory forwarding across `work` is Stated. **Fix (A's driver, adopted):** `fixpoint::forward_on_edges` over blocks, where the reached set and the added edges only grow.

**(c) Both: a convention clobber read as garbage (GCC `-fipa-ra`).** Both plans make a CallDefine outside the result lanes "CallLeftover/CallClobber", which is proven not to be an argument. rename emits the CallDefine for every register the convention clobbers unless `callee.keeps(storage)` holds (`rename.rs:994-1001`). With `-fipa-ra`, GCC keeps a value in rsi across a direct call to a local `h` it knows does not touch rsi: `mov esi,5; call h; call g`, with `rsi in R_may(g)`. When h's keep proof is missing (h is still unsettled in an SCC, or its proof was refused), rsi after `call h` is "leftover", so the slot is NotArg and the call is exact. That is wrong C. **Fix (adopted):** a CallDefine is CallLeftover only when the clobber is *proven*: h is an import bound to a cited convention row, or h is local with a complete body account whose may-write set contains the storage. Otherwise its origin is `{CallLeftover} ∪ Origin(src of h's CallUse of the same storage)`, which is Mixed when the earlier value was a value. A call with no CallUse for that storage gets `{Unstated}`. See question Q1.

**(d) Both: the callee's stack read set has no owner.** A takes R_may from VALUE's EntryReads, which covers registers only. B's DEMAND seeds registers. For `lp2.cc f`, which reads its 7th argument at `[entry_sp+8]`, neither plan says where the stack half of R comes from, or when it is Unknown (a `va_list` walk, `&arg` escaping). **Fix (adopted):** MEMORY's caller-slot readout (the S3 analysis run over the callee) gives the stack half of R_may(G) with its Account. When that account is open, the stack half of R_may is Unknown, and a caller that writes the outgoing area past the floor reads `Unknown(ArgumentAreaUnseen)`.

**(e) B: ADDR stratum 1 misses an escape through a spill.** Stratum 1 is "sp-rooted, register arithmetic only". Take `lea rax,[rsp+16]; mov [rsp+8],rax; mov rcx,[rsp+8]; mov qword [rcx],0; mov rdx,[rsp+16]`. In stratum 1 the store through rcx is unplaced, and MEMVER keeps slot 16's version, so the reload is forwarded. **Fix (adopted):** in stratum 1, a frame expression that flows as a store *value* (into any slot), a call operand, a CallOther input or a return marks its object escaped, and an address left unplaced by stratum 1 is a may-def of every escaped object. The spill reload is then refined in stratum 3, which only lowers it.

**(f) Both: a statically linked setjmp.** In a `-static` build, `setjmp` is a local body that saves registers and returns 0, and body analysis reads it as Ordinary. Binding by name is only a hint (Non-Negotiable 6). **Fix (adopted):** a local callee's continuation is Ordinary only when its ControlAccount is Complete *and the entry return-address value does not escape* (VALUE: the RA storage's entry value never reaches a store value, a call operand or a CallOther input). A setjmp-shaped body stores its RA, so its continuation is `Unknown(ReturnAddressEscapes)` and the caller's account opens. A longjmp-shaped body loads its return target, so it is already `Open(ReturnTarget)`.

**(g) Both: the LSDA read without its personality.** For a call outside every call-site range, the Itanium C++ personality (`__gxx_personality_v0`) states that `std::terminate` runs. That is a Stated edge, not a gap. Other personalities interpret the table differently. **Fix (adopted):** LSDA pads are Stated only when the CIE's 'P' augmentation names a personality on a reviewed list. A call outside every range under `__gxx_personality_v0` gets a Stated terminate edge. Any other personality, or an unreadable 'P', is `Open(UnwindGap)`. See Q8.

**(h) A: an argument the callee must read but the caller never defined.** A's table gives Arg when `s ∈ R_must(G)`, whatever D(s) is. For `mov eax,0; call h; call g` with `rsi ∈ R_must(g)` and rsi a proven leftover of h, the arity is "exact" with an argument whose value is indeterminate. Either R_must(g) is wrong or (c) applies. **Fix (B's rule, adopted):** a floor position whose origin is only garbage is `Unknown(SlotSkipped)`.

## 2. Shared infrastructure (every analysis)

- **Output contract:** `r2source::Known<T,R> = Held(Fact<T>) | Unknown(R)` (r20-d836 `confidence.rs:709`). A Fact with no premises is Stated{basis}. A Fact with premises is Assumed{premise}. `Account<C> = Complete | Open(C)` (`confidence.rs:781`) on every index. Products combine through the D843 combinators (`zip`, `and_seq`), so a combined Assumed fact carries the union of its inputs' premises (law LU).
- **Transfer source:** the D841 table `r2ssa::op::semantics` (r20-opsem). It has three columns: `MemoryEffect` (`None | Cell | Block | Order | Unknown{Callee, UserOperation, Allocation, Unimplemented}`), `RegisterReads` (`Operands | Merge | Boundary | Unstated`) with `RegisterWrites` (`Output | CallResult | Restored | UserOutput | Unstated`), and `ControlEffect` (`Falls | Transfer | Switch | Return | Trap`). It gains `ControlEffect::Unlisted` (D844) and the ordering column (D842). No analysis matches on `SSAOp`. The `WILDCARD_OVER_OP` Dylint enforces this with no baseline.
- **Driver:** `r2ssa::fixpoint`. A may-analysis that grows runs on `sparse` with the empty set as `start` (the dual order: growing is "moving down"), with readers in the direction of flow. `sparse` takes any `order` and any `readers` Csr, so a backward solve passes reverse definition order and operand-ward readers. **No new backward driver is needed** (this answers B's Q2). An `Exhausted` result is refused on, never kept.
- **Gate:** D835's evidence-monotonicity property test is the shared harness. For each analysis, deleting one piece of evidence (an op's record, a row, a citation, an LSDA record) never raises `grade()`, and never changes one Stated value into a different Stated value.

## 3. The analyses

### 3.1 VALUE: register value origin (forward) and entry demand (backward)

- **Owner:** r2ssa, new `crates/r2ssa/src/value_flow.rs` beside `liveness.rs` and `demand.rs`. Output types are in r2ssa.
- **Lattice.** Both lattices are indexed by dense `ValueId` (`IdMap`), per byte-lane class (D254 register classes, see Q5).
  - *Origin(v)* is a subset of {`Local`, `EntryArg`, `EntryForeign`, `CallResult(lane)`, `CallLeftover`, `Unstated`}, ordered by subset. Bottom is {} (an unreached value contributes nothing). Top is all six. Height 6 per lane. The *value kinds* are {Local, EntryArg, CallResult}. The *garbage kinds* are {CallLeftover, EntryForeign}.
  - *Demand(v)* is a `ByteMask` (`bytes.rs`) together with *Readers* ⊆ {`Own`, `HandedOn(call)`, `SaveArea`, `Homed`}, both ordered by union. Height ≤ width in bytes + 4 + calls. A save/restore pair (`saved_register.rs`, `arity.rs` `restores_its_entry`) is SaveArea, not Own.
- **Transfer** (one function per column variant, no `_` arm):
  - Origin:
    - `Output`: Local. A Copy, Extract or Insert carries its source's origin.
    - `Merge`: union of the inputs.
    - `CallResult` at call h:
      - lanes of h's stated `SourceCallResult` (Register or Pair): `CallResult(lane)`;
      - other lanes: `CallLeftover` *only if the clobber is proven* (hole c), else `{CallLeftover} ∪ Origin(h's CallUse src)`, or `{Unstated}` with no CallUse;
      - h's result unproven: all six minus EntryArg.
    - `Restored`: the origin of its source.
    - `UserOutput` and `Unstated`: {Unstated}.
    - Entry value of storage s: `EntryForeign` iff f's own interface is Stated exact and s lies past it (hole a), else `EntryArg` for an argument slot. A callee-saved register's entry value is `EntryForeign` with respect to argument slots, since it is in no Slots(κ).
  - Demand (backward):
    - `Operands` and `Merge`: each operand gets the bytes the existing byte relation states.
    - `Boundary` (CallUse of s at call k to G): `HandedOn(k)` and all bytes iff s ∈ R_may(G). R_may is the *may* set, never the arity decision, so there is no cycle.
    - Return: the r2abi result row's lanes. A row that is `None` (AAPCS32-VFP today) gives `Unknown(ResultUnstated)`, never Unread (S8).
    - Store value or address, branch or switch condition: all bytes, Own.
    - `RegisterReads::Unstated`: every storage is demanded and the read account opens with `Open(UnstatedRead)` (D2/D834).
- **Driver:** `fixpoint::sparse` twice. Origin runs in definition order, with readers being use sites. Demand runs in reverse definition order, with readers being operands. The stated heights are 6×lanes and bytes+4+calls. Interprocedurally, R_may(G) comes from G's settled demand through arity's SCC condensation (an r2engine query, D818). Inside an SCC, members' R are solved with `fixpoint::sparse` over function ids, which replaces `arity.rs:494`'s `loop {}`.
- **Known output:** `Known<OriginSet, ValueRefusal>` per (ValueId, lane). Per function, `Known<EntryReads{must, may}, ReadRefusal>` with `Account<ReadGap>`. `may` is the set of entry storages whose demand is non-empty. `must` is the floor homes demanded on every path. These give `SourceArityFloor{at_least, past}` (`contracts.rs:394`, `may_read_past_with` `:2266`). VALUE also gives `RaEscapes: Known<bool>` for CONTROL (hole f).
- **Unknown when:**
  - Origin: the set contains Unstated (`Unknown(Unstated)`), or holds a value kind and a garbage kind together (`Unknown(Mixed)`).
  - EntryReads: a reached `RegisterReads::Unstated` (CallOther, Unimplemented) that the language profile does not state; CONTROL's account is open; an inner call's R_may(G) is Unknown (an unproven indirect, `SourceUnboundedReads`); a convention that assigns by type.
- **Complexity:** origin is O((V+E)·6·lanes·log V). Demand is O((V+E)·(W+4+C)·log V), with W ≤ 64 and in practice 8. Space is O(V·lanes). One solve replaces the per-call reaching walks (`shared.rs:833` `reaching_abi_value_at`, O(calls·slots·blocks)), and each CallUse lookup afterwards is O(1).
- **Tests:**
  - Kani: the origin join is associative, commutative and idempotent; the readout is monotone into the Known order (adding an origin never raises a grade); a Return with a `None` row never yields Unread.
  - Proptest per column variant: x ≤ y implies f(x) ≤ f(y).
  - Pipeline tests, red on the parent:
    - an S8 fixture (AAPCS32-VFP entry read of s0 reaching an unlisted result) gives `afi` a floor, not `args: 0`;
    - the pass-through wrapper (a) gives f `floor 0, past [rdi]`;
    - `-fipa-ra` (c): `rsi=5; call h(local, unsettled); call g` does not prove rsi NotArg;
    - a static setjmp body has `RaEscapes = Held(true)`.
- **Deletes:**
  - `arity.rs:1687` backward `back` worklist, `:1896` `spread_marks`/`Handing`, `:494` settle `loop {}` (moved to the driver);
  - `semantic/reaching.rs:151/183` worklists;
  - `semantic/shared.rs:833` `reaching_abi_value_at`, `:882` `ReachingWalks`;
  - `boundaries.rs:3239` `value_is_call_clobber`, which becomes the CallResult transfer;
  - `recover_interface.rs:2932` rule-3 `use_of` and the `StackSlotRead::Unread` minting at `:199/:210`;
  - `liveout.rs` hand worklists (`:241, 320, 347, 397, 1522`);
  - r2il `access.rs:18` `register_accesses` as a "complete" list, which becomes a projection with its Account (D834).

### 3.2 MEMORY: provenance, memory versions and the callee effect summary (three strata, one classification)

- **Owner:** r2ssa. Stratum ADDR is in `address.rs` (`AddressProvenanceFacts`), which absorbs D815 `PointerEvidence`. Stratum MEMVER is in `semantic/objects.rs` `build_memory_ssa` (already on `fixpoint::forward`) with `MemorySSAFacts`, and frame reach is in `semantic/frame_reach.rs` + `walk.rs`. The EFFECTS projection is in `interproc/mod.rs` `PreparedCalleeSummary`. There is one classifier, `MemoryEffect::place(op, ADDR, BOUNDARY, summaries)`, which every stratum and `dependence.rs` call.
- **Lattice:**
  - *ADDR* (B's lattice), per ValueId as an `IdVec`: `Pending` (optimistic top) > `Bases(S)` with S ⊆ {Formal(k), Global(g), Frame(off), Pointee(..)} (each plus an affine offset), |S| ≤ 2 > `Not`. `Bases(S1) ≤ Bases(S2)` iff S1 ⊇ S2. Height 4.
  - *MEMVER*, per (block, location): flat, unreached < `Version(v)` < `Merged(phi)` < `Opaque`. Locations are the frame and global objects, plus `Escaped(space)`, plus `Unplaced`. The location set carries `Account<OpenSpan>`. Height 3 per location.
  - *EFFECTS*, per root (Formal(k), Global(g), HeapReturn, Escaped, Unknown): Kinds ⊆ {Read, Write, Escape, Free, Sync}, times Extent on the chain None < Bytes(n) < ArgLength(j) < Unbounded, plus `Account<SummaryGap>`. Height ≤ roots·(5+\|widths\|+3).
- **Transfer** (from the memory column, through `place()` only):
  - *ADDR:*
    - an `Add` of an address and a placed-global constant gives `Bases{Formal, Global}` (it no longer picks the formal, S6);
    - an add with a proven scalar (D815 IntegerUse) keeps the one base;
    - a Cell load gives `Pointee(base)`;
    - a spill reload gives the reaching store's expression from MEMVER's frame stratum;
    - CallDefine, UserOutput and Unstated give `Not`;
    - the escape rule from hole (e) applies in stratum 1.
  - *MEMVER:*
    - `Cell`: a use or def of the placed location (a may-alias address defs every location it may name).
    - `Block`: a may-def of the dst over [off, off+count) or [off, ∞) with an open span, and a use of src (S1).
    - `Order(Fence|ClearExclusive|Indivisible)`, and any access whose D842 ordering is not Plain: synchronising. It mints a version for every Escaped location and is never a round-trip anchor (R1).
    - `Unknown(Callee)`: defs from the callee's EFFECTS mapped through BOUNDARY's arguments, plus `frame_reach.call` objects, plus Escaped. An import call keeps a non-escaping frame slot's version only as `Assumed{FrameIsolation}`, printed (ruling).
    - `Unknown(UserOperation{inputs})`: defs of the inputs' roots plus Escaped.
    - `Unknown(Unimplemented|Allocation)` and an address ADDR leaves `Not`: a def of `Unplaced`, which opens the account.
    - `None`: identity.
  - *EFFECTS:*
    - Cell at an ADDR root gives Read or Write with `Bytes(width)`.
    - `Block` gives Write on dst and Read on src, with extent `ArgLength(j)` when the count is formal j, `Bytes(c)` when it is constant, and `Unbounded` otherwise (S4).
    - Order, Linked and Indivisible give Sync.
    - `Callee` gives the callee's summary mapped formal-to-argument.
    - `UserOperation` gives Read and Write on its inputs' roots, plus Escaped.
- **Driver:**
  - ADDR runs on `fixpoint::sparse` in three strata: (1) frame expressions, which need no memory; (2) MEMVER over the frame objects; (3) parameter, global and pointee expressions through spills. Stratum 3 only refines cells that stratum 1 left `Pending`, so no stratum-2 fact is invalidated. A stratum-3 address that names an escaped object was already a may-def in stratum 2 by the escape rule.
  - MEMVER runs on `fixpoint::forward_on_edges` over CONTROL's edge index.
  - EFFECTS is an O(I) fold per body, and `fixpoint::sparse` over an SCC's members (r2engine query on D818's condensation, see Q7).
- **Known output:**
  - `Known<AddressBase, BaseRefusal>` per value: Held only for |S| = 1, `Unknown(AmbiguousBase{S})` for |S| = 2, `Unknown(NotAddress)` for Not.
  - `Known<MemoryRoundTrip>` (Theorem A″, `formal-evidence-opsem.md` §3.5): Stated{Decoded} when the store's incoming version equals the load's version and the slot does not escape; Assumed{DataRaceFree} for an escaping location with only plain accesses between; Assumed{FrameIsolation} across an import call; Unknown otherwise.
  - `Known<CallerSlotSupply>` (S3): Held only when every use reads the entry version. Its account also gives the stack half of R_may for BOUNDARY (hole d).
  - `Known<CalleeSummary, SummaryGap>` per function. /GS (S5) reads its empty {Write, Free, Sync} set.
- **Unknown when:**
  - the location account is open (an Unplaced def is reached);
  - a may-alias, call-reach, CallOther or Block def lies between the two accesses;
  - a synchronising access or fence lies between them;
  - a Block span is unknown;
  - CONTROL's account is open on a path between them (sj.c frame+44, lp.cc);
  - an intervening local call's summary is Unknown;
  - for the base: two candidate roots, or an input that is a CallDefine or Unstated;
  - for the summary: an unplaced effect not bounded to Escaped, or an unbound callee with no row.
- **Complexity:** ADDR is O((V+E)·4·log V). MEMVER is O((B+E)·L·3) block visits, with location lookup O(log L) in BTreeMap (ROADMAP LX2 asks for dense). EFFECTS is O(I) plus O(Σ SCC·h·log). `place()` is O(1) per op and shared, so there is no new pass. The timing gate is release `pdd` on the 0pack and pumasim large functions.
- **Tests:**
  - Kani:
    - abstract add is sound against `r2il::eval` over a 3-root universe;
    - each lattice is a semilattice of the stated height;
    - `place()` is exhaustive with no wildcard;
    - a synchronising access mints a version for every Escaped location;
    - `place(Block)` with a symbolic count gives Unbounded unless the count is Const or Arg.
  - Proptest: weakening an effect (Stated(Cell) ≤ Stated(Block) ≤ Unknown(UserOperation) ≤ Unknown(Unimplemented)) never raises a round-trip grade.
  - Pipeline negatives, red on the parent:
    - h.so keeps the g5 restore across `f5()`; q keeps its restore; r.so keeps the g4 restore after rep stosb;
    - c9 does not render the entry `g`; c7 and c7c do not render `return g`;
    - bt.s `clr2` has arg0 reach Unbounded and is not `r2sleigh_word_u64`;
    - gs.rs: the lock-xadd arm is not proven /GS, and its call is kept;
    - `pick(long i)` is not `pick(uint8_t*)`, while `idx(i, int *p)` still gives `int* p`;
    - the spill-escape shape (e) keeps the reload;
    - the D842 fixtures: `ack` keeps its store, `bar_xchg` keeps the xchg, `acqrel_rt`, `swp_rt` and `xd_rt` keep their stores, `fwd_rel_acq` does not forward, `plain_rt` prints "rests on data-race-free".
  - Mutants on `place()`.
- **Deletes:**
  - `semantic/structured.rs:334-379` op match (`_ => {}`), which becomes a projection of `place()`;
  - `private_objects.rs:49-150` `collect_memory_round_trips` and its `writes`/`object_writes` BTreeMaps;
  - `caller_stack_slots.rs:82` `written`;
  - `interproc/mod.rs:1886/2456/2691` `_ => {}` arms and the summary op loop;
  - `dependence.rs`'s classifier;
  - `security_cookie.rs:216` `inert()` (already derived on r20-opsem; the arm proof moves to the summary);
  - `address.rs:389-470` collect loop, the `scalar_memo` recursion, and `:782` formal-first base;
  - `reload.rs`'s own interference scan;
  - D825's stop-gap, once D815 lands.

### 3.3 CONTROL: control account, continuations and the edge index

- **Owner:** r2ssa, new `cfg/account.rs` (`ControlAccount(Account<OpenEdges>)`). Statement inputs: r2abi `library.rs` `Continuation` rows with a reviewed closed `ContinuationClosure` per library (glibc only in round 20, D844), r2image's LSDA parse into `r2abi::statement::unwind::LandingPadRow` (D845), and r2abi `LibraryRow.noreturn: Stated(bool)|Unstated` (D831). r2engine discovery owns region absorption (D846) and the program-level Returns fixpoint.
- **Lattice:**
  - Per function: `Account<OpenEdges>`, where OpenEdges ⊆ {Indirect, Continuation, ReturnTarget, Unlisted, UnwindGap, Fragment, ReturnAddressEscapes}, ordered by subset. Height 8.
  - Reached blocks: an `IdSet<BlockId>`. Absorbed fragments: an `IdSet<Entry>`.
  - Per call: `Known<Continuation{Ordinary, Never, ReturnsTwice, ByArgument}, OpenEdges>`.
  - Program: `Returns(f)` ∈ {Never < Returns}, with Unknown while the account is open.
- **Transfer** (control column):
  - `Transfer(Branch/CBranch)`: its stated edges.
  - `BranchInd`/`CallInd`: `indirect.rs`'s resolved set when it is Known, else `Open(Indirect)`.
  - `Call` to an import: the bound r2abi row. A name alone is never Stated.
    - `Ordinary`: the fallthrough edge.
    - `Never`: no edge. This needs `noreturn` Stated(true).
    - `ReturnsTwice`: a Stated edge from every call reached after it back to its continuation.
    - `ByArgument` (syscall): from VALUE's constant under a Stated kernel (D829). vfork is ReturnsTwice in the syscall row.
    - Anything else: `Open(Continuation)`.
  - `Call` to a local callee: Ordinary only when the callee's account is Complete and `RaEscapes = Held(false)`; otherwise `Open(ReturnAddressEscapes)` (hole f).
  - LSDA under a listed personality: a Stated edge call→pad for each call in a range with a pad; a Stated terminate edge outside every range under `__gxx_personality_v0`. An FDE with no LSDA states no pads. Otherwise `Open(UnwindGap)` (hole g).
  - `Return`: to the caller only when the frame model states E3 (sp equals entry sp, and the RA slot holds the entry value as a MEMVER entry version); else `Open(ReturnTarget)`. push;ret is covered here.
  - `Branch` to another function's entry: a tail call only under E3 at the jump. Otherwise the target is absorbed as a fragment within the region budget (`.cold` belongs to its caller), or `Open(Fragment)` past the budget.
  - `Unlisted`: `Open(Unlisted)`.
- **Driver:** `fixpoint::forward_on_edges` over blocks, where the reached set, the added edges (returns-twice, pads, absorbed fragments) and the absorbed set only grow. E3 is re-read on each round from MEMVER's frame stratum over the current edges. An added edge only merges versions, so E3 only weakens: a TailCall decision can only move to Fragment, never back (D846's monotone order). Height: B + calls + candidate branches. The program Returns fixpoint moves from `discovery.rs:820-870`'s worklist to `fixpoint::sparse` over function ids, height 2 (Q6).
- **Known output:** `ControlAccount`, per-call `Known<Continuation, OpenEdges>`, and the edge index (CFG + pads + returns-twice + fragments) that VALUE, MEMORY and BOUNDARY iterate over.
- **Unknown when:** any reached op contributes a cause. An open account is never read as Ordinary. Exact arity, Theorem C″, Lemma P′ and a round trip over a call all read `Unknown(OpenEdges(cause))` while the account is open.
- **Complexity:** O((B+E)·(1+R)), with R the returns-twice sites (practically 0). LSDA lookup is O(log ranges) per call, row lookup O(log rows). Absorption is bounded by the region budget. Program Returns is O((F+E_cg)·2·log F).
- **Tests:**
  - Kani: the account join is monotone; adding an edge never closes a cause; Continuation is never Ordinary from an Unknown binding.
  - Fuzz the LSDA parser (uleb128, sdata4, udata4, `DW_EH_PE_*`).
  - `scripts/check-continuation-closure.py` over pinned glibc FUNC exports.
  - Pipeline tests, red on the parent:
    - adv-r3/sj.c does not render `return arg0`, and frame+44 is not forwarded;
    - the loop-laid setjmp (hole b) adds the `work` edge;
    - static-linked sj.c opens `ReturnAddressEscapes`;
    - lp.cc and lp2.cc have the 0x11e4 pad edge, and lp2 `f` is not exact 1 argument;
    - a truncated `.gcc_except_table` opens the account;
    - push;ret and return-to-non-caller fixtures print `Unknown(OpenEdges)`;
    - rt2 `relay` carries the marker, and `std::rethrow_exception` does not run into the pad;
    - a real tail call stays a tail call.
- **Deletes:**
  - `native.rs:1462/1489` `declared_return` `noreturn: false => Comes`;
  - r2abi `library.rs:374/659` noreturn bool;
  - discovery's name-based `.cold` and `tail_calls` G4 rule (`discovery.rs:86, :856`);
  - every private "a call falls through" assumption.

### 3.4 BOUNDARY: call arguments, results and clobbers as the product VALUE × MEMORY × CONTROL at a call

- **Owner:** r2ssa `semantic/boundaries.rs` (`convention_call_boundary`, `4a41fa465:1114`), rewritten as a readout. Contracts: r2source `SourceArity`/`SourceArityFloor` (`contracts.rs:309/394`) and `ConventionModel` sections. Statement inputs: r2abi `ConsumedArguments::classable()` (D826) and the cited AAPCS32-VFP result row (D827). r2engine reads the result for exact arity and fallback. r2dec renders it.
- **Lattice:** per (call k, slot s ∈ Slots(κ)), a flat lattice ⊥ < {Arg, NotArg} < Unknown(reason). Per class (Integer, Vector, Stack, or one shared sequence for Win64) there is an interval [lo, hi]. Height 2. It has no iteration of its own.
- **Transfer and output:** section 6 spells the argument rule in full. Results: lane l is a result iff G's interface states it and l is `CallResult` in the caller. Clobbers: proven per hole (c).
- **Driver:** none. One O(\|Slots\|) readout per call over the solved VALUE, MEMORY and CONTROL. Callee facts come from arity settlement as today.
- **Known output:** `Known<CallBoundary{arguments, result, clobbers}, CallBoundaryRefusal>`. The refusals keep their names: MayHandOn, SlotSkipped, CountRegisterSet, AssignedByType, ArgumentAreaUnseen; OpenEdges is new. An import call's memory premise `Assumed{FrameIsolation}` belongs to MEMORY and is printed.
- **Unknown when:**
  - R_may(G) is Unknown: no statement and no body, an unproven indirect, `SourceUnboundedReads`, or a format the D826 predicate refuses (gapped, long double, more than 64 operands; S7);
  - D(s) is Mixed or Unstated;
  - a slot in R_may∖R_must holds a value kind;
  - a floor slot holds only garbage (hole h);
  - the caller's sp at k is not stated (stack slots);
  - the outgoing-area account is open, or the stack half of R_may is Unknown (hole d);
  - CONTROL's account is open;
  - the convention is Unknown (D832), or assigns by type.
- **Complexity:** O(calls·\|Slots\|), each lookup O(1) (dense IdMap) or O(log L) for a stack version. \|Slots\| ≤ 6+8+stack on SysV and 8+8+stack on AAPCS64.
- **Tests:** section 6.4.
- **Deletes** (at `4a41fa465`, `boundaries.rs`):
  - the count loop of `convention_call_boundary` (`:1228-1376`, its early `break`s, `left_result`, `written_later :1182`, `passes_result_on`, `result_slot`);
  - `Unscanned` (`:1444`), `handed` (`:1454`) with the `!scanned` filter (`:1472`), `hands_result`, `floor` (`:1521`);
  - `left_result_in` (`:1405`), `unread_past` (`:1431`), `BodyWrites` (`:1055`), `count_register_set` (`:3112`), `count_register_value` (`:3171`);
  - `value_is_call_clobber` (`:3239`);
  - `call_slots`/`call_slots_at`, which become reads of `ConventionModel`;
  - the variadic count paths (`:12, :136, :525`), which read `classable()`, and the duplicate refusal at `machine_context.rs:2146`;
  - `recover_interface.rs:2920` `handed_to`/`may_read_unlisted`, which becomes the R_may readout.

## 4. Defect and row mapping

| defect / row | analysis | how |
|---|---|---|
| S1 / D823 `structured.rs:379` | MEMORY (MEMVER via `place()`) | Block defines dst with an open span and uses src; structured accesses are a projection |
| S2 / D824 `private_objects.rs:49` | MEMORY (MEMVER) | Round trip only on equal versions (Theorem A″); Assumed{DataRaceFree} or Assumed{FrameIsolation} printed; else Unknown |
| S3 / D824 `caller_stack_slots.rs:82` | MEMORY (MEMVER + call reach) | A slot is written iff a use reads a non-entry version |
| S4 / D823 `interproc/mod.rs:2456` (+1886, 2691, dependence.rs) | MEMORY (EFFECTS projection) | Block extent ArgLength, Bytes or Unbounded; one `place()` |
| S5 / D823 `security_cookie.rs:216` | MEMORY (EFFECTS) + OPSEM | Op-level inert from the table; the /GS arm reads an empty Write/Free/Sync set |
| S6 / D825 `address.rs:782`, r2types `prepare.rs:81` | MEMORY (ADDR stratum) | `Bases{Formal,Global}` is Unknown(AmbiguousBase); D815 supersedes |
| S7 / D826 `boundaries.rs:97/427` | BOUNDARY | R_may of a format callee from `classable()`; refused gives Unknown |
| S8 / D827 `recover_interface.rs:2932` | VALUE (Return demand) | A `None` result row gives Unknown(ResultUnstated); the cited row seeds demand |
| D2 / D834 `access.rs:18` | VALUE | RegisterReads/Writes::Unstated open the account; `ao` prints incomplete |
| E2 / D831 `native.rs:1489` | CONTROL | Continuation Stated only from a cited row; Unstated opens the account |
| I2 / D829 `kernel()` | CONTROL (statement input) | ByArgument only under a Stated kernel |
| I5, E1 / D832 | BOUNDARY (consumer) | ConventionId and data model Known; Unknown refuses |
| D1, D3 / D833 | BOUNDARY (consumer) + r2dec | Verdicts spell `grade()` of BOUNDARY's / r2types' Known; no Default |
| D669 (PR #520, Codex P1) | BOUNDARY | Section 6 |
| D835 | all | The shared monotonicity harness; mutants on `place()`, `Account::absent`, `Known::granted` |
| D836 / D843 | all | Output type and premise union |
| D841 | all | The only transfer source, plus `ControlEffect::Unlisted` |
| D842 | MEMORY | The ordering column; a synchronising access mints versions and never anchors |
| D844 | CONTROL | Continuation, ReturnsTwice edges, ControlAccount |
| D845 | CONTROL | Pads from the LSDA under a listed personality |
| D846 | CONTROL × MEMORY | G4′ with E3 from MEMVER; monotone absorption |
| I1 D828, I3 D830, I4 D837, I6 D838, I7 D839, I8/I9 D840 | none (statements) | r2image/r2abi `Known` and `Account` producers; consumed where noted |
| T1 (D814) | none (round-21 type solver) | `unstated_word` readout (D817/D820) |

## 5. Build order

1. D836 `Known`/`Account`, then D843 combinators with premise union.
2. D841 OPSEM (r20-opsem), plus `ControlEffect::Unlisted`. D842's ordering column and lift change run in parallel.
3. Statement rows, each before its first consumer: D827 before VALUE; D831 and D829 before CONTROL; D826 and D832 before BOUNDARY. D828, D830 and D837-D840 are independent.
4. VALUE (origin + demand). Reaching walks are deleted once BOUNDARY reads VALUE.
5. MEMORY stratum ADDR (with D815), then MEMVER over the static CFG, then EFFECTS.
6. CONTROL (D844, then D845, then D846). It reads VALUE's `RaEscapes` and MEMVER's frame stratum. MEMVER and VALUE then re-run over the full edge index. There is no cycle, because CONTROL's own iteration includes the E3 read.
7. BOUNDARY: register half, then stack half (MEMVER at k's entry, acyclic). D669 lands here. D826 and D827 close.
8. Consumers: r2dec D833, r2types `prepare.rs` (D815), r2engine exact arity and Theorem C″.
9. D835 gate, `WILDCARD_OVER_OP` with no baseline, mutants, then the exit bar: equivalence on x86-64 and aarch64, census judged, certification, release `pdd` timing on 0pack and pumasim, `structure-report.sh`.

## 6. D669: the argument analysis in full

### 6.1 The defect

At `4a41fa465`, `convention_call_boundary` counts positional slots with a loop that `break`s at the first slot it cannot classify. `Unscanned::handed` (`:1454`) then tests the registers the floor callee may read past its floor, but filters out every register in `slots`, which is the whole candidate list (`:1468-1472`), rather than the prefix the loop visited. A register after the break is neither counted nor handed, and `floor()` (`:1521`) proves an exact call.

The defect is not the filter alone. A positional scan with early exits keeps a partial result, which the principles bar rejects, and its answer depends on slot order.

### 6.2 Definitions

- κ: the convention variant in force at call k (the variadic variant when G is variadic). `Slots(κ)` is ordered positional sections: Integer, Vector and Stack, or one shared sequence (Win64). `Hidden(κ)` are reads that are not positions: SysV `al` for a variadic call, AAPCS64 `x8` indirect result, SysV `rdi` as sret when the result is memory class (a position consumed before the user arguments), and r10, the static chain, which is in no Slots(κ). A callee read of r10 makes R_may Unknown.
- `pos(s)`: s's index within its section.
- G: the callee. `R_must(G) ⊆ R_may(G) ⊆ Slots(κ) ∪ Hidden(κ)` comes from VALUE's EntryReads over G (registers) and MEMORY's caller-slot readout over G (stack). For a floor `AtLeast(n), past`: R_must = homes[0..n), R_may = R_must ∪ past, and past = None means all of Slots(κ). For an import, R comes from the cited prototype, or for a format-taking import from `classable()`.
- `D_k(s)`: the caller's origin at k. For a register it is `Origin(src of k's CallUse(s))` (rename emits one per convention call-read register). With no CallUse, the body never writes s, and D is the entry value's origin. For a stack slot it is the MEMVER version of `[sp_k + off(s)]`: Local if a store, garbage if no store since allocation, Unstated if the version is Unknown or Opaque.
- Value = {Local, EntryArg, CallResult}. Garbage = {CallLeftover (proven only), EntryForeign (only when f is Stated exact)}.

### 6.3 Rule (per slot, every slot examined, no order dependence)

| s in | D_k(s) | verdict |
|---|---|---|
| ∉ R_may(G) | any | NotArg |
| any | ∋ Unstated, or Mixed | Unknown(Unstated / Mixed) |
| R_must(G) | ∩ Value ≠ ∅ | Arg |
| R_must(G) | ⊆ Garbage | Unknown(SlotSkipped) |
| R_may ∖ R_must | ⊆ Garbage | NotArg |
| R_may ∖ R_must | ∩ Value ≠ ∅ | Unknown(MayHandOn{s}) |
| Hidden(κ) | any | not counted as a position; Unknown only if Unstated |

Per class:

- `lo = |R_must ∩ class|`
- `hi = max(lo, max{pos(s)+1 : s ∈ R_may ∩ class, verdict ∈ {Arg, MayHandOn, Unknown}})`

The arguments are **Stated exact** iff all of the following hold:

- R_may(G) is Held;
- every slot is Arg or NotArg;
- hi = lo in every class;
- the Arg set is a positional prefix per section as κ assigns it;
- CONTROL's account is Complete on the paths into k;
- the stack half of R_may and the outgoing-area account are Complete when a stack slot is in play.

The basis is Derived, plus the import prototype's Cited when G is an import. Otherwise the result is `floor lo` with the first refusal in slot order. The verdict set does not depend on the order; only the order in which refusals are spelled does, and that order is fixed.

Round 20 refuses AAPCS32-VFP back-filling and Win64 shared positions through AssignedByType and SlotSkipped (Q4). SysV Integer and Vector are independent sequences. On Apple arm64, variadic arguments are stack-only, so the variadic past is stack slots.

Soundness argument: if the call is reported exact with arguments A, then (i) every s ∉ A is either never read by G (s ∉ R_may, which is sound because R_may over-approximates G's reads), or read by G only on some paths while holding a value that is proven indeterminate under κ, so a defined program cannot depend on it; and (ii) every s ∈ A is read by G on every path and holds a caller value. Each "proven" here is a Held fact from VALUE, MEMORY or CONTROL, so missing evidence anywhere yields Unknown, never NotArg.

Complexity is O(\|Slots(κ)\| + \|Hidden\|) per call.

### 6.4 Tests (first is Codex's)

Location: `boundaries.rs` `#[cfg(test)]` beside the readout, reusing the `floor_call`/`floor_artifact` harness (`4a41fa465:3520-3623`), plus `crates/r2engine/tests/engine/native.rs` for the pipeline. Each is red on the parent where noted.

1. **Codex P1 (red at f32444b52 and 4a41fa465).** SysV. An earlier call h is an import with a cited result `Pair{rax, rdx}`. The caller writes rdi. rsi is h's proven leftover. G is a floor `AtLeast(0), past=[rdx]`. Expected: rdi is NotArg (∉ R_may); rsi is NotArg (∉ R_may); `D(rdx) = {CallResult(rdx)}` is a value in R_may∖R_must, so `Unknown(MayHandOn{rdx})`, hi = 3 > lo = 0. The call is **not** proven 0 arguments.
2. Same as 1, with h's result `Register{rax}`: D(rdx) = CallLeftover (proven), NotArg, so **exact 0** (the positive twin; Stated).
3. Same as 1, with h a local, unsettled direct callee and `rdx=7` written before `call h`: D(rdx) = {CallLeftover, Local} is Mixed, so Unknown (hole c, `-fipa-ra`).
4. Pass-through wrapper `f: call g; ret`, with g a floor `past=[rdi]`: D(rdi) = EntryArg, so `Unknown(MayHandOn{rdi})`, and f's own interface is floor 0, past [rdi] (hole a).
5. Kani: the verdict set is invariant under every permutation of `past` and of Slots order within a class (the property the early-stop scan broke). Exact never holds when some s at pos ≥ lo has Unstated.
6. Variadic `printf("%d %f", i, d)`: `al` is in Hidden, so it is not a position. Integer gets 2 (fmt, i), Vector gets 1. `printf("%2$d",x,y)` refuses through `classable()` (S7).
7. A syscall between the argument writes and the call: rsi is written by `Unstated`, so `Unknown(Unstated)` (D2).
8. setjmp between the writes and the call: `Unknown(OpenEdges(Continuation))`.
9. A floor callee reading `[entry_sp+8]` (lp2.cc f): with the stack account Complete it is stack argument 7, or `Unknown(ArgumentAreaUnseen)` when the outgoing area is unseen.
10. A floor slot holding only garbage (hole h): `Unknown(SlotSkipped)`.
11. D669 census: every floor call with no value past the floor stays exact (each moved line judged), plus equivalence on x86-64 and aarch64, which blocks because arity changes.

### 6.5 Deletion and status of PR #520

The readout replaces every piece of the count loop listed in 3.4. PR #520's code is deleted, not patched (Non-Negotiable 9). Whether #520 waits for steps 4 and 7, or merges a labelled temporary fix, is Q3.

## 7. Open questions (rulings needed)

- **Q1** Local callee clobbers without a keep proof (hole c): Unknown, as proposed here, or a new printed `Premise::ConventionConformance` ("a local callee clobbers only what its convention allows") that grants NotArg as Assumed?
- **Q2** Returns-twice edges come from calls only. An asynchronous `siglongjmp` from a signal handler could resume after any instruction. Exclude it under a printed premise, or rule that C11 7.13.2.1p3 (non-volatile locals indeterminate) makes call-only edges sufficient?
- **Q3** D669 / PR #520: rebase onto BOUNDARY (wait for steps 4 and 7), or merge a minimal fix now (handed tests the visited prefix) labelled TEMPORARY and deleted by BOUNDARY?
- **Q4** Round 20 refuses AAPCS32-VFP back-filling and Win64 shared positions. Should r2abi instead state a position rule per convention now?
- **Q5** Should VALUE track origin per byte lane (D254 classes) in round 20, or per whole ValueId while keeping `reaching_abi_value_at` for partial-register lanes for one round, which is a second owner?
- **Q6** Program Returns: move `discovery.rs:820-870` onto `fixpoint::sparse` over function ids in round 20?
- **Q7** EFFECTS SCC iteration: an r2engine query over D818's condensation calling `fixpoint::sparse`, as proposed, or an r2ssa-exposed SCC solve?
- **Q8** Reviewed personality list for D845: `__gxx_personality_v0` only, or also `__gcc_personality_v0` and `rust_eh_personality` in round 20?
- **Q9** `frame_reach/walk.rs` bespoke worklists (`:1433, :2168, :2541, :2790`): move all of them in MEMORY's item, or only those on the S1-S4 paths?
- **Q10** SysV constant `al` bounding the variadic Vector R (psABI 3.5.7): round 20, or later?

## Lanes plan (2026-12-22)

Completeness critic over this ADR, `adr-perf-design.md`, `principles-review-1.md`, `principles-review-2.md`, `confident-defaults.md` and `origin/round-20` `ROADMAP.md` (Round 20 exit gate). Read-only: nothing built or run. Code checked for this section: `origin/round-20` `crates/r2ssa/src/fixpoint.rs` (`forward_on_edges` iterates `function.block_addrs()` and the function's own successor edges, with `BTreeMap<u64, S>` state; its `edge` callback shapes a contribution and cannot add an edge), `origin/r20-d836` `confidence.rs:231` (`Premises(u8)` still, so D836-4 is unfixed on PR #521), branch heads against `origin/round-20` by `git cherry`.

### A. What is missing

**Coverage.** All 23 defects (S1-S8, I1-I9, E1-E2, D1-D3, T1) and rows D823-D846 appear in section 4. Not mapped anywhere:
- principles-review-1's must-fix items: OPSEM-1/2/7, CON-1, CON-2, CON-4 (wrong C today: `boundaries.rs::reaching_stack_slot_value`, missing from BOUNDARY's delete list), CON-5 (`rewrite.rs` entry stack roots `_ => true` across `syscall`), CON-7 (`escape_spans` empty on missing input) and CON-6 (SCCP reachability worklist);
- OPSEM's `faults` column (OPSEM-2): section 2 lists three columns and omits it, although "a load moved past a branch" and LSDA ranges over non-call instructions read it;
- open round-20 rows next to these analyses: D666 (MayHandOn render), D728 (written stack formals, the same file and fact as S3), D736 (step 0 must measure arity's floors *before* VALUE deletes arity's rules), D796 (tail call where sp is at its entry value: a second owner of D846's decision), D362/D260/P4-D738 (review 2's absorb-later obligations, including the per-fact `Assumed{FrameIsolation}`).

**Unknown conditions that still admit a confident wrong fact.**
1. *RaEscapes on x86 (hole f).* VALUE tracks register origins, but x86's return address is the memory cell `[entry_sp]`. A static `setjmp` does `mov rax,[rsp]; mov [rdi+56],rax`, and register-only VALUE gives `Held(false)`. Fix: on stack-RA machines, RaEscapes is MEMVER's question (does the entry version of the RA cell reach a store value, call operand or CallOther input). It is Unknown until MEMVER has run.
2. *E3 on register-RA machines (aarch64 x30).* VALUE's origin kinds (EntryArg/EntryForeign) do not say *which* entry storage, and a reload of x30 (`ldp x29,x30,[sp],16`) is `Output: Local` unless `saved_register.rs` pairs it. "x30 at ret holds the entry x30" has no owner. Fix: Origin gains `Entry(s)` identity, or E3 reads the save/restore proof. Where neither holds, the return is `Open(ReturnTarget)`.
3. *MEMVER store through a formal or pointee base.* The location set is frame objects, globals, `Escaped` and `Unplaced`, but `Bases{Formal(k)}`/`Pointee` has no location. If such a store defs only "its" location, a global round trip across `*arg0 = x` is Stated. Rule to state: a Formal/Pointee store may-defs every global and `Escaped`.
4. *Globals across an import call.* Only non-escaping frame slots survive under `Assumed{FrameIsolation}`. r2abi rows state no global effects, and an import can call back (qsort, atexit), so an import call defs every global and `Escaped`. This ADR says it only for frame slots.
5. *Callee effects mapped "through BOUNDARY's arguments" inside MEMVER.* BOUNDARY reads MEMVER (stack half), so MEMVER cannot read BOUNDARY's decision. That is a cycle, and if it is cut by using an under-approximate argument list, the result is a confident miss. Map through the callee's `R_may` (every slot it may read) instead, which is monotone and acyclic. An Unknown `R_may` maps to every argument origin plus `Escaped`.
6. *Tail transfers in demand.* VALUE's demand names `Boundary` at a CallUse. Nothing says a tail jump `jmp g` hands on `R_may(g)` at f's entry. If it does not, f's floor is too small and every caller of f gets a confident arity. Add the transfer and a pipeline test (wrapper ending in `jmp g`).
7. *"No CallUse means the body never writes s"* (section 6.2) holds only for storages in κ's call-read set. For any other s in `R_may(G)` (r10 is already Unknown, but rax under a non-variadic κ, or a vector register outside the slots), D(s) is `Unstated`, not the entry origin.
8. *Pads and non-call faults.* Pads are edges from calls only. Under `-fnon-call-exceptions` a faulting load in a call-site range reaches the pad. A range that covers a non-call instruction whose `faults ≠ Never` opens `UnwindGap`. An unreadable `.eh_frame`, as distinct from "no FDE", also opens `UnwindGap` (D840's pattern).

**Plan against `adr-perf-design.md`.**
- *C1, `keeps` versus hole (c).* `CalleeSummary.keeps` defines "clobber = complement within the convention" of the proven-kept set. That is exactly the confident default hole (c) removes: "not proven kept" becomes "proven clobber". The summary needs `may_write: Known<SlotSet, WriteRefusal>` (complete body account), and CallLeftover reads that, not the complement.
- *C2, grade of E3 and the caller-slot readout.* CONTROL's Return and tail rule read "the frame model" (sp = entry sp, RA cell = entry version), and hole (d) reads MEMORY's caller-slot readout. Perf §3.2 puts the frame model at Decompile grade, yet every caller demands callees at Interface and `CalleeSummary.continuation`/`reads` need both. Either ADDR stratum 1 plus MEMVER over frame objects (no slot promotion) is Interface grade (this is perf Q5), or the summary cannot be filled at Interface.
- *C3, the edge index versus the driver.* The ADR runs CONTROL on `fixpoint::forward_on_edges` "where added edges grow". The driver cannot add edges (see the code note above), and the edges a returns-twice site, a pad or an absorbed fragment adds need phis, so the SSA that VALUE and MEMVER read must be rebuilt over them. Pads and returns-twice reachability are pre-SSA CFG facts. Absorption needs E3, which is post-SSA. So there is an outer loop: rebuild SSA, re-read E3, absorb. That loop is bounded by the monotone absorbed set, costs rounds × build, and is not on `r2ssa::fixpoint` today. A driver lane and a stated bound are needed.
- *C4, D818.* VALUE and EFFECTS cite "D818's condensation". D818 is a round-21 type row. Round 20 must use arity's existing condensation, read in bracket mode (D794: `R_may(G)` ∈ {nothing, top, settled}), so VALUE takes an `R_may` oracle, not settled values only.
- *C5, D789 owner.* Review 2 says VALUE's Origin answers it (r2ssa, post-SSA). Perf item 18 says the walk states it in the `Walk` row (r2engine, pre-SSA). That is two owners for one fact. Review 2 Q3 needs a ruling.
- *C6, `Premises(u8)`.* Perf item 16 and D836-4 both want u16 before any summary row carries premises. It is not yet done on #521.
- *C7, D846 versus D796 versus discovery G4.* Three places decide "tail call". CONTROL (r2ssa) must own it, with discovery reading it and D796's `TailFrames::leaves` becoming its E3 check.

**In-flight branches with no verdict.** #522 `r20-dwarf-C5` is a sign-demand analysis that has not been judged against the bar. #517/#518 `r20-d779-s3(-1)` (D350) are not reviewed under the bar. Four copies of D841 (`r20-opsem` e273b419d on 2ac5c47a6, `r20-opsem-rb` e273a3ae1 and `wip/r20-s7-12221426` a172b0034 on 07e5f1f3a, `wip/r20-opsem-e273b419d`) have no named canonical branch, and all are behind the D669 commits. `wip/r20-s5-12221426` is to be discarded (review 2). About 80 stale local `r20-*` branches from 2026-12-11/12 (squash-merged or superseded) carry no recorded disposition. `r20-b5-cache`/`r20-b5-orbit` are deferred to round 24 by the ROADMAP.

**Exit-gate items the plan makes unreachable or changes** (ROADMAP Round 20 "Exit gate"):
- "D659's 1,390 gap residuals fall by the MayHandOn, ImportUnstated, CountFromRegisters and Floor classes": holes (a), (c) and (h) and `OpenEdges` turn some of today's exact calls into `Unknown`, so MayHandOn and Floor can rise, and OpenEdges is a new class. Restate it as per-class counts with each rise judged as a removed fabrication.
- "bash's floors fall 796 to at most 602" (D705): the pass-through fix (a) makes wrappers floors. The count can rise.
- "ls's 48 GOT tails render as tail calls": G4′ adds the RA-cell condition. It holds where E3 is stated and is at risk where the frame model refuses. Measure it in the D846 lane.
- "24 written stack formals ... read as parameters" (D728): S3 makes a slot reached by a call through an escaped address not a formal. D728 is the same MEMVER readout, so land it there and recount.
- D809 DWARF-truth ratchet "green on the full corpus": new honest Unknowns lower `correct`. It must be back at baseline by exit, or it needs a judged re-bless.
- D724 "census.py parses no proof prose": per-fact premises (`DataRaceFree`, `FrameIsolation`, refuted premises from D843) must be typed fields of the `pddj` verdict.
- D732 "generated r2abi rows equal the committed rows": D844's reviewed returns-twice list and D831's `Stated|Unstated` noreturn are not header-generated. The generator must emit or exempt them by rule.
- Release `pdd` timing on 0pack/pumasim: VALUE (two sparse solves) and MEMVER land before the perf design's Interface grade and early cutoff (built after round 20). Each lane must delete the walks it replaces in the same PR (D1), or timing is red at exit.

### B. Lanes, in order (one branch/PR each)

Lanes on one line with "∥" may run in parallel. "Red" means the test fails at the lane's parent and passes at its head.

0. **L0 `r20-d669-hole`**, BOUNDARY interim, `// TEMPORARY HACK:` (deleted by L15). `Unscanned::handed` tests the visited prefix only. Depends: round-20 tip. Test: §6.4 case 1 (Codex P1), red at f32444b52. *Needs ruling Q1.*
1. **L1 `r20-d836` (#521) finish**, contract. D836-1 (private `Held`), D836-2 (`stated` takes `Evidenced`), D836-4 (`Premises(u16)`, `DataRaceFree`, `TypedSource`), D836-5 (sealed `Account`), D836-6 (`is_some_and`/`is_ok_and`, containing-type `Default`). Test: a ui compile-fail test where `Account::Complete` outside r2source does not compile; a FACT_DEFAULT rule test on `is_some_and`.
2. **L2 `r20-d843`**, combinators and law LU. `map`/`and_then`/`zip`/`meet`/`and_seq`, the `Evidence` slot vector (class types in r2ssa by ruling), refuted-premise stripping in `offer`. Depends L1. Test: the ten ported Kani harnesses over `Premises(u16)`, including the `should_panic` pair, plus one seeded lenient join that must be caught.
3. **L3 `r20-opsem` (D841) table**, canonical branch `r20-opsem-rb` rebased onto L0. `ControlEffect::Unlisted` (OPSEM-1), `faults` as `Known` or `OnAccess` (OPSEM-2), OPSEM-4/5/6, the `is_plain` WIP justified or dropped. Depends L1. Test: a proptest over every `R2ILOp` variant against r2il `memory_accesses`/`reads_unstated` (OPSEM-7), red with OPSEM-1/2 unfixed.
   ∥ **L4 `r20-fixpoint-edges`**, driver. A forward driver over a growing edge index on dense block ids, plus an SCC driver over function ids (replacing `arity.rs:494`'s `loop {}` and the interproc round loop). Depends: none. Test: a unit test for a loop-laid returns-twice shape whose edge, added mid-iteration, reaches a block above; a non-monotone transfer gives `Exhausted`.
   ∥ **L5 statement rows**, one PR each, in this order: D831 (`noreturn: Stated|Unstated`; native.rs: a mangled-only import carries the D797 marker), D829 (OpenBSD-note `quit` not proven noreturn), D827 (p1.o `afi` a floor, not `args: 0`), D826 (pf64.so `b` refuses; `%2$d`, 65 operands), D832 (arm64 PE `UnhandledExceptionFilter` 32-bit or refused), D834 (`ao` on `0f05` marked incomplete, tests/db golden), D828, D830, D837, D838, D839, D840 (their confident-defaults tests).
   ∥ **L6 `r20-d507`**: rebase and land (review 2: meets).
   ∥ **L7 `r20-d833`**, r2dec consumer, no analysis. `ProofClauses`/`ResultState` without `Default`, `ResultState::Refused`, and the D724 verdict carrying per-fact premises. Depends L1. Test: golden where `pddj @ sym.imp.getenv` has no verdict; a unit test that a refused tail-call result spells `r2sleigh_result_uN`, verdict `refused`.
4. **L8 `r20-opsem-consumers`**: CON-4, CON-5, CON-1 (address.rs on `fixpoint::sparse`, `Open` on exhaustion), CON-2, CON-7. Depends L3. Test: a pdd fixture where a call through an escaped address (or rep stos) writes an outgoing argument slot before the call. It is red: the scan forwards the stale store.
5. **L9 `r20-d736-step0`**: arity's floors measured and the table committed (exit gate). Must precede L10. Test: the committed table equals a rerun at the lane head.
6. **L10 `r20-value`**, VALUE (origin plus demand, `value_flow.rs`). `Entry(s)` identity (gap 2), the tail-jump hand-on (gap 6), the `R_may` bracket oracle on arity's condensation (C4), and Unstated for no-CallUse outside the call-read set (gap 7). First consumers land with it: S8 `recover_interface.rs` rule-3, arity's `back`/`spread_marks` deleted. Depends L2, L3, L4, L5 (D827, D834), L9. Tests, red: the S8 fixture gives a floor; the pass-through wrapper gives `floor 0, past [rdi]`; `jmp g` wrapper's floor includes `R_may(g)`; Kani join laws and the monotone readout.
7. **L11 `r20-mem-addr`**, MEMORY ADDR strata 1 and 3 with the hole (e) escape rule. Absorbs D825's stop-gap and D362's frame-pointer distance (from r2engine `declared/frame.rs` into r2ssa). Depends L8. Tests: `pick(long i)` not `uint8_t*`, `idx` keeps `int* p`, the spill-escape shape keeps the reload; Kani abstract add against `r2il::eval`.
8. **L12 `r20-mem-memver`**, MEMVER, `Known<MemoryRoundTrip>`, `Known<CallerSlotSupply>` (S1, S2, S3, D824; D728 absorbed; review 2's P4 obligation: `Assumed{FrameIsolation}` per fact). Gaps 3, 4, 5 stated as transfers. Depends L10, L11. Tests, red: h.so, q and r.so keep their restores; c9 has no entry `g`; c7/c7c have no `return g`; a global round trip across `*arg0 = x` is not forwarded; D728's written formals recounted.
9. **L13 `r20-d842`**, R1 ordering. IL version bump, sleigh patches, the table's `ordering` column, the MEMVER synchronising rule. Depends L3, L12, L1 (`DataRaceFree`). Tests, red: `ack`, `bar_xchg`, `acqrel_rt`, `fwd_rel_acq`, `ldxp_stp`/`ldaxp_stp`/`pair_rt`, `swp_rt`/`xd_rt`; `plain_rt` prints "rests on data-race-free"; the V5′ list test. *Ruling Q6 may move it to round 21.*
10. **L14 `r20-mem-effects`**, EFFECTS and the `r2ssa::CalleeSummary` *shape* (perf D858/D859 field set, with `may_write` per C1; no Interface grade yet). SCC on L4's driver. Depends L12, L4. Tests, red: bt.s `clr2` arg0 reach Unbounded and not `r2sleigh_word_u64`; gs.rs lock-xadd arm not /GS; `-fipa-ra` `rsi=5; call h(unsettled); call g` does not prove rsi NotArg.
11. **L15 `r20-control-d844`**, CONTROL. `ControlAccount`, continuations from bound rows, glibc's closed list and `check-continuation-closure.py`, returns-twice edges as pre-SSA CFG edges, RaEscapes from MEMVER on stack-RA machines (gap 1). Depends L3, L4, L5 (D831, D829), L10, L12. Tests, red: sj.c does not render `return arg0` and frame+44 is not forwarded; the loop-laid setjmp gets the `work` edge; static sj.c opens `ReturnAddressEscapes`; push;ret prints `Unknown(OpenEdges)`.
    ∥ **L16a `r20-lsda-parse`**, r2image LSDA parse with fuzz (no consumer yet). Test: a fuzz target, and a truncated `.gcc_except_table` gives an open account.
12. **L16 `r20-control-d845`**: pads under the reviewed personality list, the terminate edge, the non-call-fault rule (gap 8). Depends L15, L16a. Tests, red: lp.cc/lp2.cc have the pad 0x11e4 edge; rt2 `relay` does not run into the pad.
13. **L17 `r20-control-d846`**: G4′ as CONTROL's one tail rule. D796 `TailFrames::leaves` becomes its E3, discovery's G4 and `.cold` naming are deleted (C7), and the outer SSA-rebuild loop has a stated bound (C3). Program `Returns` moves to L4's SCC driver. Depends L15, L16, L12. Tests, red: lp2 `f` not exact 1; a real tail stays a tail; ls 48 GOT tails recounted; release pdd timing on 0pack/pumasim.
14. **L18 `r20-boundary`**, BOUNDARY readout (D669 rebuilt, and L0 plus #520's loop, `Unscanned`, `left_result`, `reaching_stack_slot_value` and `reaching_abi_value_at` deleted). D666 folded in (MayHandOn stays Unknown and renders as a residual), D826/D827 closed. Depends L10, L12, L14, L15-L17, L5 (D826, D832). Tests: §6.4 cases 1-11, red on the parent where noted; equivalence on x86-64 and aarch64 blocks.
15. **L19 `r20-d789`**: re-judged after L10 per ruling Q4. It either closes as VALUE's sealed-slot origin or lands as the `Walk` row.
16. **L20 `r20-d835`**, class gate. `WILDCARD_OVER_OP` with no baseline, the evidence-monotonicity property test, mutants on `place()`/`Account::absent`/`Known::granted`, and a Kani or proptest per transfer for rows merged before 2026-12-22 per ruling Q7. Depends all of the above. Test: the property test is red for I3, S4 and E2 at the round-20 tip.
17. **Exit**: the restated gate items above judged, the full exit bar, and `round-debt.txt` cleared.

### C. Questions for the next ruling

- **Q1** D669 interim: (a) visited-prefix `scanned` (recommended), or (b) revert the floor truncation?
- **Q2** Perf Q5 restated (C2): are ADDR stratum 1 and MEMVER over frame objects (sp, RA cell, caller slots) Interface grade?
- **Q3** C1: replace `keeps`/complement with `may_write` in `CalleeSummary`, and land the shape in round 20 (L14), although the perf build is after round 20?
- **Q4** D789 owner (C5): VALUE post-SSA, or the r2engine `Walk` row (that is, does D841 need an `R2ILOp` face)?
- **Q5** The exit gate restated: D659 per-class with judged rises; D705 floors; D809 re-bless allowed for honest Unknowns?
- **Q6** D842 in round 20 (IL version bump and vendored sleigh patches) or round 21, with `Assumed{DataRaceFree}` printed in its place?
- **Q7** Review 2 Q6: does the per-transfer property test bar apply to merged rows now, or at L20?
- **Q8** Verdicts for #522 (C5), #517/#518 (D779 S3) under the bar, and permission to delete the stale `r20-*` refs and `wip/r20-s5-12221426`.
- Still open from section 7: Q1 (`ConventionConformance` premise), Q2 (async siglongjmp), Q8 (personality list), Q9 (walk.rs worklists), Q10 (`al` bound). From review 1: Q2 (faults as `Known`), Q3 (syscall rsp as an r2abi row).

## Rulings (2026-12-23)

- Q3 (D669 / #520): L0 lands an interim prefix fix marked `// TEMPORARY HACK:`; L18 BOUNDARY deletes it.
- Q-B / Q4: R_may \ R_must holding a caller-defined value is `Unknown(MayHandOn)`; no premise.
- Q5 / Q-A: VALUE origin is per byte lane in round 20; `reaching_abi_value_at` is deleted when L10 lands.
- Merge queue: any unresolved Codex thread blocks; the DWARF Fast Gate blocks on newly silent facts.
