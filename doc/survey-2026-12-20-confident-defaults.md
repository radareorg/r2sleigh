# Missing evidence becomes a confident fact: audit, cause, structural fix

Tree audited: `audit-wt` at feecca05a. Input: 26 confirmed findings, which are 23 distinct defects once the duplicates are merged. The merged pairs are platform.rs:54 (filed twice); interproc/mod.rs:2456 (filed by r2ssa-values and by r2ssa-rest); and address.rs:782 with r2types prepare.rs:81, which are one fact (the base of an address sum) seen by its owner and by its consumer. 16 defects were reproduced through `r2s` or an engine probe, and 7 were confirmed by reading the code only. No finding was left unverified.

I spot-checked the claims the structural section relies on against the tree. `structured.rs`, `interproc/mod.rs`, `interproc/dependence.rs` and `security_cookie.rs` have no `BlockTransfer` arm. `structured.rs:379` and `interproc/mod.rs:1886/2456/2691` end their op matches in `_ => {}`. `SSAOp::has_observable_effects`, `is_memory_read/write` and `writes_unstated` exist in `op.rs:1581-1613`, and r2il's `reads_unstated/writes_unstated` exist in `opcode.rs:1175-1184`. `render/proof.rs` derives `Default` on `ProofClauses`, `ResultState` and two other clause types.

## 1. Defects by owner

Severity key: **C** wrong C, **P** wrong fact marked proven, **p** perf or partial, **m** minor. A **Repro** of yes means the defect was seen in output. "Code" means it was confirmed by reading only.

### r2ssa (memory and summaries): the largest cluster, all wrong C or wrong proven facts

| # | Site | Sev | Repro | What happens | Fix |
|---|---|---|---|---|---|
| S1 | `semantic/structured.rs:334-379`, the op match ends `_ => {}` | C | yes (r.so, c7.so) | A `BlockTransfer` (rep movs/stos) records no `StructuredMemoryAccessFact`. Every per-object consumer (private_objects, caller_stack_slots, dead_frame_stores, certificates/stack.rs) reads "no access". **This is the root of S2 and S3.** | Record both sides of a `BlockTransfer` as accesses, with `provenance_complete=false` and an unknown span. Also record `CallOther`/`writes_unstated` against escaped objects. Use an exhaustive match, not `_`. |
| S2 | `semantic/private_objects.rs:147` `collect_memory_round_trips` | C | yes (h.so, q, r.so) | A load...store of the same value is certified `MemoryRoundTrip` when no structured write to the **same ObjectId** lies between them. Calls, CallOther, BlockTransfer and may-alias stores are never consulted. In h.so, `mov g5,%rbx; call f5; mov %rbx,g5` renders only `f5();`, and the restore is lost. | Certify only when memory SSA shows that the store's incoming version is the version the load read. Otherwise refuse with a recorded reason. Add negative pdd tests for h, q, r and r2. |
| S3 | `function/caller_stack_slots.rs:82` | C | yes (c9.so, c7c.so) | `written` comes from structured accesses only. A slot written by a call through an escaped address, or by rep stos, is certified `Formal`/`HeldFromEntry`: `return g;` where the real result is 42 or 0. | A slot counts as written when there is a structured write, a call whose `frame_reach` reaches it, an escape plus any call or unstated write, or a BlockTransfer. In that case certify nothing, or certify a doubted supply. |
| S4 | `interproc/mod.rs:2456` summary op match `_ => {}`; `has_volatile_or_unknown_effect` (2472); `dependence.rs` | P | yes (bt.so; `PreparedCalleeSummary::derive`) | A callee whose only access is rep stosb through arg0 gets `reach={}` and no effects. Its summary says it touches no memory, and the signature spells `r2sleigh_word_u64 arg0` (the D801 class). With an extra `movb $0,(%rdi)`, the reach is `Bytes(1)`. | Add a BlockTransfer arm: classify dst/src, record Write/Read effects, and use a transfer length of `Arg(k)`/`Const`, or unbounded bits otherwise. Until then BlockTransfer goes to the volatile refusal. Teach `dependence.rs` the same. Audit the `_ => {}` at 1886 and 2691 too. |
| S5 | `security_cookie.rs:216` `inert()` | C | yes (gs.rs probe) | A deny-list leaves out Atomic, BlockTransfer, LoadLinked, LoadGuarded, Fence and CpuId. A cookie check whose returning arm does `lock xadd` is proven /GS, and the call to it is elided. | `inert = !has_observable_effects(true) && !writes_unstated() && !is_call()`. `derived_only_from` excludes every `is_memory_read()`. |
| S6 | `address.rs:782` `derive_additive_expression`, consumed by `r2types prepare.rs:81`, `signature_infer.rs:100` and `evidence.rs:690` | P | yes (pick, lookup) | In `formal + const`, the formal is always taken as the base, even when the constant is a placed global. `int pick(long i){return g_bytes[i];}` renders `pick(uint8_t* arg0)`, and no g_bytes object is formed. | r2ssa: when the constant part is an address the machine context places, the base is ambiguous. Return `Derived::Not` or an `AmbiguousBase` that keeps both candidates. r2types takes pointer proof only from a stated base. |
| S7 | `semantic/boundaries.rs:97/427` format-count paths | C | yes (pf64.so) | The count path checks only `any_floating`. It ignores `gapped`, `long_double` and `count>64`, all of which `machine_context.rs:2146` refuses. `printf("%2$d",x,y)` renders `__printf_chk(2,"%2$d\n",(uint32_t)arg0,arg3)`, which drops the double and fabricates `arg3`. | Use one shared predicate, `ConsumedArguments::classable()`, for both consumers. Refuse with `UnclassedOperand`. |
| S8 | `recover_interface.rs:2932` (rule 3, AAPCS32-VFP), with the r2abi AAPCS32 row `results: None` | P | yes (p1.o) | An entry read of s0 that reaches only the write of an unlisted result register is classed `Unread`. `afi` then gives `args: 0` exactly. | r2abi: state the VFP s0/d0 results (cited). r2ssa: a read reaching an unstated result is `Unknown(floor)`, not `Unread`. |

### r2image and r2abi: what the container or ABI states

| # | Site | Sev | Repro | What happens | Fix |
|---|---|---|---|---|---|
| I1 | `loader/elf.rs:270` `binds_locally` | P | yes (host libc.so.6) | PT_INTERP is taken to mean the executable. libc's own `malloc@got` becomes `WriteKind::Absolute`, so `pd` states `jmp [..] sym.__libc_malloc after relocation` for an interposable symbol. In this run it reaches pd and `stated_word`, not pdd. | The image is the executable only on ET_EXEC, DF_1_PIE, or PT_INTERP with no DT_SONAME. Anything else is `Preemptible`. Add a test on a libc-shaped image. |
| I2 | `platform.rs:54` + r2engine `program/mod.rs:994` `kernel()` | P | yes (/tmp/vbsd/g1) | Non-Linux NT_GNU_ABI_TAG and NetBSD/OpenBSD ident notes are dropped, so `kernel()` turns EI_OSABI=0 into Linux. OpenBSD `mov $60,%eax; syscall; hlt` becomes a proven `noreturn` from the Linux exit citation. Refuted part of the filing: callers of `syscall; ret` are not cut. | Add `PlatformEvidence::OsNote(..)`. `kernel()` names Linux only on positive evidence (Linux tag, glibc/musl/bionic interpreter, GNU OSABI). Otherwise it returns Unknown, or Linux under a visible premise that is never `Cited::Kernel`. |
| I3 | `loader/macho.rs:474` `chains`/`segment_chains`, early returns | P | yes (main-inherit.bad) | When the chained fixups cannot be read, nothing is recorded. 46 rebases vanish, and `stated_word` would hand out chain-encoded words (`0x0010000000003a0c`) as `Held`. Seen at the loader and in `axt`, not in C. | Mark every file-backed byte of each writable or SG_READ_ONLY data segment as written-unknown, as the unknown-pointer-format path already does. |
| I4 | `language.rs:324` `unwrap_or(SourceLanguage::C)`; r2abi `SourceLanguage #[default] C` | m | yes (/tmp/vbsd/t) | A program with no language evidence prints `lang c` and is granted the C closed-world premise in `only_called`. | Add `SourceLanguage::Unknown` (the default), and have `only_called` refuse on it. Spell it `c` only at the r2s diff boundary. |
| I5 | r2abi `convention.rs:121` `(arm,64,_) => Aapcs64` | C | code | Windows ARM64 gets AAPCS64. Variadic floats would be read from d0, not x1, and the va_list save area is wrong. | Add a cited Windows ARM64 row (variadic FP in GPRs, no save area, x18 reserved), or return None so the engine refuses. No `_` arm for the kernel. |
| I6 | r2abi `convention.rs:130` `go(None) => Abi0`; `language.rs:155` | p | code | A devel toolchain or a pclntab-only detection is stated as ABI0. It is refused, so no wrong C comes out, but the reason given is wrong. | Make `go()` three-valued: no version gives `Go*Unstated`. r2image states the pclntab magic as a version floor and accepts the `devel goX.Y` prefix. |
| I7 | `debug.rs:536` `DW_AT_lower_bound unwrap_or(0)` | m | code | A Fortran or Ada `a(10)` is counted as 11 elements, so the sizes stated as debug-info facts are wrong. | Use the language's default lower bound (DWARF 5 Table 7.17). For an unlisted language, refuse the count. |
| I8 | `loader/elf.rs:417` `tabled` filter_map; `dynamic_entries().unwrap_or_default()`; `pe.rs:242` | m | code | When a stated relocation table cannot be read, it is dropped. RELRO still answers `SealedByInterpreter`, so file bytes are folded as permanent. Needs malformed input with section headers stripped. | Record a loader-write refusal on `Container`. While a stated table went unread, permanence answers Writable/Sealed, not SealedByInterpreter. |
| I9 | `versions.rs:25` `of(elf).unwrap_or_default()` | m | code | Malformed version sections read as "unversioned", so imports bind to the lone DT_NEEDED C library. | Add a `Versions::Unreadable` state, and have r2engine imports refuse binding on it. |

### r2engine

| # | Site | Sev | Repro | What happens | Fix |
|---|---|---|---|---|---|
| E1 | `declared/mod.rs:103` `model_of ... unwrap_or(CDataModel::unix(..))` | P | yes (arm64 PE vs x86-64 PE) | No r2abi row for (AArch64, 64, Ucrt) falls back to LP64. `UnhandledExceptionFilter` returns `r2sleigh_word_u64` on arm64 and `u32` on x86-64, but Windows ARM64 is LLP64. | Remove the fallback. The graph and Placement take `Option<CDataModel>`: a `Long`/`Pointer` scalar answers None and gets `refusal_evidence("declared-types", ..)`. Add cited rows for musl LP64/ILP32 and Windows ARM64 LLP64. |
| E2 | `native.rs:1489` `declared_return`, `noreturn: false => Comes`; r2abi `library.rs:374/659` | P | yes (rt2 `relay`) | Mangled-only rows and uncited rows cannot state noreturn, yet a call to them is `Return::Comes` with no D797 marker. `std::rethrow_exception` runs on into the landing pad. | Make r2abi `LibraryRow.noreturn` a `Stated(bool) | Unstated`. Unstated maps to `Return::Unknown(Unstated)`, so the marker is written. |

### r2dec and r2il

| # | Site | Sev | Repro | What happens | Fix |
|---|---|---|---|---|---|
| D1 | `codegen.rs:783` `ProofClauses::default()` for import stubs; r2engine `lib.rs:1191` | P | yes (`pddj @ sym.imp.getenv`, bomb) | The verdict states 0 parameters and void with nothing marked, beside `extern char* getenv(const char*)`. | Remove `Default` from `ProofClauses`/`ResultState`. Make `clauses` an `Option` set only by `with_clauses`. A stub has no verdict, or one built from its prototype. |
| D2 | `r2il/access.rs:21` `register_accesses` | P | yes (`ao` on `0f05`) | `syscall` gives `reads: rflags / writes: rcx r11` as a complete list, although r2il's own `reads_unstated()` says otherwise. | When any op reads or writes unstated registers, return `Unexpressed::UnstatedOperands`, or keep the lists with an `incomplete` mark that `ao` spells. Add a tests/db golden. |
| D3 | `render/proof.rs:654` `ResultState::of` via `render/mod.rs:200`; r2types `formals.rs:179/199` | P | code (latent: Refused seen only on refused routes, ARM and i386) | `ReturnTypeFact::Refused` is filtered as "not unproven", so the result becomes `Proven`, `ResultHeader::Word` and a plain `uintN_t`. | Add `ResultState::Refused(ReturnTypeRefusal)`, built from the whole fact. `result_header` gives the carrier typedef plus a residual, and `result_class` returns None. |

### r2types

| # | Site | Sev | Repro | What happens | Fix |
|---|---|---|---|---|---|
| T1 | `records.rs:257` member `unwrap_or(Int{width*8, Unsigned})` | P | code (judged.json rows 72/82/92/127) | An untyped member is spelled as a confident `uintN_t`. Odd widths become `Int{24}`. lua's `L->ci` comes out as `uint64_t f_20`. | Spell it with `unstated_word(width*8)`. For a width with no C integer, refuse (keep the byte span). Move the dwarf_truth buckets to `marked`. |

## 2. Structural cause

The 23 sites follow five patterns. Each pattern is allowed by a type or an API that can produce a confident value with no evidence attached.

1. **Absence of a record is read as a proven negative.** Indexes have no completeness flag. `memory_accesses` (S1-S3), the summary reach map (S4), the relocation and write ranges (I3, I8), `Versions` (I9) and `register_accesses` (D2) answer "no entry" whether the producer looked and found nothing or never looked. `argument_touch_reach()` returning `Some({})` means "read the whole body" and also stands for "touches nothing". It is the #508 shape again, now in four more layers.
2. **Wildcard and deny-list matches over op variants.** `_ => {}` in structured.rs and interproc, and the hand-written deny-list in `security_cookie::inert`, silently class a variant they do not list (BlockTransfer, Atomic, LoadLinked, CallOther) as "no effect". The canonical predicates exist in `op.rs` and `opcode.rs`, but consumers write their own. The same drift between two consumers of one fact is S7: boundaries.rs and machine_context.rs read the same r2abi `ConsumedArguments` with different refusal rules.
3. **`Default` and `unwrap_or` on fact types.** There are 38 `#[default]` attributes in the tree, with fact enums among them: `SourceLanguage::C` (I4), `ResultState::Void` and `ProofClauses` (D1). Other `unwrap_or(value)` calls supply a fact value: `lower_bound 0` (I7), `CDataModel::unix` (E1), `Int Unsigned` (T1), `unwrap_or_default()` on tables and versions (I8, I9). None of these record a `Basis` or a `Premise`, so the default is indistinguishable from a stated value.
4. **Two values where the evidence has three.** `noreturn: bool` (E2), `Option<version> -> Abi0` (I6), `binds_locally -> bool` (I1), an `Option<Kernel>` that collapses to Linux (I2), `is_unproven()` that throws away `Refused` (D3), and `Unread` vs `Used` with no "result side open" (S8). Each one maps "unstated" onto one of the two decided values.
5. **Ambiguity settled by position.** `derive_additive_expression` (S6) takes the seeded operand as the base. The ambiguity is real, but the type has no way to say "either".

What the codebase already has: `r2source::confidence` defines `Grade` (including `Assumed`), `Basis` and `Premise`, and `Premise` already names `ClosedWorld`, `HeaderLinkage` and `FrameIsolation`. The vocabulary exists. **The trouble is that leaf facts are bare values, so attaching a basis is optional, and nothing makes the caller choose between "stated", "assumed under a premise" and "unknown".** Each crate's boundary type (`Kernel`, `SourceLanguage`, `ConventionId`, `LibraryRow`, `CDataModel`, `ResultState`, reach maps) is a plain enum or struct that any `unwrap_or` can produce.

## 3. Structural fix

There is one contract, which three enforcement layers check. It is designed as the general form of the ADR's `Proof`, so the types round builds it once.

### 3a. The contract (r2source)

```text
r2source::Known<T, R>   (no Default, no From<T>, no unwrap_or)
  = Held    (Fact<T>)                            // basis and premises live in Fact's Confidence, one owner
  | Unknown (R)                                   // R: the producer's refusal reason type
  stated(value, basis) / assumed(value, basis, premise)
  value(&self) -> Option<&T>                      // no premise, basis above Convention
  granted(&self, &Premises) -> Option<&T>         // premises named and all granted
  grade(&self) -> Grade                           // Assumed at best under a premise; Unknown for Unknown

r2source::Account<K>    an index with its own completeness
  = Complete | Open(OpenCause)
  absent(k) -> Absence::Proven | Absence::Unknown(OpenCause)
```

- `Known` is the ADR's `Proof` generalized: `TypeFact { ty, proof }` becomes `Known<SolvedType, TypeRefusal>`, with `Proven{basis, witness}` as a `Held` fact whose value carries the witness. **Nothing is built twice.** D817 and D821 adopt `Known` rather than define a private `Proof`, and `PointerRefusal` folds into `TypeRefusal` as the ADR already plans.
- `Premise` gains `LinuxKernel` (I2), `LP64DataModel` (E1) and `SourceLanguageC` (I4). An assumed default is then something a consumer can refuse: the same mechanism as `HeaderLinkage` (D701), with no new policy owner. Granting a premise stays r2engine's job (route and refusal policy).
- `Account` goes on the indexes that pattern 1 abuses:
  - `StructuredDataflowFacts.memory_accesses`: `Open(OpaqueAccess{inst})` per object that a BlockTransfer, a CallOther or an escaped call may reach;
  - the summary `argument_touch_reach`: `Open` per argument;
  - the `Container` loader writes: `Open(UnreadTable{range})`;
  - r2il `register_accesses`: `Open(UnstatedOperands)`.

  A certificate builder that asks `absent()` and gets `Unknown` must refuse. With `Account`, S2 and S3 become a type error instead of a missed check.

Owners do not move. r2image and r2abi produce `Known` for what they state, r2ssa produces `Account` and certificates, r2engine grants premises, and r2dec spells `grade()`. The contracts that change are `r2abi::{SourceLanguage, LibraryRow.noreturn, ConventionId::go, CDataModel::of}`, `r2image::{PlatformEvidence, Container writes, Versions}`, `r2ssa::{StructuredDataflowFacts, LocalSummaryFacts, ParameterAddressExpression}`, `r2dec::{ProofClauses, ResultState}` and r2il `RegisterAccesses`. `SsaArtifact`, `PreparedFunctionFacts`, `FunctionTypeFacts` and `SourceOwnedFunctionFacts` are extended, not wrapped.

### 3b. One exhaustive effect classification (r2ssa `op.rs`)

Add `MemoryEffect::of(&SSAOp) -> { None | Read(addr,width) | Write(addr,width) | Block{dst,src,count,kind} | Opaque{reads_unstated,writes_unstated} | Call(..) }`. It is an exhaustive match with no `_`, and it sits beside `has_observable_effects`. The consumers are structured.rs, the interproc summary, `dependence.rs`, `frame_reach.rs`, `security_cookie` and r2il `access.rs` (through its R2IL twin). A new op variant then fails to compile at one site instead of falling through silently at six. The cost is `O(1)` per op, with no new pass.

### 3c. Enforcement

- **Dylint `WILDCARD_OVER_OP`**, in `tools/dylints/r2sleigh_lints`: deny a `_` or catch-all arm in a `match` whose scrutinee is `SSAOp`/`R2ILOp` outside `op.rs`/`opcode.rs`. It replaces deny-list predicates such as `inert()`.
- **Dylint `FACT_DEFAULT`**: deny `#[derive(Default)]`/`#[default]` and `unwrap_or(_)`/`unwrap_or_default()` on types that carry `#[r2sleigh::fact]` (a marker attribute put on `Known`'s payloads and the boundary enums above). Until the Dylint lands, an ast-grep rule `fact-default.yml` in `tools/ast-grep/rules` with an exact baseline does the same job. The baseline only ratchets down, like D769's unused-pub check.
- **Dylint `SECOND_CLASSIFIER`**: a predicate that reads `ConsumedArguments.{gapped,long_double,count}` outside its r2abi owner method is flagged (S7).
- **Evidence-monotonicity property test**, in `crates/r2engine/tests/engine/`: for an in-memory program, delete one piece of evidence and compare. The deletions are an op's record, a relocation table, a note, a DWARF attribute, or a library row's citation. **For every reported fact, its `grade()` must not rise and a `Stated` value must not change into a different `Stated` value.** I3 (truncated chains turning words into `Held`), I8, I9, S4 (drop the plain store and the reach empties) and E2 all fail this property. The test is cheap: one fixture per crate boundary and a fixed deletion list (deterministic, no hash order).
- **Mutation target**: `cargo-mutants` on `MemoryEffect::of`, `Account::absent` and `Known::granted`. A surviving mutant there is a missing negative test.

### 3d. Fit with the type-inference ADR

- D814 (I1 marking) absorbs T1: an untyped record member is the same unproven word.
- D815 (`PointerEvidence`) already models `AddressSum{site, other}` without picking a base. S6's round-20 refusal is the stop-gap, and D815 is its real owner and deletes it.
- D817 and D821 define `TypeFact` as `Known<SolvedType, TypeRefusal>`, using the 3a contract, so there is one confidence type.
- D818's closed-world admission reads I4's `SourceLanguage::Unknown` as a premise it may refuse.
- D819 (DWARF bound by location) carries I7's language-dependent lower bound.
- D3's `ResultState::Refused` is the result-side twin of `TypeRefusal`, and D821's cutover reads it.

## 4. Proposed ROADMAP rows

The highest D in ROADMAP.md is D811. D812 is named in round 21a, and D813-D822 are proposed by the type-inference ADR, so the new rows start at D823.

### Round 20 now: wrong C or wrong proven facts (the honesty block, no rewrite)

| row | owner | what | exit check |
|---|---|---|---|
| D823 | r2ssa `op.rs` (`MemoryEffect::of`), consumed by `semantic/structured.rs`, `interproc/{mod,dependence}.rs`, `security_cookie.rs`; Dylint `WILDCARD_OVER_OP` | One exhaustive effect classification. BlockTransfer and CallOther get structured accesses (open span) and summary effects (`Arg(k)`/unbounded reach). `inert()` derives from it (S1, S4, S5) | Dylint green with no baseline on r2ssa. Engine tests: the bt.s `clr2` arg0 reach is unbounded and its signature is not `r2sleigh_word_u64`; the gs.rs atomic-arm `check` is not proven /GS and its call is kept; r.so and c7 rest on D824. Red on the parent. |
| D824 | r2ssa `semantic/private_objects.rs`, `function/caller_stack_slots.rs` | Round trips and caller-slot supplies are certified only against memory SSA and frame reach: no clobbering call, CallOther, BlockTransfer or may-alias store (S2, S3). This lands `Account` on `memory_accesses` (the 3a subset that r2ssa needs now) | pdd negative tests: h.so keeps the g5 restore; q keeps it; r.so keeps the g4 restore after rep stosb; c9 does not render the entry `g`; c7 does not render `return g`. Equivalence on x86-64 and aarch64. Census moves judged. |
| D825 | r2ssa `address.rs`; r2types `prepare.rs`, `signature_infer.rs`, `evidence.rs` | `formal + placed constant` has an ambiguous base. Only a stated base is pointer proof (S6). D815 supersedes this | Engine test: `pick(long i)`/`lookup` keep arg0 integer or unproven, never `uint8_t*`; `idx(i, int *p)` still gives `int* p`. |
| D826 | r2abi `ConsumedArguments::classable()`; r2ssa `semantic/boundaries.rs`, `machine_context.rs` | One predicate for a format tail's classability. Gapped, long double or more than 64 operands refuse (S7) | pf64.so `b` refuses its count (no `arg3`). Tests for `%2$d` and the 65th-operand case. |
| D827 | r2abi AAPCS32-VFP row (results s0/d0, cited); r2ssa `recover_interface.rs` | A read that reaches an unstated result is a floor, not `Unread` (S8) | p1.o `afi` gives args ≥ 1 or a floor. Leaf test on arm32 hard-float. |
| D828 | r2image `loader/elf.rs` | Executable only on ET_EXEC, DF_1_PIE, or PT_INTERP without DT_SONAME; otherwise `Preemptible` (I1) | Unit test on a libc-shaped image (ET_DYN + PT_INTERP + DT_SONAME + GLOB_DAT to itself) gives Preemptible. On host libc, `pd 2 @ malloc@plt` states no target. diff_r2 judged. |
| D829 | r2image `platform.rs` (`PlatformEvidence::OsNote`); r2engine `kernel()`; r2source `Premise::LinuxKernel` | Linux only on positive evidence, otherwise Unknown or a visible premise. A syscall citation from an assumed kernel is not `Cited::Kernel` (I2) | g1 (OpenBSD note) `quit` is not a proven noreturn. A Linux-tagged twin still is. |
| D830 | r2image `loader/macho.rs` | When stated chained fixups cannot be read, the segments they cover are written-unknown (I3) | main-inherit.bad: `stated_word` is None over `__DATA_CONST.__const`. The intact file is unchanged (golden). |
| D831 | r2abi `LibraryRow.noreturn: Stated(bool) \| Unstated`; r2engine `native::declared_return` | Mangled and uncited rows give `Return::Unknown(Unstated)` and carry the D797 marker (E2) | Engine test in native.rs: a call to a mangled-only import carries the marker. rt2 `relay` does not walk into the landing pad as normal flow. |
| D832 | r2abi `CDataModel::of` (Windows ARM64 LLP64, musl rows, cited), Windows ARM64 `ConventionRow` or None; r2engine `declared::model_of` | No `unix()` fallback: a missing model refuses `Long`/`Pointer` placement. `(arm,64,Windows)` is not AAPCS64 (E1, I5) | arm64 PE `UnhandledExceptionFilter` result is 32-bit or refused. An in-memory arm64 PE with a UCRT `long` import does not place 8 bytes. `callconv` on pe-arm64 is not `arm64` (AAPCS64). |
| D833 | r2dec `render/proof.rs`, `codegen.rs`, `render/mod.rs`; r2engine `lib.rs` `proof_clauses`; r2types `formals.rs` | No `Default` on `ProofClauses`/`ResultState`. An import stub has no verdict. `ResultState::Refused` comes from `ReturnTypeFact::Refused`, and `result_header` gives the carrier, not `Word` (D1, D3) | tests/db golden: `pddj @ sym.imp.getenv` has no verdict, or one matching `char*(const char*)`. Unit test: a refused tail-call result spells `r2sleigh_result_uN` with verdict `refused`. |
| D834 | r2il `access.rs`; r2engine `records.rs` `Unexpressed` | Ops with unstated operands make the access list incomplete, and it is spelled that way (D2) | tests/db golden: `ao` on `0f05` is marked incomplete (or unexpressed). |
| D835 | ast-grep `fact-default.yml` (exact baseline); the evidence-monotonicity property test (r2engine tests); mutants on `MemoryEffect::of` | The class gate for round 20: no new `Default` or `unwrap_or` on a fact type, and evidence deletion never raises a grade | Rule-test pass. The baseline lists today's sites, and each one is owned by a row here or below. The property test is red on the parent for I3, S4 and E2, and green after D823-D834. |

Order: D823 then D824, because D824 needs D823's accesses. D825-D834 are independent of each other. D835 lands last, so its baseline holds only the sites folded below.

### Folded into the types round (round 21 / 21a)

| row | owner | what | exit check |
|---|---|---|---|
| D836 | r2source `Known<T,R>`, `Account<K>`, new `Premise`s; Dylint `FACT_DEFAULT` replaces D835's ast-grep rule | The general evidence contract. The ADR's `Proof`/`TypeFact` is defined on it (lands with D817; D821's cutover finishes it) | Dylint clean with no baseline. `TypeFact = Known<SolvedType, TypeRefusal>`. No private `Proof` type. Kani: `grade()` monotone under `Stated→Assumed→Unknown`. |
| D837 | r2abi `SourceLanguage::Unknown`; r2image `language.rs`; r2engine closed-world (D818) | No language becomes Unknown, and closed world refuses it (I4) | `/tmp/vbsd/t` `i` gives an unknown language (`c` only at the diff boundary) and `only_called` refuses. |
| D838 | r2abi `ConventionId::go` (three-valued); r2image `language.rs` (pclntab floor, the `devel` prefix) | A Go ABI only from a stated version or floor (I6) | Unit tests: `devel go1.23-abc` gives ABIInternal; pclntab 0xfffffff1 alone gives ABIInternal; no evidence gives `Unstated`. |
| D839 | r2image `debug.rs` (with D819) | Subrange lower bound from the unit's language, refused when unlisted (I7) | Synthetic DWARF test: a Fortran unit's `a(10)` counts 10; an unlisted language is refused. |
| D840 | r2image `loader/elf.rs`, `pe.rs`, `versions.rs`; r2abi `Container::permanence`; r2engine imports | Unreadable tables and versions are `Account::Open`: permanence is not `SealedByInterpreter`, and binding refuses (I8, I9) | Malformed-fixture tests: a dropped DT_RELA with stripped sections leaves RELRO not sealed; a corrupt `.gnu.version_r` binds nothing. |
| (D814) | r2types `records.rs` | Untyped record member spelled `unstated_word`, odd widths refused (T1): add this to D814's exit check | dwarf_truth rows 72/82/92/127 move from `silently_wrong` to `marked`. |
| (D815) | r2ssa | `AddressSum` replaces D825's stop-gap. Delete the stop-gap there | D825's tests stay green with the stop-gap code removed. |

Not reproduced, and worth a reproduction before D832/D833 merge: I5 (needs a variadic call with a known prototype on Windows ARM64) and D3 on a rendered architecture. Their rows carry unit tests that build the shape directly.
