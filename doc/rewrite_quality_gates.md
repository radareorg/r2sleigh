Quality gate
============

`scripts/quality-gate.sh` is the local gate for rewrite and
architecture-sensitive work, and CI runs its phases (ROADMAP D698): the local
bar is CI's, spelled once. It changes no tracked source, and a missing tool
fails the gate with an install hint rather than skipping a check. It
complements the validation bar in [AGENTS.md](../AGENTS.md); it does not
replace it.

```bash
scripts/quality-gate.sh                      # every phase
scripts/quality-gate.sh --only deps,dylint   # the phases named
scripts/quality-gate.sh --dry-run            # print the commands only
```

Phases
------

| Phase | Runs | In CI |
|-------|------|-------|
| `deps` | `cargo machete --skip-target-dir`; `cargo +<lints' nightly> udeps --workspace --all-targets --all-features` | `deps` job, every push |
| `lint` | `cargo fmt --all -- --check`; `cargo clippy --workspace --all-targets --all-features -- -D warnings` | `quality` job, every push (`--only lint`) |
| `rewrite` | `cargo test -p r2rewrite`, its rule proofs among them | `quality` job's unit tests, which run every crate's |
| `dylint` | `cargo dylint --path tools/dylints/r2sleigh_lints --workspace -- --all-features --lib --bins`, its warning count held to `warning-baseline.txt` by `scripts/dylint_ratchet.py` | `dylint` job, every push |
| `kani` | every crate whose `src` holds a `kani::proof` harness; r2dec's proves D540's shift fold (`render/terms.rs`) | `kani` job, second tier (about 21 minutes, 18 of them r2ssa's strided division proof) |
| `mutants` | `cargo mutants` on `crates/r2ssa/src/var.rs`, each mutant built in its own tree (`CARGO_TARGET_DIR` unset), what it must not mutate (the Kani harnesses, the disjoint flag bits' `|`) marked `#[cfg_attr(test, mutants::skip)]` in the source with its reason; output in `$CARGO_TARGET_DIR/quality-gate/mutants-r2ssa-var` (default `target/`); 82 mutants, 69 caught and 13 unviable, in about 14 minutes | local only |
| `diff-mutants` | `scripts/mutants_diff.py`: `cargo mutants --in-diff` over the lines of `crates/*/src` changed since `R2SLEIGH_MUTANTS_BASE` (default `origin/master`), each mutant tested by its own package's suite for at most 900 s; a missed mutant fails (exit 2), and every mutant runs whatever the count: `--shard K/N` (or `R2SLEIGH_MUTANTS_SHARD`) runs one slice | `mutants-plan` lists the mutants and makes `ceil(count / 30)` shards, `mutants-diff` runs them, and `mutants` is the one fixed-name check over both (skipped passes; failed or cancelled fails); an item's pull request in the equivalence or full tier (`ci_plan.py`) |
| `leftovers` | the anti-hack ast-grep rules (`scripts/anti_hack.py`), the dead doc identifiers (`scripts/doc_identifiers.py`, none allowed), the unused `pub` items (`scripts/unused_pub.py`), the other two held to their baselines, and the tests of both, of `mutants_diff.py` and of the workspace lint table (`scripts/test_workspace_lints.py`) | `leftovers` job, every push |
| `contracts` | every gate's own Python tests (`scripts/test_*.py`, `tests/decbench`, `tests/test_no_plugin.py`), the ABI-row audit, the committed mutant outcomes | `capture-gate` job, every push |
| `frame` | builds `r2s`, then `scripts/frame_agree.py --committed` at D633's bounds | local only |
| `equiv` | `tests/equiv`'s unit tests, builds `r2s`, then `tests/equiv/run_equiv.py` against `tests/equiv/baseline.json` | `equivalence-harness` and the sharded `equivalence` jobs |

CI runs no phase twice: the `quality` job runs `lint` and then every crate's
tests, `rewrite` among them, and the equivalence jobs shard what `equiv` runs
serially. `lint`'s `--all-targets` costs CI about 10 s: cold Clippy on four
jobs took 89.5 s without it and 99.7 s with it.
`mutants` stays local: CI's `contracts` re-reads the committed mutant outcomes
(`mutants_d213.py --check`, `mutants_s31a.py --check`, `mutants_d730.py --check`)
instead of rerunning them. `frame` stays local until a job carries the committed census's binaries.
Equivalence runs last because it exits 3 until a baseline is blessed
([testing.md](testing.md)). `R2SLEIGH_MUTANTS_JOBS` (default 2) and
`R2SLEIGH_MUTANTS_TIMEOUT` (default 300 s) tune local resource use only.

Tools
-----

```bash
cargo install cargo-machete
cargo install cargo-udeps --locked
cargo install cargo-dylint dylint-link
cargo install --locked kani-verifier && cargo kani setup
cargo install --locked cargo-mutants
# ast-grep 0.51.3 (the leftovers phase): unzip app-x86_64-unknown-linux-gnu.zip from its GitHub release onto PATH
rustup component add rustfmt clippy
rustup toolchain install nightly-2026-10-01 --component rustc-dev --component llvm-tools-preview
```

One nightly serves Dylint and udeps: the channel pinned in
`tools/dylints/r2sleigh_lints/rust-toolchain`.

Reading failures
----------------

- **machete / udeps**: check whether the dependency is really unused; remove
  it, or allow it in the manifest's `[package.metadata.cargo-machete]` or
  `[package.metadata.cargo-udeps.ignore]` with a comment saying why no Rust
  path names it. `--with-metadata` is not used: it does not read a build
  script's build-dependencies, and flags `cxx-build`, `heck` and
  `sleigh-compiler` in `vendor/`.
- **Dylint**: the warning count is held exactly to
  `tools/dylints/r2sleigh_lints/warning-baseline.txt`: a rise fails, and so
  does a fall until the baseline is lowered with it. A crate that has cleared a
  rule denies it at its root. A new warning usually means semantic storage or
  address facts are classified by string prefix instead of a typed contract.
- **Kani**: fix the invariant or tighten the proof; never delete a harness.
- **Mutants**: a survivor means the tests do not pin the behaviour.
- **Leftovers**: see "Leftovers at the PR (D769)" below.

## Round 5 lints (D289, D411, D416)

- `SCAN_IN_LOOP` (warn, `function_scale.rs`): a whole pass over a
  function-scale set inside a loop body or an iterator closure. That is an
  iteration, `clone` or `len()`-sized allocation of a dense table, a graph
  table or a collection of a function's entities or registry rows, or a call
  to a same-crate function that makes one over a function-owned table. A
  receiver that depends on the loop's own binding passes
  (`for b in blocks { for i in &b.insts }` is `O(I)`). One pass per item over
  a function-sized set is `O(|X| x |Y|)`; five of the engine's quadratics had
  this shape (1cd65fdcc, c67924d1a, adee2bc73, 6e3250060, 8e9b6edc1). The lint
  is blind to cross-crate callees, rebuilds per call and fixpoint height. A
  bounded scan states its bound in `allow(scan_in_loop, reason = ...)`, and the
  scaling bench (D404, D417) proves it. `STANDING_SCANS` lists the scans
  standing when D416 landed, by item, scan and count, unaudited. Each goes when
  its item is rewritten or its bound is stated beside it. A new scan, or one
  more of a listed one, fires; a count that falls fails until it is lowered.
- `UNPROVEN_NEGATIVE` (deny): a `bool` field of a public struct whose name
  ends in `stated`, `assumed`, `cited`, `proven` or `kept`. Such a field
  states that something does not happen (a call reads no more, a register is
  kept), and any code that builds the struct sets it with no evidence. Five
  built fixes had that cause (f6943caa5, D382, D393, D395, D379). The fact is a
  type whose owner mints it from its evidence: `ReadBound`, `Cancelled`,
  `StackWrites`, `Citation`.
- `BUILD_FACTS_READS_A_CALLEE_FACT` (deny): `r2ssa::semantic::BuildFacts` is
  what a static phase reads of a build. A read of the function or its context
  outside the allowed shape and source call-site accessors, or a method handing
  either out, lets a callee's statement reach a phase a kept build does not run
  again (doc/adr-callee-builds.md, D289).
- `NAME_DECIDES_FACT` (deny, D460): a call of `r2abi::SymbolName::text` in
  r2engine, r2ssa, r2types or r2dec (D492) outside an item that allows the lint with a reason from
  `NAME_READ_REASONS`: printed, handed to an output contract, or a table lookup
  by C identifier. A symbol name is a hint (AGENTS.md, Non-Negotiable 6), and
  `SymbolName` has no `PartialEq<str>`, `Deref`, `AsRef<str>` or `Borrow<str>`,
  so a comparison with a literal does not compile. The lint's test reads every
  allow's reason and holds their count (`NAME_READS_ALLOWED`), which only falls.

## Round 19c lints (D774)

- `ENTRY_PREDICATE_OUTSIDE_GRAPH` (deny, `entry_predicate.rs`): outside
  r2ssa's `graph.rs`, a call of `SsaGraph::formal_projection_storage`, or an
  `SSAVar::version` compared with 0 in a function (its closures included)
  that calls `SsaGraph::def_inst`. Whether the caller supplied a value, and in
  which lane, is `SsaGraph::entry_storage` (D693): a formal lane's projection
  its lane, else an undefined version 0 its storage, as wide as the value.
  D774 found fifteen copies, most differing from it at the projection, the
  definition check or the width, and moved each onto it, ruled (ROADMAP,
  "Rulings in force"). A consumer narrows the answer (a register space, a
  width, an overlap through `entry_values_over`) without restating it; the
  one question that must leave the projection out asks
  `entry_storage_unprojected`. Out of scope: the unsealed `SSAFunction`'s
  `version == 0 && storage_of(..)` family (`stack_protector`, `stack_bound`,
  `security_cookie`, the frame walk). Before the seal no projection exists and
  integrity's `DefinitionAtVersionZero` makes version 0 the entry name, so no
  `def_inst` is asked there; its owner by `VarId` is
  `SSAFunction::entry_storage_of_var`. A question that is not the entry
  predicate (r2dec's "is this output a projection") allows the lint with its
  reason.

## Round 20 lints (D836)

- `FACT_DEFAULT` (deny, `fact_default.rs`): a `Default` impl or derive for
  a type that holds r2source's `Known`, `Held`, `Account`, `Absence` or
  `ProvenAbsent` (itself, a generic argument, or a field of the crate's own types),
  or a defaulting `Option` or
  `Result` combinator (`unwrap_or`, `unwrap_or_else`, `unwrap_or_default`,
  `map_or`, `map_or_else`, `or`, `or_else`, `is_none_or`, `is_some_and`,
  `is_ok_and`), in method or path-call
  form, that yields one of
  them or reads a value out of `Known::value` or `Known::granted`, directly or
  through immutable `let` bindings, outside tests. A missing fact is `Known::Unknown` with its reason, or a
  `Known::Held` fact under a premise r2engine grants; an index that did not read everything is `Account::Open`,
  so its missing entry is no proven absence
  ([audit](survey-2026-12-20-confident-defaults.md), "Structural cause"). The
  lint covers the contract itself: a boundary fact is in scope once its owner
  states it as a `Known`, which is each later row's conversion (D823 to D840).
  No baseline.

## Lints (D699)

- A predicate reads what rustc resolved: a value's type, a variant, a method's
  owning type, a field's base. None reads source text (`span_to_snippet`, a
  file). A workspace or std item a lint names is one row of `ITEMS` in
  `tools/dylints/r2sleigh_lints/src/named.rs`: a def path with its crate
  (`r2ssa::semantic::facts::PredicateFacts::switches`). Each crate resolves the
  table once, `O(paths)` lookups, and a predicate compares `DefId`s, so a
  same-named type in another crate or a fixture is a different item. A std type
  without a stable path is named by its diagnostic item (`DIAGNOSTIC_ITEMS`).
- rustc owns liveness. In every crate that loads a path's crate, a path that
  resolves to nothing is the deny lint `lint_names_nothing`; the run compiles
  every library, so each path is proven where it is declared, and a predicate
  pair (a type and its field or method) is proven as one path.
  `every_lint_name_predicate_names_live_code`
  (`tools/dylints/r2sleigh_lints/tests/source_invariants.rs`) checks what rustc
  cannot: that each path's root is a crate the run compiles, and that each bare
  name (a method a lint matches on a resolved receiver, a binding name) is one
  some crate's production code declares, as an item, field, binding or variant.
  `NOT_NAMES` and `STD_METHODS` hold the exceptions, each needed by a lint. A
  name pattern (`"should_"`) shapes names to come and is not checked.
- The ui fixtures mirror the items they exercise at their real paths: an
  `auxiliary/` crate named for the owner (`r2types`, `r2ssa`, `r2il`, `r2abi`,
  `r2source`), or a fixture declaring `#![crate_name]` for its own crate. A
  partial mirror allows `lint_names_nothing`; `ui/lint_names_nothing.rs` is the
  owner crate missing its item.
- A retired seam stays deleted through `assert_retired` in the same file,
  crate-wide and with its reason. A crate's surface (a struct's fields, a
  signature, a `#[cfg(test)]` item) is checked there too; the lints check
  expressions. A lint never keys on a function's name to find code: when the
  function goes, the lint guards nothing.
- D699 deleted 67 lints. 78 of their 84 `"fn X"` predicates named deleted
  functions. Of the six live ones, three are `#[cfg(test)]`, which a
  `--lib --bins` run never compiles; `semantic_route_plan` (history) is r2engine's, which
  r2dec cannot call (it does not depend on r2engine); and what was asked of
  `decompile_route_decision` (history) and `render_engine_decompile_request` is now held
  by `r2engine_decompile_request_reads_function_facts_only`
  and by `FunctionFacts`' private fields. D778 deleted the route contract
  itself; `the_plugin_era_route_contract_stays_deleted` holds it deleted. `type_spelling_reparsed` became
  `the_type_spelling_parser_stays_a_test_fixture`.
- `R2DEC_SOURCE_SHAPED_DECOMPILE_ORACLE` keyed on a raw `decompile(&func)`
  call that no longer exists. Its rule (AGENTS.md, "Tests must not train the
  engine") is held by
  `rendered_c_comes_from_sealed_facts_and_no_test_blesses_a_summary_local`:
  `r2dec::render` takes a `RenderInput`, built only from
  `SourceOwnedFunctionFacts`, so text a test reads back passed the native
  proofs; and no test in any crate asserts that output contains a `summary_`
  local. Whether a positive `if (`/`while (` oracle is justified by native
  facts is a review judgment no check makes.
- Ruling on the retired lists: an entry stays only where no structural check
  (a lint over resolved items, or a field or signature invariant) covers its
  seam, since a tombstone only catches its own spelling. D699 first moved 78 of
  the deleted lints' names onto the lists; 60 stay. 18 went: r2dec's route plan
  helpers (r2dec does not depend on r2engine, and `R2DEC_ROUTE_POLICY_OWNERSHIP` (history)
  catches a route built or written by type) and r2dec's callee identity and
  policy helpers (the call-target lints catch the builders and the
  `ram:`/`const:` parse they wrapped).
- Seven were restated over resolved items. `DISPLAY_NAMES_OUTSIDE_RENDERING`:
  a call or field read whose value is a `DisplayNames`. The r2dec rules:
  stripping `ram:`/`const:` off a string; calling `CalleeIdentity::from_direct_target`,
  `is_import_policy_authorized`, `InterprocSummaryView::helper_view_for_name`
  or `CalleeResolutionFacts::from_direct_call_targets`; selecting a route
  (below); reading `loops`/`switches` of
  `PreparedFunctionCertificates` or `predicates`/`switches` of `PredicateFacts`;
  defaulting a missing expression to `CExpr::IntLit(1)`.
- r2dec selects a route when it builds one (a `DecompileRouteFacts` (history) literal, a
  `DecompileRouteKind` (history) used as a value, a call yielding an owned route that no
  operand value carried, as a deserializer or a local helper does) or writes one
  (an assignment, a `&mut` borrow, so `mem::replace` and `swap`). Reading a
  route, cloning one read and comparing with `==` or `match` are not selecting;
  a kind handed to any other function is. The type cannot carry this rule:
  r2types sits below r2engine, and any constructor r2engine can call, r2dec can.
  D778 deleted both types, since every function took the one route, and the
  lint with them: a lint that names a path nothing resolves fails the build
  (`LINT_NAMES_NOTHING`), and with no route type r2dec has nothing to select.
  `the_plugin_era_route_contract_stays_deleted` refuses the types' return.
- D777 typed the engine boundary: a request answers `r2engine::Refusal` and a response states
  `r2engine::Unrendered`, each variant naming its owner; r2s spells them.
  `no_engine_result_carries_a_string_error` fails any production `Result<_, String>` in r2engine
  and any `{cycle:?}` flattened into text.

## Leftovers at the PR (D769)

What the round-19 audit found by reading, a check now finds at the pull request.

- **Unreasoned allows and unreachable `pub`**: the workspace lint table (`Cargo.toml`) warns
  `clippy::allow_attributes_without_reason` and `unreachable_pub`, which CI's Clippy denies.
  D769 gave the 21 standing allows their reasons and narrowed the 327 unreachable `pub` items
  (437 warnings, a shared test module counted per binary) to `pub(crate)`. Clippy never sees a
  `cfg_attr(dylint_lib = ..., allow(...))`, so the ast-grep rule
  `cfg-attr-allow-without-reason` holds those three and any new one. `scripts/test_workspace_lints.py`
  runs Clippy with the root's table on a seeded crate and checks every member inherits it.
- **Unused `pub`** (`scripts/unused_pub.py`): a library's `pub` item that no source outside
  its crate names, where the package's own integration tests, benches, examples and binaries
  count as users (ruling 2026-12-10), as do other crates' tests and the Dylints' `ITEMS`; its
  own unit tests, in line or in an out-of-line `tests.rs`, do not. It
  reads words, so it never flags a used item and can miss an unused one whose name another
  crate spells. 822 stood when it was written (463 functions, methods and modules, 359 types
  and constants), 817 on D774 (3 deleted, 2 narrowed beside the 10 the items added), and 1,029 once an
  out-of-line `tests.rs` stopped counting as a user (212 standing items only their unit tests
  name, none added in round 19c); they are listed in
  `scripts/unused_pub_baseline.txt`, which only shrinks. A type a used `pub`
  signature names must stay `pub` (`private_interfaces`) though nothing outside names it;
  such a line stays listed until the signature changes.
- **Anti-hack rules** (`tools/ast-grep/rules`, `sgconfig.yml`): a production `cfg!(test)` or
  `cfg(not(test))`; an environment variable read below `r2s`; a corpus or fixture name in a
  string; a name compared with a literal (r2engine, r2ssa, r2types, r2dec); a `summary_` string
  in r2dec or r2engine; rendered text rewritten by `replace`. Each rule's seeded cases are in
  `tools/ast-grep/rule-tests` (`ast-grep test`). Findings are held exactly to
  `tools/ast-grep/baseline.txt` by rule and file: 13 when D769 landed (7 environment reads,
  2 test-only items in `r2ssa` `function/edit.rs`, 2 `main` comparisons in r2dec, 2 comment
  escapes). A judged site carries `// ast-grep-ignore: <rule> -- <reason>`; one without a rule
  and a reason fails.
- **Dead doc identifiers**: a backticked Rust-path-shaped span in `doc/adr-*.md` or ROADMAP.md
  names a word of a tracked non-Markdown file (a trailing `N` standing for a width), or is
  followed by ` (history)`, ` (planned)` or ` (external)` (ruling 2026-12-10); any other fails,
  with no baseline. Of the 735 standing when the check landed, 8 were renamed to the live name,
  8 are width families, 389 git history holds and 41 the docs record as deleted or not built
  are `(history)`, 41 that an open row or an ADR plans are `(planned)`, and 248 are other
  programs' names (libc, Qt, radare2, Ghidra, the corpus binaries and their rendered names)
  marked `(external)`. The items rebased under it added 30 more: 18 `(history)`, 8
  `(external)`, 3 `(planned)` and 1 renamed.
- **Mutants on the changed lines**: `scripts/mutants_diff.py`. No baseline run (the `quality`
  job grades the unmutated tree); a mutant's tests stop at 900 s, and a timeout counts as
  caught, so the limit stays above a package's whole suite. The D773 diff (126 lines of
  r2engine, 2 of r2s) makes 32 mutants. On a 64-core host with `cargo test` and one shared
  target, 27 of them took 1,730 s: 20 caught (51 to 124 s each, rebuild included), 6
  unviable, and 1 missed (`References::is_empty` replaced with `true`, which no r2engine test
  reads), which this gate would have failed; a `+=` made `*=` in `Indexing::finish` hangs until
  the timeout (`--shard 6/8` through the script: 4 mutants, 3 caught and that one timed out,
  21 minutes with the copy's rebuild). The gate's quantity is missed mutants, which must be 0;
  the count costs shards and is never refused (see "Sharding the changed-line mutants"). It grades an
  item's pull request in the equivalence or full tier; `ci_plan.py` exempts a round's branch
  on master, its items' sum. Equivalent mutants are marked
  `#[cfg_attr(test, mutants::skip)]` (the `mutants` crate) with the reason beside them.

### Sharding the changed-line mutants

The gate proves test adequacy on the changed lines: for every mutant on them some test tells it
from the original, so a missed mutant fails and nothing else does. A count refusal (the old
budget of 80, exit 5) was a proxy for wall time; the cost is now paid in shards.

- **Plan**: `mutants_diff.py --plan` lists the mutants (`cargo mutants --in-diff --list --json`,
  no build) and prints `count=` and `shards=` (a JSON list of `K/N`) for `$GITHUB_OUTPUT`;
  `mutants-diff` reads its matrix with `fromJSON` and is skipped at count 0. `N = ceil(count / PER_SHARD)`.
- **Partition**: each job runs `--shard K/N --sharding slice`, shard `K` taking listed mutants
  `[K*s, (K+1)*s)` with `s = ceil(count / N) <= PER_SHARD`. The slices partition whatever listing
  the job computes, so coverage does not rest on the plan's count, only the per-shard bound
  does. Checked against cargo-mutants 27.1.0 on the `origin/round-20...origin/r20-l13` diff
  (11,258 diff lines, 454 mutants): the 16 planned shards' listings (15 of 29 and one of 19) and a 3-shard and 7-shard slicing each
  concatenate to the unsharded listing, pairwise disjoint; `test_mutants_diff.py` checks the
  same partition and bound for every count up to the cap.
- **`PER_SHARD = 30`**: GitHub runs (ubuntu-24.04, `cargo nextest`, `--jobs 1`, one shared
  target) measured 16 mutants in 35 min, 17 in 33, 20 in 35, 14 in 28, 16 in 20 and 7 in 14,
  under 1 min of setup before the first: at most 2.19 min a mutant. The 120-minute job keeps
  5 min for a cold setup and 15 for one mutant that reaches the 900 s timeout, leaving 100;
  at 1.5 times the worst rate, 3.28 min a mutant, that is 30.5, so 30. A shard that still
  overruns fails its job visibly; the bound costs time, never soundness.
- **Cap**: one matrix holds 256 jobs, so past `256 * 30 = 7,680` mutants `--plan` exits 6 with
  the count and the shards it would need; it never samples or skips. Such a change is split.
- **Timeouts**: a timeout counts as caught. That is sound while `--timeout` exceeds a rebuild
  plus the whole unmutated suite of the slowest package, at a margin of 2 for runner variance:
  a mutant still running then is told apart from the original by not finishing. The rates above
  do not show it, since a caught mutant's tests stop at the first failure. CI's `quality` job
  (nextest, all features; jobs 157698859502 and 157435905115, 2026-12-22, agreeing within 2%)
  gives per package the span from its first test's start to its last's end: `r2s` 353 s
  (1,369 test-seconds on the runner's 4 threads), `r2engine` 131 s, `r2ssa` 81 s (one test of
  80.5 s), `r2dec` 33 s. Taking that job's whole 83 s test build as the rebuild (compiling `r2s`
  and its tests took 38 s of it), 83 + 353 = 436 s, so 900 s is a margin of 2.07. When `r2s`'s
  CI suite passes 367 s the margin falls under 2 and `TIMEOUT` rises, with the 15 min above.
  Locally (a shared 64-core host) `r2ssa`'s suite took 121 s, 1.5 times CI's: local numbers
  overstate CI's and do not set the timeout.

Local, across free slots (each a checkout of the same head, its own target):

```bash
base=$(git merge-base origin/round-20 HEAD)
python3 scripts/mutants_diff.py --base "$base" --plan       # count=, shards=["0/N",...]
# in slot K of N, for every K:
R2SLEIGH_MUTANTS_BASE=$base bash scripts/quality-gate.sh --only diff-mutants --shard K/N
```

Usage (one slot a shard): `S=$(tools/slot.sh acquire NAME); cd $S; git checkout HEAD_SHA;
R2SLEIGH_MUTANTS_BASE=BASE bash scripts/quality-gate.sh --only diff-mutants --shard K/N; tools/slot.sh release`;
every K from 0 to N-1 exits 0, or a shard's missed mutant is pinned with a test.

