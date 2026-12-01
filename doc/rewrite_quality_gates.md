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
| `contracts` | every gate's own Python tests (`scripts/test_*.py`, `tests/decbench`, `tests/test_no_plugin.py`), the ABI-row audit, the committed mutant outcomes | `capture-gate` job, every push |
| `frame` | builds `r2s`, then `scripts/frame_agree.py --committed` at D633's bounds | local only |
| `equiv` | `tests/equiv`'s unit tests, builds `r2s`, then `tests/equiv/run_equiv.py` against `tests/equiv/baseline.json` | `equivalence-harness` and the sharded `equivalence` jobs |

CI runs no phase twice: the `quality` job runs `lint` and then every crate's
tests, `rewrite` among them, and the equivalence jobs shard what `equiv` runs
serially. `lint`'s `--all-targets` costs CI about 10 s: cold Clippy on four
jobs took 89.5 s without it and 99.7 s with it.
`mutants` stays local: CI's `contracts` re-reads the committed mutant outcomes
(`mutants_d213.py --check`, `mutants_s31a.py --check`) instead of rerunning
them. `frame` stays local until a job carries the committed census's binaries.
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
