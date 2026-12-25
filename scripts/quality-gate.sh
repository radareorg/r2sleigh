#!/usr/bin/env bash
set -Eeuo pipefail

usage() {
    cat <<'EOF'
Usage: scripts/quality-gate.sh [--dry-run] [--only PHASE[,PHASE...]] [--shard K/N]

Runs the rewrite quality gate from the r2sleigh repository root: every phase
below in order, or only those named. A phase checks its own tools first and a
missing one fails the gate with an install hint (exit 127).

Phases (and the CI job that runs each, doc/rewrite_quality_gates.md):
  deps       cargo machete; cargo udeps on the Dylint toolchain    (deps)
  lint       cargo fmt --check; cargo clippy --all-targets         (quality)
  rewrite    cargo test -p r2rewrite, its rule proofs among them    (quality's unit tests)
  dylint     r2sleigh_lints over --lib --bins, held to
             tools/dylints/r2sleigh_lints/warning-baseline.txt     (dylint)
  kani       every Kani harness in the repo                        (kani, second tier)
  mutants    targeted cargo mutants for crates/r2ssa/src/var.rs    (local only)
  diff-mutants  cargo mutants on the lines changed since a base, or
             its slice K/N with --shard                            (mutants-diff, pull requests)
  leftovers  anti-hack ast-grep rules, dead doc identifiers, unused
             pub, the workspace lint table's seeded cases (D769)   (leftovers)
  contracts  the harness and gate contracts, pure Python           (capture-gate)
  frame      frame agreement (scripts/frame_agree.py, D633)        (local only)
  equiv      the equivalence harness's tests, then the gate        (equivalence jobs)

Environment:
  R2SLEIGH_MUTANTS_JOBS     Jobs for cargo mutants, default: 2
  R2SLEIGH_MUTANTS_TIMEOUT  Global cargo mutants timeout seconds, default: 300
  R2SLEIGH_MUTANTS_BASE     diff-mutants' base commit, default: origin/master
  R2SLEIGH_MUTANTS_SHARD    diff-mutants' slice K/N (K from 0), as --shard; default: all of it
  R2SLEIGH_MUTANTS_TEST_TOOL  diff-mutants' test runner, cargo or nextest, default: cargo
EOF
}

all_phases="deps lint rewrite dylint kani mutants diff-mutants leftovers contracts frame equiv"
dry_run=0
only=""
while [ "$#" -gt 0 ]; do
    case "$1" in
        --dry-run)
            dry_run=1
            ;;
        --only)
            only="${2:-}"
            only="${only//,/ }"
            [ -n "${only// /}" ] || { echo "error: --only needs a phase list" >&2; exit 2; }
            shift
            ;;
        --shard)
            R2SLEIGH_MUTANTS_SHARD="${2:-}"
            [ -n "$R2SLEIGH_MUTANTS_SHARD" ] || { echo "error: --shard needs K/N" >&2; exit 2; }
            shift
            ;;
        -h|--help)
            usage
            exit 0
            ;;
        *)
            echo "error: unknown argument: $1" >&2
            usage >&2
            exit 2
            ;;
    esac
    shift
done

for name in $only; do
    case " $all_phases " in
        *" $name "*) ;;
        *)
            echo "error: unknown phase: $name (phases: $all_phases)" >&2
            exit 2
            ;;
    esac
done

# Whether phase $1 runs: every phase, or those --only names.
selected() {
    [ -z "$only" ] && return 0
    case " $only " in
        *" $1 "*) return 0 ;;
    esac
    return 1
}

script_dir="$(CDPATH= cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
repo_root="$(CDPATH= cd -- "$script_dir/.." && pwd -P)"
cd "$repo_root"

phase_index=0

phase() {
    phase_index=$((phase_index + 1))
    printf '\n==> [%d] %s\n' "$phase_index" "$1"
}

quote_command() {
    local arg
    printf '+'
    for arg in "$@"; do
        printf ' %q' "$arg"
    done
    printf '\n'
}

run() {
    quote_command "$@"
    if [ "$dry_run" -eq 0 ]; then
        "$@"
    fi
}

missing_count=0

missing_tool() {
    missing_count=$((missing_count + 1))
    printf 'missing: %s\n' "$1" >&2
    printf 'install: %s\n' "$2" >&2
}

require_file() {
    if [ ! -f "$1" ]; then
        echo "error: required file not found: $1" >&2
        exit 1
    fi
}

require_pattern() {
    local pattern="$1"
    local file="$2"
    require_file "$file"
    if ! grep -Fq "$pattern" "$file"; then
        echo "error: expected pattern not found in $file: $pattern" >&2
        exit 1
    fi
}

require_command() {
    local name="$1"
    local install="$2"
    if ! command -v "$name" >/dev/null 2>&1; then
        missing_tool "$name" "$install"
    fi
}

require_rustup_toolchain() {
    local toolchain="$1"
    local install="$2"
    if ! rustup run "$toolchain" rustc --version >/dev/null 2>&1; then
        missing_tool "rustup toolchain $toolchain" "$install"
    fi
}

require_rustup_component() {
    local toolchain="$1"
    local component="$2"
    local install_component="${3:-$component}"
    if ! rustup component list --toolchain "$toolchain" --installed 2>/dev/null \
        | grep -Eq "^${component}(-|$)"; then
        missing_tool "$component component for $toolchain" \
            "rustup component add $install_component --toolchain $toolchain"
    fi
}

# The one nightly: Dylint's pin, which udeps also runs on, so CI installs no second nightly.
dylint_toolchain_file=tools/dylints/r2sleigh_lints/rust-toolchain
require_file "$dylint_toolchain_file"
nightly="$(
    sed -n 's/^[[:space:]]*channel[[:space:]]*=[[:space:]]*"\([^"]*\)".*/\1/p' \
        "$dylint_toolchain_file"
)"
if [ -z "$nightly" ]; then
    echo "error: could not read the Dylint toolchain channel" >&2
    exit 1
fi

phase "Tool availability checks"
require_file Cargo.toml
if selected deps || selected lint || selected rewrite || selected dylint || selected kani || selected mutants \
    || selected diff-mutants || selected leftovers || selected frame || selected equiv; then
    require_command cargo "install Rust from https://rustup.rs/"
    require_command rustup "install Rust from https://rustup.rs/"
fi
if selected dylint || selected diff-mutants || selected leftovers || selected contracts || selected frame \
    || selected equiv; then
    require_command python3 "install Python 3"
fi
if selected deps; then
    require_command cargo-machete "cargo install cargo-machete"
    require_command cargo-udeps "cargo install cargo-udeps --locked"
fi
if selected lint; then
    require_command cargo-fmt "rustup component add rustfmt"
    require_command cargo-clippy "rustup component add clippy"
fi
if selected dylint; then
    require_file tools/dylints/r2sleigh_lints/Cargo.toml
    require_file tools/dylints/r2sleigh_lints/warning-baseline.txt
    require_command cargo-dylint "cargo install cargo-dylint dylint-link"
    require_command dylint-link "cargo install cargo-dylint dylint-link"
fi
if selected deps || selected dylint; then
    require_rustup_toolchain "$nightly" \
        "rustup toolchain install $nightly --component rustc-dev --component llvm-tools-preview"
fi
if selected dylint; then
    require_rustup_component "$nightly" rustc-dev
    require_rustup_component "$nightly" llvm-tools llvm-tools-preview
fi
if selected kani; then
    require_pattern "contains_interval_matches_half_open_math" crates/r2il/src/memory.rs
    require_pattern "integer_meet_shape_is_sound" crates/r2types/src/lattice.rs
    require_command cargo-kani "cargo install --locked kani-verifier && cargo kani setup"
fi
if selected mutants; then
    require_pattern "next_version_is_checked_and_monotonic" crates/r2ssa/src/var.rs
    require_command cargo-mutants "cargo install --locked cargo-mutants"
fi
if selected diff-mutants; then
    require_command git "install git"
    require_command cargo-mutants "cargo install --locked cargo-mutants"
fi
if selected leftovers; then
    require_command git "install git"
    require_command cargo-clippy "rustup component add clippy"
    require_command ast-grep "unzip ast-grep 0.51.3 from https://github.com/ast-grep/ast-grep/releases onto PATH"
fi

if [ "$missing_count" -ne 0 ]; then
    echo "error: missing quality-gate tools; install them before rerunning" >&2
    exit 127
fi

if selected deps; then
    phase "Dependency checks"
    # Machete reads each manifest's sources, build.rs included; `--with-metadata` does not
    # read a build script's build-dependencies, so it flags cxx-build, heck and sleigh-compiler.
    run cargo machete --skip-target-dir
    run cargo +"$nightly" udeps --workspace --all-targets --all-features
fi

if selected lint; then
    phase "Formatting and Clippy"
    run cargo fmt --all -- --check
    run cargo clippy --workspace --all-targets --all-features -- -D warnings
fi

if selected rewrite; then
    phase "r2rewrite's tests"
    run cargo test -p r2rewrite
fi

if selected dylint; then
    phase "Dylint, held to its warning baseline"
    # The lints' own ui fixtures and source invariants (D699), under the toolchain they pin.
    run env -C tools/dylints/r2sleigh_lints cargo test
    # Exactly CI's invocation: the baseline counts the lib and bin targets' warnings.
    dylint=(cargo dylint --path tools/dylints/r2sleigh_lints --workspace -- --all-features --lib --bins)
    quote_command "${dylint[@]}"
    printf '  | python3 scripts/dylint_ratchet.py\n'
    if [ "$dry_run" -eq 0 ]; then
        "${dylint[@]}" 2>&1 | python3 scripts/dylint_ratchet.py
    fi
fi

if selected kani; then
    phase "Kani harnesses"
    # Every crate whose sources hold a harness, found here so a new one cannot go unrun.
    for manifest in $(grep -rl "kani::proof" crates/*/src | cut -d/ -f2 | sort -u); do
        run cargo kani --manifest-path "crates/$manifest/Cargo.toml" --output-format terse
    done
fi

if selected mutants; then
    phase "Targeted cargo mutants for r2ssa var"
    mutants_jobs="${R2SLEIGH_MUTANTS_JOBS:-2}"
    mutants_timeout="${R2SLEIGH_MUTANTS_TIMEOUT:-300}"
    # cargo mutants creates its output directory but not that directory's parent. What it must
    # not mutate is marked `#[mutants::skip]` in the source, its reason beside it.
    mutants_out="${CARGO_TARGET_DIR:-target}/quality-gate"
    run mkdir -p "$mutants_out"
    # Each job builds in its own copy of the tree; a shared CARGO_TARGET_DIR serialises the jobs
    # on one build lock and counts the wait against --timeout.
    run env -u CARGO_TARGET_DIR cargo mutants --no-config \
        --manifest-path crates/r2ssa/Cargo.toml \
        --file crates/r2ssa/src/var.rs \
        --baseline run \
        --jobs "$mutants_jobs" \
        --timeout "$mutants_timeout" \
        --no-times \
        --output "$mutants_out/mutants-r2ssa-var"
fi

if selected diff-mutants; then
    phase "cargo mutants on the changed lines"
    # D769: each mutant on a line changed since the base runs its package's tests; a missed one fails.
    # The K/N slices partition the listing, so N trees running 0/N..N-1/N run every mutant once.
    mutants_args=(--base "${R2SLEIGH_MUTANTS_BASE:-origin/master}" --jobs "${R2SLEIGH_MUTANTS_JOBS:-1}"
        --test-tool "${R2SLEIGH_MUTANTS_TEST_TOOL:-cargo}")
    if [ -n "${R2SLEIGH_MUTANTS_SHARD:-}" ]; then
        mutants_args+=(--shard "$R2SLEIGH_MUTANTS_SHARD")
    fi
    run python3 scripts/mutants_diff.py "${mutants_args[@]}"
fi

if selected leftovers; then
    phase "Leftovers: anti-hack rules, doc identifiers, the lint table (D769)"
    for test in anti_hack doc_identifiers unused_pub workspace_lints mutants_diff; do
        run python3 "scripts/test_$test.py"
    done
    run python3 scripts/anti_hack.py
    run python3 scripts/doc_identifiers.py
    run python3 scripts/unused_pub.py
fi

if selected contracts; then
    phase "Harness and gate contracts"
    # Each gate's own tests, on fixtures and committed files; they run no shell binary.
    for test in certify_render check_shards ci_plan stack_tip census scaling audit_abi_rows compile_check \
        diff_r2 run_refuter c_types differential_truth spec_evidence upstream_drift mutants_d75 \
        scratch_void roadmap_gaps s35_clauses arm64_canary void_soundness memory_sites \
        dylint_ratchet tuple_params; do
        run python3 "scripts/test_$test.py"
    done
    run python3 scripts/audit_abi_rows.py --cc gcc
    run python3 scripts/mutants_d213.py --check
    run python3 scripts/mutants_s31a.py --check
    run python3 scripts/mutants_d730.py --check
    run python3 -m unittest tests/test_no_plugin.py
    run python3 -m unittest discover -s tests/decbench -p 'test_*.py'
    run python3 -m unittest discover -s tests/dwarf_truth -p 'test_*.py'
fi

if selected frame; then
    phase "Frame agreement"
    # D633: `afv` and `pdd` read one frame model. The bounds are the committed census's counts;
    # the 3 `pdd-only` are frame arrays declared for a parameter home read at narrower widths.
    run cargo build -p r2s --features sleigh
    run python3 scripts/frame_agree.py --committed --r2s "${CARGO_TARGET_DIR:-target}/debug/r2s" \
        --bound afv-only=0 --bound pdd-only=3 --bound name=0 --bound type=0 \
        --bound afv-twice=0 --bound pdd-twice=0 --bound reads=0 --bound rows=579
fi

if selected equiv; then
    phase "Equivalence gate"
    # Its own tests, then every function of tests/corpus and tests/gold run beside its original.
    # Last: until a baseline is blessed it exits 3, and under `set -e` no phase would follow it.
    run python3 -m unittest discover -s tests/equiv -p 'test_*.py'
    run cargo build -p r2s --features sleigh
    run python3 tests/equiv/run_equiv.py --r2s "${CARGO_TARGET_DIR:-target}/debug/r2s" \
        --baseline tests/equiv/baseline.json
fi

if [ "$dry_run" -eq 1 ]; then
    printf '\nquality gate dry run complete\n'
else
    printf '\nquality gate passed\n'
fi
