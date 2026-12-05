r2sleigh
========

A binary analysis engine and certifying decompiler in Rust, with `r2s` as its
shell. Semantics come from Ghidra's Sleigh specifications rather than
hand-written per-architecture models, and the decompiler refuses rather than
guesses when it cannot prove what it would print. `r2s` speaks radare2's
command language with no radare2 in the process; radare2 is the differential
target the engine is graded against.

![r2s on a word counter: afl, pdf flow lines, the Sleigh IL of one instruction, axt, pdd with its proof line and marks, the pd? legend, and the visual split and graph views](doc/demo/r2s-demo.gif)

*`r2s` on [`doc/demo/wc.c`](doc/demo/wc.c), built with gcc 13.3 `-O1 -g` for x86-64 Linux. Regenerate with `scripts/record_demo.sh`.*

```
bytes --> Sleigh --> r2il (low) --> r2ssa (medium) --> r2dec (high) --> C
              |                          |                  |
          r2image                    r2types            r2rewrite
        ELF/Mach-O/DWARF          type inference       term rewriting
```

Quick start
-----------

```bash
cargo build --release -p r2s --features sleigh

target/release/r2s -q -c 'afl' /bin/ls                    # functions, and why each is believed
target/release/r2s -q -c 'iz' /bin/ls                     # strings
target/release/r2s -q -c 'axt 0x100003f10' /bin/ls        # references to an address
target/release/r2s -q -c 's main; pdd' /bin/ls            # decompile
target/release/r2s -q -c 's main; wx 9090; pdd' /bin/ls   # patch in memory, then decompile
target/release/r2s -q -c 's main; pd 16' /bin/ls          # disassemble
target/release/r2s /bin/ls                                # interactive; V for the visual mode
```

`pdil` prints r2il as lifted and `pddo` a function's source obligations, so a
defect is either in the lift or in the rendering. `R2DEC_TRACE_REFUSAL=1` names
the predicate and site behind a refusal.

Use from radare2
----------------

Build and install the core plugin using the installed radare2 headers and
libraries.

```bash
make user-install
radare2 -e 'cmd.pdc=pd:s' /bin/ls
```

The Makefile gets the install directory from `r2 -H R2_USER_PLUGINS`.
Override it with `R2_USER_PLUGINS=/path/to/plugins` when needed. Run
`make user-uninstall` to remove the plugin or `make` to build it locally.

Inside radare2, run `af` at a function entry to
select its body on subsequent interior seeks. `pd:s?` lists the plugin's
decompiler modes. `pd:s`, `pd:sj`, `pd:so`, and `r2s pdd` select the plugin
directly. With `cmd.pdc=pd:s`, the same modes are available through `pdc`.

Set `r2s.mode` to `plain`, `offsets`, `assembly`, or `helpers` to change the
display of an unsuffixed decompile command. Set `r2s.linear.count` to change
the default number of functions shown by `pdcl`. The plugin must be loaded
before radare2 applies its startup settings.

```bash
printf 'L %s\n' "$PWD/target/release/core_r2sleigh.dylib" > r2s-plugin.r2
radare2 -I r2s-plugin.r2 -e 'cmd.pdc=pd:s' -e 'r2s.mode=offsets' /bin/ls
```

In an existing session use `e r2s.mode=?` to list modes and
`e r2s.mode=assembly` to change the default. Explicit suffixes such as
`pdcj` and `pdco` keep their format.

The Unix r2pipe backend uses a separate worker and needs no shared plugin.
Generate a setup script for each radare2 session.

```bash
cargo build --release -p r2s --features radare2
target/release/r2s --r2-setup > r2s-setup.r2
radare2 -i r2s-setup.r2 /bin/ls
```

`$r2sdchelp` shows worker modes and `$r2sdcstop` stops the worker and removes
its session directory. The worker exits after five minutes idle. Both
backends re-read a bounded byte view per request and retain the engine's
queries while the target and bytes agree. The current bound is 64 MiB each
for descriptor and mapped bytes. The adapters support ordinary file-backed
images and a single raw map. For a container, the engine interprets loader
records using bytes read beneath radare2's relocation overlay. Cached
user writes remain visible. Use `bin.cache=false` when opening a binary so
radare2 stores relocation writes in its separate overlay. Debugger views
and relocatable objects require additional address and loader support.

Architectures
-------------

| Architecture | Feature | Status |
|--------------|---------|--------|
| x86-64, x86 | `x86` | decompiles |
| aarch64 | `arm` | decompiles |
| ARM 32-bit | `arm` | disassembles; `pdd` not yet admitted |
| RISC-V, MIPS | `riscv`, `mips` | lift |

Crates
------

| Crate | Purpose |
|-------|---------|
| `r2s` | The shell: radare2's command language over the engine |
| `r2s-tui` | The visual mode |
| `r2engine` | Query orchestration, discovery, routes, summaries |
| `r2image` | ELF and Mach-O parsing, DWARF through `gimli` |
| `r2abi` | Library prototypes, syscalls, cited ABI rows |
| `r2sleigh-lift` | Sleigh decoding to r2il; the machine profile from the `.cspec` |
| `r2il` | The low IL (`Varnode`, `R2ILOp`, `R2ILBlock`) and its semantics |
| `r2ssa` | The IR: SSA, indexes, liveness, values, memory, certificates |
| `r2source` | Contracts between the layers |
| `r2types` | Type inference, layouts, signatures |
| `r2rewrite` | Term rewriting with proved rules |
| `r2dec` | Structuring, binding and C rendering |
| `r2sleigh-cli` | The Sleigh toolchain and the instruction exporter |

Extending
---------

- **An opcode**: `R2ILOp` in `crates/r2il/src/opcode.rs`, its P-code
  translation in `crates/r2sleigh-lift/src/translate.rs`, text in `text.rs`,
  `SSAOp` in `crates/r2ssa/src/op.rs`, its C in
  `crates/r2dec/src/render/terms.rs`.
- **An architecture**: a trusted language in `crates/r2sleigh-lift`
  (`TrustedSleighProfile`, `embedded_machine`) whose compiler specification
  the `LanguageProfile` parses; nothing below the lifter matches its name
  ([doc/adr-machine-profile.md](doc/adr-machine-profile.md)).
- **A command**: one entry in `VERBS` in `crates/r2s/src/commands.rs`, spelled
  as radare2 spells it.

Documentation
-------------

| Document | What |
|----------|------|
| [ROADMAP.md](ROADMAP.md) | What is done, what is left, in order |
| [AGENTS.md](AGENTS.md) | Working rules: ownership, anti-hack standard, validation bar |
| [BUILDING.md](BUILDING.md) | Build, features, profiles, troubleshooting |
| [CONTRIBUTING.md](CONTRIBUTING.md) | Issues, commits, pull requests |
| [doc/engine-vision.md](doc/engine-vision.md) | What this is becoming, and why |
| [doc/testing.md](doc/testing.md) | Gates and where a test goes |
| `doc/r2il.md`, `doc/ssa.md`, `doc/decompiler.md`, `doc/types.md` | The tiers |
| `doc/adr-*.md` | One design decision each, linked from the roadmap |
| `doc/drafts/` | Designs not yet adopted |

Requirements
------------

Rust 1.100 (edition 2024, pinned in `rust-toolchain.toml`). radare2 is required
for the optional host adapters and differential harnesses. Z3 is optional.
License: LGPL-3.0-only.
