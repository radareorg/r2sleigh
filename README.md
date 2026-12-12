r2sleigh
========

A binary analysis engine and certifying decompiler in Rust, with `r2s` as its
shell. Semantics come from Ghidra's Sleigh specifications rather than
hand-written per-architecture models, and the decompiler refuses rather than
guesses when it cannot prove what it would print. `r2s` speaks radare2's
command language with no radare2 in the process, and radare2 can host it as a
core plugin (`pd:s`); radare2 is also the differential target the engine is
graded against.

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

The core plugin runs the same engine inside radare2 as `pd:s` and `r2s`. It
needs radare2 master at or after radare2#27362 (d6af0a7ff9, whose `cmd.pdc`
no release holds yet), its headers through `pkg-config`, and a C compiler. The
build refuses `R2_ABIVERSION` below 176, but a 176 build from before #27362
passes that check.

```bash
make                        # target/release/core_r2sleigh.so (.dylib on macOS)
make user-install           # into `r2 -H R2_USER_PLUGINS`; radare2 loads it
radare2 -e cmd.pdc=pd:s /bin/ls
make user-uninstall
```

`R2=/path/to/r2` (with `PKG_CONFIG_PATH`) builds against another radare2, and
`R2_USER_PLUGINS=/path` installs elsewhere. A plugin not installed loads from a
script run before startup settings apply:

```bash
printf 'L %s\n' "$PWD/target/release/core_r2sleigh.so" > load.r2
radare2 -I load.r2 -e cmd.pdc=pd:s -e r2s.mode=offsets /bin/ls
```

`pd:s` (`r2s pdc`, `r2s pdd`) decompiles the function holding the seek, and
`pd:s?` lists its suffixes: `j` for radare2's `{code, annotations, errors}`
document (iaito's), `jb` the same document with origins confined to one block,
`o` offsets, `a` assembly, `c` the C translation unit, `*` `CCu` commands,
`l [n]` successive functions. `r2s pdil` prints the function's low IL. With
`cmd.pdc=pd:s`, `pdc` and its suffixes are the same commands.

| Setting | Default | What |
|---------|---------|------|
| `r2s.mode` | `plain` | what an unsuffixed `pd:s` or `pdc` shows: `plain`, `offsets`, `assembly` or `helpers` |
| `r2s.linear.count` | 3 | the functions `pd:sl` shows, 1 to 32 |
| `r2s.threads` | every core up to 16, or `R2S_THREADS` | the workers callee bodies are read on, 1 to 4096 |

A startup `-e r2s.mode=...` needs radare2 at or after ee55ec5d75, which reads
a plugin's keys once plugins load; an older radare2 reports the key unknown.

The engine, not radare2, decides which function holds the seek. radare2's `af`
start is a hint: it breaks a tie, and is walked where no function the engine
lists holds the seek (a raw `malloc://` map, say); a start the engine disagrees
with is reported in `errors[]`. A refusal prints its reason on stderr, or in
JSON `{"code":"","annotations":[],"errors":["<reason>"]}`; ^C stops a running
request.

The plugin reads the selected descriptor's file once, r2image parses it, and
each request reads again through radare2's maps whatever radare2 wrote since
(`wx`, `-w`, `io.cache`), so a patch is seen and every answer no write touched
is kept. Of radare2's analysis only its function start, a hint, is read.
`asm.arch` and `asm.bits` name the machine (x86, x86-64, ARM, AArch64, RISC-V
64), which a container must agree with. Refused with their reason:
`bin.cache=true` over a container (open with `-e bin.cache=false`),
`cfg.debug`, `io.mask`, word-addressed I/O, `io.va=false` over a container,
relocatable objects, PE files, and more than 1 GiB to copy. Design:
[doc/adr-radare2-host.md](doc/adr-radare2-host.md).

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

Rust 1.100 (edition 2024, pinned in `rust-toolchain.toml`). radare2 only for
the core plugin (master) and the differential harnesses. Z3 optional. License:
LGPL-3.0-only.
