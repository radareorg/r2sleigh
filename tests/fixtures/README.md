Fixtures the repository ships as bytes

Built once and committed, so the same test means the same program on every
machine and the compiler on the machine running the test cannot move the
answer.

| Binary | Source | Exercises |
|---|---|---|
| `code_pointer_table_O0` | `tests/gold/code_pointer_table.c` | a jump table the engine has to derive for itself |
| `manual_limits_O0` | `tests/gold/manual_limits.c` | walk and preparation limits, unoptimized |
| `manual_limits_O2` | `tests/gold/manual_limits.c` | the same source through the optimizer |
| `hashes_gcc_x64_O2_stripped` | `tests/corpus/hashes.c` | discovery with no symbol table, which has to reach `main` through `__libc_start_main` |
| `rv_O0g` | `tests/gold/review.c` | the review fixture: x86-64 PIE, GCC 13.3.0 `-O0 -g`; `classify`'s jump table is read through a spilled index nothing bounds |
| `rv_O0g_stripped` | `rv_O0g` after `strip --strip-all` | the same program with no debug information: every declared fact has to come from the DWARF, and none may appear without it |
| `minidebug_gcc_x64_O2` | `src/two_units_a.c`, `src/two_units_b.c` | GCC 13.3.0 `-O2`, x86-64 PIE, then GDB 15.2's MiniDebugInfo recipe (below): stripped, its function symbols in an xz `.gnu_debugdata` (872 bytes, LZMA2, CRC64) whose `.symtab` states both `static helper`s (0x11c0, 4 bytes; 0x11e0, 62) and `main` (0x1060, 101) |
| `debug_files/` | `struct_pointers_O0g`, `held_types_gcc_aarch64_O2g` | each stripped with its `--only-keep-debug` file and a `.gnu_debuglink` (below): the x86-64 file beside its program, the aarch64 one in the build-ID tree `root/`; and `struct_pointers_O0g` with its debug sections compressed as zlib, `.zdebug` and zstd |
| `two_units_O0g` | `src/two_units_a.c`, `src/two_units_b.c` | GCC 13.3.0 `-O0 -g`: two units each defining a `static helper` of its own, so a declaration found by name would be the other unit's |
| `syscalls_static_O2` | `src/syscalls.c` | GCC 13.3.0 `-O2 -nostdlib -static`, stripped: system calls whose number is a constant, the same constant on two paths, folded in the body, and a parameter; and `0f 05` as an immediate |
| `struct_pointers_O0g` | `src/struct_pointers.c` | GCC 13.3.0 `-O0 -g`, x86-64 PIE: parameters declared through typedefs of structs, a struct holding a pointer to `struct lock_s`, which no unit lays out, and a function calling itself with them |
| `frame_pointer_locals_clang_O0g` | `src/frame_pointer_locals.c` | Clang 18.1.3 `-O0 -g`: locals stated against `DW_OP_reg6` in a function that spills no parameter, so only the prologue says where the frame pointer points |
| `rv_O2` | `tests/gold/review.c` | the same source, x86-64 PIE, GCC 13.3.0 `-O2`, no debug information; `sext` reads the entry value of `rax` it only partly overwrites, and `main` reads `avg`'s float result after a call nothing claims it from |
| `shapes_zig_riscv64_O0` | `tests/corpus/shapes.c` | RISC-V 64 (RV64GC, LP64D), `zig cc` 0.17.0 `-target riscv64-linux-gnu -O0 -g0 -fno-pie -no-pie -fno-sanitize=all`: the call-heavy corpus on the one architecture the census otherwise never sees |
| `declared_types_gcc_x64_O0`, `declared_types_gcc_x64_O2`, `declared_types_gcc_aarch64_O0`, `declared_types_gcc_aarch64_O2`, and each with `g` | `src/declared_types.c`, `src/declared_types_externs.c` | GCC 13.3.0 `-O0`/`-O2 -g` (`gcc`, `aarch64-linux-gnu-gcc`), and the same after `strip --strip-all`: each function's operation states a sign, a class or a pointee its source does not declare, so the stripped build prints none and the `g` build prints the declared one (doc/adr-declared-types.md) |
| `held_types_gcc_x64_O0g`, `held_types_gcc_x64_O2g`, `held_types_gcc_aarch64_O0g`, `held_types_gcc_aarch64_O2g` | `src/held_types.c` | GCC 13.3.0 `-g -O0`/`-O2` (`gcc`, `aarch64-linux-gnu-gcc`): `_Bool`, `volatile`, `long double` and a pointer to a code pointer, as parameters, members and results (doc/adr-declared-types.md, "A type held incompletely") |
| `declarators_clang_x64_O0g` | `src/declarators.c` | Clang 18.1.3 `-g -O0 -no-pie`: a pointer to a `const` array, whose `const` clang states on the array and gcc on the element, under a typedef name two scopes bind; and `_Atomic` parameters, members and a global (doc/adr-declared-types.md, "A type held incompletely") |
| `typedef_names_gcc_x64_O0g`, `typedef_names_gcc_x64_O2g`, `typedef_names_gcc_aarch64_O0g`, `typedef_names_gcc_aarch64_O2g` | `src/typedef_names.c` | GCC 13.3.0 `-g -O0`/`-O2` (`gcc -fcf-protection=none`, `aarch64-linux-gnu-gcc`): records named by a tag, by a typedef alone and not at all, so a rendering prints each by the name its declaration gives it (doc/adr-declared-types.md, "The name of a record") |
| `typedef_classes_gcc_x64_O0g` | `src/typedef_classes.cpp` | G++ 13.3.0 `-g -O0 -fcf-protection=none`: a class, three derived classes (one a template's, one sharing its tag with another namespace's class), a typedef of a class and an untagged record a typedef names |
| `typedef_dotted_gcc_x64_O0g`, `typedef_dotted_gcc_x64_O2g` | `src/typedef_dotted.c` | GCC 13.3.0 `-g -O0`/`-O2 -fcf-protection=none`: a static local GCC names `tab.0` and a clone it names `pick.isra.0`, each with a typedef of the name it prints by |
| `typedef_hidden_gcc_x64_O2g` | `src/typedef_hidden.c` | GCC 13.3.0 `-g -O2 -fcf-protection=none`: parameters that hide their record's typedef, where the name with `_` after it is a typedef, a function or an object |
| `typedef_order_clang_x64_O0g` | `src/typedef_order.c` | Clang 18.1.3 `-g -O0 -fcf-protection=none`: a pointer's typedef stands before the two that name its record, and a record takes a `<stdint.h>` name |
| `typedef_units_gcc_x64_O2g` | `src/typedef_units_a.c`, `src/typedef_units_b.c` | GCC 13.3.0 `-g -O2 -fcf-protection=none`: one unit's typedefs share their names with the other's function and object |
| `float_calls_zig_x86_64_O2g`, `float_calls_zig_aarch64_O2g` | `src/float_calls.c` | `zig cc` 0.17.0 `-O2 -g`: a declared `double` parameter, written as a constant before one call and passed through from the caller's own formal to another; on AArch64 the cspec's float slot is `q0`, wider than the `double` |
| `float_returns_zig_x86_64_O2g`, `float_returns_zig_aarch64_O2g` | `src/float_returns.c` | `zig cc` 0.17.0 `-O2 -g`: declared `double` results, one a vectorised sum whose result register is written by lane inserts and merged as its root, one a literal `0.0` |
| `float_moves_zig_x86_64_O2g`, `float_moves_zig_aarch64_O2g` | `src/float_moves.c` | `zig cc` 0.17.0 `-O2 -g`: two `double` arguments swapped by whole-register moves (`movaps`, `fmov`) before a tail call |
| `float_compares_zig_x86_64_O2g`, `float_compares_zig_aarch64_O2g` | `src/float_compares.c` | `zig cc` 0.17.0 `-O2 -g -fno-sanitize=all`: ordered comparisons of `double` in conditions and results, including `!(a < b)` and `a == b \|\| a < b`, which a NaN makes differ from their integer negations |
| `special_sym_with_dot` | radare2-testbins `elf/special-sym-with-dot.bin` (not executable, so the census skips it) | ARM32 with `$a`/`$t` mapping symbols: a Thumb `blx` back into the ARM PLT at 0x472, after which a continued run once read Thumb as ARM (audit W2) |
| `arm_thumb_movw_be.o` | radare2-testbins `elf/arm-thumb-movw-be.o` | ARM BE32 (big-endian, no `EF_ARM_BE8`) Thumb object: its instructions read most significant byte first (audit W26) |
| `arm_plt_lld_be8.so` | radare2-testbins `elf/arm-plt-lld-be8.so` | ARM BE8 (`EF_ARM_BE8`) shared object from lld: little-endian instructions under big-endian data |
| `x86_64_common_code.o` | radare2-testbins `elf/x86_64-common-code.o` | x86-64 object with an `SHN_COMMON` and an `SHN_X86_64_LCOMMON` (`.largecomm`) symbol, each allocated past the sections as a static link allocates it |
| `x86_64_abs_sym.o` | radare2-testbins `elf/x86_64-abs-sym.o` | x86-64 object of data alone (an empty `.text`) whose words relocate against `SHN_ABS` symbols, written unchanged |
| `wc_clang_aarch64_O1g.o` | `src/wc.c` | Apple clang 21.0.0 `--target=aarch64-linux-gnu -O1 -g -fno-pie -fdebug-prefix-map=$PWD=. -c`: an AArch64 object whose `adrp`, `add :lo12:`, `ldr :lo12:` and `bl` immediates each carry a relocation |
| `abs_func_mapped` | radare2-testbins `elf/abs_func_mapped` | x86-64 executable whose `absfn` is an `STT_FUNC` with an `SHN_ABS` value inside `.text`: a function the container states |
| `float_params_clang_aarch64_O2` | `tests/gold/s35/fp.c` | Clang 18.1.3 `--target=aarch64-linux-gnu -O2 -nostdlib -nostartfiles -static -fuse-ld=lld -fno-asynchronous-unwind-tables -Wl,-e,main -Wl,--build-id=none -s`: `fadd` (0x210158, `fadd s0, s0, s1`) and `dmul` (0x210160, `ucvtf d1, w0; fmul d0, d1, d0`) read float arguments and leave x0 as handed; a cold `pdd` before D573 printed both `(void)` (D358) |
| `float_partial_clang_aarch64_O2` | `tests/gold/s35/fp_partial.c` | Built as `float_params_clang_aarch64_O2`: `scale` (0x210158) writes d0 on one path and hands the caller's back on the other; `bump` (0x210174) and `alone` (0x210188, read by no caller) select with `fcsel`. Before D358's roots, `scale` dropped its `double` and `alone` printed `(void)` |
| `atomics_clang_x86_64_O2g`, `atomics_clang_aarch64_O2g` | `tests/gold/atomics.c` with an empty `main` | Clang 18.1.3 `-O2 -g -no-pie`: C11 atomic read-modify-writes; on AArch64 each function built for ARMv8.1-A, so they are LSE `ldadd`, `ldset`, `ldclr`, `ldeor`, `swp`, `cas` and `stadd`, and on x86-64 `lock` operations, `xchg` and `lock cmpxchg` loops |
| `atomic_ack_gcc_x64_O2g` | `src/atomic_ack.c` | GCC 13.3.0 `-O2 -g -fno-pie -no-pie -nostdlib -nostartfiles -static -fno-asynchronous-unwind-tables -Wl,-e,ack -Wl,--build-id=none`: `ack` (0x401000) is `mov status, %rax; xchg %rax, status`, a sequentially consistent write-back with DWARF stating `status` (D842) |
| `loop_exits_gcc_x64_O2` | `src/loop_exits.c` | GCC 13.3.0 `-O2 -g0 -fno-pie -no-pie -nostdlib -nostartfiles -static -fno-asynchronous-unwind-tables -Wl,-e,main`: loops that leave by more than one exit, one of which goes on to a test and two returns of its own, one of which writes and returns |
| `result_lanes_gcc_x64_O2` | `src/result_lanes.c` | Built as `loop_exits_gcc_x64_O2`: result lanes beside the one callers read (D734). `twice` (`addss; movaps`) and `scal` (`mulps; cvttss2si`) read a float argument at the four bytes the decided result reads; `keep_rdx` keeps rdx by `push`/`pop` (glibc's `__lll_lock_wait_private`), rdx back in rdx unchanged and so no read nor home (OR22), the restore its kept set states (D758); `dead_lane` (`sete dl; sete cl; or edx, ecx`, fedora `ls`'s `rev_strcmp_df_name`) leaves the caller's upper bytes of rdx and rcx in the rdx lane, read by A1's rule |
| `noreturn_guards_gcc_x64_O2`, `noreturn_guards_gcc_aarch64_O2` | `src/noreturn_guards.c` | GCC 13.3.0 `-O2` (x86-64, and `aarch64-linux-gnu-gcc`), PIE, not stripped: a test whose arm calls `exit` or `abort`, with the work after it on the other arm, and an exit under the then arm of a test whose else returns |
| `member_call_gcc_x64_O0g`, `member_call_gcc_x64_O2g`, `member_call_gcc_aarch64_O0g`, `member_call_gcc_aarch64_O2g`, `member_call_gcc_x64_O2` | `src/member_call.c` | GCC 13.3.0 `-O0`/`-O2 -g -fno-pie -no-pie` (x86-64, and `aarch64-linux-gnu-gcc`); `member_call_gcc_x64_O2` is the `-O2` build after `strip --strip-all`: calls through function-pointer members of a `struct ops *` parameter, two pointers, a narrow `int`, nine arguments and a `double`, beside a variadic member, a record result and a slot behind a loaded pointer, which stay residual (S32, D171) |
| `cxx_try_catch_gcc_x64_O0` | `src/try_catch.cc` | GCC 13.3.0 `g++ -O0` (x86-64, PIE): `guarded` (0x12f0) calls `risky` inside a `try` with a destructor and a `catch` that returns. `readelf --debug-dump=frames` puts its LSDA at 0x21a0; by hand `ff 9b 21 01 14` (LPStart omitted, TType, uleb128 call sites, 20 bytes), then `[0x1325,0x132a) pad 0x1356`, `[0x138f,0x1394) none`, `[0x13ba,0x13bf) pad 0x13ce`, `[0x13f4,0x13f9) none`; the personality is `DW.ref.__gxx_personality_v0`, an `R_X86_64_64` import (D570) |
| `cxx_cold_split_gcc_x64_O2` | `src/cold_split.cc` | GCC 13.3.0 `g++ -O2` (x86-64, PIE): `nm -C` lists `build(int) [clone .cold]` at 0x11a0; the pad at 0x1911 jumps into it (D570) |
| `c_cleanup_gcc_aarch64_O0` | `src/cleanup.c` | GCC 13.3.0 `aarch64-linux-gnu-gcc -O0 -fexceptions`: a `cleanup` attribute under `__gcc_personality_v0` (`R_AARCH64_ABS64`); `guarded` (0x9e8), LSDA 0xc84 by hand `[0xa24,0xa28) pad 0xa64`, `[0xa98,0xa9c) none`. The AArch64 twin is C: the build host has no `aarch64-linux-gnu-g++` (D570) |
| `got_calls_gcc_x64_O0` | `src/got_calls.c` | GCC 13.3.0 `-O0 -fno-plt -Wl,-z,now,-z,relro` (x86-64, PIE): `main` (0x1129) calls `strdup`, `puts`, `strlen` and `free` through their `R_X86_64_GLOB_DAT` slots (0x3ff0, 0x3fd0, 0x3fd8, 0x3fb8), sealed by `PT_GNU_RELRO` under `BIND_NOW`, as bash calls its imports (D751) |
| `fuzzed_elf9`, `fuzzed_file12` | radare2-testbins `fuzzed/elf9`, `fuzzed/file12` (not executable, so the census skips them) | hostile headers: an `.init_array` and a `__cstring` stating sizes far past the file's end, which once hung on open and read 2 GB |
| `crackme_shoff_past_end`, `crackme_shoff_high`, `crackme_shoff_byte2`, `crackme_shentsize`, `crackme_shentsize_strndx` | radare2-testbins `elf/crackme` through `damaged_elf.py` | a section table `object` refuses (offset past the file, entry size): the image is its segments and dynamic table, and says so (D577) |
| `crackme_unknown_machine` | the same, `e_machine` 0x653e | a refusal that names the field and its value (D577) |
| `crackme_entry_in_data` | the same, `e_entry` 0x40052f in `.rela.plt` | a header entry no code backs: `ie` lists it, nothing walks from it (D577) |
| `raw_x64_start.bin` | the crackme's `_start`, 42 bytes | `-a x86 -b 64`: raw code at 0 that states no function (D577) |

`src/` holds sources the equivalence gate must not build as programs of their
own: a multi-unit program, and fixtures that exist for their debug information
rather than for their behaviour. Each binary is built with
`-fdebug-prefix-map=$PWD=.` so its debug information names no machine's paths.

`tests/coverage/pinned/` carries the whole-binary coverage cells, which are the
same idea for a different question: those are gated as a population, these are
named by individual tests.

`minidebug_gcc_x64_O2`, by the recipe in GDB 15.2's manual, node "MiniDebugInfo"
(binutils 2.42, xz 5.4.5):

```sh
gcc -O2 -o minidebug_gcc_x64_O2 src/two_units_a.c src/two_units_b.c
nm -D minidebug_gcc_x64_O2 --format=posix --defined-only | awk '{ print $1 }' | sort > dynsyms
nm minidebug_gcc_x64_O2 --format=posix --defined-only \
  | awk '{ if ($2 == "T" || $2 == "t" || $2 == "D") print $1 }' | sort > funcsyms
comm -13 dynsyms funcsyms > keep_symbols
objcopy --only-keep-debug minidebug_gcc_x64_O2 debug
objcopy -S --remove-section .gdb_index --remove-section .comment \
  --keep-symbols=keep_symbols debug mini_debuginfo
strip --strip-all -R .comment minidebug_gcc_x64_O2
xz mini_debuginfo
objcopy --add-section .gnu_debugdata=mini_debuginfo.xz minidebug_gcc_x64_O2
xz -dc mini_debuginfo.xz > inner && readelf -sW inner   # the hand truth the r2image test reads
```

`debug_files/`, with GNU binutils 2.42 (`OC=aarch64-linux-gnu-` for the aarch64 one):

```bash
${OC}objcopy --only-keep-debug ../struct_pointers_O0g struct_pointers_x64.debug
${OC}strip --strip-all -o struct_pointers_x64 ../struct_pointers_O0g
${OC}objcopy --add-gnu-debuglink=struct_pointers_x64.debug struct_pointers_x64
readelf -n struct_pointers_x64   # the build ID in struct_pointers_x64.build-id
for c in zlib zlib-gnu zstd; do
  objcopy --compress-debug-sections=$c ../struct_pointers_O0g struct_pointers_x64_$c
done
strip -K main -o struct_pointers_x64_main ../struct_pointers_O0g
strip -g -o struct_pointers_x64_g ../struct_pointers_O0g
printf '%s\n' 'struct pair { int first; int second; };' \
  'int total(struct pair *p) { return p->first + p->second; }' > unit.c
gcc -g -O0 -c unit.c -o relocatable.debug   # GCC 13.3.0; not kept
strip -g -o relocatable.o relocatable.debug
objcopy --add-gnu-debuglink=relocatable.debug relocatable.o
```
