# A Go unit and a C unit, one function in each. The Go function takes `it` and returns `~r0`, which
# Go lists as a parameter marked DW_AT_variable_parameter. Built on x86-64 with
#   as -o dwarf_go.o dwarf_go.s && ld -static -e 0 --build-id=none -o dwarf_go.elf dwarf_go.o
#   objcopy --compress-debug-sections=zlib-gnu dwarf_go.elf dwarf_go_gnu.elf
#   objcopy --compress-debug-sections=zlib dwarf_go.elf dwarf_go_zlib.elf
	.text
in_go:	ret
in_c:	ret
.Lend:
	.section .debug_abbrev,"",@progbits
	.uleb128 1, 0x11; .byte 1; .uleb128 0x03, 0x08, 0x13, 0x0b, 0x11, 0x01, 0x12, 0x07, 0, 0
	.uleb128 2, 0x2e; .byte 1; .uleb128 0x03, 0x08, 0x11, 0x01, 0, 0
	.uleb128 3, 0x05; .byte 0; .uleb128 0x03, 0x08, 0x4b, 0x0c, 0x49, 0x13, 0, 0
	.uleb128 4, 0x24; .byte 0; .uleb128 0x03, 0x08, 0x3e, 0x0b, 0x0b, 0x0b, 0, 0
	.byte 0
	.macro unit language, low, high, start, end
	.long \end - . - 4
	.value 4
	.long 0
	.byte 8
	.uleb128 1
	.string "a unit's name, long enough that the section is smaller compressed: aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"
	.byte \language
	.quad \low, \high - \low
	.endm
	.section .debug_info,"",@progbits
.Lgo:	unit 0x16, in_go, in_c, .Lgo, .Lgo_end
.Lint:	.uleb128 4; .string "int"; .byte 5, 8
	.uleb128 2; .string "in_go"; .quad in_go
	.uleb128 3; .string "it"; .byte 0; .long .Lint - .Lgo
	.uleb128 3; .string "~r0"; .byte 1; .long .Lint - .Lgo
	.byte 0, 0
.Lgo_end:
.Lc:	unit 0x0c, in_c, .Lend, .Lc, .Lc_end
.Lcint:	.uleb128 4; .string "int"; .byte 5, 4
	.uleb128 2; .string "in_c"; .quad in_c
	.uleb128 3; .string "x"; .byte 0; .long .Lcint - .Lc
	.byte 0, 0
.Lc_end:
