# The OpenBSD identification note and a Linux exit call (D829): as openbsd_ident.s -o o.o && ld -o openbsd_ident.elf o.o
.section .note.openbsd.ident,"a",@note
.p2align 2
.long 8,4,1
.asciz "OpenBSD"
.long 0
.text
.globl _start
.type quit,@function
quit:
 mov $60,%r8d
 jmp 1f
1: mov %r8d,%eax
 syscall
 hlt
.type _start,@function
_start:
 call quit
 mov $1,%eax
 ret
.fill 64,1,0x90
