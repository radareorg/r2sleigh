# NetBSD's and FreeBSD's identification notes (D829): as bsd_idents.s -o o.o && ld -o bsd_idents.elf o.o
.section .note.netbsd.ident,"a",@note
.p2align 2
.long 7,4,1
.asciz "NetBSD"
.p2align 2
.long 1000000000
.section .note.tag,"a",@note
.p2align 2
.long 8,4,1
.asciz "FreeBSD"
.long 1400000
.text
.globl _start
_start:
 ret
