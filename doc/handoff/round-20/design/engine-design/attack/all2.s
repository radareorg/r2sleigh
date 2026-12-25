.intel_syntax noprefix
.text
.globl f_xor, f_align, f_ah, f_mix, f_len
.type f_xor, @function
f_xor:
sub rsp, 24
mov dword ptr [rsp+8], 1
lea rax, [rsp+8]
xor rax, rsi
xor rax, rsi
mov dword ptr [rax], 5
mov eax, dword ptr [rsp+8]
add rsp, 24
ret
.size f_xor, .-f_xor
.type f_align, @function
f_align:
sub rsp, 40
mov dword ptr [rsp+16], 1
lea rax, [rsp+20]
and rax, -16
mov dword ptr [rax], 7
mov eax, dword ptr [rsp+16]
add rsp, 40
ret
.size f_align, .-f_align
.type f_ah, @function
f_ah:
mov rax, rdi
mov ecx, esi
mov ah, cl
ret
.size f_ah, .-f_ah
.type f_mix, @function
f_mix:
test edi, edi
je 1f
lea rax, [rsp-8]
jmp 2f
1: mov rax, rsi
2: mov dword ptr [rsp-8], 1
mov dword ptr [rax], 9
mov eax, dword ptr [rsp-8]
ret
.size f_mix, .-f_mix
.type f_len, @function
f_len:
xor eax, eax
3: cmp byte ptr [rdi+rax], 0
je 4f
inc rax
jmp 3b
4: ret

.size f_len, .-f_len
