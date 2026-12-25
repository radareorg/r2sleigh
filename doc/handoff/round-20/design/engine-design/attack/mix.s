.intel_syntax noprefix
.text
test edi, edi
je 1f
lea rax, [rsp-8]
jmp 2f
1: mov rax, rsi
2: mov dword ptr [rsp-8], 1
mov dword ptr [rax], 9
mov eax, dword ptr [rsp-8]
ret
