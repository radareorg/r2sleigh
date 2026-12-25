.intel_syntax noprefix
.text
sub rsp, 24
mov dword ptr [rsp+8], 1
lea rax, [rsp+8]
xor rax, rsi
xor rax, rsi
mov dword ptr [rax], 5
mov eax, dword ptr [rsp+8]
add rsp, 24
ret
