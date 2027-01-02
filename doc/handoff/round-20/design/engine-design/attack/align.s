.intel_syntax noprefix
.text
sub rsp, 40
mov dword ptr [rsp+16], 1
lea rax, [rsp+20]
and rax, -16
mov dword ptr [rax], 7
mov eax, dword ptr [rsp+16]
add rsp, 40
ret
