.pushsection .rodata
.code64
.global pika_inject_x64_begin, pika_inject_x64_end
pika_inject_x64_begin:
    endbr64
    pushfq
    push rax
    push rcx
    push rdx
    push rbx
    push rbp
    push rsi
    push rdi
    push r8
    push r9
    push r10
    push r11
    mov rbp, rsp
    and rsp, -16
    sub rsp, 544
    fxsave64 [rsp + 32]
    movabs rbx, 0x1122334455667788
    xor eax, eax
    mov edx, 1
    lock cmpxchg dword ptr [rbx], edx
    jne .Lrestore64
    mov edi, dword ptr gs:[0x68]
    lea rcx, [rbx + 32]
    call qword ptr [rbx + 8]
    mov qword ptr [rbx + 24], rax
    mov eax, dword ptr gs:[0x68]
    mov dword ptr [rbx + 4], eax
    mov dword ptr gs:[0x68], edi
    mov dword ptr [rbx], 2
.Lrestore64:
    fxrstor64 [rsp + 32]
    mov rsp, rbp
    pop r11
    pop r10
    pop r9
    pop r8
    pop rdi
    pop rsi
    pop rbp
    pop rbx
    pop rdx
    pop rcx
    pop rax
    popfq
    jmp qword ptr [rip + .Loriginal64]
.Loriginal64:
    .quad 0x8877665544332211
pika_inject_x64_end:

.code32
.global pika_inject_x86_begin, pika_inject_x86_end
pika_inject_x86_begin:
    endbr32
    pushfd
    pushad
    mov ebp, esp
    and esp, -16
    sub esp, 512
    fxsave [esp]
    mov ebx, 0x11223344
    xor eax, eax
    mov edx, 1
    lock cmpxchg dword ptr [ebx], edx
    jne .Lrestore32
    mov edi, dword ptr fs:[0x34]
    lea eax, [ebx + 32]
    push eax
    call dword ptr [ebx + 8]
    mov dword ptr [ebx + 24], eax
    mov eax, dword ptr fs:[0x34]
    mov dword ptr [ebx + 4], eax
    mov dword ptr fs:[0x34], edi
    mov dword ptr [ebx], 2
.Lrestore32:
    fxrstor [esp]
    mov esp, ebp
    popad
    popfd
    jmp dword ptr [0x55667788]
pika_inject_x86_end:
.code64
.popsection
