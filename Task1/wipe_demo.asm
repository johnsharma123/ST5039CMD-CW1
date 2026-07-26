
wipe_demo.o:     file format elf64-x86-64


Disassembly of section .text:

0000000000000000 <naive_wipe>:
   0:	push   %rbx
   1:	mov    %rdi,%rcx
   4:	lea    0x0(%rip),%rdx        # b <naive_wipe+0xb>
			7: R_X86_64_PC32	.LC0-0x4
   b:	mov    $0x40,%esi
  10:	xor    %eax,%eax
  12:	sub    $0x40,%rsp
  16:	mov    %rsp,%rdi
  19:	call   1e <naive_wipe+0x1e>
			1a: R_X86_64_PLT32	snprintf-0x4
  1e:	mov    %rsp,%rdi
  21:	mov    $0x40,%esi
  26:	call   2b <naive_wipe+0x2b>
			27: R_X86_64_PLT32	consume-0x4
  2b:	add    $0x40,%rsp
  2f:	pop    %rbx
  30:	ret
  31:	nopl   0x0(%rax)
  35:	data16 cs nopw 0x0(%rax,%rax,1)

0000000000000040 <explicit_wipe>:
  40:	push   %rbx
  41:	mov    %rdi,%rcx
  44:	lea    0x0(%rip),%rdx        # 4b <explicit_wipe+0xb>
			47: R_X86_64_PC32	.LC0-0x4
  4b:	mov    $0x40,%esi
  50:	xor    %eax,%eax
  52:	sub    $0x40,%rsp
  56:	mov    %rsp,%rdi
  59:	call   5e <explicit_wipe+0x1e>
			5a: R_X86_64_PLT32	snprintf-0x4
  5e:	mov    %rsp,%rdi
  61:	mov    $0x40,%esi
  66:	call   6b <explicit_wipe+0x2b>
			67: R_X86_64_PLT32	consume-0x4
  6b:	mov    %rsp,%rdi
  6e:	mov    $0x40,%esi
  73:	call   78 <explicit_wipe+0x38>
			74: R_X86_64_PLT32	explicit_bzero-0x4
  78:	add    $0x40,%rsp
  7c:	pop    %rbx
  7d:	ret
  7e:	xchg   %ax,%ax

0000000000000080 <volatile_wipe>:
  80:	push   %rbx
  81:	mov    %rdi,%rcx
  84:	lea    0x0(%rip),%rdx        # 8b <volatile_wipe+0xb>
			87: R_X86_64_PC32	.LC0-0x4
  8b:	mov    $0x40,%esi
  90:	xor    %eax,%eax
  92:	sub    $0x40,%rsp
  96:	mov    %rsp,%rdi
  99:	call   9e <volatile_wipe+0x1e>
			9a: R_X86_64_PLT32	snprintf-0x4
  9e:	mov    $0x40,%esi
  a3:	mov    %rsp,%rdi
  a6:	call   ab <volatile_wipe+0x2b>
			a7: R_X86_64_PLT32	consume-0x4
  ab:	mov    %rsp,%rax
  ae:	nopl   0x0(%rax)
  b5:	data16 cs nopw 0x0(%rax,%rax,1)
  c0:	movb   $0x0,(%rax)
  c3:	lea    0x40(%rsp),%rdx
  c8:	add    $0x2,%rax
  cc:	movb   $0x0,-0x1(%rax)
  d0:	cmp    %rdx,%rax
  d3:	jne    c0 <volatile_wipe+0x40>
  d5:	add    $0x40,%rsp
  d9:	pop    %rbx
  da:	ret
