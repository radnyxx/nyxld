/*
 * void nyxld_enter(uint64_t entry (in rdi), uint64_t sp (in rsi));
 *
 * Switch to the freshly built stack and jump to the program's entry point with the
 * register state the kernel hands a new process: stack pointer at argc, everything
 * else zero. rdx = 0 matters: on x86-64 it is the "rtld_fini" function pointer, and a
 * statically linked program must see NULL there.
 */
	.text
	.globl	nyxld_enter
	.type	nyxld_enter, @function
nyxld_enter:
	mov	%rdi, %r11		/* entry point */
	mov	%rsi, %rsp		/* new stack: points at argc, 16-byte aligned */
	cld				/* ABI: direction flag clear at entry */
	xor	%eax, %eax
	xor	%ebx, %ebx
	xor	%ecx, %ecx
	xor	%edx, %edx
	xor	%esi, %esi
	xor	%edi, %edi
	xor	%ebp, %ebp
	xor	%r8d, %r8d
	xor	%r9d, %r9d
	xor	%r10d, %r10d
	xor	%r12d, %r12d
	xor	%r13d, %r13d
	xor	%r14d, %r14d
	xor	%r15d, %r15d
	jmp	*%r11
	.size	nyxld_enter, .-nyxld_enter

	.section .note.GNU-stack,"",@progbits
