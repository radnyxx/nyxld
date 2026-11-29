/* A shared object (ET_DYN, no interpreter) whose relocations refer to SYMBOLS: nyxld must refuse it
 * (milestone M4), not skip the relocations. Exit status = *ptr = 5 if somehow relocated. */
long exported_value = 5;
long *volatile ptr = &exported_value; /* exported + preemptible => GLOB_DAT and R_X86_64_64 against symbols */

void c_start(long *sp);
__asm__(".text\n.globl _start\n_start:\n xor %ebp,%ebp\n mov %rsp,%rdi\n and $-16,%rsp\n call c_start\n hlt\n");
void c_start(long *sp)
{
	long v = *ptr;
	(void)sp;
	__asm__ volatile("syscall" ::"a"(231), "D"(v) : "rcx", "r11", "memory");
	for (;;)
		;
}
