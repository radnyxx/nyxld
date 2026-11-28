/* Tiny freestanding runtime for the loader test programs: raw syscalls and a hand-written _start. */
#ifndef NOLIBC_H
#define NOLIBC_H

static long sys3(long n, long a, long b, long c)
{
	long r;
	__asm__ volatile("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c) : "rcx", "r11", "memory");
	return r;
}

static unsigned long slen(const char *s)
{
	unsigned long n = 0;
	while (s[n])
		n++;
	return n;
}

static int seq(const char *a, const char *b)
{
	while (*a && *a == *b)
		a++, b++;
	return *a == *b;
}

static void out(const char *s) { sys3(1, 1, (long)s, (long)slen(s)); }

static void out_u(unsigned long v)
{
	char buf[24];
	int i = 23;
	buf[i] = 0;
	do {
		buf[--i] = (char)('0' + v % 10);
		v /= 10;
	} while (v);
	out(buf + i);
}

static void out_yn(const char *label, int yes)
{
	out(label);
	out(yes ? "=yes\n" : "=no\n");
}

static __attribute__((noreturn)) void quit(int code)
{
	for (;;)
		sys3(231, code, 0, 0); /* exit_group */
}

/* the kernel hands us the stack pointer in rsp; hand it on to c_start(long *sp) */
void c_start(long *sp);
__asm__(".text\n.globl _start\n_start:\n\txor %ebp,%ebp\n\tmov %rsp,%rdi\n\tand $-16,%rsp\n\tcall c_start\n\thlt\n");

#endif
