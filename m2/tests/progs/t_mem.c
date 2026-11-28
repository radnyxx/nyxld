#include "nolibc.h"

static int data_vals[4] = {11, 22, 33, 44};
static char big_bss[20000]; /* spans several pages, starts mid-page after .data */
static const char rodata[] = "read only";

void c_start(long *sp)
{
	long argc = sp[0];
	char **argv = (char **)(sp + 1);
	const char *mode = argc > 1 ? argv[1] : "ok";

	if (seq(mode, "ro-write")) { /* .rodata is in a read-only segment: must fault */
		*(volatile char *)rodata = 'X';
		out("BUG: wrote to rodata\n");
		quit(1);
	}
	if (seq(mode, "text-write")) { /* code is r-x, not writable: must fault */
		*(volatile unsigned char *)(void *)c_start = 0x90;
		out("BUG: wrote to text\n");
		quit(1);
	}
	if (seq(mode, "stack-exec")) { /* the stack must not be executable: must fault */
		volatile unsigned char code[1] = {0xc3}; /* ret */
		((void (*)(void))(void *)code)();
		out("BUG: executed the stack\n");
		quit(1);
	}

	int ok = 1;
	for (int i = 0; i < 4; i++)
		ok &= data_vals[i] == 11 * (i + 1);
	for (unsigned long i = 0; i < sizeof big_bss; i++)
		ok &= big_bss[i] == 0;
	for (unsigned long i = 0; i < sizeof big_bss; i++)
		big_bss[i] = (char)i; /* .bss is writable across all its pages */
	data_vals[0] = 99; /* so is .data */
	ok &= data_vals[0] == 99 && big_bss[19999] == (char)19999 && rodata[0] == 'r';
	out(ok ? "mem ok\n" : "mem BAD\n");
	quit(ok ? 0 : 1);
}
