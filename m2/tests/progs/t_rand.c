#include "nolibc.h"

/* Prints the 16 AT_RANDOM bytes as hex. */
void c_start(long *sp)
{
	long argc = sp[0];
	char **argv = (char **)(sp + 1), **e = argv + argc + 1;
	unsigned long *a;
	const unsigned char *r = 0;
	char hex[34];
	const char *d = "0123456789abcdef";

	while (*e)
		e++;
	for (a = (unsigned long *)(e + 1); a[0]; a += 2)
		if (a[0] == 25)
			r = (const unsigned char *)a[1];
	if (!r)
		quit(1);
	for (int i = 0; i < 16; i++) {
		hex[2 * i] = d[r[i] >> 4];
		hex[2 * i + 1] = d[r[i] & 15];
	}
	hex[32] = '\n';
	hex[33] = 0;
	out(hex);
	quit(0);
}
