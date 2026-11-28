#include "nolibc.h"
void c_start(long *sp)
{
	long argc = sp[0];
	char **argv = (char **)(sp + 1);
	int code = 0;
	if (argc > 1)
		for (const char *p = argv[1]; *p >= '0' && *p <= '9'; p++)
			code = code * 10 + (*p - '0');
	quit(code);
}
