#include "nolibc.h"
void c_start(long *sp)
{
	(void)sp;
	out("hello from nyxld\n");
	quit(0);
}
