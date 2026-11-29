/* A freestanding position-independent program that NEEDS its relocations applied by the loader:
 * pointers in data, a linked list, a function pointer, and a table in the RELRO region. Linked with
 * -pie --no-dynamic-linker, so there is no ld.so and nobody else will relocate it. */
#include "nolibc.h"

struct node { struct node *next; long v; const char *name; };
static struct node n3 = {0, 3, "three"}, n2 = {&n3, 2, "two"}, n1 = {&n2, 1, "one"};
static const char *names[] = {"alpha", "beta", "gamma"};
static const char *const relro_tbl[] = {"ro-one", "ro-two"}; /* .data.rel.ro: relocated, then read-only */
static void hello(void) { out("fn pointer called\n"); }
static void (*volatile fp)(void) = hello;

void c_start(long *sp)
{
	long argc = sp[0];
	char **argv = (char **)(sp + 1);
	const char *mode = argc > 1 ? argv[1] : "ok";
	const char *volatile *pn = names;
	const char *const volatile *pr = relro_tbl;

	if (seq(mode, "relro-write")) { /* with RELRO applied this must fault */
		*(volatile char *)relro_tbl = 1;
		out("BUG: wrote to RELRO\n");
		quit(1);
	}
	for (int i = 0; i < 3; i++) {
		out(pn[i]);
		out(i < 2 ? " " : "\n");
	}
	for (struct node *volatile p = &n1; p; p = p->next) {
		out(p->name);
		out(p->next ? "->" : "\n");
	}
	out(pr[0]);
	out(" ");
	out(pr[1]);
	out("\n");
	fp();
	quit(0);
}
