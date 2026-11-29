/* A real static glibc program: stdio, malloc, qsort, getenv, clock_gettime (vDSO), stdin. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }

int main(int argc, char **argv)
{
	int v[] = {5, 3, 9, 1, 7};
	char *big = malloc(1 << 20);
	char buf[4096];
	struct timespec ts;
	size_t total = 0;
	ssize_t n;

	printf("glibc static hello, argc=%d\n", argc);
	for (int i = 0; i < argc; i++)
		printf("argv[%d]=%s\n", i, argv[i]);
	printf("NYXLD_T=%s\n", getenv("NYXLD_T") ? getenv("NYXLD_T") : "(unset)");
	qsort(v, 5, sizeof v[0], cmp);
	printf("sorted: %d %d %d %d %d\n", v[0], v[1], v[2], v[3], v[4]);
	memset(big, 'x', 1 << 20);
	printf("malloc 1MiB ok: %d\n", big[(1 << 20) - 1] == 'x');
	printf("clock_gettime ok: %d\n", clock_gettime(CLOCK_MONOTONIC, &ts) == 0 && ts.tv_nsec >= 0);
	while ((n = read(0, buf, sizeof buf)) > 0)
		total += (size_t)n;
	printf("stdin bytes: %zu\n", total);
	free(big);
	return argc;
}
