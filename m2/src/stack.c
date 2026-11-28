#include "stack.h"

#include <string.h>

static void put(uint8_t *tab, size_t word, uint64_t v)
{
	memcpy(tab + word * 8, &v, 8);
}

static int add(size_t *acc, size_t n)
{
	return __builtin_add_overflow(*acc, n, acc);
}

int stack_build(uint8_t *buf, size_t size, uint64_t vbase, int argc, char *const *argv, char *const *envp,
		const char *execfn, const uint8_t random[16], const char *platform, const struct aux_pair *aux,
		size_t naux, uint64_t *sp_out)
{
	size_t envc = 0, strbytes = 0, plat = strlen(platform) + 1, words, fixed, need, w = 0;
	size_t str_start, plat_off, rnd_off, cur, sp_off, i;
	uint64_t vsp, execfn_va;
	uint8_t *tab;

	if (argc < 0)
		return -1;
	while (envp && envp[envc])
		envc++;

	if (add(&strbytes, strlen(execfn) + 1))
		return -1;
	for (i = 0; i < (size_t)argc; i++)
		if (add(&strbytes, strlen(argv[i]) + 1))
			return -1;
	for (i = 0; i < envc; i++)
		if (add(&strbytes, strlen(envp[i]) + 1))
			return -1;

	/* words in the pointer table: argc, argv[] NULL, envp[] NULL, auxv pairs (+4 added here) */
	words = 1;
	if (add(&words, (size_t)argc) || add(&words, 1) || add(&words, envc) || add(&words, 1) ||
	    add(&words, 2 * (naux + 4)))
		return -1;

	fixed = 8; /* the zero end marker */
	if (add(&fixed, strbytes) || add(&fixed, plat) || add(&fixed, 16))
		return -1;
	need = fixed;
	if (words > SIZE_MAX / 8 || add(&need, words * 8) || add(&need, 16) /* alignment slack */)
		return -1;
	if (need > size)
		return -1;

	str_start = size - 8 - strbytes;
	plat_off = str_start - plat;
	rnd_off = plat_off - 16;
	vsp = (vbase + rnd_off - words * 8) & ~15ULL;
	if (vsp < vbase)
		return -1;
	sp_off = (size_t)(vsp - vbase);

	memset(buf + size - 8, 0, 8);
	memset(buf + sp_off + words * 8, 0, rnd_off - (sp_off + words * 8)); /* padding: never leak old bytes */

	tab = buf + sp_off;
	put(tab, w++, (uint64_t)argc);
	cur = str_start;
	for (i = 0; i < (size_t)argc; i++) {
		size_t n = strlen(argv[i]) + 1;
		put(tab, w++, vbase + cur);
		memcpy(buf + cur, argv[i], n);
		cur += n;
	}
	put(tab, w++, 0);
	for (i = 0; i < envc; i++) {
		size_t n = strlen(envp[i]) + 1;
		put(tab, w++, vbase + cur);
		memcpy(buf + cur, envp[i], n);
		cur += n;
	}
	put(tab, w++, 0);
	execfn_va = vbase + cur;
	memcpy(buf + cur, execfn, strlen(execfn) + 1);
	memcpy(buf + plat_off, platform, plat);
	memcpy(buf + rnd_off, random, 16);

	for (i = 0; i < naux; i++) {
		put(tab, w++, aux[i].type);
		put(tab, w++, aux[i].val);
	}
	put(tab, w++, NYX_AT_PLATFORM);
	put(tab, w++, vbase + plat_off);
	put(tab, w++, NYX_AT_RANDOM);
	put(tab, w++, vbase + rnd_off);
	put(tab, w++, NYX_AT_EXECFN);
	put(tab, w++, execfn_va);
	put(tab, w++, NYX_AT_NULL);
	put(tab, w++, 0);

	*sp_out = vsp;
	return 0;
}
