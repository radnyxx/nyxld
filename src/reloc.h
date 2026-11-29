/*
 * reloc.h - apply the relocations of a position-independent program.
 *
 * M3 handles what needs no symbol lookup: R_X86_64_RELATIVE entries (DT_RELA / DT_JMPREL)
 * and packed relative relocations (DT_RELR), then makes the PT_GNU_RELRO region read-only.
 * Anything that needs a symbol (GLOB_DAT, JUMP_SLOT, 64, IRELATIVE, TLS...) is milestone M4
 * and is reported, never silently skipped.
 */
#ifndef NYXLD_RELOC_H
#define NYXLD_RELOC_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "elf_parse.h"

struct reloc_stats {
	size_t relative; /* R_X86_64_RELATIVE entries applied */
	size_t relr;     /* RELR slots applied */
	size_t none;     /* R_X86_64_NONE entries skipped */
	bool relro;      /* PT_GNU_RELRO made read-only */
};

/* Relocate an image that is already mapped at `bias`. Tables are read from the validated
 * in-memory file; slots are patched in the mapped segments, which must be writable.
 * If protect_relro is set, PT_GNU_RELRO is mprotect()ed read-only afterwards.
 * Returns 0, or -1 with a message in err. */
int reloc_apply(const struct elf_image *img, uint64_t bias, bool protect_relro, bool verbose, struct reloc_stats *st,
		char *err, size_t errsz);

const char *reloc_type_name(uint32_t type); /* NULL for types we have no name for */

#endif
