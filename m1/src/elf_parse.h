/*
 * elf_parse.h - bounds-checked ELF64 parsing for nyxld.
 *
 * Everything read from the file is treated as hostile: every offset and size is
 * range-checked (overflow-safe) before use, and a failed parse reports a specific
 * error instead of crashing.
 */
#ifndef NYXLD_ELF_PARSE_H
#define NYXLD_ELF_PARSE_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>

#include "elf_defs.h"

#define ELF_MAX_WARN 16
#define ELF_MAX_LOADS 256              /* PT_LOAD segments accepted per file */
#define ELF_MAX_SEG_MEM (1ULL << 40)   /* largest p_memsz accepted */
#define ELF_MAX_ALIGN (1ULL << 30)

enum elf_err {
	ELF_OK = 0,
	/* structural errors (elf_parse) */
	ELF_E_TOO_SMALL,
	ELF_E_MAGIC,
	ELF_E_CLASS,
	ELF_E_DATA,
	ELF_E_VERSION,
	ELF_E_UNSUPPORTED,
	ELF_E_PHENT,
	ELF_E_PHRANGE,
	ELF_E_SEGRANGE,
	ELF_E_LOAD,
	ELF_E_ALIGN,
	ELF_E_OVERLAP,
	ELF_E_DUP,
	ELF_E_INTERP,
	ELF_E_DYNAMIC,
	ELF_E_NOMEM,
	/* "valid ELF, but nyxld cannot load it" (elf_check_loadable) */
	ELF_E_TYPE,
	ELF_E_MACHINE,
	ELF_E_NOLOAD,
	ELF_E_ENTRY,
};

struct elf_diag {
	enum elf_err err;
	char msg[200];
	int nwarn;
	int warn_dropped;
	char warn[ELF_MAX_WARN][200];
};

struct elf_image {
	const uint8_t *data; /* the file contents (not owned) */
	size_t size;
	Elf64_Ehdr eh;
	Elf64_Phdr *ph; /* owned copy of the program header table, eh.e_phnum entries */

	/* singletons, pointing into ph (NULL when absent) */
	const Elf64_Phdr *phdr_ph, *interp_ph, *dynamic_ph, *tls_ph;
	const char *interp; /* validated NUL-terminated string inside data */

	/* dynamic section */
	size_t ndyn;          /* entries before DT_NULL */
	bool dyn_terminated;  /* DT_NULL found inside the segment */
	const char *strtab;   /* DT_STRTAB resolved to file data, or NULL */
	uint64_t strsz;
};

/* Parse and structurally validate. Returns ELF_OK or an error code (diag->msg says why).
 * On success call elf_free() when done; on failure there is nothing to free. */
int elf_parse(const uint8_t *data, size_t size, struct elf_image *img, struct elf_diag *diag);
void elf_free(struct elf_image *img);

/* Can nyxld load this? (x86-64, ET_EXEC/ET_DYN, has PT_LOAD, entry point is executable.)
 * Adds warnings for things that need later milestones (e.g. PT_INTERP). */
int elf_check_loadable(const struct elf_image *img, struct elf_diag *diag);

/* Translate a virtual address range to a file offset via the file-backed part of a PT_LOAD. */
bool elf_vaddr_to_off(const struct elf_image *img, uint64_t vaddr, uint64_t len, uint64_t *off);

/* Dynamic section access. Indexes run over [0, img->ndyn). */
bool elf_dyn_get(const struct elf_image *img, size_t i, Elf64_Dyn *out);
bool elf_dyn_find(const struct elf_image *img, int64_t tag, uint64_t *val);
const char *elf_dyn_str(const struct elf_image *img, uint64_t stroff); /* NULL if invalid */

/* Names for printing. */
const char *elf_err_name(enum elf_err e);
const char *elf_type_name(uint16_t t);
const char *elf_machine_name(uint16_t m);
const char *elf_pt_name(uint32_t t);
const char *elf_dt_name(int64_t t); /* NULL for unknown tags */

/* Human-readable dump of header, program headers and dynamic section. */
void elf_dump(FILE *out, const struct elf_image *img);

#endif /* NYXLD_ELF_PARSE_H */
