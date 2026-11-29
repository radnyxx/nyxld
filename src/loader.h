/*
 * loader.h - map an ELF64 image into this process and jump into it.
 *
 * M2: statically linked, fixed-address (ET_EXEC) programs.
 * M3: position-independent (ET_DYN) programs without an interpreter, loaded at a chosen bias.
 */
#ifndef NYXLD_LOADER_H
#define NYXLD_LOADER_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "elf_parse.h"
#include "stack.h"

struct load_opts {
	bool verbose;   /* log every mapping, copy, protection change and the stack layout to stderr */
	bool copy;      /* never mmap the file: copy segments out of the validated in-memory image */
	bool relocate;  /* ET_DYN: apply RELATIVE/RELR relocations and RELRO ourselves (see README) */
	uint64_t base;  /* ET_DYN: load at exactly this address; 0 = let the kernel pick (ASLR) */
};

struct loaded {
	bool pie;
	uint64_t bias;  /* added to every link-time address; 0 for ET_EXEC */
	uint64_t span;  /* PIE: bytes reserved, [bias, bias + span) */
	uint64_t entry; /* bias applied */
	uint64_t phdr;  /* address of the program header table in memory (AT_PHDR), bias applied */
	uint64_t phent, phnum;
};

/* Can this image be *run* by this milestone? 0 = yes; otherwise an elf_err code and a
 * message in err. Stricter than elf_check_loadable(): rejects anything with an interpreter. */
int loader_check_runnable(const struct elf_image *img, char *err, size_t errsz);

/* Where do the program headers live (link-time address) once the PT_LOAD segments are mapped? */
bool loader_phdr_vaddr(const struct elf_image *img, uint64_t *vaddr);

/* Map every PT_LOAD. ET_EXEC: at its link-time address, never replacing an existing mapping
 * (MAP_FIXED_NOREPLACE). ET_DYN: the whole span is reserved first, so nothing else can land in
 * the gaps, then segments are mapped over the reservation. fd may be -1 when opts->copy is set.
 * 0 on success, -1 on error (message in err); on error everything this call mapped is unmapped. */
int loader_map(const struct elf_image *img, int fd, const struct load_opts *opts, struct loaded *out, char *err,
	       size_t errsz);

/* The numeric auxv entries for a loaded program. Returns how many were written to out[0, cap),
 * or 0 if cap is too small (never writes past cap). */
size_t loader_aux(const struct loaded *ld, uint64_t page, struct aux_pair *out, size_t cap);

/* Undo loader_map (used by tests). */
void loader_unmap(const struct elf_image *img, const struct loaded *ld);

/* loader_map + (relocate) + build a stack + jump. Does not return on success. Returns -1 on failure. */
int loader_exec(const struct elf_image *img, int fd, const struct load_opts *opts, char *const *argv,
		char *const *envp, char *err, size_t errsz);

#endif
