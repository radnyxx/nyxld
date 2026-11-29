#define _GNU_SOURCE
#include "reloc.h"

#include <stdarg.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#define R_X86_64_NONE 0
#define R_X86_64_64 1
#define R_X86_64_COPY 5
#define R_X86_64_GLOB_DAT 6
#define R_X86_64_JUMP_SLOT 7
#define R_X86_64_RELATIVE 8
#define R_X86_64_DTPMOD64 16
#define R_X86_64_DTPOFF64 17
#define R_X86_64_TPOFF64 18
#define R_X86_64_IRELATIVE 37

#define LLU(x) ((unsigned long long)(x))

struct rela {
	uint64_t offset, info;
	int64_t addend;
};

static void seterr(char *err, size_t n, const char *fmt, ...)
{
	va_list ap;
	if (!err || !n)
		return;
	va_start(ap, fmt);
	vsnprintf(err, n, fmt, ap);
	va_end(ap);
}

const char *reloc_type_name(uint32_t t)
{
	switch (t) {
	case R_X86_64_NONE: return "R_X86_64_NONE";
	case R_X86_64_64: return "R_X86_64_64";
	case R_X86_64_COPY: return "R_X86_64_COPY";
	case R_X86_64_GLOB_DAT: return "R_X86_64_GLOB_DAT";
	case R_X86_64_JUMP_SLOT: return "R_X86_64_JUMP_SLOT";
	case R_X86_64_RELATIVE: return "R_X86_64_RELATIVE";
	case R_X86_64_DTPMOD64: return "R_X86_64_DTPMOD64";
	case R_X86_64_DTPOFF64: return "R_X86_64_DTPOFF64";
	case R_X86_64_TPOFF64: return "R_X86_64_TPOFF64";
	case R_X86_64_IRELATIVE: return "R_X86_64_IRELATIVE";
	}
	return NULL;
}

/* The PT_LOAD whose in-memory range (file bytes + bss) contains [addr, addr+len). */
static const Elf64_Phdr *mem_seg(const struct elf_image *img, uint64_t addr, uint64_t len)
{
	for (size_t i = 0; i < img->eh.e_phnum; i++) {
		const Elf64_Phdr *p = &img->ph[i];
		if (p->p_type == PT_LOAD && addr >= p->p_vaddr && len <= p->p_memsz && addr - p->p_vaddr <= p->p_memsz - len)
			return p;
	}
	return NULL;
}

/* *slot = value, or *slot += value. `addr` is a link-time address. */
static int patch64(const struct elf_image *img, uint64_t bias, uint64_t addr, uint64_t value, bool add, char *err,
		   size_t errsz)
{
	const Elf64_Phdr *s = mem_seg(img, addr, 8);
	uint8_t *where;
	uint64_t cur = 0;

	if (!s) {
		seterr(err, errsz, "relocation target 0x%llx is not inside any loaded segment", LLU(addr));
		return -1;
	}
	if (!(s->p_flags & PF_W)) {
		seterr(err, errsz, "relocation target 0x%llx is in a non-writable segment (a text relocation)", LLU(addr));
		return -1;
	}
	where = (uint8_t *)(uintptr_t)(bias + addr);
	if (add)
		memcpy(&cur, where, 8);
	cur += value;
	memcpy(where, &cur, 8);
	return 0;
}

/* Locate a relocation table described by dynamic tags and return a pointer into the file image. */
static int find_table(const struct elf_image *img, int64_t tag_addr, int64_t tag_size, uint64_t entsize,
		      const char *what, const uint8_t **tbl, uint64_t *size, char *err, size_t errsz)
{
	uint64_t va, off;

	*tbl = NULL;
	*size = 0;
	if (!elf_dyn_find(img, tag_addr, &va) || !elf_dyn_find(img, tag_size, size) || *size == 0)
		return 0; /* absent or empty */
	if (*size % entsize) {
		seterr(err, errsz, "%s size %llu is not a multiple of the entry size %llu", what, LLU(*size), LLU(entsize));
		return -1;
	}
	if (!elf_vaddr_to_off(img, va, *size, &off)) {
		seterr(err, errsz, "%s [0x%llx, +0x%llx) is not inside a file-backed segment", what, LLU(va), LLU(*size));
		return -1;
	}
	*tbl = img->data + off;
	return 0;
}

static int do_rela(const struct elf_image *img, uint64_t bias, const uint8_t *tbl, uint64_t size,
		   struct reloc_stats *st, char *err, size_t errsz)
{
	for (uint64_t i = 0; i < size / sizeof(struct rela); i++) {
		struct rela r;
		uint32_t type, sym;
		memcpy(&r, tbl + i * sizeof r, sizeof r);
		type = (uint32_t)r.info;
		sym = (uint32_t)(r.info >> 32);
		if (type == R_X86_64_NONE) {
			st->none++;
			continue;
		}
		if (type != R_X86_64_RELATIVE) {
			const char *name = reloc_type_name(type);
			seterr(err, errsz,
			       "unsupported relocation %s (type %u) at offset 0x%llx: it needs symbol resolution, TLS or IFUNC support (milestone M4)",
			       name ? name : "?", type, LLU(r.offset));
			return -1;
		}
		if (sym != 0) {
			seterr(err, errsz, "R_X86_64_RELATIVE at offset 0x%llx refers to symbol %u", LLU(r.offset), sym);
			return -1;
		}
		if (patch64(img, bias, r.offset, bias + (uint64_t)r.addend, false, err, errsz) < 0)
			return -1;
		st->relative++;
	}
	return 0;
}

/* DT_RELR: even entries are addresses to relocate; odd entries are bitmaps for the next 63 words. */
static int do_relr(const struct elf_image *img, uint64_t bias, const uint8_t *tbl, uint64_t size,
		   struct reloc_stats *st, char *err, size_t errsz)
{
	uint64_t where = 0;
	bool have = false;

	for (uint64_t i = 0; i < size / 8; i++) {
		uint64_t e;
		memcpy(&e, tbl + i * 8, 8);
		if ((e & 1) == 0) {
			if (patch64(img, bias, e, bias, true, err, errsz) < 0)
				return -1;
			st->relr++;
			if (__builtin_add_overflow(e, 8, &where)) {
				seterr(err, errsz, "RELR address 0x%llx wraps around", LLU(e));
				return -1;
			}
			have = true;
		} else {
			uint64_t bits = e >> 1;
			if (!have) {
				seterr(err, errsz, "RELR bitmap entry before any address entry");
				return -1;
			}
			for (uint64_t k = 0; bits; bits >>= 1, k++) {
				uint64_t addr;
				if (!(bits & 1))
					continue;
				if (__builtin_add_overflow(where, k * 8, &addr) ||
				    patch64(img, bias, addr, bias, true, err, errsz) < 0) {
					if (err && !err[0])
						seterr(err, errsz, "RELR bitmap runs past the address space");
					return -1;
				}
				st->relr++;
			}
			if (__builtin_add_overflow(where, 63 * 8, &where)) {
				seterr(err, errsz, "RELR bitmap runs past the address space");
				return -1;
			}
		}
	}
	return 0;
}

static int protect_relro(const struct elf_image *img, uint64_t bias, bool verbose, struct reloc_stats *st, char *err,
			 size_t errsz)
{
	long pg = sysconf(_SC_PAGESIZE);
	uint64_t page = pg > 0 ? (uint64_t)pg : 4096;

	for (size_t i = 0; i < img->eh.e_phnum; i++) {
		const Elf64_Phdr *p = &img->ph[i];
		uint64_t start, end;
		if (p->p_type != PT_GNU_RELRO || p->p_memsz == 0)
			continue;
		if (!mem_seg(img, p->p_vaddr, p->p_memsz)) {
			seterr(err, errsz, "PT_GNU_RELRO [0x%llx, +0x%llx) is not inside a loaded segment", LLU(p->p_vaddr),
			       LLU(p->p_memsz));
			return -1;
		}
		start = (bias + p->p_vaddr) & ~(page - 1);
		end = (bias + p->p_vaddr + p->p_memsz) & ~(page - 1); /* like ld.so: only whole pages */
		if (end <= start)
			continue;
		if (mprotect((void *)(uintptr_t)start, (size_t)(end - start), PROT_READ) < 0) {
			seterr(err, errsz, "cannot make RELRO [0x%llx, 0x%llx) read-only", LLU(start), LLU(end));
			return -1;
		}
		st->relro = true;
		if (verbose)
			fprintf(stderr, "  relro   [0x%llx, 0x%llx) r--\n", LLU(start), LLU(end));
	}
	return 0;
}

int reloc_apply(const struct elf_image *img, uint64_t bias, bool do_relro, bool verbose, struct reloc_stats *st,
		char *err, size_t errsz)
{
	const uint8_t *tbl;
	uint64_t size, v;

	memset(st, 0, sizeof *st);
	if (err && errsz)
		err[0] = '\0';
	if (!img->dynamic_ph) {
		seterr(err, errsz, "no PT_DYNAMIC: nothing describes the relocations of this program");
		return -1;
	}
	if (elf_dyn_find(img, DT_REL, &v) && elf_dyn_find(img, DT_RELSZ, &v) && v != 0) {
		seterr(err, errsz, "DT_REL (relocations without addend) are not used on x86-64");
		return -1;
	}
	if (elf_dyn_find(img, DT_RELAENT, &v) && v != sizeof(struct rela)) {
		seterr(err, errsz, "DT_RELAENT is %llu, expected %zu", LLU(v), sizeof(struct rela));
		return -1;
	}
	if (elf_dyn_find(img, DT_RELRENT, &v) && v != 8) {
		seterr(err, errsz, "DT_RELRENT is %llu, expected 8", LLU(v));
		return -1;
	}
	if (elf_dyn_find(img, DT_PLTREL, &v) && v != DT_RELA) {
		seterr(err, errsz, "DT_PLTREL is %llu: only RELA-style PLT relocations exist on x86-64", LLU(v));
		return -1;
	}

	if (find_table(img, DT_RELA, DT_RELASZ, sizeof(struct rela), "DT_RELA", &tbl, &size, err, errsz) < 0 ||
	    (tbl && do_rela(img, bias, tbl, size, st, err, errsz) < 0))
		return -1;
	if (find_table(img, DT_JMPREL, DT_PLTRELSZ, sizeof(struct rela), "DT_JMPREL", &tbl, &size, err, errsz) < 0 ||
	    (tbl && do_rela(img, bias, tbl, size, st, err, errsz) < 0))
		return -1;
	if (find_table(img, DT_RELR, DT_RELRSZ, 8, "DT_RELR", &tbl, &size, err, errsz) < 0 ||
	    (tbl && do_relr(img, bias, tbl, size, st, err, errsz) < 0))
		return -1;

	if (verbose)
		fprintf(stderr, "  reloc   %zu RELATIVE + %zu RELR applied (%zu NONE skipped), bias 0x%llx\n", st->relative,
			st->relr, st->none, LLU(bias));
	if (do_relro)
		return protect_relro(img, bias, verbose, st, err, errsz);
	return 0;
}
