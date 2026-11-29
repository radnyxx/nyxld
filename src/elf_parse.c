#include "elf_parse.h"

#include <stdarg.h>
#include <stdlib.h>
#include <string.h>

/* ---- diagnostics ---------------------------------------------------------- */

static int fail(struct elf_diag *d, enum elf_err e, const char *fmt, ...)
{
	if (d) {
		va_list ap;
		d->err = e;
		va_start(ap, fmt);
		vsnprintf(d->msg, sizeof d->msg, fmt, ap);
		va_end(ap);
	}
	return (int)e;
}

static void warn(struct elf_diag *d, const char *fmt, ...)
{
	va_list ap;
	if (!d)
		return;
	if (d->nwarn >= ELF_MAX_WARN) {
		d->warn_dropped++;
		return;
	}
	va_start(ap, fmt);
	vsnprintf(d->warn[d->nwarn++], sizeof d->warn[0], fmt, ap);
	va_end(ap);
}

#define LLU(x) ((unsigned long long)(x))

/* off+len <= total, without overflowing */
static bool range_ok(uint64_t total, uint64_t off, uint64_t len)
{
	return off <= total && len <= total - off;
}

/* ---- names ---------------------------------------------------------------- */

const char *elf_err_name(enum elf_err e)
{
	switch (e) {
	case ELF_OK: return "ok";
	case ELF_E_TOO_SMALL: return "too-small";
	case ELF_E_MAGIC: return "bad-magic";
	case ELF_E_CLASS: return "bad-class";
	case ELF_E_DATA: return "bad-endianness";
	case ELF_E_VERSION: return "bad-version";
	case ELF_E_UNSUPPORTED: return "unsupported";
	case ELF_E_PHENT: return "bad-phentsize";
	case ELF_E_PHRANGE: return "phdr-table-out-of-file";
	case ELF_E_SEGRANGE: return "segment-out-of-file";
	case ELF_E_LOAD: return "bad-load-segment";
	case ELF_E_ALIGN: return "bad-alignment";
	case ELF_E_OVERLAP: return "overlapping-segments";
	case ELF_E_DUP: return "duplicate-segment";
	case ELF_E_INTERP: return "bad-interpreter";
	case ELF_E_DYNAMIC: return "bad-dynamic";
	case ELF_E_NOMEM: return "out-of-memory";
	case ELF_E_TYPE: return "not-loadable-type";
	case ELF_E_MACHINE: return "wrong-machine";
	case ELF_E_NOLOAD: return "no-load-segments";
	case ELF_E_ENTRY: return "bad-entry-point";
	}
	return "unknown";
}

const char *elf_type_name(uint16_t t)
{
	switch (t) {
	case ET_NONE: return "NONE";
	case ET_REL: return "REL (relocatable)";
	case ET_EXEC: return "EXEC (fixed-address executable)";
	case ET_DYN: return "DYN (shared object / PIE)";
	case ET_CORE: return "CORE";
	}
	return "UNKNOWN";
}

const char *elf_machine_name(uint16_t m)
{
	switch (m) {
	case EM_NONE: return "none";
	case EM_386: return "Intel 80386";
	case EM_MIPS: return "MIPS";
	case EM_PPC64: return "PowerPC64";
	case EM_S390: return "IBM S/390";
	case EM_ARM: return "ARM";
	case EM_X86_64: return "x86-64";
	case EM_AARCH64: return "AArch64";
	case EM_RISCV: return "RISC-V";
	case EM_LOONGARCH: return "LoongArch";
	}
	return "unknown";
}

const char *elf_pt_name(uint32_t t)
{
	switch (t) {
	case PT_NULL: return "NULL";
	case PT_LOAD: return "LOAD";
	case PT_DYNAMIC: return "DYNAMIC";
	case PT_INTERP: return "INTERP";
	case PT_NOTE: return "NOTE";
	case PT_SHLIB: return "SHLIB";
	case PT_PHDR: return "PHDR";
	case PT_TLS: return "TLS";
	case PT_GNU_EH_FRAME: return "GNU_EH_FRAME";
	case PT_GNU_STACK: return "GNU_STACK";
	case PT_GNU_RELRO: return "GNU_RELRO";
	case PT_GNU_PROPERTY: return "GNU_PROPERTY";
	}
	return "UNKNOWN";
}

const char *elf_dt_name(int64_t t)
{
	switch (t) {
	case DT_NULL: return "NULL";
	case DT_NEEDED: return "NEEDED";
	case DT_PLTRELSZ: return "PLTRELSZ";
	case DT_PLTGOT: return "PLTGOT";
	case DT_HASH: return "HASH";
	case DT_STRTAB: return "STRTAB";
	case DT_SYMTAB: return "SYMTAB";
	case DT_RELA: return "RELA";
	case DT_RELASZ: return "RELASZ";
	case DT_RELAENT: return "RELAENT";
	case DT_STRSZ: return "STRSZ";
	case DT_SYMENT: return "SYMENT";
	case DT_INIT: return "INIT";
	case DT_FINI: return "FINI";
	case DT_SONAME: return "SONAME";
	case DT_RPATH: return "RPATH";
	case DT_SYMBOLIC: return "SYMBOLIC";
	case DT_REL: return "REL";
	case DT_RELSZ: return "RELSZ";
	case DT_RELENT: return "RELENT";
	case DT_PLTREL: return "PLTREL";
	case DT_DEBUG: return "DEBUG";
	case DT_TEXTREL: return "TEXTREL";
	case DT_JMPREL: return "JMPREL";
	case DT_BIND_NOW: return "BIND_NOW";
	case DT_INIT_ARRAY: return "INIT_ARRAY";
	case DT_FINI_ARRAY: return "FINI_ARRAY";
	case DT_INIT_ARRAYSZ: return "INIT_ARRAYSZ";
	case DT_FINI_ARRAYSZ: return "FINI_ARRAYSZ";
	case DT_RUNPATH: return "RUNPATH";
	case DT_FLAGS: return "FLAGS";
	case DT_PREINIT_ARRAY: return "PREINIT_ARRAY";
	case DT_PREINIT_ARRAYSZ: return "PREINIT_ARRAYSZ";
	case DT_RELRSZ: return "RELRSZ";
	case DT_RELR: return "RELR";
	case DT_RELRENT: return "RELRENT";
	case DT_GNU_HASH: return "GNU_HASH";
	case DT_VERSYM: return "VERSYM";
	case DT_RELACOUNT: return "RELACOUNT";
	case DT_RELCOUNT: return "RELCOUNT";
	case DT_FLAGS_1: return "FLAGS_1";
	case DT_VERDEF: return "VERDEF";
	case DT_VERDEFNUM: return "VERDEFNUM";
	case DT_VERNEED: return "VERNEED";
	case DT_VERNEEDNUM: return "VERNEEDNUM";
	}
	return NULL;
}

/* ---- address translation and dynamic-section access --------------------- */

bool elf_vaddr_to_off(const struct elf_image *img, uint64_t vaddr, uint64_t len, uint64_t *off)
{
	for (size_t i = 0; i < img->eh.e_phnum && img->ph; i++) {
		const Elf64_Phdr *p = &img->ph[i];
		if (p->p_type != PT_LOAD)
			continue;
		if (vaddr >= p->p_vaddr && len <= p->p_filesz && vaddr - p->p_vaddr <= p->p_filesz - len) {
			*off = p->p_offset + (vaddr - p->p_vaddr);
			return true;
		}
	}
	return false;
}

bool elf_dyn_get(const struct elf_image *img, size_t i, Elf64_Dyn *out)
{
	if (!img->dynamic_ph || i >= img->ndyn)
		return false;
	memcpy(out, img->data + img->dynamic_ph->p_offset + i * sizeof *out, sizeof *out);
	return true;
}

bool elf_dyn_find(const struct elf_image *img, int64_t tag, uint64_t *val)
{
	Elf64_Dyn e;
	for (size_t i = 0; elf_dyn_get(img, i, &e); i++) {
		if (e.d_tag == tag) {
			*val = e.d_val;
			return true;
		}
	}
	return false;
}

const char *elf_dyn_str(const struct elf_image *img, uint64_t stroff)
{
	if (!img->strtab || stroff >= img->strsz)
		return NULL;
	if (!memchr(img->strtab + stroff, 0, img->strsz - stroff))
		return NULL;
	return img->strtab + stroff;
}

static int parse_dynamic(struct elf_image *img, struct elf_diag *d)
{
	const Elf64_Phdr *p = img->dynamic_ph;
	uint64_t off, strtab, strsz;
	size_t n, i;

	if (p->p_filesz % sizeof(Elf64_Dyn))
		return fail(d, ELF_E_DYNAMIC, "PT_DYNAMIC size 0x%llx is not a multiple of %zu", LLU(p->p_filesz),
			    sizeof(Elf64_Dyn));
	n = (size_t)(p->p_filesz / sizeof(Elf64_Dyn));
	for (i = 0; i < n; i++) {
		Elf64_Dyn e;
		memcpy(&e, img->data + p->p_offset + i * sizeof e, sizeof e);
		if (e.d_tag == DT_NULL) {
			img->dyn_terminated = true;
			break;
		}
	}
	img->ndyn = i;
	if (!img->dyn_terminated)
		warn(d, "PT_DYNAMIC has no DT_NULL terminator");
	if (!elf_vaddr_to_off(img, p->p_vaddr, p->p_filesz, &off))
		warn(d, "PT_DYNAMIC is not inside a file-backed PT_LOAD segment");

	if (elf_dyn_find(img, DT_STRTAB, &strtab)) {
		if (!elf_dyn_find(img, DT_STRSZ, &strsz))
			warn(d, "DT_STRTAB without DT_STRSZ: string lookups disabled");
		else if (!elf_vaddr_to_off(img, strtab, strsz, &off))
			warn(d, "DT_STRTAB [0x%llx, +0x%llx) is not inside a file-backed PT_LOAD: string lookups disabled",
			     LLU(strtab), LLU(strsz));
		else {
			img->strtab = (const char *)img->data + off;
			img->strsz = strsz;
			if (strsz && img->strtab[strsz - 1] != '\0')
				warn(d, "dynamic string table is not NUL-terminated");
		}
	}
	return ELF_OK;
}

/* ---- the parser ------------------------------------------------------------ */

static int parse(const uint8_t *data, size_t size, struct elf_image *img, struct elf_diag *d)
{
	const Elf64_Ehdr *eh;
	size_t loads[ELF_MAX_LOADS];
	size_t nload = 0, first_load = SIZE_MAX, interp_idx = SIZE_MAX, phdr_idx = SIZE_MAX;
	bool warned_order = false;

	if (size < EI_NIDENT)
		return fail(d, ELF_E_TOO_SMALL, "file is %zu bytes: too small to be an ELF file", size);
	if (memcmp(data, "\x7f"
			 "ELF",
		   4) != 0)
		return fail(d, ELF_E_MAGIC, "not an ELF file (magic is %02x %02x %02x %02x)", data[0], data[1],
			    data[2], data[3]);
	if (data[EI_CLASS] == ELFCLASS32)
		return fail(d, ELF_E_CLASS, "32-bit ELF (ELFCLASS32): nyxld supports 64-bit only");
	if (data[EI_CLASS] != ELFCLASS64)
		return fail(d, ELF_E_CLASS, "invalid ELF class %u", data[EI_CLASS]);
	if (data[EI_DATA] == ELFDATA2MSB)
		return fail(d, ELF_E_DATA, "big-endian ELF: nyxld supports little-endian only");
	if (data[EI_DATA] != ELFDATA2LSB)
		return fail(d, ELF_E_DATA, "invalid ELF data encoding %u", data[EI_DATA]);
	if (data[EI_VERSION] != 1)
		return fail(d, ELF_E_VERSION, "unsupported ELF identification version %u", data[EI_VERSION]);
	if (size < sizeof(Elf64_Ehdr))
		return fail(d, ELF_E_TOO_SMALL, "file is %zu bytes: shorter than the 64-byte ELF header", size);

	memcpy(&img->eh, data, sizeof img->eh);
	eh = &img->eh;
	if (eh->e_version != 1)
		return fail(d, ELF_E_VERSION, "unsupported ELF version %u", eh->e_version);
	if (eh->e_ehsize != sizeof(Elf64_Ehdr))
		warn(d, "e_ehsize is %u, expected %zu", eh->e_ehsize, sizeof(Elf64_Ehdr));

	if (eh->e_phnum == 0)
		return ELF_OK; /* valid (e.g. relocatable objects); loadability is checked separately */
	if (eh->e_phnum == PN_XNUM)
		return fail(d, ELF_E_UNSUPPORTED, "extended program header numbering (PN_XNUM) is not supported");
	if (eh->e_phentsize != sizeof(Elf64_Phdr))
		return fail(d, ELF_E_PHENT, "e_phentsize is %u, expected %zu", eh->e_phentsize, sizeof(Elf64_Phdr));
	{
		uint64_t phbytes = (uint64_t)eh->e_phnum * sizeof(Elf64_Phdr);
		if (!range_ok(size, eh->e_phoff, phbytes))
			return fail(d, ELF_E_PHRANGE,
				    "program header table [0x%llx, +0x%llx) lies outside the file (size 0x%zx)",
				    LLU(eh->e_phoff), LLU(phbytes), size);
		img->ph = calloc(eh->e_phnum, sizeof *img->ph);
		if (!img->ph)
			return fail(d, ELF_E_NOMEM, "out of memory");
		memcpy(img->ph, data + eh->e_phoff, (size_t)phbytes);
	}

	for (size_t i = 0; i < eh->e_phnum; i++) {
		const Elf64_Phdr *p = &img->ph[i];

		if (p->p_type == PT_NULL)
			continue;
		if (!range_ok(size, p->p_offset, p->p_filesz))
			return fail(d, ELF_E_SEGRANGE,
				    "program header %zu (%s): file range [0x%llx, +0x%llx) is outside the file (size 0x%zx)",
				    i, elf_pt_name(p->p_type), LLU(p->p_offset), LLU(p->p_filesz), size);

		switch (p->p_type) {
		case PT_LOAD: {
			uint64_t end;
			if (nload == ELF_MAX_LOADS)
				return fail(d, ELF_E_LOAD, "more than %d PT_LOAD segments", ELF_MAX_LOADS);
			if (p->p_filesz > p->p_memsz)
				return fail(d, ELF_E_LOAD, "PT_LOAD %zu: file size 0x%llx exceeds memory size 0x%llx", i,
					    LLU(p->p_filesz), LLU(p->p_memsz));
			if (p->p_memsz > ELF_MAX_SEG_MEM)
				return fail(d, ELF_E_LOAD, "PT_LOAD %zu: memory size 0x%llx is unreasonably large", i,
					    LLU(p->p_memsz));
			if (__builtin_add_overflow(p->p_vaddr, p->p_memsz, &end))
				return fail(d, ELF_E_LOAD,
					    "PT_LOAD %zu: [0x%llx, +0x%llx) wraps around the address space", i,
					    LLU(p->p_vaddr), LLU(p->p_memsz));
			if (p->p_align > 1) {
				if (p->p_align & (p->p_align - 1))
					return fail(d, ELF_E_ALIGN, "PT_LOAD %zu: alignment 0x%llx is not a power of two",
						    i, LLU(p->p_align));
				if (p->p_align > ELF_MAX_ALIGN)
					return fail(d, ELF_E_ALIGN, "PT_LOAD %zu: alignment 0x%llx is unreasonably large",
						    i, LLU(p->p_align));
				if ((p->p_vaddr & (p->p_align - 1)) != (p->p_offset & (p->p_align - 1)))
					return fail(d, ELF_E_ALIGN,
						    "PT_LOAD %zu: vaddr 0x%llx and file offset 0x%llx are not congruent modulo alignment 0x%llx",
						    i, LLU(p->p_vaddr), LLU(p->p_offset), LLU(p->p_align));
			}
			if (p->p_memsz == 0)
				warn(d, "PT_LOAD %zu is empty (memory size 0)", i);
			for (size_t k = 0; k < nload; k++) {
				const Elf64_Phdr *q = &img->ph[loads[k]];
				if (q->p_memsz && p->p_memsz && p->p_vaddr < q->p_vaddr + q->p_memsz &&
				    q->p_vaddr < end)
					return fail(d, ELF_E_OVERLAP,
						    "PT_LOAD %zu [0x%llx, 0x%llx) overlaps PT_LOAD %zu [0x%llx, 0x%llx) in memory",
						    i, LLU(p->p_vaddr), LLU(end), loads[k], LLU(q->p_vaddr),
						    LLU(q->p_vaddr + q->p_memsz));
			}
			if (nload && !warned_order && p->p_vaddr < img->ph[loads[nload - 1]].p_vaddr) {
				warn(d, "PT_LOAD segments are not sorted by virtual address (the ELF spec requires ascending order)");
				warned_order = true;
			}
			loads[nload++] = i;
			if (first_load == SIZE_MAX)
				first_load = i;
			break;
		}
		case PT_INTERP:
			if (img->interp_ph)
				return fail(d, ELF_E_DUP, "more than one PT_INTERP");
			if (p->p_filesz < 2 || p->p_filesz > 4096)
				return fail(d, ELF_E_INTERP, "PT_INTERP size %llu is outside [2, 4096]", LLU(p->p_filesz));
			{
				const char *s = (const char *)data + p->p_offset;
				if (s[p->p_filesz - 1] != '\0')
					return fail(d, ELF_E_INTERP, "PT_INTERP path is not NUL-terminated");
				if (strnlen(s, (size_t)p->p_filesz) != p->p_filesz - 1)
					return fail(d, ELF_E_INTERP, "PT_INTERP path contains an embedded NUL");
				img->interp = s;
			}
			img->interp_ph = p;
			interp_idx = i;
			break;
		case PT_DYNAMIC:
			if (img->dynamic_ph)
				return fail(d, ELF_E_DUP, "more than one PT_DYNAMIC");
			img->dynamic_ph = p;
			break;
		case PT_PHDR:
			if (img->phdr_ph)
				return fail(d, ELF_E_DUP, "more than one PT_PHDR");
			img->phdr_ph = p;
			phdr_idx = i;
			break;
		case PT_TLS:
			if (img->tls_ph)
				return fail(d, ELF_E_DUP, "more than one PT_TLS");
			if (p->p_filesz > p->p_memsz)
				return fail(d, ELF_E_LOAD, "PT_TLS: file size 0x%llx exceeds memory size 0x%llx",
					    LLU(p->p_filesz), LLU(p->p_memsz));
			if (p->p_align > 1 && (p->p_align & (p->p_align - 1)))
				return fail(d, ELF_E_ALIGN, "PT_TLS: alignment 0x%llx is not a power of two",
					    LLU(p->p_align));
			img->tls_ph = p;
			break;
		case PT_GNU_STACK:
			if (i > 0) { /* only warn on a repeat */
				for (size_t k = 0; k < i; k++)
					if (img->ph[k].p_type == PT_GNU_STACK) {
						warn(d, "more than one PT_GNU_STACK");
						break;
					}
			}
			break;
		default:
			break;
		}
	}

	if (interp_idx != SIZE_MAX && first_load != SIZE_MAX && interp_idx > first_load)
		warn(d, "PT_INTERP comes after the first PT_LOAD (the ELF spec requires it before)");
	if (phdr_idx != SIZE_MAX && first_load != SIZE_MAX && phdr_idx > first_load)
		warn(d, "PT_PHDR comes after the first PT_LOAD (the ELF spec requires it before)");

	if (img->dynamic_ph)
		return parse_dynamic(img, d);
	return ELF_OK;
}

void elf_free(struct elf_image *img)
{
	free(img->ph);
	memset(img, 0, sizeof *img);
}

int elf_parse(const uint8_t *data, size_t size, struct elf_image *img, struct elf_diag *diag)
{
	int rc;
	memset(img, 0, sizeof *img);
	if (diag)
		memset(diag, 0, sizeof *diag);
	img->data = data;
	img->size = size;
	rc = parse(data, size, img, diag);
	if (rc != ELF_OK)
		elf_free(img);
	return rc;
}

/* ---- loadability ------------------------------------------------------------ */

int elf_check_loadable(const struct elf_image *img, struct elf_diag *d)
{
	const Elf64_Ehdr *eh = &img->eh;
	bool have_load = false, entry_ok = false;

	if (eh->e_type != ET_EXEC && eh->e_type != ET_DYN)
		return fail(d, ELF_E_TYPE, "e_type is %s: only EXEC and DYN files can be loaded", elf_type_name(eh->e_type));
	if (eh->e_machine != EM_X86_64)
		return fail(d, ELF_E_MACHINE, "built for %s (%u): this loader runs x86-64 programs",
			    elf_machine_name(eh->e_machine), eh->e_machine);
	for (size_t i = 0; i < eh->e_phnum; i++) {
		const Elf64_Phdr *p = &img->ph[i];
		if (p->p_type != PT_LOAD)
			continue;
		have_load = true;
		if ((p->p_flags & PF_X) && eh->e_entry >= p->p_vaddr && eh->e_entry - p->p_vaddr < p->p_memsz)
			entry_ok = true;
	}
	if (!have_load)
		return fail(d, ELF_E_NOLOAD, "no PT_LOAD segments: nothing to map");
	if (!entry_ok)
		return fail(d, ELF_E_ENTRY, "entry point 0x%llx is not inside an executable PT_LOAD segment",
			    LLU(eh->e_entry));

	if (img->interp)
		warn(d, "dynamically linked (interpreter %s): needs dynamic-linking support (milestone M4)", img->interp);
	for (size_t i = 0; i < eh->e_phnum; i++) {
		const Elf64_Phdr *p = &img->ph[i];
		if (p->p_type == PT_GNU_STACK && (p->p_flags & PF_X)) {
			warn(d, "PT_GNU_STACK requests an executable stack");
			break;
		}
	}
	return ELF_OK;
}
