#define _GNU_SOURCE
#include "loader.h"

#include <errno.h>
#include <stdarg.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <unistd.h>

#include "reloc.h"
#include "stack.h"

#ifndef MAP_FIXED_NOREPLACE
#define MAP_FIXED_NOREPLACE 0x100000
#endif
#ifndef MAP_STACK
#define MAP_STACK 0x20000
#endif

/* <sys/auxv.h> would pull in the system <elf.h>, which clashes with include/elf_defs.h */
extern unsigned long getauxval(unsigned long type);

#define USER_VA_END 0x00007ffffffff000ULL /* top of the 47-bit user address space, page aligned */
#define STACK_SIZE (8u << 20)
#define MAX_AUX 32
#define PIE_MAX_SPAN (1ULL << 40) /* sanity bound on the size of a PIE image */
#define LLU(x) ((unsigned long long)(x))

extern void nyxld_enter(uint64_t entry, uint64_t sp) __attribute__((noreturn));

static void seterr(char *err, size_t n, const char *fmt, ...)
{
	va_list ap;
	if (!err || !n)
		return;
	va_start(ap, fmt);
	vsnprintf(err, n, fmt, ap);
	va_end(ap);
}

static uint64_t page_size(void)
{
	long p = sysconf(_SC_PAGESIZE);
	return p > 0 ? (uint64_t)p : 4096;
}

static uint64_t round_up(uint64_t v, uint64_t page) { return (v + page - 1) & ~(page - 1); }

static int prot_of(uint32_t flags)
{
	return ((flags & PF_R) ? PROT_READ : 0) | ((flags & PF_W) ? PROT_WRITE : 0) | ((flags & PF_X) ? PROT_EXEC : 0);
}

static const char *prot_str(int p, char buf[4])
{
	buf[0] = (p & PROT_READ) ? 'r' : '-';
	buf[1] = (p & PROT_WRITE) ? 'w' : '-';
	buf[2] = (p & PROT_EXEC) ? 'x' : '-';
	buf[3] = '\0';
	return buf;
}

/* ---- policy -------------------------------------------------------------- */

int loader_check_runnable(const struct elf_image *img, char *err, size_t errsz)
{
	struct elf_diag d;
	int rc;

	memset(&d, 0, sizeof d);
	rc = elf_check_loadable(img, &d);
	if (rc != ELF_OK) {
		seterr(err, errsz, "%s", d.msg);
		return rc;
	}
	if (img->interp) {
		seterr(err, errsz, "dynamically linked programs (interpreter %s) are not supported yet (milestone M4)",
		       img->interp);
		return ELF_E_TYPE;
	}
	if (img->eh.e_type == ET_DYN) {
		uint64_t page = page_size();
		for (size_t i = 0; i < img->eh.e_phnum; i++) {
			const Elf64_Phdr *p = &img->ph[i];
			if (p->p_type == PT_LOAD && p->p_memsz && (p->p_vaddr & ~(page - 1)) == 0)
				return ELF_OK;
		}
		seterr(err, errsz, "position-independent image whose lowest segment is not at address 0 is not supported");
		return ELF_E_LOAD;
	}
	return ELF_OK;
}

bool loader_phdr_vaddr(const struct elf_image *img, uint64_t *vaddr)
{
	uint64_t tbl = (uint64_t)img->eh.e_phnum * sizeof(Elf64_Phdr), off;

	/* PT_PHDR is authoritative, but only if it really lands inside a mapped segment */
	if (img->phdr_ph && elf_vaddr_to_off(img, img->phdr_ph->p_vaddr, tbl, &off)) {
		*vaddr = img->phdr_ph->p_vaddr;
		return true;
	}
	/* otherwise: is the table inside the file-backed part of some PT_LOAD? */
	for (size_t i = 0; i < img->eh.e_phnum; i++) {
		const Elf64_Phdr *p = &img->ph[i];
		if (p->p_type == PT_LOAD && p->p_offset <= img->eh.e_phoff && tbl <= p->p_filesz &&
		    img->eh.e_phoff - p->p_offset <= p->p_filesz - tbl) {
			*vaddr = p->p_vaddr + (img->eh.e_phoff - p->p_offset);
			return true;
		}
	}
	return false;
}

/* ---- mapping ------------------------------------------------------------- */

/* replace=false: never overwrite an existing mapping. replace=true: overlay our own PROT_NONE reservation. */
static int fixed_map(uint64_t addr, uint64_t len, int prot, int flags, int fd, uint64_t off, bool replace)
{
	void *r = mmap((void *)(uintptr_t)addr, (size_t)len, prot, flags | (replace ? MAP_FIXED : MAP_FIXED_NOREPLACE), fd,
		       (off_t)off);
	if (r == MAP_FAILED)
		return -1;
	if ((uint64_t)(uintptr_t)r != addr) { /* kernels without MAP_FIXED_NOREPLACE treat it as a hint */
		munmap(r, (size_t)len);
		errno = EEXIST;
		return -1;
	}
	return 0;
}

#define FAIL(...)                                                           \
	do {                                                                \
		int e_ = errno;                                             \
		seterr(err, errsz, __VA_ARGS__);                            \
		if (e_) {                                                   \
			size_t l_ = strlen(err);                            \
			snprintf(err + l_, errsz - l_, ": %s", strerror(e_)); \
		}                                                           \
		goto fail;                                                  \
	} while (0)

static int map_segment(const struct elf_image *img, size_t idx, uint64_t bias, bool replace, int fd,
		       const struct load_opts *o, uint64_t page, char *err, size_t errsz)
{
	const Elf64_Phdr *p = &img->ph[idx];
	uint64_t va = p->p_vaddr + bias, fs = p->p_filesz, ms = p->p_memsz, off = p->p_offset;
	uint64_t ps = va & ~(page - 1), poff = va - ps;
	uint64_t file_end = va + fs, file_pend = round_up(file_end, page);
	uint64_t mem_end = va + ms, mem_pend = round_up(mem_end, page);
	uint64_t anon_start = fs > 0 ? file_pend : ps;
	int prot = prot_of(p->p_flags);
	bool have_file = false, have_anon = false;
	char pb[4];

	if (ms == 0)
		return 0;

	if (fs > 0) {
		bool tail = ms > fs && (file_end & (page - 1)) != 0; /* bss starts inside a file page */
		bool use_file = !o->copy && fd >= 0 && (off % page) == poff;
		int initial = prot;

		if (use_file) {
			if (tail)
				initial |= PROT_WRITE; /* so we can zero the rest of that page */
			if (fixed_map(ps, file_pend - ps, initial, MAP_PRIVATE, fd, off - poff, replace) < 0)
				FAIL("cannot map segment %zu at [0x%llx, 0x%llx)", idx, LLU(ps), LLU(file_pend));
			have_file = true;
			if (o->verbose)
				fprintf(stderr, "  mmap    [0x%llx, 0x%llx) %s  file offset 0x%llx\n", LLU(ps), LLU(file_pend),
					prot_str(initial, pb), LLU(off - poff));
			if (tail) {
				uint64_t zend = mem_end < file_pend ? mem_end : file_pend;
				memset((void *)(uintptr_t)file_end, 0, (size_t)(zend - file_end));
				if (o->verbose)
					fprintf(stderr, "  zero    [0x%llx, 0x%llx)  (rest of the last file page)\n", LLU(file_end),
						LLU(zend));
			}
		} else {
			initial = PROT_READ | PROT_WRITE;
			if (fixed_map(ps, file_pend - ps, initial, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, replace) < 0)
				FAIL("cannot map segment %zu at [0x%llx, 0x%llx)", idx, LLU(ps), LLU(file_pend));
			have_file = true;
			memcpy((void *)(uintptr_t)va, img->data + off, (size_t)fs); /* fresh anonymous pages are already zero */
			if (o->verbose)
				fprintf(stderr, "  copy    %llu bytes from file offset 0x%llx -> 0x%llx  (pages [0x%llx, 0x%llx))\n",
					LLU(fs), LLU(off), LLU(va), LLU(ps), LLU(file_pend));
		}
		if (initial != prot) {
			if (mprotect((void *)(uintptr_t)ps, (size_t)(file_pend - ps), prot) < 0)
				FAIL("cannot set protection of [0x%llx, 0x%llx)", LLU(ps), LLU(file_pend));
			if (o->verbose)
				fprintf(stderr, "  protect [0x%llx, 0x%llx) %s\n", LLU(ps), LLU(file_pend), prot_str(prot, pb));
		}
	}

	if (anon_start < mem_pend) {
		if (fixed_map(anon_start, mem_pend - anon_start, prot, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0, replace) < 0)
			FAIL("cannot map bss of segment %zu at [0x%llx, 0x%llx)", idx, LLU(anon_start), LLU(mem_pend));
		have_anon = true;
		if (o->verbose)
			fprintf(stderr, "  anon    [0x%llx, 0x%llx) %s  (bss)\n", LLU(anon_start), LLU(mem_pend),
				prot_str(prot, pb));
	}
	return 0;

fail:
	if (have_anon)
		munmap((void *)(uintptr_t)anon_start, (size_t)(mem_pend - anon_start));
	if (have_file)
		munmap((void *)(uintptr_t)ps, (size_t)(file_pend - ps));
	return -1;
}

void loader_unmap(const struct elf_image *img, const struct loaded *ld)
{
	uint64_t page = page_size();

	if (ld->pie) {
		munmap((void *)(uintptr_t)ld->bias, (size_t)ld->span);
		return;
	}
	for (size_t i = 0; i < img->eh.e_phnum; i++) {
		const Elf64_Phdr *p = &img->ph[i];
		if (p->p_type == PT_LOAD && p->p_memsz)
			munmap((void *)(uintptr_t)(p->p_vaddr & ~(page - 1)),
			       (size_t)(round_up(p->p_vaddr + p->p_memsz, page) - (p->p_vaddr & ~(page - 1))));
	}
}

/* Reserve [bias, bias + span) as PROT_NONE so nothing else can land in the gaps between segments. */
static int reserve_pie(const struct load_opts *o, uint64_t span, uint64_t align, uint64_t *bias, char *err,
		       size_t errsz)
{
	const int flags = MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE;

	if (o->base) {
		if (o->base & (align - 1)) {
			seterr(err, errsz, "--base 0x%llx is not aligned to the image's alignment (0x%llx)", LLU(o->base),
			       LLU(align));
			return -1;
		}
		if (fixed_map(o->base, span, PROT_NONE, flags, -1, 0, false) < 0) {
			seterr(err, errsz, "cannot reserve [0x%llx, 0x%llx) at the requested base: %s", LLU(o->base),
			       LLU(o->base + span), strerror(errno));
			return -1;
		}
		*bias = o->base;
	} else {
		/* over-allocate by `align` so the bias can be rounded up, then trim the slack */
		uint64_t len = span + align, rs, end;
		void *r = mmap(NULL, (size_t)len, PROT_NONE, flags, -1, 0);
		if (r == MAP_FAILED) {
			seterr(err, errsz, "cannot reserve 0x%llx bytes of address space: %s", LLU(len), strerror(errno));
			return -1;
		}
		rs = (uint64_t)(uintptr_t)r;
		*bias = round_up(rs, align);
		end = rs + len;
		if (*bias > rs)
			munmap(r, (size_t)(*bias - rs));
		if (end > *bias + span)
			munmap((void *)(uintptr_t)(*bias + span), (size_t)(end - (*bias + span)));
	}
	if (o->verbose)
		fprintf(stderr, "reserved [0x%llx, 0x%llx) for a position-independent image: load bias 0x%llx\n", LLU(*bias),
			LLU(*bias + span), LLU(*bias));
	return 0;
}

int loader_map(const struct elf_image *img, int fd, const struct load_opts *o, struct loaded *out, char *err,
	       size_t errsz)
{
	uint64_t page = page_size(), lo = UINT64_MAX, hi = 0, align = page, bias = 0;
	bool pie = img->eh.e_type == ET_DYN;
	size_t done[ELF_MAX_LOADS], ndone = 0;

	memset(out, 0, sizeof *out);
	if (o->base && !pie) {
		seterr(err, errsz, "--base only applies to position-independent (ET_DYN) programs");
		return -1;
	}

	/* pre-flight: address-space bounds, page sharing between segments, and the image's extent */
	for (size_t i = 0; i < img->eh.e_phnum; i++) {
		const Elf64_Phdr *p = &img->ph[i];
		uint64_t ps, pe;
		if (p->p_type != PT_LOAD || !p->p_memsz)
			continue;
		if (p->p_vaddr + p->p_memsz > (pie ? PIE_MAX_SPAN : USER_VA_END - page)) {
			seterr(err, errsz, "segment %zu [0x%llx, +0x%llx) lies outside the %s", i, LLU(p->p_vaddr),
			       LLU(p->p_memsz), pie ? "supported size of a position-independent image" : "user address space");
			return -1;
		}
		ps = p->p_vaddr & ~(page - 1);
		pe = round_up(p->p_vaddr + p->p_memsz, page);
		lo = ps < lo ? ps : lo;
		hi = pe > hi ? pe : hi;
		align = p->p_align > align ? p->p_align : align;
		for (size_t j = 0; j < i; j++) {
			const Elf64_Phdr *q = &img->ph[j];
			uint64_t qs, qe;
			if (q->p_type != PT_LOAD || !q->p_memsz)
				continue;
			qs = q->p_vaddr & ~(page - 1);
			qe = round_up(q->p_vaddr + q->p_memsz, page);
			if (ps < qe && qs < pe) {
				seterr(err, errsz, "segments %zu and %zu share a memory page (0x%llx): not supported yet", j, i,
				       LLU(ps > qs ? ps : qs));
				return -1;
			}
		}
	}
	if (hi == 0) {
		seterr(err, errsz, "no loadable segments");
		return -1;
	}

	if (pie) {
		if (lo != 0) {
			seterr(err, errsz, "position-independent image whose lowest segment is not at address 0 is not supported");
			return -1;
		}
		if (reserve_pie(o, hi, align, &bias, err, errsz) < 0)
			return -1;
		out->pie = true;
		out->bias = bias;
		out->span = hi;
	}

	for (size_t i = 0; i < img->eh.e_phnum; i++) {
		if (img->ph[i].p_type != PT_LOAD)
			continue;
		if (o->verbose)
			fprintf(stderr, "segment %zu: vaddr 0x%llx filesz 0x%llx memsz 0x%llx flags %c%c%c\n", i,
				LLU(img->ph[i].p_vaddr), LLU(img->ph[i].p_filesz), LLU(img->ph[i].p_memsz),
				(img->ph[i].p_flags & PF_R) ? 'R' : '-', (img->ph[i].p_flags & PF_W) ? 'W' : '-',
				(img->ph[i].p_flags & PF_X) ? 'X' : '-');
		if (map_segment(img, i, bias, pie, fd, o, page, err, errsz) < 0) {
			if (pie) {
				munmap((void *)(uintptr_t)bias, (size_t)hi); /* the whole reservation */
			} else {
				for (size_t k = 0; k < ndone; k++) { /* roll back what already worked */
					const Elf64_Phdr *p = &img->ph[done[k]];
					uint64_t ps = p->p_vaddr & ~(page - 1);
					if (p->p_memsz)
						munmap((void *)(uintptr_t)ps,
						       (size_t)(round_up(p->p_vaddr + p->p_memsz, page) - ps));
				}
			}
			memset(out, 0, sizeof *out);
			return -1;
		}
		done[ndone++] = i;
	}

	out->entry = bias + img->eh.e_entry;
	out->phent = sizeof(Elf64_Phdr);
	out->phnum = img->eh.e_phnum;
	if (loader_phdr_vaddr(img, &out->phdr)) {
		out->phdr += bias;
	} else {
		/* the table is not inside any segment: give the program a private read-only copy */
		size_t tbl = (size_t)img->eh.e_phnum * sizeof(Elf64_Phdr);
		void *m = mmap(NULL, tbl, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
		if (m == MAP_FAILED) {
			seterr(err, errsz, "cannot allocate the program header copy: %s", strerror(errno));
			loader_unmap(img, out);
			memset(out, 0, sizeof *out);
			return -1;
		}
		memcpy(m, img->ph, tbl);
		mprotect(m, tbl, PROT_READ);
		out->phdr = (uint64_t)(uintptr_t)m;
		if (o->verbose)
			fprintf(stderr, "  program headers are not inside any segment: private copy at 0x%llx\n", LLU(out->phdr));
	}
	return 0;
}

/* ---- auxiliary vector -------------------------------------------------------- */

size_t loader_aux(const struct loaded *ld, uint64_t page, struct aux_pair *out, size_t cap)
{
	size_t n = 0;
	unsigned long v;
#define ADD(t, val)                                  \
	do {                                         \
		if (n == cap)                        \
			return 0;                    \
		out[n++] = (struct aux_pair){(t), (val)}; \
	} while (0)

	ADD(NYX_AT_PHDR, ld->phdr);
	ADD(NYX_AT_PHENT, ld->phent);
	ADD(NYX_AT_PHNUM, ld->phnum);
	ADD(NYX_AT_PAGESZ, page);
	ADD(NYX_AT_BASE, 0); /* no interpreter */
	ADD(NYX_AT_FLAGS, 0);
	ADD(NYX_AT_ENTRY, ld->entry);
	ADD(NYX_AT_UID, getuid());
	ADD(NYX_AT_EUID, geteuid());
	ADD(NYX_AT_GID, getgid());
	ADD(NYX_AT_EGID, getegid());
	ADD(NYX_AT_SECURE, getauxval(NYX_AT_SECURE));
	ADD(NYX_AT_CLKTCK, (uint64_t)sysconf(_SC_CLK_TCK));
	ADD(NYX_AT_HWCAP, getauxval(NYX_AT_HWCAP));
	/* optional entries are passed through from our own process when the kernel provided them */
	if ((v = getauxval(NYX_AT_HWCAP2)))
		ADD(NYX_AT_HWCAP2, v);
	if ((v = getauxval(NYX_AT_SYSINFO_EHDR))) /* the vDSO: static programs call clock_gettime() through it */
		ADD(NYX_AT_SYSINFO_EHDR, v);
	if ((v = getauxval(NYX_AT_MINSIGSTKSZ)))
		ADD(NYX_AT_MINSIGSTKSZ, v);
#undef ADD
	return n;
}

/* ---- run ----------------------------------------------------------------- */

int loader_exec(const struct elf_image *img, int fd, const struct load_opts *o, char *const *argv, char *const *envp,
		char *err, size_t errsz)
{
	struct loaded ld;
	struct aux_pair aux[MAX_AUX];
	size_t naux = 0;
	uint8_t random[16];
	uint64_t page = page_size(), sp;
	uint8_t *stack;
	void *region;
	int argc = 0;

	if (o->relocate && img->eh.e_type != ET_DYN) {
		seterr(err, errsz, "--relocate only applies to position-independent (ET_DYN) programs");
		return -1;
	}
	if (loader_map(img, fd, o, &ld, err, errsz) < 0)
		return -1;
	if (ld.pie) {
		if (o->relocate) {
			struct reloc_stats rst;
			if (reloc_apply(img, ld.bias, true, o->verbose, &rst, err, errsz) < 0)
				goto fail;
		} else if (o->verbose) {
			fprintf(stderr,
				"note: ET_DYN without PT_INTERP: treating it as a static PIE that relocates itself (use --relocate if it expects the loader to)\n");
		}
	}

	while (argv[argc])
		argc++;

	region = mmap(NULL, STACK_SIZE + page, PROT_NONE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_STACK, -1, 0);
	if (region == MAP_FAILED) {
		seterr(err, errsz, "cannot allocate the stack: %s", strerror(errno));
		goto fail;
	}
	stack = (uint8_t *)region + page; /* the lowest page stays PROT_NONE as a guard */
	if (mprotect(stack, STACK_SIZE, PROT_READ | PROT_WRITE) < 0) {
		seterr(err, errsz, "cannot protect the stack: %s", strerror(errno));
		goto fail;
	}
	if (getrandom(random, sizeof random, 0) != (ssize_t)sizeof random) {
		seterr(err, errsz, "getrandom failed: %s", strerror(errno));
		goto fail;
	}

	naux = loader_aux(&ld, page, aux, MAX_AUX);
	if (naux == 0) {
		seterr(err, errsz, "internal error: auxiliary vector does not fit");
		goto fail;
	}

	if (stack_build(stack, STACK_SIZE, (uint64_t)(uintptr_t)stack, argc, argv, envp, argv[0], random, "x86_64", aux,
			naux, &sp) < 0) {
		seterr(err, errsz, "argument list too long (arguments and environment do not fit in %u MiB)",
		       STACK_SIZE >> 20);
		goto fail;
	}

	if (o->verbose) {
		fprintf(stderr, "stack: [0x%llx, 0x%llx) sp=0x%llx argc=%d auxv=%zu+3 entries\n",
			LLU((uintptr_t)stack), LLU((uintptr_t)stack + STACK_SIZE), LLU(sp), argc, naux);
		fprintf(stderr, "enter: jumping to 0x%llx\n", LLU(ld.entry));
	}
	fflush(NULL);
	if (fd >= 0)
		close(fd);
	nyxld_enter(ld.entry, sp);

fail:
	loader_unmap(img, &ld);
	return -1;
}
