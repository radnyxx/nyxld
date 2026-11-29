#define _GNU_SOURCE
/* Unit tests for stack.c and loader.c. Built with ASan + UBSan (see Makefile). */
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <unistd.h>

#include "elf_parse.h"
#include "loader.h"
#include "stack.h"

static int checks, failures;

#define CHECK(cond)                                                                       \
	do {                                                                              \
		checks++;                                                                 \
		if (!(cond)) {                                                            \
			failures++;                                                       \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
		}                                                                         \
	} while (0)

#define LLU(x) ((unsigned long long)(x))

/* =========================== stack layout =========================== */

static uint64_t rd64(const uint8_t *buf, size_t size, uint64_t vbase, uint64_t va)
{
	uint64_t v = 0;
	if (va < vbase || va - vbase + 8 > size) {
		CHECK(!"read inside the stack region");
		return 0;
	}
	memcpy(&v, buf + (va - vbase), 8);
	return v;
}

static const char *cstr(const uint8_t *buf, size_t size, uint64_t vbase, uint64_t va)
{
	if (va < vbase || va - vbase >= size || !memchr(buf + (va - vbase), 0, size - (va - vbase))) {
		CHECK(!"string inside the stack region and NUL-terminated");
		return "";
	}
	return (const char *)buf + (va - vbase);
}

static void stack_case(const char *what, uint64_t vbase, int argc, char *const *argv, char *const *envp)
{
	static const uint8_t rnd[16] = {0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15};
	const struct aux_pair aux[3] = {{NYX_AT_PAGESZ, 4096}, {NYX_AT_ENTRY, 0x401000}, {NYX_AT_PHNUM, 7}};
	const size_t size = 4096;
	uint8_t *buf = malloc(size);
	uint64_t sp, w, type, val;
	int given = 0, got_rnd = 0, got_exec = 0, got_plat = 0, got_null = 0;

	memset(buf, 0xCC, size);
	if (stack_build(buf, size, vbase, argc, argv, envp, "prog", rnd, "x86_64", aux, 3, &sp) != 0) {
		fprintf(stderr, "FAIL %s: stack_build failed\n", what);
		failures++;
		free(buf);
		return;
	}
	CHECK(sp % 16 == 0);
	CHECK(sp >= vbase && sp < vbase + size);

	w = sp;
	CHECK(rd64(buf, size, vbase, w) == (uint64_t)argc);
	w += 8;
	for (int i = 0; i < argc; i++, w += 8)
		CHECK(strcmp(cstr(buf, size, vbase, rd64(buf, size, vbase, w)), argv[i]) == 0);
	CHECK(rd64(buf, size, vbase, w) == 0);
	w += 8;
	for (int i = 0; envp && envp[i]; i++, w += 8)
		CHECK(strcmp(cstr(buf, size, vbase, rd64(buf, size, vbase, w)), envp[i]) == 0);
	CHECK(rd64(buf, size, vbase, w) == 0);
	w += 8;

	for (;;) {
		type = rd64(buf, size, vbase, w);
		val = rd64(buf, size, vbase, w + 8);
		w += 16;
		if (type == NYX_AT_NULL) {
			got_null = 1;
			break;
		}
		switch (type) {
		case NYX_AT_PAGESZ: given += val == 4096; break;
		case NYX_AT_ENTRY: given += val == 0x401000; break;
		case NYX_AT_PHNUM: given += val == 7; break;
		case NYX_AT_PLATFORM: got_plat = strcmp(cstr(buf, size, vbase, val), "x86_64") == 0; break;
		case NYX_AT_EXECFN: got_exec = strcmp(cstr(buf, size, vbase, val), "prog") == 0; break;
		case NYX_AT_RANDOM:
			got_rnd = val >= vbase && val - vbase + 16 <= size && memcmp(buf + (val - vbase), rnd, 16) == 0;
			break;
		default: CHECK(!"unexpected auxv type");
		}
	}
	CHECK(got_null && given == 3 && got_plat && got_exec && got_rnd);

	/* nothing above sp may still hold the 0xCC we pre-filled (no stale bytes leak into the program) */
	for (size_t i = (size_t)(sp - vbase); i < size; i++)
		if (buf[i] == 0xCC) {
			CHECK(!"stale byte above sp");
			break;
		}
	free(buf);
}

static void test_stack(void)
{
	char *argv1[] = {"prog", "a", "bb ccc", "", NULL};
	char *env1[] = {"A=1", "PATH=/bin:/usr/bin", NULL};
	char *argv0[] = {NULL};

	stack_case("typical", 0x7ffd12340000ULL, 4, argv1, env1);
	stack_case("unaligned base", 0x7ffd12340007ULL, 4, argv1, env1);
	stack_case("no args, no env", 0x7ffd12340000ULL, 0, argv0, NULL);
	stack_case("one arg, empty env", 0x10000ULL, 1, argv1, (char *[]){NULL});

	/* exact boundary: the smallest buffer that works succeeds, one byte less fails, and nothing
	 * is written outside an exactly-sized heap block (ASan checks that) */
	{
		const uint8_t rnd[16] = {0};
		struct aux_pair aux[1] = {{NYX_AT_PAGESZ, 4096}};
		size_t first = 0;
		for (size_t size = 0; size < 4096; size++) {
			uint8_t *b = malloc(size ? size : 1);
			uint64_t sp;
			int rc = stack_build(b, size, 0x7ff000000000ULL, 4, argv1, env1, "prog", rnd, "x86_64", aux, 1, &sp);
			free(b);
			if (rc == 0) {
				first = size;
				break;
			}
		}
		CHECK(first > 100);
		for (size_t size = first; size < first + 40; size++) {
			uint8_t *b = malloc(size);
			uint64_t sp;
			CHECK(stack_build(b, size, 0x7ff000000000ULL, 4, argv1, env1, "prog", rnd, "x86_64", aux, 1, &sp) == 0);
			CHECK(sp % 16 == 0);
			free(b);
		}
	}

	/* hostile sizes */
	{
		const uint8_t rnd[16] = {0};
		uint64_t sp;
		uint8_t small[4096];
		size_t big = 1 << 20;
		char *huge = malloc(big);
		char *argvh[2] = {huge, NULL};
		memset(huge, 'a', big - 1);
		huge[big - 1] = 0;
		CHECK(stack_build(small, sizeof small, 0x1000, 1, argvh, NULL, "p", rnd, "x86_64", NULL, 0, &sp) == -1);
		CHECK(stack_build(small, sizeof small, 0x1000, -1, argv1, NULL, "p", rnd, "x86_64", NULL, 0, &sp) == -1);
		free(huge);
	}
}

static void test_aux(void)
{
	struct loaded ld = {.entry = 0x401000, .phdr = 0x400040, .phent = 56, .phnum = 7};
	struct aux_pair big[64];
	size_t n = loader_aux(&ld, 4096, big, 64);
	int seen_phdr = 0, seen_entry = 0, seen_phnum = 0, seen_phent = 0, seen_page = 0;

	CHECK(n >= 14 && n <= 17);
	for (size_t i = 0; i < n; i++) {
		CHECK(big[i].type != NYX_AT_NULL && big[i].type != NYX_AT_RANDOM && big[i].type != NYX_AT_EXECFN &&
		      big[i].type != NYX_AT_PLATFORM); /* those four are added by stack_build */
		seen_phdr += big[i].type == NYX_AT_PHDR && big[i].val == 0x400040;
		seen_entry += big[i].type == NYX_AT_ENTRY && big[i].val == 0x401000;
		seen_phnum += big[i].type == NYX_AT_PHNUM && big[i].val == 7;
		seen_phent += big[i].type == NYX_AT_PHENT && big[i].val == 56;
		seen_page += big[i].type == NYX_AT_PAGESZ && big[i].val == 4096;
	}
	CHECK(seen_phdr == 1 && seen_entry == 1 && seen_phnum == 1 && seen_phent == 1 && seen_page == 1);

	/* exact-size heap block: any write past the end is an ASan error; one entry too few must be refused */
	{
		struct aux_pair *exact = malloc(n * sizeof *exact);
		CHECK(loader_aux(&ld, 4096, exact, n) == n);
		free(exact);
		exact = malloc((n - 1) * sizeof *exact);
		CHECK(loader_aux(&ld, 4096, exact, n - 1) == 0);
		free(exact);
		CHECK(loader_aux(&ld, 4096, NULL, 0) == 0);
	}
}

/* ====================== image builder for loader tests ====================== */

static void put_hdr(uint8_t *b, uint16_t etype, uint64_t entry, const Elf64_Phdr *ph, size_t n)
{
	Elf64_Ehdr eh;
	memset(&eh, 0, sizeof eh);
	memcpy(eh.e_ident, "\x7f"
			   "ELF",
	       4);
	eh.e_ident[EI_CLASS] = ELFCLASS64;
	eh.e_ident[EI_DATA] = ELFDATA2LSB;
	eh.e_ident[EI_VERSION] = 1;
	eh.e_type = etype;
	eh.e_machine = EM_X86_64;
	eh.e_version = 1;
	eh.e_entry = entry;
	eh.e_phoff = 64;
	eh.e_ehsize = 64;
	eh.e_phentsize = 56;
	eh.e_phnum = (uint16_t)n;
	memcpy(b, &eh, sizeof eh);
	memcpy(b + 64, ph, n * sizeof *ph);
}

static int parse_ok(uint8_t *b, size_t size, struct elf_image *img)
{
	struct elf_diag d;
	int rc = elf_parse(b, size, img, &d);
	if (rc != ELF_OK)
		fprintf(stderr, "image rejected: %s\n", d.msg);
	return rc;
}

/* ========================== phdr + runnable checks ========================== */

static void test_phdr_and_runnable(void)
{
	uint8_t b[0x2000];
	struct elf_image img;
	uint64_t va;
	char err[200];
	Elf64_Phdr ph[3];

	/* PT_PHDR present and inside the LOAD */
	memset(b, 0, sizeof b);
	ph[0] = (Elf64_Phdr){PT_PHDR, PF_R, 64, 0x400040, 0x400040, 2 * 56, 2 * 56, 8};
	ph[1] = (Elf64_Phdr){PT_LOAD, PF_R | PF_X, 0, 0x400000, 0x400000, 0x1000, 0x1000, 0x1000};
	put_hdr(b, ET_EXEC, 0x400200, ph, 2);
	CHECK(parse_ok(b, sizeof b, &img) == ELF_OK);
	CHECK(loader_phdr_vaddr(&img, &va) && va == 0x400040);
	CHECK(loader_check_runnable(&img, err, sizeof err) == ELF_OK);
	elf_free(&img);

	/* PT_PHDR lies about its address (outside every LOAD): fall back to the LOAD that holds the file bytes */
	ph[0].p_vaddr = ph[0].p_paddr = 0x900040;
	put_hdr(b, ET_EXEC, 0x400200, ph, 2);
	CHECK(parse_ok(b, sizeof b, &img) == ELF_OK);
	CHECK(loader_phdr_vaddr(&img, &va) && va == 0x400040);
	elf_free(&img);

	/* no PT_PHDR at all */
	put_hdr(b, ET_EXEC, 0x400200, &ph[1], 1);
	CHECK(parse_ok(b, sizeof b, &img) == ELF_OK);
	CHECK(loader_phdr_vaddr(&img, &va) && va == 0x400040);
	elf_free(&img);

	/* the table is in no segment's file range */
	ph[1] = (Elf64_Phdr){PT_LOAD, PF_R | PF_X, 0x1000, 0x401000, 0x401000, 0x1000, 0x1000, 0x1000};
	put_hdr(b, ET_EXEC, 0x401000, &ph[1], 1);
	CHECK(parse_ok(b, sizeof b, &img) == ELF_OK);
	CHECK(!loader_phdr_vaddr(&img, &va));
	elf_free(&img);

	/* policy: a PIE without an interpreter is runnable, but its lowest segment must be at address 0 */
	ph[1] = (Elf64_Phdr){PT_LOAD, PF_R | PF_X, 0, 0, 0, 0x1000, 0x1000, 0x1000};
	put_hdr(b, ET_DYN, 0x200, &ph[1], 1);
	CHECK(parse_ok(b, sizeof b, &img) == ELF_OK);
	CHECK(loader_check_runnable(&img, err, sizeof err) == ELF_OK);
	elf_free(&img);

	ph[1] = (Elf64_Phdr){PT_LOAD, PF_R | PF_X, 0, 0x400000, 0x400000, 0x1000, 0x1000, 0x1000};
	put_hdr(b, ET_DYN, 0x400200, &ph[1], 1);
	CHECK(parse_ok(b, sizeof b, &img) == ELF_OK);
	CHECK(loader_check_runnable(&img, err, sizeof err) != ELF_OK && strstr(err, "address 0"));
	elf_free(&img);

	/* policy: anything with an interpreter is M4 */
	ph[0] = (Elf64_Phdr){PT_LOAD, PF_R | PF_X, 0, 0x400000, 0x400000, 0x1000, 0x1000, 0x1000};
	ph[1] = (Elf64_Phdr){PT_INTERP, PF_R, 0x200, 0x400200, 0x400200, 28, 28, 1};
	strcpy((char *)b + 0x200, "/lib64/ld-linux-x86-64.so.2");
	put_hdr(b, ET_EXEC, 0x400100, ph, 2);
	CHECK(parse_ok(b, sizeof b, &img) == ELF_OK);
	CHECK(loader_check_runnable(&img, err, sizeof err) != ELF_OK && strstr(err, "M4"));
	elf_free(&img);
}

/* ============================ the mapper itself ============================ */

#define BASE 0x30000000ULL
#define IMG 0x3000

static void build_map_image(uint8_t *b)
{
	Elf64_Phdr ph[3] = {
		/* code: file-backed, ends mid-page, no bss */
		{PT_LOAD, PF_R | PF_X, 0, BASE, BASE, 0x1800, 0x1800, 0x1000},
		/* read-only data with a bss tail: needs temporary write access to zero the page tail, then mprotect */
		{PT_LOAD, PF_R, 0x1820, BASE + 0x4820, BASE + 0x4820, 0x400, 0x2400, 0x1000},
		/* pure bss, no file bytes */
		{PT_LOAD, PF_R | PF_W, 0, BASE + 0x8000, BASE + 0x8000, 0, 0x2000, 0x1000},
	};
	memset(b, 0, IMG);
	for (size_t i = 0x100; i < 0x1800; i++)
		b[i] = (uint8_t)(i * 7 + 1);
	for (size_t i = 0; i < 0x400; i++)
		b[0x1820 + i] = (uint8_t)(0x30 + (i & 0xf));
	memset(b + 0x1c20, 0xAA, 0x2000 - 0x1c20); /* garbage right after the segment, same file page */
	put_hdr(b, ET_EXEC, BASE + 0x100, ph, 3);
}

static const char *perms_at(uint64_t addr, char out[8])
{
	FILE *f = fopen("/proc/self/maps", "r");
	char line[512];
	const char *res = NULL;
	while (f && fgets(line, sizeof line, f)) {
		unsigned long long lo, hi;
		char perms[8];
		if (sscanf(line, "%llx-%llx %7s", &lo, &hi, perms) == 3 && addr >= lo && addr < hi) {
			strcpy(out, perms);
			res = out;
			break;
		}
	}
	if (f)
		fclose(f);
	return res;
}

static int all_zero(uint64_t from, uint64_t to)
{
	const volatile uint8_t *p = (const volatile uint8_t *)(uintptr_t)from;
	for (uint64_t i = 0; i < to - from; i++)
		if (p[i])
			return 0;
	return 1;
}

static void check_perm(uint64_t addr, const char *want)
{
	char buf[8];
	const char *got = perms_at(addr, buf);
	checks++;
	if (!got || strcmp(got, want) != 0) {
		failures++;
		fprintf(stderr, "FAIL perms at 0x%llx: got %s, want %s\n", LLU(addr), got ? got : "(unmapped)", want);
	}
}

static void test_map(bool copy)
{
	uint8_t *b = malloc(IMG);
	struct elf_image img;
	struct load_opts o = {.verbose = false, .copy = copy};
	struct loaded ld;
	char err[300], path[] = "/tmp/nyxld-test-XXXXXX";
	int fd = -1;
	char probe[8];

	build_map_image(b);
	CHECK(parse_ok(b, IMG, &img) == ELF_OK);
	if (!copy) {
		fd = mkstemp(path);
		CHECK(fd >= 0 && write(fd, b, IMG) == IMG);
		unlink(path);
	}
	CHECK(perms_at(BASE, probe) == NULL); /* the test address range really is free */

	CHECK(loader_map(&img, fd, &o, &ld, err, sizeof err) == 0);
	if (failures == 0 || perms_at(BASE, probe)) {
		CHECK(ld.entry == BASE + 0x100 && ld.phdr == BASE + 64 && ld.phnum == 3 && ld.phent == 56);

		/* segment 0: content, r-x on both pages, gap after it unmapped */
		CHECK(memcmp((void *)(uintptr_t)(BASE + 0x100), b + 0x100, 0x1700) == 0);
		check_perm(BASE, "r-xp");
		check_perm(BASE + 0x1000, "r-xp");
		CHECK(perms_at(BASE + 0x2000, probe) == NULL);
		CHECK(perms_at(BASE + 0x3000, probe) == NULL);

		/* segment 1: content, zeroed page tail (file held 0xAA there), zero anonymous bss, final r-- */
		CHECK(memcmp((void *)(uintptr_t)(BASE + 0x4820), b + 0x1820, 0x400) == 0);
		CHECK(all_zero(BASE + 0x4c20, BASE + 0x5000));
		CHECK(all_zero(BASE + 0x5000, BASE + 0x7000));
		check_perm(BASE + 0x4000, "r--p");
		check_perm(BASE + 0x5000, "r--p");
		check_perm(BASE + 0x6000, "r--p");
		CHECK(perms_at(BASE + 0x7000, probe) == NULL);

		/* segment 2: pure bss */
		CHECK(all_zero(BASE + 0x8000, BASE + 0xa000));
		check_perm(BASE + 0x8000, "rw-p");
		check_perm(BASE + 0x9000, "rw-p");
		*(volatile uint8_t *)(uintptr_t)(BASE + 0x9fff) = 1; /* writable to the last byte */

		loader_unmap(&img, &ld);
		CHECK(perms_at(BASE, probe) == NULL && perms_at(BASE + 0x4000, probe) == NULL &&
		      perms_at(BASE + 0x8000, probe) == NULL);
	}
	if (fd >= 0)
		close(fd);
	elf_free(&img);
	free(b);
}

static void test_refuses_to_clobber(void)
{
	uint8_t *b = malloc(IMG);
	struct elf_image img;
	struct load_opts o = {.copy = true};
	struct loaded ld;
	char err[300], probe[8];
	void *pre;

	build_map_image(b);
	CHECK(parse_ok(b, IMG, &img) == ELF_OK);

	/* someone already owns a page that segment 1 wants */
	pre = mmap((void *)(uintptr_t)(BASE + 0x4000), 4096, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	CHECK(pre == (void *)(uintptr_t)(BASE + 0x4000));
	memset(pre, 0x5a, 4096);

	CHECK(loader_map(&img, -1, &o, &ld, err, sizeof err) == -1);
	CHECK(strstr(err, "cannot map") != NULL);
	CHECK(((uint8_t *)pre)[0] == 0x5a && ((uint8_t *)pre)[4095] == 0x5a); /* untouched */
	CHECK(perms_at(BASE + 0x4000, probe) != NULL);                         /* still there */
	CHECK(perms_at(BASE, probe) == NULL);                                  /* segment 0 was rolled back */
	munmap(pre, 4096);
	elf_free(&img);
	free(b);
}

static void test_map_errors_and_phdr_copy(void)
{
	uint8_t b[0x2000];
	struct elf_image img;
	struct load_opts o = {.copy = true};
	struct loaded ld;
	char err[300], probe[8];
	Elf64_Phdr ph[2];

	/* two segments in one page */
	memset(b, 0, sizeof b);
	ph[0] = (Elf64_Phdr){PT_LOAD, PF_R | PF_X, 0, BASE, BASE, 0x100, 0x100, 1};
	ph[1] = (Elf64_Phdr){PT_LOAD, PF_R | PF_W, 0x100, BASE + 0x800, BASE + 0x800, 0x10, 0x10, 1};
	put_hdr(b, ET_EXEC, BASE, ph, 2);
	CHECK(parse_ok(b, sizeof b, &img) == ELF_OK);
	CHECK(loader_map(&img, -1, &o, &ld, err, sizeof err) == -1 && strstr(err, "share a memory page"));
	CHECK(perms_at(BASE, probe) == NULL); /* the pre-flight check mapped nothing */
	elf_free(&img);

	/* beyond the user address space */
	ph[0] = (Elf64_Phdr){PT_LOAD, PF_R | PF_X, 0, 0x800000000000ULL, 0x800000000000ULL, 0x100, 0x100, 1};
	put_hdr(b, ET_EXEC, 0x800000000000ULL, ph, 1);
	CHECK(parse_ok(b, sizeof b, &img) == ELF_OK);
	CHECK(loader_map(&img, -1, &o, &ld, err, sizeof err) == -1 && strstr(err, "user address space"));
	elf_free(&img);

	/* program headers outside every segment: the program gets a private read-only copy */
	ph[0] = (Elf64_Phdr){PT_LOAD, PF_R | PF_X, 0x1000, BASE + 0x10000, BASE + 0x10000, 0x1000, 0x1000, 0x1000};
	put_hdr(b, ET_EXEC, BASE + 0x10000, ph, 1);
	CHECK(parse_ok(b, sizeof b, &img) == ELF_OK);
	CHECK(loader_map(&img, -1, &o, &ld, err, sizeof err) == 0);
	CHECK(ld.phdr != 0 && (ld.phdr < BASE + 0x10000 || ld.phdr >= BASE + 0x11000));
	CHECK(memcmp((void *)(uintptr_t)ld.phdr, img.ph, sizeof ph[0]) == 0);
	check_perm(ld.phdr, "r--p");
	munmap((void *)(uintptr_t)ld.phdr, sizeof ph[0]);
	loader_unmap(&img, &ld);
	elf_free(&img);
}

int main(void)
{
	test_stack();
	test_aux();
	test_phdr_and_runnable();
	test_map(false);
	test_map(true);
	test_refuses_to_clobber();
	test_map_errors_and_phdr_copy();
	printf("%d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
