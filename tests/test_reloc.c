#define _GNU_SOURCE
/* Unit tests for position-independent loading (bias selection) and relocation. ASan + UBSan build. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>

#include "elf_parse.h"
#include "loader.h"
#include "reloc.h"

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

/* ---- a PIE with RELA + RELR tables, a dynamic section and a RELRO page ------------------------
 *   LOAD0  R|X  vaddr 0x0000  (headers, code, the relocation tables)
 *   LOAD1  R|W  vaddr 0x2000, memsz 0x2000 (the second page is bss)
 *   DYNAMIC at 0x2000, data slots from 0x2100, RELRO = the first page of LOAD1
 */
#define IMG 0x4000
#define OFF_RELA 0x200
#define OFF_RELR 0x400
#define OFF_DYN 0x1000
#define FILE_OF(va) ((va)-0x1000) /* LOAD1: file offset = vaddr - 0x1000 */

struct rela {
	uint64_t off, info;
	int64_t add;
};

static void put64(uint8_t *b, size_t at, uint64_t v) { memcpy(b + at, &v, 8); }
static void set_dyn(uint8_t *b, int idx, int64_t tag, uint64_t val)
{
	put64(b, OFF_DYN + 16 * (size_t)idx, (uint64_t)tag);
	put64(b, OFF_DYN + 16 * (size_t)idx + 8, val);
}
static void set_rela(uint8_t *b, int idx, uint64_t off, uint64_t info, int64_t add)
{
	struct rela r = {off, info, add};
	memcpy(b + OFF_RELA + 24 * (size_t)idx, &r, sizeof r);
}

static void build_pie(uint8_t *b)
{
	Elf64_Phdr ph[4] = {
		{PT_LOAD, PF_R | PF_X, 0, 0, 0, 0x1000, 0x1000, 0x1000},
		{PT_LOAD, PF_R | PF_W, 0x1000, 0x2000, 0x2000, 0x1000, 0x2000, 0x1000},
		{PT_DYNAMIC, PF_R | PF_W, 0x1000, 0x2000, 0x2000, 0x100, 0x100, 8},
		{PT_GNU_RELRO, PF_R, 0x1000, 0x2000, 0x2000, 0x1000, 0x1000, 1},
	};
	memset(b, 0, IMG);
	put_hdr(b, ET_DYN, 0x300, ph, 4);
	set_rela(b, 0, 0x2100, 8, 0x1234); /* RELATIVE: slot = bias + addend */
	set_rela(b, 1, 0x2108, 8, 0x10);
	set_rela(b, 2, 0x2110, 0, 0); /* NONE */
	put64(b, OFF_RELR + 0, 0x2200);                   /* address entry */
	put64(b, OFF_RELR + 8, 0xb);                      /* bitmap 1011b: next words +0 and +16 */
	put64(b, OFF_RELR + 16, 0x2300);                  /* another address entry */
	set_dyn(b, 0, DT_RELA, OFF_RELA);
	set_dyn(b, 1, DT_RELASZ, 72);
	set_dyn(b, 2, DT_RELAENT, 24);
	set_dyn(b, 3, DT_RELR, OFF_RELR);
	set_dyn(b, 4, DT_RELRSZ, 24);
	set_dyn(b, 5, DT_RELRENT, 8);
	/* slots as the linker leaves them: RELR slots hold link-time addresses */
	put64(b, FILE_OF(0x2200), 0x1000);
	put64(b, FILE_OF(0x2208), 0x2000);
	put64(b, FILE_OF(0x2210), 0xdead); /* not in the bitmap: must stay untouched */
	put64(b, FILE_OF(0x2218), 0x3000);
	put64(b, FILE_OF(0x2300), 0x42);
}

struct run {
	uint8_t *buf;
	struct elf_image img;
	struct loaded ld;
	struct reloc_stats st;
	char err[300];
	int map_rc, rel_rc;
};

static void run_case(struct run *r, const uint8_t *src, uint64_t base, bool relro)
{
	struct elf_diag d;
	struct load_opts o = {.copy = true, .base = base};
	memset(r, 0, sizeof *r);
	r->buf = malloc(IMG);
	memcpy(r->buf, src, IMG);
	if (elf_parse(r->buf, IMG, &r->img, &d) != ELF_OK) {
		fprintf(stderr, "image rejected by the parser: %s\n", d.msg);
		failures++;
		r->map_rc = -1;
		return;
	}
	r->map_rc = loader_map(&r->img, -1, &o, &r->ld, r->err, sizeof r->err);
	if (r->map_rc == 0)
		r->rel_rc = reloc_apply(&r->img, r->ld.bias, relro, false, &r->st, r->err, sizeof r->err);
}

static void run_done(struct run *r)
{
	if (r->map_rc == 0)
		loader_unmap(&r->img, &r->ld);
	if (r->img.ph)
		elf_free(&r->img);
	free(r->buf);
}

static uint64_t slot(const struct run *r, uint64_t va)
{
	uint64_t v;
	memcpy(&v, (const void *)(uintptr_t)(r->ld.bias + va), 8);
	return v;
}

/* ================================== tests ================================== */

static void test_baseline(void)
{
	uint8_t img[IMG];
	struct run r;
	uint64_t bias;
	char probe[8];

	build_pie(img);
	run_case(&r, img, 0, true);
	CHECK(r.map_rc == 0 && r.rel_rc == 0);
	bias = r.ld.bias;
	CHECK(r.ld.pie && bias % 0x1000 == 0 && r.ld.span == 0x4000);
	CHECK(r.ld.entry == bias + 0x300 && r.ld.phdr == bias + 64 && r.ld.phnum == 4);

	CHECK(slot(&r, 0x2100) == bias + 0x1234);
	CHECK(slot(&r, 0x2108) == bias + 0x10);
	CHECK(slot(&r, 0x2110) == 0); /* R_X86_64_NONE */
	CHECK(slot(&r, 0x2200) == bias + 0x1000);
	CHECK(slot(&r, 0x2208) == bias + 0x2000);
	CHECK(slot(&r, 0x2210) == 0xdead); /* bitmap bit clear */
	CHECK(slot(&r, 0x2218) == bias + 0x3000);
	CHECK(slot(&r, 0x2300) == bias + 0x42);
	CHECK(r.st.relative == 2 && r.st.none == 1 && r.st.relr == 4 && r.st.relro);

	check_perm(bias, "r-xp");
	check_perm(bias + 0x1000, "---p"); /* the gap between segments stays reserved */
	check_perm(bias + 0x2000, "r--p"); /* RELRO: relocated, then read-only */
	check_perm(bias + 0x3000, "rw-p"); /* bss page after RELRO stays writable */

	loader_unmap(&r.img, &r.ld);
	r.map_rc = -1; /* already unmapped */
	CHECK(perms_at(bias, probe) == NULL && perms_at(bias + 0x1000, probe) == NULL && perms_at(bias + 0x3000, probe) == NULL);
	run_done(&r);
}

static void test_without_relro_protection(void)
{
	uint8_t img[IMG];
	struct run r;
	build_pie(img);
	run_case(&r, img, 0, false);
	CHECK(r.rel_rc == 0 && !r.st.relro);
	check_perm(r.ld.bias + 0x2000, "rw-p");
	run_done(&r);
}

static void test_two_instances_and_aslr(void)
{
	uint8_t img[IMG];
	struct run a, b;
	build_pie(img);
	run_case(&a, img, 0, true);
	run_case(&b, img, 0, true);
	CHECK(a.map_rc == 0 && b.map_rc == 0 && a.ld.bias != b.ld.bias);
	CHECK(a.ld.bias + a.ld.span <= b.ld.bias || b.ld.bias + b.ld.span <= a.ld.bias); /* disjoint */
	CHECK(slot(&a, 0x2100) == a.ld.bias + 0x1234 && slot(&b, 0x2100) == b.ld.bias + 0x1234);
	run_done(&a);
	run_done(&b);
}

static void test_big_alignment(void)
{
	/* a single segment with 2 MiB alignment: the chosen bias must be 2 MiB aligned */
	for (int i = 0; i < 5; i++) {
		uint8_t b[0x2000];
		Elf64_Phdr ph = {PT_LOAD, PF_R | PF_X, 0, 0, 0, 0x1000, 0x1000, 0x200000};
		struct elf_image img;
		struct elf_diag d;
		struct loaded ld;
		struct load_opts o = {.copy = true};
		char err[200];
		memset(b, 0, sizeof b);
		put_hdr(b, ET_DYN, 0x100, &ph, 1);
		CHECK(elf_parse(b, sizeof b, &img, &d) == ELF_OK);
		CHECK(loader_map(&img, -1, &o, &ld, err, sizeof err) == 0);
		CHECK(ld.bias % 0x200000 == 0);
		loader_unmap(&img, &ld);
		elf_free(&img);
	}
}

#define FIXED_BASE 0x200000000000ULL

static void test_explicit_base(void)
{
	uint8_t img[IMG];
	struct run r;
	struct elf_image pimg;
	struct elf_diag d;
	struct load_opts o = {.copy = true};
	struct loaded ld;
	char err[300], probe[8];
	void *pre;

	build_pie(img);
	run_case(&r, img, FIXED_BASE, true);
	CHECK(r.map_rc == 0 && r.rel_rc == 0 && r.ld.bias == FIXED_BASE);
	CHECK(slot(&r, 0x2100) == FIXED_BASE + 0x1234);
	run_done(&r);

	/* misaligned base is refused before anything is mapped */
	run_case(&r, img, FIXED_BASE + 0x800, true);
	CHECK(r.map_rc == -1 && strstr(r.err, "not aligned"));
	CHECK(perms_at(FIXED_BASE, probe) == NULL);
	run_done(&r);

	/* a base that collides with an existing mapping fails and leaves the other mapping untouched */
	pre = mmap((void *)(uintptr_t)(FIXED_BASE + 0x2000), 4096, PROT_READ | PROT_WRITE,
		   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
	CHECK(pre == (void *)(uintptr_t)(FIXED_BASE + 0x2000));
	memset(pre, 0x5a, 4096);
	run_case(&r, img, FIXED_BASE, true);
	CHECK(r.map_rc == -1 && strstr(r.err, "cannot reserve"));
	CHECK(((uint8_t *)pre)[0] == 0x5a && ((uint8_t *)pre)[4095] == 0x5a);
	CHECK(perms_at(FIXED_BASE, probe) == NULL && perms_at(FIXED_BASE + 0x2000, probe) != NULL);
	munmap(pre, 4096);
	run_done(&r);

	/* --base makes no sense for a fixed-address program */
	{
		uint8_t b[0x2000];
		Elf64_Phdr ph = {PT_LOAD, PF_R | PF_X, 0, 0x400000, 0x400000, 0x1000, 0x1000, 0x1000};
		struct load_opts ob = {.copy = true, .base = FIXED_BASE};
		memset(b, 0, sizeof b);
		put_hdr(b, ET_EXEC, 0x400100, &ph, 1);
		CHECK(elf_parse(b, sizeof b, &pimg, &d) == ELF_OK);
		CHECK(loader_map(&pimg, -1, &ob, &ld, err, sizeof err) == -1 && strstr(err, "only applies"));
		elf_free(&pimg);
	}
	(void)o;
}

static void test_pie_must_start_at_zero(void)
{
	uint8_t b[0x2000];
	Elf64_Phdr ph = {PT_LOAD, PF_R | PF_X, 0, 0x400000, 0x400000, 0x1000, 0x1000, 0x1000};
	struct elf_image img;
	struct elf_diag d;
	struct loaded ld;
	struct load_opts o = {.copy = true};
	char err[200];
	memset(b, 0, sizeof b);
	put_hdr(b, ET_DYN, 0x400100, &ph, 1);
	CHECK(elf_parse(b, sizeof b, &img, &d) == ELF_OK);
	CHECK(loader_map(&img, -1, &o, &ld, err, sizeof err) == -1 && strstr(err, "address 0"));
	elf_free(&img);
}

/* ---- hostile relocation tables: every one must be an error, never a crash ---- */

typedef void (*mutate_fn)(uint8_t *);

static void expect_reloc_error(const char *what, mutate_fn mutate, const char *needle)
{
	uint8_t img[IMG];
	struct run r;
	build_pie(img);
	mutate(img);
	run_case(&r, img, 0, true);
	checks++;
	if (r.map_rc != 0 || r.rel_rc != -1 || !strstr(r.err, needle)) {
		failures++;
		fprintf(stderr, "FAIL %s: map=%d reloc=%d msg='%s' (wanted '%s')\n", what, r.map_rc, r.rel_rc, r.err, needle);
	}
	run_done(&r);
}

static void m_glob_dat(uint8_t *b) { set_rela(b, 0, 0x2100, 6, 0); }
static void m_irelative(uint8_t *b) { set_rela(b, 0, 0x2100, 37, 0); }
static void m_symbol(uint8_t *b) { set_rela(b, 0, 0x2100, (1ULL << 32) | 8, 0); }
static void m_outside(uint8_t *b) { set_rela(b, 0, 0x9000, 8, 0); }
static void m_text_reloc(uint8_t *b) { set_rela(b, 0, 0x200, 8, 0); }
static void m_straddle(uint8_t *b) { set_rela(b, 0, 0x3ffc, 8, 0); } /* last 4 bytes of the segment: 8-byte slot does not fit */
static void m_relasz(uint8_t *b) { set_dyn(b, 1, DT_RELASZ, 70); }
static void m_rela_addr(uint8_t *b) { set_dyn(b, 0, DT_RELA, 0x5000); }
static void m_relaent(uint8_t *b) { set_dyn(b, 2, DT_RELAENT, 32); }
static void m_relr_bitmap_first(uint8_t *b) { put64(b, OFF_RELR, 0x3); }
static void m_relr_outside(uint8_t *b) { put64(b, OFF_RELR, 0x9000); }
static void m_relr_top(uint8_t *b) { put64(b, OFF_RELR, 0xfffffffffffffff8ULL); }
static void m_relr_size(uint8_t *b) { set_dyn(b, 4, DT_RELRSZ, 20); }
static void m_relrent(uint8_t *b) { set_dyn(b, 5, DT_RELRENT, 16); }
static void m_dt_rel(uint8_t *b)
{
	set_dyn(b, 6, DT_REL, OFF_RELA);
	set_dyn(b, 7, DT_RELSZ, 24);
}
static void m_pltrel(uint8_t *b) { set_dyn(b, 6, DT_PLTREL, DT_REL); }
static void m_jmprel_bad(uint8_t *b)
{
	set_dyn(b, 6, DT_JMPREL, OFF_RELA);
	set_dyn(b, 7, DT_PLTRELSZ, 24);
	set_rela(b, 0, 0x2100, 7, 0); /* JUMP_SLOT */
}
static void m_relro_outside(uint8_t *b)
{
	Elf64_Phdr *ph = (Elf64_Phdr *)(b + 64);
	ph[3].p_vaddr = ph[3].p_paddr = 0x8000;
}
static void m_no_dynamic(uint8_t *b) { ((Elf64_Phdr *)(b + 64))[2].p_type = PT_NULL; }

static void test_hostile_tables(void)
{
	expect_reloc_error("GLOB_DAT needs symbols", m_glob_dat, "GLOB_DAT");
	expect_reloc_error("IRELATIVE needs IFUNC", m_irelative, "IRELATIVE");
	expect_reloc_error("the M4 milestone is named", m_glob_dat, "M4");
	expect_reloc_error("RELATIVE with a symbol", m_symbol, "symbol");
	expect_reloc_error("target outside every segment", m_outside, "not inside any loaded segment");
	expect_reloc_error("target in a read-only segment", m_text_reloc, "non-writable");
	expect_reloc_error("target straddling the segment end", m_straddle, "not inside any loaded segment");
	expect_reloc_error("RELASZ not a multiple of 24", m_relasz, "multiple");
	expect_reloc_error("DT_RELA outside file-backed memory", m_rela_addr, "file-backed");
	expect_reloc_error("DT_RELAENT wrong", m_relaent, "DT_RELAENT");
	expect_reloc_error("RELR bitmap before any address", m_relr_bitmap_first, "bitmap entry before");
	expect_reloc_error("RELR address outside segments", m_relr_outside, "not inside any loaded segment");
	expect_reloc_error("RELR address at the top of memory", m_relr_top, "not inside any loaded segment");
	expect_reloc_error("RELRSZ not a multiple of 8", m_relr_size, "multiple");
	expect_reloc_error("DT_RELRENT wrong", m_relrent, "DT_RELRENT");
	expect_reloc_error("DT_REL is not used on x86-64", m_dt_rel, "DT_REL");
	expect_reloc_error("DT_PLTREL says REL", m_pltrel, "DT_PLTREL");
	expect_reloc_error("JUMP_SLOT in DT_JMPREL", m_jmprel_bad, "JUMP_SLOT");
	expect_reloc_error("RELRO outside every segment", m_relro_outside, "RELRO");
	expect_reloc_error("no PT_DYNAMIC", m_no_dynamic, "PT_DYNAMIC");
}

static void m_empty_tables(uint8_t *b)
{
	set_dyn(b, 1, DT_RELASZ, 0);
	set_dyn(b, 4, DT_RELRSZ, 0);
}
static void m_unaligned_target(uint8_t *b)
{
	set_rela(b, 0, 0x2101, 8, 0x77); /* 8-byte slot at an odd address: legal in a table, must not trap */
	set_rela(b, 1, 0x2110, 0, 0);
	set_dyn(b, 1, DT_RELASZ, 48);
}

static void test_benign_edge_cases(void)
{
	uint8_t img[IMG];
	struct run r;

	build_pie(img);
	m_empty_tables(img);
	run_case(&r, img, 0, true);
	CHECK(r.rel_rc == 0 && r.st.relative == 0 && r.st.relr == 0); /* size 0 tables are fine */
	run_done(&r);

	build_pie(img);
	m_unaligned_target(img);
	run_case(&r, img, 0, false);
	CHECK(r.rel_rc == 0);
	{
		uint64_t v;
		memcpy(&v, (void *)(uintptr_t)(r.ld.bias + 0x2101), 8);
		CHECK(v == r.ld.bias + 0x77);
	}
	run_done(&r);
}

static void test_last_slot_of_segment(void)
{
	/* the final 8 bytes of a segment are a legal target: off-by-one bounds checks reject them */
	uint8_t img[IMG];
	struct run r;
	build_pie(img);
	set_rela(img, 0, 0x3ff8, 8, 0x55);
	set_rela(img, 1, 0x2110, 0, 0);
	set_dyn(img, 1, DT_RELASZ, 48);
	run_case(&r, img, 0, false);
	CHECK(r.rel_rc == 0 && slot(&r, 0x3ff8) == r.ld.bias + 0x55);
	run_done(&r);
}

static void test_relr_bitmap_rules(void)
{
	uint8_t img[IMG];
	struct run r;
	uint64_t bias;

	/* The 63rd bit of a bitmap (the last word it covers). */
	build_pie(img);
	put64(img, OFF_RELR + 8, 0x800000000000000bULL); /* bits for +0, +16 and +62 words */
	put64(img, FILE_OF(0x23f8), 0x99);               /* 0x2208 + 62*8 */
	run_case(&r, img, 0, false);
	bias = r.ld.bias;
	CHECK(r.rel_rc == 0 && r.st.relr == 5);
	CHECK(slot(&r, 0x2208) == bias + 0x2000 && slot(&r, 0x2218) == bias + 0x3000);
	CHECK(slot(&r, 0x23f8) == bias + 0x99);
	run_done(&r);

	/* Two bitmaps in a row: the second one starts 63 words after the first one's start. */
	build_pie(img);
	put64(img, OFF_RELR + 16, 0x3);   /* second bitmap: just bit 0 */
	put64(img, OFF_RELR + 24, 0x2300);
	set_dyn(img, 4, DT_RELRSZ, 32);
	put64(img, FILE_OF(0x23f8), 0x99); /* a neighbour that must NOT be touched */
	put64(img, FILE_OF(0x2400), 0x77); /* 0x2208 + 63*8 */
	run_case(&r, img, 0, false);
	bias = r.ld.bias;
	CHECK(r.rel_rc == 0);
	CHECK(slot(&r, 0x2400) == bias + 0x77);
	CHECK(slot(&r, 0x23f8) == 0x99);
	CHECK(slot(&r, 0x2300) == bias + 0x42);
	run_done(&r);
}

static void test_names(void)
{
	CHECK(strcmp(reloc_type_name(8), "R_X86_64_RELATIVE") == 0);
	CHECK(strcmp(reloc_type_name(6), "R_X86_64_GLOB_DAT") == 0);
	CHECK(reloc_type_name(9999) == NULL);
}

int main(void)
{
	test_baseline();
	test_without_relro_protection();
	test_two_instances_and_aslr();
	test_big_alignment();
	test_explicit_base();
	test_pie_must_start_at_zero();
	test_hostile_tables();
	test_benign_edge_cases();
	test_last_slot_of_segment();
	test_relr_bitmap_rules();
	test_names();
	printf("%d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
