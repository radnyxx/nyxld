/* Unit and robustness tests for the ELF parser. Built with ASan + UBSan (see Makefile). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "elf_parse.h"

static int checks, failures;

#define CHECK(cond)                                                                       \
	do {                                                                              \
		checks++;                                                                 \
		if (!(cond)) {                                                            \
			failures++;                                                       \
			fprintf(stderr, "FAIL %s:%d: %s\n", __FILE__, __LINE__, #cond);   \
		}                                                                         \
	} while (0)

/* ---- a minimal valid image: PHDR, INTERP, LOAD(R+X, whole file), DYNAMIC, GNU_STACK ---- */
#define IMG_SIZE 0x1000
#define OFF_PH 64
#define NPH 5
#define OFF_INTERP 0x200
#define OFF_DYN 0x300
#define OFF_STR 0x400

typedef struct {
	_Alignas(16) uint8_t b[IMG_SIZE];
} Img;

static Elf64_Ehdr *EH(Img *m) { return (Elf64_Ehdr *)m->b; }
static Elf64_Phdr *PH(Img *m, int i) { return (Elf64_Phdr *)(m->b + OFF_PH) + i; }
static Elf64_Dyn *DYN(Img *m, int i) { return (Elf64_Dyn *)(m->b + OFF_DYN) + i; }

static void build(Img *m)
{
	Elf64_Ehdr *eh = EH(m);
	memset(m, 0, sizeof *m);
	memcpy(eh->e_ident, "\x7f"
			    "ELF",
	       4);
	eh->e_ident[EI_CLASS] = ELFCLASS64;
	eh->e_ident[EI_DATA] = ELFDATA2LSB;
	eh->e_ident[EI_VERSION] = 1;
	eh->e_type = ET_DYN;
	eh->e_machine = EM_X86_64;
	eh->e_version = 1;
	eh->e_entry = 0x500;
	eh->e_phoff = OFF_PH;
	eh->e_ehsize = 64;
	eh->e_phentsize = 56;
	eh->e_phnum = NPH;
	*PH(m, 0) = (Elf64_Phdr){PT_PHDR, PF_R, OFF_PH, OFF_PH, OFF_PH, NPH * 56, NPH * 56, 8};
	*PH(m, 1) = (Elf64_Phdr){PT_INTERP, PF_R, OFF_INTERP, OFF_INTERP, OFF_INTERP, 28, 28, 1};
	*PH(m, 2) = (Elf64_Phdr){PT_LOAD, PF_R | PF_X, 0, 0, 0, IMG_SIZE, IMG_SIZE, 0x1000};
	*PH(m, 3) = (Elf64_Phdr){PT_DYNAMIC, PF_R | PF_W, OFF_DYN, OFF_DYN, OFF_DYN, 4 * 16, 4 * 16, 8};
	*PH(m, 4) = (Elf64_Phdr){PT_GNU_STACK, PF_R | PF_W, 0, 0, 0, 0, 0, 16};
	strcpy((char *)m->b + OFF_INTERP, "/lib64/ld-linux-x86-64.so.2");
	*DYN(m, 0) = (Elf64_Dyn){DT_NEEDED, 1};
	*DYN(m, 1) = (Elf64_Dyn){DT_STRTAB, OFF_STR};
	*DYN(m, 2) = (Elf64_Dyn){DT_STRSZ, 16};
	*DYN(m, 3) = (Elf64_Dyn){DT_NULL, 0};
	memcpy(m->b + OFF_STR, "\0libc.so.6", 10);
}

/* Parse a copy held in an exactly-sized heap block so ASan catches any over-read. */
static int parse_exact(const uint8_t *src, size_t len, struct elf_image *img, struct elf_diag *d, uint8_t **keep)
{
	uint8_t *h = malloc(len ? len : 1);
	int rc;
	memcpy(h, src, len);
	rc = elf_parse(h, len, img, d);
	*keep = h;
	return rc;
}

static void expect_parse_err(const char *what, const Img *m, size_t len, enum elf_err want)
{
	struct elf_image img;
	struct elf_diag d;
	uint8_t *h;
	int rc = parse_exact(m->b, len, &img, &d, &h);
	checks++;
	if (rc != (int)want) {
		failures++;
		fprintf(stderr, "FAIL %s: got %s (%s), want %s\n", what, elf_err_name((enum elf_err)rc), d.msg,
			elf_err_name(want));
	}
	if (rc == ELF_OK)
		elf_free(&img);
	free(h);
}

static void expect_load_err(const char *what, const Img *m, enum elf_err want)
{
	struct elf_image img;
	struct elf_diag d, ld;
	uint8_t *h;
	int rc = parse_exact(m->b, IMG_SIZE, &img, &d, &h);
	memset(&ld, 0, sizeof ld);
	CHECK(rc == ELF_OK);
	if (rc == ELF_OK) {
		int lrc = elf_check_loadable(&img, &ld);
		checks++;
		if (lrc != (int)want) {
			failures++;
			fprintf(stderr, "FAIL %s: loadable check got %s (%s), want %s\n", what,
				elf_err_name((enum elf_err)lrc), ld.msg, elf_err_name(want));
		}
		elf_free(&img);
	}
	free(h);
}

/* The error message must name the real problem, not just carry the right code. */
static void expect_msg(const char *what, const Img *m, const char *needle)
{
	struct elf_image img;
	struct elf_diag d;
	uint8_t *h;
	int rc = parse_exact(m->b, IMG_SIZE, &img, &d, &h);
	checks++;
	if (rc == ELF_OK || !strstr(d.msg, needle)) {
		failures++;
		fprintf(stderr, "FAIL %s: message was \"%s\", wanted it to mention \"%s\"\n", what, rc ? d.msg : "(parsed ok)", needle);
	}
	if (rc == ELF_OK)
		elf_free(&img);
	free(h);
}

static bool has_warning(const struct elf_diag *d, const char *needle)
{
	for (int i = 0; i < d->nwarn; i++)
		if (strstr(d->warn[i], needle))
			return true;
	return false;
}

/* Touch every accessor on a successfully parsed image. */
static void exercise(const struct elf_image *img, FILE *null)
{
	Elf64_Dyn e;
	uint64_t v, off;
	struct elf_diag d;
	for (size_t i = 0; elf_dyn_get(img, i, &e); i++) {
		(void)elf_dyn_str(img, e.d_val);
		(void)elf_dyn_find(img, e.d_tag, &v);
	}
	(void)elf_vaddr_to_off(img, img->eh.e_entry, 1, &off);
	memset(&d, 0, sizeof d);
	(void)elf_check_loadable(img, &d);
	elf_dump(null, img);
}

static void test_valid(void)
{
	Img m;
	struct elf_image img;
	struct elf_diag d, ld;
	uint8_t *h;
	uint64_t off;

	build(&m);
	CHECK(parse_exact(m.b, IMG_SIZE, &img, &d, &h) == ELF_OK);
	CHECK(img.eh.e_phnum == NPH);
	CHECK(img.interp && strcmp(img.interp, "/lib64/ld-linux-x86-64.so.2") == 0);
	CHECK(img.dynamic_ph && img.ndyn == 3 && img.dyn_terminated);
	CHECK(img.phdr_ph && !img.tls_ph);
	CHECK(img.strtab && img.strsz == 16);
	CHECK(elf_dyn_str(&img, 1) && strcmp(elf_dyn_str(&img, 1), "libc.so.6") == 0);
	CHECK(elf_dyn_str(&img, 0) && elf_dyn_str(&img, 0)[0] == '\0');
	CHECK(elf_dyn_str(&img, 16) == NULL && elf_dyn_str(&img, UINT64_MAX) == NULL);
	CHECK(elf_vaddr_to_off(&img, 0, IMG_SIZE, &off) && off == 0);
	CHECK(elf_vaddr_to_off(&img, 0xfff, 1, &off) && off == 0xfff);
	CHECK(!elf_vaddr_to_off(&img, 0xfff, 2, &off));
	CHECK(!elf_vaddr_to_off(&img, 0x1000, 1, &off));
	CHECK(!elf_vaddr_to_off(&img, UINT64_MAX, 2, &off));
	memset(&ld, 0, sizeof ld);
	CHECK(elf_check_loadable(&img, &ld) == ELF_OK);
	CHECK(has_warning(&ld, "dynamically linked"));
	elf_free(&img);
	free(h);

	build(&m);
	EH(&m)->e_type = ET_EXEC;
	expect_load_err("ET_EXEC is loadable", &m, ELF_OK);

	build(&m);
	EH(&m)->e_phnum = 0; /* valid ELF with no program headers */
	expect_parse_err("no program headers parses", &m, IMG_SIZE, ELF_OK);
}

static void test_header_errors(void)
{
	Img m;
	build(&m);
	expect_parse_err("empty file", &m, 0, ELF_E_TOO_SMALL);
	expect_parse_err("10 bytes", &m, 10, ELF_E_TOO_SMALL);
	expect_parse_err("63 bytes", &m, 63, ELF_E_TOO_SMALL);
	build(&m); m.b[0] = 'X';
	expect_parse_err("bad magic", &m, IMG_SIZE, ELF_E_MAGIC);
	build(&m); m.b[EI_CLASS] = ELFCLASS32;
	expect_parse_err("ELF32", &m, IMG_SIZE, ELF_E_CLASS);
	build(&m); m.b[EI_CLASS] = 3;
	expect_parse_err("class 3", &m, IMG_SIZE, ELF_E_CLASS);
	build(&m); m.b[EI_DATA] = ELFDATA2MSB;
	expect_parse_err("big endian", &m, IMG_SIZE, ELF_E_DATA);
	build(&m); m.b[EI_DATA] = 0;
	expect_parse_err("data 0", &m, IMG_SIZE, ELF_E_DATA);
	build(&m); m.b[EI_VERSION] = 0;
	expect_parse_err("ident version 0", &m, IMG_SIZE, ELF_E_VERSION);
	build(&m); EH(&m)->e_version = 2;
	expect_parse_err("e_version 2", &m, IMG_SIZE, ELF_E_VERSION);
	build(&m); EH(&m)->e_phnum = PN_XNUM;
	expect_parse_err("PN_XNUM", &m, IMG_SIZE, ELF_E_UNSUPPORTED);
	build(&m); EH(&m)->e_phentsize = 32;
	expect_parse_err("phentsize 32", &m, IMG_SIZE, ELF_E_PHENT);
	build(&m); EH(&m)->e_phoff = IMG_SIZE;
	expect_parse_err("phoff at end of file", &m, IMG_SIZE, ELF_E_PHRANGE);
	build(&m); EH(&m)->e_phoff = UINT64_MAX - 8;
	expect_parse_err("phoff overflow", &m, IMG_SIZE, ELF_E_PHRANGE);
	build(&m); EH(&m)->e_phnum = 0xfffe;
	expect_parse_err("huge phnum", &m, IMG_SIZE, ELF_E_PHRANGE);
}

static void test_segment_errors(void)
{
	Img m;
	build(&m); PH(&m, 2)->p_offset = IMG_SIZE + 1;
	expect_parse_err("offset past EOF", &m, IMG_SIZE, ELF_E_SEGRANGE);
	build(&m); PH(&m, 2)->p_filesz = IMG_SIZE + 1; PH(&m, 2)->p_memsz = IMG_SIZE + 1;
	expect_parse_err("filesz past EOF", &m, IMG_SIZE, ELF_E_SEGRANGE);
	build(&m); PH(&m, 2)->p_offset = UINT64_MAX - 4; PH(&m, 2)->p_filesz = 100;
	expect_parse_err("offset+filesz overflow", &m, IMG_SIZE, ELF_E_SEGRANGE);
	build(&m); PH(&m, 2)->p_memsz = IMG_SIZE - 1;
	expect_parse_err("filesz > memsz", &m, IMG_SIZE, ELF_E_LOAD);
	build(&m); PH(&m, 2)->p_memsz = 1ULL << 41;
	expect_parse_err("absurd memsz", &m, IMG_SIZE, ELF_E_LOAD);
	build(&m); PH(&m, 2)->p_vaddr = UINT64_MAX - 0xff;
	expect_parse_err("vaddr+memsz wraps", &m, IMG_SIZE, ELF_E_LOAD);
	build(&m); PH(&m, 2)->p_align = 0x1800;
	expect_parse_err("align not power of two", &m, IMG_SIZE, ELF_E_ALIGN);
	build(&m); PH(&m, 2)->p_align = 1ULL << 31;
	expect_parse_err("align too large", &m, IMG_SIZE, ELF_E_ALIGN);
	build(&m); PH(&m, 2)->p_vaddr = 0x10;
	expect_parse_err("vaddr/offset not congruent", &m, IMG_SIZE, ELF_E_ALIGN);
	build(&m); *PH(&m, 4) = (Elf64_Phdr){PT_LOAD, PF_R, 0x800, 0x800, 0x800, 0x100, 0x100, 0x1000};
	/* 0x800 vs offset 0x800: congruent, but inside the first LOAD in memory */
	expect_parse_err("overlapping LOADs", &m, IMG_SIZE, ELF_E_OVERLAP);

	build(&m); PH(&m, 4)->p_type = PT_INTERP; PH(&m, 4)->p_offset = OFF_INTERP; PH(&m, 4)->p_filesz = 28;
	expect_parse_err("duplicate PT_INTERP", &m, IMG_SIZE, ELF_E_DUP);
	build(&m); PH(&m, 4)->p_type = PT_DYNAMIC;
	expect_parse_err("duplicate PT_DYNAMIC", &m, IMG_SIZE, ELF_E_DUP);
	build(&m); PH(&m, 4)->p_type = PT_PHDR;
	expect_parse_err("duplicate PT_PHDR", &m, IMG_SIZE, ELF_E_DUP);
	build(&m); PH(&m, 0)->p_type = PT_TLS; PH(&m, 4)->p_type = PT_TLS;
	expect_parse_err("duplicate PT_TLS", &m, IMG_SIZE, ELF_E_DUP);
	build(&m); PH(&m, 0)->p_type = PT_TLS; PH(&m, 0)->p_filesz = 64; PH(&m, 0)->p_memsz = 8;
	expect_parse_err("TLS filesz > memsz", &m, IMG_SIZE, ELF_E_LOAD);

	build(&m); m.b[OFF_INTERP + 27] = 'x';
	expect_parse_err("interp not terminated", &m, IMG_SIZE, ELF_E_INTERP);
	build(&m); m.b[OFF_INTERP + 3] = 0;
	expect_parse_err("interp embedded NUL", &m, IMG_SIZE, ELF_E_INTERP);
	build(&m); PH(&m, 1)->p_filesz = 1;
	expect_parse_err("interp too short", &m, IMG_SIZE, ELF_E_INTERP);
	build(&m); m.b[OFF_INTERP + 27] = 'x';
	expect_msg("unterminated interp message", &m, "not NUL-terminated");
	build(&m); m.b[OFF_INTERP + 3] = 0;
	expect_msg("embedded NUL message", &m, "embedded NUL");
	build(&m); PH(&m, 2)->p_filesz = IMG_SIZE + 1; PH(&m, 2)->p_memsz = IMG_SIZE + 1;
	expect_msg("segment range message", &m, "outside the file");

	build(&m); PH(&m, 3)->p_filesz = 17;
	expect_parse_err("dynamic size not multiple of 16", &m, IMG_SIZE, ELF_E_DYNAMIC);
}

static void test_many_loads(void)
{
	enum { N = 257, SZ = 0x8000 };
	uint8_t *b = calloc(1, SZ);
	Elf64_Ehdr *eh = (Elf64_Ehdr *)b;
	struct elf_image img;
	struct elf_diag d;
	memcpy(eh->e_ident, "\x7f"
			    "ELF",
	       4);
	eh->e_ident[EI_CLASS] = ELFCLASS64;
	eh->e_ident[EI_DATA] = ELFDATA2LSB;
	eh->e_ident[EI_VERSION] = 1;
	eh->e_type = ET_DYN;
	eh->e_machine = EM_X86_64;
	eh->e_version = 1;
	eh->e_phoff = 64;
	eh->e_ehsize = 64;
	eh->e_phentsize = 56;
	for (int i = 0; i < N; i++)
		*((Elf64_Phdr *)(b + 64) + i) =
			(Elf64_Phdr){PT_LOAD, PF_R, 0, (uint64_t)i * 0x1000, 0, 0, 0x1000, 0x1000};
	eh->e_phnum = 256;
	CHECK(elf_parse(b, SZ, &img, &d) == ELF_OK);
	elf_free(&img);
	eh->e_phnum = 257;
	CHECK(elf_parse(b, SZ, &img, &d) == ELF_E_LOAD);
	free(b);
}

static void test_loadability_and_warnings(void)
{
	Img m;
	struct elf_image img;
	struct elf_diag d;
	uint8_t *h;

	build(&m); EH(&m)->e_type = ET_REL;
	expect_load_err("ET_REL", &m, ELF_E_TYPE);
	build(&m); EH(&m)->e_machine = EM_AARCH64;
	expect_load_err("aarch64", &m, ELF_E_MACHINE);
	build(&m); EH(&m)->e_entry = 0x2000;
	expect_load_err("entry outside segments", &m, ELF_E_ENTRY);
	build(&m); PH(&m, 2)->p_flags = PF_R;
	expect_load_err("entry in non-executable segment", &m, ELF_E_ENTRY);
	build(&m); PH(&m, 2)->p_type = PT_NULL;
	expect_load_err("no PT_LOAD", &m, ELF_E_NOLOAD);

	build(&m); PH(&m, 3)->p_filesz = 3 * 16; /* drop the DT_NULL */
	CHECK(parse_exact(m.b, IMG_SIZE, &img, &d, &h) == ELF_OK);
	CHECK(img.ndyn == 3 && !img.dyn_terminated && has_warning(&d, "DT_NULL"));
	elf_free(&img); free(h);

	build(&m); DYN(&m, 1)->d_val = 0x9000; /* DT_STRTAB outside every PT_LOAD */
	CHECK(parse_exact(m.b, IMG_SIZE, &img, &d, &h) == ELF_OK);
	CHECK(img.strtab == NULL && elf_dyn_str(&img, 1) == NULL && has_warning(&d, "DT_STRTAB"));
	elf_free(&img); free(h);

	build(&m); memset(m.b + OFF_STR, 'a', 16); /* string table without a NUL */
	CHECK(parse_exact(m.b, IMG_SIZE, &img, &d, &h) == ELF_OK);
	CHECK(has_warning(&d, "NUL-terminated") && elf_dyn_str(&img, 1) == NULL);
	elf_free(&img); free(h);

	build(&m); /* two LOADs in descending order: valid but unsorted */
	PH(&m, 2)->p_vaddr = 0x10000;
	*PH(&m, 4) = (Elf64_Phdr){PT_LOAD, PF_R, 0, 0, 0, 0x10, 0x10, 0x1000};
	CHECK(parse_exact(m.b, IMG_SIZE, &img, &d, &h) == ELF_OK && has_warning(&d, "not sorted"));
	elf_free(&img); free(h);

	build(&m); PH(&m, 4)->p_flags |= PF_X;
	CHECK(parse_exact(m.b, IMG_SIZE, &img, &d, &h) == ELF_OK);
	{
		struct elf_diag ld;
		memset(&ld, 0, sizeof ld);
		CHECK(elf_check_loadable(&img, &ld) == ELF_OK && has_warning(&ld, "executable stack"));
	}
	elf_free(&img); free(h);
}

/* ---- robustness: nothing a hostile file does may crash or over-read ---- */

static uint64_t rng_state = 0x9e3779b97f4a7c15ULL;
static uint64_t rng(void)
{
	rng_state ^= rng_state << 13;
	rng_state ^= rng_state >> 7;
	rng_state ^= rng_state << 17;
	return rng_state;
}

static void test_mutations(void)
{
	FILE *null = fopen("/dev/null", "w");
	Img m;
	int ok = 0, bad = 0;

	build(&m);
	/* every single-bit flip in the headers, dynamic section and string table */
	for (size_t pos = 0; pos < 0x440; pos++)
		for (int bit = 0; bit < 8; bit++) {
			Img t = m;
			struct elf_image img;
			struct elf_diag d;
			uint8_t *h;
			t.b[pos] ^= (uint8_t)(1u << bit);
			if (parse_exact(t.b, IMG_SIZE, &img, &d, &h) == ELF_OK) {
				exercise(&img, null);
				elf_free(&img);
				ok++;
			} else
				bad++;
			free(h);
		}
	/* every truncation length */
	for (size_t len = 0; len <= IMG_SIZE; len++) {
		struct elf_image img;
		struct elf_diag d;
		uint8_t *h;
		if (parse_exact(m.b, len, &img, &d, &h) == ELF_OK) {
			exercise(&img, null);
			elf_free(&img);
			ok++;
		} else
			bad++;
		free(h);
	}
	/* random multi-byte corruption */
	for (int it = 0; it < 30000; it++) {
		Img t = m;
		struct elf_image img;
		struct elf_diag d;
		uint8_t *h;
		int n = 1 + (int)(rng() % 4);
		for (int k = 0; k < n; k++)
			t.b[rng() % 0x440] = (uint8_t)rng();
		if (parse_exact(t.b, IMG_SIZE, &img, &d, &h) == ELF_OK) {
			exercise(&img, null);
			elf_free(&img);
			ok++;
		} else
			bad++;
		free(h);
	}
	CHECK(ok > 1000 && bad > 1000); /* the corpus really exercises both outcomes */
	fclose(null);
	printf("mutation corpus: %d parsed, %d rejected, no crashes\n", ok, bad);
}

static void test_real_binary(void)
{
	static const char *paths[] = {"/bin/ls", "/usr/bin/env", "/bin/sh"};
	FILE *null = fopen("/dev/null", "w");
	for (size_t p = 0; p < sizeof paths / sizeof *paths; p++) {
		FILE *f = fopen(paths[p], "rb");
		uint8_t *buf;
		long n;
		struct elf_image img;
		struct elf_diag d;
		uint8_t *h;
		if (!f)
			continue;
		fseek(f, 0, SEEK_END);
		n = ftell(f);
		fseek(f, 0, SEEK_SET);
		buf = malloc((size_t)n);
		CHECK(fread(buf, 1, (size_t)n, f) == (size_t)n);
		fclose(f);

		CHECK(parse_exact(buf, (size_t)n, &img, &d, &h) == ELF_OK);
		if (img.ph) {
			struct elf_diag ld;
			memset(&ld, 0, sizeof ld);
			CHECK(elf_check_loadable(&img, &ld) == ELF_OK);
			CHECK(img.interp != NULL);
			exercise(&img, null);
			elf_free(&img);
		}
		free(h);

		/* corrupt the header area of the real file */
		for (int it = 0; it < 2000; it++) {
			uint8_t *t = malloc((size_t)n);
			memcpy(t, buf, (size_t)n);
			for (int k = 0; k < 1 + (int)(rng() % 3); k++)
				t[rng() % 0x400] = (uint8_t)rng();
			if (elf_parse(t, (size_t)n, &img, &d) == ELF_OK) {
				exercise(&img, null);
				elf_free(&img);
			}
			free(t);
		}
		free(buf);
	}
	fclose(null);
}

int main(void)
{
	test_valid();
	test_header_errors();
	test_segment_errors();
	test_many_loads();
	test_loadability_and_warnings();
	test_mutations();
	test_real_binary();
	printf("%d checks, %d failures\n", checks, failures);
	return failures ? 1 : 0;
}
