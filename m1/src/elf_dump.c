#include <string.h>

#include "elf_parse.h"

#define LLU(x) ((unsigned long long)(x))

static const char *osabi_name(uint8_t v, char *buf, size_t n)
{
	switch (v) {
	case 0: return "UNIX - System V";
	case 3: return "UNIX - GNU";
	case 6: return "UNIX - Solaris";
	case 9: return "UNIX - FreeBSD";
	case 12: return "UNIX - OpenBSD";
	}
	snprintf(buf, n, "0x%02x", v);
	return buf;
}

static void print_flags(FILE *out, uint32_t f)
{
	/* three-character field like readelf: "R E", "RW ", "R  " */
	fprintf(out, "%c%c%c", (f & PF_R) ? 'R' : ' ', (f & PF_W) ? 'W' : ' ', (f & PF_X) ? 'E' : ' ');
}

static void print_pt_type(FILE *out, uint32_t t)
{
	if (strcmp(elf_pt_name(t), "UNKNOWN") == 0)
		fprintf(out, "  %-14s", "UNKNOWN");
	else
		fprintf(out, "  %-14s", elf_pt_name(t));
}

void elf_dump(FILE *out, const struct elf_image *img)
{
	const Elf64_Ehdr *eh = &img->eh;
	char abi[16];

	fprintf(out, "ELF Header:\n  Magic:    ");
	for (int i = 0; i < EI_NIDENT; i++)
		fprintf(out, " %02x", eh->e_ident[i]);
	fprintf(out, "\n  Class:      ELF64\n  Data:       little endian\n  Version:    %u\n", eh->e_ident[EI_VERSION]);
	fprintf(out, "  OS/ABI:     %s\n  ABI ver:    %u\n", osabi_name(eh->e_ident[EI_OSABI], abi, sizeof abi),
		eh->e_ident[EI_ABIVERSION]);
	fprintf(out, "  Type:       %s\n  Machine:    %s\n", elf_type_name(eh->e_type), elf_machine_name(eh->e_machine));
	fprintf(out, "  Entry:      0x%llx\n", LLU(eh->e_entry));
	fprintf(out, "  Program headers: %u at offset %llu (%u bytes each)\n", eh->e_phnum, LLU(eh->e_phoff),
		eh->e_phentsize);
	fprintf(out, "  Section headers: %u at offset %llu (%u bytes each, not parsed)\n", eh->e_shnum, LLU(eh->e_shoff),
		eh->e_shentsize);
	fprintf(out, "  Flags:      0x%x\n\n", eh->e_flags);

	if (eh->e_phnum == 0) {
		fprintf(out, "There are no program headers in this file.\n");
		return;
	}

	fprintf(out, "Program Headers:\n");
	fprintf(out, "  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align\n");
	for (size_t i = 0; i < eh->e_phnum; i++) {
		const Elf64_Phdr *p = &img->ph[i];
		print_pt_type(out, p->p_type);
		fprintf(out, " 0x%6.6llx 0x%16.16llx 0x%16.16llx 0x%6.6llx 0x%6.6llx ", LLU(p->p_offset), LLU(p->p_vaddr),
			LLU(p->p_paddr), LLU(p->p_filesz), LLU(p->p_memsz));
		print_flags(out, p->p_flags);
		fprintf(out, " 0x%llx\n", LLU(p->p_align));
		if (p == img->interp_ph)
			fprintf(out, "      [Requesting program interpreter: %s]\n", img->interp);
	}
	fprintf(out, "\n");

	if (!img->dynamic_ph)
		return;
	fprintf(out, "Dynamic section (%zu entries%s):\n", img->ndyn, img->dyn_terminated ? "" : ", no DT_NULL");
	fprintf(out, "  Tag                Value\n");
	for (size_t i = 0; i < img->ndyn; i++) {
		Elf64_Dyn e;
		const char *name, *s;
		char tagbuf[24];

		if (!elf_dyn_get(img, i, &e))
			break;
		name = elf_dt_name(e.d_tag);
		if (!name) {
			snprintf(tagbuf, sizeof tagbuf, "0x%llx", LLU((uint64_t)e.d_tag));
			name = tagbuf;
		}
		switch (e.d_tag) {
		case DT_NEEDED:
		case DT_SONAME:
		case DT_RPATH:
		case DT_RUNPATH:
			s = elf_dyn_str(img, e.d_val);
			if (s)
				fprintf(out, "  %-18s %s\n", name, s);
			else
				fprintf(out, "  %-18s <invalid string offset 0x%llx>\n", name, LLU(e.d_val));
			break;
		default:
			fprintf(out, "  %-18s 0x%llx\n", name, LLU(e.d_val));
		}
	}
}
