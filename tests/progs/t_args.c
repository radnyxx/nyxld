#include "nolibc.h"

typedef struct { unsigned int type, flags; unsigned long off, vaddr, paddr, filesz, memsz, align; } Phdr;
extern char _start[];

void c_start(long *sp)
{
	long argc = sp[0];
	char **argv = (char **)(sp + 1);
	char **envp = argv + argc + 1, **e = envp;
	unsigned long *a, hwcap = 0, vdso = 0, minsig = 0, clktck = 0, uid = ~0UL, gid = ~0UL, euid = ~0UL, egid = ~0UL, pagesz = 0, phent = 0, phnum = 0, entry = 0, phdr = 0, base = 1, secure = 9;
	const char *execfn = 0, *platform = 0;
	const unsigned char *rnd = 0;
	int null_seen = 0, nonzero = 0, covers_start = 0;

	out("argc=");
	out_u((unsigned long)argc);
	out("\n");
	for (long i = 0; i < argc; i++) {
		out("arg[");
		out_u((unsigned long)i);
		out("]=<");
		out(argv[i]);
		out(">\n");
	}
	out("NYXLD_T=");
	for (char **p = envp; *p; p++)
		if (*p[0] == 'N' && seq("NYXLD_T=hello", *p)) {
			out("hello");
			break;
		}
	out("\n");
	out_yn("stack_aligned", ((unsigned long)sp & 15) == 0);

	while (*e)
		e++;
	for (a = (unsigned long *)(e + 1); a[0] || a[1]; a += 2)
		switch (a[0]) {
		case 3: phdr = a[1]; break;
		case 4: phent = a[1]; break;
		case 5: phnum = a[1]; break;
		case 6: pagesz = a[1]; break;
		case 7: base = a[1]; break;
		case 9: entry = a[1]; break;
		case 11: uid = a[1]; break;
		case 12: euid = a[1]; break;
		case 13: gid = a[1]; break;
		case 14: egid = a[1]; break;
		case 16: hwcap = a[1]; break;
		case 17: clktck = a[1]; break;
		case 33: vdso = a[1]; break;
		case 51: minsig = a[1]; break;
		case 15: platform = (const char *)a[1]; break;
		case 23: secure = a[1]; break;
		case 25: rnd = (const unsigned char *)a[1]; break;
		case 31: execfn = (const char *)a[1]; break;
		}
	null_seen = (a[0] == 0);

	out("pagesz=");
	out_u(pagesz);
	out("\nphent=");
	out_u(phent);
	out("\nphnum=");
	out_u(phnum);
	out("\nbase=");
	out_u(base);
	out("\nsecure=");
	out_u(secure);
	out("\n");
	out_yn("auxv_terminated", null_seen);
	out("clktck=");
	out_u(clktck);
	out("\n");
	out_yn("hwcap_nonzero", hwcap != 0);
	out_yn("vdso_present", vdso != 0); /* static glibc silently falls back to a real syscall without it */
	out_yn("minsigstksz_present", minsig != 0);
	out_yn("uid_matches", uid == (unsigned long)sys3(102, 0, 0, 0) && euid == (unsigned long)sys3(107, 0, 0, 0));
	out_yn("gid_matches", gid == (unsigned long)sys3(104, 0, 0, 0) && egid == (unsigned long)sys3(108, 0, 0, 0));
	out_yn("entry_is__start", entry == (unsigned long)_start);
	out_yn("execfn_is_argv0", execfn && argc > 0 && seq(execfn, argv[0]));
	out("platform=");
	out(platform ? platform : "(none)");
	out("\n");
	if (rnd)
		for (int i = 0; i < 16; i++)
			nonzero |= rnd[i];
	out_yn("random_nonzero", nonzero != 0);

	/* AT_PHDR must point at a readable program header table that describes this very program */
	if (phdr && phnum && phent == sizeof(Phdr))
		for (unsigned long i = 0; i < phnum; i++) {
			const Phdr *p = (const Phdr *)(phdr + i * phent);
			if (p->type == 1 && (unsigned long)_start >= p->vaddr && (unsigned long)_start < p->vaddr + p->memsz)
				covers_start = 1;
		}
	out_yn("phdr_describes_this_program", covers_start);
	quit((int)argc);
}
