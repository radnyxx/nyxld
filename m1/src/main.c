/*
 * nyxld - a user-space ELF loader.
 *
 * Milestone M1: parse and validate ELF64 files (commands: dump, check).
 * Later milestones add `run` (map and execute), PIE relocation, dynamic linking, tracing.
 */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include "elf_parse.h"

#define NYXLD_VERSION "0.1.0"
#define MAX_FILE (256u << 20)

static const char usage_text[] =
	"nyxld " NYXLD_VERSION " - a user-space ELF loader (milestone M1: parser and validator)\n"
	"\n"
	"usage:\n"
	"  nyxld dump  [--strict] <file>    print the ELF header, program headers and dynamic section\n"
	"  nyxld check [--strict] <file>    validate that nyxld could load <file> (exit 0 = yes)\n"
	"  nyxld version\n"
	"\n"
	"  --strict   treat warnings as errors (exit 2)\n"
	"\n"
	"exit codes: 0 ok, 1 unreadable or malformed file, 2 not loadable / strict warnings, 64 usage\n";

static int usage(void)
{
	fputs(usage_text, stderr);
	return 64;
}

static int read_file(const char *path, uint8_t **buf, size_t *len)
{
	struct stat st;
	size_t got = 0;
	uint8_t *b;
	int fd = open(path, O_RDONLY | O_CLOEXEC);

	if (fd < 0) {
		fprintf(stderr, "nyxld: %s: %s\n", path, strerror(errno));
		return -1;
	}
	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode)) {
		fprintf(stderr, "nyxld: %s: not a regular file\n", path);
		close(fd);
		return -1;
	}
	if ((unsigned long long)st.st_size > MAX_FILE) {
		fprintf(stderr, "nyxld: %s: larger than %u MiB, refusing\n", path, MAX_FILE >> 20);
		close(fd);
		return -1;
	}
	b = malloc(st.st_size > 0 ? (size_t)st.st_size : 1);
	if (!b) {
		fprintf(stderr, "nyxld: out of memory\n");
		close(fd);
		return -1;
	}
	while (got < (size_t)st.st_size) {
		ssize_t n = read(fd, b + got, (size_t)st.st_size - got);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0)
			break; /* file shrank while reading: use what we have */
		got += (size_t)n;
	}
	close(fd);
	*buf = b;
	*len = got;
	return 0;
}

static void print_warnings(const char *path, const struct elf_diag *d)
{
	for (int i = 0; i < d->nwarn; i++)
		fprintf(stderr, "nyxld: %s: warning: %s\n", path, d->warn[i]);
	if (d->warn_dropped)
		fprintf(stderr, "nyxld: %s: warning: ... and %d more\n", path, d->warn_dropped);
}

int main(int argc, char **argv)
{
	const char *cmd, *path = NULL;
	bool strict = false, is_check;
	uint8_t *buf;
	size_t len;
	struct elf_image img;
	struct elf_diag diag, ldiag;
	int rc = 0;

	if (argc < 2)
		return usage();
	cmd = argv[1];
	if (!strcmp(cmd, "version") || !strcmp(cmd, "--version")) {
		puts("nyxld " NYXLD_VERSION);
		return 0;
	}
	if (!strcmp(cmd, "help") || !strcmp(cmd, "--help") || !strcmp(cmd, "-h")) {
		fputs(usage_text, stdout);
		return 0;
	}
	if (strcmp(cmd, "dump") && strcmp(cmd, "check")) {
		fprintf(stderr, "nyxld: unknown command '%s'\n\n", cmd);
		return usage();
	}
	is_check = !strcmp(cmd, "check");
	for (int i = 2; i < argc; i++) {
		if (!strcmp(argv[i], "--strict"))
			strict = true;
		else if (argv[i][0] == '-' && argv[i][1] != '\0') {
			fprintf(stderr, "nyxld: unknown option '%s'\n\n", argv[i]);
			return usage();
		} else if (!path)
			path = argv[i];
		else
			return usage();
	}
	if (!path)
		return usage();

	if (read_file(path, &buf, &len) < 0)
		return 1;
	if (elf_parse(buf, len, &img, &diag) != ELF_OK) {
		fprintf(stderr, "nyxld: %s: error: %s [%s]\n", path, diag.msg, elf_err_name(diag.err));
		free(buf);
		return 1;
	}

	if (is_check) {
		memset(&ldiag, 0, sizeof ldiag);
		if (elf_check_loadable(&img, &ldiag) != ELF_OK) {
			fprintf(stderr, "nyxld: %s: not loadable: %s [%s]\n", path, ldiag.msg, elf_err_name(ldiag.err));
			rc = 2;
		} else {
			printf("%s: loadable (%s, %s, %u program headers)\n", path, elf_type_name(img.eh.e_type),
			       elf_machine_name(img.eh.e_machine), img.eh.e_phnum);
		}
		/* merge loadability warnings after the structural ones */
		for (int i = 0; i < ldiag.nwarn && diag.nwarn < ELF_MAX_WARN; i++)
			memcpy(diag.warn[diag.nwarn++], ldiag.warn[i], sizeof diag.warn[0]);
	} else {
		elf_dump(stdout, &img);
	}

	print_warnings(path, &diag);
	if (strict && diag.nwarn > 0 && rc == 0)
		rc = 2;
	elf_free(&img);
	free(buf);
	return rc;
}
