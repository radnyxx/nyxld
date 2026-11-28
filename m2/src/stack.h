/*
 * stack.h - build the initial process stack the way the kernel does at execve():
 *
 *   high addresses
 *     8 zero bytes
 *     AT_EXECFN string, envp strings, argv strings
 *     platform string ("x86_64"), 16 AT_RANDOM bytes
 *     ... alignment padding ...
 *     auxv pairs, ending with AT_NULL
 *     NULL, envp[] pointers
 *     NULL, argv[] pointers
 *   sp -> argc                      (16-byte aligned, as the SysV ABI requires at entry)
 *   low addresses
 *
 * The builder writes into an ordinary buffer and computes pointers as if that buffer
 * lived at virtual address `vbase`, so it can be unit-tested without a real stack.
 */
#ifndef NYXLD_STACK_H
#define NYXLD_STACK_H

#include <stddef.h>
#include <stdint.h>

/* auxiliary vector types (prefixed: <sys/auxv.h> defines AT_* too) */
#define NYX_AT_NULL 0
#define NYX_AT_PHDR 3
#define NYX_AT_PHENT 4
#define NYX_AT_PHNUM 5
#define NYX_AT_PAGESZ 6
#define NYX_AT_BASE 7
#define NYX_AT_FLAGS 8
#define NYX_AT_ENTRY 9
#define NYX_AT_UID 11
#define NYX_AT_EUID 12
#define NYX_AT_GID 13
#define NYX_AT_EGID 14
#define NYX_AT_PLATFORM 15
#define NYX_AT_HWCAP 16
#define NYX_AT_CLKTCK 17
#define NYX_AT_SECURE 23
#define NYX_AT_RANDOM 25
#define NYX_AT_HWCAP2 26
#define NYX_AT_EXECFN 31
#define NYX_AT_SYSINFO_EHDR 33
#define NYX_AT_MINSIGSTKSZ 51

struct aux_pair {
	uint64_t type, val;
};

/* Lay out the stack in buf[0, size). Pointer-valued auxv entries (AT_PLATFORM, AT_RANDOM,
 * AT_EXECFN) and the terminating AT_NULL are added automatically; pass only the numeric
 * entries in aux[]. Returns 0 and sets *sp_out to the (16-byte aligned) initial stack
 * pointer, or -1 if everything does not fit. */
int stack_build(uint8_t *buf, size_t size, uint64_t vbase, int argc, char *const *argv, char *const *envp,
		const char *execfn, const uint8_t random[16], const char *platform, const struct aux_pair *aux,
		size_t naux, uint64_t *sp_out);

#endif
