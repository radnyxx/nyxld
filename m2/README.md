# nyxld

**A user-space ELF loader written from scratch in C.** It maps an ELF binary into memory, builds the
process stack, and jumps to the entry point *without* the kernel's ELF loader or `ld.so`. It is built in small
milestones, and every milestone is tested against the real tools.

| milestone | what | status |
|---|---|---|
| **M1** | Parse and validate ELF64 files, `readelf`-style dump | done |
| **M2** | Run static, fixed-address programs: `mmap` the segments, build argc/argv/envp/auxv, jump in (asm stub) | done |
| M3 | PIE: pick a load bias, apply `RELATIVE` (and `RELR`) relocations | next |
| M4 | Dynamic linking: own `.so` files, `DT_NEEDED`, symbol hash lookup, `GLOB_DAT`/`JUMP_SLOT`, init arrays | |
| M5 | Trace mode: print every mapping, relocation and symbol lookup | |

## Build and use

```
make
./nyxld run ./hello arg1 arg2         # load and execute a static, non-PIE x86-64 program
./nyxld run -v ./hello                # ...and log every mapping and the initial stack
./nyxld dump /bin/ls                  # ELF header, program headers, dynamic section
./nyxld check ./a.out                 # could nyxld load this? (exit 0 = yes)
```

Needs a C11 compiler and an x86-64 Linux host (little-endian). No dependencies.

```
$ gcc -static -no-pie -O2 -o hello hello.c
$ ./nyxld run -v ./hello
segment 0: vaddr 0x400000 filesz 0x20c memsz 0x20c flags R--
  mmap    [0x400000, 0x401000) r--  file offset 0x0
segment 1: vaddr 0x401000 filesz 0x2c memsz 0x2c flags R-X
  mmap    [0x401000, 0x402000) r-x  file offset 0x1000
...
stack: [0x7f66f9e00000, 0x7f66fa600000) sp=0x7f66fa5ff9b0 argc=1 auxv=17+3 entries
enter: jumping to 0x401000
hello from nyxld
```

It runs real programs, not only toys: statically linked glibc binaries (stdio, `malloc`, `qsort`, the vDSO
`clock_gettime`, threads and thread-local storage) behave exactly as they do under the kernel loader.

| flag | meaning |
|---|---|
| `-v`, `--verbose` | log every mmap/copy/zero/protect step, the stack and the jump to stderr |
| `--copy` | never `mmap` the file: copy segments out of the validated in-memory image (see *Limits*) |
| `--` | end of options (so a program named `-v` can be run) |

For `run`, the exit status is the program's own. Failures before the jump: `1` cannot read/parse/map, `2` not runnable
by this milestone (PIE, dynamic), `64` usage.

## How `run` works

1. **Parse and validate** the file (M1): every offset and size range-checked with overflow-safe arithmetic.
2. **Refuse what it cannot do yet:** `ET_DYN` (PIE) and anything with `PT_INTERP`, with a message naming the milestone.
3. **Map each `PT_LOAD`** at its link-time address using `MAP_FIXED_NOREPLACE`, so an existing mapping is never
   overwritten (a collision is an error, and everything mapped so far is rolled back).
   - File-backed pages are `mmap`ed `MAP_PRIVATE`; the rest of the last file page is zeroed (the file holds
     unrelated bytes there), which needs temporary write access, then `mprotect` sets the final `r/w/x`.
   - `memsz > filesz` (`.bss`) gets anonymous zero pages.
   - A segment whose offset and address are not congruent modulo the page size cannot be `mmap`ed; it is copied.
4. **Build the initial stack** exactly like `execve` does and allocate it with a guard page below:

   ```
   high   8 zero bytes
          AT_EXECFN string | envp strings | argv strings
          "x86_64" (AT_PLATFORM) | 16 random bytes (AT_RANDOM)
          padding
          auxv pairs ... AT_NULL
          NULL, envp[]
          NULL, argv[]
   sp ->  argc                                  (16-byte aligned)
   low
   ```

   Auxiliary vector: `AT_PHDR AT_PHENT AT_PHNUM AT_PAGESZ AT_BASE AT_FLAGS AT_ENTRY AT_UID AT_EUID AT_GID AT_EGID
   AT_SECURE AT_CLKTCK AT_HWCAP AT_RANDOM AT_PLATFORM AT_EXECFN`, plus `AT_HWCAP2`, `AT_SYSINFO_EHDR` (the vDSO) and
   `AT_MINSIGSTKSZ` passed through from nyxld's own process. Static glibc needs `AT_PHDR` to find `PT_TLS`,
   `AT_RANDOM` for stack canaries, and the vDSO for fast `clock_gettime`.
5. **Jump** with a small assembly stub (`src/entry_x86_64.S`): new stack, direction flag clear, all registers zero.
   `rdx = 0` matters: on x86-64 it is the `rtld_fini` pointer, and a static program must see NULL.

## `dump` and `check`

`dump` prints the header, program headers (same layout as `readelf -lW`, so it can be diffed) and dynamic section.
`check` validates loadability. Hostile files get a specific error, never a crash: out-of-file ranges, size overflows,
`filesz > memsz`, overlapping or misaligned segments, duplicate `PT_INTERP`/`PT_DYNAMIC`, bad interpreter strings,
more than 256 segments, and so on (see `src/elf_parse.c`).

## Testing

```
make test         # unit tests under AddressSanitizer + UBSan (parser, stack builder, segment mapper)
make test-run     # run real programs under nyxld, compared with the kernel's loader; mmap and --copy modes
make check-readelf
make check        # everything
```

- **Parser:** one test per validation rule, plus every single-bit flip, every truncation and 30,000 random
  corruptions, all parsed from exactly-sized heap blocks.
- **Stack builder:** layout read back and verified, alignment for any base address, the exact minimum buffer size,
  hostile sizes.
- **Mapper:** real protections are read back from `/proc/self/maps`; `.bss` and page-tail zeroing is checked byte by
  byte; a pre-existing mapping must survive a failed load untouched; the page-sharing and address-space checks.
- **Integration:** freestanding programs print what the kernel gave them (argc/argv/env/auxv, protections, exit
  codes) and the output must be identical under the kernel loader and nyxld. Hand-crafted ELF files cover the
  `mmap` path, the copy path and `.bss`. Static glibc programs cover the real world. `AT_RANDOM` must differ on every run.
- The tests themselves are mutation-checked: deliberately breaking the loader (no tail zeroing, `MAP_FIXED`
  instead of `MAP_FIXED_NOREPLACE`, a misaligned stack, a wrong auxv entry, ...) makes the suite fail.

## Limits (for now)

- **x86-64, little-endian, ELF64, `ET_EXEC` only.** PIE is M3, dynamic linking is M4.
- Segments that share a memory page are refused (rare with modern linkers).
- **Not an exact `execve`:** nyxld's own mappings stay in the address space; a program linked at an address that
  collides with them fails cleanly instead of loading. The program break (`brk`) continues from nyxld's own heap, so
  a program placed *above* it could collide with heap growth. `/proc/self/exe` points at nyxld. Signal dispositions,
  rlimits and the FS base register are inherited. rseq is not set up for the program.
- **`mmap` vs `--copy`:** the file is validated from a copy in memory, then `mmap`ed. Unlike the kernel, a
  user-space loader cannot stop another process modifying the file in between. `--copy` loads exactly the bytes
  that were validated. It also works from filesystems mounted `noexec`, where `mmap(PROT_EXEC)` is refused.

## License

MIT
