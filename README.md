# nyxld

**A user-space ELF loader written from scratch in C.** It maps an ELF binary into memory, builds the
process stack, and jumps to the entry point *without* the kernel's ELF loader or `ld.so`. It is built in small
milestones, and every milestone is tested against the real tools.

M1	Reads and checks ELF64 headers/tables safely, and prints details like readelf (nyxld dump).
M2	Runs static, fixed-address programs (no external .so files, compiled for a fixed memory address): 
    maps PT_LOAD segments, builds the stack, and jumps to the entry point.
M3	Adds PIE (Position-Independent Executable) support: picks a load bias (an offset added to addresses 
    so the program can live anywhere in memory), handles RELATIVE and packed RELR relocations when --relocate 
    is passed, and locks down RELRO (making certain pointer tables read-only after setup).
M4	Dynamic linking (loading .so shared libraries, following DT_NEEDED, looking up symbols via hash tables, 
    filling GLOB_DAT / JUMP_SLOT entries, running init functions).
M5	Trace mode: logs every mapping, relocation, and symbol lookup as it happens.

## Build and use

```
make
./nyxld run ./hello arg1 arg2         # load and execute a static x86-64 program (fixed-address or PIE)
./nyxld run -v ./hello                # ...and log every mapping and the initial stack
./nyxld run --base 0x200000000000 ./spie        # PIE at a chosen, reproducible address
./nyxld run --relocate ./bare-pie               # PIE that expects the loader to relocate it (see below)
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

statically linked glibc binaries (stdio, `malloc`, `qsort`, the vDSO
`clock_gettime`, threads and thread-local storage) behave exactly as they do under the kernel loader. [hell yea]

| flag | meaning |
|---|---|
| `-v`, `--verbose` | log every mmap/copy/zero/protect step, the stack and the jump to stderr |
| `--copy` | never `mmap` the file: copy segments out of the validated in-memory image (see *Limits*) |
| `--relocate` | PIE only: apply `RELATIVE` / `RELR` relocations and RELRO here (see *Position-independent programs*) |
| `--base ADDR` | PIE only: load at exactly `ADDR` instead of a random address |
| `--` | end of options (so a program named `-v` can be run) |

For `run`, the exit status is the program's own. Failures before the jump: `1` cannot read/parse/map, `2` not runnable
by this milestone (has an interpreter), `64` usage.

## How `run` works

1. **Parse and validate** the file (M1): every offset and size range-checked with overflow-safe arithmetic.
2. **Refuse what it cannot do yet:** anything with `PT_INTERP` (a dynamic executable), with a message naming the milestone.
3. **Map each `PT_LOAD`**. Fixed-address programs go at their link-time address using `MAP_FIXED_NOREPLACE`, so an
   existing mapping is never overwritten (a collision is an error, and everything mapped so far is rolled back).
   Position-independent programs are described in their own section below.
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

## Position-independent programs (M3)

An `ET_DYN` program with no interpreter can be loaded anywhere. nyxld:

1. **Reserves the whole span** `[bias, bias + span)` as `PROT_NONE` in one `mmap`, so the kernel's address-space
   randomisation picks the spot and nothing else can land in the gaps between segments. The bias is rounded up to the
   image's largest segment alignment (a 2 MiB-aligned image gets a 2 MiB-aligned bias). `--base ADDR` reserves exactly
   `[ADDR, ADDR + span)` instead, which fails cleanly if anything is already there.
2. **Maps each segment over its own reservation**, at `bias + vaddr`.
3. **Adds the bias** to `AT_PHDR` and `AT_ENTRY`.

**Who relocates?** The kernel's own loader only maps a PIE; it never relocates. A glibc `-static-pie` binary relocates
*itself* at startup, and for packed `RELR` relocations that self-relocation *adds* the bias to what is already in
memory, so a loader that relocated first would corrupt it. So the default matches the kernel: pick a bias, map, jump.

`--relocate` is for programs that expect a loader to do the work (built with `-pie -Wl,--no-dynamic-linker`, no
interpreter, nobody else to relocate them; without it they crash, under the kernel too). It:

- applies `R_X86_64_RELATIVE` entries (`DT_RELA`, `DT_JMPREL`) and packed `DT_RELR` entries (address entries and
  63-bit bitmaps), validating every table and target, then
- makes the `PT_GNU_RELRO` region read-only, as `ld.so` would.

Relocations that need a *symbol* (`GLOB_DAT`, `JUMP_SLOT`, `R_X86_64_64`, `IRELATIVE`, TLS) are refused with a message
naming milestone M4, never silently skipped. Do not use `--relocate` on a glibc static-pie: it has `IRELATIVE` entries
(refused) and does its own relocation anyway.

## `dump` and `check`

`dump` prints the header, program headers (same layout as `readelf -lW`, so it can be diffed) and dynamic section.
`check` validates loadability. Hostile files get a specific error, never a crash: out-of-file ranges, size overflows,
`filesz > memsz`, overlapping or misaligned segments, duplicate `PT_INTERP`/`PT_DYNAMIC`, bad interpreter strings,
more than 256 segments, and so on (see `src/elf_parse.c`).

## Testing

```
make test         # unit tests under AddressSanitizer + UBSan (parser, stack builder, mapper, relocations)
make test-run     # run real programs under nyxld, compared with the kernel's loader; mmap and --copy modes
make check-readelf
make check        # everything
```

- **Parser:** one test per validation rule, plus every single-bit flip, every truncation and 30,000 random
  corruptions, all parsed from exactly-sized heap blocks.
- **Stack builder:** layout read back and verified, alignment for any base address, the exact minimum buffer size,
  hostile sizes.
- **Relocation and PIE:** a crafted PIE with `RELA` and `RELR` tables, checked slot by slot (including untouched
  neighbours, back-to-back bitmaps, the 63rd bitmap bit and the last 8 bytes of a segment); RELRO protections read
  back from `/proc/self/maps`; alignment, `--base` collisions and 20 hostile-table cases, each of which must be an
  error and never a crash.
- **Mapper:** real protections are read back from `/proc/self/maps`; `.bss` and page-tail zeroing is checked byte by
  byte; a pre-existing mapping must survive a failed load untouched; the page-sharing and address-space checks.
- **Integration:** freestanding programs print what the kernel gave them (argc/argv/env/auxv, protections, exit
  codes) and the output must be identical under the kernel loader and nyxld. Hand-crafted ELF files cover the
  `mmap` path, the copy path and `.bss`. Static glibc programs (also built as `-static-pie`) cover the real world. `AT_RANDOM` must differ on every run.
  A freestanding PIE must crash identically under the kernel and under nyxld without `--relocate`, and print exact
  expected output with it.
- The tests themselves are mutation-checked: deliberately breaking the loader (no tail zeroing, `MAP_FIXED`
  instead of `MAP_FIXED_NOREPLACE`, a misaligned stack, a wrong auxv entry, ...) makes the suite fail.

MIT
