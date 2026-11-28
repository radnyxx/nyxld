# nyxld

**A user-space ELF loader written from scratch in C.** The goal: map an ELF binary into memory,
set up its stack, resolve its dynamic symbols and jump to it, *without* the kernel's ELF loader or
`ld.so`. It is built in small milestones, and every milestone is tested against the real tools.

> **Status: M1 done** (parser and validator). `run`, PIE relocation and dynamic linking are next.

| milestone | what | status |
|---|---|---|
| **M1** | Parse and validate ELF64 files, `readelf`-style dump | done |
| M2 | Static non-PIE: `mmap` the `PT_LOAD` segments, build argc/argv/envp/auxv, jump in (asm stub) | next |
| M3 | PIE: pick a load bias, apply `RELATIVE` (and `RELR`) relocations | |
| M4 | Dynamic linking: own `.so` files, `DT_NEEDED`, symbol hash lookup, `GLOB_DAT`/`JUMP_SLOT`, init arrays | |
| M5 | `--trace`: print every mapping, relocation and symbol lookup | |

## Build and use

```
make
./nyxld dump /bin/ls          # header, program headers, dynamic section
./nyxld check ./a.out         # could nyxld load this? (exit 0 = yes)
./nyxld check --strict ./a.out  # warnings become errors
```

Needs a C11 compiler and an x86-64 Linux host (little-endian; the structures are read straight from
the file image). No dependencies.

```
$ ./nyxld dump /bin/ls
ELF Header:
  Magic:     7f 45 4c 46 02 01 01 00 00 00 00 00 00 00 00 00
  Type:       DYN (shared object / PIE)
  Machine:    x86-64
  Entry:      0x6d30
  Program headers: 13 at offset 64 (56 bytes each)
  ...
Program Headers:
  Type           Offset   VirtAddr           PhysAddr           FileSiz  MemSiz   Flg Align
  PHDR           0x000040 0x0000000000000040 0x0000000000000040 0x0002d8 0x0002d8 R   0x8
  INTERP         0x000318 0x0000000000000318 0x0000000000000318 0x00001c 0x00001c R   0x1
      [Requesting program interpreter: /lib64/ld-linux-x86-64.so.2]
  LOAD           0x000000 0x0000000000000000 0x0000000000000000 0x0036f8 0x0036f8 R   0x1000
  LOAD           0x004000 0x0000000000004000 0x0000000000004000 0x014f41 0x014f41 R E 0x1000
  ...
Dynamic section (27 entries):
  NEEDED             libselinux.so.1
  NEEDED             libc.so.6
```

The program-header table is printed in the same layout as `readelf -lW`, which makes it easy to diff.

Exit codes: `0` ok, `1` unreadable or malformed file, `2` not loadable (or warnings under `--strict`), `64` usage.

## What gets validated

Every number in an ELF file is attacker-controlled, so nothing is trusted. All offsets and sizes are
range-checked with overflow-safe arithmetic before they are used. A bad file gets a specific error,
never a crash.

| check | error |
|---|---|
| file too small, bad magic, 32-bit, big-endian, bad versions | `too-small`, `bad-magic`, `bad-class`, `bad-endianness`, `bad-version` |
| `e_phentsize` wrong, program header table outside the file, `PN_XNUM` | `bad-phentsize`, `phdr-table-out-of-file`, `unsupported` |
| any segment's file range outside the file (including `offset + size` overflow) | `segment-out-of-file` |
| `PT_LOAD`: `filesz > memsz`, absurd size, `vaddr + memsz` wraps, more than 256 segments | `bad-load-segment` |
| `PT_LOAD`: alignment not a power of two or too large, `vaddr` and `offset` not congruent | `bad-alignment` |
| two `PT_LOAD` segments overlapping in memory | `overlapping-segments` |
| duplicate `PT_INTERP` / `PT_DYNAMIC` / `PT_PHDR` / `PT_TLS` | `duplicate-segment` |
| `PT_INTERP` not NUL-terminated, has an embedded NUL, or has a silly size | `bad-interpreter` |
| `PT_DYNAMIC` size not a multiple of 16 | `bad-dynamic` |

`check` adds loadability rules: type must be `EXEC` or `DYN`, machine must be x86-64, there must be at
least one `PT_LOAD`, and the entry point must lie in an executable one.

Non-fatal oddities are reported as warnings: unsorted `PT_LOAD`s, a dynamic section with no `DT_NULL`, a string table
that is not inside a file-backed segment or not NUL-terminated, an executable stack request, and
`PT_INTERP` (needs M4).

## Testing

```
make test            # unit tests plus corruption fuzzing, under AddressSanitizer + UBSan
make check-readelf   # compare with binutils readelf on real binaries
make check           # both
```

- **Unit tests** craft a minimal valid ELF in memory and break one field at a time, once per rule above,
  checking both the error code and that the message names the real problem.
- **Robustness corpus:** every single-bit flip in the headers, every truncation length, and 30,000 random
  corruptions, each parsed from an exactly-sized heap block so AddressSanitizer catches any over-read.
  Whatever parses is then pushed through every accessor and the dump printer.
- **Real binaries:** the program-header table, interpreter, entry point and `DT_NEEDED` list are compared
  with `readelf` for `/bin/ls`, `/bin/sh`, `libc.so.6` and others.
- The tests themselves were mutation-checked: deliberately removing each validation check makes the suite fail.

## Design notes

- **Own ELF definitions** (`include/elf_defs.h`), written from the spec and independent of the system `<elf.h>`
  (do not include both).
- **The file is read into memory, not `mmap`ed.** A file that shrinks under an `mmap` kills the process with
  `SIGBUS`; a plain `read` cannot be pulled out from under the parser.
- Segment and string lookups go through `elf_vaddr_to_off`, which only resolves addresses inside the
  *file-backed* part of a `PT_LOAD`. M2 will reuse it for mapping.

## Limits (for now)

ELF64 little-endian only, x86-64 only for `check`, section headers are counted but not parsed,
`PN_XNUM` (more than 65,534 program headers) is rejected. Section headers are never needed to load a program.

## License

MIT
