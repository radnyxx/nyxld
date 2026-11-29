# nyxld

### What This Project Actually Is

Normally, when you run a program on Linux (like `./hello`), the **Linux kernel** reads the program file, sets up memory for it, builds its starting stack, and hands control to it. For dynamically linked programs, a helper library called `ld.so` also wires up shared libraries (`.so` files).

**`nyxld`** is a mini replacement for that startup machinery, written in **C** in **user space** (as a normal program, not inside the kernel). You run `./nyxld run ./hello`, and `nyxld` itself reads `./hello`, carves out memory, sets up the fake starting environment, and jumps into `./hello` so it runs.

---

### Basic Building Blocks (From Scratch)

* **ELF (Executable and Linkable Format):** The standard file layout Linux uses for compiled programs (executables) and shared libraries (`.so`). **ELF64** is the 64-bit version.
* **Segments (`PT_LOAD`):** Chunks of the file that must be placed into memory to run—such as code (executable), read-only constants, and read/write variables (including `.bss`, which starts out full of zeros without taking space on disk).
* **Permissions (`r` / `w` / `x`):** Memory protection flags: **r**ead, **w**rite, e**x**ecute. Code needs `x` (and usually `r`), variables need `r` and `w`, and things meant to stay unchangeable get only `r`.
* **`mmap`:** A Linux system call that maps a file (or a block of anonymous memory) into a process's address space.
* **Process Stack & `argc` / `argv` / `envp` / `auxv`:** Before a program's `main()` function runs, its stack holds command-line arguments (`argc`/`argv`), environment variables (`envp`), and an **auxiliary vector (`auxv`)**—key-value hints from the loader like page size, entry point address, and random bytes for security.
* **Entry Point & Assembly Stub:** Every program has a starting address (`e_entry`). Jumping to it from C is tricky because you must switch stacks, clear CPU flags, zero registers (`rdx = 0` so the program doesn't think there is a dynamic-linker cleanup function to call), and jump cleanly (`src/entry_x86_64.S`).

---

### The Milestones (M1 to M5)

The project is built step by step so each layer can be tested before adding complexity:

| Milestone | What It Does | Status |
| :--- | :--- | :--- |
| **M1** | Reads and checks ELF64 headers/tables safely, and prints details like `readelf` (`nyxld dump`). | Done |
| **M2** | Runs **static, fixed-address** programs (no external `.so` files, compiled for a fixed memory address): maps `PT_LOAD` segments, builds the stack, and jumps to the entry point. | Done |
| **M3** | Adds **PIE (Position-Independent Executable)** support: picks a **load bias** (an offset added to addresses so the program can live anywhere in memory), handles `RELATIVE` and packed `RELR` relocations when `--relocate` is passed, and locks down **RELRO** (making certain pointer tables read-only after setup). | Done |
| **M4** | **Dynamic linking** (loading `.so` shared libraries, following `DT_NEEDED`, looking up symbols via hash tables, filling `GLOB_DAT` / `JUMP_SLOT` entries, running init functions). | Next |
| **M5** | **Trace mode**: logs every mapping, relocation, and symbol lookup as it happens. | Planned |

---

### Key Commands and Flags

* `make` / `make check`: Compiles `nyxld` and runs unit tests (with AddressSanitizer/UBSan to catch memory bugs), integration tests comparing output against Linux's normal loader, and `readelf` checks.
* `./nyxld dump /bin/ls`: Inspects ELF headers, program headers, and dynamic entries.
* `./nyxld check ./a.out`: Checks whether `nyxld` can load the file (`exit 0` means yes).
* `./nyxld run ./hello arg1 arg2`: Loads and runs a supported program, returning that program's exit code (or `1`, `2`, or `64` if `nyxld` itself fails before jumping).
* Useful `run` flags:
  * `-v, --verbose`: Prints memory mapping, stack, and jump details to `stderr`.
  * `--copy`: Copies bytes into memory instead of `mmap`ping the file directly (avoids mid-run file changes and works on `noexec` mounts).
  * `--base ADDR`: Forces a PIE to load at an exact address `ADDR`.
  * `--relocate`: Applies `RELATIVE` / `RELR` address adjustments and `RELRO` protections for PIEs that expect the loader to relocate them (do **not** use on `glibc -static-pie`, which relocates itself and has `IRELATIVE` entries that M3 refuses).
  * `--`: Stops option parsing so a program whose name starts with `-` can still be run.

---

### Why "User-Space" Has Limits

Because `nyxld` is a normal process rather than `execve` inside the kernel, `nyxld` itself sits in the same address space alongside the program it launches. That means fixed addresses that collide with `nyxld` fail cleanly, heap growth (`brk`) starts from `nyxld`'s heap, `/proc/self/exe` points to `nyxld`, and some kernel-only startup details (like `rseq`) aren't set up identically.

If you want to dive deeper into one piece—such as how `mmap` + `.bss` zeroing works, how `auxv` and the stack are laid out, or how `RELATIVE`/`RELR` relocations patch pointers—tell me which one to unpack next.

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

`dumb ways to fry... the fuck out of your brain <3`

---
MIT
