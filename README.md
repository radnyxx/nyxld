# nyxld (shit's still in progress cause im an intp 3w4 haha --pls tell me this is a valid reason)

normally, when you run a program on linux (like `./hello`), the linux kernel reads the program file, sets up memory for it, builds its starting stack, and hands control to it(u're sudo remember?) for dynamically linked programs, a helper library called `ld.so` also wires up shared libraries (`.so` files). --ts is basically helping you execute all your progs

nyx(suffix of rad) is basically a replacement for that startup machinery, written in C in user space (as a normal program, not inside the kernel). You run `./nyxld run ./hello`, and my pretty nyx itself reads your `./hello`, carves out memory, sets up the fake starting environment, and jumps into `./hello` so it runs...

---

### Key Commands and Flags

* `make` / `make check`: compiles nyxld and runs unit tests with AddressSanitizer/UBSan to catch memory bugs, integration tests comparing output against linux's normal loader, and readelf checks.
* `./nyxld dump /bin/ls`: inspects ELF headers, program headers, and dynamic entries.
* `./nyxld check ./a.out`: checks whether nyxld can load the file (exit 0 means yes).
* `./nyxld run ./hello arg1 arg2`: Loads and runs a supported program, returning that program's exit code (or `1`, `2`, or `64` if `nyxld` itself fails before jumping).
* Useful `run` flags:
  * `-v, --verbose`: Prints memory mapping, stack, and jump details to stderr.
  * `--copy`: Copies bytes into memory instead of mmap ping the file directly (avoids mid-run file changes and works on noexec mounts).
  * `--base ADDR`: Forces a PIE to load at an exact address ADDR.
  * `--relocate`: Applies `RELATIVE` / `RELR` address adjustments and `RELRO` protections for PIEs that expect the loader to relocate them (do not use on glibc -static-pie, which relocates itself and has `IRELATIVE` entries that M3 refuses).
  * `--`: Stops option parsing so a program whose name starts with `-` can still be run.

---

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

Needs a C11 compiler and an x86-64 Linux host (little-endian). No dependencies :3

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
