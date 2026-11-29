CC      ?= gcc
CFLAGS  ?= -O2
WARN    := -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Wstrict-prototypes
DEFS    := -D_POSIX_C_SOURCE=200809L
INC     := -Iinclude -Isrc
LIB_SRC := src/elf_parse.c src/elf_dump.c
RUN_SRC := src/stack.c src/loader.c src/reloc.c src/entry_x86_64.S

HDRS    := src/elf_parse.h src/loader.h src/reloc.h src/stack.h include/elf_defs.h

nyxld: src/main.c $(LIB_SRC) $(RUN_SRC) $(HDRS)
	$(CC) $(CFLAGS) $(WARN) $(DEFS) $(INC) -o $@ src/main.c $(LIB_SRC) $(RUN_SRC)

SAN := -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined

tests/test_parse: tests/test_parse.c $(LIB_SRC) $(HDRS)
	$(CC) $(SAN) $(WARN) $(DEFS) $(INC) -o $@ tests/test_parse.c $(LIB_SRC)

tests/test_loader: tests/test_loader.c $(LIB_SRC) $(RUN_SRC) $(HDRS)
	$(CC) $(SAN) $(WARN) -Wno-missing-field-initializers $(DEFS) $(INC) -o $@ tests/test_loader.c $(LIB_SRC) $(RUN_SRC)

tests/test_reloc: tests/test_reloc.c $(LIB_SRC) $(RUN_SRC) $(HDRS)
	$(CC) $(SAN) $(WARN) -Wno-missing-field-initializers $(DEFS) $(INC) -o $@ tests/test_reloc.c $(LIB_SRC) $(RUN_SRC)

.PHONY: test test-run check-readelf check clean
test: tests/test_parse tests/test_loader tests/test_reloc
	./tests/test_parse
	./tests/test_loader
	./tests/test_reloc

# Run real programs under nyxld and compare with the kernel's loader, in both load modes.
test-run: nyxld
	NYXLD=./nyxld sh tests/run_tests.sh
	NYXLD=./nyxld NYXLD_FLAGS=--copy sh tests/run_tests.sh

# Compare against binutils readelf on real binaries from this machine.
check-readelf: nyxld
	NYXLD=./nyxld sh tests/compare_readelf.sh /bin/ls /bin/sh /usr/bin/env /usr/bin/readelf /usr/bin/gcc $$(ls /lib/x86_64-linux-gnu/libc.so.6 /lib/x86_64-linux-gnu/libm.so.6 2>/dev/null)

check: test test-run check-readelf

clean:
	rm -f nyxld tests/test_parse tests/test_loader tests/test_reloc
