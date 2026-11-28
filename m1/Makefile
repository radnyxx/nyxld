CC      ?= gcc
CFLAGS  ?= -O2
WARN    := -std=c11 -Wall -Wextra -Wpedantic -Wshadow -Wformat=2 -Wstrict-prototypes
DEFS    := -D_POSIX_C_SOURCE=200809L
INC     := -Iinclude -Isrc
LIB_SRC := src/elf_parse.c src/elf_dump.c

nyxld: src/main.c $(LIB_SRC) src/elf_parse.h include/elf_defs.h
	$(CC) $(CFLAGS) $(WARN) $(DEFS) $(INC) -o $@ src/main.c $(LIB_SRC)

tests/test_parse: tests/test_parse.c $(LIB_SRC) src/elf_parse.h include/elf_defs.h
	$(CC) -g -O1 -fsanitize=address,undefined -fno-sanitize-recover=undefined $(WARN) $(DEFS) $(INC) -o $@ tests/test_parse.c $(LIB_SRC)

.PHONY: test check-readelf check clean
test: tests/test_parse
	./tests/test_parse

# Compare against binutils readelf on real binaries from this machine.
check-readelf: nyxld
	NYXLD=./nyxld sh tests/compare_readelf.sh /bin/ls /bin/sh /usr/bin/env /usr/bin/readelf /usr/bin/gcc $$(ls /lib/x86_64-linux-gnu/libc.so.6 /lib/x86_64-linux-gnu/libm.so.6 2>/dev/null)

check: test check-readelf

clean:
	rm -f nyxld tests/test_parse
