#!/bin/sh
# Integration tests for `nyxld run`: real programs are run under nyxld and compared with the
# kernel's own loader. Set NYXLD_FLAGS=--copy to test the copy-from-memory path instead of mmap.
set -u

NYXLD=${NYXLD:-./nyxld}
EXTRA=${NYXLD_FLAGS:-}
T=$(mktemp -d)
trap 'rm -rf "$T"' EXIT
ulimit -c 0 2>/dev/null || true
NYXLD_T=hello
export NYXLD_T
TMO=""
command -v timeout >/dev/null 2>&1 && TMO="timeout 30"
pass=0
failed=0

ok() { pass=$((pass + 1)); echo "ok   $1"; }
bad() {
	failed=$((failed + 1))
	echo "FAIL $1"
	shift
	for l in "$@"; do echo "     $l"; done
}

FREESTANDING="-static -no-pie -nostdlib -fno-pic -fno-stack-protector -fno-asynchronous-unwind-tables -O1 -Wl,--build-id=none"
for p in t_hello t_exit t_args t_mem t_rand; do
	gcc $FREESTANDING -o "$T/$p" "tests/progs/$p.c" || { echo "cannot build tests/progs/$p.c"; exit 1; }
done
python3 tests/gen_elf.py "$T/elf" || { echo "cannot generate crafted ELF files"; exit 1; }

# stdout + exit status of a run, stderr dropped (a signal death shows up as status 128+N)
native() { ( $TMO "$@" ) 2>/dev/null; echo "status=$?"; }
mine() { prog=$1; shift; ( $TMO "$NYXLD" run $EXTRA "$prog" "$@" ) 2>/dev/null; echo "status=$?"; }

same() { # same NAME PROG ARGS...   - identical behaviour under the kernel loader and nyxld
	name=$1; prog=$2; shift 2
	{ a=$(native "$prog" "$@" </dev/null); b=$(mine "$prog" "$@" </dev/null); } 2>/dev/null
	if [ "$a" = "$b" ]; then ok "$name"; else bad "$name" "kernel: $a" "nyxld:  $b"; fi
}
same_stdin() { # same_stdin NAME TEXT PROG ARGS...
	name=$1; text=$2; prog=$3; shift 3
	{ a=$(printf '%s' "$text" | native "$prog" "$@"); b=$(printf '%s' "$text" | mine "$prog" "$@"); } 2>/dev/null
	if [ "$a" = "$b" ]; then ok "$name"; else bad "$name" "kernel: $a" "nyxld:  $b"; fi
}
status_is() { # status_is NAME WANT FILE
	name=$1; want=$2; f=$3
	got=$( { ( $TMO "$NYXLD" run $EXTRA "$f" ) 2>/dev/null; echo $?; } 2>/dev/null )
	if [ "$got" = "$want" ]; then ok "$name"; else bad "$name" "want exit $want, got $got"; fi
}
rejects() { # rejects NAME WANT_STATUS NEEDLE FILE
	name=$1; want=$2; needle=$3; f=$4
	msg=$( $TMO "$NYXLD" run $EXTRA "$f" 2>&1 >/dev/null )
	st=$?
	case "$msg" in
	*"$needle"*) [ "$st" = "$want" ] && ok "$name" || bad "$name" "want exit $want, got $st" ;;
	*) bad "$name" "message did not contain '$needle'" "got: $msg" ;;
	esac
}

echo "== freestanding programs: kernel loader vs nyxld =="
out=$(mine "$T/t_hello")
[ "$out" = "hello from nyxld
status=0" ] && ok "hello world prints the right text" || bad "hello world" "$out"
same "hello world (kernel and nyxld agree)" "$T/t_hello"
same "exit status 0" "$T/t_exit" 0
same "exit status 42" "$T/t_exit" 42
same "exit status 255" "$T/t_exit" 255
same "argc/argv/env/auxv, no args" "$T/t_args"
same "argc/argv/env/auxv, awkward args" "$T/t_args" one "two words" "" 'q"uote' "-v" "--copy" "--"
same "500 arguments" "$T/t_args" $(seq 1 500)
BIGENV=$(head -c 100000 /dev/zero | tr '\0' a) same "100 KB environment variable" "$T/t_args" x
same "data, bss (multi-page) and rodata" "$T/t_mem" ok
same "writing .rodata faults" "$T/t_mem" ro-write
same "writing the text segment faults" "$T/t_mem" text-write
same "executing the stack faults" "$T/t_mem" stack-exec

# AT_RANDOM seeds stack canaries and pointer guards: it must be fresh random data on every run
r1=$($TMO "$NYXLD" run $EXTRA "$T/t_rand" 2>/dev/null)
r2=$($TMO "$NYXLD" run $EXTRA "$T/t_rand" 2>/dev/null)
r3=$($TMO "$NYXLD" run $EXTRA "$T/t_rand" 2>/dev/null)
if [ ${#r1} = 32 ] && [ "$r1" != "$r2" ] && [ "$r2" != "$r3" ] && [ "$r1" != "$r3" ] && [ "$r1" != 00000000000000000000000000000000 ]; then
	ok "AT_RANDOM is fresh random data on every run"
else
	bad "AT_RANDOM is fresh random data on every run" "$r1" "$r2" "$r3"
fi

echo "== crafted ELF files =="
status_is "congruent R+X segment (mmap path)" 7 "$T/elf/exit7.elf"
status_is "non-congruent offset (copy path)" 9 "$T/elf/exit9_copy.elf"
status_is "bss: rest of the last file page reads as zero" 0 "$T/elf/bss_tail.elf"
status_is "bss: anonymous pages read as zero" 0 "$T/elf/bss_anon.elf"
same "bss_tail: kernel and nyxld agree" "$T/elf/bss_tail.elf"

echo "== refusals =="
rejects "PIE is refused (needs M3)" 2 "M3" "$T/elf/pie.elf"
rejects "dynamic executable is refused (needs M4)" 2 "M4" "$T/elf/interp.elf"
rejects "segments sharing a page are refused" 1 "share a memory page" "$T/elf/shared_page.elf"
rejects "segment above user address space is refused" 1 "user address space" "$T/elf/outside_va.elf"
head -c 200 /dev/zero | tr '\0' x >"$T/text.txt"  # long enough to get past the size check
rejects "non-ELF file" 1 "not an ELF file" "$T/text.txt"
rejects "directory" 1 "not a regular file" "$T"
rejects "missing file" 1 "No such file" "$T/nope"

echo "== -v logging =="
log=$( $TMO "$NYXLD" run -v $EXTRA "$T/t_hello" 2>&1 >/dev/null )
case "$log" in
*"enter: jumping to"*"stack:"* | *"stack:"*"enter: jumping to"*) ok "-v logs the stack and the jump" ;;
*) bad "-v logging" "$log" ;;
esac

echo "== static glibc programs =="
if gcc -O1 -static -no-pie -o "$T/g_hello" tests/progs/g_hello.c 2>/dev/null; then
	same_stdin "glibc: stdio, malloc, qsort, vDSO clock_gettime, stdin" "some input
over two lines
" "$T/g_hello" alpha "beta gamma"
	same_stdin "glibc: no stdin data" "" "$T/g_hello"
else
	echo "skip static glibc (no static libc on this machine)"
fi
if gcc -O1 -static -no-pie -pthread -o "$T/g_threads" tests/progs/g_threads.c 2>/dev/null; then
	same "glibc: threads and thread-local storage" "$T/g_threads"
fi

echo
echo "run tests: $pass passed, $failed failed"
[ "$failed" = 0 ]
