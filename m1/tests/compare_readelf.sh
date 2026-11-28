#!/bin/sh
# Cross-check nyxld against binutils readelf on real binaries.
# Compares: the program-header table (byte for byte after whitespace squeezing), the
# interpreter, the entry point and the DT_NEEDED list. Skips quietly if readelf is missing.
set -eu

NYXLD=${NYXLD:-./nyxld}
command -v readelf >/dev/null 2>&1 || { echo "readelf not found: skipping"; exit 0; }

tmp=$(mktemp -d)
trap 'rm -rf "$tmp"' EXIT
pass=0
failed=0

phdr_rows() { sed -n '/^Program Headers:/,/^$/p' | grep -E '^  [A-Z_]' | grep -v '^  Type' | sed 's/  */ /g'; }

for f in "$@"; do
	[ -r "$f" ] || continue
	"$NYXLD" dump "$f" >"$tmp/mine.txt" 2>"$tmp/mine.err" || { echo "FAIL $f: nyxld exited with an error"; cat "$tmp/mine.err"; failed=$((failed+1)); continue; }
	readelf -lW "$f" >"$tmp/theirs.txt" 2>/dev/null || continue
	ok=1

	phdr_rows <"$tmp/mine.txt" >"$tmp/mine.ph"
	phdr_rows <"$tmp/theirs.txt" >"$tmp/theirs.ph"
	if ! diff -u "$tmp/theirs.ph" "$tmp/mine.ph" >"$tmp/ph.diff"; then ok=0; echo "FAIL $f: program headers differ"; cat "$tmp/ph.diff"; fi

	mine_i=$(sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p' "$tmp/mine.txt")
	their_i=$(sed -n 's/.*Requesting program interpreter: \(.*\)]/\1/p' "$tmp/theirs.txt")
	[ "$mine_i" = "$their_i" ] || { ok=0; echo "FAIL $f: interpreter '$mine_i' vs '$their_i'"; }

	mine_e=$(sed -n 's/^  Entry: *\(0x[0-9a-f]*\).*/\1/p' "$tmp/mine.txt")
	their_e=$(readelf -hW "$f" | sed -n 's/^ *Entry point address: *\(0x[0-9a-f]*\).*/\1/p')
	[ "$mine_e" = "$their_e" ] || { ok=0; echo "FAIL $f: entry $mine_e vs $their_e"; }

	mine_n=$(awk '$1=="NEEDED"{print $2}' "$tmp/mine.txt")
	their_n=$(readelf -dW "$f" 2>/dev/null | sed -n 's/.*Shared library: \[\(.*\)\].*/\1/p')
	[ "$mine_n" = "$their_n" ] || { ok=0; echo "FAIL $f: DT_NEEDED '$mine_n' vs '$their_n'"; }

	if [ $ok = 1 ]; then pass=$((pass+1)); echo "ok   $f"; else failed=$((failed+1)); fi
done

echo "readelf comparison: $pass matched, $failed failed"
[ $failed = 0 ]
