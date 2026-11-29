#!/usr/bin/env python3
"""Hand-craft tiny ELF64 executables that exercise loader corner cases. Usage: gen_elf.py OUTDIR"""
import os
import struct
import sys

PT_LOAD, PT_INTERP = 1, 3
R, W, X = 4, 2, 1
ET_EXEC, ET_DYN = 2, 3


def ehdr(etype, entry, phnum):
    ident = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 8
    return struct.pack("<16sHHIQQQIHHHHHH", ident, etype, 62, 1, entry, 64, 0, 0, 64, 56, phnum, 64, 0, 0)


def phdr(ptype, flags, off, va, filesz, memsz, align):
    return struct.pack("<IIQQQQQQ", ptype, flags, off, va, va, filesz, memsz, align)


def exit_code(code):  # mov eax,60 ; mov edi,code ; syscall
    return b"\xb8\x3c\x00\x00\x00" + b"\xbf" + struct.pack("<I", code) + b"\x0f\x05"


def exit_with_byte_at(addr):  # mov rax,addr ; movzx edi,byte [rax] ; mov eax,60 ; syscall
    return b"\x48\xb8" + struct.pack("<Q", addr) + b"\x0f\xb6\x38" + b"\xb8\x3c\x00\x00\x00" + b"\x0f\x05"


def write(outdir, name, data):
    with open(os.path.join(outdir, name), "wb") as f:
        f.write(data)
    os.chmod(os.path.join(outdir, name), 0o755)


def main(outdir):
    os.makedirs(outdir, exist_ok=True)
    code_off = 64 + 56  # 0x78

    # 1. the simplest valid program: one page-aligned, congruent R+X segment -> mmap path
    code = exit_code(7)
    body = ehdr(ET_EXEC, 0x400000 + code_off, 1) + phdr(PT_LOAD, R | X, 0, 0x400000, code_off + len(code), code_off + len(code), 0x1000)
    write(outdir, "exit7.elf", body + code)

    # 2. vaddr and file offset NOT congruent modulo the page size (align 1): must use the copy path
    code = exit_code(9)
    off = 0x80
    va = 0x500123
    body = ehdr(ET_EXEC, va, 1) + phdr(PT_LOAD, R | X, off, va, len(code), len(code), 1)
    write(outdir, "exit9_copy.elf", body + b"\x00" * (off - len(body)) + code)

    # 3/4. bss: the file has non-zero garbage right after the segment; memory there must read as zero
    for name, addr in (("bss_tail.elf", 0x600000 + 0x8C + 0x10), ("bss_anon.elf", 0x600000 + 0x1800)):
        code = exit_with_byte_at(addr)
        filesz = code_off + len(code)
        body = ehdr(ET_EXEC, 0x600000 + code_off, 1) + phdr(PT_LOAD, R | W | X, 0, 0x600000, filesz, 0x3000, 0x1000)
        write(outdir, name, body + code + b"A" * 0x400)

    # 5. a minimal PIE (ET_DYN, no relocations needed): loads at a random bias and exits 0
    code = exit_code(0)
    body = ehdr(ET_DYN, code_off, 1) + phdr(PT_LOAD, R | X, 0, 0, code_off + len(code), code_off + len(code), 0x1000)
    write(outdir, "pie.elf", body + code)

    # 6. fixed-address but with an interpreter: dynamic linking is M4
    code = exit_code(0)
    interp = b"/lib64/ld-linux-x86-64.so.2\x00"
    ph_end = 64 + 2 * 56
    iv = ph_end + len(code)
    body = ehdr(ET_EXEC, 0x400000 + ph_end, 2)
    body += phdr(PT_LOAD, R | X, 0, 0x400000, iv + len(interp), iv + len(interp), 0x1000)
    body += phdr(PT_INTERP, R, iv, 0x400000 + iv, len(interp), len(interp), 1)
    write(outdir, "interp.elf", body + code + interp)

    # 7. two segments that live in the same memory page
    code = exit_code(0)
    ph_end = 64 + 2 * 56  # 0xB0: code goes after the program header table
    body = ehdr(ET_EXEC, 0x400000 + ph_end, 2)
    body += phdr(PT_LOAD, R | X, 0, 0x400000, 0x100, 0x100, 1)
    body += phdr(PT_LOAD, R | W, 0x100, 0x400800, 0x10, 0x10, 1)
    blob = body + code
    write(outdir, "shared_page.elf", blob + b"\x00" * (0x110 - len(blob)))

    # 8. a segment above the 47-bit user address space
    code = exit_code(0)
    va = 0x800000000000
    body = ehdr(ET_EXEC, va + code_off, 1) + phdr(PT_LOAD, R | X, 0, va, code_off + len(code), code_off + len(code), 0x1000)
    write(outdir, "outside_va.elf", body + code)


if __name__ == "__main__":
    main(sys.argv[1])
