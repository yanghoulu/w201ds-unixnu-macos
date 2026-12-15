#!/usr/bin/env python3
"""W201DS post-MMU framebuffer diagnostic probe & early-exception hex dumper.

Maps 0x80000000..0xBFFFFFFF (1 GiB L1 Block, Normal Non-Cacheable MAIR[1]=0x44)
into TTBR0_EL1[2] right before MSR SCTLR_EL1, x0 so the 1200x1920x32bpp DPU
framebuffer at 0xB0000000 remains directly writable after the MMU turns on
until _arm_vm_init() replaces TTBR0_EL1.

Visual markers (24x24 squares, bottom-right):
  Row 1 (y=1872): Green (DarwinBoot) | Blue (_start) | Magenta (pre-MSR SCTLR)
  Row 2 (y=1824, left to right):
    Box A (x=900,  Yellow #FFFF00): AFTER_MMU_VA (MMU is ON!)
    Box B (x=936,  Cyan   #00FFFF): _arm_init entry (TTBR1 KVA!)
    Box C (x=972,  Orange #FF8000): after _OSRuntimeSignStructors
    Box D (x=1008, White  #FFFFFF): after _static_if_init
    Box E (x=1044, Lime   #80FF00): after _PE_init_platform(FALSE)
    Box F (x=1080, Sky    #40A0FF): after _ml_parse_cpu_topology
    Box G (x=1116, Pink   #FF60B0): right before _arm_vm_init

Early exception catcher on VBAR + 0x000, 0x180, 0x200, 0x380:
  Checks AT S1E1W on 0xB0000000 (saving x0 in SP_EL0, zero clobber if unmapped).
  If 0xB0000000 is mapped, paints a dark red banner and prints 6 hex lines:
    Line 0: Vector offset (0000 / 0180 / 0200 / 0380)
    Line 1: ESR_EL1
    Line 2: ELR_EL1
    Line 3: FAR_EL1
    Line 4: LR (x30)
    Line 5: SP
  Then halts so the crash registers remain frozen on screen.
"""
import argparse
import struct
import subprocess
import tempfile
from pathlib import Path

# 5x7 hex glyphs: row 0 = top (bits 4..0), bit 0 = left col, bit 4 = right col.
GLYPH_PATTERNS = {
    0x0: [" ### ", "#   #", "#  ##", "# # #", "##  #", "#   #", " ### "],
    0x1: ["  #  ", " ##  ", "  #  ", "  #  ", "  #  ", "  #  ", " ### "],
    0x2: [" ### ", "#   #", "    #", "  ## ", " #   ", "#    ", "#####"],
    0x3: [" ### ", "#   #", "    #", "  ## ", "    #", "#   #", " ### "],
    0x4: ["   # ", "  ## ", " # # ", "#  # ", "#####", "   # ", "   # "],
    0x5: ["#####", "#    ", "#### ", "    #", "    #", "#   #", " ### "],
    0x6: [" ### ", "#    ", "#### ", "#   #", "#   #", "#   #", " ### "],
    0x7: ["#####", "    #", "   # ", "  #  ", " #   ", " #   ", " #   "],
    0x8: [" ### ", "#   #", "#   #", " ### ", "#   #", "#   #", " ### "],
    0x9: [" ### ", "#   #", "#   #", " ####", "    #", "   # ", " ##  "],
    0xA: [" ### ", "#   #", "#   #", "#####", "#   #", "#   #", "#   #"],
    0xB: ["#### ", "#   #", "#   #", "#### ", "#   #", "#   #", "#### "],
    0xC: [" ### ", "#   #", "#    ", "#    ", "#    ", "#   #", " ### "],
    0xD: ["#### ", "#   #", "#   #", "#   #", "#   #", "#   #", "#### "],
    0xE: ["#####", "#    ", "#    ", "#### ", "#    ", "#    ", "#####"],
    0xF: ["#####", "#    ", "#    ", "#### ", "#    ", "#    ", "#    "],
}


def encode_font():
    vals = []
    for d in range(16):
        rows = GLYPH_PATTERNS[d]
        bits = 0
        for r, line in enumerate(rows):
            for c, ch in enumerate(line):
                if ch == "#":
                    bits |= 1 << (r * 5 + c)
        vals.append(bits)
    return vals


def load_segments(data):
    magic, _, _, _, ncmds = struct.unpack_from("<IiiII", data, 0)
    if magic != 0xFEEDFACF:
        raise SystemExit("Not a 64-bit Mach-O")
    segs = []
    off = 32
    for _ in range(ncmds):
        cmd, sz = struct.unpack_from("<II", data, off)
        if cmd == 0x19:
            _, vmaddr, vmsize, fileoff, filesize = struct.unpack_from("<16sQQQQ", data, off + 8)
            if filesize:
                segs.append((vmaddr, vmsize, fileoff, filesize))
        off += sz
    return segs


def va2off(segs, va):
    for vm, vs, fo, fs in segs:
        if vm <= va < vm + min(vs, fs):
            return fo + (va - vm)
    raise SystemExit(f"VA {va:#x} not in file-backed segment")


def branch_insn(src, dst):
    delta = (dst - src) // 4
    if (dst - src) % 4 != 0 or not -(1 << 25) <= delta < (1 << 25):
        raise SystemExit(f"Branch out of range: {src:#x} -> {dst:#x}")
    return 0x14000000 | (delta & 0x3FFFFFF)


def load_symbols(kernel):
    out = subprocess.check_output(["llvm-nm", "-n", str(kernel)], text=True)
    by_addr = {}
    by_name = {}
    for line in out.splitlines():
        parts = line.split()
        if len(parts) == 3:
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            by_addr.setdefault(addr, parts[2])
            by_name.setdefault(parts[2], addr)
    return by_addr, by_name


def find_call(data, segs, by_addr, by_name, fn_name, callee_name, occ=1):
    starts = sorted(by_addr)
    low = by_name[fn_name]
    high = next(a for a in starts if a > low)
    hits = []
    for va in range(low, high, 4):
        w = struct.unpack_from("<I", data, va2off(segs, va))[0]
        if (w >> 26) == 0b100101:
            d = w & 0x3FFFFFF
            if d & (1 << 25):
                d -= 1 << 26
            tgt = va + d * 4
            if by_addr.get(tgt) == callee_name:
                hits.append((va, tgt))
    if len(hits) < occ:
        raise SystemExit(f"{fn_name}: expected >= {occ} calls to {callee_name}, got {len(hits)}")
    return hits[occ - 1]


def find_mmu_enable(data, segs, start_first_cpu):
    for va in range(start_first_cpu, start_first_cpu + 0x1000, 4):
        w0 = struct.unpack_from("<I", data, va2off(segs, va))[0]
        w1 = struct.unpack_from("<I", data, va2off(segs, va + 4))[0]
        w8 = struct.unpack_from("<I", data, va2off(segs, va + 0x20))[0]
        w9 = struct.unpack_from("<I", data, va2off(segs, va + 0x24))[0]
        if (w0, w1, w8, w9) == (0xD5181000, 0xD5033FDF, 0xD2A00600, 0xD5181040):
            return va, va + 0x20
    raise SystemExit("Could not locate MSR SCTLR_EL1 / ISB / CPACR sequence")


def unixthread_pc(data):
    off = 32
    for _ in range(struct.unpack_from("<I", data, 16)[0]):
        cmd, sz = struct.unpack_from("<II", data, off)
        if cmd == 0x5:
            return struct.unpack_from("<Q", data, off + 16 + 32 * 8)[0]
        off += sz
    raise SystemExit("No LC_UNIXTHREAD found")


def assemble_blob(asm_src, base_va, defs, tmpdir):
    asm_file = tmpdir / "diag.S"
    obj_file = tmpdir / "diag.o"
    elf_file = tmpdir / "diag.elf"
    bin_file = tmpdir / "diag.bin"
    asm_file.write_text(asm_src, encoding="utf-8")
    subprocess.run(["clang", "--target=aarch64-none-elf", "-c", str(asm_file), "-o", str(obj_file)], check=True)
    ld_cmd = ["ld.lld", f"-Ttext={base_va:#x}"]
    for k, v in defs.items():
        ld_cmd.append(f"--defsym={k}={v:#x}")
    ld_cmd += ["-e", "diag_start", str(obj_file), "-o", str(elf_file)]
    subprocess.run(ld_cmd, check=True)
    subprocess.run(["llvm-objcopy", "-O", "binary", str(elf_file), str(bin_file)], check=True)
    nm_out = subprocess.check_output(["llvm-nm", str(elf_file)], text=True)
    syms = {}
    for line in nm_out.splitlines():
        parts = line.split()
        if len(parts) == 3:
            syms[parts[2]] = int(parts[0], 16)
    return bin_file.read_bytes(), syms


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("kernel", type=Path)
    args = ap.parse_args()

    data = bytearray(args.kernel.read_bytes())
    segs = load_segments(data)
    by_addr, by_name = load_symbols(args.kernel)

    entry_va = unixthread_pc(data)
    start_first_cpu = by_name["_start_first_cpu"]
    mmu_enable_va, after_mmu_va = find_mmu_enable(data, segs, start_first_cpu)
    arm_init_va = by_name["_arm_init"]
    vbar_va = by_name["_ExceptionVectorsBase"]

    call_sign, tgt_sign = find_call(data, segs, by_addr, by_name, "_arm_init", "_OSRuntimeSignStructors", 1)
    call_static, tgt_static = find_call(data, segs, by_addr, by_name, "_arm_init", "_static_if_init", 1)
    call_plat, tgt_plat = find_call(data, segs, by_addr, by_name, "_arm_init", "_PE_init_platform", 1)
    call_topo, tgt_topo = find_call(data, segs, by_addr, by_name, "_arm_init", "_ml_parse_cpu_topology", 1)
    call_vm, tgt_vm = find_call(data, segs, by_addr, by_name, "_arm_init", "_arm_vm_init", 1)

    # Verify cave 0x500..0xff0 relative to (entry_va & ~0xfff) is zeroed
    cave_base = (entry_va & ~0xFFF) + 0x500
    cave_end = (entry_va & ~0xFFF) + 0xFF0
    if any(data[va2off(segs, cave_base):va2off(segs, cave_end)]):
        raise SystemExit(f"Cave {cave_base:#x}..{cave_end:#x} is not empty!")

    # Verify VBAR slots are single B + NOPs and extract original branch targets
    vbar_info = {}
    for off_v in (0x000, 0x180, 0x200, 0x380):
        va = vbar_va + off_v
        w = struct.unpack_from("<I", data, va2off(segs, va))[0]
        if (w >> 26) != 0b000101:
            raise SystemExit(f"VBAR+{off_v:#x} ({va:#x}) is not a B instruction: {w:#010x}")
        d = w & 0x3FFFFFF
        if d & (1 << 25):
            d -= 1 << 26
        vbar_info[off_v] = (va, va + d * 4)

    # Verify _arm_init[0] is PACIBSP (HINT NOP on ARMv8.2)
    arm_init_w0 = struct.unpack_from("<I", data, va2off(segs, arm_init_va))[0]
    if arm_init_w0 != 0xD503237F:
        raise SystemExit(f"_arm_init[0] expected PACIBSP (0xd503237f), got {arm_init_w0:#010x}")

    font_words = "\n".join(f"  .quad 0x{val:016x}" for val in encode_font())

    asm = f"""
.text
.global diag_start
.global stub_stage1
.global stub_stage2
.global stub_box_a
.global stub_box_b
.global stub_box_c
.global stub_box_d
.global stub_box_e
.global stub_box_f
.global stub_box_g
.global early_exc_dump

diag_start:

// draw_box_row1: x9 = pixel X, w10 = BGRA color, x15 = return addr
// Draws 24x24 box at y=1872 (offset 0x891C00 from 0xB0000000).
// Clobbers ONLY x9-x14 + NZCV.
draw_box_row1:
  movz x11, #0x1C00
  movk x11, #0xB089, lsl #16
  b    draw_box_common

// draw_box_row2: x9 = pixel X, w10 = BGRA color, x15 = return addr
// Draws 24x24 box at y=1824 (offset 0x859800 from 0xB0000000).
draw_box_row2:
  movz x11, #0x9800
  movk x11, #0xB085, lsl #16

draw_box_common:
  add  x11, x11, x9, lsl #2
  mov  x14, #4800
  mov  x12, #24
1:
  mov  x13, #96
2:
  subs x13, x13, #4
  str  w10, [x11, x13]
  b.ne 2b
  add  x11, x11, x14
  subs x12, x12, #1
  b.ne 1b
  dsb  sy
  br   x15

// Stage 1: kernel entry (MMU off) -> Blue at x=1116, row 1
stub_stage1:
  mov  x9, #1116
  movz w10, #0x00FF
  movk w10, #0xFF00, lsl #16
  adr  x15, 1f
  b    draw_box_row1
1:
  b    sym_start_first_cpu

// Stage 2: pre-MSR SCTLR_EL1 (MMU off) -> Magenta at x=1152, row 1
// Also maps 0x80000000..0xBFFFFFFF into TTBR0_EL1[2] as 1 GiB Normal-NC L1 block!
stub_stage2:
  mov  x9, #1152
  movz w10, #0x00FF
  movk w10, #0xFFFF, lsl #16
  adr  x15, 1f
  b    draw_box_row1
1:
  mrs  x11, ttbr0_el1
  and  x11, x11, #0x0000fffffffff000
  movz x12, #0x0705
  movk x12, #0x8000, lsl #16
  movk x12, #0x0060, lsl #48
  str  x12, [x11, #16]
  dsb  sy
  tlbi vmalle1
  dsb  ish
  isb
  msr  sctlr_el1, x0
  b    sym_mmu_enable_next

// Box A: AFTER_MMU_VA (MMU IS ON!) -> Yellow at x=900, row 2
stub_box_a:
  mov  x9, #900
  movz w10, #0xFF00
  movk w10, #0xFFFF, lsl #16
  adr  x15, 1f
  b    draw_box_row2
1:
  mov  x0, #0x300000
  b    sym_after_mmu_next

// Box B: _arm_init entry (TTBR1 KVA!) -> Cyan at x=936, row 2
stub_box_b:
  mov  x9, #936
  movz w10, #0xFFFF
  movk w10, #0xFF00, lsl #16
  adr  x15, 1f
  b    draw_box_row2
1:
  b    sym_arm_init_next

// Box C: after _OSRuntimeSignStructors -> Orange at x=972, row 2
stub_box_c:
  bl   sym_tgt_sign
  mov  x9, #972
  movz w10, #0x8000
  movk w10, #0xFFFF, lsl #16
  adr  x15, 1f
  b    draw_box_row2
1:
  b    sym_ret_sign

// Box D: after _static_if_init -> White at x=1008, row 2
stub_box_d:
  bl   sym_tgt_static
  mov  x9, #1008
  movz w10, #0xFFFF
  movk w10, #0xFFFF, lsl #16
  adr  x15, 1f
  b    draw_box_row2
1:
  b    sym_ret_static

// Box E: after _PE_init_platform(FALSE) -> Lime at x=1044, row 2
stub_box_e:
  bl   sym_tgt_plat
  mov  x9, #1044
  movz w10, #0xFF00
  movk w10, #0xFF80, lsl #16
  adr  x15, 1f
  b    draw_box_row2
1:
  b    sym_ret_plat

// Box F: after _ml_parse_cpu_topology -> Sky Blue at x=1080, row 2
stub_box_f:
  bl   sym_tgt_topo
  mov  x9, #1080
  movz w10, #0xA0FF
  movk w10, #0xFF40, lsl #16
  adr  x15, 1f
  b    draw_box_row2
1:
  b    sym_ret_topo

// Box G: RIGHT BEFORE _arm_vm_init -> Pink at x=1116, row 2
stub_box_g:
  mov  x9, #1116
  movz w10, #0x60B0
  movk w10, #0xFFFF, lsl #16
  adr  x15, 1f
  b    draw_box_row2
1:
  bl   sym_tgt_vm
  b    sym_ret_vm

// Early exception hex dumper (no stack needed, 0xB0000000 verified mapped via AT S1E1W)
// Input: x19 = vector offset (0x000 / 0x180 / 0x200 / 0x380)
early_exc_dump:
  msr  daifset, #15
  mrs  x20, esr_el1
  mrs  x21, elr_el1
  mrs  x22, far_el1
  mov  x23, x30
  mov  x24, sp

  // Fill dark-red banner: y = 260..760 (500 rows), x = 60..1140 (1080 px)
  // y=260 * 4800 + 60 * 4 = 1,248,240 = 0x130BF0 -> 0xB0130BF0
  movz x11, #0x0BF0
  movk x11, #0xB013, lsl #16
  movz w10, #0x0000
  movk w10, #0xFF80, lsl #16
  mov  x14, #4800
  mov  x12, #500
1:
  mov  x13, #4320
2:
  subs x13, x13, #4
  str  w10, [x11, x13]
  b.ne 2b
  add  x11, x11, x14
  subs x12, x12, #1
  b.ne 1b

  // Print 6 lines of 16 hex digits at x=120, y=300,370,440,510,580,650
  mov  x25, #300
  mov  x26, x19
  bl   print_hex64
  mov  x25, #370
  mov  x26, x20
  bl   print_hex64
  mov  x25, #440
  mov  x26, x21
  bl   print_hex64
  mov  x25, #510
  mov  x26, x22
  bl   print_hex64
  mov  x25, #580
  mov  x26, x23
  bl   print_hex64
  mov  x25, #650
  mov  x26, x24
  bl   print_hex64

  dsb  sy
3:
  wfe
  b    3b

// print_hex64: x25 = start Y, x26 = 64-bit value
// Draws 16 digits at x = 120 + i*40, scale 6x (30x42 px per digit)
print_hex64:
  adr  x27, hex_font
  mov  x28, #0             // digit index 0..15
  mov  x15, #60            // bit shift 60 down to 0
  movz w10, #0xFFFF
  movk w10, #0xFFFF, lsl #16
.Ldigit_loop:
  lsr  x9, x26, x15
  and  x9, x9, #0xF
  ldr  x9, [x27, x9, lsl #3]  // 35-bit 5x7 glyph

  // Base FB pixel for digit: 0xB0000000 + y*4800 + (120 + digit*40)*4
  mov  x11, #4800
  mul  x11, x25, x11
  mov  x12, #160
  madd x11, x28, x12, x11
  add  x11, x11, #480
  movz x12, #0xB000, lsl #16
  add  x11, x11, x12          // x11 = top-left of digit in FB

  mov  x0, #0                 // row 0..6
.Lrow_loop:
  mov  x1, #0                 // col 0..4
.Lcol_loop:
  tst  x9, #1
  b.eq .Lskip_px
  // Draw 6x6 block at x11 + (row*6)*4800 + (col*6)*4
  mov  x2, #28800             // 6 * 4800
  mul  x2, x0, x2
  mov  x3, #24                // 6 * 4
  madd x2, x1, x3, x2
  add  x2, x11, x2
  mov  x14, #4800
  mov  x4, #6
.Ldy:
  mov  x5, #24
.Ldx:
  subs x5, x5, #4
  str  w10, [x2, x5]
  b.ne .Ldx
  add  x2, x2, x14
  subs x4, x4, #1
  b.ne .Ldy
.Lskip_px:
  lsr  x9, x9, #1
  add  x1, x1, #1
  cmp  x1, #5
  b.lo .Lcol_loop
  add  x0, x0, #1
  cmp  x0, #7
  b.lo .Lrow_loop

  add  x28, x28, #1
  subs x15, x15, #4
  b.ge .Ldigit_loop
  ret

.align 3
hex_font:
{font_words}
"""

    defs = {
        "sym_start_first_cpu": start_first_cpu,
        "sym_mmu_enable_next": mmu_enable_va + 4,
        "sym_after_mmu_next": after_mmu_va + 4,
        "sym_arm_init_next": arm_init_va + 4,
        "sym_tgt_sign": tgt_sign,
        "sym_ret_sign": call_sign + 4,
        "sym_tgt_static": tgt_static,
        "sym_ret_static": call_static + 4,
        "sym_tgt_plat": tgt_plat,
        "sym_ret_plat": call_plat + 4,
        "sym_tgt_topo": tgt_topo,
        "sym_ret_topo": call_topo + 4,
        "sym_tgt_vm": tgt_vm,
        "sym_ret_vm": call_vm + 4,
    }

    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        blob, syms = assemble_blob(asm, cave_base, defs, tmp_path)
        if cave_base + len(blob) > cave_end:
            raise SystemExit(f"Diag blob too big: {len(blob):#x} bytes (max {cave_end - cave_base:#x})")
        data[va2off(segs, cave_base):va2off(segs, cave_base) + len(blob)] = blob

        # Patch all checkpoint branch sites
        patches = [
            (entry_va, syms["stub_stage1"]),
            (mmu_enable_va, syms["stub_stage2"]),
            (after_mmu_va, syms["stub_box_a"]),
            (arm_init_va, syms["stub_box_b"]),
            (call_sign, syms["stub_box_c"]),
            (call_static, syms["stub_box_d"]),
            (call_plat, syms["stub_box_e"]),
            (call_topo, syms["stub_box_f"]),
            (call_vm, syms["stub_box_g"]),
        ]
        for src, dst in patches:
            struct.pack_into("<I", data, va2off(segs, src), branch_insn(src, dst))

        # Patch VBAR slots in-place (each has 0x80 bytes = 32 insns; we use 9 insns)
        for off_v, (slot_va, orig_tgt) in vbar_info.items():
            v_asm = f"""
.text
.global diag_start
diag_start:
  msr  sp_el0, x0
  movz x0, #0xB000, lsl #16
  at   s1e1w, x0
  isb
  mrs  x0, par_el1
  tbz  x0, #0, 1f
  mrs  x0, sp_el0
  b    sym_orig
1:
  mov  x19, #{off_v:#x}
  b    sym_dump
"""
            v_blob, _ = assemble_blob(
                v_asm,
                slot_va,
                {"sym_orig": orig_tgt, "sym_dump": syms["early_exc_dump"]},
                tmp_path,
            )
            if len(v_blob) > 0x80:
                raise SystemExit(f"VBAR+{off_v:#x} stub exceeds 0x80 bytes")
            data[va2off(segs, slot_va):va2off(segs, slot_va) + len(v_blob)] = v_blob

    args.kernel.write_bytes(data)
    print(
        f"Patched W201DS post-MMU FB diag + early exc dumper: "
        f"{len(blob):#x} bytes at {cave_base:#x}, 9 checkpoints + 4 VBAR catchers"
    )


if __name__ == "__main__":
    main()
