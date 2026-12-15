#!/usr/bin/env python3
"""Enhance UniXNU's patch-xnu-entry-probe.py and xnu-panic-screen.c for W201DS:
1. Relocate Stage 1 to +0x490 (0x60B) and Stage 2 to +0x4f0 (0x70B) with compact
   Magenta paint + TTBR0_EL1[2] = 0x0060000080000705 (1 GiB Normal-NC mapping for
   0xB0000000), freeing +0x560..+0xff0 (0xa90 bytes) for xnu-panic-screen.c!
2. Pass -DML_IO_MAP_WCOMB=<addr> into xnu-panic-screen.c and shrink code size
   with -moutline -fomit-frame-pointer -fno-unwind-tables.
3. Add pre-_PE_create_console framebuffer fallback in xnu-panic-screen.c:
   if vinfo.v_baseaddr == 0, check AT S1E1W 0xB0000000 (TTBR0[2]), else call
   ml_io_map_wcomb(0xB0000000, 0x900000) so EVERY panic from _arm_init onward
   prints full ASCII text + backtrace on the W201DS screen!
"""
from pathlib import Path
import sys

unixnu = Path(sys.argv[1])

# 1. Patch scripts/patch-xnu-entry-probe.py
probe_py = unixnu / "scripts/patch-xnu-entry-probe.py"
txt = probe_py.read_text(encoding="utf-8")

txt = txt.replace("TIMEBASE = 19200000", "TIMEBASE = 26000000")
txt = txt.replace(
    "CAVES = {1: 0xFFFFFFF00B9D0500, 2: 0xFFFFFFF00B9D0560, 3: 0xFFFFFFF00B9D05C0, 4: 0xFFFFFFF00B9D0620}",
    "CAVES = {1: 0xFFFFFFF00B9D0490, 2: 0xFFFFFFF00B9D04F0, 3: 0xFFFFFFF00B9D05C0, 4: 0xFFFFFFF00B9D0620}",
)

old_s2 = """    2: ".text\\n.global _start\\n_start:\\n" + PAINT.format(args='x20', xoff=48, lo='0x00FF', hi='0xFFFF')
       + "  msr SCTLR_EL1, x0\\n  b target\\n","""
new_s2 = '''    2: """.text
.global _start
_start:
  movz x1, #0x2E00
  movk x1, #0xB089, lsl #16
  movz w6, #0x00FF
  movk w6, #0xFFFF, lsl #16
  mov  x2, #4800
  mov  x4, #24
1:
  mov  x3, #96
3:
  subs x3, x3, #4
  str  w6, [x1, x3]
  b.ne 3b
  add  x1, x1, x2
  subs x4, x4, #1
  b.ne 1b
  mrs  x1, ttbr0_el1
  and  x1, x1, #0x0000fffffffff000
  ldr  x3, [x1]
  tbz  x3, #1, 2f
  and  x1, x3, #0x0000fffffffff000
2:
  movz x2, #0x0705
  movk x2, #0x8000, lsl #16
  movk x2, #0x0060, lsl #48
  str  x2, [x1, #16]
  dsb  sy
  tlbi vmalle1
  dsb  ish
  isb
  msr  SCTLR_EL1, x0
  b    target
""",'''
if old_s2 not in txt:
    raise SystemExit("Could not locate Stage 2 template in patch-xnu-entry-probe.py")
txt = txt.replace(old_s2, new_s2, 1)

txt = txt.replace(
    "if len(code) > CAVE_SIZE:",
    "if len(code) > (0x80 if stage == 2 else CAVE_SIZE):",
)
txt = txt.replace(
    "PANIC_CAVE = max(CAVES[stage] for _, stage, _ in sites) + CAVE_SIZE",
    "PANIC_CAVE = max(CAVES[stage] + (0x80 if stage == 2 else CAVE_SIZE) for _, stage, _ in sites)",
)
txt = txt.replace(
    "'-Oz', f'-DVINFO={VINFO_VA:#x}UL',",
    "'-Oz', '-moutline', '-fomit-frame-pointer', '-fno-unwind-tables', '-fno-asynchronous-unwind-tables', f'-DVINFO={VINFO_VA:#x}UL', f'-DML_IO_MAP_WCOMB={symbols[\"_ml_io_map_wcomb\"]:#x}UL',",
)
probe_py.write_text(txt, encoding="utf-8")

# 2. Patch scripts/xnu-panic-screen.c
panic_c = unixnu / "scripts/xnu-panic-screen.c"
ptxt = panic_c.read_text(encoding="utf-8")
old_check = """  if (g.base == 0 || v->v_depth != 32 || fmt == 0) {
    park ();
  }"""
new_check = """  if (g.base == 0 || v->v_depth != 32) {
    u64 par = 1;
    __asm__ volatile ("at s1e1w, %1; isb; mrs %0, par_el1" : "=r" (par) : "r" (0xB0000000UL) : "memory");
    if (!(par & 1)) {
      g.base = (u8 *)0xB0000000UL;
    } else {
      u64 (*iomap)(u64, u64) = (u64 (*)(u64, u64))ML_IO_MAP_WCOMB;
      g.base = (u8 *)iomap(0xB0000000UL, 0x00900000UL);
    }
    g.rb = 4800;
    g.w  = 1200;
    g.h  = 1920;
  }
  if (g.base == 0 || fmt == 0) {
    park ();
  }"""
if old_check not in ptxt:
    raise SystemExit("Could not locate v_depth check in xnu-panic-screen.c")
ptxt = ptxt.replace(old_check, new_check, 1)
panic_c.write_text(ptxt, encoding="utf-8")
print("Enhanced UniXNU entry-probe (TTBR0[2]) and xnu-panic-screen.c (pre-console FB fallback)!")
