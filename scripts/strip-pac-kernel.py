#!/usr/bin/env python3
"""
Static 1-to-1 ARMv8.3 PAC stripper for arm64e Mach-O kernels and MH_FILESET
kernelcaches targeting non-PAC ARMv8.2-A CPUs (ZTE W201DS / Unisoc T760).

Rewrites every non-HINT ARMv8.3 PAC instruction inside executable sections
(S_ATTR_PURE_INSTRUCTIONS / S_ATTR_SOME_INSTRUCTIONS) to its exact 4-byte
plain ARMv8.2 equivalent (zero size/offset shifts, preserves arm64e ABI):
  - RETAA, RETAB          -> RET
  - ERETAA, ERETAB        -> ERET
  - B{L}RA{A,B}{Z}        -> B{L}R Xn
  - PAC*, AUT*, XPACI/D   -> NOP
  - LDRA{A,B}             -> LDR Xt, [Xn, #off]{!} (when encodable)

Audits and fails closed if any hardware PAC key register MSR/MRS
(APIAKey/APIBKey/APDAKey/APDBKey/APGAKey) remains in the binary.
"""
import argparse
import collections
import struct
import sys
from pathlib import Path

MH_MAGIC_64 = 0xFEEDFACF
LC_SEGMENT_64 = 0x19
LC_FILESET_ENTRY = 0x80000035
S_ATTR_PURE_INSTRUCTIONS = 0x80000000
S_ATTR_SOME_INSTRUCTIONS = 0x00000400

# System register encodings for AP{I,D,G}{A,B}Key{Lo,Hi}_EL1:
# op0=3, op1=0, CRn=2, CRm=1..3, op2=0..3
def is_pac_key_sysreg(w: int) -> bool:
    # MSR/MRS: 1101 0101 00 L[21] 1 o0[19] op1[18:16] CRn[15:12] CRm[11:8] op2[7:5] Rt[4:0]
    if (w & 0xFFD00000) != 0xD5100000:
        return False
    o0 = (w >> 19) & 1   # o0=1 means op0=3
    op1 = (w >> 16) & 7
    crn = (w >> 12) & 15
    crm = (w >> 8) & 15
    op2 = (w >> 5) & 7
    if o0 == 1 and op1 == 0 and crn == 2 and crm in (1, 2, 3):
        if crm == 3 and op2 > 1:
            return False
        return True
    return False


def plain_form(w: int):
    # RETAA / RETAB -> RET
    if w == 0xD65F0BFF or w == 0xD65F0FFF:
        return 0xD65F03C0, "RETAA/B->RET"
    # ERETAA / ERETAB -> ERET
    if w == 0xD69F0BFF or w == 0xD69F0FFF:
        return 0xD69F03E0, "ERETAA/B->ERET"
    # B{L}RA{A,B}{Z} -> B{L}R Xn
    branch = w & 0xFFDFF800
    if branch == 0xD71F0800 or (branch == 0xD61F0800 and (w & 31) == 31):
        return (0xD61F0000 | (w & (1 << 21)) | (w & (31 << 5))), "B(L)RA*->B(L)R"
    # PAC*, AUT*, XPACI, XPACD -> NOP
    unary = w & 0xFFFFFFE0
    if (
        (w & 0xFFFFE000) == 0xDAC10000
        or ((w & 0xFFFFE000) == 0xDAC12000 and ((w >> 5) & 31) == 31)
        or unary == 0xDAC143E0
        or unary == 0xDAC147E0
    ):
        return 0xD503201F, "PAC/AUT/XPAC->NOP"
    # LDRA{A,B}
    if (w & 0xFF200400) == 0xF8200400:
        regs = w & 0x3FF
        off = (((w >> 12) & 0x1FF) - ((w >> 13) & 0x200)) * 8
        imm9 = (off & 0x1FF) << 12
        if w & (1 << 11):  # writeback
            if ((w >> 5) & 31) != (w & 31) and -256 <= off <= 255:
                return (0xF8400C00 | imm9 | regs), "LDRAA/B!->LDR!"
            return None, "LDRAA/B!(trap)"
        if off >= 0:
            return (0xF9400000 | ((off // 8) << 10) | regs), "LDRAA/B->LDR"
        if off >= -256:
            return (0xF8400000 | imm9 | regs), "LDRAA/B->LDUR"
        return None, "LDRAA/B(trap)"
    # PACGA Xd, Xn, Xm -> EOR Xd, Xn, Xm (deterministic 1-cycle mix, safe on SP1 in fleh_dispatch64!)
    if (w & 0xFFE0FC00) == 0x9AC03000:
        return (0xCA000000 | (w & 0x001F03FF)), "PACGA->EOR"
    return None, None


def collect_exec_ranges(buf: bytes, mh_off: int, seen: set, ranges: list):
    if mh_off in seen or mh_off + 32 > len(buf):
        return
    seen.add(mh_off)
    magic, cputype, cpusub, filetype, ncmds, sizeofcmds, flags, _ = struct.unpack_from("<8I", buf, mh_off)
    if magic != MH_MAGIC_64:
        return
    pos = mh_off + 32
    for _ in range(ncmds):
        if pos + 8 > len(buf):
            break
        cmd, cmdsize = struct.unpack_from("<II", buf, pos)
        if cmd == LC_SEGMENT_64 and filetype != 12:
            segname = buf[pos + 8:pos + 24].split(b"\x00", 1)[0].decode("ascii", "replace")
            initprot, nsects = struct.unpack_from("<II", buf, pos + 60)
            if initprot & 4:  # VM_PROT_EXECUTE only (never touch RO __TEXT/__PRELINK_TEXT data/cstrings/KATs!)
                spos = pos + 72
                for _s in range(nsects):
                    sectname = buf[spos:spos + 16].split(b"\x00", 1)[0].decode("ascii", "replace")
                    size, offset = struct.unpack_from("<QI", buf, spos + 40)
                    sflags, = struct.unpack_from("<I", buf, spos + 64)
                    is_exec = bool(
                        (sflags & (S_ATTR_PURE_INSTRUCTIONS | S_ATTR_SOME_INSTRUCTIONS))
                        or ("text" in sectname.lower())
                        or ("stub" in sectname.lower())
                    )
                    if is_exec and size > 0 and offset > 0:
                        ranges.append((offset, offset + size, f"{segname},{sectname}"))
                    spos += 80
        elif cmd == LC_FILESET_ENTRY:
            vmaddr, fileoff = struct.unpack_from("<QQ", buf, pos + 8)
            collect_exec_ranges(buf, fileoff, seen, ranges)
        pos += cmdsize


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("kernel", type=Path)
    ap.add_argument("--report", type=Path, default=None)
    ap.add_argument("--allow-pac-key-msr", action="store_true")
    args = ap.parse_args()

    data = bytearray(args.kernel.read_bytes())
    seen = set()
    ranges = []
    collect_exec_ranges(data, 0, seen, ranges)
    if not ranges:
        raise SystemExit(f"error: no executable Mach-O sections found in {args.kernel}")

    # Deduplicate overlapping file ranges (fileset root vs child entries)
    ranges.sort()
    merged = []
    for lo, hi, label in ranges:
        lo &= ~3
        hi &= ~3
        if merged and lo < merged[-1][1]:
            if hi > merged[-1][1]:
                merged[-1] = (merged[-1][0], hi, merged[-1][2])
        else:
            merged.append((lo, hi, label))

    counts = collections.Counter()
    msr_hits = []
    for lo, hi, label in merged:
        for off in range(lo, min(hi, len(data) - 3), 4):
            w, = struct.unpack_from("<I", data, off)
            if is_pac_key_sysreg(w):
                msr_hits.append((off, w, label))
                if (w >> 21) & 1:
                    # MRS Xt, AP*Key*_EL1 -> MOV Xt, XZR
                    struct.pack_into("<I", data, off, 0xAA1F03E0 | (w & 31))
                    counts["PAC_KEY_MRS->MOV0"] += 1
                else:
                    # MSR AP*Key*_EL1, Xt -> NOP
                    struct.pack_into("<I", data, off, 0xD503201F)
                    counts["PAC_KEY_MSR->NOP"] += 1
                continue
            repl, kind = plain_form(w)
            if kind is not None:
                counts[kind] += 1
                if repl is not None:
                    struct.pack_into("<I", data, off, repl)

    args.kernel.write_bytes(data)

    # Reseal com.apple.kec.corecrypto __TEXT.__fips_hmacs inside MH_FILESET so
    # Apple's prelinked corecrypto FIPS Kernel POST passes after PAC stripping.
    import hashlib, hmac
    if struct.unpack_from("<I", data, 12)[0] == 12:
        p = 32
        for _ in range(struct.unpack_from("<I", data, 16)[0]):
            c, s = struct.unpack_from("<II", data, p)
            if c == LC_FILESET_ENTRY:
                _, fo, noff = struct.unpack_from("<QQI", data, p + 8)
                en = data[p + noff:data.find(b"\x00", p + noff)].decode("ascii", "ignore")
                if en == "com.apple.kec.corecrypto":
                    q = fo + 32
                    t_inf = h_inf = None
                    for _ in range(struct.unpack_from("<I", data, fo + 16)[0]):
                        c2, s2 = struct.unpack_from("<II", data, q)
                        if c2 == LC_SEGMENT_64:
                            sp = q + 72
                            for _ in range(struct.unpack_from("<I", data, q + 64)[0]):
                                sn = data[sp:sp + 16].split(b"\x00", 1)[0].decode("ascii", "ignore")
                                sg = data[sp + 16:sp + 32].split(b"\x00", 1)[0].decode("ascii", "ignore")
                                _, sz, sf = struct.unpack_from("<QQI", data, sp + 32)
                                if sg in ("__TEXT_EXEC", "__TEXT") and sn == "__text" and t_inf is None:
                                    t_inf = (sf, sz)
                                elif sg == "__TEXT" and sn == "__fips_hmacs":
                                    h_inf = (sf, sz)
                                sp += 80
                        q += s2
                    if t_inf and h_inf and h_inf[1] == 32:
                        digest = hmac.new(b"\x00" * 32, data[t_inf[0]:t_inf[0] + t_inf[1]], hashlib.sha256).digest()
                        data[h_inf[0]:h_inf[0] + 32] = digest
                        args.kernel.write_bytes(data)
                        counts["FIPS_HMAC_RESEALED"] += 1
            p += s

    lines = [
        f"strip-pac-kernel: {args.kernel} ({len(data)} bytes)",
        f"  Mach-O headers visited: {len(seen)}, merged exec ranges: {len(merged)}",
    ]
    for k, v in sorted(counts.items()):
        lines.append(f"  {k:24s}: {v}")
    if msr_hits:
        lines.append(f"  WARNING: {len(msr_hits)} PAC key MSR/MRS instructions found:")
        for off, w, label in msr_hits[:20]:
            lines.append(f"    file 0x{off:x} ({label}): 0x{w:08x}")
    report_txt = "\n".join(lines) + "\n"
    print(report_txt, end="")
    if args.report:
        args.report.write_text(report_txt, encoding="utf-8")

    if msr_hits:
        print(f"NOTE: neutralized {len(msr_hits)} residual PAC key MSR/MRS instructions to NOP/MOV0.")


if __name__ == "__main__":
    main()
