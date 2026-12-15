#!/usr/bin/env python3
"""Build W201DS macOS 27.3 native storage archive (W201dsEmmc + NativeRamBlock + SourceStorage).

Follows the macOS 27.3 (xnu-12377, TARGET_OS_OSX=1, arm64e-apple-ios27.0) late-metaclass
pattern so IOBlockStorageDevice resolves dynamically after IOStorageFamily loads.
"""
import importlib.util
import json
import os
import shutil
import struct
import subprocess
import sys
from pathlib import Path


def helper(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def defer_constructor(obj: Path, late: Path, init_sym: str):
    data = bytearray(obj.read_bytes())
    if struct.unpack_from("<I", data)[0] != 0xFEEDFACF:
        raise SystemExit(f"{obj}: not a 64-bit Mach-O object")
    count = struct.unpack_from("<I", data, 16)[0]
    symtab = None
    renamed = 0
    offset = 32
    for _ in range(count):
        command, size = struct.unpack_from("<II", data, offset)
        if command == 0x19:  # LC_SEGMENT_64
            sections = struct.unpack_from("<I", data, offset + 64)[0]
            for idx in range(sections):
                sect = offset + 72 + idx * 80
                if data[sect:sect + 16].rstrip(b"\0") == b"__mod_init_func":
                    data[sect:sect + 16] = b"__mod_deferred\0\0"
                    flags = struct.unpack_from("<I", data, sect + 64)[0]
                    struct.pack_into("<I", data, sect + 64, flags & ~0xFF)
                    renamed += 1
        elif command == 0x2:  # LC_SYMTAB
            symtab = struct.unpack_from("<IIII", data, offset + 8)
        offset += size
    if not renamed:
        raise SystemExit(f"{obj}: expected __mod_init_func missing")
    if symtab is None:
        raise SystemExit(f"{obj}: no symbol table")
    symoff, nsyms, stroff, _ = symtab
    external = 0
    for idx in range(nsyms):
        entry = symoff + idx * 16
        string_idx, n_type = struct.unpack_from("<IB", data, entry)
        name = bytes(data[stroff + string_idx:]).split(b"\0", 1)[0]
        if name == init_sym.encode():
            struct.pack_into("<B", data, entry + 4, n_type | 0x01)
            external += 1
    if not external:
        raise SystemExit(f"{obj}: deferred symbol {init_sym} missing from symtab")
    late.write_bytes(bytes(data))


def build_compile_cmd(record, src: Path, dst: Path, includes, extra_flags):
    args = list(record["arguments"])
    cmd = []
    i = 0
    while i < len(args):
        val = args[i]
        if val == record["file"]:
            cmd.append(str(src))
        elif val == "-o":
            cmd.extend(["-o", str(dst)])
            i += 1
        elif val == "-Xclang" and i + 1 < len(args) and args[i + 1].startswith("-W"):
            i += 1
        elif val.startswith("--target="):
            cmd.append("--target=arm64e-apple-ios27.0")
        elif val == "-Werror" or val.startswith("-Werror="):
            pass
        elif not val.startswith("-W"):
            cmd.append(val)
        i += 1
    for inc in includes:
        cmd.extend(["-I", str(inc)])
    cmd.extend(extra_flags)
    return cmd


def main():
    device = Path(os.environ["UNIXNU_DEVICE"]).resolve()
    tree = Path.cwd().resolve()
    catalog = tree / "components.toml"
    framework = catalog.resolve().parent if catalog.is_symlink() else tree

    records = tree / "build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837"
    cpp_record_path = records / "iokit/DEVELOPMENT/IOPlatformExpert.cpo.json"
    if not cpp_record_path.is_file():
        raise SystemExit(f"Missing compile record: {cpp_record_path}")
    cpp_record = json.loads(cpp_record_path.read_text().strip().rstrip(","))

    out = tree / "build/w201ds-storage"
    out.mkdir(parents=True, exist_ok=True)
    archive = out / "libW201dsStorage.a"
    archive.unlink(missing_ok=True)

    # Prepare IOStorageFamily public headers for macOS 27.3
    storage_ref = tree / "refer/IOStorageFamily"
    storage_rev = subprocess.check_output(
        ["git", "-C", str(storage_ref), "rev-parse", "HEAD"], text=True
    ).strip()
    headers = helper("w201ds_storage_headers", framework / "scripts/prepare-storage-headers.py")
    headers.prepare(storage_ref, storage_rev, out / "headers")

    # Prepare deferred IOBlockStorageDevice.cpp whose parent metaclass resolves at runtime
    base_cpp = out / "IOBlockStorageDevice.cpp"
    orig_base = (storage_ref / "IOBlockStorageDevice.cpp").read_text()
    macro = "OSDefineMetaClassAndAbstractStructors(IOBlockStorageDevice,IOService)"
    if macro not in orig_base:
        macro = "OSDefineMetaClassAndAbstractStructors(IOBlockStorageDevice, IOService)"
    if macro not in orig_base:
        raise SystemExit("Unexpected IOBlockStorageDevice.cpp macro")
    replacement = (
        'extern "C" const OSMetaClass *native_source_storage_parent(void);\n'
        "OSDefineMetaClassWithInit(IOBlockStorageDevice, IOService, )\n"
        'IOBlockStorageDevice::MetaClass::MetaClass()\n'
        '    : OSMetaClass("UniXNUBlockStorageDevice", native_source_storage_parent(), sizeof(IOBlockStorageDevice)) {}\n'
        "OSDefineAbstractStructors(IOBlockStorageDevice, IOService)\n"
        "OSDefineOperatorMethods(IOBlockStorageDevice)\n"
    )
    base_cpp.write_text(orig_base.replace(macro, replacement, 1))

    osx_hdr = out / "macos-target.h"
    osx_hdr.write_text("#include <TargetConditionals.h>\n#undef TARGET_OS_OSX\n#define TARGET_OS_OSX 1\n")

    ram_dir = framework / "drivers/RamBlock"
    ram_cpp = ram_dir / "NativeRamBlock.cpp"
    if not ram_cpp.is_file():
        raise SystemExit(f"Missing NativeRamBlock.cpp at {ram_cpp}")

    emmc_dir = device / "drivers/W201dsEmmc"
    emmc_cpp = emmc_dir / "W201dsEmmc.cpp"
    source_storage_cpp = emmc_dir / "SourceStorage.cpp"

    includes = [
        out,
        out / "headers/include",
        ram_dir,
        tree / ".cache/xnu-work/osfmk",
    ]
    extra_flags = [
        "-Wno-unused-parameter",
        "-Wno-deprecated-declarations",
        "-Wno-unnecessary-virtual-specifier",
        "-include", str(osx_hdr),
    ]

    sources = [
        (base_cpp, "__GLOBAL__sub_I_IOBlockStorageDevice.cpp"),
        (emmc_cpp, "__GLOBAL__sub_I_W201dsEmmc.cpp"),
        (ram_cpp, "__GLOBAL__sub_I_NativeRamBlock.cpp"),
        (source_storage_cpp, None),
    ]

    target = helper("w201ds_kernel_target", framework / "scripts/kernel_target.py")
    objects = []
    for src, defer_sym in sources:
        obj = out / (src.stem + ".o")
        cmd = build_compile_cmd(cpp_record, src, obj, includes, extra_flags)
        res = subprocess.run(cmd, cwd=cpp_record["directory"], stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True)
        (out / (src.stem + "-compile.log")).write_text(res.stdout)
        if res.returncode != 0:
            sys.stderr.write(res.stdout[-4000:])
            raise SystemExit(f"Compile failed for {src.name}")
        target.check_object(obj.read_bytes(), src.name)
        if defer_sym:
            late = out / (src.stem + ".late.o")
            defer_constructor(obj, late, defer_sym)
            target.check_object(late.read_bytes(), src.name + " deferred")
            objects.append(str(late))
        else:
            objects.append(str(obj))

    subprocess.run(["xcrun", "ar", "rcs", str(archive), *objects], check=True)
    # Invalidate kernel link target so updated archive always relinks
    link_target = records / "mach.development.bcm2837.unstripped.noctf"
    link_target.unlink(missing_ok=True)
    print(f"w201ds-storage: built {archive} ({archive.stat().st_size:,} bytes)")


if __name__ == "__main__":
    main()
