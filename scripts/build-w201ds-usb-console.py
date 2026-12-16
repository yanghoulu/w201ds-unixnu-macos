#!/usr/bin/env python3
"""Build the W201DS MUSB CDC console archive from the actual XNU C record.

The archive is force-loaded into the macOS 27 kernel (see
CONFIG_XNU_EXTRA_LD_ARCHIVES in configs/w201ds_macos_defconfig).  The console
tap is gated by XNU_W201DS_USB_CONSOLE and the runtime worker only starts when
the kernel command line contains w201ds-usb-console=1.
"""
import hashlib
import json
import os
from pathlib import Path
import shlex
import subprocess
import tempfile


def sha(path):
    return hashlib.sha256(path.read_bytes()).hexdigest()


def compile_command(record, source, output, package):
    arguments = record['arguments']
    command = []
    index = 0
    replaced = False
    while index < len(arguments):
        value = arguments[index]
        if value == record['file']:
            command.append(str(source))
            replaced = True
        elif value == '-o':
            command.extend(['-o', str(output)])
            index += 1
        elif value in ('-MF', '-MT', '-MQ', '-MJ'):
            index += 1
        elif value in ('-MD', '-MMD', '-MP'):
            pass
        elif value == '-Xclang' and index + 1 < len(arguments) and arguments[index + 1].startswith('-W'):
            index += 1
        elif not value.startswith('-W'):
            command.append(value)
        index += 1
    if not replaced:
        raise SystemExit('XNU C compilation record does not contain its source argument')
    command += ['-Wall', '-Wextra', '-mgeneral-regs-only', '-I', str(package),
                '-Wno-unused-parameter', '-Wno-sign-compare',
                '-MD', '-MF', str(output.with_suffix('.d'))]
    return command


def main():
    tree = Path.cwd().resolve()
    device = Path(os.environ['UNIXNU_DEVICE']).resolve()
    package = device / 'package/W201dsUsbConsole'
    out = tree / 'build/w201ds-usb-console'
    records = tree / 'build/xnu/ios-obj/DEVELOPMENT_ARM64_BCM2837'
    record_path = records / 'osfmk/DEVELOPMENT/startup.o.json'
    if not record_path.is_file():
        raise SystemExit(f'{record_path} missing; build the XNU C objects first')
    record = json.loads(record_path.read_text().strip().rstrip(','))
    sources = [package / 'W201dsUsbConsole.c', package / 'W201dsUsbConsoleRing.c']
    for source in sources:
        if not source.is_file():
            raise SystemExit(f'{source} missing')

    out.mkdir(parents=True, exist_ok=True)
    archive = out / 'libW201dsUsbConsole.a'
    archive.unlink(missing_ok=True)
    for stale in (out / 'build-report.json',):
        stale.unlink(missing_ok=True)

    objects = []
    for source in sources:
        obj = out / (source.stem + '.o')
        obj.unlink(missing_ok=True)
        command = compile_command(record, source, obj, package)
        (out / (source.stem + '.command.json')).write_text(
            json.dumps({'directory': record['directory'], 'arguments': command}, indent=2) + '\n')
        result = subprocess.run(command, cwd=record['directory'], text=True,
                                stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        (out / (source.stem + '.log')).write_text(result.stdout)
        if result.returncode:
            raise SystemExit(f'{source.name}:\n{result.stdout[-8000:]}')
        objects.append(obj)

    subprocess.run(['xcrun', 'ar', 'rcs', str(archive), *map(str, objects)], check=True)
    digest = sha(archive)
    (out / 'build-report.json').write_text(json.dumps({
        'archive': str(archive),
        'archive_sha256': digest,
        'objects_sha256': {obj.name: sha(obj) for obj in objects},
        'sources': {str(src.relative_to(device)): sha(src) for src in sources},
    }, indent=2) + '\n')

    # EXTRA_LD_ARCHIVES is not an incremental prerequisite in pinned XNU; make
    # sure the final kernel image really relinks after this archive changes.
    link_target = records / 'mach.development.bcm2837.unstripped.noctf'
    stamp = records / '.w201ds-usb-console-link-input.json'
    stamp_text = json.dumps({'archive_sha256': digest}, indent=2) + '\n'
    prev = stamp.read_text() if stamp.is_file() else ''
    if prev != stamp_text:
        link_target.unlink(missing_ok=True)
        temporary = None
        try:
            with tempfile.NamedTemporaryFile(mode='w', dir=records,
                                             prefix=stamp.name + '.', delete=False) as stream:
                temporary = Path(stream.name)
                stream.write(stamp_text)
            os.replace(temporary, stamp)
        finally:
            if temporary is not None:
                temporary.unlink(missing_ok=True)
        print(f'W201DS USB console archive changed: invalidated {link_target}')
    print(f'W201DS USB console archive passed: {archive} ({digest[:12]})')


if __name__ == '__main__':
    main()
