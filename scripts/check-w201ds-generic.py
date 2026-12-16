#!/usr/bin/env python3
"""Reject device-unique data in generic W201DS image inputs.

The check is structural, not a list of this board's serial numbers: generic
images must not carry Android serial/eMMC/provisioning-history properties, a
MAC address property, or a CI-baked per-device platform seed.
"""
import argparse
from pathlib import Path
import sys

# Substrings that would carry device identity or usage history in the Android
# DT. Dense FDT string tables are checked directly; the sanitized board DTB
# has none of these after the generic-image conversion.
DTB_FORBIDDEN = (
    b"androidboot.serialno=",
    b"androidboot.emmcid=",
    b"charge.charge_cycle=",
    b"charge.shutdown_rtc_time=",
    b"androidboot.mac=",
    b"androidboot.wifimac=",
    b"androidboot.btmac=",
    b"mac-address",
    b"local-mac-address",
    b"btmac-address",
    b"wifi-mac-address",
    b"serial-number",
)

# The Apple ADT stores property names in 32-byte NUL-padded fields, followed
# by a little-endian 4-byte length and the value. The seed must therefore be
# exactly the offset-0 platform seed supplied by the install flow, not a value
# copied from one board.
ADT_FORBIDDEN = (
    b"serial-number",
    b"androidboot.serialno=",
    b"androidboot.emmcid=",
    b"charge.charge_cycle=",
    b"charge.shutdown_rtc_time=",
)


def check_dtb(path: Path) -> list[str]:
    data = path.read_bytes()
    if data[:4] != b"\xd0\x0d\xfe\xed":
        return [f"{path}: not an FDT (bad magic)"]
    errors = []
    for needle in DTB_FORBIDDEN:
        if needle in data:
            errors.append(f"{path}: forbidden device data marker {needle!r}")
    return errors


def check_adt(path: Path, expected_seed: int) -> list[str]:
    data = path.read_bytes()
    errors = []
    for needle in ADT_FORBIDDEN:
        if needle in data:
            errors.append(f"{path}: forbidden device data marker {needle!r}")

    # Find every unique-chip-id property record. The name field is exactly 32
    # bytes at the property's start, the length immediately follows it.
    found = 0
    needle = b"unique-chip-id\x00"
    start = 0
    while True:
        at = data.find(needle, start)
        if at < 0:
            break
        start = at + 1
        field = data[at:at + 32]
        if len(field) != 32 or any(field[len(needle):]):
            continue
        found += 1
        if at + 36 > len(data):
            errors.append(f"{path}: truncated unique-chip-id property")
            continue
        length = int.from_bytes(data[at + 32:at + 36], "little")
        value = data[at + 36:at + 36 + length]
        expected = expected_seed.to_bytes(8, "little")
        if length != 8 or value != expected:
            errors.append(
                f"{path}: unique-chip-id is {value.hex()} "
                f"(expected generic seed {expected.hex()})"
            )
    if not found:
        errors.append(f"{path}: unique-chip-id property not found")
    return errors


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dtb", type=Path, help="Android board DTB")
    parser.add_argument("--adt", type=Path, help="Apple ADT from the payload")
    parser.add_argument(
        "--expect-seed",
        default="0000000000000001",
        help="generic platform seed expected in the ADT (default 1)",
    )
    args = parser.parse_args()
    if not args.dtb and not args.adt:
        parser.error("at least one of --dtb/--adt is required")

    try:
        expected_seed = int(args.expect_seed, 16)
    except ValueError:
        parser.error("--expect-seed must be hexadecimal")
    if not 0 < expected_seed < (1 << 64):
        parser.error("--expect-seed must be a nonzero 64-bit seed")

    errors = []
    if args.dtb:
        errors += check_dtb(args.dtb)
    if args.adt:
        errors += check_adt(args.adt, expected_seed)
    if errors:
        for error in errors:
            print(f"FAIL: {error}", file=sys.stderr)
        return 1
    print(f"PASS: generic image inputs (expected seed {expected_seed:016x})")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
