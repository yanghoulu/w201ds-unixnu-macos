#!/usr/bin/env python3
"""Prepare Stage 5A-2 payload inputs on the macOS CI runner:
  1. Merged 3-module DarwinBoot TrustCache bundle (OS + SystemOS + App)
  2. 82 GiB persistent APFS Data volume seed (data.dbr, DBRDISK1, auto-login macos:1234)
"""
import argparse
import os
import struct
import subprocess
import sys
from pathlib import Path


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--unixnu", type=Path, required=True)
    ap.add_argument("--device", type=Path, required=True)
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--data-gib", type=int, default=82)
    ap.add_argument("--volume-uuid", default="A7B710F0-8650-4D27-9A01-26C5035F0001")
    args = ap.parse_args()

    unixnu = args.unixnu.resolve()
    device = args.device.resolve()
    out_dir = args.out_dir.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)

    sys.path.insert(0, str(unixnu / "scripts"))
    from unixnu.cli import parser as cli_parser
    from unixnu.config import Context
    from unixnu.ipsw import Ipsw, im4p_payload

    os.chdir(unixnu)
    ctx = Context(cli_parser().parse_args(["status", "-D", str(device), "--os", "macos-27"]))
    source = Ipsw(ctx)

    # 1. Build 3-module DarwinBoot TrustCache bundle: [count, off0, off1, off2] + modules
    modules = []
    for comp in ("StaticTrustCache", "Cryptex1,SystemTrustCache", "Cryptex1,AppTrustCache"):
        raw = source.read(comp)
        mod = im4p_payload(raw)
        ver, entries = struct.unpack_from("<I", mod, 0)[0], struct.unpack_from("<I", mod, 20)[0]
        assert ver == 2 and len(mod) == 24 + entries * 24, f"{comp}: invalid v2 trustcache"
        print(f"TrustCache {comp:26s}: v{ver}, {entries:5d} entries, {len(mod):,} B")
        modules.append(mod)

    cursor = 4 + 4 * len(modules)
    starts = []
    for m in modules:
        starts.append(cursor)
        cursor += len(m)
    bundle = struct.pack(f"<{1 + len(modules)}I", len(modules), *starts) + b"".join(modules)
    trust_out = out_dir / "trust.bundle"
    trust_out.write_bytes(bundle)
    print(f"Wrote merged TrustCache bundle: {trust_out} ({len(bundle):,} B, {len(modules)} modules)")

    # 2. Extract + decrypt OS image on macOS runner (HTTP Range + /usr/bin/aea) and build 82 GiB data.dbr
    os_dmg = source.disk_image("OS")
    print(f"Decrypted OS image ready: {os_dmg} ({os_dmg.stat().st_size:,} B)")

    (unixnu / "build").mkdir(parents=True, exist_ok=True)
    seed_out = out_dir / "data.dbr"
    make_seed = unixnu / "scripts/make-macos-data-seed.py"
    cmd = [
        "sudo", "-E", sys.executable, str(make_seed),
        str(os_dmg), str(seed_out),
        "--gib", str(args.data_gib),
        "--skip-setup",
        "--user", "macos:1234",
        "--auto-login",
        "--volume-uuid", args.volume_uuid,
    ]
    print("Running:", " ".join(cmd))
    subprocess.run(cmd, cwd=unixnu, check=True)
    # Fix ownership so non-root CI steps can read/copy data.dbr
    subprocess.run(["sudo", "chmod", "644", str(seed_out)], check=True)
    print(f"Wrote 82 GiB Data APFS seed: {seed_out} ({seed_out.stat().st_size:,} B)")


if __name__ == "__main__":
    main()
