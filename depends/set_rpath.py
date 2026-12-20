#!/usr/bin/env python3

# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Set the rpath of an ELF program, or of ELF members of a zip archive appended to it.

Usage: set_rpath.py <src> <dst> <rpath> [--member NAME]... [--key-member NAME]

Patches the program, or with --member those members of a zip appended to it.
--key-member rewrites a member with the digest of the patched ones, so a copy
unpacked under the old name is not reused.
"""

import argparse
import hashlib
import io
import os
import shutil
import subprocess
import tempfile
import zipfile


def patched(data: bytes, rpath: str) -> bytes:
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "elf")
        with open(path, "wb") as f:
            f.write(data)
        subprocess.run(["patchelf", "--set-rpath", rpath, path], check=True)
        with open(path, "rb") as f:
            return f.read()


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("src")
    parser.add_argument("dst")
    parser.add_argument("rpath")
    parser.add_argument("--member", action="append", default=[])
    parser.add_argument("--key-member")
    args = parser.parse_args()

    if not args.member:
        shutil.copyfile(args.src, args.dst)
        subprocess.run(["patchelf", "--set-rpath", args.rpath, args.dst], check=True)
        os.chmod(args.dst, 0o755)
        return

    with open(args.src, "rb") as f:
        blob = f.read()
    with zipfile.ZipFile(io.BytesIO(blob)) as archive:
        entries = [(i, archive.read(i)) for i in archive.infolist()]
        program = blob[:min(i.header_offset for i, _ in entries)]
    names = {i.filename for i, _ in entries}
    missing = [m for m in args.member + [args.key_member] if m and m not in names]
    if missing:
        raise SystemExit(f"error: {args.src} has no member {', '.join(missing)}")

    entries = [(i, patched(d, args.rpath) if i.filename in args.member else d) for i, d in entries]
    if args.key_member:
        key = hashlib.md5(b"".join(d for i, d in entries if i.filename in args.member)).hexdigest().encode()
        entries = [(i, key if i.filename == args.key_member else d) for i, d in entries]
    with open(args.dst, "wb") as f:
        f.write(program)
    with zipfile.ZipFile(args.dst, "a", strict_timestamps=False) as archive:
        for info, data in entries:
            archive.writestr(info, data)
    os.chmod(args.dst, 0o755)


if __name__ == "__main__":
    main()
