#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""List the outputs of a UTXO snapshot whose script is OP_2 <32 bytes>.

That script is the post-quantum output type. An output that has it before the
type is active can be spent by anyone, and from the activation only by
whoever knows a script tree with that root. Run this on a snapshot of a
chain before the outputs are scheduled on it.

Either have the script ask a running node for the snapshot, with the command
that reaches the node:

    TMPDIR=/path/on/disk contrib/pqsig/scan_utxo_snapshot.py --dump dash-cli -testnet

or make the file yourself and scan it:

    dash-cli -rpcclienttimeout=0 dumptxoutset /path/on/disk/utxo.dat
    python3 -I contrib/pqsig/scan_utxo_snapshot.py /path/on/disk/utxo.dat
    rm /path/on/disk/utxo.dat

Before you run it:

  * NOT ON A MASTERNODE, and not on a node that others depend on. For the
    whole time it writes the file, minutes on mainnet, the node holds its
    validation lock: it validates no block, answers no peer and signs
    nothing. With --dump the script asks the node and refuses a masternode.
  * The file is about 65 bytes for every coin, several GB on mainnet. With
    --dump it is written under TMPDIR, which on many systems is kept in
    memory: set TMPDIR to a directory on a disk. The script refuses a
    directory in memory unless --allow-tmpfs is given.
  * With --dump the node writes into a directory that only the user of this
    script can use, so the node has to run on this machine as the same user.
    The file is removed afterwards.
  * dash-cli gives up on an answer after 900 seconds. With --dump the script
    adds -rpcclienttimeout=0; add it yourself when you make the file.
  * The file says which network it is of. The script prints that network
    and the hash of the block the snapshot was made at, and refuses a file of
    another network than the one given with --chain, or than the node's with
    --dump. Compare the block with the chain you mean to scan
    (dash-cli getblockheader <hash>).

The result is one line for each such output and then a summary, "N outputs
... among M coins at block <hash>". M is `gettxoutsetinfo`'s `txouts` at
that block. The evo section that follows the coins is not read. A file that
is cut short, or that has anything but that section after its coins, ends
with an error and without a list: what was read of it is not a result.
"""

import argparse
import json
import os
import subprocess
import sys
import tempfile


class Malformed(Exception):
    pass


def read_exact(f, size):
    data = f.read(size)
    if len(data) != size:
        raise Malformed("the file ends in the middle of a record")
    return data


def read_compact_size(f):
    """The length prefix of the serialization: one byte, or a marker byte and 2, 4 or 8 bytes."""
    first = read_exact(f, 1)[0]
    if first < 253:
        return first
    return int.from_bytes(read_exact(f, {253: 2, 254: 4, 255: 8}[first]), "little")


def read_varint(f):
    """The variable-length integer of the coin database: base 128, most significant group first."""
    n = 0
    while True:
        byte = read_exact(f, 1)
        n = (n << 7) | (byte[0] & 0x7f)
        if byte[0] & 0x80:
            n += 1
        else:
            return n


def decompress_amount(x):
    if x == 0:
        return 0
    x -= 1
    e = x % 10
    x //= 10
    if e < 9:
        d = (x % 9) + 1
        x //= 9
        n = x * 10 + d
    else:
        n = x + 1
    return n * 10 ** e


# Sizes of the data that follow the six compressed script forms
SPECIAL_SCRIPT_SIZES = (20, 20, 32, 32, 32, 32)

MEMORY_FILESYSTEMS = ("tmpfs", "ramfs", "devtmpfs")

# The start of the evo section that follows the last coin (evo::EVO_SNAPSHOT_MARKER, little-endian)
EVO_SECTION_MARKER = (0x004f564548534144).to_bytes(8, "little")

# The start of a snapshot (SNAPSHOT_MAGIC_BYTES), and the versions of its layout that this script reads
SNAPSHOT_MAGIC = b"utxo\xff"
SNAPSHOT_VERSIONS = (2,)

# The network magic of each chain (pchMessageStart), as the snapshot's metadata gives it
NETWORK_MAGICS = {
    bytes.fromhex("bf0c6bbd"): "main",
    bytes.fromhex("cee2caff"): "test",
    bytes.fromhex("e2caffce"): "devnet",
    bytes.fromhex("fcc1b7dc"): "regtest",
}


def chain_kind(chain):
    """The network a chain name of getblockchaininfo belongs to: a devnet's name starts with "devnet"."""
    return "devnet" if chain.startswith("devnet") else chain


def filesystem_of(path):
    """The type of the filesystem that holds path, or None where that cannot be told (not Linux)."""
    try:
        with open("/proc/self/mounts", encoding="utf8") as mounts:
            entries = [line.split() for line in mounts]
    except OSError:
        return None
    path = os.path.realpath(path)
    best = None
    for entry in entries:
        if len(entry) < 3:
            continue
        mount_point = entry[1].replace("\\040", " ")
        if path == mount_point or path.startswith(mount_point.rstrip("/") + "/"):
            if best is None or len(mount_point) >= len(best[0]):
                best = (mount_point, entry[2])
    return best[1] if best else None


def ask(command, *call):
    return subprocess.run(command + list(call), check=False, capture_output=True, text=True)


def dump_and_scan(command, allow_tmpfs):
    if not any(arg.startswith("-rpcclienttimeout") for arg in command):
        command = command + ["-rpcclienttimeout=0"]
    if ask(command, "masternode", "status").returncode == 0:
        sys.exit("This node is a masternode. It would validate nothing and sign nothing while it writes the "
                 "snapshot: run this against another node.")
    info = ask(command, "getblockchaininfo")
    if info.returncode != 0:
        sys.exit(f"The node does not answer `{' '.join(command)} getblockchaininfo`:\n{info.stderr.strip()}")
    chain = json.loads(info.stdout)["chain"]
    with tempfile.TemporaryDirectory(prefix="pq-utxo-scan-") as directory:
        filesystem = filesystem_of(directory)
        if filesystem in MEMORY_FILESYSTEMS and not allow_tmpfs:
            sys.exit(f"{directory} is kept in memory ({filesystem}), and the snapshot is several GB on mainnet. Set TMPDIR "
                     "to a directory on a disk, or give --allow-tmpfs.")
        snapshot = os.path.join(directory, "utxo.dat")
        print(f"The node ({chain}) writes its snapshot to {snapshot}. It validates nothing until that is done.", file=sys.stderr)
        dumped = ask(command, "dumptxoutset", snapshot)
        if dumped.returncode != 0:
            sys.exit(f"dumptxoutset failed:\n{dumped.stderr.strip()}")
        dumped = json.loads(dumped.stdout)
        base = scan(snapshot, expect_coins=dumped["coins_written"], expect_network=chain_kind(chain))
        if base != dumped["base_hash"]:
            sys.exit(f"The file is of block {base} and the node said {dumped['base_hash']}: nothing above is a result.")
    print(f"\nSCANNED: chain \"{chain}\", block {dumped['base_hash']}, height {dumped['base_height']}.\n"
          "Compare the three with the chain you meant to scan.")


def scan(path, expect_coins=None, expect_network=None):
    matches = []
    total = 0
    highest = 0
    try:
        with open(path, "rb") as f:
            # The metadata: magic, version, network magic, base block hash, number of coins
            if read_exact(f, len(SNAPSHOT_MAGIC)) != SNAPSHOT_MAGIC:
                sys.exit(f"ERROR: {path} does not begin as a snapshot does: it is no snapshot, or one of an older layout "
                         "(made before the snapshot metadata had magic bytes and a version).")
            version = int.from_bytes(read_exact(f, 2), "little")
            if version not in SNAPSHOT_VERSIONS:
                sys.exit(f"ERROR: {path} is a snapshot of layout version {version}, which this script does not read "
                         f"(it reads version {', '.join(map(str, SNAPSHOT_VERSIONS))}).")
            magic = read_exact(f, 4)
            network = NETWORK_MAGICS.get(magic)
            if network is None:
                sys.exit(f"ERROR: {path} is a snapshot of an unknown network (magic {magic.hex()}).")
            if expect_network is not None and network != expect_network:
                sys.exit(f"ERROR: {path} is a snapshot of {network}, not of {expect_network}.")
            base = read_exact(f, 32)[::-1].hex()
            count = int.from_bytes(read_exact(f, 8), "little")
            done = 0
            try:
                # The coins, grouped by transaction: its id, how many of its outputs follow, and for
                # each its index and the coin
                while done < count:
                    txid = read_exact(f, 32)[::-1].hex()
                    in_tx = read_compact_size(f)
                    if in_tx == 0 or done + in_tx > count:
                        raise Malformed("a transaction with no coins, or more coins than the file announces")
                    for _ in range(in_tx):
                        vout = read_compact_size(f)
                        code = read_varint(f)
                        amount = decompress_amount(read_varint(f))
                        size = read_varint(f)
                        highest = max(highest, code >> 1)
                        if size < len(SPECIAL_SCRIPT_SIZES):
                            read_exact(f, SPECIAL_SCRIPT_SIZES[size])
                            done += 1
                            continue
                        script = read_exact(f, size - len(SPECIAL_SCRIPT_SIZES))
                        done += 1
                        if len(script) == 34 and script[0] == 0x52 and script[1] == 0x20:
                            total += amount
                            matches.append(f"{txid}:{vout} height {code >> 1} {amount / 1e8:.8f} {script.hex()}")
            except Malformed:
                sys.exit(f"ERROR: {path} is cut short or malformed: it announces {count} coins and ends in coin {done + 1}. "
                         f"Nothing of it is a result ({len(matches)} matching outputs were read before the end).")
            # What follows the coins is the evo section that dumptxoutset appends, which begins
            # with its marker, or nothing (a file of a version without that section)
            rest = f.read(len(EVO_SECTION_MARKER))
            if rest and rest != EVO_SECTION_MARKER:
                sys.exit(f"ERROR: {path} is longer than the {count} coins it announces, and what follows them is no evo "
                         "section. Nothing of it is a result.")
    except Malformed:
        sys.exit(f"ERROR: {path} is too short to be a snapshot.")
    except OSError as e:
        sys.exit(f"ERROR: cannot read {path}: {e.strerror}")
    if expect_coins is not None and expect_coins != count:
        sys.exit(f"ERROR: the node said it wrote {expect_coins} coins and the file announces {count}. Nothing of it is a result.")
    for line in matches:
        print(line)
    print(f"{len(matches)} outputs with an OP_2 <32 bytes> script, {total / 1e8:.8f} in all, among {count} coins at block {base}")
    if expect_coins is None:
        print(f"\nSCANNED: a snapshot of {network}, made at block {base}; its newest coin is of height {highest}.\n"
              f"Look the block up on the chain you meant to scan (dash-cli getblockheader {base}).")
    return base


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter,
                                     usage="%(prog)s <snapshot file>\n       %(prog)s [--allow-tmpfs] --dump <command that reaches the node...>")
    parser.add_argument("--allow-tmpfs", action="store_true", help="with --dump: let the node write the snapshot into a directory that is kept in memory")
    parser.add_argument("--dump", nargs=argparse.REMAINDER, metavar="COMMAND", help="have a node write the snapshot: the command that reaches it, as in `dash-cli -testnet`")
    parser.add_argument("--chain", choices=sorted(set(NETWORK_MAGICS.values())), help="refuse a snapshot of another network")
    parser.add_argument("snapshot", nargs="?", help="a file written by dumptxoutset")
    args = parser.parse_args()
    if args.dump is not None:
        if not args.dump or args.snapshot:
            parser.error("--dump takes the command that reaches the node, and no file")
        dump_and_scan(args.dump, args.allow_tmpfs)
    elif args.snapshot:
        scan(args.snapshot, expect_network=args.chain)
    else:
        parser.error("name a snapshot file, or use --dump")


if __name__ == "__main__":
    main()
