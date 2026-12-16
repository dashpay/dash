# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Shared Dash file-manifest expansion for CI linters."""

from pathlib import Path
import subprocess


def get_dash_files(source_root: Path) -> list[str]:
    """Return tracked repository paths matching test/util/data/non-backported.txt."""
    manifest = source_root / "test/util/data/non-backported.txt"
    patterns = [
        line.strip()
        for line in manifest.read_text(encoding="utf8").splitlines()
        if line.strip()
    ]
    result = subprocess.run(
        ["git", "ls-files", "--", *patterns],
        cwd=source_root,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf8",
    )
    return [line for line in result.stdout.splitlines() if line]
