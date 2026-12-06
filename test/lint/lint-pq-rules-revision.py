#!/usr/bin/env python3
#
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
#
# The table of digests of the post-quantum rules (PQ_RULES_DIGESTS in
# src/test/pq_script_tests.cpp) has one row for each revision of the rules.
# Its last row is for the current revision, and a row that is there is never
# changed or removed: a change to the rules gets a new revision and a new row.

import os
import re
import subprocess
import sys

TABLE = "src/test/pq_script_tests.cpp"
REVISION = "src/pqsig/retirement.h"


def rows(text):
    table = re.search(r"// BEGIN PQ_RULES_DIGESTS\n(.*?)// END PQ_RULES_DIGESTS", text, re.S)
    if table is None:
        return None
    return [(int(revision), digest) for revision, digest in re.findall(r'\{(\d+), "([0-9a-f]{64})"\}', table.group(1))]


def main():
    root = subprocess.check_output(["git", "rev-parse", "--show-toplevel"], encoding="utf8").strip()
    with open(os.path.join(root, TABLE), encoding="utf8") as table_file:
        current = rows(table_file.read())
    if not current:
        print(f"{TABLE}: no rows between the markers of PQ_RULES_DIGESTS")
        return 1
    if any(a[0] >= b[0] for a, b in zip(current, current[1:])):
        print(f"{TABLE}: the revisions of PQ_RULES_DIGESTS do not go up")
        return 1
    with open(os.path.join(root, REVISION), encoding="utf8") as revision_file:
        revision = re.search(r"PQ_RULES_REVISION\{(\d+)\}", revision_file.read())
    if revision is None or int(revision.group(1)) != current[-1][0]:
        print(f"{TABLE}: the last row of PQ_RULES_DIGESTS is for revision {current[-1][0]}, {REVISION} has {revision.group(1) if revision else 'none'}")
        return 1

    # No step on the way here changed or removed a row that was there before it: not the commits
    # being checked, each against the one before it, and not what is in the working tree
    def rows_at(commit):
        shown = subprocess.run(["git", "show", f"{commit}:{TABLE}"], capture_output=True, encoding="utf8", cwd=root)
        return rows(shown.stdout) if shown.returncode == 0 else None

    commit_range = os.getenv("COMMIT_RANGE")
    commits = []
    if commit_range:
        commits = subprocess.check_output(["git", "rev-list", "--reverse", commit_range, "--", TABLE], encoding="utf8", cwd=root).split()
    steps = [(f"{commit}~", rows_at(f"{commit}~"), commit, rows_at(commit)) for commit in commits]
    steps.append(("HEAD", rows_at("HEAD"), "the working tree", current))
    for name_before, before, name_after, after in steps:
        if before and (after is None or after[:len(before)] != before):
            print(f"{TABLE}: a row of PQ_RULES_DIGESTS that {name_before} has is changed or gone in {name_after}. A change to the rules gets a new revision and a new row.")
            return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
