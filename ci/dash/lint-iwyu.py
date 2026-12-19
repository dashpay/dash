#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Run include-what-you-use (IWYU) checks in CI and locally.

Files matching --enforced-re fail the check when IWYU wants to change them.
Other Dash-specific files (test/util/data/non-backported.txt) are checked too,
but only reported as warnings.
"""

import argparse
from collections import Counter, deque
from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import subprocess
import sys
from typing import Optional

from dash_files import get_dash_files as get_manifest_dash_files


CPP_SOURCE_EXTENSIONS = {".c", ".cc", ".cpp", ".cxx"}
CPP_HEADER_EXTENSIONS = {".h", ".hh", ".hpp", ".hxx"}
CPP_EXTENSIONS = CPP_SOURCE_EXTENSIONS | CPP_HEADER_EXTENSIONS

# Files under test/util/data/non-backported.txt that cannot be cleanly checked by IWYU.
EXCLUDED_DASH_FILES: set[str] = set()

# Changes to IWYU configuration or scope definitions require a full run.
INFRA_FULL_RUN_PREFIXES = ("contrib/devtools/iwyu/",)
INFRA_FULL_RUN_FILES = {
    "ci/dash/dash_files.py",
    "ci/dash/lint-iwyu.py",
    "ci/dash/lint-tidy.sh",
    "test/util/data/non-backported.txt",
}

DEFAULT_QT_MAPPING_CANDIDATES = (
    Path("/usr/local/share/include-what-you-use/qt5_11.imp"),
    Path("/usr/share/include-what-you-use/qt5_11.imp"),
)

# Filter Qt5 module mega-headers and noisy internal aliases from upstream qt5_11.imp so
# IWYU suggests lightweight class/topic headers (e.g. <QObject>, <QtGlobal>, <QString>).
FILTERED_QT_MAPPING_RE = re.compile(
    r'"<(?:'
    r'Qt(?:Core|Gui|Widgets|Test|Network|DBus|Svg|Xml|Sql|PrintSupport)'
    r'|QtCore/qglobal\.h'
    r'|QNonConstOverload|QConstOverload|QIntegerForSize|QFunctionPointer'
    r'|QStringBuilder|QStringLiteral|QStringDataPtr'
    r')>"'
)

INCLUDE_DIRECTIVE_RE = re.compile(r'^\s*#\s*include\s+[<"]([^>"]+)[>"]')
IWYU_ADD_HEADER_RE = re.compile(r"^(.*) should add these lines:$")
IWYU_REMOVE_HEADER_RE = re.compile(r"^(.*) should remove these lines:$")
IWYU_CORRECT_RE = re.compile(r"^\((.*) has correct #includes/fwd-decls\)$")
IWYU_FULL_LIST_RE = re.compile(r"^The full include-list for (.*):$")
QUOTED_ADD_INCLUDE_RE = re.compile(r'^(\s*#include\s+)"([^"]+)"(.*)$')
QUOTED_REMOVE_INCLUDE_RE = re.compile(r'^(\s*-\s*#include\s+)"([^"]+)"(.*)$')
ANGLED_INCLUDE_RE = re.compile(r'^\s*#include\s+<([^>]+)>')
QUOTED_INCLUDE_NAME_RE = re.compile(r'^\s*#include\s+"([^"]+)"')
FIXER_ERROR_RE = re.compile(
    r"^(?:(?:FATAL )?ERROR:|Error writing '|Skipping '|Traceback \(most recent call last\):)",
    re.MULTILINE,
)
FIXER_FILE_RE = re.compile(r"^>>> Fixing #includes in '(.*)'$")


@dataclass(frozen=True)
class IwyuPlan:
    mode: str
    entries: list[dict]
    check_also: list[str]
    scope_files: set[str]
    unresolved_files: list[str]
    reason: str


def normalize_rel_path(path_str: str, source_root: Path) -> Optional[str]:
    """Normalize a file path (absolute or relative to source_root or source_root/src)."""
    raw = path_str.strip().replace("\\", "/")
    if not raw:
        return None
    p = Path(raw)
    if p.is_absolute():
        try:
            return p.resolve().relative_to(source_root.resolve()).as_posix()
        except ValueError:
            return None
    if (source_root / raw).exists():
        return Path(raw).as_posix()
    if (source_root / "src" / raw).exists():
        return Path("src", raw).as_posix()
    return Path(raw).as_posix()


def get_dash_files(source_root: Path, excluded: Optional[set[str]] = None) -> list[str]:
    """Return sorted C/C++ files matching test/util/data/non-backported.txt."""
    excluded_set = EXCLUDED_DASH_FILES if excluded is None else excluded
    files = []
    for line in get_manifest_dash_files(source_root):
        if Path(line).suffix.lower() not in CPP_EXTENSIONS:
            continue
        if line in excluded_set:
            continue
        files.append(line)
    return sorted(set(files))


def get_enforced_files(source_root: Path, enforced_re: str) -> list[str]:
    """Return sorted tracked C/C++ files under src/ whose "/"-prefixed path matches enforced_re."""
    pattern = re.compile(enforced_re)
    tracked = subprocess.run(
        ["git", "ls-files", "--", "src"],
        cwd=source_root,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf8",
    ).stdout.splitlines()
    return sorted(
        rel for rel in tracked
        if Path(rel).suffix.lower() in CPP_EXTENSIONS and pattern.search(f"/{rel}")
    )


def get_changed_files(source_root: Path, base_ref: str) -> tuple[str, list[str]]:
    """Return (merge_base, changed_files) between base_ref and HEAD.

    Includes deletions and disables rename detection so removing or moving an
    IWYU configuration file still triggers a full run.
    """
    merge_base = subprocess.run(
        ["git", "merge-base", base_ref, "HEAD"],
        cwd=source_root,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf8",
    ).stdout.strip()
    diff_result = subprocess.run(
        ["git", "diff", "--name-only", "--no-renames", "--diff-filter=ACDMRT", merge_base, "HEAD"],
        cwd=source_root,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf8",
    )
    changed = [line.strip() for line in diff_result.stdout.splitlines() if line.strip()]
    return merge_base, changed


def triggers_full_run(changed_files: list[str]) -> bool:
    for path in changed_files:
        if path in INFRA_FULL_RUN_FILES:
            return True
        if any(path.startswith(prefix) for prefix in INFRA_FULL_RUN_PREFIXES):
            return True
    return False


def index_compile_commands(source_root: Path, database: list[dict]) -> dict[str, list[dict]]:
    """Map source-root-relative paths to their distinct compile_commands entries.

    A file built by several targets (e.g. crypto sources in both the optimized and the
    DISABLE_OPTIMIZED_SHA256 libraries) is analysed once per distinct command.
    """
    indexed: dict[str, list[dict]] = {}
    root_resolved = source_root.resolve()
    for entry in database:
        file_path = Path(entry["file"])
        if not file_path.is_absolute():
            file_path = Path(entry.get("directory", source_root)) / file_path
        try:
            rel = file_path.resolve().relative_to(root_resolved).as_posix()
        except ValueError:
            continue
        entries = indexed.setdefault(rel, [])
        if entry not in entries:
            entries.append(entry)
    return indexed


def build_include_reverse_graph(source_root: Path) -> dict[str, list[str]]:
    """Map tracked src/ headers to tracked src/ files that #include them."""
    tracked = subprocess.run(
        ["git", "ls-files", "--", "src"],
        cwd=source_root,
        check=True,
        stdout=subprocess.PIPE,
        text=True,
        encoding="utf8",
    ).stdout.splitlines()
    tracked_cpp = [f for f in tracked if Path(f).suffix.lower() in CPP_EXTENSIONS]
    tracked_set = set(tracked_cpp)

    reverse_graph: dict[str, list[str]] = {}
    for rel in tracked_cpp:
        file_path = source_root / rel
        if not file_path.is_file():
            continue
        try:
            text = file_path.read_text(encoding="utf8", errors="ignore")
        except OSError:
            continue
        for line in text.splitlines():
            match = INCLUDE_DIRECTIVE_RE.match(line)
            if not match:
                continue
            inc = match.group(1)
            candidate = f"src/{inc}"
            if candidate in tracked_set:
                reverse_graph.setdefault(candidate, []).append(rel)
    for key in reverse_graph:
        reverse_graph[key].sort()
    return reverse_graph


def find_header_consumer(
    header: str,
    cc_by_rel: dict[str, list[dict]],
    scope_files: set[str],
    selected_cpps: set[str],
    reverse_graph: dict[str, list[str]],
) -> Optional[str]:
    """Find a .cpp translation unit in cc_by_rel that includes header (directly or transitively)."""
    header_path = Path(header)
    for ext in sorted(CPP_SOURCE_EXTENSIONS):
        matching_cpp = header_path.with_suffix(ext).as_posix()
        if matching_cpp in cc_by_rel:
            return matching_cpp

    visited = {header}
    queue: deque[str] = deque([header])
    while queue:
        level_size = len(queue)
        level_cpps: list[str] = []
        for _ in range(level_size):
            current = queue.popleft()
            for includer in reverse_graph.get(current, ()):
                if includer in visited:
                    continue
                visited.add(includer)
                if includer in cc_by_rel:
                    level_cpps.append(includer)
                elif Path(includer).suffix.lower() in CPP_HEADER_EXTENSIONS:
                    queue.append(includer)
        if level_cpps:
            already_selected = sorted(c for c in level_cpps if c in selected_cpps)
            if already_selected:
                return already_selected[0]
            scope_cpps = sorted(c for c in level_cpps if c in scope_files)
            if scope_cpps:
                return scope_cpps[0]
            return sorted(level_cpps)[0]
    return None


def select_targets(
    source_root: Path,
    database: list[dict],
    scope_files: list[str],
    base_ref: Optional[str] = None,
    enforced_files: Optional[list[str]] = None,
    changed_files_override: Optional[list[str]] = None,
    reverse_graph: Optional[dict[str, list[str]]] = None,
) -> IwyuPlan:
    """Build the IWYU execution plan for either full mode or PR-diff mode.

    PR mode checks the changed in-scope files plus every enforced file.
    """
    scope_set = set(scope_files)
    full_files = scope_files
    cc_by_rel = index_compile_commands(source_root, database)

    mode = "full"
    reason = "full run"
    target_cpps: set[str] = set()
    target_headers: set[str] = set()
    unresolved: set[str] = set()

    if base_ref is not None or changed_files_override is not None:
        if changed_files_override is not None:
            changed_files = changed_files_override
            merge_base = base_ref or "<override>"
        else:
            assert base_ref is not None
            merge_base, changed_files = get_changed_files(source_root, base_ref)

        if triggers_full_run(changed_files):
            mode = "full"
            reason = f"IWYU infrastructure or non-backported.txt changed since {merge_base[:12]}"
        else:
            mode = "pr"
            changed_scope = sorted(f for f in changed_files if f in scope_set)
            full_files = sorted(enforced_files or [])
            if not changed_scope and not full_files:
                return IwyuPlan(
                    mode="pr",
                    entries=[],
                    check_also=[],
                    scope_files=scope_set,
                    unresolved_files=[],
                    reason=f"no in-scope C++ files changed since {merge_base[:12]}",
                )
            reason = (
                f"{len(changed_scope)} in-scope C++ file(s) changed since {merge_base[:12]}, "
                f"plus {len(full_files)} enforced file(s)"
            )
            for rel in changed_scope:
                suffix = Path(rel).suffix.lower()
                if suffix in CPP_SOURCE_EXTENSIONS:
                    if rel in cc_by_rel:
                        target_cpps.add(rel)
                    else:
                        unresolved.add(rel)
                elif suffix in CPP_HEADER_EXTENSIONS:
                    target_headers.add(rel)

    full_set = set(full_files)
    for rel in full_files:
        suffix = Path(rel).suffix.lower()
        if suffix in CPP_SOURCE_EXTENSIONS:
            if rel in cc_by_rel:
                target_cpps.add(rel)
            else:
                unresolved.add(rel)
        elif suffix in CPP_HEADER_EXTENSIONS:
            has_matching_cpp = any(
                cpp in cc_by_rel and (cpp in full_set or cpp in target_cpps)
                for cpp in (Path(rel).with_suffix(ext).as_posix() for ext in CPP_SOURCE_EXTENSIONS)
            )
            if not has_matching_cpp:
                target_headers.add(rel)

    check_also: list[str] = []
    if target_headers:
        graph = build_include_reverse_graph(source_root) if reverse_graph is None else reverse_graph
        for header in sorted(target_headers):
            consumer = find_header_consumer(header, cc_by_rel, scope_set, target_cpps, graph)
            if consumer is None:
                unresolved.add(header)
                continue
            target_cpps.add(consumer)
            # Associated header (matching stem) is checked automatically by IWYU, but passing
            # --check_also guarantees checking for non-matching stems or .hpp extensions too.
            is_matching_stem = (
                Path(consumer).with_suffix("") == Path(header).with_suffix("")
                and Path(header).suffix.lower() == ".h"
            )
            if not is_matching_stem:
                check_also.append(f"*/{header}")

    entries = [entry for rel in sorted(target_cpps) for entry in cc_by_rel.get(rel, [])]
    return IwyuPlan(
        mode=mode,
        entries=entries,
        check_also=sorted(set(check_also)),
        scope_files=scope_set,
        unresolved_files=sorted(unresolved),
        reason=reason,
    )


def generate_filtered_qt_mapping(
    output_path: Path,
    candidates: tuple[Path, ...] = DEFAULT_QT_MAPPING_CANDIDATES,
) -> Optional[Path]:
    """Write a filtered Qt5 mapping file excluding mega-headers, if qt5_11.imp is installed."""
    for candidate in candidates:
        if candidate.is_file():
            lines = candidate.read_text(encoding="utf8").splitlines()
            filtered = [line for line in lines if not FILTERED_QT_MAPPING_RE.search(line)]
            output_path.parent.mkdir(parents=True, exist_ok=True)
            output_path.write_text("\n".join(filtered) + "\n", encoding="utf8")
            return output_path
    return None


def normalize_include_line(line: str) -> str:
    """Convert quoted project #includes in IWYU output to Dash's angle-bracket style."""
    match = QUOTED_ADD_INCLUDE_RE.match(line)
    if match:
        return f"{match.group(1)}<{match.group(2)}>{match.group(3)}"
    match = QUOTED_REMOVE_INCLUDE_RE.match(line)
    if match:
        return f"{match.group(1)}<{match.group(2)}>{match.group(3)}"
    return line


def _filter_file_block(
    block_lines: list[str],
    source_root: Path,
    allowed_files: set[str],
) -> list[str]:
    """Filter and normalize one per-file IWYU diagnostic block (ending at ---)."""
    target_path: Optional[str] = None
    add_start: Optional[int] = None
    remove_start: Optional[int] = None
    full_start: Optional[int] = None

    for idx, line in enumerate(block_lines):
        if add_match := IWYU_ADD_HEADER_RE.match(line):
            target_path = add_match.group(1)
            add_start = idx
        elif rem_match := IWYU_REMOVE_HEADER_RE.match(line):
            target_path = target_path or rem_match.group(1)
            remove_start = idx
        elif full_match := IWYU_FULL_LIST_RE.match(line):
            target_path = target_path or full_match.group(1)
            full_start = idx

    if target_path is None:
        return block_lines

    rel = normalize_rel_path(target_path, source_root)
    if rel is None or rel not in allowed_files:
        return []

    # Without upstream's 01_iwyu.patch, IWYU can emit a quoted '#include "foo.h"' addition
    # for a header already present with angle brackets (notably '// IWYU pragma: export' lines).
    # Drop those spurious additions so fix_includes.py neither duplicates them nor fails to converge.
    existing_angled: set[str] = set()
    if full_start is not None:
        for line in block_lines[full_start + 1:]:
            if m := ANGLED_INCLUDE_RE.match(line):
                existing_angled.add(m.group(1))

    add_end = remove_start if remove_start is not None else (full_start if full_start is not None else len(block_lines))
    rem_end = full_start if full_start is not None else len(block_lines)

    filtered_adds: list[str] = []
    if add_start is not None:
        for line in block_lines[add_start + 1:add_end]:
            if not line.strip():
                continue
            q_match = QUOTED_INCLUDE_NAME_RE.match(line)
            if q_match and q_match.group(1) in existing_angled:
                continue
            filtered_adds.append(normalize_include_line(line))

    filtered_removes: list[str] = []
    if remove_start is not None:
        for line in block_lines[remove_start + 1:rem_end]:
            if not line.strip():
                continue
            filtered_removes.append(normalize_include_line(line))

    if not filtered_adds and not filtered_removes:
        # Preserve an equivalent no-edit record so fix_includes.py's IWYUOutputRecord.Merge
        # still intersects deletion sets across multiple translation units for shared headers.
        return [f"({target_path} has correct #includes/fwd-decls)"]

    out: list[str] = []
    if add_start is not None:
        out.append(block_lines[add_start])
        out.extend(filtered_adds)
        out.append("")
    if remove_start is not None:
        out.append(block_lines[remove_start])
        out.extend(filtered_removes)
        out.append("")
    if full_start is not None:
        out.append(block_lines[full_start])
        seen_full: set[str] = set()
        for line in block_lines[full_start + 1:]:
            norm = normalize_include_line(line)
            m = ANGLED_INCLUDE_RE.match(norm)
            if m:
                inc = m.group(1)
                if inc in seen_full:
                    continue
                seen_full.add(inc)
            out.append(norm)
    out.append("---")
    return out


def normalize_and_filter_iwyu_output(
    iwyu_output: str,
    source_root: Path,
    allowed_files: set[str],
) -> str:
    """Keep only IWYU diagnostics for allowed_files and rewrite quoted includes to <...>."""
    out_lines: list[str] = []
    current_block: list[str] = []
    in_block = False

    for line in iwyu_output.splitlines():
        if not in_block:
            correct_match = IWYU_CORRECT_RE.match(line)
            if correct_match:
                rel = normalize_rel_path(correct_match.group(1), source_root)
                if rel is not None and rel in allowed_files:
                    out_lines.append(line)
                continue
            if (
                IWYU_ADD_HEADER_RE.match(line)
                or IWYU_REMOVE_HEADER_RE.match(line)
                or IWYU_FULL_LIST_RE.match(line)
            ):
                in_block = True
                current_block = [line]
                continue
            out_lines.append(line)
            continue

        if line == "---":
            out_lines.extend(_filter_file_block(current_block, source_root, allowed_files))
            current_block = []
            in_block = False
        else:
            current_block.append(line)

    if in_block and current_block:
        out_lines.extend(_filter_file_block(current_block, source_root, allowed_files))

    return "\n".join(out_lines) + ("\n" if out_lines else "")


def fixer_failed(returncode: int, stdout: str, stderr: str) -> bool:
    """Return True if fix_includes.py exited non-zero or emitted explicit processing errors."""
    if returncode != 0:
        return True
    return bool(FIXER_ERROR_RE.search(stdout) or FIXER_ERROR_RE.search(stderr))


def run_fixer(source_root: Path, iwyu_output: str, dry_run: bool) -> Optional[str]:
    """Run fix_includes.py on IWYU output; return its stdout, or None if it failed."""
    fix_cmd = ["fix_includes.py", "--nosafe_headers", r"--ignore_re=\.capnp\."]
    if dry_run:
        fix_cmd.append("--dry_run")
    fix_proc = subprocess.run(
        fix_cmd,
        cwd=source_root / "src",
        input=iwyu_output,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        encoding="utf8",
    )
    if fixer_failed(fix_proc.returncode, fix_proc.stdout, fix_proc.stderr):
        if fix_proc.stdout:
            print(fix_proc.stdout, file=sys.stderr)
        if fix_proc.stderr:
            print(fix_proc.stderr, file=sys.stderr)
        print(
            f"^^^ Failure generated from fix_includes.py (exit code {fix_proc.returncode})",
            file=sys.stderr,
        )
        return None
    return fix_proc.stdout


def parse_fixer_changes(fixer_output: str, source_root: Path) -> dict[str, list[str]]:
    """Map each file in fix_includes.py --dry_run output to its net line changes.

    fix_includes.py also regroups the surrounding include block when it edits a file.
    Lines that are only moved cancel out, leaving the includes and forward declarations
    that actually have to be added ("+ ...") or removed ("- ...").
    """
    diffs: dict[str, list[str]] = {}
    current: Optional[list[str]] = None
    for line in fixer_output.splitlines():
        if match := FIXER_FILE_RE.match(line):
            rel = normalize_rel_path(match.group(1), source_root) or match.group(1)
            current = diffs.setdefault(rel, [])
        elif current is not None and line.startswith(("+", "-")) and not line.startswith(("+++", "---")):
            current.append(line)

    changes: dict[str, list[str]] = {}
    for rel, diff in diffs.items():
        added = Counter(line[1:].strip() for line in diff if line[0] == "+" and line[1:].strip())
        removed = Counter(line[1:].strip() for line in diff if line[0] == "-" and line[1:].strip())
        net = [f"+ {line}" for line in sorted((added - removed).elements())]
        net += [f"- {line}" for line in sorted((removed - added).elements())]
        if net:
            changes[rel] = net
    return changes


def report_changes(changes: dict[str, list[str]], level: str) -> None:
    """Print net IWYU changes per file, plus GitHub Actions annotations when running there."""
    in_github_actions = os.environ.get("GITHUB_ACTIONS") == "true"
    for rel, net in sorted(changes.items()):
        print(f"{rel}:")
        for line in net:
            print(f"  {line}")
        if in_github_actions:
            print(f"::{level} file={rel},title=IWYU::" + "%0A".join(net))


def run_iwyu_check(
    source_root: Path,
    compile_db_path: Path,
    work_dir: Path,
    jobs: int,
    enforced_re: str,
    base_ref: Optional[str],
    apply_fixes: bool,
) -> int:
    database = json.loads(compile_db_path.read_text(encoding="utf8"))
    enforced_files = set(get_enforced_files(source_root, enforced_re))
    scope_files = sorted(enforced_files | set(get_dash_files(source_root)))
    plan = select_targets(
        source_root, database, scope_files, base_ref=base_ref, enforced_files=sorted(enforced_files)
    )

    print(
        f"IWYU mode={plan.mode}: {plan.reason} "
        f"({len(plan.entries)} TU(s), {len(plan.check_also)} --check_also header(s))"
    )
    if plan.unresolved_files:
        # Platform-specific sources (e.g. sha256_arm_shani.cpp on x86_64) are not built everywhere.
        print("Warning: not checked, no compilation target or consumer in compile_commands.json:")
        for rel in plan.unresolved_files:
            print(f"  {rel}")

    if not plan.entries:
        print("Skipping IWYU: no matching translation units to analyze.")
        return 0

    work_dir.mkdir(parents=True, exist_ok=True)
    filtered_db_dir = work_dir / "compile-db"
    filtered_db_dir.mkdir(parents=True, exist_ok=True)
    (filtered_db_dir / "compile_commands.json").write_text(
        json.dumps(plan.entries), encoding="utf8"
    )

    iwyu_args = [
        "iwyu_tool.py",
        "-p",
        str(filtered_db_dir),
        f"-j{jobs}",
        "--",
        "-Xiwyu",
        "--cxx17ns",
        "-Xiwyu",
        f"--mapping_file={source_root / 'contrib/devtools/iwyu/bitcoin.core.imp'}",
        "-Xiwyu",
        "--max_line_length=160",
    ]
    qt_imp = generate_filtered_qt_mapping(work_dir / "qt5_filtered.imp")
    if qt_imp is not None:
        iwyu_args.extend(["-Xiwyu", f"--mapping_file={qt_imp}"])
    for pattern in plan.check_also:
        iwyu_args.extend(["-Xiwyu", f"--check_also={pattern}"])

    raw_output_path = work_dir / "iwyu_raw.out"
    filtered_output_path = work_dir / "iwyu_filtered.out"

    proc = subprocess.run(
        iwyu_args,
        cwd=source_root,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf8",
    )
    raw_output_path.write_text(proc.stdout, encoding="utf8")
    if proc.returncode != 0:
        tail = "\n".join(proc.stdout.splitlines()[-50:])
        print(tail, file=sys.stderr)
        print("^^^ Failure generated from IWYU", file=sys.stderr)
        return proc.returncode

    filtered_output = normalize_and_filter_iwyu_output(
        proc.stdout, source_root, plan.scope_files
    )
    filtered_output_path.write_text(filtered_output, encoding="utf8")

    fixer_output = run_fixer(source_root, filtered_output, dry_run=True)
    if fixer_output is None:
        return 1
    if apply_fixes and run_fixer(source_root, filtered_output, dry_run=False) is None:
        return 1
    changes = parse_fixer_changes(fixer_output, source_root)

    advisory = {rel: net for rel, net in changes.items() if rel not in enforced_files}
    enforced = {rel: net for rel, net in changes.items() if rel in enforced_files}
    if advisory:
        print("IWYU suggestions for files outside FILES_WITH_ENFORCED_IWYU (not enforced):")
        report_changes(advisory, "warning")
    if enforced:
        print("IWYU changes required for files in FILES_WITH_ENFORCED_IWYU:")
        report_changes(enforced, "error")
        sys.stdout.flush()
        print("^^^ Failure generated from IWYU", file=sys.stderr)
        return 1
    print("IWYU check passed (no changes needed in enforced files).")
    return 0


def parse_jobs(value: str) -> int:
    cleaned = value.strip()
    if cleaned.startswith("-j"):
        cleaned = cleaned[2:]
    jobs = int(cleaned)
    if jobs < 1:
        raise argparse.ArgumentTypeError("jobs must be >= 1")
    return jobs


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--source-root", type=Path, required=True)
    parser.add_argument("--compile-db", type=Path, required=True)
    parser.add_argument("--work-dir", type=Path, required=True)
    parser.add_argument("--jobs", type=parse_jobs, default=1)
    parser.add_argument("--enforced-re", required=True, help="Regex for \"/src/...\" paths where IWYU changes are errors")
    parser.add_argument("--base-ref", default=None, help="Git ref for PR-diff-scoped mode")
    parser.add_argument("--fix", action="store_true", help="Also apply the fixes to the working tree")

    args = parser.parse_args()
    base_ref = args.base_ref.strip() if args.base_ref else None
    return run_iwyu_check(
        source_root=args.source_root.resolve(),
        compile_db_path=args.compile_db.resolve(),
        work_dir=args.work_dir.resolve(),
        jobs=args.jobs,
        enforced_re=args.enforced_re,
        base_ref=base_ref or None,
        apply_fixes=args.fix,
    )


if __name__ == "__main__":
    raise SystemExit(main())
