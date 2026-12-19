#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.

"""Unit tests for ci/dash/lint-iwyu.py (no include-what-you-use binary required)."""

import argparse
import contextlib
import importlib.util
import io
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT_DIR = str(Path(__file__).resolve().parent)
if SCRIPT_DIR not in sys.path:
    sys.path.insert(0, SCRIPT_DIR)


def load_lint_iwyu_module():
    script_path = Path(__file__).with_name("lint-iwyu.py")
    spec = importlib.util.spec_from_file_location("lint_iwyu", script_path)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


LINT_IWYU = load_lint_iwyu_module()


class LintIwyuTest(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name).resolve()
        self._git("init", "-b", "develop")
        self._git("config", "user.email", "test@example.com")
        self._git("config", "user.name", "Test User")

        self._write(
            "test/util/data/non-backported.txt",
            "\n".join([
                "src/dash/*.cpp",
                "src/dash/*.h",
                "src/dash/*.hpp",
                "src/standalone.h",
                "src/transitive.h",
                "src/non_dash_only_header.h",
            ]) + "\n",
        )
        self._write("contrib/devtools/iwyu/bitcoin.core.imp", "[]\n")
        self._write("ci/dash/dash_files.py", "# shared helper\n")
        self._write("src/dash/foo.h", "#pragma once\n")
        self._write("src/dash/foo.cpp", "#include <dash/foo.h>\n#include <standalone.h>\n")
        self._write("src/dash/bar.h", "#pragma once\n#include <transitive.h>\n")
        self._write("src/dash/bar.cpp", "#include <dash/bar.h>\n#include <dash/timer.hpp>\n")
        self._write("src/dash/timer.hpp", "#pragma once\n")
        self._write("src/standalone.h", "#pragma once\n")
        self._write("src/transitive.h", "#pragma once\n")
        self._write("src/non_dash_only_header.h", "#pragma once\n")
        self._write("src/shared.cpp", "#include <non_dash_only_header.h>\n")
        self._write("doc/readme.md", "docs\n")

        self._git("add", ".")
        self._git("commit", "-m", "base")

        self.database = [
            {"directory": str(self.root / "build"), "file": str(self.root / "src/dash/foo.cpp"), "command": "clang++ -c foo.cpp"},
            # Duplicate TU entry to verify deduplication.
            {"directory": str(self.root / "build"), "file": str(self.root / "src/dash/foo.cpp"), "command": "clang++ -c foo.cpp"},
            {"directory": str(self.root / "build"), "file": str(self.root / "src/dash/bar.cpp"), "command": "clang++ -c bar.cpp"},
            {"directory": str(self.root / "build"), "file": str(self.root / "src/shared.cpp"), "command": "clang++ -c shared.cpp"},
        ]
        self.dash_files = LINT_IWYU.get_dash_files(self.root)

    def _git(self, *args: str) -> str:
        return subprocess.run(
            ["git", *args],
            cwd=self.root,
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf8",
        ).stdout

    def _write(self, rel_path: str, content: str) -> Path:
        path = self.root / rel_path
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(content, encoding="utf8")
        return path

    def _entry_rels(self, plan) -> list[str]:
        return [Path(entry["file"]).resolve().relative_to(self.root).as_posix() for entry in plan.entries]

    def test_full_mode_selects_all_dash_cpps_and_header_only_check_also(self):
        plan = LINT_IWYU.select_targets(self.root, self.database, self.dash_files, base_ref=None)
        self.assertEqual(plan.mode, "full")
        self.assertEqual(plan.unresolved_files, [])
        # Includes both Dash .cpp TUs (deduplicated) plus shared.cpp as consumer of non_dash_only_header.h.
        self.assertEqual(self._entry_rels(plan), ["src/dash/bar.cpp", "src/dash/foo.cpp", "src/shared.cpp"])
        self.assertEqual(
            plan.check_also,
            [
                "*/src/dash/timer.hpp",
                "*/src/non_dash_only_header.h",
                "*/src/standalone.h",
                "*/src/transitive.h",
            ],
        )

    def test_pr_mode_skips_when_no_dash_cpp_changed(self):
        self._git("checkout", "-b", "feature-docs")
        self._write("doc/readme.md", "updated docs\n")
        self._write("src/shared.cpp", "#include <non_dash_only_header.h>\n// edit\n")
        self._git("add", ".")
        self._git("commit", "-m", "touch docs and shared")

        plan = LINT_IWYU.select_targets(self.root, self.database, self.dash_files, base_ref="develop")
        self.assertEqual(plan.mode, "pr")
        self.assertEqual(plan.entries, [])
        self.assertEqual(plan.check_also, [])
        self.assertEqual(plan.unresolved_files, [])

        # Enforced files are checked in every PR run, whatever changed.
        plan = LINT_IWYU.select_targets(
            self.root, self.database, self.dash_files, base_ref="develop", enforced_files=["src/dash/bar.cpp"]
        )
        self.assertEqual(plan.mode, "pr")
        self.assertEqual(self._entry_rels(plan), ["src/dash/bar.cpp"])
        self.assertEqual(plan.check_also, [])
        self.assertEqual(plan.unresolved_files, [])

        # An enforced header whose source is not enforced is checked through that source.
        plan = LINT_IWYU.select_targets(
            self.root, self.database, self.dash_files, base_ref="develop", enforced_files=["src/dash/foo.h"]
        )
        self.assertEqual(self._entry_rels(plan), ["src/dash/foo.cpp"])
        self.assertEqual(plan.check_also, [])
        self.assertEqual(plan.unresolved_files, [])

    def test_pr_mode_changed_dash_cpp_only(self):
        self._git("checkout", "-b", "feature-cpp")
        self._write("src/dash/foo.cpp", "#include <dash/foo.h>\n#include <standalone.h>\n// edit\n")
        self._git("add", ".")
        self._git("commit", "-m", "edit foo.cpp")

        plan = LINT_IWYU.select_targets(self.root, self.database, self.dash_files, base_ref="develop")
        self.assertEqual(plan.mode, "pr")
        self.assertEqual(self._entry_rels(plan), ["src/dash/foo.cpp"])
        self.assertEqual(plan.check_also, [])
        self.assertEqual(plan.unresolved_files, [])

        # A file compiled by two targets is analysed once per distinct command.
        database = self.database + [{**self.database[0], "command": "clang++ -DOTHER -c foo.cpp"}]
        plan = LINT_IWYU.select_targets(self.root, database, self.dash_files, base_ref="develop")
        self.assertEqual(self._entry_rels(plan), ["src/dash/foo.cpp", "src/dash/foo.cpp"])

    def test_pr_mode_changed_dash_header_with_matching_cpp(self):
        self._git("checkout", "-b", "feature-header")
        self._write("src/dash/foo.h", "#pragma once\n// edit\n")
        self._git("add", ".")
        self._git("commit", "-m", "edit foo.h")

        plan = LINT_IWYU.select_targets(self.root, self.database, self.dash_files, base_ref="develop")
        self.assertEqual(plan.mode, "pr")
        self.assertEqual(self._entry_rels(plan), ["src/dash/foo.cpp"])
        self.assertEqual(plan.check_also, [])
        self.assertEqual(plan.unresolved_files, [])

    def test_pr_mode_changed_header_only_direct_and_transitive_consumers(self):
        self._git("checkout", "-b", "feature-header-only")
        self._write("src/transitive.h", "#pragma once\n// edit\n")
        self._write("src/non_dash_only_header.h", "#pragma once\n// edit\n")
        self._write("src/dash/timer.hpp", "#pragma once\n// edit\n")
        self._git("add", ".")
        self._git("commit", "-m", "edit header-only headers")

        plan = LINT_IWYU.select_targets(self.root, self.database, self.dash_files, base_ref="develop")
        self.assertEqual(plan.mode, "pr")
        self.assertEqual(self._entry_rels(plan), ["src/dash/bar.cpp", "src/shared.cpp"])
        self.assertEqual(
            plan.check_also,
            [
                "*/src/dash/timer.hpp",
                "*/src/non_dash_only_header.h",
                "*/src/transitive.h",
            ],
        )
        self.assertEqual(plan.unresolved_files, [])

    def test_pr_mode_infra_change_and_deletion_trigger_full_run(self):
        self._git("checkout", "-b", "feature-imp-delete")
        self._git("rm", "contrib/devtools/iwyu/bitcoin.core.imp")
        self._git("commit", "-m", "delete mapping")

        plan = LINT_IWYU.select_targets(self.root, self.database, self.dash_files, base_ref="develop")
        self.assertEqual(plan.mode, "full")
        self.assertEqual(self._entry_rels(plan), ["src/dash/bar.cpp", "src/dash/foo.cpp", "src/shared.cpp"])

        self._git("checkout", "develop")
        self._git("checkout", "-b", "feature-helper")
        self._write("ci/dash/dash_files.py", "# edited helper\n")
        self._git("add", "ci/dash/dash_files.py")
        self._git("commit", "-m", "edit shared helper")

        plan = LINT_IWYU.select_targets(self.root, self.database, self.dash_files, base_ref="develop")
        self.assertEqual(plan.mode, "full")

    def _run_check(self, enforced_re: str, fake_run=None, base_ref=None, apply_fixes=False):
        db_path = self._write("build/compile_commands.json", json.dumps(self.database))
        stdout = io.StringIO()
        stderr = io.StringIO()
        with contextlib.ExitStack() as stack:
            stack.enter_context(mock.patch.object(sys, "stdout", stdout))
            stack.enter_context(mock.patch.object(sys, "stderr", stderr))
            if fake_run is not None:
                stack.enter_context(mock.patch.object(LINT_IWYU.subprocess, "run", side_effect=fake_run))
            rc = LINT_IWYU.run_iwyu_check(
                source_root=self.root,
                compile_db_path=db_path,
                work_dir=self.root / "work",
                jobs=1,
                enforced_re=enforced_re,
                base_ref=base_ref,
                apply_fixes=apply_fixes,
            )
        return rc, stdout.getvalue(), stderr.getvalue()

    def _fake_iwyu_run(self, fixer_stdout: str, fixer_calls=None):
        real_run = subprocess.run

        def fake_run(cmd, *args, **kwargs):
            if cmd[0] == "iwyu_tool.py":
                return subprocess.CompletedProcess(
                    cmd,
                    0,
                    stdout=f"({self.root}/src/dash/foo.cpp has correct #includes/fwd-decls)\n",
                )
            if cmd[0] == "fix_includes.py":
                if fixer_calls is not None:
                    fixer_calls.append(cmd)
                return subprocess.CompletedProcess(cmd, 0, stdout=fixer_stdout, stderr="")
            return real_run(cmd, *args, **kwargs)

        return fake_run

    def test_get_enforced_files(self):
        self.assertEqual(
            LINT_IWYU.get_enforced_files(self.root, r"/src/dash/[^/]+\.(cpp|h)$"),
            ["src/dash/bar.cpp", "src/dash/bar.h", "src/dash/foo.cpp", "src/dash/foo.h"],
        )
        self.assertEqual(LINT_IWYU.get_enforced_files(self.root, r"/src/shared\.cpp$"), ["src/shared.cpp"])

    def test_unresolved_targets_are_reported_but_not_fatal(self):
        self._git("checkout", "-b", "feature-unresolved")
        self._write("src/dash/unbuilt.cpp", "int main() { return 0; }\n")
        self._write("src/dash/orphan.h", "#pragma once\n")
        self._git("add", ".")
        self._git("commit", "-m", "add unbuilt cpp and orphan header")

        dash_files = LINT_IWYU.get_dash_files(self.root)
        plan = LINT_IWYU.select_targets(self.root, self.database, dash_files, base_ref="develop")
        self.assertEqual(plan.unresolved_files, ["src/dash/orphan.h", "src/dash/unbuilt.cpp"])

        rc, stdout, _ = self._run_check(r"/src/dash/", self._fake_iwyu_run(""), base_ref="develop")
        self.assertEqual(rc, 0)
        self.assertIn("Warning: not checked", stdout)
        self.assertIn("src/dash/unbuilt.cpp", stdout)
        self.assertIn("src/dash/orphan.h", stdout)

    def test_parse_fixer_changes_ignores_moved_lines(self):
        fixer_stdout = "\n".join([
            f">>> Fixing #includes in '{self.root}/src/dash/foo.cpp'",
            "@@ -1,8 +1,7 @@",
            "-#include <dash/foo.h>",
            "-",
            " #include <standalone.h>",
            "+#include <algorithm>",
            "+#include <dash/foo.h>",
            "-#include <streams.h>",
            "-",
            "-#include <algorithm>",
            "",
            "+class uint256;",
            f">>> Fixing #includes in '{self.root}/src/dash/bar.cpp'",
            "@@ -1,3 +1,3 @@",
            "-#include <dash/timer.hpp>",
            "+",
            "+#include <dash/timer.hpp>",
            "No changes in file src/dash/bar.cpp",
            "IWYU edited 2 files on your behalf.",
        ]) + "\n"
        self.assertEqual(
            LINT_IWYU.parse_fixer_changes(fixer_stdout, self.root),
            {"src/dash/foo.cpp": ["+ class uint256;", "- #include <streams.h>"]},
        )

    def test_only_enforced_changes_fail_check(self):
        fixer_stdout = "\n".join([
            f">>> Fixing #includes in '{self.root}/src/dash/foo.cpp'",
            "+#include <vector>",
            f">>> Fixing #includes in '{self.root}/src/dash/bar.cpp'",
            "-#include <dash/timer.hpp>",
        ]) + "\n"

        fixer_calls: list[list[str]] = []
        with mock.patch.dict(LINT_IWYU.os.environ, {"GITHUB_ACTIONS": "true"}):
            rc, stdout, stderr = self._run_check(r"/src/dash/foo\.cpp$", self._fake_iwyu_run(fixer_stdout, fixer_calls))
        self.assertEqual(rc, 1)
        self.assertIn("Failure generated from IWYU", stderr)
        self.assertIn("::error file=src/dash/foo.cpp,title=IWYU::+ #include <vector>", stdout)
        self.assertIn("::warning file=src/dash/bar.cpp,title=IWYU::- #include <dash/timer.hpp>", stdout)
        self.assertEqual([call[-1] for call in fixer_calls], ["--dry_run"])

        fixer_calls.clear()
        with mock.patch.dict(LINT_IWYU.os.environ, {"GITHUB_ACTIONS": "false"}):
            rc, stdout, _ = self._run_check(r"/src/shared\.cpp$", self._fake_iwyu_run(fixer_stdout, fixer_calls), apply_fixes=True)
        self.assertEqual(rc, 0)
        self.assertIn("not enforced", stdout)
        self.assertNotIn("::warning", stdout)
        self.assertEqual(len(fixer_calls), 2)
        self.assertNotIn("--dry_run", fixer_calls[1])

    def test_normalize_and_filter_iwyu_output(self):
        allowed = {"src/dash/foo.h", "src/dash/bar.h", "src/standalone.h"}
        raw = "\n".join([
            f"({self.root}/src/shared.cpp has correct #includes/fwd-decls)",
            f"({self.root}/src/standalone.h has correct #includes/fwd-decls)",
            "",
            # Disagreement across TUs for shared header: one TU says remove, another says correct.
            f"{self.root}/src/standalone.h should add these lines:",
            "",
            f"{self.root}/src/standalone.h should remove these lines:",
            "- #include <vector>  // lines 2-2",
            "",
            f"The full include-list for {self.root}/src/standalone.h:",
            "---",
            "",
            f"{self.root}/src/shared.cpp should add these lines:",
            '#include "uint256.h"  // for uint256',
            "",
            f"{self.root}/src/shared.cpp should remove these lines:",
            "- #include <vector>  // lines 1-1",
            "",
            f"The full include-list for {self.root}/src/shared.cpp:",
            '#include "uint256.h"',
            "---",
            "",
            # Spurious quoted duplicate for an existing angle-bracket pragma-export include:
            f"{self.root}/src/dash/bar.h should add these lines:",
            '#include "kernel/cs_main.h"',
            "",
            f"{self.root}/src/dash/bar.h should remove these lines:",
            "",
            f"The full include-list for {self.root}/src/dash/bar.h:",
            "#include <kernel/cs_main.h>  // for cs_main",
            '#include "kernel/cs_main.h"',
            "---",
            "",
            # Genuine Dash suggestion with quoted include rewritten to angle brackets:
            f"{self.root}/src/dash/foo.h should add these lines:",
            '#include "uint256.h"  // for uint256',
            '#include "kernel/cs_main.h"',
            "",
            f"{self.root}/src/dash/foo.h should remove these lines:",
            '- #include "unused.h"  // lines 3-3',
            "",
            f"The full include-list for {self.root}/src/dash/foo.h:",
            "#include <kernel/cs_main.h>  // for cs_main",
            '#include "kernel/cs_main.h"',
            '#include "uint256.h"  // for uint256',
            "---",
        ]) + "\n"

        filtered = LINT_IWYU.normalize_and_filter_iwyu_output(raw, self.root, allowed)
        self.assertNotIn("shared.cpp", filtered)
        # Preserve correct record for shared header alongside its removal record.
        self.assertIn(f"({self.root}/src/standalone.h has correct #includes/fwd-decls)", filtered)
        self.assertIn("- #include <vector>  // lines 2-2", filtered)
        # Spurious-only block becomes an equivalent correct record so Merge still sees it.
        self.assertIn(f"({self.root}/src/dash/bar.h has correct #includes/fwd-decls)", filtered)
        self.assertNotIn(f"{self.root}/src/dash/bar.h should add", filtered)
        self.assertIn("#include <uint256.h>  // for uint256", filtered)
        self.assertIn("- #include <unused.h>  // lines 3-3", filtered)
        # Quoted duplicate kernel/cs_main.h must be dropped from adds and deduped in full list.
        self.assertEqual(filtered.count("kernel/cs_main.h"), 1)

    def test_fails_when_fixer_fails(self):
        real_run = subprocess.run

        for fixer_rc, fixer_out, fixer_err in [
            (1, "", "fix_includes.py crashed\n"),
            (0, "ERROR: malformed section - skipping file src/dash/foo.cpp\nIWYU edited 0 files on your behalf.\n", ""),
            (0, "Error writing 'src/dash/foo.cpp': [Errno 13] Permission denied\nIWYU edited 0 files on your behalf.\n", ""),
            (0, "Skipping 'src/dash/foo.cpp': [Errno 13] Permission denied\nIWYU edited 0 files on your behalf.\n", ""),
        ]:
            def fake_run(cmd, *args, **kwargs):
                if cmd[0] == "iwyu_tool.py":
                    return subprocess.CompletedProcess(
                        cmd,
                        0,
                        stdout=f"({self.root}/src/dash/foo.cpp has correct #includes/fwd-decls)\n",
                    )
                if cmd[0] == "fix_includes.py":
                    return subprocess.CompletedProcess(cmd, fixer_rc, stdout=fixer_out, stderr=fixer_err)
                return real_run(cmd, *args, **kwargs)

            rc, _, stderr = self._run_check(r"/src/dash/", fake_run)
            self.assertEqual(rc, 1)
            self.assertIn("Failure generated from fix_includes.py", stderr)

    def test_generate_filtered_qt_mapping(self):
        src_imp = self._write(
            "qt5_11.imp",
            "\n".join([
                "[",
                '  { "include": [ "@[\\"<](QtCore/)?qglobal\\\\.h[\\">]", "private", "<QtCore>", "public"] },',
                '  { "include": [ "@[\\"<](QtCore/)?qglobal\\\\.h[\\">]", "private", "<QNonConstOverload>", "public"] },',
                '  { "include": [ "@[\\"<](QtCore/)?qstring\\\\.h[\\">]", "private", "<QString>", "public"] },',
                '  { "symbol": [ "QStringBuilder", "private", "<QStringBuilder>", "public"] },',
                '  { "symbol": [ "QWidget", "private", "<QWidget>", "public"] },',
                "]",
            ]) + "\n",
        )
        out_imp = self.root / "out/qt5_filtered.imp"
        result = LINT_IWYU.generate_filtered_qt_mapping(out_imp, candidates=(src_imp,))
        self.assertEqual(result, out_imp)
        text = out_imp.read_text(encoding="utf8")
        self.assertNotIn("<QtCore>", text)
        self.assertNotIn("<QNonConstOverload>", text)
        self.assertNotIn("<QStringBuilder>", text)
        self.assertIn("<QString>", text)
        self.assertIn("<QWidget>", text)

    def test_parse_jobs(self):
        self.assertEqual(LINT_IWYU.parse_jobs("8"), 8)
        self.assertEqual(LINT_IWYU.parse_jobs("-j16"), 16)
        with self.assertRaises(argparse.ArgumentTypeError):
            LINT_IWYU.parse_jobs("0")
        with self.assertRaises(argparse.ArgumentTypeError):
            LINT_IWYU.parse_jobs("-j0")


if __name__ == "__main__":
    unittest.main()
