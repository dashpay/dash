#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Unit tests for contrib/fuzz/fuzz_expand.py."""

import json
import pathlib
import signal
import stat
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))
import fuzz_expand  # noqa: E402


class TestFuzzExpand(unittest.TestCase):
    def test_parse_cov_ft(self):
        self.assertEqual(
            fuzz_expand.parse_cov_ft("#142\tINITED cov: 505 ft: 623 corp: 31/2420b"),
            (505, 623),
        )
        self.assertIsNone(fuzz_expand.parse_cov_ft("INFO: Seed: 12345"))

    def test_crash_artifacts_ignores_slow_units(self):
        with tempfile.TemporaryDirectory() as tmp:
            d = pathlib.Path(tmp)
            (d / "slow-unit-deadbeef").write_bytes(b"slow")
            self.assertEqual(fuzz_expand.crash_artifacts(d), [])
            crash = d / "crash-0123"
            crash.write_bytes(b"boom")
            self.assertEqual(fuzz_expand.crash_artifacts(d), [crash])

    def test_is_normal_exit(self):
        self.assertTrue(fuzz_expand.is_normal_exit(0, False))
        self.assertTrue(fuzz_expand.is_normal_exit(72, True))
        self.assertFalse(fuzz_expand.is_normal_exit(72, False))
        self.assertTrue(fuzz_expand.is_normal_exit(-signal.SIGTERM, True))
        self.assertFalse(fuzz_expand.is_normal_exit(77, True))
        self.assertFalse(fuzz_expand.is_normal_exit(1, True))

    def test_select_shard_partition(self):
        targets = [f"t{i:02d}" for i in range(10)]
        shards = [fuzz_expand.select_shard(targets, i, 3) for i in range(3)]
        flat = [t for s in shards for t in s]
        self.assertEqual(sorted(flat), targets)
        with self.assertRaises(ValueError):
            fuzz_expand.select_shard(targets, 3, 3)

    def test_reports_credit_only_merged_targets(self):
        results = [
            fuzz_expand.TargetResult("evo_snapshot_decode", "PLATEAU", 100, 250, 200, 600, 12.0, True),
            fuzz_expand.TargetResult("budget_capped", "BUDGET_CAP", 50, 99, 80, 140, 5.0, False),
            fuzz_expand.TargetResult("broken_target", "CRASH", detail="exit=1"),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            rjson = pathlib.Path(tmp) / "report.json"
            rmd = pathlib.Path(tmp) / "summary.md"
            fuzz_expand.write_reports(rjson, rmd, results, 20.0)
            payload = json.loads(rjson.read_text(encoding="utf-8"))
            self.assertEqual(payload["merged"], 1)
            self.assertEqual(payload["crashes"], 1)
            self.assertEqual(payload["total_delta_cov"], 150)
            self.assertEqual(payload["total_delta_ft"], 400)
            md = rmd.read_text(encoding="utf-8")
            self.assertIn("+150", md)
            self.assertIn("`evo_snapshot_decode`", md)
            self.assertNotIn("`budget_capped`", md)
            self.assertIn("`broken_target`", md)

    def test_replace_directory_contents_restores_on_failure(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            src, dst = root / "src", root / "dst"
            src.mkdir()
            dst.mkdir()
            (dst / "old").write_bytes(b"old")
            (src / "new").write_bytes(b"new")
            self.assertEqual(fuzz_expand.replace_directory_contents(src, dst), 1)
            self.assertEqual([p.name for p in dst.iterdir()], ["new"])

            bad = root / "bad"
            bad.mkdir()
            (bad / "x").write_bytes(b"x")
            with mock.patch.object(fuzz_expand.shutil, "copy2", side_effect=OSError("disk full")):
                with self.assertRaises(OSError):
                    fuzz_expand.replace_directory_contents(bad, dst)
            self.assertEqual([p.name for p in dst.iterdir()], ["new"])

    def test_merge_crash_preserves_existing_corpus(self):
        with tempfile.TemporaryDirectory() as tmp:
            root = pathlib.Path(tmp)
            fake_bin = root / "fake_fuzz"
            fake_bin.write_text(
                "#!/usr/bin/env python3\n"
                "import pathlib, sys\n"
                "prefix = next(a.split('=', 1)[1] for a in sys.argv[1:] if a.startswith('-artifact_prefix='))\n"
                "if '-merge=1' in sys.argv[1:]:\n"
                "    (pathlib.Path(prefix) / 'crash-merge').write_bytes(b'boom')\n"
                "    sys.exit(0)\n"
                "sys.stderr.write('#1\\tINITED cov: 10 ft: 10\\n#2\\tNEW cov: 20 ft: 30\\n')\n",
                encoding="utf-8",
            )
            fake_bin.chmod(fake_bin.stat().st_mode | stat.S_IXUSR)
            corpus = root / "corpus"
            (corpus / "cbtx_payload").mkdir(parents=True)
            (corpus / "cbtx_payload" / "keep").write_bytes(b"keep")
            crashes = root / "crashes"
            crashes.mkdir()
            res = fuzz_expand.expand_target(
                fake_bin, root, "cbtx_payload", corpus, crashes,
                max_time=5, plateau_sec=2, min_warmup_sec=1, min_ft_gain=1,
                timeout_per_unit=5, rss_limit_mb=512, global_deadline=None,
            )
            self.assertEqual(res.status, "CRASH")
            self.assertFalse(res.merged)
            self.assertTrue((corpus / "cbtx_payload" / "keep").exists())
            self.assertTrue((crashes / "cbtx_payload" / "crash-merge").exists())


if __name__ == "__main__":
    unittest.main()
