#!/usr/bin/env python3
# Copyright (c) 2026 The Dash Core developers
# Distributed under the MIT software license, see the accompanying
# file COPYING or http://www.opensource.org/licenses/mit-license.php.
"""Plateau-aware libFuzzer corpus expander with crash-safe -merge=1 minimization.

Runs a shard of fuzz targets against an existing corpus, stopping each target
early once edge/feature coverage plateaus so CI does not burn compute on flat
runs. Crashing inputs are preserved in --crash-dir and never merged.
"""

import argparse
import concurrent.futures
import dataclasses
import json
import os
import pathlib
import re
import selectors
import shutil
import signal
import subprocess
import sys
import tempfile
import time
from collections.abc import Sequence
from typing import Optional


COV_FT_RE = re.compile(r"\bcov:\s*(\d+)\s+ft:\s*(\d+)\b")
CRASH_PREFIXES = ("crash-", "leak-", "oom-", "timeout-")


@dataclasses.dataclass
class TargetResult:
    target: str
    status: str  # PLATEAU, TIME_CAP, BUDGET_CAP, CRASH
    base_cov: int = 0
    final_cov: int = 0
    base_ft: int = 0
    final_ft: int = 0
    elapsed_sec: float = 0.0
    merged: bool = False
    detail: str = ""

    @property
    def delta_cov(self) -> int:
        return max(0, self.final_cov - self.base_cov)

    @property
    def delta_ft(self) -> int:
        return max(0, self.final_ft - self.base_ft)


def parse_cov_ft(line: str) -> Optional[tuple[int, int]]:
    m = COV_FT_RE.search(line)
    return (int(m.group(1)), int(m.group(2))) if m else None


def crash_artifacts(directory: pathlib.Path) -> list[pathlib.Path]:
    if not directory.is_dir():
        return []
    return sorted(
        p for p in directory.iterdir()
        if p.is_file() and p.name.startswith(CRASH_PREFIXES)
    )


def is_normal_exit(rc: int, stopped_early: bool) -> bool:
    if rc == 0:
        return True
    # libFuzzer exits 72 (or -SIGTERM) when stopped via SIGTERM InterruptCallback.
    return stopped_early and rc in (72, -signal.SIGTERM)


def select_shard(targets: Sequence[str], shard_index: int, shard_count: int) -> list[str]:
    if shard_count < 1 or not (0 <= shard_index < shard_count):
        raise ValueError(f"invalid shard {shard_index}/{shard_count}")
    return [t for i, t in enumerate(sorted(targets)) if i % shard_count == shard_index]


def build_env(target: str, src_dir: pathlib.Path) -> dict[str, str]:
    env = os.environ.copy()
    env["FUZZ"] = target
    symbolizer = env.get("LLVM_SYMBOLIZER_PATH") or shutil.which("llvm-symbolizer") or "/usr/bin/llvm-symbolizer"
    env.setdefault("ASAN_SYMBOLIZER_PATH", symbolizer)
    env.setdefault("UBSAN_SYMBOLIZER_PATH", symbolizer)
    env.setdefault("ASAN_OPTIONS", "detect_stack_use_after_return=1:check_initialization_order=1:strict_init_order=1")
    suppressions = src_dir / "test" / "sanitizer_suppressions" / "ubsan"
    ubsan = "print_stacktrace=1:halt_on_error=1:report_error_type=1"
    if suppressions.is_file():
        ubsan = f"suppressions={suppressions}:{ubsan}"
    env.setdefault("UBSAN_OPTIONS", ubsan)
    return env


def list_targets(fuzz_bin: pathlib.Path, src_dir: pathlib.Path) -> list[str]:
    env = build_env("", src_dir)
    env["PRINT_ALL_FUZZ_TARGETS_AND_ABORT"] = "1"
    proc = subprocess.run([str(fuzz_bin)], env=env, capture_output=True, text=True, check=True)
    return sorted(line.strip() for line in proc.stdout.splitlines() if line.strip())


def terminate_process_group(proc: subprocess.Popen, grace_sec: float = 5.0) -> None:
    if proc.poll() is not None:
        return
    try:
        os.killpg(proc.pid, signal.SIGTERM)
    except OSError:
        proc.terminate()
    try:
        proc.wait(timeout=grace_sec)
    except subprocess.TimeoutExpired:
        try:
            os.killpg(proc.pid, signal.SIGKILL)
        except OSError:
            proc.kill()
        proc.wait()


def replace_directory_contents(src_dir: pathlib.Path, dst_dir: pathlib.Path) -> int:
    dst_dir.parent.mkdir(parents=True, exist_ok=True)
    stage_dir = pathlib.Path(tempfile.mkdtemp(prefix=f".{dst_dir.name}.stage.", dir=str(dst_dir.parent)))
    backup_dir: Optional[pathlib.Path] = None
    try:
        copied = 0
        for p in sorted(src_dir.iterdir()):
            if p.is_file() and not p.name.startswith(CRASH_PREFIXES):
                shutil.copy2(p, stage_dir / p.name)
                copied += 1
        if dst_dir.exists():
            backup_dir = dst_dir.parent / f".{dst_dir.name}.old.{os.getpid()}.{time.time_ns()}"
            dst_dir.rename(backup_dir)
        stage_dir.rename(dst_dir)
        if backup_dir is not None:
            shutil.rmtree(backup_dir, ignore_errors=True)
        return copied
    except Exception:
        if backup_dir is not None and backup_dir.exists() and not dst_dir.exists():
            backup_dir.rename(dst_dir)
        raise
    finally:
        if stage_dir.exists():
            shutil.rmtree(stage_dir, ignore_errors=True)


def expand_target(
    fuzz_bin: pathlib.Path,
    src_dir: pathlib.Path,
    target: str,
    corpus_dir: pathlib.Path,
    crash_dir: pathlib.Path,
    max_time: int,
    plateau_sec: int,
    min_warmup_sec: int,
    min_ft_gain: int,
    timeout_per_unit: int,
    rss_limit_mb: int,
    global_deadline: Optional[float],
) -> TargetResult:
    t0 = time.monotonic()
    env = build_env(target, src_dir)
    target_corpus = corpus_dir / target
    target_crash = crash_dir / target

    with tempfile.TemporaryDirectory(prefix=f"fuzz_exp_{target}_") as tmp:
        tmp_path = pathlib.Path(tmp)
        work_dir = tmp_path / "work"
        merge_dir = tmp_path / "merged"
        run_crash_dir = tmp_path / "crashes"
        work_dir.mkdir()
        merge_dir.mkdir()
        run_crash_dir.mkdir()

        if target_corpus.is_dir():
            for p in target_corpus.iterdir():
                if p.is_file() and not p.name.startswith(CRASH_PREFIXES):
                    shutil.copy2(p, work_dir / p.name)

        run_time = max_time
        if global_deadline is not None:
            remaining = int(global_deadline - time.monotonic())
            if remaining < 10:
                return TargetResult(target, "BUDGET_CAP", detail="global budget exhausted")
            run_time = min(run_time, remaining)

        cmd = [
            str(fuzz_bin),
            f"-max_total_time={run_time}",
            f"-timeout={timeout_per_unit}",
            f"-rss_limit_mb={rss_limit_mb}",
            f"-artifact_prefix={run_crash_dir}/",
            "-print_final_stats=1",
            str(work_dir),
        ]

        base_cov = base_ft = best_cov = best_ft = 0
        last_gain_t = time.monotonic()
        last_ft_mark = 0
        stopped_early = False
        stop_reason = "TIME_CAP"
        tail: list[str] = []

        proc = subprocess.Popen(
            cmd,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            start_new_session=True,
        )
        assert proc.stderr is not None
        sel = selectors.DefaultSelector()
        sel.register(proc.stderr, selectors.EVENT_READ)
        try:
            while True:
                now = time.monotonic()
                if global_deadline is not None and now >= global_deadline:
                    stopped_early, stop_reason = True, "BUDGET_CAP"
                    terminate_process_group(proc)
                    break
                if (now - t0) >= min_warmup_sec and (now - last_gain_t) >= plateau_sec:
                    stopped_early, stop_reason = True, "PLATEAU"
                    terminate_process_group(proc)
                    break
                if sel.select(timeout=0.5):
                    line = proc.stderr.readline()
                    if not line:
                        if proc.poll() is not None:
                            break
                        continue
                    tail.append(line.rstrip())
                    if len(tail) > 40:
                        tail.pop(0)
                    parsed = parse_cov_ft(line)
                    if parsed:
                        cov, ft = parsed
                        if base_cov == 0:
                            base_cov, base_ft = cov, ft
                            best_cov, best_ft = cov, ft
                            last_ft_mark = ft
                            last_gain_t = now
                        else:
                            if cov > best_cov:
                                best_cov = cov
                                last_gain_t = now
                            if ft > best_ft:
                                best_ft = ft
                                if best_ft - last_ft_mark >= min_ft_gain:
                                    last_ft_mark = best_ft
                                    last_gain_t = now
                elif proc.poll() is not None:
                    break
        finally:
            sel.close()
            if proc.poll() is None:
                terminate_process_group(proc)
            proc.stderr.close()

        rc = proc.returncode if proc.returncode is not None else -1
        crashes = crash_artifacts(run_crash_dir)
        if crashes or not is_normal_exit(rc, stopped_early):
            target_crash.mkdir(parents=True, exist_ok=True)
            for c in crashes:
                shutil.copy2(c, target_crash / c.name)
            (target_crash / "stderr.log").write_text("\n".join(tail) + "\n", encoding="utf-8")
            return TargetResult(
                target, "CRASH", base_cov, best_cov, base_ft, best_ft,
                time.monotonic() - t0, False, f"exit={rc}, artifacts={len(crashes)}",
            )

        res = TargetResult(
            target, stop_reason, base_cov, best_cov, base_ft, best_ft,
            time.monotonic() - t0, False,
        )
        if res.delta_cov == 0 and res.delta_ft == 0:
            return res

        # Minimize into a clean directory before touching the target corpus.
        merge_cmd = [
            str(fuzz_bin),
            "-merge=1",
            f"-timeout={timeout_per_unit}",
            f"-rss_limit_mb={rss_limit_mb}",
            f"-artifact_prefix={run_crash_dir}/",
            str(merge_dir),
            str(work_dir),
        ]
        mproc = subprocess.Popen(
            merge_cmd,
            env=env,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            text=True,
            errors="replace",
            start_new_session=True,
        )
        try:
            _, merr = mproc.communicate(timeout=300)
        except subprocess.TimeoutExpired:
            terminate_process_group(mproc)
            _, merr = mproc.communicate()
            target_crash.mkdir(parents=True, exist_ok=True)
            (target_crash / "merge_timeout.log").write_text(merr or "", encoding="utf-8")
            res.status, res.detail = "CRASH", "merge timed out"
            return res

        merge_crashes = crash_artifacts(run_crash_dir)
        if mproc.returncode != 0 or merge_crashes:
            target_crash.mkdir(parents=True, exist_ok=True)
            for c in merge_crashes:
                shutil.copy2(c, target_crash / c.name)
            (target_crash / "merge_error.log").write_text(merr or "", encoding="utf-8")
            res.status = "CRASH"
            res.detail = f"merge exit={mproc.returncode}, artifacts={len(merge_crashes)}"
            return res

        replace_directory_contents(merge_dir, target_corpus)
        res.merged = True
        return res


def format_markdown(results: Sequence[TargetResult], elapsed: float) -> str:
    crashes = [r for r in results if r.status == "CRASH"]
    merged = [r for r in results if r.merged]
    gained = sorted(
        [r for r in merged if r.delta_cov > 0 or r.delta_ft > 0],
        key=lambda r: (r.delta_cov, r.delta_ft),
        reverse=True,
    )
    lines = [
        "### Fuzz Corpus Expansion Summary",
        "",
        f"- **Targets**: {len(results)} | **Merged**: {len(merged)} | **Crashes**: {len(crashes)}",
        f"- **New edges (`cov`)**: +{sum(r.delta_cov for r in merged)} | **New features (`ft`)**: +{sum(r.delta_ft for r in merged)}",
        f"- **Wall time**: {elapsed:.1f}s",
    ]
    if crashes:
        lines += ["", "#### Crashes"] + [f"- `{r.target}`: {r.detail}" for r in crashes]
    if gained:
        lines += ["", "| Target | Status | `cov` | `ft` | Time |", "| --- | --- | --- | --- | --- |"]
        for r in gained[:25]:
            lines.append(
                f"| `{r.target}` | {r.status} | {r.base_cov} -> {r.final_cov} (+{r.delta_cov}) "
                f"| {r.base_ft} -> {r.final_ft} (+{r.delta_ft}) | {r.elapsed_sec:.1f}s |"
            )
    return "\n".join(lines) + "\n"


def write_reports(
    report_json: Optional[pathlib.Path],
    summary_md: Optional[pathlib.Path],
    results: Sequence[TargetResult],
    elapsed: float,
) -> None:
    crashes = [r for r in results if r.status == "CRASH"]
    merged = [r for r in results if r.merged]
    if report_json:
        payload = {
            "elapsed_sec": round(elapsed, 2),
            "targets": len(results),
            "crashes": len(crashes),
            "merged": len(merged),
            "total_delta_cov": sum(r.delta_cov for r in merged),
            "total_delta_ft": sum(r.delta_ft for r in merged),
            "results": [
                {**dataclasses.asdict(r), "delta_cov": r.delta_cov, "delta_ft": r.delta_ft}
                for r in sorted(results, key=lambda x: x.target)
            ],
        }
        report_json.parent.mkdir(parents=True, exist_ok=True)
        report_json.write_text(json.dumps(payload, indent=2) + "\n", encoding="utf-8")
    if summary_md:
        summary_md.parent.mkdir(parents=True, exist_ok=True)
        summary_md.write_text(format_markdown(results, elapsed), encoding="utf-8")


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Plateau-aware libFuzzer corpus expander")
    parser.add_argument("--fuzz-bin", type=pathlib.Path, required=True)
    parser.add_argument("--src-dir", type=pathlib.Path, default=pathlib.Path("."))
    parser.add_argument("--corpus-dir", type=pathlib.Path, required=True)
    parser.add_argument("--crash-dir", type=pathlib.Path, required=True)
    parser.add_argument("--filter-regex", default="")
    parser.add_argument("--shard-index", type=int, default=0)
    parser.add_argument("--shard-count", type=int, default=1)
    parser.add_argument("--jobs", type=int, default=max(1, (os.cpu_count() or 2) // 2))
    parser.add_argument("--max-time", type=int, default=180)
    parser.add_argument("--plateau-sec", type=int, default=30)
    parser.add_argument("--min-warmup-sec", type=int, default=15)
    parser.add_argument("--min-ft-gain", type=int, default=10)
    parser.add_argument("--total-budget-sec", type=int, default=2400)
    parser.add_argument("--timeout-per-unit", type=int, default=25)
    parser.add_argument("--rss-limit-mb", type=int, default=4096)
    parser.add_argument("--report-json", type=pathlib.Path)
    parser.add_argument("--summary-md", type=pathlib.Path)
    args = parser.parse_args(argv)

    t_start = time.monotonic()
    targets = list_targets(args.fuzz_bin, args.src_dir)
    if args.filter_regex:
        pat = re.compile(args.filter_regex)
        targets = [t for t in targets if pat.search(t)]
    if not targets:
        print("ERROR: no fuzz targets matched filter.", file=sys.stderr)
        write_reports(args.report_json, args.summary_md, [], 0.0)
        return 2
    targets = select_shard(targets, args.shard_index, args.shard_count)
    if not targets:
        write_reports(args.report_json, args.summary_md, [], 0.0)
        return 0

    deadline = (t_start + args.total_budget_sec) if args.total_budget_sec > 0 else None
    results: list[TargetResult] = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=max(1, args.jobs)) as pool:
        futs = [
            pool.submit(
                expand_target,
                args.fuzz_bin,
                args.src_dir,
                t,
                args.corpus_dir,
                args.crash_dir,
                args.max_time,
                args.plateau_sec,
                args.min_warmup_sec,
                args.min_ft_gain,
                args.timeout_per_unit,
                args.rss_limit_mb,
                deadline,
            )
            for t in targets
        ]
        for fut in concurrent.futures.as_completed(futs):
            r = fut.result()
            results.append(r)
            print(
                f"[{r.status:10s}] {r.target:36s} cov:{r.base_cov}->{r.final_cov}(+{r.delta_cov}) "
                f"ft:{r.base_ft}->{r.final_ft}(+{r.delta_ft}) {r.elapsed_sec:5.1f}s"
                + (" [merged]" if r.merged else ""),
                flush=True,
            )

    write_reports(args.report_json, args.summary_md, results, time.monotonic() - t_start)
    return 1 if any(r.status == "CRASH" for r in results) else 0


if __name__ == "__main__":
    sys.exit(main())
