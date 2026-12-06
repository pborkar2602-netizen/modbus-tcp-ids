"""
scripts/run_all_benchmarks.py

Unified, One-Command Reproducibility Harness for Modbus TCP IDS.
Sequentially executes the full suite of unit tests, empirical benchmarks,
white-box physical analyses, systems performance scorecards, and AST integrity linters.

Steps Executed:
1. pytest tests/ (Comprehensive unit, parser, and evasion test suite)
2. backend/eval/held_out_benchmark.py (Held-out attack evaluation across 242 PCAPs)
3. backend/eval/adaptive_mimicry_benchmark.py (Real physical invariant mining & adaptive mimicry)
4. backend/eval/white_box_impact_analysis.py (White-box stealth surface reduction analysis)
5. backend/eval/systems_performance_benchmark.py (Sub-millisecond line-rate latency scorecard)
6. backend/eval/ml_models_benchmark.py (Head-to-head machine learning benchmark)
7. backend/eval/generate_master_evaluation.py (Master cross-dataset evaluation synthesis)
8. scripts/lint_reports.py (AST-aware integrity linter)
"""

from __future__ import annotations

import os
import subprocess
import sys
import time
from pathlib import Path
from typing import List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent


def run_stage(name: str, cmd: List[str]) -> Tuple[bool, float, str]:
    print("\n" + "=" * 80)
    print(f"RUNNING STAGE: {name}")
    print(f"COMMAND: {' '.join(cmd)}")
    print("=" * 80)

    t0 = time.time()
    env = os.environ.copy()
    env["PYTHONPATH"] = str(REPO_ROOT)

    proc = subprocess.Popen(
        cmd,
        cwd=str(REPO_ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        bufsize=1,
    )

    output_lines: List[str] = []
    if proc.stdout:
        for line in iter(proc.stdout.readline, ""):
            sys.stdout.write(line)
            sys.stdout.flush()
            output_lines.append(line)
        proc.stdout.close()

    proc.wait()
    duration = time.time() - t0
    success = proc.returncode == 0
    status_str = "SUCCESS" if success else f"FAILED (exit code {proc.returncode})"
    print(f"\n>>> STAGE {name}: {status_str} in {duration:.2f}s")
    return success, duration, "\n".join(output_lines)


def main() -> int:
    overall_t0 = time.time()
    print("=" * 80)
    print("MODBUS TCP IDS: ONE-COMMAND REPRODUCIBILITY BENCHMARK HARNESS")
    print(f"Repository Root: {REPO_ROOT}")
    print(f"Python Binary:   {sys.executable}")
    print("=" * 80)

    stages = [
        ("1. Unit & Evasion Test Suite", [sys.executable, "-m", "pytest", "tests/"]),
        ("2. Held-Out Attack Benchmark", [sys.executable, "backend/eval/held_out_benchmark.py"]),
        ("3. Adaptive Mimicry & Invariant Discovery", [sys.executable, "backend/eval/adaptive_mimicry_benchmark.py"]),
        ("4. Stateful CUSUM Low-and-Slow Stealth", [sys.executable, "backend/eval/cusum_stealth_benchmark.py"]),
        ("5. White-Box Physical Impact Analysis", [sys.executable, "backend/eval/white_box_impact_analysis.py"]),
        ("6. Systems Line-Rate Performance", [sys.executable, "backend/eval/systems_performance_benchmark.py"]),
        ("7. ML Models Comparative Benchmark", [sys.executable, "backend/eval/ml_models_benchmark.py"]),
        ("7b. Surgical Mitigation & Compromised-HMI", [sys.executable, "backend/eval/mitigation_and_compromised_hmi_benchmark.py"]),
        ("8. Master Consolidated Synthesis", [sys.executable, "backend/eval/generate_master_evaluation.py"]),
        ("9. Publication Figure Rendering", [sys.executable, "scripts/generate_paper_figures.py"]),
        ("10. AST-Aware Integrity Linter", [sys.executable, "scripts/lint_reports.py"]),
    ]

    results: List[Tuple[str, bool, float]] = []
    failed = False

    for name, cmd in stages:
        success, duration, _ = run_stage(name, cmd)
        results.append((name, success, duration))
        if not success:
            failed = True
            print(f"\n[!] Aborting execution due to failure in stage: {name}")
            break

    total_time = time.time() - overall_t0

    print("\n" + "=" * 80)
    print("BENCHMARK REPRODUCIBILITY SUMMARY")
    print("=" * 80)
    print(f"{'Stage Name':<45} | {'Status':<10} | {'Duration':>10}")
    print("-" * 72)
    for name, success, dur in results:
        status_text = "PASS" if success else "FAIL"
        print(f"{name:<45} | {status_text:<10} | {dur:>9.2f}s")
    print("-" * 72)
    print(f"{'Total Elapsed Time':<45} | {'':<10} | {total_time:>9.2f}s")
    print("=" * 80)

    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
