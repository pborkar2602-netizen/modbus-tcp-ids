"""
scripts/create_baseline_tag.py

Verifies ALL consolidated gates (G1-G6) in results/canonical.json PASS and working tree
is clean, then creates (or verifies) annotated git tag `baseline-v1` whose annotation
is generated dynamically by code from results/section_b_clean_hours.json and
results/section_e_fsm_clean.json (including independent-hour FA/h per alert type).
"""

import json
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from scripts.common_audit import RESULTS_DIR


def _git(args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    return subprocess.run(
        ["git", *args],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
        check=check,
    )


def main() -> int:
    # 1. Verify clean working tree
    st = _git(["status", "--porcelain"]).stdout.strip()
    if st:
        print(f"FAIL: Working tree not clean before tagging:\n{st}")
        return 1

    # 2. Verify build_gate_summary.py passes (all G1-G6)
    gate_res = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts/build_gate_summary.py")],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    if gate_res.returncode != 0:
        print("FAIL: One or more gates G1-G6 did not pass; NOT creating baseline-v1 tag.")
        print(gate_res.stdout)
        return 1

    can_path = RESULTS_DIR / "canonical.json"
    sec_b_path = RESULTS_DIR / "section_b_clean_hours.json"
    sec_e_path = RESULTS_DIR / "section_e_fsm_clean.json"
    for p in (can_path, sec_b_path, sec_e_path):
        if not p.exists():
            print(f"FAIL: Missing required artifact for tag annotation: {p}")
            return 1

    can = json.loads(can_path.read_text(encoding="utf-8"))
    sec_b = json.loads(sec_b_path.read_text(encoding="utf-8"))
    sec_e = json.loads(sec_e_path.read_text(encoding="utf-8"))

    indep_h = float(sec_b["independent_hours_summary"]["total_test_independent_h"])
    oos_indep_h = float(sec_b["independent_hours_summary"].get("total_test_strictly_oos_independent_h", indep_h))
    etot = sec_e["totals"]
    rem_dedup = etot["remaining_dedup_by_type"]
    fah_indep = etot["fa_per_hour_independent_dedup"]

    head_sha = _git(["rev-parse", "HEAD"]).stdout.strip()
    lines = [
        f"baseline-v1 (commit {head_sha})",
        "Consolidated Gates G1-G6: ALL PASS",
        f"G1 Unit Tests: {can['section_a_pytest']['passed']} passed, {can['section_a_pytest']['failed']} failed",
        f"G2 Anchors & Read-Only Git/Bundle: {can['anchors']['passed']}/{can['anchors']['total']} anchors, TShark identities verified",
        f"G3 Byte-Level Parity: {can['section_h_byte_recovery']['total_exact_matches']}/{can['section_h_byte_recovery']['total_sampled']} exact 24-hex ==",
        f"G4 Anomaly & Log Reconciliation: {can['section_g_anomalies']['total_flagged']} flagged frames, non-exclusive A/B Venn + FDI verified",
        f"G5 Gain Attribution: {can['section_f_g5']['files_passed_asserts']}/{can['section_f_g5']['files_total']} per-file asserts passed, |other|={abs(can['section_f_g5']['other'])} (<=0.1%)",
        f"G6 Revised FSM Clean Validation: accounting={can['section_e_fsm']['accounting_ok']}, clean_replay={can['section_e_fsm']['clean_replay_alerts']}",
        f"Independent clean test hours (union): {indep_h:.4f}h | strictly non-overlapping OOS: {oos_indep_h:.4f}h (earlier naive sum={sec_b['independent_hours_summary']['total_test_naive_sum_h']:.4f}h)",
        f"Deduplicated remaining clean alerts across {indep_h:.4f} independent clean hours: {etot['remaining_dedup_count']} ({etot['total_fa_per_hour_independent_dedup']:.4f} FA/h total)",
        "Deduplicated independent-hour FA/h per alert type:",
    ]
    for atype in sec_e["files"][0]["stages"].keys():
        lines.append(f"  - {atype}: count={rem_dedup.get(atype, 0)}, FA/h={fah_indep.get(atype, 0.0):.4f}")

    annotation = "\n".join(lines)

    # Create tag cleanly if it does not yet exist
    existing = _git(["rev-parse", "--verify", "refs/tags/baseline-v1^{commit}"], check=False)
    if existing.returncode == 0:
        tag_commit = existing.stdout.strip()
        if tag_commit == head_sha:
            print(f"Verified existing annotated tag baseline-v1 at HEAD ({head_sha}).")
            return 0
        print(f"FAIL: baseline-v1 already exists at {tag_commit}, differs from HEAD {head_sha}")
        return 1

    _git(["tag", "-a", "baseline-v1", "-m", annotation])
    print(f"Created annotated tag baseline-v1 at HEAD ({head_sha}).")

    print(annotation)
    return 0


if __name__ == "__main__":
    sys.exit(main())
