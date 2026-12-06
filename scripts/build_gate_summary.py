"""
scripts/build_gate_summary.py

Consolidated Gate Summary Generator (Gates G1 - G6).
Reads results/canonical.json ONLY and evaluates all 6 consolidated gates dynamically.
Exits non-zero if any required gate fails or is incomplete.
"""

import json
import sys
from pathlib import Path
from typing import Optional

REPO_ROOT = Path(__file__).resolve().parent.parent
CANONICAL_PATH = REPO_ROOT / "results/canonical.json"


def verdict(ok: Optional[bool]) -> str:
    if ok is None:
        return "INCOMPLETE"
    return "PASS" if ok else "FAIL"


def main() -> int:
    if not CANONICAL_PATH.exists():
        print(f"Gate summary missing canonical file: {CANONICAL_PATH}")
        return 1

    with open(CANONICAL_PATH, "r", encoding="utf-8") as f:
        data = json.load(f)

    sa = data.get("section_a_pytest", {})
    sj = data.get("section_j_lint", {})
    anc = data.get("anchors", {})
    tsh = data.get("tshark_identity", {})
    sh = data.get("section_h_byte_recovery", {})
    sg = data.get("section_g_anomalies", {})
    sf = data.get("section_f_g5", {})
    se = data.get("section_e_fsm", {})

    g1_ok = bool(sa.get("pass", False) and sj.get("pass", False))
    g1_cond = "Pytest cleanly passed AND AST linter zero violations"
    g1_meas = (
        f"pytest passed={sa.get('passed', 0)} failed={sa.get('failed', -1)} "
        f"errors={sa.get('errors', -1)}; lint violations={sj.get('violations_count', -1)}"
    )

    g2_ok = bool(anc.get("all_pass", False) and tsh.get("verified", False))
    g2_cond = "All corpus anchors match AND live TShark verified"
    g2_meas = (
        f"anchors={anc.get('passed', 0)}/{anc.get('total', 0)}; "
        f"tshark_ok={tsh.get('verified', False)}"
    )

    g3_ok = bool(sh.get("pass", False))
    g3_cond = "Stratified TShark parity exact match across strata"
    g3_meas = (
        f"{sh.get('total_exact_matches', 0)}/{sh.get('total_sampled', 0)} exact match "
        f"across {sh.get('strata_count', 0)} strata"
    )

    g4_ok = bool(sg.get("pass", False))
    g4_cond = "Rule (b) complete, Venn verified & FDI bidirectional"
    g4_meas = (
        f"flagged={sg.get('total_flagged', 0):,}; outside={sg.get('outside_everything', -1)}; "
        f"fdi={sg.get('fdi_matched_rows', 0)}/{sg.get('fdi_total_rows', 0)}"
    )

    sf_complete = bool(sf.get("complete", False))
    sf_raw_pass = sf.get("pass")
    g5_ok: Optional[bool] = None if (not sf_complete or sf_raw_pass is None) else bool(sf_raw_pass)
    g5_cond = "All asserts pass, G5 identity exact & |other|<=0.1%"
    if g5_ok is None:
        g5_meas = f"coverage={sf.get('coverage', 'missing')}"
    else:
        g5_meas = (
            f"files={sf.get('files_passed_asserts', 0)}/{sf.get('files_total', 0)}; "
            f"delta={sf.get('corpus_delta', 0):,}; other={sf.get('other', 0):,}"
        )

    g6_ok = bool(se.get("pass", False))
    g6_cond = "FSM acct exact, zero clean replay, rem explained"
    g6_meas = (
        f"acct={se.get('accounting_ok', False)}; replay={se.get('clean_replay_alerts', -1)}; "
        f"{se.get('independent_clean_hours', 0.0):.2f}h ({se.get('remaining_dedup_count', -1)} dedup, "
        f"{se.get('total_fa_per_hour_independent_dedup', -1.0):.2f} FA/h)"
    )

    gates = [
        ("G1", "Unit Tests & AST Integrity Linter", g1_cond, g1_meas, verdict(g1_ok)),
        ("G2", "Corpus Anchors & TShark Identity", g2_cond, g2_meas, verdict(g2_ok)),
        ("G3", "Stratified Byte Recovery Parity", g3_cond, g3_meas, verdict(g3_ok)),
        ("G4", "Anomaly & Log Reconciliation", g4_cond, g4_meas, verdict(g4_ok)),
        ("G5", "Whole-Corpus Gain Attribution", g5_cond, g5_meas, verdict(g5_ok)),
        ("G6", "Revised FSM Clean Validation", g6_cond, g6_meas, verdict(g6_ok)),
    ]

    bar_w = 10 + 10 + 10 + 10 + 10 + 10 + 10 + 10
    sep = "=" * bar_w
    print(sep)
    print("CONSOLIDATED GATE SUMMARY (G1 - G6)")
    print(sep)
    hdr = f"{'Gate':<4} | {'Gate Name':<32} | {'Pass Condition':<54} | {'Measured Evidence':<52} | {'Status'}"
    print(hdr)
    print("-" * len(hdr))

    all_pass = True
    pass_label = verdict(True)
    for gid, gname, cond, meas, status in gates:
        if status != pass_label:
            all_pass = False
        print(f"{gid:<4} | {gname:<32} | {cond:<54} | {meas:<52} | {status}")

    print("-" * len(hdr))
    overall_str = "ALL CONSOLIDATED GATES VERIFIED" if all_pass else "ONE OR MORE GATES NOT MET"
    print(f"OVERALL VERDICT: {overall_str}")
    return 0 if all_pass else 1


if __name__ == "__main__":
    sys.exit(main())
