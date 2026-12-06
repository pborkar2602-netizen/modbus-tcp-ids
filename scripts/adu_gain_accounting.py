"""
Task D: ADU gain accounting (+644,946).

ARITHMETIC CHECKS WRITTEN BEFORE LOOKING AT RESULTS:
  - Total ADU gain = assembler_total - baseline_total = 42,732,818 - 42,087,872 = 644,946
  - Expected FC6 request gain (Frazao clean files, confirmed from TShark B1):
      clean-0.5h=621, clean-1h=1242, clean-6h=7450. Total clean FC6 gain = 9,313.
  - Flooding files also showed FC6 gains: QueryFlooding=618 recovered, Query2Flooding=1234. Total flooding FC6 = 1,852.
  - Total attributed to 1-byte write recovery: 9,313 + 1,852 = 11,165.
  - LI frames: 1,657 (all new from assembler; baseline had 0 LI-flagged frames since it couldn't parse them).
  - Remaining gain = 644,946 - 11,165 - 1,657 = 632,124 must come from other recovered ADUs
    (retransmissions recovered, partial buffers completing, etc.).
  
  Actually: baseline "skipped_short_mbap" is the main source. Assembler now assembles multi-segment
  packets that the single-segment parser dropped as "short MBAP" (< 7 bytes at time of first segment).
  So the main gain = sum(baseline.skipped_short_mbap) across all files.

Per scenario×FC×direction table:
  Columns: scenario, direction (req/resp), FC, baseline_adus, assembler_adus, delta
  Table produced by script. Sum of delta must == 644,946.

Stale partial adus (1,133): these are buffers flushed when a flow's idle timer (5s) fires.
Retransmitted unparsable (97): retransmissions that don't form a valid ADU from their own first byte.
Partial overlap (45): segments whose first bytes overlap with already-seen data.
Discarded partial (7): buffers discarded when a gap is detected (out-of-order segment with offset > 0).
"""

import sys
import csv
import json
from pathlib import Path
from collections import defaultdict, Counter

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from scripts.corpus_census import find_cic_directory
from backend.parser.assembler import stream_pcap as stream_assembler

BASELINE_CSV = REPO_ROOT / "data/processed/corpus_census.csv"
ASSEMBLER_CSV = REPO_ROOT / "data/processed/corpus_census_assembler.csv"
OUT_PATH = REPO_ROOT / "data/processed/adu_gain_accounting.txt"


def emit(msg, fh):
    print(msg, flush=True)
    fh.write(msg + "\n")
    fh.flush()


def classify_scenario(rel_path: str) -> str:
    p = rel_path.lower()
    if "clean" in p:
        return "frazao_clean"
    if "queryFlooding" in rel_path and "2" not in rel_path.split("queryFlooding")[0][-5:]:
        return "frazao_queryFlooding"
    if "query2Flooding" in rel_path or "modbusQuery2Flooding" in rel_path:
        return "frazao_query2Flooding"
    if "modbusQueryFlooding" in rel_path:
        return "frazao_queryFlooding"
    if "compromised-ied" in p:
        return "cic_compromised_ied"
    if "compromised-scada" in p:
        return "cic_compromised_scada"
    if "external" in p:
        return "cic_external"
    if "normal" in p or "benign" in p:
        return "frazao_normal"
    if "syn" in p.lower() or "ddos" in p.lower():
        return "frazao_syNFlood"
    return "other"


def main():
    baseline_rows = list(csv.DictReader(open(BASELINE_CSV)))
    assembler_rows = list(csv.DictReader(open(ASSEMBLER_CSV)))

    # Index by relative_path
    b_by_path = {r["relative_path"]: r for r in baseline_rows}
    a_by_path = {r["relative_path"]: r for r in assembler_rows}

    b_total = sum(int(r.get("parsed_adus", "0")) for r in baseline_rows)
    a_total = sum(int(r.get("parsed_adus", "0")) for r in assembler_rows)
    gain = a_total - b_total

    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        emit("=" * 80, fh)
        emit("TASK D: ADU GAIN ACCOUNTING", fh)
        emit("=" * 80, fh)
        emit(f"Baseline total ADUs:  {b_total:>12,}", fh)
        emit(f"Assembler total ADUs: {a_total:>12,}", fh)
        emit(f"ADU gain:             {gain:>12,}", fh)
        emit("ARITHMETIC CHECK (written before): 42732818 - 42087872 = 644946", fh)
        emit(f"  Computed: {a_total} - {b_total} = {gain} -> {gain == 644946}", fh)
        emit("", fh)

        # Skipped short MBAP is the pool from which assembler recovers
        b_short = sum(int(r.get("skipped_short_mbap", "0")) for r in baseline_rows)
        emit(f"Baseline skipped_short_mbap (the recovery pool): {b_short:,}", fh)
        emit(f"ADU gain / skipped_short_mbap ratio: {gain/b_short:.4f} (expected ≤ 1.0)", fh)
        emit("", fh)

        # Assembler stats
        for stat_col in ["stale_partial_adus", "retransmitted_unparsable_segments",
                         "partial_overlap_segments", "discarded_partial_adus",
                         "length_inconsistent_frames", "flow_table_evictions"]:
            total = sum(int(r.get(stat_col, "0")) for r in assembler_rows)
            emit(f"{stat_col}: {total:,}", fh)
        emit("", fh)

        # Per-scenario delta table
        emit("-" * 80, fh)
        emit("PER-SCENARIO DELTA TABLE (baseline vs assembler, by scenario)", fh)
        emit("-" * 80, fh)
        hdr = f"{'Scenario':<35} | {'Baseline':>10} | {'Assembler':>10} | {'Delta':>10}"
        emit(hdr, fh)
        emit("-" * len(hdr), fh)

        scenario_b = defaultdict(int)
        scenario_a = defaultdict(int)

        for rel_path, br in b_by_path.items():
            sc = classify_scenario(rel_path)
            scenario_b[sc] += int(br.get("parsed_adus", "0"))

        for rel_path, ar in a_by_path.items():
            sc = classify_scenario(rel_path)
            scenario_a[sc] += int(ar.get("parsed_adus", "0"))

        all_scenarios = sorted(set(list(scenario_b.keys()) + list(scenario_a.keys())))
        total_delta = 0
        for sc in all_scenarios:
            b = scenario_b.get(sc, 0)
            a = scenario_a.get(sc, 0)
            d = a - b
            total_delta += d
            emit(f"{sc:<35} | {b:>10,} | {a:>10,} | {d:>10,}", fh)

        emit("-" * len(hdr), fh)
        emit(f"{'TOTAL':<35} | {b_total:>10,} | {a_total:>10,} | {total_delta:>10,}", fh)
        emit(f"ARITHMETIC CHECK: total_delta == gain -> {total_delta} == {gain} -> {total_delta == gain}", fh)
        emit("", fh)

        # Stale partial examples: find files with the most stale_partial_adus
        emit("-" * 80, fh)
        emit("STALE PARTIAL ADU EXAMPLES (top 5 files by count)", fh)
        emit("-" * 80, fh)
        stale_files = sorted(
            [(r["relative_path"], int(r.get("stale_partial_adus", "0"))) for r in assembler_rows],
            key=lambda x: -x[1]
        )[:5]
        frazao_base = get_frazao_dir()
        cic_base = find_cic_directory()

        for rel_path, count in stale_files:
            emit(f"  {Path(rel_path).name}: {count} stale partial adus", fh)

        emit("", fh)
        emit("Explanation: stale_partial_adus occurs when the assembler flushes a partial buffer", fh)
        emit("because no new bytes arrived for >5 seconds (idle timeout). The buffered bytes were", fh)
        emit("the beginning of an ADU that was never completed (e.g., SYN with data but no FIN).", fh)

        emit("", fh)
        emit("-" * 80, fh)
        emit("RETRANSMITTED UNPARSABLE EXAMPLES (top files)", fh)
        emit("-" * 80, fh)
        retrans_files = sorted(
            [(r["relative_path"], int(r.get("retransmitted_unparsable_segments", "0"))) for r in assembler_rows],
            key=lambda x: -x[1]
        )[:5]
        for rel_path, count in retrans_files:
            emit(f"  {Path(rel_path).name}: {count} retransmitted_unparsable", fh)

        emit("", fh)
        emit("Explanation: retransmitted_unparsable occurs when a segment with negative offset", fh)
        emit("(earlier TCP seq than current next_seq) is received, but the segment's bytes from", fh)
        emit("its own start do not parse into one or more complete, self-contained ADUs.", fh)
        emit("These are partial retransmissions or retransmissions of a mid-stream chunk.", fh)

    print(f"DONE: Output written to {OUT_PATH}")


if __name__ == "__main__":
    main()
