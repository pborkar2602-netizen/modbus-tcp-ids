"""
Task B1: Frazao per-file delta vs FC 06 responses.

Arithmetic check written BEFORE looking at results:
  - Total Frazao baseline parsed_adus = 11,291,084
  - Total Frazao assembler parsed_adus = 11,936,136
  - Total Frazao delta = 11,936,136 - 11,291,084 = +645,052
  - Sum of all 140 Frazao file deltas must equal +645,052.
"""

import sys
import csv
import re
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
BASELINE_CSV = REPO_ROOT / "data/processed/corpus_census.csv"
ASSEMBLER_CSV = REPO_ROOT / "data/processed/corpus_census_assembler.csv"
OUT_PATH = REPO_ROOT / "data/processed/task_b1_frazao_deltas.txt"

def get_fc6(hist_str: str) -> int:
    m = re.search(r"FC06:(\d+)", hist_str)
    return int(m.group(1)) if m else 0

def main():
    b_rows = {r["relative_path"]: r for r in csv.DictReader(open(BASELINE_CSV)) if r["dataset"] == "frazao"}
    a_rows = {r["relative_path"]: r for r in csv.DictReader(open(ASSEMBLER_CSV)) if r["dataset"] == "frazao"}

    assert len(b_rows) == 140, f"Expected 140 Frazao files, got {len(b_rows)}"
    assert len(a_rows) == 140, f"Expected 140 Frazao files, got {len(a_rows)}"

    files_data = []
    total_delta = 0
    total_b_adus = 0
    total_a_adus = 0
    total_fc6_resp = 0

    for rel, br in sorted(b_rows.items()):
        ar = a_rows[rel]
        b_adus = int(br["parsed_adus"])
        a_adus = int(ar["parsed_adus"])
        delta = a_adus - b_adus
        fc6_resp = get_fc6(br["fc_histogram"])
        diff = delta - fc6_resp

        total_b_adus += b_adus
        total_a_adus += a_adus
        total_delta += delta
        total_fc6_resp += fc6_resp

        files_data.append({
            "rel_path": rel,
            "filename": Path(rel).name,
            "scenario": br["scenario"],
            "b_adus": b_adus,
            "a_adus": a_adus,
            "delta": delta,
            "fc6_resp": fc6_resp,
            "diff": diff
        })

    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        def emit(msg):
            print(msg, flush=True)
            fh.write(msg + "\n")
            fh.flush()

        emit("=" * 115)
        emit("TASK B1: FRAZAO PER-FILE ADU DELTAS VS FC 06 RESPONSES (ALL 140 FILES)")
        emit("=" * 115)
        emit("ARITHMETIC CHECK (written BEFORE looking at results):")
        emit(f"  Expected sum of file deltas == +645,052")
        emit(f"  Computed sum: total_a ({total_a_adus:,}) - total_b ({total_b_adus:,}) = {total_delta:,}")
        emit(f"  Check: total_delta == 645052 -> {total_delta == 645052}")
        emit(f"  Total baseline FC 06 responses in Frazao: {total_fc6_resp:,}")
        emit(f"  Corpus delta minus FC 06 responses: {total_delta - total_fc6_resp:,}")
        emit("")

        # Top 20 files with largest delta minus responses
        files_data.sort(key=lambda x: x["diff"], reverse=True)
        emit("--- TOP 20 FILES WITH LARGEST (DELTA - FC06 RESPONSES) ---")
        hdr = f"{'#':<3} | {'Filename':<45} | {'Scenario':<22} | {'Before':>8} | {'After':>8} | {'Delta':>8} | {'FC06 Resp':>10} | {'Delta-Resp':>11}"
        emit(hdr)
        emit("-" * len(hdr))

        for idx, f in enumerate(files_data[:20], 1):
            emit(f"{idx:<3} | {f['filename']:<45} | {f['scenario']:<22} | {f['b_adus']:>8d} | {f['a_adus']:>8d} | {f['delta']:>8d} | {f['fc6_resp']:>10d} | {f['diff']:>11d}")

        emit("-" * len(hdr))
        emit(f"Top 20 diff subtotal: {sum(f['diff'] for f in files_data[:20]):,}")

    print(f"\nDONE: Written to {OUT_PATH}")

if __name__ == "__main__":
    main()
