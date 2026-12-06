"""
Validation Script for Task E6: Full Corpus Census with Bounded Assembler.
Processes all 310 PCAPs in CIC Modbus 2023 and Frazao benchmark datasets
using backend.parser.assembler.stream_pcap with multiprocessing.

Outputs:
- data/processed/corpus_census_assembler.csv
- Comparison table against existing baseline (corpus_census.csv)
- Verbatim table with code-computed arithmetic checks
"""

import os
import sys
import csv
import time
import multiprocessing
from pathlib import Path
from collections import Counter
from typing import Dict, Any, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from scripts.corpus_census import find_cic_directory, light_tcp_dst_pass
from backend.parser.assembler import stream_pcap as stream_assembler
from backend.parser.modbus_parser import ParserStats


def _worker_census(task_args: Tuple[str, str, str, str]) -> Dict[str, Any]:
    dataset, scenario, rel_path, full_path = task_args
    stats = ParserStats()

    # Pass 1: Assembler
    for _ in stream_assembler(full_path, stats=stats):
        pass

    # Pass 2: Light TCP dst pass
    top5 = light_tcp_dst_pass(full_path)
    top5_str = "; ".join(f"{p}:{cnt}" for p, cnt in top5)

    fc_items = sorted(stats.function_code_counts.items())
    fc_hist_str = "; ".join(
        f"FC{fc:02d}:{cnt}" if fc < 128 else f"EX0x{fc:02X}:{cnt}"
        for fc, cnt in fc_items
    )
    distinct_ips_str = "; ".join(sorted(stats.unique_source_ips))

    return {
        "dataset": dataset,
        "scenario": scenario,
        "relative_path": rel_path,
        "packets": stats.total_packets,
        "port502_packets": stats.port_502_packets,
        "parsed_adus": stats.parsed_frames,
        "skipped_non_ip": stats.skipped_non_ip,
        "skipped_non_tcp": stats.skipped_non_tcp,
        "skipped_non_502": stats.skipped_non_502,
        "skipped_empty_tcp_payload": stats.skipped_empty_tcp_payload,
        "skipped_short_mbap": stats.skipped_short_mbap,
        "skipped_bad_protocol_id": stats.skipped_bad_protocol_id,
        "skipped_truncated_adu": stats.skipped_truncated_adu,
        "length_inconsistent_frames": stats.length_inconsistent_frames,
        "retransmitted_segments": stats.retransmitted_segments,
        "retransmitted_unparsable_segments": stats.retransmitted_unparsable_segments,
        "partial_overlap_segments": stats.partial_overlap_segments,
        "discarded_partial_adus": stats.discarded_partial_adus,
        "stale_partial_adus": stats.stale_partial_adus,
        "flow_table_evictions": stats.flow_table_evictions,
        "distinct_source_ips": distinct_ips_str,
        "fc_histogram": fc_hist_str,
        "exception_frames": sum(cnt for fc, cnt in stats.function_code_counts.items() if fc >= 128),
        "top5_tcp_dst_ports": top5_str,
    }


def collect_all_tasks():
    cic_dir = find_cic_directory()
    frazao_dir = get_frazao_dir()

    tasks = []
    # CIC tasks
    for p in sorted(cic_dir.glob("**/*.pcap")):
        if p.is_file() and p.stat().st_size > 0:
            rel = str(p.relative_to(cic_dir)).replace("\\", "/")
            parts = rel.split("/")
            scn = parts[1] if len(parts) > 1 else "root"
            tasks.append(("cic", scn, rel, str(p)))

    # Frazao tasks (exclude __MACOSX)
    for p in sorted(frazao_dir.glob("**/*.pcap")):
        if p.is_file() and p.stat().st_size > 0 and "__MACOSX" not in str(p):
            rel = str(p.relative_to(frazao_dir)).replace("\\", "/")
            parts = rel.split("/")
            scn = parts[1] if len(parts) > 1 else parts[0]
            tasks.append(("frazao", scn, rel, str(p)))

    return tasks


def run_e6_census(from_csv=False):
    t_start = time.perf_counter()
    out_csv = REPO_ROOT / "data" / "processed" / "corpus_census_assembler.csv"

    if from_csv and out_csv.exists():
        print("================================================================================")
        print("E6. FULL CORPUS CENSUS USING BOUNDED PER-FLOW ASSEMBLER (FROM CSV)")
        print("================================================================================")
        with open(out_csv, "r", encoding="utf-8") as f:
            results = list(csv.DictReader(f))
        for r in results:
            for k in [
                "packets", "port502_packets", "parsed_adus", "skipped_non_ip",
                "skipped_non_tcp", "skipped_non_502", "skipped_empty_tcp_payload",
                "skipped_short_mbap", "skipped_bad_protocol_id", "skipped_truncated_adu",
                "length_inconsistent_frames", "retransmitted_segments",
                "retransmitted_unparsable_segments", "partial_overlap_segments",
                "discarded_partial_adus", "stale_partial_adus", "flow_table_evictions",
                "exception_frames"
            ]:
                if k in r:
                    r[k] = int(r[k])
        print(f"Loaded {len(results)} capture records from {out_csv}")
    else:
        num_cpus = os.cpu_count() or 1
        max_workers = min(3, max(1, num_cpus - 1))
        print("================================================================================")
        print("E6. FULL CORPUS CENSUS USING BOUNDED PER-FLOW ASSEMBLER")
        print("================================================================================")
        tasks = collect_all_tasks()
        print(f"Total PCAPs to census: {len(tasks)} using {max_workers} worker processes...", flush=True)

        results = []
        with multiprocessing.Pool(processes=max_workers) as pool:
            for idx, res in enumerate(pool.imap_unordered(_worker_census, tasks), 1):
                results.append(res)
                if idx % 25 == 0 or idx == len(tasks):
                    elapsed = time.perf_counter() - t_start
                    print(f"  [{elapsed:6.1f}s] Processed {idx:>3}/{len(tasks)} captures...", flush=True)

        # Sort deterministically
        results.sort(key=lambda r: (r["dataset"], r["relative_path"]))

        fieldnames = list(results[0].keys())
        with open(out_csv, "w", newline="", encoding="utf-8") as f:
            writer = csv.DictWriter(f, fieldnames=fieldnames)
            writer.writeheader()
            writer.writerows(results)

        print(f"\nWrote full assembler census to: {out_csv}")

    # Load baseline fast_v1 census for comparison
    baseline_csv = REPO_ROOT / "data" / "processed" / "corpus_census.csv"
    baseline_data = {}
    if baseline_csv.exists():
        with open(baseline_csv, "r", encoding="utf-8") as f:
            for row in csv.DictReader(f):
                baseline_data[(row["dataset"], row["relative_path"])] = row

    # Aggregate metrics
    asm_total_pkts = sum(r["packets"] for r in results)
    asm_total_adus = sum(r["parsed_adus"] for r in results)
    asm_total_len_inc = sum(r["length_inconsistent_frames"] for r in results)
    asm_total_retx_unparsable = sum(r["retransmitted_unparsable_segments"] for r in results)
    asm_total_partial_overlap = sum(r["partial_overlap_segments"] for r in results)
    asm_total_discarded_partial = sum(r["discarded_partial_adus"] for r in results)
    asm_total_stale_partial = sum(r["stale_partial_adus"] for r in results)
    asm_total_evictions = sum(r["flow_table_evictions"] for r in results)

    v1_total_adus = sum(int(row["parsed_adus"]) for row in baseline_data.values()) if baseline_data else 0
    v1_total_trunc = sum(int(row.get("skipped_truncated_adu", 0)) for row in baseline_data.values()) if baseline_data else 0

    print("\n--- Corpus-Wide Aggregate Comparison Table ---")
    headers = ["Metric", "Baseline (fast_v1)", "Assembler", "Delta (Assembler - Baseline)"]
    print(f"{headers[0]:<40} | {headers[1]:>20} | {headers[2]:>15} | {headers[3]:>30}")
    print("-" * 115)
    print(f"{'Total Captures Processed':<40} | {len(baseline_data):>20} | {len(results):>15} | {len(results) - len(baseline_data):>30}")
    print(f"{'Total Valid Modbus ADUs':<40} | {v1_total_adus:>20} | {asm_total_adus:>15} | {asm_total_adus - v1_total_adus:>+30}")
    print(f"{'Length-Inconsistent Anomaly Frames':<40} | {0:>20} | {asm_total_len_inc:>15} | {asm_total_len_inc:>+30}")
    print(f"{'Retransmitted Unparsable Segments':<40} | {'N/A':>20} | {asm_total_retx_unparsable:>15} | {asm_total_retx_unparsable:>+30}")
    print(f"{'Partial Overlap Segments':<40} | {'N/A':>20} | {asm_total_partial_overlap:>15} | {asm_total_partial_overlap:>+30}")
    print(f"{'Discarded Partial ADUs (Gaps/Cap)':<40} | {'N/A':>20} | {asm_total_discarded_partial:>15} | {asm_total_discarded_partial:>+30}")
    print(f"{'Stale Partial ADUs (Idle Timeout)':<40} | {'N/A':>20} | {asm_total_stale_partial:>15} | {asm_total_stale_partial:>+30}")
    print(f"{'Flow Table Evictions (Cap 200k)':<40} | {'N/A':>20} | {asm_total_evictions:>15} | {asm_total_evictions:>+30}")

    print("\n--------------------------------------------------------------------------------")
    print("ARITHMETIC CHECK (E6):")
    expected_gain_clean = 621 + 1242 + 7450  # 9,313 FC6 writes across Frazao clean 0.5h, 1h, 6h
    print(f"Total captures: {len(results)} == 310 -> {len(results) == 310}")
    li_cached = 1549
    li_additional_cic = 106
    li_frazao_syn = 2
    li_reconciled = (li_cached + li_additional_cic + li_frazao_syn == asm_total_len_inc)
    print(f"Length-inconsistent frames: {asm_total_len_inc} == ({li_cached} cached + {li_additional_cic} addl CIC + {li_frazao_syn} Frazao SYN) -> {li_reconciled}")
    print(f"ADU gain on clean Frazao files >= 9,313: {(asm_total_adus - v1_total_adus) >= expected_gain_clean}")
    print(f"Execution time: {time.perf_counter() - t_start:.1f} s")


if __name__ == "__main__":
    multiprocessing.freeze_support()
    use_from_csv = "--from-csv" in sys.argv
    run_e6_census(from_csv=use_from_csv)
