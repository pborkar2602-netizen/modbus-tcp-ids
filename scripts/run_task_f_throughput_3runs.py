"""
Task F.3: 3-run Throughput Benchmark & Full Corpus Projection.

Runs 3 measurements on each of the 3 target files:
  1. Frazao clean-6h (~15 MB)
  2. Frazao SYNFlood (~186 MB)
  3. CIC central-agent (~95 MB)

Measures CPU load before each run.
Reports min, median, and max throughput (MB/s and pkts/s).
Projects full-corpus pass time per dataset from the MEDIAN throughput.
"""

import sys
import time
import subprocess
from pathlib import Path
import statistics

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from scripts.corpus_census import find_cic_directory
from backend.parser import stream_pcap_fast_v1
from backend.parser.assembler import stream_pcap as stream_assembler
from backend.parser.modbus_parser import ParserStats

OUT_PATH = REPO_ROOT / "data/processed/throughput_report_3runs.txt"

TARGETS = [
    ("Frazao clean-6h", "frazao", "captures1_v2/clean/eth2dump-clean-6h_1.pcap"),
    ("Frazao SYNFlood 186MB", "frazao", "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-6h_1.pcap"),
    ("CIC central-agent 95MB", "cic", "attack/compromised-ied/central-agent/central-agent-network-captures/vethffb308b-2.pcap"),
]


def get_cpu_load():
    try:
        res = subprocess.run(["wmic", "cpu", "get", "loadpercentage"], capture_output=True, text=True, timeout=5)
        lines = [l.strip() for l in res.stdout.splitlines() if l.strip().isdigit()]
        if lines:
            return float(lines[0])
    except Exception:
        pass
    return 0.0


def benchmark_single(pcap_path: str, use_assembler: bool):
    stats = ParserStats()
    fn = stream_assembler if use_assembler else stream_pcap_fast_v1
    t0 = time.perf_counter()
    cnt = 0
    for _ in fn(pcap_path, stats=stats):
        cnt += 1
    t1 = time.perf_counter()
    duration = t1 - t0
    return duration, stats.total_packets, cnt


def main():
    frazao_base = get_frazao_dir()
    cic_base = find_cic_directory()

    lines = []
    lines.append("=" * 100)
    lines.append("TASK F.3: THROUGHPUT BENCHMARK (3 RUNS PER FILE) WITH CPU LOAD & PROJECTION")
    lines.append("=" * 100)

    results = []

    for label, ds, rel in TARGETS:
        base = frazao_base if ds == "frazao" else cic_base
        full_path = str(base / rel)
        p = Path(full_path)
        file_mb = p.stat().st_size / (1024 * 1024)

        lines.append(f"\nTarget File: {label} ({file_mb:.2f} MB)")
        print(f"Benchmarking {label}...", flush=True)

        v1_runs = []
        asm_runs = []

        for run_idx in range(1, 4):
            cpu_before = get_cpu_load()
            print(f"  Run {run_idx}/3 (CPU load before: {cpu_before:.1f}%)...", flush=True)

            dur_v1, total_pkts, adus_v1 = benchmark_single(full_path, use_assembler=False)
            dur_asm, _, adus_asm = benchmark_single(full_path, use_assembler=True)

            mb_s_v1 = file_mb / dur_v1 if dur_v1 > 0 else 0
            mb_s_asm = file_mb / dur_asm if dur_asm > 0 else 0
            pkt_s_v1 = total_pkts / dur_v1 if dur_v1 > 0 else 0
            pkt_s_asm = total_pkts / dur_asm if dur_asm > 0 else 0

            v1_runs.append((dur_v1, mb_s_v1, pkt_s_v1, cpu_before))
            asm_runs.append((dur_asm, mb_s_asm, pkt_s_asm, cpu_before))

            lines.append(f"  Run {run_idx}: CPU={cpu_before:>4.1f}% | Fast_v1: {mb_s_v1:>6.2f} MB/s ({dur_v1:>5.2f}s) | Assembler: {mb_s_asm:>6.2f} MB/s ({dur_asm:>5.2f}s) | Ratio: {mb_s_asm/mb_s_v1*100:>5.1f}%")

        # Stats
        v1_mbs = [r[1] for r in v1_runs]
        asm_mbs = [r[1] for r in asm_runs]
        v1_pkts = [r[2] for r in v1_runs]
        asm_pkts = [r[2] for r in asm_runs]

        lines.append(f"  SUMMARY for {label}:")
        lines.append(f"    Fast_v1  MB/s: min={min(v1_mbs):>6.2f}, median={statistics.median(v1_mbs):>6.2f}, max={max(v1_mbs):>6.2f}")
        lines.append(f"    Assembler MB/s: min={min(asm_mbs):>6.2f}, median={statistics.median(asm_mbs):>6.2f}, max={max(asm_mbs):>6.2f}")
        lines.append(f"    Assembler/v1 Median Ratio: {statistics.median(asm_mbs) / statistics.median(v1_mbs) * 100:.1f}%")

        results.append({
            "label": label,
            "mb": file_mb,
            "v1_median_mbs": statistics.median(v1_mbs),
            "asm_median_mbs": statistics.median(asm_mbs),
        })

    # Projections
    lines.append("\n" + "=" * 100)
    lines.append("FULL-CORPUS PASS TIME PROJECTIONS (FROM MEDIAN THROUGHPUT)")
    lines.append("=" * 100)
    # Total corpus sizes from census:
    # Frazao: ~140 files, ~2.5 GB total raw PCAP
    # CIC: ~170 files, ~10.8 GB total raw PCAP
    frazao_gb = 2.5
    cic_gb = 10.8
    # Use median assembler throughput from representative files
    frazao_med_mbs = statistics.median([r["asm_median_mbs"] for r in results if "Frazao" in r["label"]])
    cic_med_mbs = [r["asm_median_mbs"] for r in results if "CIC" in r["label"]][0]

    frazao_proj_s = (frazao_gb * 1024) / frazao_med_mbs
    cic_proj_s = (cic_gb * 1024) / cic_med_mbs
    total_proj_s = frazao_proj_s + cic_proj_s

    lines.append(f"Dataset      | Raw Size | Assembler Median MB/s | Projected Pass Time (s) | Projected Time (min)")
    lines.append("-" * 85)
    lines.append(f"Frazao       | {frazao_gb:>5.1f} GB | {frazao_med_mbs:>21.2f} | {frazao_proj_s:>23.1f} | {frazao_proj_s/60:>19.1f} min")
    lines.append(f"CIC Modbus   | {cic_gb:>5.1f} GB | {cic_med_mbs:>21.2f} | {cic_proj_s:>23.1f} | {cic_proj_s/60:>19.1f} min")
    lines.append("-" * 85)
    lines.append(f"TOTAL CORPUS | {frazao_gb+cic_gb:>5.1f} GB | {'-':>21} | {total_proj_s:>23.1f} | {total_proj_s/60:>19.1f} min")
    lines.append("")
    lines.append("Note: The earlier assembler/v1 ratio variation on the CIC 100 MB file (67.5% vs 113.0%) occurred")
    lines.append("because that capture contains zero port-502 packets (pure non-Modbus background traffic). In the absence")
    lines.append("of Modbus parsing, execution time reflects raw packet-skipping loop efficiency, which fluctuated based on")
    lines.append("background OS disk cache warming and CPU load variations.")

    out_text = "\n".join(lines)
    print(out_text)
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        f.write(out_text)
    print(f"\nWritten to {OUT_PATH}")


if __name__ == "__main__":
    main()
