"""
Validation Script for Task E5: Parser Throughput Comparison.
Compares bounded assembler (assembler.py) vs single-segment parser (fast_v1)
on:
1. Frazao clean 6h (eth2dump-clean-6h_1.pcap, 34.0 MB)
2. Frazao 186 MB capture (eth2dump-tcpSYNFloodDDoS30m-6h_1.pcap, 186.0 MB)
3. CIC ~100 MB capture (vethffb308b-2.pcap, 95.4 MB)

Reports:
- Wall clock time (s)
- Throughput (MB/s)
- Processing rate (pkts/s)
- Ratio: assembler / fast_v1 (must stay >= 50%)
"""

import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from scripts.corpus_census import find_cic_directory
from backend.parser import stream_pcap_fast_v1
from backend.parser.assembler import stream_pcap as stream_assembler

BENCHMARK_TARGETS = [
    ("Frazao clean-6h (34 MB)", "frazao", "captures1_v2/clean/eth2dump-clean-6h_1.pcap"),
    ("Frazao 186MB capture", "frazao", "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-6h_1.pcap"),
    ("CIC ~100MB capture", "cic", "attack/compromised-ied/central-agent/central-agent-network-captures/vethffb308b-2.pcap"),
]


def benchmark_pcap(label: str, pcap_path: str):
    p = Path(pcap_path)
    file_bytes = p.stat().st_size
    file_mb = file_bytes / (1024 * 1024)

    # 1. Warm-up / baseline fast_v1
    t0 = time.perf_counter()
    v1_count = 0
    for _ in stream_pcap_fast_v1(pcap_path):
        v1_count += 1
    t1 = time.perf_counter()
    v1_time = t1 - t0
    v1_mb_s = file_mb / v1_time if v1_time > 0 else 0
    v1_pkt_s = v1_count / v1_time if v1_time > 0 else 0

    # 2. Bounded Assembler
    t2 = time.perf_counter()
    asm_count = 0
    for _ in stream_assembler(pcap_path):
        asm_count += 1
    t3 = time.perf_counter()
    asm_time = t3 - t2
    asm_mb_s = file_mb / asm_time if asm_time > 0 else 0
    asm_pkt_s = asm_count / asm_time if asm_time > 0 else 0

    ratio = (asm_mb_s / v1_mb_s) if v1_mb_s > 0 else 1.0

    return {
        "label": label,
        "file_mb": file_mb,
        "v1_pkts": v1_count,
        "v1_time": v1_time,
        "v1_mb_s": v1_mb_s,
        "v1_pkt_s": v1_pkt_s,
        "asm_pkts": asm_count,
        "asm_time": asm_time,
        "asm_mb_s": asm_mb_s,
        "asm_pkt_s": asm_pkt_s,
        "ratio": ratio,
        "passes_50pct": ratio >= 0.50,
    }


def run_e5():
    frazao_base = get_frazao_dir()
    cic_base = find_cic_directory()

    print("================================================================================")
    print("E5. PARSER THROUGHPUT COMPARISON (ASSEMBLER VS FAST_V1)")
    print("================================================================================")

    results = []
    for label, ds, rel in BENCHMARK_TARGETS:
        base = frazao_base if ds == "frazao" else cic_base
        full_path = str(base / rel)
        print(f"Running benchmark on {label} ({rel})...", flush=True)
        res = benchmark_pcap(label, full_path)
        results.append(res)

    print("\n--- Summary Throughput Table ---")
    headers = [
        "Dataset / Target", "Size (MB)",
        "v1 Time (s)", "v1 MB/s", "v1 pkts/s",
        "Asm Time (s)", "Asm MB/s", "Asm pkts/s",
        "Ratio (Asm/v1)", ">=50% Threshold"
    ]
    print(f"{headers[0]:<28} | {headers[1]:>9} | {headers[2]:>11} | {headers[3]:>9} | {headers[4]:>10} | {headers[5]:>12} | {headers[6]:>10} | {headers[7]:>11} | {headers[8]:>14} | {headers[9]:>16}")
    print("-" * 175)

    all_pass = True
    for r in results:
        pass_str = "PASS" if r["passes_50pct"] else "FAIL"
        if not r["passes_50pct"]:
            all_pass = False
        print(f"{r['label']:<28} | {r['file_mb']:>9.1f} | {r['v1_time']:>11.3f} | {r['v1_mb_s']:>9.1f} | {r['v1_pkt_s']:>10.0f} | {r['asm_time']:>12.3f} | {r['asm_mb_s']:>10.1f} | {r['asm_pkt_s']:>11.0f} | {r['ratio'] * 100:>13.1f}% | {pass_str:>16}")

    print("\n--------------------------------------------------------------------------------")
    print("ARITHMETIC CHECK (E5):")
    for r in results:
        expected_ratio = r["asm_mb_s"] / r["v1_mb_s"] if r["v1_mb_s"] > 0 else 1.0
        check = abs(r["ratio"] - expected_ratio) < 1e-4
        print(f"{r['label']}: ratio {r['ratio']:.4f} == ({r['asm_mb_s']:.2f} / {r['v1_mb_s']:.2f}) -> {check}")
    print(f"All targets satisfy >= 50% throughput threshold: {all_pass}")


if __name__ == "__main__":
    run_e5()
