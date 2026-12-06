#!/usr/bin/env python3
"""
Performance Benchmark for Struct-Based Fast Reader vs Scapy Reference.
Measures elapsed wall-clock time, total packets processed, and throughput (packets/s).
"""

import sys
import time
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.parser.fast_reader import stream_pcap as stream_fast
from backend.parser.modbus_parser import stream_pcap_scapy, ParserStats

# 1. Largest Frazao file (185.97 MB)
frazao_largest = REPO_ROOT / "data" / "raw" / "frazao" / "captures1_v2" / "tcpSYNFloodDDoS" / "eth2dump-tcpSYNFloodDDoS30m-6h_1.pcap"

# 2. Standard CIC 100 MB capture
cic_file = Path(r"E:\MODBUS\Modbus Dataset\Modbus Dataset\attack\compromised-ied\central-agent\central-agent-network-captures\vethffb308b-0.pcap")

# 3. Small capture under 5 MB for Scapy reference comparison
small_file = REPO_ROOT / "data" / "raw" / "frazao" / "captures1_v2" / "clean" / "eth2dump-clean-0,5h_1.pcap"


def bench_file(reader_fn, file_path, name):
    stats = ParserStats()
    t0 = time.perf_counter()
    count = 0
    for _ in reader_fn(str(file_path), stats=stats):
        count += 1
    t1 = time.perf_counter()
    elapsed = t1 - t0
    total_pkts = stats.total_packets
    rate = total_pkts / elapsed if elapsed > 0 else 0
    return elapsed, total_pkts, count, rate


def main():
    print("=" * 70)
    print("PCAP PARSER INGESTION BENCHMARK REPORT")
    print("=" * 70)

    # Benchmark 1: Largest Frazao file (185.97 MB)
    print(f"\n1. Largest Frazão File Benchmark: {frazao_largest.name}")
    print(f"   Size: {frazao_largest.stat().st_size:,} bytes ({frazao_largest.stat().st_size / (1024**2):.2f} MB)")
    e_frazao, pkts_frazao, adus_frazao, rate_frazao = bench_file(stream_fast, frazao_largest, "Fast Reader")
    print(f"   [Fast Reader] Elapsed: {e_frazao:.3f} s | Packets: {pkts_frazao:,} | ADUs: {adus_frazao:,} | Rate: {rate_frazao:,.1f} pkts/s")

    # Benchmark 2: CIC 100 MB file
    print(f"\n2. CIC Modbus 2023 100 MB Capture Benchmark: {cic_file.name}")
    print(f"   Size: {cic_file.stat().st_size:,} bytes ({cic_file.stat().st_size / (1024**2):.2f} MB)")
    e_cic, pkts_cic, adus_cic, rate_cic = bench_file(stream_fast, cic_file, "Fast Reader")
    print(f"   [Fast Reader] Elapsed: {e_cic:.3f} s | Packets: {pkts_cic:,} | ADUs: {adus_cic:,} | Rate: {rate_cic:,.1f} pkts/s")

    # Benchmark 3: Scapy Reference vs Fast Reader (< 5 MB file)
    print(f"\n3. Head-to-Head Comparison (< 5 MB): {small_file.name}")
    print(f"   Size: {small_file.stat().st_size:,} bytes ({small_file.stat().st_size / (1024**2):.2f} MB)")
    e_fast, pkts_fast, adus_fast, rate_fast = bench_file(stream_fast, small_file, "Fast Reader")
    print(f"   [Fast Reader] Elapsed: {e_fast:.3f} s | Packets: {pkts_fast:,} | ADUs: {adus_fast:,} | Rate: {rate_fast:,.1f} pkts/s")

    e_scapy, pkts_scapy, adus_scapy, rate_scapy = bench_file(stream_pcap_scapy, small_file, "Scapy Reference")
    print(f"   [Scapy Ref]   Elapsed: {e_scapy:.3f} s | Packets: {pkts_scapy:,} | ADUs: {adus_scapy:,} | Rate: {rate_scapy:,.1f} pkts/s")

    speedup = e_scapy / e_fast if e_fast > 0 else 0
    print(f"\n   ==> Speedup Factor: {speedup:.2f}x faster with Fast Reader")
    print("=" * 70)


if __name__ == "__main__":
    main()
