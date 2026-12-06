"""
Unified Command-Line Interface for Modbus Industrial Intrusion Detection.

Usage:
    python -m backend.cli analyze <pcap_path> [options]
    python -m backend.cli mine <pcap_path> [options]
    python -m backend.cli benchmark [options]
"""

from __future__ import annotations

import argparse
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional

from backend.fusion.pipeline import HybridDetectionPipeline, PipelineResult
from backend.ml.invariant_miner import AutomatedInvariantMiner
from backend.parser.assembler import stream_pcap


def cmd_analyze(args: argparse.Namespace) -> int:
    pcap_path = Path(args.pcap)
    if not pcap_path.exists():
        print(f"Error: PCAP file not found: {pcap_path}", file=sys.stderr)
        return 1

    print("=" * 78)
    print(f"HYBRID MODBUS INTRUSION DETECTION: {pcap_path.name}")
    print("=" * 78)

    pipeline = HybridDetectionPipeline()

    # Optional calibration
    if args.calibrate:
        cal_path = Path(args.calibrate)
        if not cal_path.exists():
            print(f"Error: Calibration PCAP not found: {cal_path}", file=sys.stderr)
            return 1
        print(f"[*] Calibrating baseline profiles from clean capture: {cal_path.name}...")
        cal_pkts = list(stream_pcap(str(cal_path)))
        pipeline.calibrate_from_packets(cal_pkts)
        print(f"    - Baseline device profiles: {len(pipeline.rule_profiles)}")
        print(f"    - Invariant profiles      : {len(pipeline.invariant_monitor.profiles)}")

    print(f"[*] Streaming packet capture through multi-engine inspection pipeline...")
    result = pipeline.process_pcap(str(pcap_path), max_packets=args.limit)
    stats = result.stats

    pps = stats.total_packets / max(stats.runtime_s, 0.001)
    status_label = "MALICIOUS / INTRUSION DETECTED" if result.detected else "BENIGN / CLEAN (NO ANOMALIES)"

    print("\n" + "-" * 78)
    print("DETECTION RESULTS & ENGINE SCORECARD")
    print("-" * 78)
    print(f"  Capture File        : {pcap_path.name}")
    print(f"  Verdict             : {status_label}")
    print(f"  Processed Packets   : {stats.total_packets:,} ({stats.modbus_adus:,} Modbus ADUs)")
    print(f"  Inspection Runtime  : {stats.runtime_s:.3f}s ({pps:,.0f} pkts/s)")
    print(f"\n  Engine Breakdown:")
    print(f"    - Rule Engine v1 (Syntax & Bursts)   : {stats.rule_alerts:>5d} alerts")
    print(f"    - FSM Engine (State & Sequencing)   : {stats.fsm_alerts:>5d} alerts")
    print(f"    - Transport Telemetry (SYN / Ping)  : {stats.telemetry_alerts:>5d} alerts")
    print(f"    - Invariant Monitor (Cross-Register): {stats.invariant_alerts:>5d} alerts")
    print(f"  -------------------------------------------------------------")
    print(f"  Total Raw Alerts Emitted              : {stats.raw_alerts_total:>5d}")
    print(f"  Confirmed Multi-Signal Incidents      : {stats.confirmed_incidents:>5d}")

    if stats.alerts_by_type:
        print(f"\n  Top Attack / Anomaly Classifications:")
        for atk, count in sorted(stats.alerts_by_type.items(), key=lambda x: x[1], reverse=True)[:5]:
            print(f"    * {atk:<30s}: {count:>4d} alerts")

    if args.json:
        out_path = Path(args.json)
        out_data = {
            "pcap_file": str(pcap_path),
            "verdict": status_label,
            "detected": result.detected,
            "stats": {
                "total_packets": stats.total_packets,
                "modbus_adus": stats.modbus_adus,
                "rule_alerts": stats.rule_alerts,
                "fsm_alerts": stats.fsm_alerts,
                "telemetry_alerts": stats.telemetry_alerts,
                "invariant_alerts": stats.invariant_alerts,
                "raw_alerts_total": stats.raw_alerts_total,
                "confirmed_incidents": stats.confirmed_incidents,
                "runtime_s": stats.runtime_s,
                "alerts_by_type": dict(stats.alerts_by_type),
            },
            "confirmed_alerts": [
                {
                    "id": al.id,
                    "timestamp": al.timestamp,
                    "attack_type": al.attack_type,
                    "confidence": al.confidence,
                    "src_ip": al.src_ip,
                    "dst_ip": al.dst_ip,
                    "engines_triggered": al.engines_triggered,
                    "evidence": al.evidence,
                }
                for al in result.confirmed_alerts[:50]
            ],
        }
        out_path.write_text(json.dumps(out_data, indent=2), encoding="utf-8")
        print(f"\n[+] Detailed JSON report exported to: {out_path}")

    print("=" * 78)
    return 0


def cmd_mine(args: argparse.Namespace) -> int:
    pcap_path = Path(args.pcap)
    if not pcap_path.exists():
        print(f"Error: PCAP file not found: {pcap_path}", file=sys.stderr)
        return 1

    print("=" * 78)
    print(f"UNSUPERVISED PHYSICAL INVARIANT MINER: {pcap_path.name}")
    print("=" * 78)

    t0 = time.time()
    pkts = list(stream_pcap(str(pcap_path)))
    if args.device:
        pkts = [p for p in pkts if p.src_ip == args.device or p.dst_ip == args.device]

    print(f"[*] Mining physical invariants from {len(pkts):,} packets...")
    miner = AutomatedInvariantMiner(min_samples=args.min_samples)
    profiles = miner.mine_from_packets(pkts)
    elapsed = round(time.time() - t0, 3)

    print(f"[+] Discovered Invariant Profiles for {len(profiles)} Unit(s) in {elapsed:.3f}s:")
    for uid, prof in profiles.items():
        print(f"\n  --- Unit ID {uid} ---")
        print(f"  Univariate Register Envelopes ({len(prof.univariate)}):")
        for addr, uni in sorted(prof.univariate.items()):
            print(f"    * Reg {addr:>3d}: range [{uni.min_value:.2f}, {uni.max_value:.2f}], mean={uni.mean:.2f}, max slew={uni.max_slew_rate:.2f}/s")

        print(f"  Pairwise Cross-Register Relations ({len(prof.pairwise)}):")
        for pair in prof.pairwise[:5]:
            print(f"    * Regs ({pair.reg_a}, {pair.reg_b}): diff in [{pair.min_diff:.2f}, {pair.max_diff:.2f}], mean={pair.mean_diff:.2f}")

        print(f"  Actuator-Sensor Causal Laws ({len(prof.actuator_sensor)}):")
        for act in prof.actuator_sensor[:5]:
            atype = "Coil" if act.is_coil else "Reg"
            print(f"    * {atype} {act.actuator_addr} == {act.actuator_state} => Sensor Reg {act.sensor_reg} in [{act.min_val:.2f}, {act.max_val:.2f}]")

    if args.output:
        out_path = Path(args.output)
        serialized = {str(uid): prof.serialize() for uid, prof in profiles.items()}
        out_path.write_text(json.dumps(serialized, indent=2), encoding="utf-8")
        print(f"\n[+] Saved mined invariant profiles to: {out_path}")

    print("=" * 78)
    return 0


def cmd_benchmark(args: argparse.Namespace) -> int:
    mode = args.mode or "master"
    print(f"[*] Running benchmark mode: {mode}...")
    if mode == "held_out":
        from backend.eval.held_out_benchmark import run_held_out_benchmark
        run_held_out_benchmark()
    elif mode == "white_box":
        from backend.eval.white_box_impact_analysis import run_white_box_impact_analysis
        run_white_box_impact_analysis()
    elif mode == "master":
        from backend.eval.generate_master_evaluation import generate_master_evaluation
        generate_master_evaluation()
    return 0


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="python -m backend.cli",
        description="Unified Industrial Modbus TCP Intrusion Detection System & Invariant Engine",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    # analyze
    p_ana = subparsers.add_parser("analyze", help="Inspect a PCAP capture with the hybrid detection pipeline")
    p_ana.add_argument("pcap", help="Path to input PCAP file")
    p_ana.add_argument("--calibrate", "-c", help="Optional clean PCAP to auto-calibrate baseline engines")
    p_ana.add_argument("--limit", "-n", type=int, default=None, help="Max packets to inspect")
    p_ana.add_argument("--json", "-j", help="Path to export detailed JSON results")

    # mine
    p_mine = subparsers.add_parser("mine", help="Mine unsupervised physical invariants from clean operational PCAP")
    p_mine.add_argument("pcap", help="Path to clean operational PCAP file")
    p_mine.add_argument("--device", "-d", help="Filter for specific PLC IP address")
    p_mine.add_argument("--min-samples", type=int, default=10, help="Min observations required per invariant")
    p_mine.add_argument("--output", "-o", help="Output path for JSON invariant profile")

    # benchmark
    p_bench = subparsers.add_parser("benchmark", help="Execute evaluation suites and regenerate artifacts")
    p_bench.add_argument("--mode", choices=["held_out", "white_box", "master"], default="master")

    args = parser.parse_args()
    if args.command == "analyze":
        sys.exit(cmd_analyze(args))
    elif args.command == "mine":
        sys.exit(cmd_mine(args))
    elif args.command == "benchmark":
        sys.exit(cmd_benchmark(args))


if __name__ == "__main__":
    main()
