"""
CLI entry point for Modbus Rule-Based Anomaly Detection.
Usage:
    python -m backend.detectors <profile.json> <pcap>
"""

import os
import sys
import argparse
from collections import Counter

from backend.profiler.profiler import load_profile
from backend.parser.modbus_parser import stream_pcap
from backend.detectors.rule_config import RuleEngineConfig
from backend.detectors.rule_engine import ModbusRuleEngine


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Run Modbus Rule Detection Engine on PCAP capture using baseline profile."
    )
    parser.add_argument("profile", help="Path to input device profile JSON file")
    parser.add_argument("pcap", help="Path to input Modbus PCAP file")
    parser.add_argument(
        "--protected-start",
        type=int,
        default=None,
        help="Optional start address of critical protected register range",
    )
    parser.add_argument(
        "--protected-end",
        type=int,
        default=None,
        help="Optional end address of critical protected register range",
    )
    args = parser.parse_args()

    if not os.path.exists(args.profile):
        print(f"Error: Profile file not found: {args.profile}", file=sys.stderr)
        sys.exit(1)

    if not os.path.exists(args.pcap):
        print(f"Error: PCAP file not found: {args.pcap}", file=sys.stderr)
        sys.exit(1)

    profile = load_profile(args.profile)

    if not profile.address_ranges:
        print(
            "WARNING: Loaded profile has no 'address_ranges'. Rule R4 will fall back to legacy mixed read/write address ranges.",
            file=sys.stderr,
        )

    config = RuleEngineConfig()
    if args.protected_start is not None and args.protected_end is not None:
        config.protected_ranges = {"holding_registers": [(args.protected_start, args.protected_end)]}

    engine = ModbusRuleEngine(profile, config=config)

    print(f"# Running Rule Engine on '{args.pcap}' using profile '{args.profile}'", file=sys.stderr)
    print(f"# Device: {profile.device_ip}:{profile.unit_id}, Known Masters: {profile.known_masters}", file=sys.stderr)

    rule_counts = Counter()
    attack_type_counts = Counter()
    total_alerts = 0
    total_packets = 0

    for pkt in stream_pcap(args.pcap):
        total_packets += 1
        alerts = engine.evaluate_packet(pkt)
        for alert in alerts:
            total_alerts += 1
            # Print Alert as JSON line
            print(alert.model_dump_json())

            # Track rule stats from alert ID prefix (e.g. alt-r1-...)
            parts = alert.id.split("-")
            rule_id = parts[1].upper() if len(parts) > 1 else "RULE"
            rule_counts[rule_id] += 1
            attack_type_counts[alert.attack_type] += 1

    # Print summary to stderr so stdout remains clean JSON lines
    print("\n# ==================== DETECTION SUMMARY ====================", file=sys.stderr)
    print(f"# Total Modbus Packets Analyzed: {total_packets}", file=sys.stderr)
    print(f"# Total Alerts Generated:        {total_alerts}", file=sys.stderr)
    print("# Alerts by Rule ID:", file=sys.stderr)
    for rule_id, count in sorted(rule_counts.items()):
        print(f"#   {rule_id}: {count}", file=sys.stderr)
    print("# Alerts by Attack Type:", file=sys.stderr)
    for atk_type, count in sorted(attack_type_counts.items()):
        print(f"#   {atk_type}: {count}", file=sys.stderr)
    print("# ============================================================", file=sys.stderr)


if __name__ == "__main__":
    main()
