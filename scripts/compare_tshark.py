#!/usr/bin/env python3
"""
TShark vs. Streaming Modbus Parser Comparison Script.

Runs TShark against a target PCAP with Modbus/TCP filter, extracts decoded function codes
and field-level attributes, and compares counts against the capstone project's native
streaming parser (backend.parser).

Modes:
- Summary mode: compares frame counts, skipped packet stats, and function code distributions.
- Field-level mode: joins frames by deterministic key:
  (timestamp to microsecond, src_ip, dst_ip, src_port, dst_port, order_in_group)
  and validates transaction ID, unit ID, function code, start address, and quantity.

TShark Field Names Verified via `tshark -G fields`:
- frame.time_epoch
- ip.src
- ip.dst
- tcp.srcport
- tcp.dstport
- mbtcp.trans_id
- mbtcp.unit_id
- modbus.func_code
- modbus.exception
- modbus.reference_num
- modbus.word_cnt
- modbus.bit_cnt
"""

import os
import sys
import shutil
import argparse
import subprocess
from collections import Counter, defaultdict
from dataclasses import dataclass
from typing import Dict, List, Optional, Tuple

# Ensure repository root is on sys.path for backend imports
REPO_ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
if REPO_ROOT not in sys.path:
    sys.path.insert(0, REPO_ROOT)

from backend.parser.modbus_parser import stream_pcap, ParserStats


def find_tshark_binary() -> Optional[str]:
    """
    Locate tshark binary using prioritized search:
    1. PATH lookup
    2. TSHARK_PATH environment variable
    3. Known standard Wireshark install folders
    """
    # 1. PATH lookup
    which_path = shutil.which("tshark")
    if which_path:
        return which_path

    # 2. TSHARK_PATH environment variable
    env_path = os.environ.get("TSHARK_PATH")
    if env_path and os.path.isfile(env_path):
        return env_path

    # 3. Known standard Wireshark install folders
    candidates = [
        r"E:\Wireshark\tshark.exe",
        r"C:\Program Files\Wireshark\tshark.exe",
        r"C:\Program Files (x86)\Wireshark\tshark.exe",
    ]
    for candidate in candidates:
        if os.path.isfile(candidate):
            return candidate

    return None


def check_tshark_preference_supported(tshark_bin: str, pref_name: str) -> bool:
    """
    Check if a preference is supported by tshark via `tshark -G defaultprefs`.
    """
    try:
        res = subprocess.run([tshark_bin, "-G", "defaultprefs"], capture_output=True, text=True, check=True)
        return pref_name in res.stdout
    except Exception:
        return False


@dataclass
class ModbusFrameFields:
    """Core Modbus frame fields for field-level validation."""
    frame_number: int
    is_request: bool
    trans_id: int
    unit_id: int
    func_code: int
    start_address: Optional[int] = None
    quantity: Optional[int] = None


def run_tshark_summary(tshark_bin: str, pcap_path: str, disable_tcp_seq_analysis: bool = False) -> Tuple[int, Counter]:
    """
    Run tshark on the given PCAP file using the mbtcp display filter.
    Extracts total packets matching mbtcp and counts of modbus.func_code.
    """
    cmd = [tshark_bin, "-r", pcap_path]
    if disable_tcp_seq_analysis:
        cmd.extend(["-o", "tcp.analyze_sequence_numbers:FALSE"])

    cmd.extend([
        "-Y", "mbtcp",
        "-T", "fields",
        "-e", "frame.number",
        "-e", "modbus.func_code",
        "-e", "modbus.exception",
    ])

    result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    lines = [line.strip() for line in result.stdout.strip().splitlines() if line.strip()]

    packet_count = len(lines)
    fc_counts = Counter()

    for line in lines:
        parts = line.split("\t")
        if len(parts) >= 2 and parts[1]:
            raw_fcs = parts[1].split(",")
            raw_exceptions = parts[2].split(",") if len(parts) >= 3 and parts[2] else ["False"] * len(raw_fcs)

            for i, raw_fc in enumerate(raw_fcs):
                raw_fc = raw_fc.strip()
                if raw_fc:
                    try:
                        fc = int(raw_fc)
                        is_exc = False
                        if i < len(raw_exceptions):
                            exc_val = raw_exceptions[i].strip().lower()
                            if exc_val in ("1", "true"):
                                is_exc = True

                        wire_fc = fc + 128 if is_exc and fc < 128 else fc
                        fc_counts[wire_fc] += 1
                    except ValueError:
                        pass

    return packet_count, fc_counts


def run_tshark_keyed_frames(
    tshark_bin: str, pcap_path: str, disable_tcp_seq_analysis: bool = False
) -> Dict[Tuple[str, str, str, int, int, int], ModbusFrameFields]:
    """
    Extracts field-level attributes for every discrete Modbus frame via TShark,
    keyed deterministically by (timestamp_us, src_ip, dst_ip, src_port, dst_port, seq_in_group).
    """
    cmd = [tshark_bin, "-r", pcap_path]
    if disable_tcp_seq_analysis:
        cmd.extend(["-o", "tcp.analyze_sequence_numbers:FALSE"])

    cmd.extend([
        "-Y", "mbtcp",
        "-T", "fields",
        "-e", "frame.number",
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "mbtcp.trans_id",
        "-e", "mbtcp.unit_id",
        "-e", "modbus.func_code",
        "-e", "modbus.exception",
        "-e", "modbus.reference_num",
        "-e", "modbus.word_cnt",
        "-e", "modbus.bit_cnt",
    ])

    result = subprocess.run(cmd, capture_output=True, text=True, check=True)
    lines = [line.strip() for line in result.stdout.strip().splitlines() if line.strip()]

    tshark_frames: Dict[Tuple[str, str, str, int, int, int], ModbusFrameFields] = {}
    group_counts: Dict[Tuple[str, str, str, int, int], int] = defaultdict(int)

    for line in lines:
        parts = line.split("\t")
        if len(parts) < 7:
            continue

        raw_frame_num = parts[0].strip()
        epoch_str = parts[1].strip()
        try:
            epoch = round(float(epoch_str), 6)
        except ValueError:
            continue

        src_ip = parts[2].strip()
        dst_ip = parts[3].strip()
        src_port = int(parts[4].strip()) if parts[4].strip().isdigit() else 0
        dst_port = int(parts[5].strip()) if parts[5].strip().isdigit() else 502

        raw_trans_ids = parts[6].split(",") if len(parts) > 6 and parts[6] else []
        raw_unit_ids = parts[7].split(",") if len(parts) > 7 and parts[7] else []
        raw_fcs = parts[8].split(",") if len(parts) > 8 and parts[8] else []
        raw_excs = parts[9].split(",") if len(parts) > 9 and parts[9] else []
        raw_ref_nums = parts[10].split(",") if len(parts) > 10 and parts[10] else []
        raw_word_cnts = parts[11].split(",") if len(parts) > 11 and parts[11] else []
        raw_bit_cnts = parts[12].split(",") if len(parts) > 12 and parts[12] else []

        frame_num = int(raw_frame_num) if raw_frame_num.isdigit() else 0
        is_request = (dst_port == 502)

        num_adus = max(len(raw_trans_ids), len(raw_fcs), 1)

        for i in range(num_adus):
            try:
                trans_id = int(raw_trans_ids[i].strip()) if i < len(raw_trans_ids) and raw_trans_ids[i].strip() else 0
            except ValueError:
                trans_id = 0

            try:
                unit_id = int(raw_unit_ids[i].strip()) if i < len(raw_unit_ids) and raw_unit_ids[i].strip() else 0
            except ValueError:
                unit_id = 0

            try:
                base_fc = int(raw_fcs[i].strip()) if i < len(raw_fcs) and raw_fcs[i].strip() else 0
            except ValueError:
                base_fc = 0

            is_exc = False
            if i < len(raw_excs):
                exc_val = raw_excs[i].strip().lower()
                if exc_val in ("1", "true"):
                    is_exc = True

            wire_fc = base_fc + 128 if is_exc and base_fc < 128 else base_fc

            start_address = None
            quantity = None

            if is_request:
                if i < len(raw_ref_nums) and raw_ref_nums[i].strip():
                    try:
                        start_address = int(raw_ref_nums[i].strip())
                    except ValueError:
                        pass

                if wire_fc in (1, 2):
                    if i < len(raw_bit_cnts) and raw_bit_cnts[i].strip():
                        try:
                            quantity = int(raw_bit_cnts[i].strip())
                        except ValueError:
                            pass
                elif wire_fc in (3, 4):
                    if i < len(raw_word_cnts) and raw_word_cnts[i].strip():
                        try:
                            quantity = int(raw_word_cnts[i].strip())
                        except ValueError:
                            pass
                elif wire_fc in (5, 6):
                    quantity = 1
                elif wire_fc == 15:
                    if i < len(raw_bit_cnts) and raw_bit_cnts[i].strip():
                        try:
                            quantity = int(raw_bit_cnts[i].strip())
                        except ValueError:
                            pass
                elif wire_fc == 16:
                    if i < len(raw_word_cnts) and raw_word_cnts[i].strip():
                        try:
                            quantity = int(raw_word_cnts[i].strip())
                        except ValueError:
                            pass

            group_key = (f"{epoch:.6f}", src_ip, dst_ip, src_port, dst_port)
            seq_order = group_counts[group_key]
            group_counts[group_key] += 1
            full_key = (*group_key, seq_order)

            tshark_frames[full_key] = ModbusFrameFields(
                frame_number=frame_num,
                is_request=is_request,
                trans_id=trans_id,
                unit_id=unit_id,
                func_code=wire_fc,
                start_address=start_address,
                quantity=quantity,
            )

    return tshark_frames


def compare_summary(pcap_path: str, tshark_bin: str, disable_tcp_seq_analysis: bool = False) -> None:
    """Execute summary comparative analysis and print detailed side-by-side metrics."""
    print("=" * 65)
    print("MODBUS PCAP COMPARISON: TSHARK vs. PROJECT PARSER (SUMMARY)")
    print("=" * 65)
    print(f"Input PCAP:      {pcap_path}")
    print(f"TShark Binary:   {tshark_bin}")
    print(f"TCP Sequence Analysis Disabled: {disable_tcp_seq_analysis}")

    tshark_pkts, tshark_fc_counts = run_tshark_summary(tshark_bin, pcap_path, disable_tcp_seq_analysis)

    stats = ParserStats()
    parsed_packets = list(stream_pcap(pcap_path, stats=stats))
    parser_fc_counts = Counter(p.function_code for p in parsed_packets)

    print("-" * 65)
    print("1. SUMMARY METRICS COMPARISON")
    print("-" * 65)
    print(f"Total Ethernet / IP Packets:           {stats.total_packets}")
    print(f"TShark Modbus-matched Packets:         {tshark_pkts}")
    print(f"Parser Port-502 TCP Packets:           {stats.port_502_packets}")
    print(f"Parser Successfully Decoded ADUs:      {stats.parsed_frames}")
    print(f"Parser Skipped Non-502 Packets:        {stats.skipped_non_502}")
    print(f"Parser Skipped Empty TCP Payloads:     {stats.skipped_empty_tcp_payload}")
    print(f"Parser Skipped Bad Protocol ID (!= 0): {stats.skipped_bad_protocol_id}")
    print(f"Parser Skipped Truncated / Split ADU:  {stats.skipped_truncated_adu}")

    print("-" * 65)
    print("2. FUNCTION CODE DISTRIBUTION COMPARISON")
    print("-" * 65)
    all_fcs = sorted(set(tshark_fc_counts.keys()) | set(parser_fc_counts.keys()))
    print(f"{'Function Code':<20} | {'TShark Count':<15} | {'Parser Count':<15} | {'Delta':<10}")
    print("-" * 65)
    for fc in all_fcs:
        desc = f"FC {fc:02d}" if fc < 128 else f"Exception ({fc})"
        t_cnt = tshark_fc_counts.get(fc, 0)
        p_cnt = parser_fc_counts.get(fc, 0)
        delta = p_cnt - t_cnt
        print(f"{desc:<20} | {t_cnt:<15} | {p_cnt:<15} | {delta:<10}")

    print("-" * 65)
    print("3. ARCHITECTURAL DIVERGENCE ACCOUNTING")
    print("-" * 65)
    if tshark_pkts == stats.parsed_frames:
        print("MATCH: 1:1 correspondence between TShark Modbus packets and Parser ADU frames.")
    else:
        print(f"DIVERGENCE EXPLANATION:")
        print(f"- TShark reports packet count: {tshark_pkts} network packet(s).")
        print(f"- Parser reports ADU count:    {stats.parsed_frames} Modbus ADU(s).")
        print("- Root cause: When multiple Modbus ADUs are encapsulated in a single TCP")
        print("  payload (e.g. 2 ADUs in 1 segment), TShark display filters count the parent")
        print("  TCP packet (1), while the streaming parser decodes and yields each discrete ADU.")
        print(f"- Total function codes decoded across both: TShark={sum(tshark_fc_counts.values())}, Parser={sum(parser_fc_counts.values())}")
    print("=" * 65)


def compare_field_level(pcap_path: str, tshark_bin: str, disable_tcp_seq_analysis: bool = False) -> None:
    """
    Executes deep field-level comparison between TShark and Project Parser by joining frames
    on key: (timestamp_us, src_ip, dst_ip, src_port, dst_port, seq_order).
    """
    print("\n" + "=" * 65)
    print("MODBUS PCAP COMPARISON: TSHARK vs. PROJECT PARSER (FIELD-LEVEL)")
    print("=" * 65)
    print(f"Input PCAP:      {pcap_path}")
    print(f"TShark Binary:   {tshark_bin}")
    print(f"TCP Sequence Analysis Disabled: {disable_tcp_seq_analysis}")

    tshark_frames = run_tshark_keyed_frames(tshark_bin, pcap_path, disable_tcp_seq_analysis)

    parser_frames: Dict[Tuple[str, str, str, int, int, int], any] = {}
    p_group_counts: Dict[Tuple[str, str, str, int, int], int] = defaultdict(int)

    for p in stream_pcap(pcap_path):
        epoch = round(p.timestamp, 6)
        group_key = (f"{epoch:.6f}", p.src_ip, p.dst_ip, p.src_port, p.dst_port)
        order = p_group_counts[group_key]
        p_group_counts[group_key] += 1
        full_key = (*group_key, order)
        parser_frames[full_key] = p

    common_keys = sorted(list(set(tshark_frames.keys()) & set(parser_frames.keys())))
    only_tshark = set(tshark_frames.keys()) - set(parser_frames.keys())
    only_parser = set(parser_frames.keys()) - set(tshark_frames.keys())

    print(f"Total TShark Frames Decoded: {len(tshark_frames)}")
    print(f"Total Parser Frames Decoded: {len(parser_frames)}")
    print(f"Total Frames Joined by Key:  {len(common_keys)}")
    if only_tshark:
        print(f"Frames only in TShark:       {len(only_tshark)}")
    if only_parser:
        print(f"Frames only in Parser:       {len(only_parser)}")
    print("-" * 65)

    mismatches_per_field = {
        "transaction_id": 0,
        "unit_id": 0,
        "function_code": 0,
        "start_address": 0,
        "quantity": 0,
    }
    mismatches: List[dict] = []

    for k in common_keys:
        tf = tshark_frames[k]
        pp = parser_frames[k]

        diffs = []
        if tf.trans_id != pp.transaction_id:
            mismatches_per_field["transaction_id"] += 1
            diffs.append(("transaction_id", tf.trans_id, pp.transaction_id))

        if tf.unit_id != pp.unit_id:
            mismatches_per_field["unit_id"] += 1
            diffs.append(("unit_id", tf.unit_id, pp.unit_id))

        if tf.func_code != pp.function_code:
            mismatches_per_field["function_code"] += 1
            diffs.append(("function_code", tf.func_code, pp.function_code))

        if pp.is_request and pp.function_code in (1, 2, 3, 4, 5, 6, 15, 16):
            if tf.start_address != pp.start_address:
                mismatches_per_field["start_address"] += 1
                diffs.append(("start_address", tf.start_address, pp.start_address))

            if tf.quantity != pp.quantity:
                mismatches_per_field["quantity"] += 1
                diffs.append(("quantity", tf.quantity, pp.quantity))

        if diffs:
            mismatches.append({
                "key": k,
                "tshark_frame_num": tf.frame_number,
                "diffs": diffs,
            })

    print(f"{'Field Name':<25} | {'Mismatches Count':<15}")
    print("-" * 65)
    for field_name, count in mismatches_per_field.items():
        print(f"{field_name:<25} | {count:<15}")

    print("-" * 65)
    total_mismatches = sum(mismatches_per_field.values())
    print(f"Total Field Mismatches: {total_mismatches}")

    if mismatches:
        print(f"\nFirst {min(5, len(mismatches))} Frame Mismatches in Full:")
        for m in mismatches[:5]:
            print(f"  Frame Key {m['key']} (TShark Frame {m['tshark_frame_num']}):")
            for field, t_val, p_val in m["diffs"]:
                print(f"    - {field}: TShark={t_val} vs Parser={p_val}")
    else:
        print("MATCH: 100% agreement across all compared fields.")
    print("=" * 65 + "\n")


def main():
    parser = argparse.ArgumentParser(description="Compare TShark vs Native Modbus Parser output.")
    parser.add_argument("pcap", help="Path to input .pcap file to analyze")
    parser.add_argument(
        "--mode",
        choices=["summary", "field", "both"],
        default="both",
        help="Comparison mode: 'summary', 'field', or 'both' (default: both)",
    )
    parser.add_argument(
        "--field-level",
        action="store_true",
        help="Shorthand flag to run field-level comparison mode",
    )
    args = parser.parse_args()

    if not os.path.isfile(args.pcap):
        print(f"Error: PCAP file not found: {args.pcap}", file=sys.stderr)
        sys.exit(1)

    tshark_bin = find_tshark_binary()
    if not tshark_bin:
        print("Error: tshark executable not found on PATH, TSHARK_PATH, or standard locations.", file=sys.stderr)
        print("tshark comparison: UNTESTED", file=sys.stderr)
        sys.exit(1)

    # Check preference: disable tcp sequence analysis if supported
    disable_seq = check_tshark_preference_supported(tshark_bin, "tcp.analyze_sequence_numbers")

    run_summary = args.mode in ("summary", "both") and not args.field_level
    run_field = args.mode in ("field", "both") or args.field_level

    if args.mode == "both":
        run_summary = True
        run_field = True

    if run_summary:
        compare_summary(args.pcap, tshark_bin, disable_tcp_seq_analysis=disable_seq)

    if run_field:
        compare_field_level(args.pcap, tshark_bin, disable_tcp_seq_analysis=disable_seq)


if __name__ == "__main__":
    main()
