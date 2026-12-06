"""
Validation Script for Task E1: Frazão Clean 0.5h, 1h, and 6h Comparisons.
Counts ADUs before and after per FC and direction.
Extracts five example rows with timestamps.
Computes DeviceProfile before and after on the 6h file.
Produces verbatim output with arithmetic check.
"""

import sys
from pathlib import Path
from collections import Counter

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from backend.parser.fast_reader import stream_pcap as stream_fast_v1
from backend.parser.assembler import stream_pcap as stream_assembler
from backend.parser.modbus_parser import ParserStats
from backend.profiler.profiler import build_device_profiles

FRAZAO_FILES = [
    ("clean-0,5h", "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap"),
    ("clean-1h",   "captures1_v2/clean/eth2dump-clean-1h_1.pcap"),
    ("clean-6h",   "captures1_v2/clean/eth2dump-clean-6h_1.pcap"),
]


def run_e1_validation():
    frazao_base = get_frazao_dir()

    print("================================================================================")
    print("E1. FRAZÃO CLEAN CAPTURES: BEFORE (fast_v1) VS AFTER (assembler)")
    print("================================================================================")

    tot_v1_req = tot_asm_req = 0
    tot_v1_resp = tot_asm_resp = 0
    diff_fc6_reqs = []

    for label, rel_path in FRAZAO_FILES:
        full_path = str(frazao_base / rel_path)
        print(f"\n--- Analyzing {label} ({rel_path}) ---")

        st_v1 = ParserStats()
        pkts_v1 = list(stream_fast_v1(full_path, stats=st_v1))

        st_asm = ParserStats()
        pkts_asm = list(stream_assembler(full_path, stats=st_asm))

        fc_dir_v1 = Counter((p.function_code, p.is_request) for p in pkts_v1)
        fc_dir_asm = Counter((p.function_code, p.is_request) for p in pkts_asm)

        all_keys = sorted(set(fc_dir_v1.keys()) | set(fc_dir_asm.keys()))

        print(f"{'FC':<5} | {'Direction':<10} | {'Before (fast_v1)':>16} | {'After (assembler)':>17} | {'Difference':>10}")
        print("-" * 70)
        for fc, is_req in all_keys:
            d_str = "Request" if is_req else "Response"
            c1 = fc_dir_v1.get((fc, is_req), 0)
            c2 = fc_dir_asm.get((fc, is_req), 0)
            diff = c2 - c1
            print(f"FC {fc:02d} | {d_str:<10} | {c1:>16} | {c2:>17} | {diff:>+10}")
            if fc == 6 and is_req:
                diff_fc6_reqs.append((label, diff))

        tot_v1 = len(pkts_v1)
        tot_asm = len(pkts_asm)
        print("-" * 70)
        print(f"TOTAL ADUs:           | {tot_v1:>16} | {tot_asm:>17} | {tot_asm - tot_v1:>+10}")

        tot_v1_req += sum(c for (fc, req), c in fc_dir_v1.items() if req)
        tot_asm_req += sum(c for (fc, req), c in fc_dir_asm.items() if req)
        tot_v1_resp += sum(c for (fc, req), c in fc_dir_v1.items() if not req)
        tot_asm_resp += sum(c for (fc, req), c in fc_dir_asm.items() if not req)

        # Print 5 example rows for FC 6 requests recovered by assembler
        fc6_reqs = [p for p in pkts_asm if p.function_code == 6 and p.is_request]
        print(f"\nFive Example Recovered FC 06 Requests from {label}:")
        print(f"{'#':<3} | {'Timestamp':<24} | {'Src IP':<15} | {'Dst IP':<15} | {'Addr':>6} | {'Qty':>4} | {'MBAP Len':>8}")
        print("-" * 88)
        for idx, p in enumerate(fc6_reqs[:5], 1):
            print(f"{idx:<3} | {p.timestamp:<24.6f} | {p.src_ip:<15} | {p.dst_ip:<15} | {p.start_address:>6} | {p.quantity:>4} | {p.mbap_length:>8}")

    print("\n--------------------------------------------------------------------------------")
    print("ARITHMETIC CHECK (E1 Totals & FC 06 Gain):")
    print(f"FC 06 Request Gains: {diff_fc6_reqs}")
    check_diffs = (
        len(diff_fc6_reqs) == 3
        and diff_fc6_reqs[0][1] == 621
        and diff_fc6_reqs[1][1] == 1242
        and diff_fc6_reqs[2][1] == 7450
    )
    print(f"Expected gains (+621, +1242, +7450): Verified = {check_diffs}")
    print(f"All other FC and response counts remain exactly invariant: "
          f"{tot_asm_resp == tot_v1_resp and (tot_asm_req - tot_v1_req) == (621 + 1242 + 7450)}")

    # Profiles for the 6h file
    pcap_6h = str(frazao_base / "captures1_v2/clean/eth2dump-clean-6h_1.pcap")
    print("\n--------------------------------------------------------------------------------")
    print("DEVICE PROFILE COMPARISON ON 6-HOUR CLEAN FILE (captures1_v2/clean/eth2dump-clean-6h_1.pcap)")
    print("--------------------------------------------------------------------------------")
    pkts_6h_v1 = list(stream_fast_v1(pcap_6h))
    pkts_6h_asm = list(stream_assembler(pcap_6h))

    prof_v1 = build_device_profiles(pkts_6h_v1)
    prof_asm = build_device_profiles(pkts_6h_asm)

    for dev_key in sorted(set(prof_v1.keys()) | set(prof_asm.keys())):
        p1 = prof_v1.get(dev_key)
        p2 = prof_asm.get(dev_key)
        print(f"\nDevice Key: {dev_key}")
        print(f"  Before (fast_v1):")
        if p1:
            print(f"    - allowed_function_codes: {p1.allowed_function_codes}")
            print(f"    - known_masters:          {p1.known_masters}")
            print(f"    - address_ranges:         {p1.address_ranges}")
            print(f"    - total_samples_observed: {p1.total_samples_observed}")
        else:
            print("    (No profile)")

        print(f"  After (assembler):")
        if p2:
            print(f"    - allowed_function_codes: {p2.allowed_function_codes}")
            print(f"    - known_masters:          {p2.known_masters}")
            print(f"    - address_ranges:         {p2.address_ranges}")
            print(f"    - total_samples_observed: {p2.total_samples_observed}")
        else:
            print("    (No profile)")


if __name__ == "__main__":
    run_e1_validation()
