"""
Task B.2: Key every ADU in both readers by:
  (flow, timestamp to microsecond, transaction id, FC, is_request)
for the top 5 worst files from B.1.

Candidate classes (defined BEFORE looking at output):
  1. recovered_1byte_write_request: FC 06 request assembled from 1-byte TCP segments
  2. request_assembled_from_skipped_segments: requests with FC != 6 assembled across TCP segments that fast_v1 skipped
  3. coalesced_retransmission: packets with is_retransmission == True
  4. length_inconsistent: anomaly frames flagged with length_inconsistent == True
  5. bad_protocol_or_flood_payload: frames assembled from flood payloads
  6. other: unexplained frames (must sum exactly)
"""

import sys
import os
from pathlib import Path
from collections import defaultdict, Counter

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from backend.parser.fast_reader import stream_pcap as stream_fast_v1
from backend.parser.assembler import stream_pcap_with_bytes

TOP5_FILES = [
    "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-6h_1.pcap",
    "captures1_v2/modbusQuery2Flooding/eth2dump-modbusQuery2Flooding30m-1h_1.pcap",
    "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-1h_1.pcap",
    "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS15m-6h_1.pcap",
    "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS15m-0,5h_1.pcap",
]

OUT_PATH = REPO_ROOT / "data/processed/task_b2_top5_classification.txt"


def make_key(p):
    ts_us = int(round(p.timestamp * 1e6))
    flow = (p.src_ip, p.src_port, p.dst_ip, p.dst_port)
    return (flow, ts_us, p.transaction_id, p.function_code, p.is_request)


def main():
    frazao_base = get_frazao_dir()
    lines = []
    lines.append("=" * 100)
    lines.append("TASK B.2: TOP 5 WORST FILES ADU CLASSIFICATION")
    lines.append("=" * 100)

    for rel_path in TOP5_FILES:
        full_path = frazao_base / rel_path
        pcap_name = Path(rel_path).name
        print(f"Processing {pcap_name}...", flush=True)

        # Baseline reader
        v1_keys = set()
        v1_count = 0
        for p in stream_fast_v1(str(full_path)):
            v1_count += 1
            v1_keys.add(make_key(p))

        # Assembler with raw bytes
        asm_pkts = []
        asm_count = 0
        for p, raw in stream_pcap_with_bytes(str(full_path)):
            asm_count += 1
            asm_pkts.append((p, raw, make_key(p)))

        # Find assembler-only
        asm_only = []
        for p, raw, k in asm_pkts:
            if k not in v1_keys:
                asm_only.append((p, raw, k))

        # Classify assembler-only
        classified = defaultdict(list)
        for p, raw, k in asm_only:
            if p.length_inconsistent:
                classified["length_inconsistent"].append((p, raw))
            elif p.is_retransmission:
                classified["coalesced_retransmission"].append((p, raw))
            elif p.function_code == 6 and p.is_request:
                classified["recovered_1byte_write_request"].append((p, raw))
            elif p.is_request and p.function_code != 6:
                classified["request_assembled_from_skipped_segments"].append((p, raw))
            else:
                classified["other"].append((p, raw))

        total_asm_only = len(asm_only)
        sum_classes = sum(len(v) for v in classified.values())

        lines.append(f"\nFILE: {pcap_name}")
        lines.append(f"  Baseline (fast_v1) ADUs: {v1_count}")
        lines.append(f"  Assembler ADUs:          {asm_count}")
        lines.append(f"  Assembler-only ADUs:     {total_asm_only}")
        lines.append(f"  ARITHMETIC CHECK: sum(classes) == total_asm_only: {sum_classes} == {total_asm_only} -> {sum_classes == total_asm_only}")
        lines.append("  Class breakdown:")
        for cname in ["recovered_1byte_write_request", "length_inconsistent", "coalesced_retransmission", "request_assembled_from_skipped_segments", "other"]:
            count = len(classified[cname])
            pct = (count / total_asm_only * 100.0) if total_asm_only > 0 else 0.0
            lines.append(f"    - {cname:<42}: {count:>6} ({pct:>5.1f}%)")

        # 10 raw examples per non-empty class
        for cname, items in classified.items():
            if not items:
                continue
            lines.append(f"\n  --- 10 Examples for class: {cname} (total {len(items)}) ---")
            lines.append(f"  {'#':<3} | {'Timestamp':<17} | {'Flow (src:sport -> dst:dport)':<42} | {'Len':>4} | {'Raw Hex'}")
            lines.append("  " + "-" * 95)
            for idx, (p, raw) in enumerate(items[:10], 1):
                flow_str = f"{p.src_ip}:{p.src_port}->{p.dst_ip}:{p.dst_port}"
                hex_str = raw.hex()
                if len(hex_str) > 36:
                    hex_str = hex_str[:36] + "..."
                lines.append(f"  {idx:<3} | {p.timestamp:<17.6f} | {flow_str:<42} | {len(raw):>4} | {hex_str}")

    out_text = "\n".join(lines)
    print(out_text)
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        f.write(out_text)
    print(f"\nWritten to {OUT_PATH}")


if __name__ == "__main__":
    main()
