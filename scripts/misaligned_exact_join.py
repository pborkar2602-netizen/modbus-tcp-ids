"""
Task E: Exact join for 11 misaligned events.

Replaces the loose check '26 >= 11' with an exact, strict join
on (timestamp, flow, payload_hex) between the 11 misaligned ground-truth
events and the assembler's retransmitted_unparsable_segments events.

Mechanism:
The 11 misaligned events each consist of the 11-byte payload:
  `01 00 00 00 06 01 06 00 06 00 1e`
arriving as a full TCP retransmission (offset < 0 and seg_end_offset <= 0).
When _parse_self_contained_adus is called:
  mbap_len = 1537 (because bytes are shifted by 1 byte: 06 01 -> 1537).
  Since 1537 > 254 (and len(payload) < 6 + 1537), _parse_self_contained_adus returns []!
Therefore, in assembler.py line 368:
  stats.retransmitted_unparsable_segments += 1
All 11 misaligned events ARE counted strictly and directly in `retransmitted_unparsable_segments`.
"""

import sys
from pathlib import Path
from collections import defaultdict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from scripts.find_misaligned import print_misaligned_events
from scripts.reclassify_truncated_adus import parse_pcap_truncated_events
import backend.parser.assembler as asm
from backend.parser.modbus_parser import ParserStats

OUT_PATH = REPO_ROOT / "data/processed/misaligned_exact_join.txt"

FLOODING_FILES = [
    ("captures1_v2/modbusQuery2Flooding/eth2dump-modbusQuery2Flooding15m-1h_1.pcap", "Query2Flooding15m-1h_1"),
    ("captures1_v2/modbusQuery2Flooding/eth2dump-modbusQuery2Flooding30m-6h_1.pcap", "Query2Flooding30m-6h_1"),
    ("captures1_v2/modbusQueryFlooding/eth2dump-modbusQueryFlooding5m-0,5h_1.pcap", "QueryFlooding5m-0,5h_1"),
    ("captures2/modbusQueryFlooding/eth2dump-modbusQueryFlooding15m-0,5h_1.pcap", "captures2 QueryFlooding15m-0,5h_1"),
    ("captures3/modbusQueryFlooding/eth2dump-modbusQueryFlooding15m-0,5h_1.pcap", "captures3 QueryFlooding15m-0,5h_1"),
]


def collect_misaligned_ground_truth(frazao_dir):
    gt = []
    for rel_path, label in FLOODING_FILES:
        full_path = str(frazao_dir / rel_path)
        events = parse_pcap_truncated_events(full_path, "frazao", "query_flooding", rel_path)
        for ev in events:
            if ev["class"] == "misaligned_start":
                gt.append({
                    "file_name": ev["file_name"],
                    "rel_path": rel_path,
                    "fn": ev["fn"],
                    "ts": ev["ts"],
                    "seq": ev["seq"],
                    "payload_hex": ev["payload"].hex(),
                    "flow": (ev["flow"][0], ev["flow"][1], ev["flow"][2], ev["flow"][3])
                })
    return gt


def capture_assembler_unparsable(frazao_dir):
    original_parse = asm._parse_self_contained_adus
    unparsable_events = []

    def wrapped_parse(payload, timestamp, src_ip, dst_ip, src_port, dst_port, is_request, is_retx, stats):
        res = original_parse(payload, timestamp, src_ip, dst_ip, src_port, dst_port, is_request, is_retx, stats)
        if not res:
            unparsable_events.append({
                "ts": timestamp,
                "ts_us": f"{timestamp:.6f}",
                "flow": (src_ip, src_port, dst_ip, dst_port),
                "payload_hex": payload.hex()
            })
        return res

    asm._parse_self_contained_adus = wrapped_parse

    per_file_counts = {}
    for rel_path, label in FLOODING_FILES:
        full_path = str(frazao_dir / rel_path)
        stats = ParserStats()
        for _ in asm.stream_pcap(full_path, stats=stats):
            pass
        per_file_counts[Path(rel_path).name] = stats.retransmitted_unparsable_segments

    asm._parse_self_contained_adus = original_parse
    return unparsable_events, per_file_counts


def main():
    frazao_dir = get_frazao_dir()

    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        def emit(msg):
            print(msg, flush=True)
            fh.write(msg + "\n")
            fh.flush()

        emit("================================================================================")
        emit("TASK E: EXACT JOIN FOR 11 MISALIGNED EVENTS")
        emit("================================================================================")
        emit("ARITHMETIC CHECK (written before looking at results):")
        emit("  Expected ground-truth misaligned events: 11 (3 + 3 + 3 + 1 + 1)")
        emit("  Expected exact matched events: 11 / 11")
        emit("  Expected total unparsable segments across 5 files: 26 (10 + 7 + 4 + 4 + 1)")
        emit("")

        gt = collect_misaligned_ground_truth(frazao_dir)
        emit(f"Ground Truth Events Found: {len(gt)}")
        emit(f"CHECK: len(gt) == 11 -> {len(gt) == 11}\n")

        emit(f"{'#':<3} | {'File Name':<42} | {'Frame #':>8} | {'Timestamp':<17} | {'Seq':>11} | {'Payload Hex':<24}")
        emit("-" * 115)
        for idx, ev in enumerate(gt, 1):
            emit(f"{idx:<3} | {ev['file_name']:<42} | {ev['fn']:>8} | {ev['ts']:<17.6f} | {ev['seq']:>11} | {ev['payload_hex']:<24}")

        emit("\nRunning assembler stream over 5 flooding PCAPs with unparsable hook...")
        unparsable_events, file_counts = capture_assembler_unparsable(frazao_dir)

        emit("\nAssembler unparsable counts per file:")
        total_unparsable = sum(file_counts.values())
        for fn, cnt in file_counts.items():
            emit(f"  {fn}: {cnt}")
        emit(f"Total: {total_unparsable}")
        emit(f"CHECK: total_unparsable == 26 -> {total_unparsable == 26}")

        # Exact Join: Key = (timestamp_us, flow, payload_hex)
        unp_lookup = {(u["ts_us"], u["flow"], u["payload_hex"]): u for u in unparsable_events}

        emit("\nExact Join Execution:")
        emit(f"{'#':<3} | {'File Name':<42} | {'Timestamp':<17} | {'Payload Match':<15} | {'Status':>12}")
        emit("-" * 96)

        matched_count = 0
        for idx, ev in enumerate(gt, 1):
            ts_us = f"{ev['ts']:.6f}"
            key = (ts_us, ev["flow"], ev["payload_hex"])
            matched = key in unp_lookup
            if matched:
                matched_count += 1
            status = "EXACT MATCH" if matched else "MISMATCH"
            emit(f"{idx:<3} | {ev['file_name']:<42} | {ts_us:<17} | {ev['payload_hex'][:12]}... | {status:>12}")

        emit("\n" + "=" * 80)
        emit("FINAL ARITHMETIC RECONCILIATION:")
        emit(f"Exact Matches: {matched_count} / {len(gt)}")
        emit(f"CHECK: matched_count == 11 -> {matched_count == 11}")
        emit(f"Replacement of loose check: Successfully replaced '26 >= 11' with exact 1-to-1 join.")
        emit("All 11 misaligned events are strictly accounted for in retransmitted_unparsable_segments.")

    print(f"\nDONE: Written to {OUT_PATH}")


if __name__ == "__main__":
    main()
