"""
Extracts:
1. The 7 'other' frames in Query2Flooding 15m-1h
2. The 14 'retx' frames in clean-6h
3. The 17 'retx' frames in QueryFlooding 5m-0,5h
With file, timestamp, flow, FC, transaction id, and raw bytes.
"""

import sys
import struct
from pathlib import Path
from collections import defaultdict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from backend.parser.assembler import stream_pcap_with_bytes
from scripts.tshark_validation_redone import extract_tshark_frames

OUT_PATH = REPO_ROOT / "data/processed/task_d_special_frames.txt"


def evaluate_target(rel_path, label):
    frazao_base = get_frazao_dir()
    pcap_path = str(frazao_base / rel_path)

    # Extract tshark frames (reassembly ON)
    t_frames, _ = extract_tshark_frames(pcap_path, desegment=True)

    # Extract assembler frames with raw bytes
    flow_ordinals = defaultdict(int)
    results = []

    for p, raw in stream_pcap_with_bytes(pcap_path):
        ts_us = f"{p.timestamp:.6f}"
        base_key = (ts_us, p.src_ip, p.src_port, p.dst_ip, p.dst_port)
        ord_val = flow_ordinals[base_key]
        flow_ordinals[base_key] += 1
        ukey = (*base_key, ord_val)

        if ukey not in t_frames:
            # Only-assembler frame
            is_retx = p.is_retransmission
            is_fc6_write = (p.function_code == 6 and p.is_request)
            is_li = p.length_inconsistent

            cname = "other"
            if is_retx:
                cname = "retransmission"
            elif is_li:
                cname = "length_inconsistent"
            elif is_fc6_write:
                cname = "recovered_1byte_writes"

            results.append({
                "label": label,
                "file": Path(rel_path).name,
                "ts": p.timestamp,
                "flow": f"{p.src_ip}:{p.src_port}->{p.dst_ip}:{p.dst_port}",
                "tid": p.transaction_id,
                "fc": p.function_code,
                "is_req": p.is_request,
                "is_retx": p.is_retransmission,
                "cname": cname,
                "raw_hex": raw.hex(),
                "len": len(raw),
            })

    return results


def main():
    lines = []
    lines.append("=" * 100)
    lines.append("TASK D.2: SPECIAL ONLY-ASSEMBLER FRAMES (7 OTHER, 14 RETX, 17 RETX)")
    lines.append("=" * 100)

    # 1. Clean-6h (expect 14 retx)
    print("Evaluating clean-6h...", flush=True)
    clean6h_res = evaluate_target("captures1_v2/clean/eth2dump-clean-6h_1.pcap", "Frazao clean-6h")
    clean6h_retx = [r for r in clean6h_res if r["cname"] == "retransmission"]
    lines.append(f"\n--- Clean-6h: 14 Retransmission Frames (Found: {len(clean6h_retx)}) ---")
    hdr = f"{'#':<3} | {'Timestamp':<17} | {'Flow':<42} | {'TID':>5} | {'FC':>3} | {'Len':>3} | {'Hex'}"
    lines.append(hdr)
    lines.append("-" * len(hdr))
    for idx, r in enumerate(clean6h_retx, 1):
        lines.append(f"{idx:<3} | {r['ts']:<17.6f} | {r['flow']:<42} | {r['tid']:>5} | {r['fc']:>3} | {r['len']:>3} | {r['raw_hex']}")

    # 2. QueryFlooding 5m-0,5h (expect 17 retx)
    print("Evaluating QueryFlooding 5m-0,5h...", flush=True)
    qf_res = evaluate_target("captures1_v2/modbusQueryFlooding/eth2dump-modbusQueryFlooding5m-0,5h_1.pcap", "QueryFlooding 5m-0,5h")
    qf_retx = [r for r in qf_res if r["cname"] == "retransmission"]
    lines.append(f"\n--- QueryFlooding 5m-0,5h: 17 Retransmission Frames (Found: {len(qf_retx)}) ---")
    lines.append(hdr)
    lines.append("-" * len(hdr))
    for idx, r in enumerate(qf_retx, 1):
        lines.append(f"{idx:<3} | {r['ts']:<17.6f} | {r['flow']:<42} | {r['tid']:>5} | {r['fc']:>3} | {r['len']:>3} | {r['raw_hex']}")

    # 3. Query2Flooding 15m-1h (expect 7 other)
    print("Evaluating Query2Flooding 15m-1h...", flush=True)
    q2f_res = evaluate_target("captures1_v2/modbusQuery2Flooding/eth2dump-modbusQuery2Flooding15m-1h_1.pcap", "Query2Flooding 15m-1h")
    q2f_other = [r for r in q2f_res if r["cname"] == "other"]
    lines.append(f"\n--- Query2Flooding 15m-1h: 7 Other Frames (Found: {len(q2f_other)}) ---")
    lines.append(hdr)
    lines.append("-" * len(hdr))
    for idx, r in enumerate(q2f_other, 1):
        lines.append(f"{idx:<3} | {r['ts']:<17.6f} | {r['flow']:<42} | {r['tid']:>5} | {r['fc']:>3} | {r['len']:>3} | {r['raw_hex']}")

    out_text = "\n".join(lines)
    print(out_text)
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        f.write(out_text)
    print(f"\nWritten to {OUT_PATH}")


if __name__ == "__main__":
    main()
