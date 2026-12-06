"""
scripts/compute_section_h.py

Computes Section H (Stratified Byte-Level Recovery Verification):
- Stratum 1 (20 writes): eth2dump-clean-0,5h_1.pcap (seed 20261113)
- Stratum 2 (20 multi-segment writes): eth2dump-modbusQueryFlooding5m-0,5h_1.pcap
  strictly filtered to segment_count > 1 via stream_pcap_debug (seed 20261113)
- Stratum 3 (10 multi-segment writes): eth2dump-tcpSYNFloodDDoS30m-1h_1.pcap (seed 20261113)
- Also audits the prior unstratified QueryFlooding 20-write sample: counts how many were
  single-segment (segment_count == 1), from 172.27.224.50, and TID > 1.
- Runs batched TShark queries per file, aligns strictly by (4-tuple, first_seq), and checks all
  24 hex characters with exact == equality (target 50/50 or n/total computed).
Writes results/section_h_byte_recovery.json.
"""

import sys
import random
import subprocess
from pathlib import Path
from collections import defaultdict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from backend.parser.assembler import stream_pcap_debug
from scripts.common_audit import RESULTS_DIR, file_provenance, write_json

TSHARK = r"E:\Wireshark\tshark.exe"


def _signed_seq_diff(a: int, b: int) -> int:
    d = (a - b) & 0xFFFFFFFF
    if d >= 0x80000000:
        d -= 0x100000000
    return d


def tshark_assemble_12bytes(pcap_path: Path, samples: list) -> dict:
    """
    Runs ONE batched TShark call per pcap for the sampled 4-tuples, then reassembles
    exactly 12 bytes starting at each sample's first_seq.
    Returns dict {sample_idx: {"tshark_hex": str, "tshark_frames": [int, ...]}}.
    """
    unique_4tuples = sorted({
        (p.src_ip, p.src_port, p.dst_ip, p.dst_port)
        for p, _, _ in samples
    })
    clauses = [
        f"(ip.src == {sip} && tcp.srcport == {sp} && ip.dst == {dip} && tcp.dstport == {dp})"
        for sip, sp, dip, dp in unique_4tuples
    ]
    disp_filter = f"({' || '.join(clauses)}) && tcp.len > 0"
    cmd = [
        TSHARK, "-r", str(pcap_path),
        "-o", "tcp.desegment_tcp_streams:FALSE",
        "-Y", disp_filter,
        "-T", "fields",
        "-e", "frame.number",
        "-e", "ip.src",
        "-e", "tcp.srcport",
        "-e", "ip.dst",
        "-e", "tcp.dstport",
        "-e", "tcp.seq_raw",
        "-e", "tcp.payload",
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)

    segs_by_flow = defaultdict(list)
    for line in res.stdout.strip().splitlines():
        if not line:
            continue
        parts = line.split("\t")
        if len(parts) < 7:
            continue
        fn_s, sip, sp_s, dip, dp_s, seq_s, pld_hex = parts[:7]
        if not pld_hex:
            continue
        segs_by_flow[(sip, int(sp_s), dip, int(dp_s))].append(
            (int(fn_s), int(seq_s) & 0xFFFFFFFF, bytes.fromhex(pld_hex.strip().replace(":", "")))
        )

    out = {}
    for idx, (p, raw_adu, meta) in enumerate(samples):
        fkey = (p.src_ip, p.src_port, p.dst_ip, p.dst_port)
        first_seq = meta["first_seq"] & 0xFFFFFFFF
        first_fn = meta["first_frame_number"]
        end_fn = meta["end_frame_number"]

        # Filter segments in frame window around [first_fn, end_fn] to handle ephemeral port reuse
        flow_segs = segs_by_flow.get(fkey, [])
        # Prefer segments near [first_fn, end_fn]
        near_segs = [s for s in flow_segs if first_fn <= s[0] <= end_fn]
        if not near_segs:
            near_segs = flow_segs

        buf = bytearray()
        tsh_fns = []
        cur_seq = first_seq
        for fn, seg_seq, seg_bytes in near_segs:
            seg_len = len(seg_bytes)
            off = _signed_seq_diff(cur_seq, seg_seq)
            if 0 <= off < seg_len:
                take = seg_bytes[off:]
                buf.extend(take)
                tsh_fns.append(fn)
                cur_seq = (cur_seq + len(take)) & 0xFFFFFFFF
                if len(buf) >= 12:
                    break
        out[idx] = {
            "tshark_hex": bytes(buf[:12]).hex(),
            "tshark_frames": tsh_fns,
        }
    return out


def main():
    frazao_dir = get_frazao_dir()
    seed = 20261113

    strata_specs = [
        ("clean-0,5h (multi-seg)", "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap", 20, True),
        ("QueryFlooding 5m-0,5h (multi-seg)", "captures1_v2/modbusQueryFlooding/eth2dump-modbusQueryFlooding5m-0,5h_1.pcap", 20, True),
        ("tcpSYNFloodDDoS 30m-1h (multi-seg)", "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-1h_1.pcap", 10, True),
    ]

    strata_summaries = []
    all_rows = []
    total_sampled = 0
    total_exact_matches = 0
    prior_qf_audit = None

    for stratum_name, rel_path, target_n, require_multi in strata_specs:
        pcap_path = frazao_dir / rel_path
        print(f"Section H: scanning {rel_path}...", flush=True)
        all_fc6 = [
            (p, raw, meta)
            for p, raw, meta in stream_pcap_debug(str(pcap_path))
            if (not p.is_retransmission) and (not p.length_inconsistent) and p.function_code == 6 and p.is_request
        ]
        multi_fc6 = [item for item in all_fc6 if item[2]["segment_count"] > 1]

        if "QueryFlooding" in stratum_name:
            # Audit the prior unstratified random.Random(20261113).sample(all_fc6, 20)
            old_sample = random.Random(seed).sample(all_fc6, min(20, len(all_fc6)))
            n_single = sum(1 for _, _, m in old_sample if m["segment_count"] == 1)
            n_multi = sum(1 for _, _, m in old_sample if m["segment_count"] > 1)
            n_flood_ip = sum(1 for p, _, _ in old_sample if p.src_ip == "172.27.224.50")
            n_tid_gt_1 = sum(1 for p, _, _ in old_sample if p.transaction_id > 1)
            n_single_flood_ip = sum(
                1 for p, _, m in old_sample if m["segment_count"] == 1 and p.src_ip == "172.27.224.50"
            )
            prior_qf_audit = {
                "total_all_fc6_requests": len(all_fc6),
                "total_multi_seg_fc6_requests": len(multi_fc6),
                "old_sample_size": len(old_sample),
                "single_seg_count": n_single,
                "multi_seg_count": n_multi,
                "from_172_27_224_50_count": n_flood_ip,
                "single_seg_from_172_27_224_50_count": n_single_flood_ip,
                "tid_gt_1_count": n_tid_gt_1,
            }
            print("  Prior QueryFlooding sample audit:", prior_qf_audit, flush=True)

        pool = multi_fc6 if require_multi else all_fc6
        n_pick = min(target_n, len(pool))
        sampled = random.Random(seed).sample(pool, n_pick)
        print(f"  Pool={len(pool)} (of {len(all_fc6)} total FC6 writes), sampled={n_pick}; running TShark...", flush=True)

        tsh_map = tshark_assemble_12bytes(pcap_path, sampled)
        stratum_matches = 0
        for idx, (p, raw_adu, meta) in enumerate(sampled):
            asm_hex = raw_adu.hex()
            tsh_info = tsh_map[idx]
            tsh_hex = tsh_info["tshark_hex"]
            exact_eq = (len(asm_hex) == 24 and len(tsh_hex) == 24 and asm_hex == tsh_hex)
            if exact_eq:
                stratum_matches += 1
            all_rows.append({
                "stratum": stratum_name,
                "rel_path": rel_path,
                "idx_in_stratum": idx + 1,
                "first_frame_number": meta["first_frame_number"],
                "end_frame_number": meta["end_frame_number"],
                "segment_count": meta["segment_count"],
                "first_seq": meta["first_seq"],
                "ts": p.timestamp,
                "flow": f"{p.src_ip}:{p.src_port}->{p.dst_ip}:{p.dst_port}",
                "tid": p.transaction_id,
                "asm_hex": asm_hex,
                "tshark_hex": tsh_hex,
                "exact_24hex_match": exact_eq,
            })

        total_sampled += n_pick
        total_exact_matches += stratum_matches
        strata_summaries.append({
            "stratum": stratum_name,
            "provenance": file_provenance(pcap_path, rel_path=rel_path),
            "total_fc6_writes": len(all_fc6),
            "multi_segment_fc6_writes": len(multi_fc6),
            "requested_n": target_n,
            "sampled_n": n_pick,
            "exact_matches": stratum_matches,
        })

    out = {
        "seed": seed,
        "tshark_binary": TSHARK,
        "tshark_cmd_template": "E:\\Wireshark\\tshark.exe -r <pcap> -o tcp.desegment_tcp_streams:FALSE -Y \"(<4-tuple_disjunct>) && tcp.len > 0\" -T fields -e frame.number -e ip.src -e tcp.srcport -e ip.dst -e tcp.dstport -e tcp.seq_raw -e tcp.payload",
        "strata": strata_summaries,
        "prior_query_flooding_sample_audit": prior_qf_audit,
        "rows": all_rows,
        "total_sampled": total_sampled,
        "total_exact_matches": total_exact_matches,
        "all_match": (total_sampled == 50 and total_exact_matches == total_sampled),
    }

    out_path = RESULTS_DIR / "section_h_byte_recovery.json"
    write_json(out_path, out)
    print(f"Section H written to {out_path}: {total_exact_matches}/{total_sampled} exact 24-hex matches", flush=True)


if __name__ == "__main__":
    main()
