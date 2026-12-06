"""
scripts/compute_section_h_small.py

Computes Section H (Small Item 1):
- Breaks down all FC 6 ADUs in captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-6h_1.pcap
  under both fast_v1 and assembler by (is_request, src_ip, is_retransmission, length_inconsistent),
  reconciling 109 (fast_v1 total FC 6 = 106 responses + 3 retransmitted single-segment requests)
  vs 106 (true FC 6 responses from server 172.27.224.250).
Writes results/section_h_small.json.
"""

import sys
from collections import Counter
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.parser.assembler import stream_pcap_debug
from backend.parser.fast_reader import stream_pcap as stream_fast_v1
from backend.paths import get_frazao_dir
from scripts.common_audit import RESULTS_DIR, file_provenance, write_json


def main():
    fz_dir = get_frazao_dir()
    rel = "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-6h_1.pcap"
    pcap_path = fz_dir / rel

    v1_bkd = Counter()
    for p in stream_fast_v1(str(pcap_path)):
        if p.function_code == 6:
            key = (bool(p.is_request), p.src_ip, bool(p.is_retransmission), bool(p.length_inconsistent))
            v1_bkd[key] += 1

    asm_bkd = Counter()
    retx_req_examples = []
    resp_examples = []
    for p, raw_adu, meta in stream_pcap_debug(str(pcap_path)):
        if p.function_code == 6:
            key = (bool(p.is_request), p.src_ip, bool(p.is_retransmission), bool(p.length_inconsistent))
            asm_bkd[key] += 1
            if p.is_request and p.is_retransmission and len(retx_req_examples) < 5:
                retx_req_examples.append({
                    "frame_number": int(meta["end_frame_number"]),
                    "ts": float(p.timestamp),
                    "src": f"{p.src_ip}:{p.src_port}",
                    "dst": f"{p.dst_ip}:{p.dst_port}",
                    "tid": int(p.transaction_id),
                    "fc": int(p.function_code),
                    "segments": int(meta["segment_count"]),
                })
            elif (not p.is_request) and len(resp_examples) < 3:
                resp_examples.append({
                    "frame_number": int(meta["end_frame_number"]),
                    "ts": float(p.timestamp),
                    "src": f"{p.src_ip}:{p.src_port}",
                    "dst": f"{p.dst_ip}:{p.dst_port}",
                    "tid": int(p.transaction_id),
                    "fc": int(p.function_code),
                })

    def _rows(cnt_map):
        rows = []
        for (is_req, sip, is_retx, is_li), cnt in sorted(cnt_map.items()):
            rows.append({
                "direction": "request" if is_req else "response",
                "src_ip": sip,
                "is_retransmission": is_retx,
                "length_inconsistent": is_li,
                "count": int(cnt),
            })
        return rows

    v1_rows = _rows(v1_bkd)
    asm_rows = _rows(asm_bkd)
    v1_tot = sum(r["count"] for r in v1_rows)
    asm_tot = sum(r["count"] for r in asm_rows)
    v1_resp = sum(r["count"] for r in v1_rows if r["direction"] == "response")
    asm_resp = sum(r["count"] for r in asm_rows if r["direction"] == "response")
    assert v1_tot == 109 and v1_resp == 106 and asm_resp == 106

    out = {
        "provenance": file_provenance(pcap_path, rel_path=rel),
        "fast_v1_fc6_total": v1_tot,
        "fast_v1_fc6_responses": v1_resp,
        "assembler_fc6_total": asm_tot,
        "assembler_fc6_responses": asm_resp,
        "fast_v1_breakdown": v1_rows,
        "assembler_breakdown": asm_rows,
        "v1_retx_request_examples": retx_req_examples,
        "fc6_response_examples": resp_examples,
    }
    out_path = RESULTS_DIR / "section_h_small.json"
    write_json(out_path, out)
    print(f"Section H small written to {out_path}: v1={v1_tot} (resp={v1_resp}), asm={asm_tot} (resp={asm_resp})")


if __name__ == "__main__":
    main()
