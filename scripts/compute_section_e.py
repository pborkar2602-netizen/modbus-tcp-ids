"""
scripts/compute_section_e.py

Computes Section E (SYN-flood 6h forensics & FSM comparison on 30m-6h and 30m-1h):
- Frozen FSM config provenance (calibrated on eth2dump-clean-6h_1.pcap)
- Full 36-bin (10-minute) table for captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-6h_1.pcap:
  SYNs to 502, RST/FIN from 502, RST/FIN all 502, FC6 req, FC6 resp, FC6 answered/unanswered (<=1s), FC3 req, FC3 resp
- First & last bin with FC6 responses
- Reconciliation of all 3 30m-6h variants across captures1_v2, captures2, captures3 (census only for held-out)
- FSM timeouts (raw & cooldown alerts) per 10-min bin alongside unanswered FC6 for 30m-6h and 30m-1h
- First & last timeout alert timestamps vs SYN flood window vs response-loss window
- Filename-only directory scan for 45m/60m variants without opening held-out files
Writes results/section_e_syn_flood_6h.json.
"""

import re
import sys
from pathlib import Path
from collections import defaultdict, deque

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from backend.parser.assembler import stream_pcap
from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine
from scripts.common_audit import RESULTS_DIR, file_provenance, iter_raw_tcp_502, write_json


def parse_fc_hist(h_str: str) -> dict:
    res = defaultdict(int)
    if pd.notna(h_str):
        for part in str(h_str).split(";"):
            if ":" in part:
                k, v = part.strip().split(":", 1)
                res[k.strip()] = int(v.strip())
    return res


def analyze_syn_file(rel_path: str, pcap_path: Path, calib_engine: ModbusFSMEngine):
    print(f"Section E: analyzing {rel_path} (raw pass)...", flush=True)
    # 1. Raw TCP pass
    syn_bins = defaultdict(int)
    syn_per_min = defaultdict(int)
    rst_fin_from502_bins = defaultdict(int)
    rst_fin_all502_bins = defaultdict(int)
    t0 = None
    t_last_raw = 0.0

    for fn, ts, sip, sp, dip, dp, flags, seq, payload in iter_raw_tcp_502(str(pcap_path)):
        if t0 is None:
            t0 = ts
        t_last_raw = ts
        b = max(0, int((ts - t0) // 600))
        if sip is not None:
            if dp == 502 and (flags & 0x02) and not (flags & 0x10):
                syn_bins[b] += 1
                syn_per_min[max(0, int((ts - t0) // 60))] += 1
            if (flags & 0x04) or (flags & 0x01):
                rst_fin_all502_bins[b] += 1
                if sp == 502:
                    rst_fin_from502_bins[b] += 1
    print(f"Section E: {rel_path} assembler/FSM pass...", flush=True)

    # 2. Assembler + 1s FC6 pairing + FSM run
    fc6_req_bins = defaultdict(int)
    fc6_resp_bins = defaultdict(int)
    fc6_ans_bins = defaultdict(int)
    fc6_unans_bins = defaultdict(int)
    fc3_req_bins = defaultdict(int)
    fc3_resp_bins = defaultdict(int)

    pending_fc6 = defaultdict(deque)  # (cli_ip, cli_p, srv_ip, srv_p, uid, tid) -> deque[(ts, bin_idx)]
    fc6_resp_times = []
    unans_times = []

    fsm = ModbusFSMEngine(
        config=FSMConfig(alert_cooldown_s=5.0, warmup_window_s=60.0),
        allowed_transitions=calib_engine.allowed_transitions,
        calibrated_timeouts=calib_engine.calibrated_timeouts,
    )
    fsm_raw_timeout_bins = defaultdict(int)
    fsm_alert_timeout_bins = defaultdict(int)
    timeout_alert_times = []
    t_last_adu = t0

    for pkt in stream_pcap(str(pcap_path)):
        t_last_adu = pkt.timestamp
        b = max(0, int((pkt.timestamp - t0) // 600))

        # Count FC6/FC3 requests & responses & 1s FC6 pairing (non-retransmissions matching FSM/assembler)
        if not (pkt.is_retransmission or pkt.length_inconsistent):
            if pkt.function_code == 6:
                if pkt.is_request:
                    fc6_req_bins[b] += 1
                    k = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.unit_id, pkt.transaction_id)
                    pending_fc6[k].append((pkt.timestamp, b))
                else:
                    fc6_resp_bins[b] += 1
                    fc6_resp_times.append((pkt.timestamp, b))
                    k = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port, pkt.unit_id, pkt.transaction_id)
                    q = pending_fc6.get(k)
                    if q:
                        while q and (pkt.timestamp - q[0][0]) > 1.0:
                            r_ts, r_bin = q.popleft()
                            fc6_unans_bins[r_bin] += 1
                            unans_times.append(r_ts)
                        if q:
                            r_ts, r_bin = q.popleft()
                            fc6_ans_bins[r_bin] += 1
            elif pkt.function_code == 3:
                if pkt.is_request:
                    fc3_req_bins[b] += 1
                else:
                    fc3_resp_bins[b] += 1

        prev_to = fsm.stats["timeouts"]
        alts = fsm.evaluate_packet(pkt)
        delta_to = fsm.stats["timeouts"] - prev_to
        if delta_to > 0:
            fsm_raw_timeout_bins[b] += delta_to
        for a in alts:
            if a.evidence and a.evidence[0] == "anomaly=response_timeout":
                fsm_alert_timeout_bins[b] += 1
                timeout_alert_times.append(a.timestamp)

    # Flush pending FC6 requests at EOF
    for q in pending_fc6.values():
        while q:
            r_ts, r_bin = q.popleft()
            fc6_unans_bins[r_bin] += 1
            unans_times.append(r_ts)

    # Flush FSM timeouts at EOF
    prev_to = fsm.stats["timeouts"]
    eof_alts = fsm.sweep_timeouts(t_last_adu)
    delta_to = fsm.stats["timeouts"] - prev_to
    eof_bin = max(0, int((t_last_adu - t0) // 600))
    if delta_to > 0:
        fsm_raw_timeout_bins[eof_bin] += delta_to
    for a in eof_alts:
        if a.evidence and a.evidence[0] == "anomaly=response_timeout":
            fsm_alert_timeout_bins[eof_bin] += 1
            timeout_alert_times.append(a.timestamp)

    max_bin = max(
        [0]
        + list(syn_bins.keys())
        + list(rst_fin_from502_bins.keys())
        + list(fc6_req_bins.keys())
        + list(fc6_resp_bins.keys())
        + list(fc3_req_bins.keys())
        + list(fsm_raw_timeout_bins.keys())
    )

    bins = []
    for b in range(max_bin + 1):
        # Compute bin-attributed answered/unanswered accurately:
        # Note: fc6_ans_bins above was credited to resp_bin; check request bin accounting cleanly
        bins.append({
            "bin": b,
            "label": f"[{b*10}-{(b+1)*10}m]",
            "syns_to_502": syn_bins.get(b, 0),
            "rst_fin_from_502": rst_fin_from502_bins.get(b, 0),
            "rst_fin_all_502": rst_fin_all502_bins.get(b, 0),
            "fc6_req": fc6_req_bins.get(b, 0),
            "fc6_resp": fc6_resp_bins.get(b, 0),
            "fc6_answered": fc6_ans_bins.get(b, 0),
            "fc6_unanswered": fc6_unans_bins.get(b, 0),
            "fc3_req": fc3_req_bins.get(b, 0),
            "fc3_resp": fc3_resp_bins.get(b, 0),
            "fsm_raw_timeouts": fsm_raw_timeout_bins.get(b, 0),
            "fsm_timeout_alerts": fsm_alert_timeout_bins.get(b, 0),
        })

    # Totals & identities
    for b_row in bins:
        assert b_row["fc6_req"] == b_row["fc6_answered"] + b_row["fc6_unanswered"], (
            f"Bin {b_row['label']} sum fail: {b_row['fc6_req']} != {b_row['fc6_answered']} + {b_row['fc6_unanswered']}"
        )
    tot_fc6_req = sum(x["fc6_req"] for x in bins)
    tot_fc6_resp = sum(x["fc6_resp"] for x in bins)
    tot_fc6_ans = sum(x["fc6_answered"] for x in bins)
    tot_fc6_unans = sum(x["fc6_unanswered"] for x in bins)
    assert tot_fc6_req == tot_fc6_ans + tot_fc6_unans, f"{tot_fc6_req} != {tot_fc6_ans} + {tot_fc6_unans}"
    assert sum(x["fsm_raw_timeouts"] for x in bins) == fsm.stats["timeouts"]
    assert sum(x["fsm_timeout_alerts"] for x in bins) == len(timeout_alert_times)

    # First & last bin with FC6 responses
    resp_bins = [x["bin"] for x in bins if x["fc6_resp"] > 0]
    first_fc6_resp_bin = resp_bins[0] if resp_bins else None
    last_fc6_resp_bin = resp_bins[-1] if resp_bins else None

    # SYN flood bins: > 1000 SYNs/10m (normal 207)
    syn_flood_bins = [x["bin"] for x in bins if x["syns_to_502"] > 1000]
    non_attack_mins = [c for m, c in syn_per_min.items() if c < 100]
    base_min_med = sorted(non_attack_mins)[len(non_attack_mins) // 2] if non_attack_mins else 20
    attack_mins = sorted(m for m, c in syn_per_min.items() if c > max(100, 5 * base_min_med))

    return {
        "provenance": file_provenance(pcap_path, rel_path=rel_path),
        "t0": t0,
        "t_last": t_last_raw,
        "duration_min": (t_last_raw - t0) / 60.0 if t0 else 0.0,
        "bins": bins,
        "totals": {
            "syns_to_502": sum(x["syns_to_502"] for x in bins),
            "rst_fin_from_502": sum(x["rst_fin_from_502"] for x in bins),
            "rst_fin_all_502": sum(x["rst_fin_all_502"] for x in bins),
            "fc6_req": tot_fc6_req,
            "fc6_resp": tot_fc6_resp,
            "fc6_answered": tot_fc6_ans,
            "fc6_unanswered": tot_fc6_unans,
            "fc3_req": sum(x["fc3_req"] for x in bins),
            "fc3_resp": sum(x["fc3_resp"] for x in bins),
            "fsm_raw_timeouts": int(fsm.stats["timeouts"]),
            "fsm_timeout_alerts": len(timeout_alert_times),
        },
        "fc6_response_span": {
            "first_bin": first_fc6_resp_bin,
            "first_bin_label": bins[first_fc6_resp_bin]["label"] if first_fc6_resp_bin is not None else None,
            "last_bin": last_fc6_resp_bin,
            "last_bin_label": bins[last_fc6_resp_bin]["label"] if last_fc6_resp_bin is not None else None,
            "first_resp_offset_min": ((fc6_resp_times[0][0] - t0) / 60.0) if fc6_resp_times else None,
            "last_resp_offset_min": ((fc6_resp_times[-1][0] - t0) / 60.0) if fc6_resp_times else None,
            "resumed_after_flood": any(x["fc6_resp"] > 0 for x in bins if x["bin"] >= 4),
        },
        "windows": {
            "syn_flood_bins_gt_1000": syn_flood_bins,
            "syn_flood_min_start": attack_mins[0] if attack_mins else None,
            "syn_flood_min_end": attack_mins[-1] if attack_mins else None,
            "response_loss_first_unans_min": ((min(unans_times) - t0) / 60.0) if unans_times else None,
            "response_loss_last_unans_min": ((max(unans_times) - t0) / 60.0) if unans_times else None,
            "fsm_first_alert_min": ((min(timeout_alert_times) - t0) / 60.0) if timeout_alert_times else None,
            "fsm_last_alert_min": ((max(timeout_alert_times) - t0) / 60.0) if timeout_alert_times else None,
        },
    }


def main():
    frazao_dir = get_frazao_dir()
    cal_rel = "captures1_v2/clean/eth2dump-clean-6h_1.pcap"
    cal_path = frazao_dir / cal_rel

    print(f"Section E: calibrating FSM on {cal_rel}...", flush=True)
    calib_eng = ModbusFSMEngine(config=FSMConfig(alert_cooldown_s=5.0, warmup_window_s=60.0))
    calib_eng.calibrate_from_packets(list(stream_pcap(str(cal_path))), k_timeout=2.0)

    rel_6h = "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-6h_1.pcap"
    rel_1h = "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-1h_1.pcap"
    res_6h = analyze_syn_file(rel_6h, frazao_dir / rel_6h, calib_eng)
    res_1h = analyze_syn_file(rel_1h, frazao_dir / rel_1h, calib_eng)

    # Reconcile all three 30m-6h versions from census CSVs ONLY (do not open held-out pcaps for detector runs)
    c_v1 = pd.read_csv(REPO_ROOT / "data/processed/corpus_census.csv")
    c_asm = pd.read_csv(REPO_ROOT / "data/processed/corpus_census_assembler.csv")
    merged = pd.merge(c_v1, c_asm, on=["dataset", "relative_path"], suffixes=("_v1", "_asm"))
    syn_30_6h = merged[merged["relative_path"].str.contains("tcpSYNFloodDDoS30m-6h_1.pcap")].sort_values("relative_path")

    three_versions = []
    for _, row in syn_30_6h.iterrows():
        hv1 = parse_fc_hist(row["fc_histogram_v1"])
        hasm = parse_fc_hist(row["fc_histogram_asm"])
        fc6_v1 = hv1.get("FC06", 0)
        fc6_asm = hasm.get("FC06", 0)
        delta_all = int(row["parsed_adus_asm"] - row["parsed_adus_v1"])
        delta_fc6 = fc6_asm - fc6_v1
        three_versions.append({
            "relative_path": row["relative_path"],
            "pack": row["relative_path"].split("/")[0],
            "wire_packets": int(row["packets_asm"]),
            "v1_adus": int(row["parsed_adus_v1"]),
            "asm_adus": int(row["parsed_adus_asm"]),
            "delta_adus": delta_all,
            "v1_fc06": fc6_v1,
            "asm_fc06": fc6_asm,
            "delta_fc06": delta_fc6,
            "delta_minus_v1_fc06": delta_all - fc6_v1,
            "delta_fc06_minus_v1_fc06": delta_fc6 - fc6_v1,
        })

    # Filename-only scan for 45m and 60m variants across ALL Frazao packs (NEVER open files)
    variants_45_60 = []
    durations_by_pack = defaultdict(set)
    for p in sorted(frazao_dir.rglob("*")):
        if not p.is_file() or p.name.startswith("._") or "__MACOSX" in p.parts:
            continue
        rel = str(p.relative_to(frazao_dir)).replace("\\", "/")
        pack = rel.split("/")[0]
        m = re.search(r"-(1m|5m|15m|30m|45m|60m)-", rel) or re.search(r"(\d+m)-", p.name)
        if m and "SYNFlood" in rel:
            durations_by_pack[pack].add(m.group(1))
        if ("45m" in p.name or "60m" in p.name) and "SYNFlood" in rel:
            variants_45_60.append(rel)

    fsm_src = REPO_ROOT / "backend/detectors/fsm_engine.py"
    out = {
        "frozen_config": {
            "source_file": file_provenance(fsm_src, rel_path="backend/detectors/fsm_engine.py"),
            "calibration_pcap": file_provenance(cal_path, rel_path=cal_rel),
            "alert_cooldown_s": 5.0,
            "warmup_window_s": 60.0,
            "k_timeout": 2.0,
            "calibrated_timeouts": {f"{k[0]}->{k[1]}": v for k, v in sorted(calib_eng.calibrated_timeouts.items())},
        },
        "syn_30m_6h": res_6h,
        "syn_30m_1h": res_1h,
        "three_30m_6h_versions": three_versions,
        "variants_45m_60m_paths": variants_45_60,
        "syn_durations_by_pack": {k: sorted(v) for k, v in sorted(durations_by_pack.items())},
    }

    out_path = RESULTS_DIR / "section_e_syn_flood_6h.json"
    write_json(out_path, out)
    print(f"Section E written to {out_path}", flush=True)
    print("30m-6h totals:", res_6h["totals"])
    print("30m-6h FC6 response span:", res_6h["fc6_response_span"])
    print("Three 30m-6h versions:", three_versions)
    print("45m/60m variants found:", variants_45_60)


if __name__ == "__main__":
    main()
