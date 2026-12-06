"""
scripts/compute_section_c_stalls.py

Computes Section C (Stall-Aware Latency, Cross-Interface Stalls & SYN-Flood Re-Run):
- C.1: All capture-wide silent gaps > 5.0s + normal inter-packet gap distribution (p50, p99, p99.99, max)
       across all 8 CIC benign files (network-wide-normal-14..17, veth5bbeaa2-normal-13..16).
- C.2: Re-classify top 20 largest latency pairs in network-wide-normal-16.pcap with new first rule
       'capture-stall', compute active_latency = dt - sum(stalls_inside), active latency p50/p99/p99.9/max
       with & without stall pairs, cross-interface stall coincidence, and RST counts in 2s post-stall.
- C.3: Compare old (raw wall clock) vs new (stall-aware active latency) calibrated T_response per
       (master, device) from training files only (Frazao clean-6h; CIC 3-file chronological train).
- C.4: Re-run stall-aware FSM on Frazao captures1_v2 30m-1h and 30m-6h SYN-flood captures with
       observe_wire_timestamp, printing timeouts per 10-min bin alongside unanswered FC 6 writes,
       plus census reconciliation of held-out 30m-6h packs.
Writes results/section_c_stalls.json and logs to results/section_c_progress.log.
"""

import datetime
import math
import os
import re
import struct
import sys
import time
from bisect import bisect_left, bisect_right
from collections import Counter, defaultdict, deque
from pathlib import Path

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine
from backend.parser.assembler import _parse_global_header, stream_pcap_debug
from backend.paths import get_frazao_dir
from scripts.common_audit import (
    RESULTS_DIR,
    _extract_tcp_payload_from_frame,
    file_provenance,
    iter_raw_tcp_502,
    iter_raw_tcp_502_with_ack,
    iter_wire_timestamps,
    scan_pcap_time_bounds_and_gaps,
    stream_pcap_with_wire_ts,
    write_json,
)
from scripts.corpus_census import find_cic_directory

PROGRESS_LOG = RESULTS_DIR / "section_c_progress.log"


def log_msg(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line, flush=True)
    PROGRESS_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(PROGRESS_LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def _pct(sorted_vals: list, q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(math.floor(q * (len(sorted_vals) - 1)))))
    return float(sorted_vals[idx])


def _count_rsts_after_stalls(pcap_path: Path, stalls: list, post_window_s: float = 2.0):
    """For each stall in a file, count TCP RSTs (port 502 and all TCP) inside [stall_end, stall_end + post_window_s]."""
    if not stalls:
        return
    ends = sorted((float(s["ts"]), idx) for idx, s in enumerate(stalls))
    max_end = ends[-1][0] + post_window_s + 0.001
    counts_p502 = [0] * len(stalls)
    counts_all = [0] * len(stalls)

    with open(pcap_path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        endian, time_divisor = _parse_global_header(gh)
        hdr_fmt = f"{endian}IIII"
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            ts_sec, ts_frac, incl_len, _ = struct.unpack(hdr_fmt, rh)
            ts = float(ts_sec) + (float(ts_frac) / time_divisor)
            if ts > max_end:
                break
            # Quick check if ts near any stall end
            pos = bisect_right(ends, (ts, 10**9))
            relevant = False
            for k in range(pos - 1, -1, -1):
                st_end, s_idx = ends[k]
                if st_end <= ts <= st_end + post_window_s:
                    relevant = True
                    break
                if ts - st_end > post_window_s + 1.0:
                    break
            if not relevant:
                f.seek(incl_len, 1)
                continue
            pkt_data = f.read(incl_len)
            if len(pkt_data) < incl_len:
                break
            sip, sp, dip, dp, flags, _, _ = _extract_tcp_payload_from_frame(pkt_data)
            if sip is not None and (flags & 0x04):
                is_p502 = (sp == 502 or dp == 502)
                for k in range(pos - 1, -1, -1):
                    st_end, s_idx = ends[k]
                    if st_end <= ts <= st_end + post_window_s:
                        counts_all[s_idx] += 1
                        if is_p502:
                            counts_p502[s_idx] += 1
                    elif ts - st_end > post_window_s + 1.0:
                        break

    for s_idx, s in enumerate(stalls):
        s["rst_all_tcp_2s"] = counts_all[s_idx]
        s["rst_p502_2s"] = counts_p502[s_idx]


def _classify_pair_stall_first(diag: dict) -> str:
    if diag["stall_count_inside"] > 0:
        return "capture-stall"
    if diag["dt"] < 0 or diag["non_monotonic_in_interval"] > 0:
        return "timestamp_order_artefact"
    if diag["req_has_dup_1ms"] or diag["resp_has_dup_1ms"]:
        return "duplicate_capture"
    if diag["has_shorter_same_flow_tid_match"] or not diag["fc_valid"]:
        return "mispaired"
    if diag["fc_valid"]:
        return "genuinely_late"
    return "other"


def analyze_nw16_latency(cic_dir: Path, nw16_stalls: list):
    rel_path = "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap"
    nw16_path = cic_dir / rel_path
    log_msg(f"C.2: Wire scan + Modbus pairing on {rel_path}...")

    non_mono_fns = set()
    prev_ts = None
    last_tcp_sig = {}
    dup_payload_fns = {}

    for fn, ts, sip, sp, dip, dp, flags, seq, ack, payload in iter_raw_tcp_502_with_ack(str(nw16_path)):
        if prev_ts is not None and ts < prev_ts:
            non_mono_fns.add(fn)
        prev_ts = ts
        if sip is not None:
            sig = (sip, sp, dip, dp, seq, ack, flags, payload)
            prev = last_tcp_sig.get(sig)
            if prev is not None and abs(ts - prev[1]) <= 0.001 and len(payload) > 0:
                dup_payload_fns[fn] = True
                dup_payload_fns[prev[0]] = True
            last_tcp_sig[sig] = (fn, ts)
    last_tcp_sig.clear()

    pending = defaultdict(deque)
    pairs = []
    adus_by_6tuple = defaultdict(list)

    for pkt, raw_adu, meta in stream_pcap_debug(str(nw16_path)):
        fn = meta["end_frame_number"]
        rec = {
            "fn": fn,
            "ts": pkt.timestamp,
            "src_ip": pkt.src_ip,
            "src_port": pkt.src_port,
            "dst_ip": pkt.dst_ip,
            "dst_port": pkt.dst_port,
            "tid": pkt.transaction_id,
            "uid": pkt.unit_id,
            "fc": pkt.function_code,
            "is_request": pkt.is_request,
            "is_exception": pkt.is_exception,
        }
        tkey = (
            (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.unit_id, pkt.transaction_id)
            if pkt.is_request
            else (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port, pkt.unit_id, pkt.transaction_id)
        )
        adus_by_6tuple[tkey].append(rec)

        if pkt.is_retransmission or pkt.length_inconsistent:
            continue
        if pkt.is_request:
            pending[tkey].append(rec)
        else:
            if pending.get(tkey):
                req = pending[tkey].popleft()
                dt = pkt.timestamp - req["ts"]
                fc_valid = (pkt.function_code == req["fc"]) or (
                    (pkt.is_exception or pkt.function_code >= 128) and pkt.function_code == req["fc"] + 128
                )
                pairs.append({
                    "dt": dt,
                    "req_fn": req["fn"],
                    "resp_fn": fn,
                    "req_ts": req["ts"],
                    "resp_ts": pkt.timestamp,
                    "flow": f"{req['src_ip']}:{req['src_port']}->{req['dst_ip']}:{req['dst_port']}",
                    "server_ip": req["dst_ip"],
                    "tid": req["tid"],
                    "req_fc": req["fc"],
                    "resp_fc": pkt.function_code,
                    "fc_valid": fc_valid,
                    "tkey": tkey,
                })

    stall_intervals = [(float(s["prev_ts"]), float(s["ts"])) for s in nw16_stalls]
    stall_starts = [x[0] for x in stall_intervals]
    stall_ends = [x[1] for x in stall_intervals]

    all_active_dts = []
    non_stall_active_dts = []

    for pr in pairs:
        t0, t1 = pr["req_ts"], pr["resp_ts"]
        lo = bisect_right(stall_ends, t0)
        hi = bisect_left(stall_starts, t1)
        stall_sum = 0.0
        stall_cnt = 0
        for idx in range(lo, hi):
            s0, s1 = stall_intervals[idx]
            ov = min(t1, s1) - max(t0, s0)
            if ov > 0.0:
                stall_sum += ov
                stall_cnt += 1
        act_dt = max(0.0, pr["dt"] - stall_sum)
        pr["stall_s_inside"] = stall_sum
        pr["stall_count_inside"] = stall_cnt
        pr["active_dt"] = act_dt

        has_shorter = False
        if not pr["fc_valid"] or pr["dt"] > 1.0:
            for item in adus_by_6tuple.get(pr["tkey"], []):
                if (not item["is_request"]) and pr["req_fn"] < item["fn"] < pr["resp_fn"]:
                    has_shorter = True
                    break
        non_mono_in = sum(1 for fn in non_mono_fns if pr["req_fn"] <= fn <= pr["resp_fn"])
        has_dup = (pr["req_fn"] in dup_payload_fns) or (pr["resp_fn"] in dup_payload_fns)
        pr["non_monotonic_in_interval"] = non_mono_in
        pr["req_has_dup_1ms"] = (pr["req_fn"] in dup_payload_fns)
        pr["resp_has_dup_1ms"] = (pr["resp_fn"] in dup_payload_fns)
        pr["has_shorter_same_flow_tid_match"] = has_shorter
        pr["classification"] = _classify_pair_stall_first(pr)

        if pr["dt"] >= 0 and pr["fc_valid"] and not has_dup:
            all_active_dts.append(act_dt)
            if stall_cnt == 0:
                non_stall_active_dts.append(act_dt)

    pairs.sort(key=lambda x: x["dt"], reverse=True)
    top20 = []
    cls_counts = Counter()
    for rank, pr in enumerate(pairs[:20], 1):
        cls_counts[pr["classification"]] += 1
        top20.append({
            "rank": rank,
            "dt": round(pr["dt"], 6),
            "stall_s_inside": round(pr["stall_s_inside"], 6),
            "stall_count_inside": pr["stall_count_inside"],
            "active_dt": round(pr["active_dt"], 6),
            "req_fn": pr["req_fn"],
            "resp_fn": pr["resp_fn"],
            "req_ts": pr["req_ts"],
            "resp_ts": pr["resp_ts"],
            "flow": pr["flow"],
            "server_ip": pr["server_ip"],
            "tid": pr["tid"],
            "req_fc": pr["req_fc"],
            "resp_fc": pr["resp_fc"],
            "classification": pr["classification"],
        })

    all_active_dts.sort()
    non_stall_active_dts.sort()
    assert sum(cls_counts.values()) == 20
    return {
        "total_pairs": len(pairs),
        "top20_pairs": top20,
        "top20_class_counts": dict(cls_counts),
        "active_latency_with_stalls": {
            "count": len(all_active_dts),
            "p50_s": round(_pct(all_active_dts, 0.50), 6),
            "p99_s": round(_pct(all_active_dts, 0.99), 6),
            "p99_9_s": round(_pct(all_active_dts, 0.999), 6),
            "max_s": round(all_active_dts[-1], 6) if all_active_dts else 0.0,
        },
        "active_latency_without_stalls": {
            "count": len(non_stall_active_dts),
            "p50_s": round(_pct(non_stall_active_dts, 0.50), 6),
            "p99_s": round(_pct(non_stall_active_dts, 0.99), 6),
            "p99_9_s": round(_pct(non_stall_active_dts, 0.999), 6),
            "max_s": round(non_stall_active_dts[-1], 6) if non_stall_active_dts else 0.0,
        },
    }


def _parse_fc_hist(h_str: str) -> dict:
    res = defaultdict(int)
    if pd.notna(h_str):
        for part in str(h_str).split(";"):
            if ":" in part:
                k, v = part.strip().split(":", 1)
                res[k.strip()] = int(v.strip())
    return res


def analyze_syn_file_stall_aware(rel_path: str, pcap_path: Path, calib_engine: ModbusFSMEngine):
    log_msg(f"C.4: SYN-flood stall-aware FSM analysis on {rel_path}...")
    syn_bins = defaultdict(int)
    syn_per_min = defaultdict(int)
    rst_fin_from502_bins = defaultdict(int)
    rst_fin_all502_bins = defaultdict(int)
    t0 = None

    for fn, ts, sip, sp, dip, dp, flags, seq, payload in iter_raw_tcp_502(str(pcap_path)):
        if t0 is None:
            t0 = ts
        b = max(0, int((ts - t0) // 600))
        if sip is not None:
            if dp == 502 and (flags & 0x02) and not (flags & 0x10):
                syn_bins[b] += 1
                syn_per_min[max(0, int((ts - t0) // 60))] += 1
            if (flags & 0x04) or (flags & 0x01):
                rst_fin_all502_bins[b] += 1
                if sp == 502:
                    rst_fin_from502_bins[b] += 1

    # Also compute unanswered FC 6 writes and run stall-aware FSM + non-stall baseline FSM
    fc6_req_bins = defaultdict(int)
    fc6_resp_bins = defaultdict(int)
    fc6_ans_bins = defaultdict(int)
    fc6_unans_bins = defaultdict(int)
    fc3_req_bins = defaultdict(int)
    fc3_resp_bins = defaultdict(int)
    pending_fc6 = defaultdict(deque)
    fc6_resp_times = []
    unans_times = []

    fsm_stall = ModbusFSMEngine(
        config=FSMConfig(alert_cooldown_s=5.0, enable_stall_aware_timeout=True),
        allowed_transitions=calib_engine.allowed_transitions,
        calibrated_timeouts=calib_engine.calibrated_timeouts,
        tid_modes=calib_engine.tid_modes,
        tid_backward_windows=calib_engine.tid_backward_windows,
    )
    eof_info = {}
    raw_to_bins = defaultdict(int)
    alert_to_bins = defaultdict(int)
    to_alert_times = []

    for pkt, _, _ in stream_pcap_with_wire_ts(str(pcap_path), fsm_stall, eof_out=eof_info):
        b = max(0, int((pkt.timestamp - t0) // 600))
        if not (pkt.is_retransmission or pkt.length_inconsistent):
            if pkt.function_code == 6:
                if pkt.is_request:
                    fc6_req_bins[b] += 1
                    pending_fc6[(pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.unit_id, pkt.transaction_id)].append((pkt.timestamp, b))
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

        prev_to = fsm_stall.stats["timeouts"]
        alts = fsm_stall.evaluate_packet(pkt)
        dto = fsm_stall.stats["timeouts"] - prev_to
        if dto > 0:
            raw_to_bins[b] += dto
        for a in alts:
            if a.evidence and a.evidence[0] == "anomaly=response_timeout":
                alert_to_bins[b] += 1
                to_alert_times.append(a.timestamp)

    for q in pending_fc6.values():
        while q:
            r_ts, r_bin = q.popleft()
            fc6_unans_bins[r_bin] += 1
            unans_times.append(r_ts)

    last_ts = float(eof_info.get("last_wire_ts", t0))
    eof_bin = max(0, int((last_ts - t0) // 600))
    prev_to = fsm_stall.stats["timeouts"]
    eof_alts = fsm_stall.sweep_timeouts(last_ts)
    dto = fsm_stall.stats["timeouts"] - prev_to
    if dto > 0:
        raw_to_bins[eof_bin] += dto
    for a in eof_alts:
        if a.evidence and a.evidence[0] == "anomaly=response_timeout":
            alert_to_bins[eof_bin] += 1
            to_alert_times.append(a.timestamp)

    max_bin = max(
        [0]
        + list(syn_bins.keys())
        + list(rst_fin_from502_bins.keys())
        + list(fc6_req_bins.keys())
        + list(fc6_resp_bins.keys())
        + list(fc3_req_bins.keys())
        + list(raw_to_bins.keys())
    )
    bins = []
    for b in range(max_bin + 1):
        req_c = fc6_req_bins.get(b, 0)
        ans_c = fc6_ans_bins.get(b, 0)
        una_c = fc6_unans_bins.get(b, 0)
        assert req_c == ans_c + una_c, f"Bin {b} mismatch on {rel_path}: {req_c} != {ans_c} + {una_c}"
        bins.append({
            "bin": b,
            "label": f"[{b*10}-{(b+1)*10}m]",
            "syns_to_502": syn_bins.get(b, 0),
            "rst_fin_from_502": rst_fin_from502_bins.get(b, 0),
            "rst_fin_all_502": rst_fin_all502_bins.get(b, 0),
            "fc6_req": req_c,
            "fc6_resp": fc6_resp_bins.get(b, 0),
            "fc6_answered": ans_c,
            "fc6_unanswered": una_c,
            "fc3_req": fc3_req_bins.get(b, 0),
            "fc3_resp": fc3_resp_bins.get(b, 0),
            "fsm_raw_timeouts": raw_to_bins.get(b, 0),
            "fsm_timeout_alerts": alert_to_bins.get(b, 0),
        })

    tot_req = sum(x["fc6_req"] for x in bins)
    tot_ans = sum(x["fc6_answered"] for x in bins)
    tot_una = sum(x["fc6_unanswered"] for x in bins)
    assert tot_req == tot_ans + tot_una
    assert sum(x["fsm_raw_timeouts"] for x in bins) == fsm_stall.stats["timeouts"]

    resp_bins = [x["bin"] for x in bins if x["fc6_resp"] > 0]
    syn_flood_bins = [x["bin"] for x in bins if x["syns_to_502"] > 1000]
    attack_mins = sorted(m for m, c in syn_per_min.items() if c > 100)

    return {
        "provenance": file_provenance(pcap_path, rel_path=rel_path),
        "t0": t0,
        "last_ts": last_ts,
        "bins": bins,
        "totals": {
            "syns_to_502": sum(x["syns_to_502"] for x in bins),
            "rst_fin_from_502": sum(x["rst_fin_from_502"] for x in bins),
            "rst_fin_all_502": sum(x["rst_fin_all_502"] for x in bins),
            "fc6_req": tot_req,
            "fc6_resp": sum(x["fc6_resp"] for x in bins),
            "fc6_answered": tot_ans,
            "fc6_unanswered": tot_una,
            "fc3_req": sum(x["fc3_req"] for x in bins),
            "fc3_resp": sum(x["fc3_resp"] for x in bins),
            "fsm_raw_timeouts": fsm_stall.stats["timeouts"],
            "fsm_timeout_alerts": len(to_alert_times),
            "timeouts_minus_unanswered": int(fsm_stall.stats["timeouts"]) - int(tot_una),
            "capture_stalls_skipped": int(fsm_stall.stats["capture_stalls_skipped"]),
        },
        "fc6_response_span": {
            "first_bin": resp_bins[0] if resp_bins else None,
            "first_bin_label": bins[resp_bins[0]]["label"] if resp_bins else "NONE",
            "last_bin": resp_bins[-1] if resp_bins else None,
            "last_bin_label": bins[resp_bins[-1]]["label"] if resp_bins else "NONE",
            "first_resp_offset_min": round((fc6_resp_times[0][0] - t0) / 60.0, 3) if fc6_resp_times else None,
            "last_resp_offset_min": round((fc6_resp_times[-1][0] - t0) / 60.0, 3) if fc6_resp_times else None,
            "resumed_after_flood": any(rb > (max(syn_flood_bins) if syn_flood_bins else -1) for rb in resp_bins),
        },
        "windows": {
            "syn_flood_bins_gt_1000": syn_flood_bins,
            "syn_flood_min_start": attack_mins[0] if attack_mins else None,
            "syn_flood_min_end": (attack_mins[-1] + 1) if attack_mins else None,
            "response_loss_first_unans_min": round((min(unans_times) - t0) / 60.0, 3) if unans_times else None,
            "response_loss_last_unans_min": round((max(unans_times) - t0) / 60.0, 3) if unans_times else None,
            "fsm_first_alert_min": round((min(to_alert_times) - t0) / 60.0, 3) if to_alert_times else None,
            "fsm_last_alert_min": round((max(to_alert_times) - t0) / 60.0, 3) if to_alert_times else None,
        },
    }


def main():
    if PROGRESS_LOG.exists():
        PROGRESS_LOG.unlink()

    t_start = time.time()
    cic_dir = find_cic_directory()
    frazao_dir = get_frazao_dir()

    cic_clean_rels = [
        "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap",
        "benign/network-wide-pcap-capture/network-wide/network-wide-normal-14.pcap",
        "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-14.pcap",
        "benign/network-wide-pcap-capture/network-wide/network-wide-normal-15.pcap",
        "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap",
        "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap",
        "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap",
        "benign/network-wide-pcap-capture/network-wide/network-wide-normal-17.pcap",
    ]

    log_msg("C.1: Scanning all 8 CIC benign files for capture-wide stalls > 5.0s and gap percentiles...")
    file_gap_reports = []
    stalls_by_rel = {}
    bounds_by_rel = {}
    for rel in cic_clean_rels:
        full = cic_dir / rel
        scan = scan_pcap_time_bounds_and_gaps(str(full), stall_threshold_s=5.0)
        _count_rsts_after_stalls(full, scan["stalls"], post_window_s=2.0)
        for st in scan["stalls"]:
            st["prev_ts_iso"] = datetime.datetime.utcfromtimestamp(st["prev_ts"]).strftime("%Y-%m-%d %H:%M:%S.%f")
            st["ts_iso"] = datetime.datetime.utcfromtimestamp(st["ts"]).strftime("%Y-%m-%d %H:%M:%S.%f")
            st["gap_s"] = round(st["gap_s"], 6)
        stalls_by_rel[rel] = scan["stalls"]
        bounds_by_rel[rel] = (scan["first_ts"], scan["last_ts"])
        file_gap_reports.append({
            "rel_path": rel,
            "wire_packets": scan["packets"],
            "duration_s": round(scan["duration_s"], 4),
            "mean_pps": round(scan["mean_pps"], 3),
            "stall_count": scan["stall_count"],
            "stall_total_s": round(scan["stall_total_s"], 4),
            "stalls": scan["stalls"],
            "normal_gaps_count": scan["normal_gaps_count"],
            "normal_gaps_p50_s": round(scan["normal_gaps_p50_s"], 6),
            "normal_gaps_p99_s": round(scan["normal_gaps_p99_s"], 6),
            "normal_gaps_p99_99_s": round(scan["normal_gaps_p99_99_s"], 6),
            "normal_gaps_max_s": round(scan["normal_gaps_max_s"], 6),
        })
        log_msg(
            f"  {Path(rel).name}: mean_pps={scan['mean_pps']:.2f}, stalls={scan['stall_count']}, "
            f"p50={scan['normal_gaps_p50_s']:.6f}, p99={scan['normal_gaps_p99_s']:.6f}, "
            f"p99.99={scan['normal_gaps_p99_99_s']:.6f}, max_excl_5s={scan['normal_gaps_max_s']:.6f}"
        )

    # Check whether capture stalls coincide across overlapping network-wide and scada-hmi files
    coincidence_rows = []
    nw_rels = [r for r in cic_clean_rels if "network-wide/" in r]
    sc_rels = [r for r in cic_clean_rels if "veth5bbeaa2" in r]
    for nrel in nw_rels:
        for nst in stalls_by_rel[nrel]:
            s0, s1 = nst["prev_ts"], nst["ts"]
            overlaps_sc = []
            coincident_sc = []
            for srel in sc_rels:
                b0, b1 = bounds_by_rel[srel]
                if b0 <= s0 <= b1 or b0 <= s1 <= b1:
                    overlaps_sc.append(Path(srel).name)
                    for sst in stalls_by_rel[srel]:
                        if abs(sst["prev_ts"] - s0) <= 1.0 or abs(sst["ts"] - s1) <= 1.0 or (
                            min(s1, sst["ts"]) - max(s0, sst["prev_ts"]) > 0.0
                        ):
                            coincident_sc.append({
                                "scada_file": srel,
                                "scada_prev_ts": sst["prev_ts"],
                                "scada_ts": sst["ts"],
                                "scada_gap_s": sst["gap_s"],
                                "start_diff_s": round(sst["prev_ts"] - s0, 6),
                                "end_diff_s": round(sst["ts"] - s1, 6),
                            })
            coincidence_rows.append({
                "nw_file": nrel,
                "nw_prev_ts": s0,
                "nw_ts": s1,
                "nw_gap_s": nst["gap_s"],
                "overlapping_scada_files": overlaps_sc,
                "coincident_scada_stalls": coincident_sc,
                "coincides": len(coincident_sc) > 0,
                "rst_all_tcp_2s": nst.get("rst_all_tcp_2s", 0),
                "rst_p502_2s": nst.get("rst_p502_2s", 0),
            })

    # C.2: nw16 latency & top-20 reclassification
    nw16_rel = "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap"
    nw16_latency = analyze_nw16_latency(cic_dir, stalls_by_rel[nw16_rel])

    # C.3: Old vs New T_response calibration across training files
    log_msg("C.3: Comparing old (wall clock) vs new (stall-aware) T_response across training files...")
    cal_old = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=False))
    cal_new = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=True))
    cic_train_rels = [
        "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap",
        "benign/network-wide-pcap-capture/network-wide/network-wide-normal-14.pcap",
        "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-14.pcap",
    ]
    for trel in cic_train_rels:
        tp = cic_dir / trel
        wts = [ts for _, ts in iter_wire_timestamps(str(tp))]
        pkts = [p for p, _, _ in stream_pcap_debug(str(tp))]
        cal_old.calibrate_from_packets(pkts, k_timeout=2.0)
        cal_new.calibrate_from_packets(pkts, k_timeout=2.0, wire_timestamps=wts)

    fz6_rel = "captures1_v2/clean/eth2dump-clean-6h_1.pcap"
    fz6_path = frazao_dir / fz6_rel
    fz6_wts = [ts for _, ts in iter_wire_timestamps(str(fz6_path))]
    fz6_pkts = [p for p, _, _ in stream_pcap_debug(str(fz6_path))]
    cal_fz_old = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=False))
    cal_fz_new = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=True))
    cal_fz_old.calibrate_from_packets(fz6_pkts, k_timeout=2.0)
    cal_fz_new.calibrate_from_packets(fz6_pkts, k_timeout=2.0, wire_timestamps=fz6_wts)

    t_resp_comparison = []
    for ds_name, c_o, c_n in [("CIC_3file_train", cal_old, cal_new), ("Frazao_clean_6h", cal_fz_old, cal_fz_new)]:
        for flow in sorted(set(c_o.calibrated_timeouts) | set(c_n.calibrated_timeouts)):
            t_resp_comparison.append({
                "train_set": ds_name,
                "pair": f"{flow[0]}->{flow[1]}",
                "old_max_wall_latency_s": round(c_o.calibrated_max_active_latency.get(flow, 0.0), 6),
                "old_t_response_s": c_o.calibrated_timeouts.get(flow, 2.0),
                "new_max_active_latency_s": round(c_n.calibrated_max_active_latency.get(flow, 0.0), 6),
                "new_t_response_s": c_n.calibrated_timeouts.get(flow, 2.0),
                "floor_arbitrary_s": 2.0,
            })

    # C.4: Re-run stall-aware FSM on Frazao 30m-6h and 30m-1h SYN-flood files
    syn_30m_6h = analyze_syn_file_stall_aware(
        "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-6h_1.pcap",
        frazao_dir / "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-6h_1.pcap",
        cal_fz_new,
    )
    syn_30m_1h = analyze_syn_file_stall_aware(
        "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-1h_1.pcap",
        frazao_dir / "captures1_v2/tcpSYNFloodDDoS/eth2dump-tcpSYNFloodDDoS30m-1h_1.pcap",
        cal_fz_new,
    )

    # Multi-pack 30m-6h census reconciliation + 45m/60m variant scan (continuity)
    df_fast = pd.read_csv(REPO_ROOT / "data/processed/corpus_census.csv")
    df_asm = pd.read_csv(REPO_ROOT / "data/processed/corpus_census_assembler.csv")
    merged = pd.merge(df_fast, df_asm, on=["dataset", "relative_path"], suffixes=("_fast", "_asm"))
    three_versions = []
    for _, row in merged[merged["relative_path"].str.contains("tcpSYNFloodDDoS30m-6h", na=False)].sort_values("relative_path").iterrows():
        rel = row["relative_path"]
        pack = Path(rel).parts[0]
        hf = _parse_fc_hist(row["fc_histogram_fast"])
        ha = _parse_fc_hist(row["fc_histogram_asm"])
        three_versions.append({
            "relative_path": rel,
            "pack": pack,
            "wire_packets": int(row["packets_asm"]),
            "v1_adus": int(row["parsed_adus_fast"]),
            "asm_adus": int(row["parsed_adus_asm"]),
            "delta_adus": int(row["parsed_adus_asm"] - row["parsed_adus_fast"]),
            "v1_fc06": int(hf.get("FC06", 0)),
            "asm_fc06": int(ha.get("FC06", 0)),
            "delta_fc06": int(ha.get("FC06", 0) - hf.get("FC06", 0)),
        })

    out = {
        "cic_benign_stalls_and_gaps": file_gap_reports,
        "stall_coincidence_and_rsts": coincidence_rows,
        "nw16_reclassified_latency": nw16_latency,
        "t_response_old_vs_new": t_resp_comparison,
        "syn_30m_6h": syn_30m_6h,
        "syn_30m_1h": syn_30m_1h,
        "three_30m_6h_versions": three_versions,
        "elapsed_s": round(time.time() - t_start, 2),
    }
    out_path = RESULTS_DIR / "section_c_stalls.json"
    write_json(out_path, out)
    log_msg(f"Section C complete in {out['elapsed_s']}s -> {out_path}")


if __name__ == "__main__":
    main()
