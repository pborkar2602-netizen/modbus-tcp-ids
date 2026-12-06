"""Clean-Only Calibration Statistics and Baseline Behavioral Metrics.

Computes empirical baseline metrics on strictly benign traffic:
- Frazao: captures1_v2/clean (clean-0,5h, clean-1h, clean-6h)
- CIC: Benign network-wide and scada-hmi captures selected by deterministic rule:
  * Network-wide: network-wide-normal-14.pcap, 15, 16, 17
  * SCADA-HMI: veth5bbeaa2-normal-13.pcap, 14, 15, 16
  * First half used for profiling, second half used for clean-only testing.

All metrics are clean-only; no attack captures or held-out files are ever touched.
Outputs raw metrics, rule engine bare-default alerts, and proposed threshold configs.
"""

import os
import sys
import json
import time
import math
import datetime
from pathlib import Path
from collections import Counter, defaultdict, deque
from typing import Dict, List, Tuple, Any

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_cic_dir, get_frazao_dir
from scripts.corpus_census import find_cic_directory
from backend.parser.fast_reader import stream_pcap
from backend.schemas.contracts import DeviceProfile, ModbusPacket, get_function_code_family
from backend.profiler.profiler import build_device_profiles
from backend.detectors.rule_config import RuleEngineConfig
from backend.detectors.rule_engine import ModbusRuleEngine

def log_msg(msg: str):
    ts = datetime.datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    print(f"[{ts}] {msg}", flush=True)

def analyze_pcap_metrics(pcap_path: Path) -> Dict[str, Any]:
    """Extract clean baseline behavioral metrics from a PCAP."""
    t_start = None
    t_end = None
    total_packets = 0
    total_requests = 0
    retransmissions = 0
    exception_frames = 0
    fc_mix = Counter()
    
    # 1. Requests per 1s window (sliding or bucketed)
    req_timestamps = []
    
    # 2. Writes in 2s sliding window
    write_timestamps = []
    
    # 3. Distinct (family, address) per 5s per source
    src_addr_events = defaultdict(list) # src_ip -> list of (timestamp, family, addr)
    
    # 4. Polling intervals per (src, dst, FC)
    flow_req_timestamps = defaultdict(list) # (src, dst, fc) -> list of timestamp
    
    write_fcs = {5, 6, 15, 16}
    seen_write_req = set()
    
    for pkt in stream_pcap(str(pcap_path)):
        total_packets += 1
        ts = pkt.timestamp
        if t_start is None or ts < t_start:
            t_start = ts
        if t_end is None or ts > t_end:
            t_end = ts
            
        fc = pkt.function_code
        fc_mix[fc] += 1
        
        if pkt.is_retransmission:
            retransmissions += 1
            
        if pkt.is_exception or (fc is not None and fc >= 128):
            exception_frames += 1
            
        flow_key = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
        rev_flow = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port)
        
        if pkt.is_request and not pkt.is_retransmission:
            total_requests += 1
            req_timestamps.append(ts)
            
            if fc in write_fcs:
                write_timestamps.append(ts)
                seen_write_req.add((flow_key, pkt.transaction_id))
                
            family = get_function_code_family(fc)
            addr = pkt.start_address
            if addr is not None:
                src_addr_events[pkt.src_ip].append((ts, family, addr))
                
            req_flow_key = (pkt.src_ip, pkt.dst_ip, fc)
            flow_req_timestamps[req_flow_key].append(ts)
        elif not pkt.is_request and not pkt.is_retransmission and fc in write_fcs:
            if (rev_flow, pkt.transaction_id) not in seen_write_req:
                total_requests += 1
                req_timestamps.append(ts)
                write_timestamps.append(ts)
                
                family = get_function_code_family(fc)
                addr = pkt.start_address
                if addr is not None:
                    src_addr_events[pkt.dst_ip].append((ts, family, addr))
                    
                req_flow_key = (pkt.dst_ip, pkt.src_ip, fc)
                flow_req_timestamps[req_flow_key].append(ts)
            
    duration_s = (t_end - t_start) if (t_start and t_end) else 0.0
    duration_h = duration_s / 3600.0
    
    # --- Metric 1: Requests / s (p50 / p95 / p99 / max) ---
    req_rate_buckets = Counter()
    for ts in req_timestamps:
        bucket = int(ts - t_start)
        req_rate_buckets[bucket] += 1
    # Fill in zero buckets across the duration
    total_secs = max(1, int(math.ceil(duration_s)))
    rates = [req_rate_buckets[s] for s in range(total_secs)]
    rates.sort()
    
    p50_rps = rates[int(0.50 * len(rates))] if rates else 0
    p95_rps = rates[int(0.95 * len(rates))] if rates else 0
    p99_rps = rates[int(0.99 * len(rates))] if rates else 0
    max_rps = max(rates) if rates else 0
    
    # --- Metric 2: Writes per 2s sliding window (distribution and max) ---
    write_counts = []
    max_writes_2s = 0
    w_window = deque()
    for w_ts in write_timestamps:
        w_window.append(w_ts)
        while w_window and w_window[0] < w_ts - 2.0:
            w_window.popleft()
        c = len(w_window)
        write_counts.append(c)
        if c > max_writes_2s:
            max_writes_2s = c
    write_dist = Counter(write_counts)
    
    # --- Metric 3: Distinct (family, address) per 5s per source (max) ---
    max_distinct_5s = 0
    for src_ip, events in src_addr_events.items():
        win = deque()
        for ts, fam, addr in events:
            win.append((ts, fam, addr))
            while win and win[0][0] < ts - 5.0:
                win.popleft()
            distinct_pairs = len(set((item[1], item[2]) for item in win))
            if distinct_pairs > max_distinct_5s:
                max_distinct_5s = distinct_pairs
                
    # --- Metric 4: Polling intervals per (src, dst, FC) ---
    flow_intervals = {}
    for flow_key, t_list in flow_req_timestamps.items():
        if len(t_list) >= 2:
            intervals = [t_list[i] - t_list[i-1] for i in range(1, len(t_list))]
            mean_i = sum(intervals) / len(intervals)
            variance = sum((x - mean_i) ** 2 for x in intervals) / len(intervals)
            std_i = math.sqrt(variance)
            min_i = min(intervals)
            max_i = max(intervals)
            str_key = f"{flow_key[0]} -> {flow_key[1]} (FC {flow_key[2]:02d})"
            flow_intervals[str_key] = {
                "count": len(intervals),
                "mean": mean_i,
                "std": std_i,
                "min": min_i,
                "max": max_i,
            }
            
    return {
        "file_name": pcap_path.name,
        "duration_h": duration_h,
        "total_packets": total_packets,
        "total_requests": total_requests,
        "retransmissions": retransmissions,
        "retransmission_pct": (retransmissions / total_packets * 100.0) if total_packets else 0.0,
        "exception_frames": exception_frames,
        "fc_mix": dict(fc_mix),
        "requests_per_s": {
            "p50": p50_rps,
            "p95": p95_rps,
            "p99": p99_rps,
            "max": max_rps,
        },
        "writes_per_2s": {
            "max": max_writes_2s,
            "distribution": dict(write_dist),
        },
        "distinct_family_address_per_5s": {
            "max": max_distinct_5s,
        },
        "flow_polling_intervals": flow_intervals,
    }

def run_clean_evaluation(
    profile_pcap: Path,
    test_pcaps: List[Path],
    dataset_name: str,
) -> Dict[str, Any]:
    """Builds profile on profile_pcap, runs bare-default rule engine on test_pcaps."""
    log_msg(f"[{dataset_name}] Profiling on {profile_pcap.name}...")
    profile_packets = list(stream_pcap(str(profile_pcap)))
    profiles = build_device_profiles(profile_packets)
    log_msg(f"[{dataset_name}] Built {len(profiles)} device profiles.")
    
    # Rule engine with BARE defaults
    bare_config = RuleEngineConfig()
    
    results = {}
    total_clean_hours = 0.0
    total_clean_alerts = 0
    rule_alert_counts = Counter()
    
    for tp in test_pcaps:
        log_msg(f"[{dataset_name}] Evaluating bare rule engine on {tp.name}...")
        engine = ModbusRuleEngine(profiles, config=bare_config)
        file_alerts = 0
        file_rule_counts = Counter()
        t0, t1 = None, None
        
        for pkt in stream_pcap(str(tp)):
            if t0 is None or pkt.timestamp < t0:
                t0 = pkt.timestamp
            if t1 is None or pkt.timestamp > t1:
                t1 = pkt.timestamp
            alerts = engine.evaluate_packet(pkt)
            if alerts:
                for a in alerts:
                    file_alerts += 1
                    total_clean_alerts += 1
                    file_rule_counts[a.rule_id] += 1
                    rule_alert_counts[a.rule_id] += 1
                    
        dur_h = ((t1 - t0) / 3600.0) if (t0 and t1) else 0.0
        total_clean_hours += dur_h
        results[tp.name] = {
            "duration_h": dur_h,
            "alerts": file_alerts,
            "alerts_per_hour": (file_alerts / dur_h) if dur_h else 0.0,
            "rule_counts": dict(file_rule_counts),
        }
        
    results["summary"] = {
        "total_clean_hours": total_clean_hours,
        "total_clean_alerts": total_clean_alerts,
        "false_alerts_per_clean_hour": (total_clean_alerts / total_clean_hours) if total_clean_hours else 0.0,
        "rule_breakdown": dict(rule_alert_counts),
    }
    return results

def main():
    t_start = time.time()
    log_msg("Starting Clean-Only Calibration Statistics (Task D)...")
    
    cic_dir = find_cic_directory()
    frazao_dir = get_frazao_dir()
    
    # 1. Define files strictly
    frazao_clean_dir = frazao_dir / "captures1_v2" / "clean"
    frazao_files = [
        frazao_clean_dir / "eth2dump-clean-0,5h_1.pcap",
        frazao_clean_dir / "eth2dump-clean-1h_1.pcap",
        frazao_clean_dir / "eth2dump-clean-6h_1.pcap",
    ]
    
    # CIC Deterministic Selection Rule:
    # First 4 network-wide (normal-14 to 17) and first 4 scada-hmi (normal-13 to 16)
    cic_nw_files = [
        cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-14.pcap",
        cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-15.pcap",
        cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap",
        cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-17.pcap",
    ]
    cic_scada_files = [
        cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap",
        cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-14.pcap",
        cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap",
        cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap",
    ]
    
    all_target_files = [("frazao", f) for f in frazao_files] + [("cic_nw", f) for f in cic_nw_files] + [("cic_scada", f) for f in cic_scada_files]
    
    log_msg(f"Targeting {len(all_target_files)} clean capture files across Frazao and CIC.")
    
    # 2. Extract raw metrics
    metrics_by_file = {}
    for grp, p in all_target_files:
        log_msg(f"Computing calibration metrics on [{grp}] {p.name}...")
        m = analyze_pcap_metrics(p)
        metrics_by_file[p.name] = m
        log_msg(f"  -> {p.name}: {m['duration_h']:.2f} h, {m['total_packets']} pkts, req_p99={m['requests_per_s']['p99']}, max_rps={m['requests_per_s']['max']}, max_w2s={m['writes_per_2s']['max']}, max_scan5s={m['distinct_family_address_per_5s']['max']}")

    # 3. Run Rule Engine with BARE defaults
    log_msg("\nRunning Bare-Default Rule Engine on Clean Baseline files...")
    
    # Frazao: profile from clean-6h, evaluate on all 3 (clean-0,5h, clean-1h, clean-6h)
    frazao_eval = run_clean_evaluation(
        profile_pcap=frazao_clean_dir / "eth2dump-clean-6h_1.pcap",
        test_pcaps=frazao_files,
        dataset_name="Frazao",
    )
    
    # CIC: profile from first half of chosen benign files, evaluate on second half
    # For Network-wide: profile on normal-14, test on normal-16
    cic_nw_eval = run_clean_evaluation(
        profile_pcap=cic_nw_files[0], # normal-14
        test_pcaps=[cic_nw_files[2], cic_nw_files[3]], # normal-16, 17
        dataset_name="CIC Network-Wide",
    )
    # For SCADA-HMI: profile on normal-13, test on normal-15
    cic_scada_eval = run_clean_evaluation(
        profile_pcap=cic_scada_files[0], # normal-13
        test_pcaps=[cic_scada_files[2], cic_scada_files[3]], # normal-15, 16
        dataset_name="CIC SCADA-HMI",
    )
    
    # 4. Propose Thresholds (Task E)
    # Frazao observed maxes across clean files
    frazao_max_rps = max(metrics_by_file[f.name]["requests_per_s"]["max"] for f in frazao_files)
    frazao_p99_rps = max(metrics_by_file[f.name]["requests_per_s"]["p99"] for f in frazao_files)
    frazao_max_w2s = max(metrics_by_file[f.name]["writes_per_2s"]["max"] for f in frazao_files)
    frazao_max_scan5s = max(metrics_by_file[f.name]["distinct_family_address_per_5s"]["max"] for f in frazao_files)
    
    # CIC observed maxes across clean files
    cic_clean_files = cic_nw_files + cic_scada_files
    cic_max_rps = max(metrics_by_file[f.name]["requests_per_s"]["max"] for f in cic_clean_files)
    cic_p99_rps = max(metrics_by_file[f.name]["requests_per_s"]["p99"] for f in cic_clean_files)
    cic_max_w2s = max(metrics_by_file[f.name]["writes_per_2s"]["max"] for f in cic_clean_files)
    cic_max_scan5s = max(metrics_by_file[f.name]["distinct_family_address_per_5s"]["max"] for f in cic_clean_files)
    
    # Rule for threshold derivation:
    # write_burst_max_count: k * observed_max_w2s (k = 2.0 with floor 3)
    # scan_max_distinct: k * observed_max_scan5s (k = 2.0 with floor 5)
    # rate_floor_rps: k * observed_max_rps (k = 2.0 with floor 10)
    k_mult = 2.0
    
    frazao_proposed = {
        "_metadata": {
            "dataset": "frazao",
            "derivation_rule": f"k={k_mult}x multiplier over clean baseline maximum observed value",
            "calibration_source_files": [f.name for f in frazao_files],
            "status": "PROPOSED (Awaiting User Approval)",
        },
        "write_burst_window_s": 2.0,
        "write_burst_max_count": max(3, int(math.ceil(k_mult * frazao_max_w2s))),
        "scan_window_s": 5.0,
        "scan_max_distinct": max(5, int(math.ceil(k_mult * frazao_max_scan5s))),
        "rate_window_s": 2.0,
        "rate_multiplier": 3.0,
        "rate_floor_rps": max(10.0, float(math.ceil(k_mult * frazao_max_rps))),
        "count_retransmissions": False,
        "alert_cooldown_s": 5.0,
        "_observed_clean_metrics": {
            "max_writes_2s": frazao_max_w2s,
            "max_distinct_scan_5s": frazao_max_scan5s,
            "max_rps": frazao_max_rps,
            "p99_rps": frazao_p99_rps,
        },
    }
    
    cic_proposed = {
        "_metadata": {
            "dataset": "cic_modbus_2023",
            "derivation_rule": f"k={k_mult}x multiplier over clean baseline maximum observed value",
            "calibration_source_files": [f.name for f in cic_clean_files],
            "status": "PROPOSED (Awaiting User Approval)",
        },
        "write_burst_window_s": 2.0,
        "write_burst_max_count": max(3, int(math.ceil(k_mult * cic_max_w2s))),
        "scan_window_s": 5.0,
        "scan_max_distinct": max(5, int(math.ceil(k_mult * cic_max_scan5s))),
        "rate_window_s": 2.0,
        "rate_multiplier": 3.0,
        "rate_floor_rps": max(10.0, float(math.ceil(k_mult * cic_max_rps))),
        "count_retransmissions": False,
        "alert_cooldown_s": 5.0,
        "_observed_clean_metrics": {
            "max_writes_2s": cic_max_w2s,
            "max_distinct_scan_5s": cic_max_scan5s,
            "max_rps": cic_max_rps,
            "p99_rps": cic_p99_rps,
        },
    }
    
    # Save proposed JSON configs
    config_dir = REPO_ROOT / "config"
    config_dir.mkdir(exist_ok=True)
    with open(config_dir / "rule_config_frazao.proposed.json", "w", encoding="utf-8") as f:
        json.dump(frazao_proposed, f, indent=2)
    with open(config_dir / "rule_config_cic.proposed.json", "w", encoding="utf-8") as f:
        json.dump(cic_proposed, f, indent=2)
    log_msg("Saved proposed configs to config/rule_config_frazao.proposed.json and config/rule_config_cic.proposed.json")
    
    # Save full calibration output for doc rendering
    summary_data = {
        "metrics_by_file": metrics_by_file,
        "eval_frazao": frazao_eval,
        "eval_cic_nw": cic_nw_eval,
        "eval_cic_scada": cic_scada_eval,
        "frazao_proposed": frazao_proposed,
        "cic_proposed": cic_proposed,
    }
    with open(REPO_ROOT / "data" / "processed" / "calibration_stats.json", "w", encoding="utf-8") as f:
        json.dump(summary_data, f, indent=2)
    log_msg("Saved calibration stats json to data/processed/calibration_stats.json")
    
    print_calibration_report(summary_data)
    
    elapsed = time.time() - t_start
    log_msg(f"Finished calibration stats in {elapsed:.1f}s.")

def print_calibration_report(data: Dict[str, Any]):
    print("\n" + "=" * 115)
    print("CLEAN-ONLY CALIBRATION STATISTICS ACROSS BENCHMARK DATASETS (TASK D)")
    print("=" * 115)
    print(f"{'Capture File':<32} | {'Hours':>6} | {'Packets':>8} | {'Requests':>8} | {'Retx %':>6} | {'Excep':>5} | {'p50 rps':>7} | {'p99 rps':>7} | {'max rps':>7} | {'max w2s':>7} | {'max scan5s':>10}")
    print("-" * 115)
    for fname, m in data["metrics_by_file"].items():
        dur = m["duration_h"]
        pkts = m["total_packets"]
        reqs = m["total_requests"]
        retx_pct = m["retransmission_pct"]
        ex = m["exception_frames"]
        p50 = m["requests_per_s"]["p50"]
        p99 = m["requests_per_s"]["p99"]
        max_r = m["requests_per_s"]["max"]
        max_w = m["writes_per_2s"]["max"]
        max_s = m["distinct_family_address_per_5s"]["max"]
        print(f"{fname:<32} | {dur:>6.2f} | {pkts:>8} | {reqs:>8} | {retx_pct:>5.1f}% | {ex:>5} | {p50:>7} | {p99:>7} | {max_r:>7} | {max_w:>7} | {max_s:>10}")
    print("-" * 115)

    print("\n" + "=" * 90)
    print("RULE ENGINE BARE-DEFAULT EVALUATION ON CLEAN CAPTURES")
    print("=" * 90)
    print(f"{'Dataset / Group':<24} | {'Clean Hours':>11} | {'Total Alerts':>12} | {'False Alerts/Hour':>18} | {'Rule Alert Breakdown'}")
    print("-" * 90)
    for name, ev in [("Frazao (clean-6h prof)", data["eval_frazao"]), ("CIC NW (normal-14 prof)", data["eval_cic_nw"]), ("CIC SCADA (normal-13 prof)", data["eval_cic_scada"])]:
        s = ev["summary"]
        ch = s["total_clean_hours"]
        ta = s["total_clean_alerts"]
        faph = s["false_alerts_per_clean_hour"]
        rb = s["rule_breakdown"]
        rb_str = ", ".join(f"{k}:{v}" for k, v in rb.items()) if rb else "None (0 alerts)"
        print(f"{name:<24} | {ch:>11.2f} | {ta:>12} | {faph:>18.2f} | {rb_str}")
    print("=" * 90)

if __name__ == "__main__":
    main()
