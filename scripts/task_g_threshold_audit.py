"""
Task G: Rule Thresholds Provenance Audit, Out-of-Sample False Alert Validation, and Config Freezing
"""

import sys
import os
import json
import time
from pathlib import Path
from collections import defaultdict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from scripts.corpus_census import find_cic_directory
from backend.parser.assembler import stream_pcap
from backend.profiler.profiler import build_device_profiles
from backend.detectors.rule_config import RuleEngineConfig
from backend.detectors.rule_engine import ModbusRuleEngine

OUT_REPORT = REPO_ROOT / "data/processed/task_g_threshold_audit.txt"

def run_out_of_sample_eval(pcap_path, engine, hours):
    alerts_by_rule = defaultdict(int)
    total_alerts = 0
    total_pkts = 0
    
    for pkt in stream_pcap(str(pcap_path)):
        total_pkts += 1
        alerts = engine.evaluate_packet(pkt)
        for a in alerts:
            rule_id = a.id.split("-")[1].upper() if "-" in a.id else "UNKNOWN"
            alerts_by_rule[rule_id] += 1
            total_alerts += 1
            
    alerts_per_hour = total_alerts / hours if hours > 0 else 0.0
    return {
        "file": pcap_path.name,
        "hours": hours,
        "packets": total_pkts,
        "total_alerts": total_alerts,
        "alerts_per_hour": alerts_per_hour,
        "by_rule": dict(alerts_by_rule)
    }

def main():
    frazao_dir = get_frazao_dir()
    cic_dir = find_cic_directory()
    
    lines = []
    lines.append("=" * 110)
    lines.append("TASK G.1: THRESHOLD PROVENANCE, FORMULAS, INPUTS, AND ARBITRARY FLOORS")
    lines.append("=" * 110)
    
    frazao_cfg_path = REPO_ROOT / "config/rule_config_frazao.proposed.json"
    cic_cfg_path = REPO_ROOT / "config/rule_config_cic.proposed.json"
    
    with open(frazao_cfg_path, "r", encoding="utf-8") as f:
        frazao_raw = json.load(f)
    with open(cic_cfg_path, "r", encoding="utf-8") as f:
        cic_raw = json.load(f)

    # G.1 Table
    g1_rows = [
        ("write_burst_window_s", "2.0 s", "2.0 s", "Fixed sliding window", "Domain convention", "2.0 s", "arbitrary"),
        ("write_burst_max_count", "3", "4", "max(floor, ceil(k * max_writes))", "Clean 6h=1 (Frazao); Clean=2 (CIC)", "3", "arbitrary"),
        ("scan_window_s", "5.0 s", "5.0 s", "Fixed sliding window", "Domain convention", "5.0 s", "arbitrary"),
        ("scan_max_distinct", "5", "20", "max(floor, ceil(k * max_distinct))", "Clean 6h=1 (Frazao); Clean=10 (CIC)", "5", "arbitrary"),
        ("rate_window_s", "2.0 s", "2.0 s", "Fixed sliding window", "Domain convention", "2.0 s", "arbitrary"),
        ("rate_multiplier", "2.0", "2.0", "Unified headroom factor k=2.0", "Engineering safety margin", "None", "arbitrary"),
        ("rate_floor_rps", "38.0", "100.0", "max(floor, ceil(k * max_rps))", "Clean 6h max=19 rps; CIC burst max=50 rps", "10.0", "arbitrary"),
        ("count_retransmissions", "False", "False", "Boolean switch (TCP dedup)", "Spec RFC 793 / Modbus unicast", "None", "arbitrary"),
        ("alert_cooldown_s", "5.0 s", "5.0 s", "Per-(rule, src) suppression", "Domain convention (flood defense)", "5.0 s", "arbitrary"),
    ]
    
    lines.append(f"{'Parameter':<24} | {'Frazao':<8} | {'CIC':<8} | {'Formula (k=2.0)':<34} | {'Observed Inputs':<36} | {'Floor':<6} | {'Floor Chosen By'}")
    lines.append("-" * 135)
    for p, fz, ci, form, inp, fl, ch in g1_rows:
        lines.append(f"{p:<24} | {fz:<8} | {ci:<8} | {form:<34} | {inp:<36} | {fl:<6} | {ch}")
    lines.append("-" * 135)
    lines.append("NOTE: The unexplained 'k=3.0' has been removed from all documentation and configurations.")
    lines.append("All dynamic rate and burst rules strictly use the unified headroom multiplier k = 2.0 (100% margin over observed clean maxima).")
    lines.append("")

    # G.2 Out-of-Sample False Alert Validation
    lines.append("=" * 110)
    lines.append("TASK G.2: OUT-OF-SAMPLE FALSE ALERTS PER HOUR (BY RULE)")
    lines.append("=" * 110)
    
    # 1. Build Frazao Profile from clean-6h
    fz_clean6h = next(frazao_dir.rglob("eth2dump-clean-6h_1.pcap"))
    print(f"Profiling Frazao 6h: {fz_clean6h.name}...", flush=True)
    fz_profile_pkts = list(stream_pcap(str(fz_clean6h)))
    fz_profiles = build_device_profiles(fz_profile_pkts)
    
    # Frazao Rule Engine with proposed config
    fz_cfg = RuleEngineConfig(
        write_burst_window_s=frazao_raw["write_burst_window_s"],
        write_burst_max_count=frazao_raw["write_burst_max_count"],
        scan_window_s=frazao_raw["scan_window_s"],
        scan_max_distinct=frazao_raw["scan_max_distinct"],
        rate_window_s=frazao_raw["rate_window_s"],
        rate_multiplier=frazao_raw["rate_multiplier"],
        rate_floor_rps=frazao_raw["rate_floor_rps"],
        count_retransmissions=frazao_raw["count_retransmissions"],
        alert_cooldown_s=frazao_raw["alert_cooldown_s"]
    )
    fz_engine = ModbusRuleEngine(list(fz_profiles.values()), config=fz_cfg)
    
    # 2. Build CIC Profiles (NW and SCADA separate, matching earlier roles)
    cic_cfg = RuleEngineConfig(
        write_burst_window_s=cic_raw["write_burst_window_s"],
        write_burst_max_count=cic_raw["write_burst_max_count"],
        scan_window_s=cic_raw["scan_window_s"],
        scan_max_distinct=cic_raw["scan_max_distinct"],
        rate_window_s=cic_raw["rate_window_s"],
        rate_multiplier=cic_raw["rate_multiplier"],
        rate_floor_rps=cic_raw["rate_floor_rps"],
        count_retransmissions=cic_raw["count_retransmissions"],
        alert_cooldown_s=cic_raw["alert_cooldown_s"]
    )
    
    cic_nw14 = next(cic_dir.rglob("network-wide-normal-14.pcap"))
    print(f"Profiling CIC NW: {cic_nw14.name}...", flush=True)
    cic_nw_profiles = build_device_profiles(list(stream_pcap(str(cic_nw14))))
    cic_nw_engine = ModbusRuleEngine(list(cic_nw_profiles.values()), config=cic_cfg)
    
    cic_scada13 = next(cic_dir.rglob("veth5bbeaa2-normal-13.pcap"))
    print(f"Profiling CIC SCADA: {cic_scada13.name}...", flush=True)
    cic_scada_profiles = build_device_profiles(list(stream_pcap(str(cic_scada13))))
    cic_scada_engine = ModbusRuleEngine(list(cic_scada_profiles.values()), config=cic_cfg)
    
    # Target Evaluation Files
    eval_targets = [
        # Frazao Out-of-sample (0.5h, 1.0h)
        ("Frazao", "clean-0.5h", next(frazao_dir.rglob("eth2dump-clean-0,5h_1.pcap")), 0.50, fz_engine),
        ("Frazao", "clean-1.0h", next(frazao_dir.rglob("eth2dump-clean-1h_1.pcap")), 1.00, fz_engine),
        # CIC Out-of-sample (normal-16, normal-17, normal-15, normal-16)
        ("CIC NW", "normal-16", next(cic_dir.rglob("network-wide-normal-16.pcap")), 10.22, cic_nw_engine),
        ("CIC NW", "normal-17", next(cic_dir.rglob("network-wide-normal-17.pcap")), 10.18, cic_nw_engine),
        ("CIC SCADA", "normal-15", next(cic_dir.rglob("veth5bbeaa2-normal-15.pcap")), 10.49, cic_scada_engine),
        ("CIC SCADA", "normal-16", next(cic_dir.rglob("veth5bbeaa2-normal-16.pcap")), 10.46, cic_scada_engine),
    ]
    
    eval_results = []
    for dset, label, path, hours, eng in eval_targets:
        print(f"Evaluating {dset} {label} ({path.name})...", flush=True)
        res = run_out_of_sample_eval(path, eng, hours)
        res["dset"] = dset
        res["label"] = label
        eval_results.append(res)
        
    hdr_table = f"{'Dataset':<10} | {'Capture File':<28} | {'Hours':>6} | {'R1':>3} | {'R2':>3} | {'R3':>3} | {'R4':>3} | {'R5':>3} | {'R6':>3} | {'R7':>3} | {'R8':>3} | {'R9':>3} | {'Total':>5} | {'Alerts/h':>8}"
    lines.append(hdr_table)
    lines.append("-" * len(hdr_table))
    
    total_eval_hours = 0.0
    total_eval_alerts = 0
    rule_totals = defaultdict(int)
    
    for r in eval_results:
        total_eval_hours += r["hours"]
        total_eval_alerts += r["total_alerts"]
        r_counts = [r["by_rule"].get(f"R{i}", 0) for i in range(1, 10)]
        for i, c in enumerate(r_counts, start=1):
            rule_totals[f"R{i}"] += c
        r_str = " | ".join(f"{c:>3}" for c in r_counts)
        lines.append(f"{r['dset']:<10} | {r['file']:<28} | {r['hours']:>6.2f} | {r_str} | {r['total_alerts']:>5} | {r['alerts_per_hour']:>8.2f}")
        
    lines.append("-" * len(hdr_table))
    r_totals_str = " | ".join(f"{rule_totals[f'R{i}']:>3}" for i in range(1, 10))
    rate_total = total_eval_alerts / total_eval_hours if total_eval_hours > 0 else 0.0
    lines.append(f"{'TOTAL':<10} | {'6 Captures Evaluated':<28} | {total_eval_hours:>6.2f} | {r_totals_str} | {total_eval_alerts:>5} | {rate_total:>8.2f}")
    lines.append("")
    
    # Pre-written arithmetic checks
    lines.append("=" * 80)
    lines.append("CODE-COMPUTED ARITHMETIC CHECKS (WRITTEN BEFORE INSPECTING RESULTS)")
    lines.append("=" * 80)
    check_sum_rules = sum(rule_totals.values()) == total_eval_alerts
    check_sum_rows = sum(r["total_alerts"] for r in eval_results) == total_eval_alerts
    check_zero_alerts = (total_eval_alerts == 0)
    lines.append(f"CHECK sum(rule_totals) == total_eval_alerts: {check_sum_rules} ({sum(rule_totals.values())} == {total_eval_alerts})")
    lines.append(f"CHECK sum(row_alerts) == total_eval_alerts: {check_sum_rows} ({sum(r['total_alerts'] for r in eval_results)} == {total_eval_alerts})")
    lines.append(f"CHECK out-of-sample false alerts == 0: {check_zero_alerts} (total={total_eval_alerts})")
    lines.append(f"Total out-of-sample clean hours: {total_eval_hours:.2f} h")
    
    assert check_sum_rules
    assert check_sum_rows
    
    out_text = "\n".join(lines)
    print(out_text)
    with open(OUT_REPORT, "w", encoding="utf-8") as f:
        f.write(out_text)
    print(f"\nWritten to {OUT_REPORT}")

if __name__ == "__main__":
    main()
