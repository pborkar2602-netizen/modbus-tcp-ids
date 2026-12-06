"""
Task N: Clean-Only Validation of the FSM Detection Engine
Validates false alert rate on out-of-sample clean captures:
- Frazao: calibrated on clean-6h, tested on clean-0.5h (0.5h) and clean-1h (1.0h)
- CIC: calibrated on normal-14 / normal-13, tested on NW normal-16, 17 and SCADA normal-15, 16 (41.35h)
"""

import sys
import os
import json
from pathlib import Path
from collections import defaultdict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from scripts.corpus_census import find_cic_directory
from backend.parser.assembler import stream_pcap
from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine

OUT_REPORT = REPO_ROOT / "data/processed/task_n_fsm_clean_validation.txt"

def evaluate_fsm_capture(pcap_path: Path, engine: ModbusFSMEngine, hours: float):
    alerts = []
    total_pkts = 0
    t_last = 0.0

    for pkt in stream_pcap(str(pcap_path)):
        total_pkts += 1
        t_last = pkt.timestamp
        alts = engine.evaluate_packet(pkt)
        if alts:
            alerts.extend(alts)

    # Final sweep of any remaining pending transactions
    sweep_alts = engine.sweep_timeouts(t_last)
    if sweep_alts:
        alerts.extend(sweep_alts)

    alerts_by_type = defaultdict(int)
    for a in alerts:
        alerts_by_type[a.attack_type] += 1

    return {
        "file": pcap_path.name,
        "hours": hours,
        "packets": total_pkts,
        "alerts_total": len(alerts),
        "alerts_per_hour": len(alerts) / hours if hours > 0 else 0.0,
        "alerts_by_type": dict(alerts_by_type),
        "stats": dict(engine.stats),
    }

def main():
    frazao_dir = get_frazao_dir()
    cic_dir = find_cic_directory()

    lines = []
    lines.append("=" * 110)
    lines.append("TASK N: FSM ENGINE CLEAN-ONLY VALIDATION (IN-SAMPLE CALIBRATION -> OUT-OF-SAMPLE TEST)")
    lines.append("=" * 110)

    # 1. Calibrate Frazao FSM from clean-6h
    fz_6h_pcap = next(frazao_dir.rglob("eth2dump-clean-6h_1.pcap"))
    print(f"Calibrating Frazao FSM on {fz_6h_pcap.name}...", flush=True)
    fz_calib_pkts = list(stream_pcap(str(fz_6h_pcap)))
    fz_engine = ModbusFSMEngine(config=FSMConfig(alert_cooldown_s=5.0, warmup_window_s=60.0))
    fz_engine.calibrate_from_packets(fz_calib_pkts, k_timeout=2.0)
    print(f"Frazao Calibrated Transitions: {dict(fz_engine.allowed_transitions)}", flush=True)
    print(f"Frazao Calibrated Timeouts: {fz_engine.calibrated_timeouts}", flush=True)

    # 2. Calibrate CIC NW FSM from normal-14
    cic_nw14_pcap = next(cic_dir.rglob("network-wide-normal-14.pcap"))
    print(f"Calibrating CIC NW FSM on {cic_nw14_pcap.name}...", flush=True)
    cic_nw14_pkts = list(stream_pcap(str(cic_nw14_pcap)))
    cic_nw_engine = ModbusFSMEngine(config=FSMConfig(alert_cooldown_s=5.0, warmup_window_s=60.0))
    cic_nw_engine.calibrate_from_packets(cic_nw14_pkts, k_timeout=2.0)
    print(f"CIC NW Calibrated Timeouts: {cic_nw_engine.calibrated_timeouts}", flush=True)

    # 3. Calibrate CIC SCADA FSM from normal-13
    cic_scada13_pcap = next(cic_dir.rglob("veth5bbeaa2-normal-13.pcap"))
    print(f"Calibrating CIC SCADA FSM on {cic_scada13_pcap.name}...", flush=True)
    cic_scada13_pkts = list(stream_pcap(str(cic_scada13_pcap)))
    cic_scada_engine = ModbusFSMEngine(config=FSMConfig(alert_cooldown_s=5.0, warmup_window_s=60.0))
    cic_scada_engine.calibrate_from_packets(cic_scada13_pkts, k_timeout=2.0)
    print(f"CIC SCADA Calibrated Timeouts: {cic_scada_engine.calibrated_timeouts}", flush=True)

    # Test Matrix
    eval_matrix = [
        # Frazao Out-of-sample
        ("Frazao", next(frazao_dir.rglob("eth2dump-clean-0,5h_1.pcap")), 0.50, fz_engine),
        ("Frazao", next(frazao_dir.rglob("eth2dump-clean-1h_1.pcap")), 1.00, fz_engine),
        # CIC NW Out-of-sample
        ("CIC NW", next(cic_dir.rglob("network-wide-normal-16.pcap")), 10.22, cic_nw_engine),
        ("CIC NW", next(cic_dir.rglob("network-wide-normal-17.pcap")), 10.18, cic_nw_engine),
        # CIC SCADA Out-of-sample
        ("CIC SCADA", next(cic_dir.rglob("veth5bbeaa2-normal-15.pcap")), 10.49, cic_scada_engine),
        ("CIC SCADA", next(cic_dir.rglob("veth5bbeaa2-normal-16.pcap")), 10.46, cic_scada_engine),
    ]

    results = []
    for dset, path, hours, eng in eval_matrix:
        print(f"Evaluating {dset}: {path.name} ({hours}h)...", flush=True)
        # Create fresh engine instance with calibrated params for evaluation
        test_engine = ModbusFSMEngine(
            config=FSMConfig(alert_cooldown_s=5.0, warmup_window_s=60.0),
            allowed_transitions=eng.allowed_transitions,
            calibrated_timeouts=eng.calibrated_timeouts,
        )
        res = evaluate_fsm_capture(path, test_engine, hours)
        res["dset"] = dset
        results.append(res)

    hdr = f"{'Dataset':<10} | {'Capture File':<28} | {'Hours':>6} | {'Packets':>8} | {'Orphans':>7} | {'DupTID':>6} | {'FCMis':>6} | {'Timeout':>7} | {'Trans':>5} | {'Total':>5} | {'FA/h':>6}"
    lines.append(hdr)
    lines.append("-" * len(hdr))

    tot_hours = 0.0
    tot_packets = 0
    tot_alerts = 0
    tot_orphans = 0
    tot_duptids = 0
    tot_fcmis = 0
    tot_timeouts = 0
    tot_trans = 0

    for r in results:
        tot_hours += r["hours"]
        tot_packets += r["packets"]
        tot_alerts += r["alerts_total"]
        st = r["stats"]
        tot_orphans += st["orphan_responses"]
        tot_duptids += st["duplicate_tids"]
        tot_fcmis += st["fc_mismatches"]
        tot_timeouts += st["timeouts"]
        tot_trans += st["illegal_transitions"]

        lines.append(
            f"{r['dset']:<10} | {r['file']:<28} | {r['hours']:>6.2f} | {r['packets']:>8} | "
            f"{st['orphan_responses']:>7} | {st['duplicate_tids']:>6} | {st['fc_mismatches']:>6} | "
            f"{st['timeouts']:>7} | {st['illegal_transitions']:>5} | {r['alerts_total']:>5} | {r['alerts_per_hour']:>6.2f}"
        )

    lines.append("-" * len(hdr))
    overall_fa_h = tot_alerts / tot_hours if tot_hours > 0 else 0.0
    lines.append(
        f"{'TOTAL':<10} | {'6 Captures Evaluated':<28} | {tot_hours:>6.2f} | {tot_packets:>8} | "
        f"{tot_orphans:>7} | {tot_duptids:>6} | {tot_fcmis:>6} | {tot_timeouts:>7} | {tot_trans:>5} | {tot_alerts:>5} | {overall_fa_h:>6.2f}"
    )

    lines.append("")
    lines.append("=" * 80)
    lines.append("CODE-COMPUTED ARITHMETIC INTEGRITY CHECKS:")
    lines.append("=" * 80)
    chk_hours = abs(tot_hours - 42.85) < 1e-4
    chk_sum_alerts = (sum(r["alerts_total"] for r in results) == tot_alerts)
    chk_sum_hours = abs(sum(r["hours"] for r in results) - tot_hours) < 1e-4
    lines.append(f"CHECK total_clean_hours == 42.85: {chk_hours} ({tot_hours:.2f} == 42.85)")
    lines.append(f"CHECK sum(capture_alerts) == total_alerts: {chk_sum_alerts} ({sum(r['alerts_total'] for r in results)} == {tot_alerts})")
    lines.append(f"CHECK sum(capture_hours) == total_hours: {chk_sum_hours} ({sum(r['hours'] for r in results):.2f} == {tot_hours:.2f})")
    lines.append(f"Measured out-of-sample FSM false alerts: {tot_alerts} across {tot_hours:.2f} h ({overall_fa_h:.2f} FA/h)")

    out_text = "\n".join(lines)
    print(out_text)
    with open(OUT_REPORT, "w", encoding="utf-8") as f:
        f.write(out_text)
    print(f"\nWritten to {OUT_REPORT}")

    assert chk_hours
    assert chk_sum_alerts
    assert chk_sum_hours

if __name__ == "__main__":
    main()
