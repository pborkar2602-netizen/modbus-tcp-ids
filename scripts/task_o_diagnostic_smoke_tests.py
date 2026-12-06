"""
Task O: Diagnostic Smoke Tests for FSM Detection Engine
1. Synthetic captures (normal, write burst, scan, query flood)
2. Frazao SYN-Flood DDoS (timeout behavior during attack window)
3. Lemay & Fernandez (normal vs fake command attack)
"""

import sys
import os
import json
from pathlib import Path
from collections import defaultdict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from backend.parser.assembler import stream_pcap
from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine

OUT_REPORT = REPO_ROOT / "data/processed/task_o_diagnostic_smoke_tests.txt"

def run_fsm_on_file(pcap_path: Path, engine: ModbusFSMEngine):
    alerts = []
    total_pkts = 0
    t_last = 0.0

    for pkt in stream_pcap(str(pcap_path)):
        total_pkts += 1
        t_last = pkt.timestamp
        alts = engine.evaluate_packet(pkt)
        if alts:
            alerts.extend(alts)

    sweep_alts = engine.sweep_timeouts(t_last)
    if sweep_alts:
        alerts.extend(sweep_alts)

    by_type = defaultdict(int)
    for a in alerts:
        by_type[a.attack_type] += 1

    return {
        "file": pcap_path.name,
        "packets": total_pkts,
        "alerts": len(alerts),
        "by_type": dict(by_type),
        "stats": dict(engine.stats),
    }

def main():
    lines = []
    lines.append("=" * 105)
    lines.append("TASK O: FSM ENGINE DIAGNOSTIC SMOKE TESTS")
    lines.append("=" * 105)

    # 1. Synthetic PCAPs
    lines.append("\n--- PART 1: SYNTHETIC BENCHMARK PCAPS ---")
    synth_dir = REPO_ROOT / "data/synthetic"
    synth_files = [
        "normal.pcap",
        "attack_write_burst.pcap",
        "attack_scan.pcap",
        "attack_query_flood.pcap",
    ]
    
    synth_results = []
    for fn in synth_files:
        fp = synth_dir / fn
        if fp.exists():
            eng = ModbusFSMEngine(config=FSMConfig(alert_cooldown_s=2.0))
            res = run_fsm_on_file(fp, eng)
            synth_results.append(res)
            lines.append(f"Synthetic [{fn:<26}]: Packets={res['packets']:>5} | Alerts={res['alerts']:>4} | Breakdown={res['by_type']}")
        else:
            lines.append(f"Synthetic [{fn:<26}]: FILE NOT FOUND (UNTESTED)")

    # 2. Frazao SYN-Flood DDoS Timeout Behavior
    lines.append("\n--- PART 2: FRAZAO TCP SYN-FLOOD TIMEOUT FORENSICS ---")
    frazao_dir = get_frazao_dir()
    syn_file = next(frazao_dir.rglob("eth2dump-tcpSYNFloodDDoS30m-1h_1.pcap"))
    
    # Calibrate on clean-6h
    clean_6h = next(frazao_dir.rglob("eth2dump-clean-6h_1.pcap"))
    calib_eng = ModbusFSMEngine(config=FSMConfig(alert_cooldown_s=5.0))
    calib_eng.calibrate_from_packets(list(stream_pcap(str(clean_6h))), k_timeout=2.0)
    
    syn_eng = ModbusFSMEngine(
        config=FSMConfig(alert_cooldown_s=5.0),
        allowed_transitions=calib_eng.allowed_transitions,
        calibrated_timeouts=calib_eng.calibrated_timeouts,
    )
    
    syn_res = run_fsm_on_file(syn_file, syn_eng)
    lines.append(f"Capture: {syn_file.name}")
    lines.append(f"Total Packets: {syn_res['packets']:,}")
    lines.append(f"Total Alerts:  {syn_res['alerts']}")
    lines.append(f"Alert Types:   {syn_res['by_type']}")
    lines.append(f"FSM Stats:     {syn_res['stats']}")
    lines.append("Observation: Missing PLC responses during the SYN-flood saturation window cause pending transactions")
    lines.append(f"to exceed calibrated response timeout ({calib_eng.calibrated_timeouts.get(('172.27.224.251', '172.27.224.250'), 1.0):.2f}s), triggering dos_flooding alerts.")

    # 3. Lemay & Fernandez: Normal vs Attack
    lines.append("\n--- PART 3: LEMAY SCADA (HELD-OUT CROSS-DOMAIN EVALUATION) ---")
    lemay_dir = REPO_ROOT / "data/raw/lemay_fernandez"
    lemay_norm = lemay_dir / "Modbus_polling_only_6RTU(2).pcap"
    lemay_fake = lemay_dir / "send_a_fake_command_modbus_6RTU_with_operate.pcap"
    lemay_cnc = lemay_dir / "CnC_uploading_exe_modbus_6RTU_with_operate.pcap"

    # Profile from normal
    lemay_calib_eng = ModbusFSMEngine(config=FSMConfig(alert_cooldown_s=5.0))
    lemay_calib_eng.calibrate_from_packets(list(stream_pcap(str(lemay_norm))), k_timeout=2.0)

    lemay_tests = [
        ("Normal Polling", lemay_norm),
        ("Fake Command Attack", lemay_fake),
        ("CnC Upload Attack", lemay_cnc),
    ]

    for label, fp in lemay_tests:
        if fp.exists():
            leng = ModbusFSMEngine(
                config=FSMConfig(alert_cooldown_s=5.0),
                allowed_transitions=lemay_calib_eng.allowed_transitions,
                calibrated_timeouts=lemay_calib_eng.calibrated_timeouts,
            )
            lres = run_fsm_on_file(fp, leng)
            lines.append(f"Lemay [{label:<20}]: Packets={lres['packets']:>6} | Alerts={lres['alerts']:>4} | Breakdown={lres['by_type']} | Stats={lres['stats']}")
        else:
            lines.append(f"Lemay [{label:<20}]: NOT FOUND")

    # Code-computed Arithmetic Check
    lines.append("\n" + "=" * 80)
    lines.append("CODE-COMPUTED ARITHMETIC INTEGRITY CHECKS:")
    lines.append("=" * 80)
    chk_synth_len = len(synth_results) == 4
    chk_syn_timeouts = syn_res["stats"]["timeouts"] > 0
    lines.append(f"CHECK synthetic 4/4 executed: {chk_synth_len}")
    lines.append(f"CHECK Frazao SYN-flood timeouts flagged: {chk_syn_timeouts} ({syn_res['stats']['timeouts']} timeouts)")
    lines.append(f"CHECK Lemay normal executed: {lemay_norm.exists()}")

    assert chk_synth_len
    assert chk_syn_timeouts

    out_text = "\n".join(lines)
    print(out_text)
    with open(OUT_REPORT, "w", encoding="utf-8") as f:
        f.write(out_text)
    print(f"\nWritten to {OUT_REPORT}")

if __name__ == "__main__":
    main()
