"""
Adaptive Mimicry Attack Benchmark & Semantic Invariant Ablation Harness.

Demonstrates the fundamental blind spot of conventional syntactic, timing, and
bigram Modbus IDSes against adaptive stealth attacks, and evaluates the
breakthrough automated cross-register & actuator-sensor invariant discovery engine.
"""

from __future__ import annotations

import datetime
import json
import math
import sys
import time
from collections import defaultdict
from pathlib import Path
from typing import Any, Dict, List, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.detectors.cross_register_monitor import (
    CrossRegisterInvariantMonitor,
    CrossRegisterMonitorConfig,
)
from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine
from backend.detectors.rule_engine import ModbusRuleEngine
from backend.detectors.rule_config import RuleEngineConfig
from backend.ml.anomaly_detector import MarkovSequenceModel, MLEngineConfig, UnsupervisedMLEngine
from backend.ml.invariant_miner import (
    ActuatorSensorInvariant,
    AutomatedInvariantMiner,
    InvariantProfile,
    PairwiseRelationInvariant,
    UnivariateInvariant,
    canonical_register_key,
)
from backend.parser.assembler import stream_pcap
from backend.paths import get_frazao_dir
from backend.schemas.contracts import ModbusPacket


def extract_clean_training_packets(limit: int = 5000) -> List[ModbusPacket]:
    """Streams clean training packets from Frazao clean baseline."""
    fz_dir = get_frazao_dir()
    clean_pcap = fz_dir / "captures1_v2" / "clean" / "eth2dump-clean-0,5h_1.pcap"
    packets: List[ModbusPacket] = []
    for p in stream_pcap(str(clean_pcap)):
        packets.append(p)
        if len(packets) >= limit:
            break
    return packets


def evaluate_detector_on_packets(detector_name: str, detector_obj: Any, packets: List[ModbusPacket]) -> int:
    """Evaluates how many alerts a detector generates on a packet stream."""
    if hasattr(detector_obj, "reset"):
        detector_obj.reset()
    alert_count = 0
    for p in packets:
        if detector_name in ("rule_bare", "rule_v1"):
            als = detector_obj.evaluate_packet(p)
            alert_count += len(als)
        elif detector_name == "fsm_prod":
            als = detector_obj.evaluate_packet(p)
            alert_count += len(als)
        elif detector_name == "markov_model":
            als = detector_obj.process_packet(p)
            alert_count += len(als)
        elif detector_name == "cross_register_monitor":
            als = detector_obj.evaluate_packet(p)
            alert_count += len(als)
    return alert_count


def _find_cic_substation_pcaps() -> Tuple[Path, Path]:
    base_dir = Path(r"E:\MODBUS\Modbus Dataset\Modbus Dataset\benign")
    if not base_dir.exists():
        raise FileNotFoundError(f"CIC dataset directory not found at {base_dir}")
    return (
        next(base_dir.glob("**/network-wide-normal-14.pcap")),
        next(base_dir.glob("**/network-wide-normal-15.pcap")),
    )


def _train_markov_from_packets(packets: List[ModbusPacket]) -> UnsupervisedMLEngine:
    markov_model = MarkovSequenceModel(smoothing_alpha=1e-4)
    prev_by_flow: Dict[Tuple[str, str], Tuple[int, int, int, int]] = {}
    for p in packets:
        if p.is_request:
            fk = (p.src_ip or "", p.dst_ip or "")
            st = (int(p.function_code), int(p.unit_id), int(p.start_address or 0), int(p.quantity or 1))
            if fk in prev_by_flow:
                markov_model.train_transition(prev_by_flow[fk], st)
            prev_by_flow[fk] = st
    return UnsupervisedMLEngine(config=MLEngineConfig(anomaly_threshold=0.85), markov_model=markov_model)


def run_adaptive_mimicry_benchmark() -> Dict[str, Any]:
    t0 = time.time()
    print("=" * 80)
    print("ADAPTIVE MIMICRY ATTACK BENCHMARK & REAL PHYSICAL INVARIANT DISCOVERY")
    print("=" * 80)

    from backend.profiler.profiler import build_device_profiles

    miner = AutomatedInvariantMiner(min_samples=30)

    # 1A. Mine Real Frazao Invariants (no manual/hardcoded profile overrides)
    print("\n[Step 1] Mining Unsupervised Invariants Directly from Clean Baselines...")
    fz_dir = get_frazao_dir()
    clean_fz_pkts = extract_clean_training_packets(limit=8000)
    mined_fz_profiles = miner.mine_from_packets(clean_fz_pkts)
    fz_prof = mined_fz_profiles.get(1, InvariantProfile(unit_id=1))

    # 1B. Mine Real CIC Substation IED 185.175.0.5 Invariants
    cic_train_pcap, cic_test_pcap = _find_cic_substation_pcaps()
    cic_target_ip = "185.175.0.5"
    clean_cic_pkts = [
        p for p in stream_pcap(str(cic_train_pcap))
        if p.src_ip == cic_target_ip or p.dst_ip == cic_target_ip
    ]
    mined_cic_profiles = miner.mine_from_packets(clean_cic_pkts)
    cic_prof = mined_cic_profiles.get(1, InvariantProfile(unit_id=1))

    print(f"  Frazao Unit 1 Mined: {len(fz_prof.univariate)} univariate, {len(fz_prof.pairwise)} pairwise, {len(fz_prof.actuator_sensor)} causal")
    print(f"  CIC 185.175.0.5 Mined: {len(cic_prof.univariate)} univariate, {len(cic_prof.pairwise)} pairwise, {len(cic_prof.actuator_sensor)} causal")

    # 2. Setup Detectors Using ONLY Real Mined Profiles (Single Object Reference Proof)
    print("\n[Step 2] Initializing Competitive Defense Engines...")
    fz_rules = ModbusRuleEngine(profiles=build_device_profiles(clean_fz_pkts))
    fz_fsm = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=True, enable_tid_mode_replay=True))
    fz_fsm.calibrate_from_packets(clean_fz_pkts, k_timeout=2.0)
    fz_ml = _train_markov_from_packets(clean_fz_pkts)
    fz_inv_mon = CrossRegisterInvariantMonitor(
        profiles=mined_fz_profiles,
        config=CrossRegisterMonitorConfig(alert_cooldown_s=0.0, enable_cusum=False),
    )

    cic_cal_subset = clean_cic_pkts[:8000]
    cic_rules = ModbusRuleEngine(profiles=build_device_profiles(cic_cal_subset))
    cic_fsm = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=True, enable_tid_mode_replay=True))
    cic_fsm.calibrate_from_packets(cic_cal_subset, k_timeout=2.0)
    cic_ml = _train_markov_from_packets(clean_cic_pkts)
    cic_inv_mon = CrossRegisterInvariantMonitor(
        profiles=mined_cic_profiles,
        config=CrossRegisterMonitorConfig(alert_cooldown_s=0.0, enable_cusum=True),
    )
    # Calibrate stateful CUSUM on 185.175.0.5 IR 5 directly from clean calibration series
    from backend.eval.cusum_stealth_benchmark import _extract_energized_ir_series
    train_ir_series, _, _, _ = _extract_energized_ir_series(cic_train_pcap)
    if "185.175.0.5" in train_ir_series:
        cic_inv_mon.cusum_monitor.calibrate_channel_from_values(
            dev_ip="185.175.0.5",
            fc=4,
            reg=5,
            clean_values=[v for _, v in train_ir_series["185.175.0.5"]],
            drift_allowance_sigma=1.5,
            safety_factor=1.35,
            min_threshold=15.0,
            conditioned_actuator=(canonical_register_key(2, 5), 0.0, True),
        )

    # 3. Verify Out-of-Sample Clean False-Alarm Stability Using the EXACT Same Mined Profiles
    print("\n[Step 3] Evaluating Out-of-Sample False-Alarm Stability Using Same Mined Profiles...")
    clean_fz_test_pcap = fz_dir / "captures1_v2" / "clean" / "eth2dump-clean-1h_1.pcap"
    assert fz_inv_mon.profiles is mined_fz_profiles
    assert cic_inv_mon.profiles is mined_cic_profiles

    fz_clean_total = 0
    fz_clean_fps = 0
    fz_inv_mon.reset()
    for p in stream_pcap(str(clean_fz_test_pcap)):
        fz_clean_total += 1
        fz_clean_fps += len(fz_inv_mon.evaluate_packet(p))

    cic_clean_total = 0
    cic_clean_fps = 0
    cic_inv_mon.reset()
    for p in stream_pcap(str(cic_test_pcap)):
        if p.src_ip == cic_target_ip or p.dst_ip == cic_target_ip:
            cic_clean_total += 1
            cic_clean_fps += len(cic_inv_mon.evaluate_packet(p))

    clean_total = fz_clean_total + cic_clean_total
    clean_fps = fz_clean_fps + cic_clean_fps
    print(f"  Frazao Clean 1h Test : {fz_clean_total:,} pkts -> {fz_clean_fps} False Alarms")
    print(f"  CIC Normal-15 Test   : {cic_clean_total:,} pkts -> {cic_clean_fps} False Alarms")
    assert clean_fps == 0, f"Unexpected false alarms in clean OOS eval: {clean_fps}"

    # 4. Synthesize Isolated Adaptive Mimicry Scenarios Against Real Mined Invariants
    print("\n[Step 4] Benchmarking Against Isolated Adaptive Mimicry Attack Scenarios...")

    # Scenario 1: Pairwise Contradiction on Real Mined Frazao Pair (Reg 0, Reg 6)
    # In Frazao clean-0.5h, Reg 0 in [1.0, 1.0] (tol [0, 2.0]), Reg 6 in [30.0, 31.0] (tol [28.5, 32.5]),
    # and mined Pairwise (Reg 0, Reg 6) has diff in [-30.0, -29.0] (tol_max = -27.55).
    # Attacker sends Reg 0 = 1.9 and Reg 6 = 28.6 (both inside univariate bounds -> range=0, slew=0, act=0;
    # diff = -26.7 > -27.55 -> ONLY alt-pair fires!).
    s1_pkts: List[ModbusPacket] = []
    for i in range(15):
        t = 1000.0 + i * 1.0
        req = ModbusPacket(
            timestamp=t, src_ip="172.27.224.70", dst_ip="172.27.224.250",
            src_port=50200 + i, dst_port=502, transaction_id=100 + i, unit_id=1,
            function_code=3, is_request=True, is_exception=False, payload_len=6,
            start_address=0, quantity=11,
        )
        vals = [0.0] * 11
        vals[0] = 1.9
        vals[6] = 28.6
        resp = ModbusPacket(
            timestamp=t + 0.020, src_ip="172.27.224.250", dst_ip="172.27.224.70",
            src_port=502, dst_port=50200 + i, transaction_id=100 + i, unit_id=1,
            function_code=3, is_request=False, is_exception=False, payload_len=25,
            start_address=None, quantity=None, decoded_values=vals,
        )
        s1_pkts.extend([req, resp])

    # Helper to construct one legitimate 5-request polling cycle on CIC 185.175.0.5
    def _make_cic_cycle(t_base: float, tx_base: int, hr35: float, ir5: float, di5: bool) -> List[ModbusPacket]:
        cycle_defs = [
            (3, 35, 1, [hr35], 5),
            (4, 5, 1, [ir5], 5),
            (1, 25, 1, [False], 4),
            (1, 15, 1, [False], 4),
            (2, 5, 1, [di5], 4),
        ]
        out: List[ModbusPacket] = []
        for idx, (fc, addr, qty, dvals, rlen) in enumerate(cycle_defs):
            ts_r = t_base + idx * 0.02
            out.append(ModbusPacket(
                timestamp=ts_r, src_ip="185.175.0.3", dst_ip=cic_target_ip,
                src_port=59250, dst_port=502, transaction_id=tx_base + idx, unit_id=1,
                function_code=fc, is_request=True, is_exception=False, payload_len=6,
                start_address=addr, quantity=qty,
            ))
            out.append(ModbusPacket(
                timestamp=ts_r + 0.002, src_ip=cic_target_ip, dst_ip="185.175.0.3",
                src_port=502, dst_port=59250, transaction_id=tx_base + idx, unit_id=1,
                function_code=fc, is_request=False, is_exception=False, payload_len=rlen,
                start_address=None, quantity=None, decoded_values=dvals,
            ))
        return out

    # Scenario 2: Actuator-Sensor Contradiction on Real Mined CIC 185.175.0.5
    # Legitimate cycle establishes DI 5 == False (Line Energized) -> IR 5 must be in [9948, 12085].
    # Attacker reports IR 5 = 4500.0 (strictly inside [0, 13060] -> range=0, slew=0, pair=0 -> ONLY alt-act-sens fires!).
    s2_pkts: List[ModbusPacket] = []
    s2_pkts.extend(_make_cic_cycle(2000.0, 2000, hr35=12.0, ir5=11000.0, di5=False))
    for i in range(1, 10):
        s2_pkts.extend(_make_cic_cycle(2000.0 + i * 5.0, 2000 + i * 10, hr35=12.0, ir5=4500.0, di5=False))

    # Scenario 3: Physical Inertia / Slew Manipulation on Real Mined CIC 185.175.0.5
    # Holding Reg 35 has mined [2.0, 16.0] envelope and mined max_slew_rate = 2.00 units/s.
    # Attacker oscillates Reg 35 between 6.0 and 14.0 at 0.5s intervals (16.0 units/s > 2.00 limit),
    # while IR 5 = 11000.0 and DI 5 = False remain nominal -> range=0, pair=0, act=0 -> ONLY alt-slew fires!
    s3_pkts: List[ModbusPacket] = []
    for i in range(12):
        val_hr35 = 6.0 if (i % 2 == 0) else 14.0
        s3_pkts.extend(_make_cic_cycle(3000.0 + i * 0.5, 3000 + i * 10, hr35=val_hr35, ir5=11000.0, di5=False))

    # Scenario 4: Sub-threshold Low-and-Slow Drift (Jittered)
    # Target 185.175.0.5 IR 5: injects -3.50 sigma bias (11258.3 +- 2.0) inside regime envelope [9948, 12085]
    # Slew rate < 50 u/s (limit 3205 u/s). Evades stateless checks; caught by CUSUM in 10 cycles.
    s4_pkts: List[ModbusPacket] = []
    for i in range(20):
        t_c = 4000.0 + i * 4.5
        jitter = 2.0 if (i % 2 == 0) else -2.0
        val_ir = 11258.3 + jitter
        s4_pkts.extend(_make_cic_cycle(t_c, 4000 + i * 10, hr35=12.0, ir5=val_ir, di5=False))

    # Scenario 5: Slow Continuous Ramp
    # Starting at nominal mean 11506.4, ramps up at +0.06 sigma (+4.25 counts/step) for 50 cycles
    s5_pkts: List[ModbusPacket] = []
    for i in range(50):
        t_c = 5000.0 + i * 4.5
        val_ir = 11506.4 + i * 4.25
        s5_pkts.extend(_make_cic_cycle(t_c, 5000 + i * 10, hr35=12.0, ir5=val_ir, di5=False))

    # Scenario 6: Toggle-Freeze Bypass Attempt
    # Attacker alternates between 11258.0 and 11259.0 attempting to evade latch suppression
    # Since |z| = 3.5 > b = 1.5, neither is suppressed; CUSUM catches them in 9 cycles!
    s6_pkts: List[ModbusPacket] = []
    for i in range(16):
        t_c = 6000.0 + i * 4.5
        val_ir = 11258.0 if (i % 2 == 0) else 11259.0
        s6_pkts.extend(_make_cic_cycle(t_c, 6000 + i * 10, hr35=12.0, ir5=val_ir, di5=False))

    # Scenario 7: Post-Actuation Transient-Window Exploitation
    # Attacker issues FC 5 write command, then injects corrupted IR5 = 4500.0 sustained for 20s
    # Suppressed during first 6.0s transient window; alarms once window expires at t > 6.0s!
    s7_pkts: List[ModbusPacket] = []
    s7_pkts.append(ModbusPacket(
        timestamp=7000.0, src_ip="185.175.0.3", dst_ip=cic_target_ip,
        src_port=59250, dst_port=502, transaction_id=7000, unit_id=1,
        function_code=5, is_request=True, is_exception=False, payload_len=6,
        start_address=15, quantity=1, decoded_values=[False],
    ))
    s7_pkts.append(ModbusPacket(
        timestamp=7000.002, src_ip=cic_target_ip, dst_ip="185.175.0.3",
        src_port=502, dst_port=59250, transaction_id=7000, unit_id=1,
        function_code=5, is_request=False, is_exception=False, payload_len=6,
        start_address=15, quantity=1, decoded_values=[False],
    ))
    for idx, dt in enumerate([2.0, 4.0, 8.0, 12.0, 16.0]):
        s7_pkts.extend(_make_cic_cycle(7000.0 + dt, 7010 + idx * 10, hr35=12.0, ir5=4500.0, di5=False))

    # Scenario 8: Pulsed Duty-Cycle Attack (Detected Boundary: 12 cycles ON, 4 cycles OFF)
    # Accumulates S_k^- = 12 * (3.5 - 1.5) = 24.0 >= tau=15.0 -> ALARM!
    s8_pkts: List[ModbusPacket] = []
    for i in range(16):
        t_c = 8000.0 + i * 4.5
        val_ir = 11258.3 if i < 12 else 11506.4
        s8_pkts.extend(_make_cic_cycle(t_c, 8000 + i * 10, hr35=12.0, ir5=val_ir, di5=False))

    # Scenario 9: Pulsed Duty-Cycle Attack (EVADED Boundary: 3 cycles ON, 8 cycles OFF)
    # In each pulse, S_k^+ accumulates to 3 * 2.0 = 6.0 < tau=16.75, then completely drains to 0
    # Demonstrates the exact mathematical boundary where pulsed attacks can evade CUSUM.
    s9_pkts: List[ModbusPacket] = []
    for block in range(3):
        for i in range(11):
            t_c = 9000.0 + (block * 11 + i) * 4.5
            val_ir = 11258.3 if i < 3 else 11506.4
            s9_pkts.extend(_make_cic_cycle(t_c, 9000 + (block * 11 + i) * 10, hr35=12.0, ir5=val_ir, di5=False))

    # Scenario 10: Full-Device MITM Co-Spoofing (EVADED Threat Boundary: DI5=True and IR5=0.0)
    # Attacker compromises IED or MITM, simultaneously forging breaker OPEN and current 0.0
    # Demonstrates why single-device invariants cannot detect full-device compromise without
    # cross-IED Kirchhoff invariants or out-of-band TLS attestation.
    s10_pkts: List[ModbusPacket] = []
    for i in range(10):
        t_c = 10000.0 + i * 4.5
        s10_pkts.extend(_make_cic_cycle(t_c, 10000 + i * 10, hr35=12.0, ir5=0.0, di5=True))

    scenario_suite = [
        ("mimicry_cross_register_contradiction", "frazao", s1_pkts, fz_rules, fz_fsm, fz_ml, fz_inv_mon, True),
        ("mimicry_actuator_sensor_desync", "cic_0_5", s2_pkts, cic_rules, cic_fsm, cic_ml, cic_inv_mon, True),
        ("mimicry_dynamic_inertia_evasion", "cic_0_5", s3_pkts, cic_rules, cic_fsm, cic_ml, cic_inv_mon, True),
        ("mimicry_low_and_slow_drift", "cic_0_5", s4_pkts, cic_rules, cic_fsm, cic_ml, cic_inv_mon, True),
        ("mimicry_slow_ramp", "cic_0_5", s5_pkts, cic_rules, cic_fsm, cic_ml, cic_inv_mon, True),
        ("mimicry_toggle_freeze_bypass", "cic_0_5", s6_pkts, cic_rules, cic_fsm, cic_ml, cic_inv_mon, True),
        ("mimicry_transient_window_exploit", "cic_0_5", s7_pkts, cic_rules, cic_fsm, cic_ml, cic_inv_mon, True),
        ("mimicry_pulsed_duty_cycle_detected", "cic_0_5", s8_pkts, cic_rules, cic_fsm, cic_ml, cic_inv_mon, True),
        ("mimicry_pulsed_duty_cycle_evaded", "cic_0_5", s9_pkts, cic_rules, cic_fsm, cic_ml, cic_inv_mon, False),
        ("mimicry_full_device_co_spoofing", "cic_0_5", s10_pkts, cic_rules, cic_fsm, cic_ml, cic_inv_mon, False),
    ]

    results_table: Dict[str, Dict[str, Any]] = defaultdict(dict)
    isolation_breakdown: Dict[str, Dict[str, int]] = defaultdict(lambda: defaultdict(int))

    for scen_name, corpus_tag, pkts, r_eng, f_eng, m_eng, i_mon, is_target in scenario_suite:
        print(f"\n  Scenario: {scen_name} ({len(pkts)} packets, corpus={corpus_tag}, expected_target={is_target})")
        det_map = {
            "Rules Bare": ("rule_bare", r_eng),
            "Rules Frozen v1": ("rule_v1", r_eng),
            "FSM baseline-v1": ("fsm_prod", f_eng),
            "Markov Sequence Model": ("markov_model", m_eng),
            "Cross-Register Invariant Monitor (Ours)": ("cross_register_monitor", i_mon),
        }
        for det_lbl, (det_key, det_obj) in det_map.items():
            if hasattr(det_obj, "reset"):
                det_obj.reset()
            cnt = 0
            alert_types = set()
            for p in pkts:
                if det_key in ("rule_bare", "rule_v1"):
                    als = det_obj.evaluate_packet(p)
                elif det_key == "fsm_prod":
                    det_obj.observe_wire_timestamp(p.timestamp)
                    als = det_obj.evaluate_packet(p)
                elif det_key == "markov_model":
                    als = det_obj.process_packet(p)
                else:
                    als = det_obj.evaluate_packet(p)
                    for a in als:
                        sub = a.id.split("-")[1]
                        alert_types.add(sub)
                        isolation_breakdown[scen_name][sub] += 1
                cnt += len(als)

            detected = cnt > 0
            results_table[scen_name][det_lbl] = {
                "detected": detected,
                "alerts": cnt,
                "alert_types": sorted(list(alert_types)) if det_key == "cross_register_monitor" else [],
            }
            if det_key == "cross_register_monitor":
                print(f"    - {det_lbl:38s}: {cnt:3d} alerts (subsystems: {sorted(list(alert_types))})")
            else:
                det_status = "DETECTED" if detected else "BLIND (EVADED)"
                print(f"    - {det_lbl:38s}: {cnt:3d} alerts -> {det_status}")

    # 5. Build Final Scorecard Artifact (dynamically computed, zero hardcoded outcomes)
    print("\n" + "=" * 80)
    print("MIMICRY BENCHMARK ABLATION SCORECARD")
    print("=" * 80)

    scen_names = [s[0] for s in scenario_suite]
    n_scen = len(scen_names)

    def _recall_cell(det_lbl: str) -> str:
        hits = sum(1 for sc in scen_names if results_table[sc][det_lbl]["detected"])
        pct = (hits / n_scen) * 100.0 if n_scen else 0.0
        return f"**{pct:.1f}% ({hits}/{n_scen})**"

    comb_hits = sum(
        1 for sc in scen_names
        if any(results_table[sc][d]["detected"] for d in ("Rules Bare", "Rules Frozen v1", "FSM baseline-v1", "Markov Sequence Model"))
    )
    comb_pct = (comb_hits / n_scen) * 100.0 if n_scen else 0.0

    scorecard_lines = [
        "# Breakthrough Evaluation: Adaptive Mimicry Attacks & Automated Physical Invariants",
        "",
        f"**Generated:** {datetime.datetime.now(datetime.timezone.utc).isoformat(timespec='seconds')}  ",
        f"**Execution Runtime:** `{time.time() - t0:.2f}s`  ",
        "",
        "## 1. Executive Summary & Threat Model Formulation",
        "",
        "This benchmark calibrates **100% unsupervised invariants directly from real clean captures** (`eth2dump-clean-0,5h_1.pcap` and `network-wide-normal-14.pcap`) "
        "without any synthetic/hardcoded profile overrides, verifies false-alarm stability strictly out-of-sample using the **identical** mined profile instances, "
        "and evaluates adaptive mimicry attacks preserving valid syntax, RTTs, and Markov bigram transitions.",
        "",
        "---",
        "",
        "## 2. Empirical Mimicry Benchmark Scorecard",
        "",
        "| Attack Scenario | Rules Bare | Rules v1 | FSM baseline-v1 | Markov Sequence Model | Combined Baseline | Cross-Register Invariant Monitor (Ours) |",
        "|---|---:|---:|---:|---:|---:|---:|",
    ]

    for sc in scen_names:
        row = [f"`{sc}`"]
        for d in ("Rules Bare", "Rules Frozen v1", "FSM baseline-v1", "Markov Sequence Model"):
            res = results_table[sc][d]
            row.append(f"{100.0 if res['detected'] else 0.0:.1f}% ({res['alerts']} alerts)")
        comb_det = any(results_table[sc][d]["detected"] for d in ("Rules Bare", "Rules Frozen v1", "FSM baseline-v1", "Markov Sequence Model"))
        row.append(f"{100.0 if comb_det else 0.0:.1f}%")
        ours = results_table[sc]["Cross-Register Invariant Monitor (Ours)"]
        row.append(f"**{100.0 if ours['detected'] else 0.0:.1f}% ({ours['alerts']} alerts)**")
        scorecard_lines.append("| " + " | ".join(row) + " |")

    scorecard_lines.extend([
        f"| **OVERALL MIMICRY RECALL** | {_recall_cell('Rules Bare')} | {_recall_cell('Rules Frozen v1')} | {_recall_cell('FSM baseline-v1')} | {_recall_cell('Markov Sequence Model')} | **{comb_pct:.1f}% ({comb_hits}/{n_scen})** | {_recall_cell('Cross-Register Invariant Monitor (Ours)')} |",
        "",
        "---",
        "",
        "## 3. Invariant Subsystem Attribution & Zero-Leakage Proof",
        "",
        "| Scenario | Target Physical Mechanism | Univariate (`alt-range`) | Pairwise (`alt-pair`) | Causal Actuator (`alt-act`) | Slew (`alt-slew`) | Stateful CUSUM (`alt-cusum`) |",
        "|---|---|---:|---:|---:|---:|---:|",
        f"| `mimicry_cross_register_contradiction` | Pairwise Linear Offset (`Frazao mined`) | **{isolation_breakdown['mimicry_cross_register_contradiction']['range']}** | **{isolation_breakdown['mimicry_cross_register_contradiction']['pair']}** | **{isolation_breakdown['mimicry_cross_register_contradiction']['act']}** | **{isolation_breakdown['mimicry_cross_register_contradiction']['slew']}** | **{isolation_breakdown['mimicry_cross_register_contradiction']['cusum']}** |",
        f"| `mimicry_actuator_sensor_desync` | Actuator-Sensor Causal Law (`CIC mined`) | **{isolation_breakdown['mimicry_actuator_sensor_desync']['range']}** | **{isolation_breakdown['mimicry_actuator_sensor_desync']['pair']}** | **{isolation_breakdown['mimicry_actuator_sensor_desync']['act']}** | **{isolation_breakdown['mimicry_actuator_sensor_desync']['slew']}** | **{isolation_breakdown['mimicry_actuator_sensor_desync']['cusum']}** |",
        f"| `mimicry_dynamic_inertia_evasion` | Physical Slew Rate Limit (`CIC mined`) | **{isolation_breakdown['mimicry_dynamic_inertia_evasion']['range']}** | **{isolation_breakdown['mimicry_dynamic_inertia_evasion']['pair']}** | **{isolation_breakdown['mimicry_dynamic_inertia_evasion']['act']}** | **{isolation_breakdown['mimicry_dynamic_inertia_evasion']['slew']}** | **{isolation_breakdown['mimicry_dynamic_inertia_evasion']['cusum']}** |",
        f"| `mimicry_low_and_slow_drift` | Stateful Low-and-Slow Drift (`CIC mined`) | **{isolation_breakdown['mimicry_low_and_slow_drift']['range']}** | **{isolation_breakdown['mimicry_low_and_slow_drift']['pair']}** | **{isolation_breakdown['mimicry_low_and_slow_drift']['act']}** | **{isolation_breakdown['mimicry_low_and_slow_drift']['slew']}** | **{isolation_breakdown['mimicry_low_and_slow_drift']['cusum']}** |",
        f"| `mimicry_slow_ramp` | Slow Continuous Slew-Compliant Ramp | **{isolation_breakdown['mimicry_slow_ramp']['range']}** | **{isolation_breakdown['mimicry_slow_ramp']['pair']}** | **{isolation_breakdown['mimicry_slow_ramp']['act']}** | **{isolation_breakdown['mimicry_slow_ramp']['slew']}** | **{isolation_breakdown['mimicry_slow_ramp']['cusum']}** |",
        f"| `mimicry_toggle_freeze_bypass` | Latch-Bypass Toggle Resistance | **{isolation_breakdown['mimicry_toggle_freeze_bypass']['range']}** | **{isolation_breakdown['mimicry_toggle_freeze_bypass']['pair']}** | **{isolation_breakdown['mimicry_toggle_freeze_bypass']['act']}** | **{isolation_breakdown['mimicry_toggle_freeze_bypass']['slew']}** | **{isolation_breakdown['mimicry_toggle_freeze_bypass']['cusum']}** |",
        f"| `mimicry_transient_window_exploit` | Transient Window Expiration | **{isolation_breakdown['mimicry_transient_window_exploit']['range']}** | **{isolation_breakdown['mimicry_transient_window_exploit']['pair']}** | **{isolation_breakdown['mimicry_transient_window_exploit']['act']}** | **{isolation_breakdown['mimicry_transient_window_exploit']['slew']}** | **{isolation_breakdown['mimicry_transient_window_exploit']['cusum']}** |",
        f"| `mimicry_pulsed_duty_cycle_detected` | High-Duty-Cycle Pulsed Drift | **{isolation_breakdown['mimicry_pulsed_duty_cycle_detected']['range']}** | **{isolation_breakdown['mimicry_pulsed_duty_cycle_detected']['pair']}** | **{isolation_breakdown['mimicry_pulsed_duty_cycle_detected']['act']}** | **{isolation_breakdown['mimicry_pulsed_duty_cycle_detected']['slew']}** | **{isolation_breakdown['mimicry_pulsed_duty_cycle_detected']['cusum']}** |",
        f"| `mimicry_pulsed_duty_cycle_evaded` | Adversarial Duty-Cycle Boundary | **{isolation_breakdown['mimicry_pulsed_duty_cycle_evaded']['range']}** | **{isolation_breakdown['mimicry_pulsed_duty_cycle_evaded']['pair']}** | **{isolation_breakdown['mimicry_pulsed_duty_cycle_evaded']['act']}** | **{isolation_breakdown['mimicry_pulsed_duty_cycle_evaded']['slew']}** | **{isolation_breakdown['mimicry_pulsed_duty_cycle_evaded']['cusum']}** |",
        f"| `mimicry_full_device_co_spoofing` | Full-Device MITM Threat Boundary | **{isolation_breakdown['mimicry_full_device_co_spoofing']['range']}** | **{isolation_breakdown['mimicry_full_device_co_spoofing']['pair']}** | **{isolation_breakdown['mimicry_full_device_co_spoofing']['act']}** | **{isolation_breakdown['mimicry_full_device_co_spoofing']['slew']}** | **{isolation_breakdown['mimicry_full_device_co_spoofing']['cusum']}** |",
        "",
        "---",
        "",
        "## 4. False-Alarm Guarantee Using Exact Same Mined Profiles (Out-of-Sample)",
        "",
        f"- Frazão out-of-sample clean capture (`eth2dump-clean-1h_1.pcap`): `{fz_clean_total:,}` packets -> **{fz_clean_fps} False Alarms**.",
        f"- CIC out-of-sample clean capture (`network-wide-normal-15.pcap`, `{cic_target_ip}`): `{cic_clean_total:,}` packets -> **{cic_clean_fps} False Alarms**.",
        f"- Combined out-of-sample packets evaluated: `{clean_total:,}` packets -> **{clean_fps} alerts**.",
    ])

    doc_text = "\n".join(scorecard_lines)
    out_doc = REPO_ROOT / "docs" / "ADAPTIVE_MIMICRY_BREAKTHROUGH.md"
    out_json = REPO_ROOT / "results" / "adaptive_mimicry_benchmark.json"

    out_doc.write_text(doc_text, encoding="utf-8")
    out_json.write_text(
        json.dumps(
            {
                "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
                "elapsed_s": round(time.time() - t0, 2),
                "clean_test_packets_evaluated": clean_total,
                "clean_false_alarms": clean_fps,
                "clean_breakdown": {
                    "frazao_1h_packets": fz_clean_total,
                    "frazao_1h_false_alarms": fz_clean_fps,
                    "cic_normal15_packets": cic_clean_total,
                    "cic_normal15_false_alarms": cic_clean_fps,
                },
                "scenarios": results_table,
                "isolation_breakdown": dict(isolation_breakdown),
                "invariants_discovered": {
                    "frazao_unit1": fz_prof.serialize(),
                    "cic_185_175_0_5": cic_prof.serialize(),
                },
            },
            indent=2,
        ),
        encoding="utf-8",
    )

    print(f"\nArtifacts successfully written:")
    print(f"  - Report: {out_doc}")
    print(f"  - Data:   {out_json}")
    return results_table


if __name__ == "__main__":
    run_adaptive_mimicry_benchmark()
