"""
Unit tests for Cross-Register Invariant Monitor & Adaptive Mimicry Benchmark.
"""

import pytest
from backend.detectors.cross_register_monitor import (
    CrossRegisterInvariantMonitor,
    CrossRegisterMonitorConfig,
)
from backend.detectors.cusum_monitor import CUSUMConfig, CUSUMResidualMonitor
from typing import Dict, List
from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine
from backend.detectors.rule_engine import ModbusRuleEngine
from backend.eval.adaptive_mimicry_benchmark import extract_clean_training_packets
from backend.ml.anomaly_detector import MarkovSequenceModel, MLEngineConfig, UnsupervisedMLEngine
from backend.ml.invariant_miner import (
    ActuatorSensorInvariant,
    InvariantProfile,
    PairwiseRelationInvariant,
    UnivariateInvariant,
    canonical_register_key,
)
from backend.profiler.profiler import build_device_profiles
from backend.schemas.contracts import ModbusPacket


def generate_adaptive_mimicry_scenarios(
    base_packets: List[ModbusPacket],
    invariants: InvariantProfile,
) -> Dict[str, List[ModbusPacket]]:
    scenarios: Dict[str, List[ModbusPacket]] = {}
    uid = invariants.unit_id
    qty = 11

    # Scenario 1: Pairwise difference violation
    s1_pkts: List[ModbusPacket] = []
    base_t = 1000.0
    for i in range(20):
        t = base_t + i * 1.0
        req = ModbusPacket(
            timestamp=t, src_ip="172.27.224.70", dst_ip="172.27.224.250",
            src_port=50200 + i, dst_port=502, transaction_id=100 + i, unit_id=uid,
            function_code=3, is_request=True, is_exception=False, payload_len=6,
            start_address=0, quantity=qty,
        )
        s1_pkts.append(req)
        forged_values = [0.0] * qty
        forged_values[0] = 20.0
        forged_values[1] = 35.0
        forged_values[6] = 31.0
        resp = ModbusPacket(
            timestamp=t + 0.025, src_ip="172.27.224.250", dst_ip="172.27.224.70",
            src_port=502, dst_port=50200 + i, transaction_id=100 + i, unit_id=uid,
            function_code=3, is_request=False, is_exception=False, payload_len=3 + qty * 2,
            start_address=0, quantity=qty, decoded_values=forged_values,
        )
        s1_pkts.append(resp)
    scenarios["mimicry_cross_register_contradiction"] = s1_pkts

    # Scenario 2: Actuator-sensor desync
    s2_pkts: List[ModbusPacket] = []
    base_t = 2000.0
    for i in range(15):
        t = base_t + i * 2.0
        req_act = ModbusPacket(
            timestamp=t, src_ip="172.27.224.70", dst_ip="172.27.224.250",
            src_port=50300 + i, dst_port=502, transaction_id=250 + i, unit_id=uid,
            function_code=6, is_request=True, is_exception=False, payload_len=6,
            start_address=6, quantity=1, decoded_values=[30.0],
        )
        s2_pkts.append(req_act)
        resp_act = ModbusPacket(
            timestamp=t + 0.015, src_ip="172.27.224.250", dst_ip="172.27.224.70",
            src_port=502, dst_port=50300 + i, transaction_id=250 + i, unit_id=uid,
            function_code=6, is_request=False, is_exception=False, payload_len=6,
            start_address=6, quantity=1, decoded_values=[30.0],
        )
        s2_pkts.append(resp_act)
        req_sens = ModbusPacket(
            timestamp=t + 0.050, src_ip="172.27.224.70", dst_ip="172.27.224.250",
            src_port=50300 + i, dst_port=502, transaction_id=200 + i, unit_id=uid,
            function_code=3, is_request=True, is_exception=False, payload_len=6,
            start_address=0, quantity=qty,
        )
        s2_pkts.append(req_sens)
        resp_vals = [0.0] * qty
        resp_vals[0] = 25.0
        resp_vals[1] = 18.0
        resp_vals[6] = 30.0
        read_sensor = ModbusPacket(
            timestamp=t + 0.075, src_ip="172.27.224.250", dst_ip="172.27.224.70",
            src_port=502, dst_port=50300 + i, transaction_id=200 + i, unit_id=uid,
            function_code=3, is_request=False, is_exception=False, payload_len=3 + qty * 2,
            start_address=0, quantity=qty, decoded_values=resp_vals,
        )
        s2_pkts.append(read_sensor)
    scenarios["mimicry_actuator_sensor_desync"] = s2_pkts

    # Scenario 3: High slew spike
    s3_pkts: List[ModbusPacket] = []
    base_t = 3000.0
    for i in range(20):
        t = base_t + i * 0.1
        val = 15.0 if (i % 2 == 0) else 35.0
        req = ModbusPacket(
            timestamp=t, src_ip="172.27.224.70", dst_ip="172.27.224.250",
            src_port=50400 + i, dst_port=502, transaction_id=300 + i, unit_id=uid,
            function_code=3, is_request=True, is_exception=False, payload_len=6,
            start_address=0, quantity=qty,
        )
        s3_pkts.append(req)
        resp_vals = [0.0] * qty
        resp_vals[0] = val
        resp_vals[1] = val - 5.0
        resp_vals[6] = 31.0
        resp = ModbusPacket(
            timestamp=t + 0.025, src_ip="172.27.224.250", dst_ip="172.27.224.70",
            src_port=502, dst_port=50400 + i, transaction_id=300 + i, unit_id=uid,
            function_code=3, is_request=False, is_exception=False, payload_len=3 + qty * 2,
            start_address=0, quantity=qty, decoded_values=resp_vals,
        )
        s3_pkts.append(resp)
    scenarios["mimicry_dynamic_inertia_evasion"] = s3_pkts
    return scenarios


@pytest.fixture
def target_invariants() -> InvariantProfile:
    prof = InvariantProfile(unit_id=1)
    r0 = canonical_register_key(3, 0)
    r1 = canonical_register_key(3, 1)
    r6 = canonical_register_key(3, 6)
    # Continuous sensor 0 & 1: envelope [0, 50], max_slew = 5.0 units/s
    prof.univariate[r0] = UnivariateInvariant(
        min_value=0.0,
        max_value=50.0,
        max_slew_rate=5.0,
        mean=25.0,
        std=5.0,
    )
    prof.univariate[r1] = UnivariateInvariant(
        min_value=0.0,
        max_value=50.0,
        max_slew_rate=5.0,
        mean=25.0,
        std=5.0,
    )
    # Discrete actuator register 6: [30, 31]
    prof.univariate[r6] = UnivariateInvariant(
        min_value=30.0,
        max_value=31.0,
        max_slew_rate=10.0,
        mean=30.5,
        std=0.5,
    )
    # Pairwise: Reg 0 - Reg 1 in [2.0, 15.0]
    prof.pairwise.append(
        PairwiseRelationInvariant(
            reg_a=r0,
            reg_b=r1,
            min_diff=2.0,
            max_diff=15.0,
            mean_diff=8.0,
            std_diff=1.0,
        )
    )
    # Actuator-Sensor: When Actuator Reg 6 == 30.0, Sensor Reg 0 in [0.0, 10.0]
    prof.actuator_sensor.append(
        ActuatorSensorInvariant(
            actuator_addr=r6,
            actuator_state=30.0,
            sensor_reg=r0,
            min_val=0.0,
            max_val=10.0,
            is_coil=False,
        )
    )
    return prof


def test_monitor_univariate_range_detection(target_invariants):
    monitor = CrossRegisterInvariantMonitor(
        profiles={1: target_invariants},
        config=CrossRegisterMonitorConfig(alert_cooldown_s=0.0),
    )
    # Nominal packet within [0, 31]
    p_norm = ModbusPacket(
        timestamp=100.0,
        src_ip="172.27.224.250",
        dst_ip="172.27.224.70",
        src_port=502,
        dst_port=50200,
        transaction_id=1,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=6,
        start_address=0,
        quantity=1,
        decoded_values=[15.0],
    )
    assert len(monitor.evaluate_packet(p_norm)) == 0

    # Out-of-bounds packet: 99.0
    p_bad = ModbusPacket(
        timestamp=101.0,
        src_ip="172.27.224.250",
        dst_ip="172.27.224.70",
        src_port=502,
        dst_port=50200,
        transaction_id=2,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=6,
        start_address=0,
        quantity=1,
        decoded_values=[99.0],
    )
    alerts = monitor.evaluate_packet(p_bad)
    assert len(alerts) >= 1
    assert alerts[0].attack_type == "false_data_injection"


def test_monitor_dynamic_slew_detection(target_invariants):
    monitor = CrossRegisterInvariantMonitor(
        profiles={1: target_invariants},
        config=CrossRegisterMonitorConfig(alert_cooldown_s=0.0),
    )
    # Step 1: baseline at t=100.0, val=0.0
    p1 = ModbusPacket(
        timestamp=100.0,
        src_ip="172.27.224.250",
        dst_ip="172.27.224.70",
        src_port=502,
        dst_port=50200,
        transaction_id=10,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=6,
        start_address=0,
        quantity=1,
        decoded_values=[0.0],
    )
    monitor.evaluate_packet(p1)

    # Step 2: instantaneous spike at t=100.1 (100ms later) to 15.0
    # Slew = 15.0 / 0.1 = 150.0 units/s (limit is 20.0)
    p2 = ModbusPacket(
        timestamp=100.1,
        src_ip="172.27.224.250",
        dst_ip="172.27.224.70",
        src_port=502,
        dst_port=50200,
        transaction_id=11,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=6,
        start_address=0,
        quantity=1,
        decoded_values=[15.0],
    )
    alerts = monitor.evaluate_packet(p2)
    assert len(alerts) >= 1
    assert "inertia violation" in alerts[0].explanation


def test_monitor_pairwise_algebraic_violation(target_invariants):
    monitor = CrossRegisterInvariantMonitor(
        profiles={1: target_invariants},
        config=CrossRegisterMonitorConfig(alert_cooldown_s=0.0),
    )
    # Reg 0 = 0.0, Reg 1 = 15.0 -> diff = -15.0 (violation of [1.0, 31.0]!)
    p = ModbusPacket(
        timestamp=100.0,
        src_ip="172.27.224.250",
        dst_ip="172.27.224.70",
        src_port=502,
        dst_port=50200,
        transaction_id=20,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=8,
        start_address=0,
        quantity=2,
        decoded_values=[0.0, 15.0],
    )
    alerts = monitor.evaluate_packet(p)
    assert len(alerts) >= 1
    assert "Cross-register physical invariant violated" in alerts[0].explanation


def test_monitor_actuator_sensor_contradiction(target_invariants):
    monitor = CrossRegisterInvariantMonitor(
        profiles={1: target_invariants},
        config=CrossRegisterMonitorConfig(alert_cooldown_s=0.0),
    )
    # 1. Command actuator register 6 = 30.0 (standby state)
    p_act = ModbusPacket(
        timestamp=100.0,
        src_ip="172.27.224.250",
        dst_ip="172.27.224.70",
        src_port=502,
        dst_port=50200,
        transaction_id=30,
        unit_id=1,
        function_code=6,
        is_request=False,
        is_exception=False,
        payload_len=6,
        start_address=6,
        quantity=1,
        decoded_values=[30.0],
    )
    monitor.evaluate_packet(p_act)

    # 2. Sensor register 0 reports 25.0 (exceeds 10.0 clean bound during standby!)
    p_sens = ModbusPacket(
        timestamp=100.1,
        src_ip="172.27.224.250",
        dst_ip="172.27.224.70",
        src_port=502,
        dst_port=50200,
        transaction_id=31,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=6,
        start_address=0,
        quantity=1,
        decoded_values=[25.0],
    )
    alerts = monitor.evaluate_packet(p_sens)
    assert len(alerts) >= 1
    assert "Actuator-sensor physical contradiction" in alerts[0].explanation


def test_adaptive_mimicry_legacy_evasion_vs_ours(target_invariants):
    """
    Demonstrates that legacy syntactic/FSM/Markov engines produce 0 alerts
    on adaptive semantic mimicry, while the invariant monitor achieves detection.
    """
    clean_pkts = extract_clean_training_packets(limit=1000)

    # Calibrate detectors
    dev_profiles = build_device_profiles(clean_pkts)
    rules = ModbusRuleEngine(profiles=dev_profiles)
    fsm = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=True, enable_tid_mode_replay=True))
    fsm.calibrate_from_packets(clean_pkts)

    markov = MarkovSequenceModel(smoothing_alpha=1e-4)
    prev = None
    for p in clean_pkts:
        if p.is_request:
            st = (p.function_code, p.unit_id, p.start_address or 0, p.quantity or 1)
            if prev is not None:
                markov.train_transition(prev, st)
            prev = st
    ml_engine = UnsupervisedMLEngine(config=MLEngineConfig(anomaly_threshold=0.85), markov_model=markov)

    monitor = CrossRegisterInvariantMonitor(
        profiles={1: target_invariants},
        config=CrossRegisterMonitorConfig(alert_cooldown_s=0.0),
    )

    scenarios = generate_adaptive_mimicry_scenarios(clean_pkts, target_invariants)

    for sc_name, pkts in scenarios.items():
        # Evaluate Rules
        rule_alerts = sum(len(rules.evaluate_packet(p)) for p in pkts)
        assert rule_alerts == 0, f"Rules should be completely blind to {sc_name}"

        # Evaluate FSM
        fsm.reset()
        fsm_alerts = sum(len(fsm.evaluate_packet(p)) for p in pkts)
        assert fsm_alerts == 0, f"FSM should be completely blind to {sc_name}"

        # Evaluate Markov ML Engine
        ml_engine.reset()
        ml_alerts = sum(len(ml_engine.process_packet(p)) for p in pkts)
        assert ml_alerts == 0, f"Markov model should be completely blind to {sc_name}"

        # Evaluate Cross-Register Monitor
        monitor.reset()
        mon_alerts = sum(len(monitor.evaluate_packet(p)) for p in pkts)
        assert mon_alerts > 0, f"Invariant monitor must detect {sc_name}"


def test_adaptive_mimicry_slow_ramp():
    """
    Evaluates slow continuous ramp (+0.05 sigma/step).
    Stateless bounds and slew limits are completely blind (slew = 0.5 << limit);
    CUSUM accumulates cumulative drift and detects the attack once bias crosses the deadband.
    """
    mon = CUSUMResidualMonitor(config=CUSUMConfig(drift_allowance=1.5, threshold=10.0, alert_cooldown_s=0.0))
    clean_history = [100.0] * 50
    mon.calibrate_channel_from_values(
        dev_ip="185.175.0.5",
        fc=4,
        reg=5,
        clean_values=clean_history,
        drift_allowance_sigma=1.5,
        safety_factor=1.35,
        min_threshold=10.0,
    )

    detected = False
    det_step = None
    for step in range(1, 35):
        # Ramp up slowly at +0.5 counts/step (+0.05 sigma)
        val = 100.0 + step * 0.5
        al = mon.update_value("185.175.0.5", 4, 5, val, 100.0 + step * 4.5)
        if al is not None and "alt-cusum" in al.id:
            detected = True
            det_step = step
            break

    assert detected, "CUSUM must detect slow continuous ramp attack"
    assert det_step is not None and 5 <= det_step <= 30


def test_adaptive_mimicry_toggle_freeze_bypass_resistance():
    """
    Evaluates an attacker who toggles between two constant biased values (135.0 and 136.0, z = +3.5 sigma)
    or sends identical constant readings attempting to trigger latch-suppression.
    Because |z| > b, out-of-deadband values are NEVER suppressed by repeat filters.
    CUSUM accumulates drift and alarms in <= 8 cycles.
    """
    mon = CUSUMResidualMonitor(config=CUSUMConfig(drift_allowance=1.5, threshold=10.0, alert_cooldown_s=0.0))
    clean_history = [100.0] * 50
    mon.calibrate_channel_from_values(
        dev_ip="185.175.0.5",
        fc=4,
        reg=5,
        clean_values=clean_history,
        drift_allowance_sigma=1.5,
        safety_factor=1.35,
        min_threshold=10.0,
    )

    # 1. Toggling attacker
    toggled_alerts = []
    for step in range(1, 10):
        val = 135.0 if step % 2 == 0 else 136.0
        al = mon.update_value("185.175.0.5", 4, 5, val, 200.0 + step * 4.5)
        if al and "alt-cusum" in al.id:
            toggled_alerts.append(al)
    assert len(toggled_alerts) >= 1, "Toggling between biased values must not evade CUSUM"

    # 2. Constant freeze attacker (zero jitter)
    mon.reset()
    constant_alerts = []
    for step in range(1, 10):
        al = mon.update_value("185.175.0.5", 4, 5, 135.0, 300.0 + step * 4.5)
        if al and "alt-cusum" in al.id:
            constant_alerts.append(al)
    assert len(constant_alerts) >= 1, "Constant biased values must NOT be suppressed by latch filter"


def test_adaptive_mimicry_transient_window_expiration():
    """
    Evaluates corruption injected right after an authorized FC 5 write command.
    The anomaly is suppressed during the 6.0s physical settling window,
    but deterministically triggers an alarm once the window expires at t > 6.0s.
    """
    r_act = canonical_register_key(1, 15)  # Coil 15
    r_sens = canonical_register_key(4, 5)  # Input Reg 5
    prof = InvariantProfile(unit_id=1)
    prof.actuator_sensor.append(
        ActuatorSensorInvariant(
            actuator_addr=r_act,
            actuator_state=False,
            sensor_reg=r_sens,
            min_val=9000.0,
            max_val=12500.0,
            is_coil=True,
        )
    )
    monitor = CrossRegisterInvariantMonitor(
        profiles={1: prof},
        config=CrossRegisterMonitorConfig(alert_cooldown_s=0.0, enable_cusum=False),
    )

    # 1. Authorized FC 5 write command at t = 100.0
    p_fc5 = ModbusPacket(
        timestamp=100.0, src_ip="185.175.0.3", dst_ip="185.175.0.5",
        src_port=59250, dst_port=502, transaction_id=1, unit_id=1,
        function_code=5, is_request=True, is_exception=False, payload_len=6,
        start_address=15, quantity=1, decoded_values=[False],
    )
    monitor.evaluate_packet(p_fc5)

    # Set coil 15 = False
    p_coil = ModbusPacket(
        timestamp=100.01, src_ip="185.175.0.5", dst_ip="185.175.0.3",
        src_port=502, dst_port=59250, transaction_id=2, unit_id=1,
        function_code=1, is_request=False, is_exception=False, payload_len=4,
        start_address=15, quantity=1, decoded_values=[False],
    )
    monitor.evaluate_packet(p_coil)

    # 2. Corrupt telemetry at t = 103.0 (within 6.0s transient window) -> SUPPRESSED
    p_coil_early = ModbusPacket(
        timestamp=103.0, src_ip="185.175.0.5", dst_ip="185.175.0.3",
        src_port=502, dst_port=59250, transaction_id=3, unit_id=1,
        function_code=1, is_request=False, is_exception=False, payload_len=4,
        start_address=15, quantity=1, decoded_values=[False],
    )
    monitor.evaluate_packet(p_coil_early)
    p_early = ModbusPacket(
        timestamp=103.01, src_ip="185.175.0.5", dst_ip="185.175.0.3",
        src_port=502, dst_port=59250, transaction_id=4, unit_id=1,
        function_code=4, is_request=False, is_exception=False, payload_len=5,
        start_address=5, quantity=1, decoded_values=[4500.0],
    )
    assert len(monitor.evaluate_packet(p_early)) == 0, "Corrupt telemetry within 6.0s transient window must be blanked"

    # 3. Corrupt telemetry at t = 108.0 (past 6.0s transient window) -> ALARM
    p_coil_late = ModbusPacket(
        timestamp=108.0, src_ip="185.175.0.5", dst_ip="185.175.0.3",
        src_port=502, dst_port=59250, transaction_id=5, unit_id=1,
        function_code=1, is_request=False, is_exception=False, payload_len=4,
        start_address=15, quantity=1, decoded_values=[False],
    )
    monitor.evaluate_packet(p_coil_late)
    p_late = ModbusPacket(
        timestamp=108.01, src_ip="185.175.0.5", dst_ip="185.175.0.3",
        src_port=502, dst_port=59250, transaction_id=6, unit_id=1,
        function_code=4, is_request=False, is_exception=False, payload_len=5,
        start_address=5, quantity=1, decoded_values=[4500.0],
    )
    alerts_late = monitor.evaluate_packet(p_late)
    assert len(alerts_late) >= 1, "Corrupt telemetry sustained past transient window must trigger alert"
    assert "actuator_sensor" in alerts_late[0].explanation or "alt-act" in alerts_late[0].id


def test_adaptive_mimicry_pulsed_duty_cycle_adversarial_boundary():
    """
    Evaluates the mathematical boundary between detected and evaded pulsed attacks:
    - Case A (Detected): 8 cycles ON (+3.5 sigma) -> accumulates S_k^+ = 16.0 >= tau=10.0 -> ALARMS!
    - Case B (Evaded): 3 cycles ON (+3.5 sigma) followed by 8 cycles OFF -> S_k^+ peaks at 6.0 < 10.0
      and completely resets to 0 before the next pulse -> EVADES CUSUM (Honest boundary characterization).
    """
    mon = CUSUMResidualMonitor(config=CUSUMConfig(drift_allowance=1.5, threshold=10.0, alert_cooldown_s=0.0))
    clean_history = [100.0] * 50
    mon.calibrate_channel_from_values(
        dev_ip="185.175.0.5",
        fc=4,
        reg=5,
        clean_values=clean_history,
        drift_allowance_sigma=1.5,
        safety_factor=1.35,
        min_threshold=10.0,
    )

    # Case A: Long pulse (8 cycles ON)
    mon.reset()
    long_pulse_detected = False
    for step in range(1, 9):
        al = mon.update_value("185.175.0.5", 4, 5, 135.0, 100.0 + step * 4.5)
        if al and "alt-cusum" in al.id:
            long_pulse_detected = True
            break
    assert long_pulse_detected, "Long pulsed injection must trigger CUSUM alert"

    # Case B: Micro pulse (3 cycles ON, 8 cycles OFF) repeated for 3 blocks
    mon.reset()
    micro_pulse_detected = False
    for block in range(3):
        for step in range(11):
            t = 200.0 + (block * 11 + step) * 4.5
            val = 135.0 if step < 3 else 100.0
            al = mon.update_value("185.175.0.5", 4, 5, val, t)
            if al and "alt-cusum" in al.id:
                micro_pulse_detected = True
                break
    assert not micro_pulse_detected, "Micro-pulsed attack with adequate cooling duty cycle evades CUSUM threshold"


def test_adaptive_mimicry_full_device_compromise_boundary():
    """
    Demonstrates the residual threat model boundary documented in Section VI:
    An attacker with full-device compromise simultaneously forges breaker state DI 5 = True (OPEN)
    and line current IR 5 = 0.0 without issuing write commands.
    Because DI 5 = True and IR 5 = 0.0 are mutually consistent under learned single-IED invariants,
    single-device invariant checks evaluate as CONSISTENT (EVADED).
    This proves why multi-device Kirchhoff conservation or out-of-band TLS is required for full-device compromise.
    """
    r_di = canonical_register_key(2, 5)   # Discrete Input 5
    r_ir = canonical_register_key(4, 5)   # Input Reg 5
    prof = InvariantProfile(unit_id=1)
    prof.actuator_sensor.append(
        ActuatorSensorInvariant(
            actuator_addr=r_di,
            actuator_state=False,  # When DI 5 == False (Closed/Energized) -> IR 5 in [9000, 12500]
            sensor_reg=r_ir,
            min_val=9000.0,
            max_val=12500.0,
            is_coil=False,
        )
    )
    monitor = CrossRegisterInvariantMonitor(
        profiles={1: prof},
        config=CrossRegisterMonitorConfig(alert_cooldown_s=0.0, enable_cusum=False),
    )

    # Attacker simultaneously injects DI 5 = True (breaker OPEN) and IR 5 = 0.0 (current ZERO)
    p_di = ModbusPacket(
        timestamp=100.0, src_ip="185.175.0.5", dst_ip="185.175.0.3",
        src_port=502, dst_port=59250, transaction_id=10, unit_id=1,
        function_code=2, is_request=False, is_exception=False, payload_len=4,
        start_address=5, quantity=1, decoded_values=[True],
    )
    p_ir = ModbusPacket(
        timestamp=100.02, src_ip="185.175.0.5", dst_ip="185.175.0.3",
        src_port=502, dst_port=59250, transaction_id=11, unit_id=1,
        function_code=4, is_request=False, is_exception=False, payload_len=5,
        start_address=5, quantity=1, decoded_values=[0.0],
    )

    alerts = monitor.evaluate_packet(p_di) + monitor.evaluate_packet(p_ir)
    assert len(alerts) == 0, "Full-device co-spoofing satisfies single-device regime invariant (Threat Model Boundary)"

