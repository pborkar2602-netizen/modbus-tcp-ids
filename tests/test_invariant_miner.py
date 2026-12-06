"""
Unit tests for Automated Physical & Semantic Invariant Miner.
"""

import pytest
from backend.ml.invariant_miner import (
    ActuatorSensorInvariant,
    AutomatedInvariantMiner,
    InvariantProfile,
    PairwiseRelationInvariant,
    UnivariateInvariant,
    canonical_register_key,
    canonical_register_tuple,
    parse_canonical_register_key,
)
from backend.schemas.contracts import ModbusPacket


def test_univariate_invariant_serialization():
    inv = UnivariateInvariant(
        min_value=10.0,
        max_value=50.0,
        max_slew_rate=5.0,
        mean=30.0,
        std=4.5,
        sample_count=100,
    )
    s = inv.serialize()
    restored = UnivariateInvariant.deserialize(s)
    assert restored.min_value == 10.0
    assert restored.max_value == 50.0
    assert restored.max_slew_rate == 5.0
    assert restored.mean == 30.0
    assert restored.std == 4.5
    assert restored.sample_count == 100


def test_pairwise_relation_invariant():
    pair = PairwiseRelationInvariant(
        reg_a=0,
        reg_b=1,
        min_diff=2.0,
        max_diff=10.0,
        mean_diff=6.0,
        std_diff=1.0,
        sample_count=50,
    )
    # Inside nominal range
    assert pair.check_violation(val_a=15.0, val_b=10.0) is None  # diff = 5.0 in [2, 10]

    # Underflow violation: diff = 0.0 - 15.0 = -15.0
    violation = pair.check_violation(val_a=0.0, val_b=15.0)
    assert violation is not None
    assert "diff_underflow" in violation

    # Overflow violation: diff = 30.0 - 5.0 = 25.0
    violation_over = pair.check_violation(val_a=30.0, val_b=5.0)
    assert violation_over is not None
    assert "diff_overflow" in violation_over

    # Serialization roundtrip
    s = pair.serialize()
    restored = PairwiseRelationInvariant.deserialize(s)
    assert restored.reg_a == 0
    assert restored.reg_b == 1
    assert restored.min_diff == 2.0
    assert restored.max_diff == 10.0


def test_actuator_sensor_invariant():
    inv_reg = ActuatorSensorInvariant(
        actuator_addr=6,
        actuator_state=0.0,
        sensor_reg=0,
        min_val=0.0,
        max_val=15.0,
        is_coil=False,
    )
    assert inv_reg.check_violation(val=10.0) is None
    viol = inv_reg.check_violation(val=30.0)
    assert viol is not None
    assert "sensor_overflow" in viol

    # Coil variant with backward compatibility
    inv_coil = ActuatorSensorInvariant(
        coil_addr=1,
        coil_state=False,
        sensor_reg=2,
        min_val=5.0,
        max_val=20.0,
    )
    assert inv_coil.is_coil is True
    assert inv_coil.coil_addr == 1
    assert inv_coil.coil_state is False
    assert inv_coil.check_violation(val=2.0) is not None

    # Serialization roundtrip
    s = inv_reg.serialize()
    restored = ActuatorSensorInvariant.deserialize(s)
    assert restored.actuator_addr == 6
    assert restored.actuator_state == 0.0
    assert restored.sensor_reg == 0
    assert restored.is_coil is False


def test_automated_invariant_miner_mining():
    # Construct synthetic clean packets:
    # 40 packets where Reg 0 is in [10, 20], Reg 1 is always Reg 0 - 5, and Actuator Reg 6 = 1.0
    packets = []
    base_t = 100.0
    for i in range(40):
        t = base_t + i * 1.0
        val0 = 10.0 + (i % 10)  # [10.0, 19.0]
        val1 = val0 - 5.0       # diff (val0 - val1) is exactly 5.0
        p = ModbusPacket(
            timestamp=t,
            src_ip="172.27.224.250",
            dst_ip="172.27.224.70",
            src_port=502,
            dst_port=50200,
            transaction_id=100 + i,
            unit_id=1,
            function_code=3,
            is_request=False,
            is_exception=False,
            payload_len=6,
            start_address=0,
            quantity=2,
            decoded_values=[val0, val1],
        )
        packets.append(p)

    miner = AutomatedInvariantMiner(min_samples=20)
    profiles = miner.mine_from_packets(packets)

    assert 1 in profiles
    prof = profiles[1]
    r0 = canonical_register_key(3, 0)
    r1 = canonical_register_key(3, 1)
    assert r0 in prof.univariate
    assert r1 in prof.univariate
    assert prof.univariate[r0].min_value == 10.0
    assert prof.univariate[r0].max_value == 19.0
    assert prof.univariate[r0].max_slew_rate >= 1.0

    # Verify pairwise difference was mined
    assert len(prof.pairwise) >= 1
    pair = prof.pairwise[0]
    assert pair.reg_a == r0 and pair.reg_b == r1
    assert abs(pair.mean_diff - 5.0) < 1e-4


def test_affine_pairwise_relation_invariant():
    """Verifies true affine relation V_a = 2.5 * V_b + 10.0 +/- 1.0."""
    pair = PairwiseRelationInvariant(
        reg_a=10,
        reg_b=20,
        min_diff=-1.0,
        max_diff=1.0,
        mean_diff=0.0,
        std_diff=0.2,
        sample_count=100,
        dev_a="185.175.0.4",
        dev_b="185.175.0.5",
        fc_a=3,
        fc_b=3,
        alpha=2.5,
        beta=10.0,
        r_squared=0.995,
    )

    # V_b = 4.0 -> expected V_a = 2.5 * 4.0 + 10.0 = 20.0
    # Inside nominal residual range [-1.0, 1.0]
    assert pair.check_violation(val_a=20.5, val_b=4.0) is None   # residual = 0.5
    assert pair.check_violation(val_a=19.5, val_b=4.0) is None   # residual = -0.5

    # Underflow violation: V_a = 15.0 -> residual = 15.0 - 20.0 = -5.0 < -1.0
    viol_under = pair.check_violation(val_a=15.0, val_b=4.0)
    assert viol_under is not None
    assert "affine_underflow" in viol_under

    # Overflow violation: V_a = 25.0 -> residual = 25.0 - 20.0 = 5.0 > 1.0
    viol_over = pair.check_violation(val_a=25.0, val_b=4.0)
    assert viol_over is not None
    assert "affine_overflow" in viol_over

    # Serialization roundtrip
    s = pair.serialize()
    restored = PairwiseRelationInvariant.deserialize(s)
    assert restored.dev_a == "185.175.0.4"
    assert restored.dev_b == "185.175.0.5"
    assert restored.alpha == 2.5
    assert restored.beta == 10.0
    assert restored.r_squared == 0.995


def test_mine_cross_ied_invariants_and_monitoring():
    from backend.detectors.cross_register_monitor import (
        CrossRegisterInvariantMonitor,
        CrossRegisterMonitorConfig,
    )

    # Construct synthetic multi-IED telemetry:
    # Device A (185.175.0.4) and Device B (185.175.0.5) polled every 2.0s
    # Physical coupling: Val_A = 3.0 * Val_B + 5.0
    packets = []
    base_t = 1000.0
    for i in range(30):
        t_cycle = base_t + i * 2.0
        val_b = 10.0 + i
        val_a = 3.0 * val_b + 5.0

        p_b = ModbusPacket(
            timestamp=t_cycle,
            src_ip="185.175.0.5",
            dst_ip="185.175.0.3",
            src_port=502,
            dst_port=50201,
            transaction_id=1000 + i * 2,
            unit_id=1,
            function_code=3,
            is_request=False,
            is_exception=False,
            payload_len=6,
            start_address=0,
            quantity=1,
            decoded_values=[val_b],
        )
        p_a = ModbusPacket(
            timestamp=t_cycle + 0.1,
            src_ip="185.175.0.4",
            dst_ip="185.175.0.3",
            src_port=502,
            dst_port=50202,
            transaction_id=1000 + i * 2 + 1,
            unit_id=1,
            function_code=3,
            is_request=False,
            is_exception=False,
            payload_len=6,
            start_address=0,
            quantity=1,
            decoded_values=[val_a],
        )
        packets.extend([p_b, p_a])

    miner = AutomatedInvariantMiner(min_samples=20)
    cross_invs = miner.mine_cross_ied_invariants(packets, sync_window_s=1.0, min_r2=0.90)

    assert len(cross_invs) == 1
    inv = cross_invs[0]
    assert inv.dev_a == "185.175.0.4"
    assert inv.dev_b == "185.175.0.5"
    assert pytest.approx(inv.alpha, abs=1e-3) == 3.0
    assert pytest.approx(inv.beta, abs=1e-3) == 5.0
    assert inv.r_squared > 0.99

    # Test live CrossRegisterInvariantMonitor detection
    monitor = CrossRegisterInvariantMonitor(
        config=CrossRegisterMonitorConfig(alert_cooldown_s=0.0),
        cross_ied_invariants=cross_invs,
    )

    # 1. Nominal packets generate 0 alerts
    als_b = monitor.evaluate_packet(packets[0])
    als_a = monitor.evaluate_packet(packets[1])
    assert len(als_b) == 0
    assert len(als_a) == 0

    # 2. Spoofed packet on Device A (Val_A = 999.0 while Val_B = 10.0 within same cycle)
    spoofed_a = ModbusPacket(
        timestamp=base_t + 0.15,
        src_ip="185.175.0.4",
        dst_ip="185.175.0.3",
        src_port=502,
        dst_port=50202,
        transaction_id=9999,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=6,
        start_address=0,
        quantity=1,
        decoded_values=[999.0],
    )
    als_spoof = monitor.evaluate_packet(spoofed_a)
    assert len(als_spoof) == 1
    assert "alt-crossied" in als_spoof[0].id
    assert als_spoof[0].severity == "critical"
    assert "Cross-IED" in als_spoof[0].explanation


def test_wire_format_request_response_address_pairing():
    """
    Verifies real Modbus TCP wire semantics: FC 03 and FC 04 response packets have
    start_address=None on the wire. AutomatedInvariantMiner and CrossRegisterInvariantMonitor
    must pair them with preceding requests via transaction_id to resolve true addresses
    (35 and 30005), and safely drop orphan pre-capture responses without start_address.
    """
    from backend.detectors.cross_register_monitor import (
        CrossRegisterInvariantMonitor,
        CrossRegisterMonitorConfig,
    )

    packets = []
    # Pre-capture orphan response (no preceding request, start_address=None) -> must be ignored
    packets.append(
        ModbusPacket(
            timestamp=99.0,
            src_ip="185.175.0.5",
            dst_ip="185.175.0.3",
            src_port=502,
            dst_port=59000,
            transaction_id=1,
            unit_id=1,
            function_code=3,
            is_request=False,
            is_exception=False,
            payload_len=5,
            start_address=None,
            quantity=None,
            decoded_values=[9999.0],
        )
    )

    for i in range(25):
        t = 100.0 + i * 1.0
        # FC 3 request to Holding Register 35 + response with start_address=None
        packets.append(
            ModbusPacket(
                timestamp=t,
                src_ip="185.175.0.3",
                dst_ip="185.175.0.5",
                src_port=59000,
                dst_port=502,
                transaction_id=100 + i,
                unit_id=1,
                function_code=3,
                is_request=True,
                is_exception=False,
                payload_len=6,
                start_address=35,
                quantity=1,
            )
        )
        packets.append(
            ModbusPacket(
                timestamp=t + 0.01,
                src_ip="185.175.0.5",
                dst_ip="185.175.0.3",
                src_port=502,
                dst_port=59000,
                transaction_id=100 + i,
                unit_id=1,
                function_code=3,
                is_request=False,
                is_exception=False,
                payload_len=5,
                start_address=None,
                quantity=None,
                decoded_values=[10.0],
            )
        )
        # FC 4 request to Input Register 5 + response with start_address=None
        packets.append(
            ModbusPacket(
                timestamp=t + 0.02,
                src_ip="185.175.0.3",
                dst_ip="185.175.0.5",
                src_port=59000,
                dst_port=502,
                transaction_id=200 + i,
                unit_id=1,
                function_code=4,
                is_request=True,
                is_exception=False,
                payload_len=6,
                start_address=5,
                quantity=1,
            )
        )
        packets.append(
            ModbusPacket(
                timestamp=t + 0.03,
                src_ip="185.175.0.5",
                dst_ip="185.175.0.3",
                src_port=502,
                dst_port=59000,
                transaction_id=200 + i,
                unit_id=1,
                function_code=4,
                is_request=False,
                is_exception=False,
                payload_len=5,
                start_address=None,
                quantity=None,
                decoded_values=[500.0 + i],
            )
        )

    miner = AutomatedInvariantMiner(min_samples=20)
    by_dev = miner.mine_by_device_from_packets(packets)
    assert ("185.175.0.5", 1) in by_dev
    prof = by_dev[("185.175.0.5", 1)]

    # Must NOT have created spurious addr=0 from the orphan response
    assert 0 not in prof.univariate
    # Holding Register 35 (FC 3 -> 400035) and Input Register 5 (FC 4 -> 300005) must both be resolved cleanly
    assert 400035 in prof.univariate
    assert 300005 in prof.univariate
    assert prof.univariate[400035].min_value == 10.0
    assert prof.univariate[300005].min_value == 500.0

    # Verify monitor resolves wire-format responses using request pairing
    mon = CrossRegisterInvariantMonitor(
        profiles=by_dev,
        config=CrossRegisterMonitorConfig(alert_cooldown_s=0.0),
    )
    req_atk = ModbusPacket(
        timestamp=200.0,
        src_ip="185.175.0.3",
        dst_ip="185.175.0.5",
        src_port=59000,
        dst_port=502,
        transaction_id=900,
        unit_id=1,
        function_code=4,
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=5,
        quantity=1,
    )
    resp_atk = ModbusPacket(
        timestamp=200.01,
        src_ip="185.175.0.5",
        dst_ip="185.175.0.3",
        src_port=502,
        dst_port=59000,
        transaction_id=900,
        unit_id=1,
        function_code=4,
        is_request=False,
        is_exception=False,
        payload_len=5,
        start_address=None,
        quantity=None,
        decoded_values=[9999.0],
    )
    assert mon.evaluate_packet(req_atk) == []
    als = mon.evaluate_packet(resp_atk)
    assert len(als) == 1
    assert "300005" in als[0].explanation


def test_canonical_register_mapping_disjointness():
    """
    Formally verifies that canonical_register_key maintains strictly disjoint
    integer namespaces across all four Modbus memory families across the entire
    16-bit uint16 address space (0..65535), eliminating cross-table collisions
    even when raw addresses exceed 10,000 (e.g. Coil 10005 vs Discrete Input 5).
    """
    raw_addresses = [0, 1, 5, 8, 35, 100, 9999, 10005, 30000, 65535]

    # For any raw address, each table must produce a unique, distinct canonical key
    for addr in raw_addresses:
        k_coil = canonical_register_key(1, addr)
        k_di = canonical_register_key(2, addr)
        k_ir = canonical_register_key(4, addr)
        k_hr = canonical_register_key(3, addr)

        # All four keys must be mutually distinct
        keys = {k_coil, k_di, k_ir, k_hr}
        assert len(keys) == 4, f"Collision detected for raw address {addr}: {keys}"

        # Write function codes must alias to identical family table
        assert canonical_register_key(5, addr) == k_coil
        assert canonical_register_key(15, addr) == k_coil
        assert canonical_register_key(6, addr) == k_hr
        assert canonical_register_key(16, addr) == k_hr

        # Range bounds per extended Modicon 6-digit convention across full uint16
        assert 0 <= k_coil <= 65535
        assert 100000 <= k_di <= 165535
        assert 300000 <= k_ir <= 365535
        assert 400000 <= k_hr <= 465535

        # Tuple and parse inversions
        assert canonical_register_tuple(1, addr) == ("coils", addr)
        assert canonical_register_tuple(2, addr) == ("discrete_inputs", addr)
        assert canonical_register_tuple(4, addr) == ("input_registers", addr)
        assert canonical_register_tuple(3, addr) == ("holding_registers", addr)

        assert parse_canonical_register_key(k_coil) == ("coils", addr)
        assert parse_canonical_register_key(k_di) == ("discrete_inputs", addr)
        assert parse_canonical_register_key(k_ir) == ("input_registers", addr)
        assert parse_canonical_register_key(k_hr) == ("holding_registers", addr)
