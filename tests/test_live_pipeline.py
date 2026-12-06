"""
End-to-End Integration Tests for Hybrid Detection Pipeline & CLI.
"""

import subprocess
import sys
import pytest
from pathlib import Path

from backend.fusion.pipeline import HybridDetectionPipeline, PipelineResult
from backend.ml.invariant_miner import (
    ActuatorSensorInvariant,
    InvariantProfile,
    UnivariateInvariant,
    canonical_register_key,
)
from backend.schemas.contracts import ModbusPacket
from backend.detectors.cross_register_monitor import CrossRegisterMonitorConfig


@pytest.fixture
def clean_substation_packet():
    return ModbusPacket(
        timestamp=100.0,
        src_ip="185.175.0.3",
        dst_ip="185.175.0.5",
        src_port=59250,
        dst_port=502,
        transaction_id=100,
        unit_id=1,
        function_code=3,
        is_request=True,
        is_exception=False,
        payload_len=6,
        start_address=35,
        quantity=1,
    )


def test_pipeline_initialization():
    pipeline = HybridDetectionPipeline()
    assert pipeline.rule_engine is not None
    assert pipeline.fsm_engine is not None
    assert pipeline.telemetry_detector is not None
    assert pipeline.invariant_monitor is not None
    assert pipeline.correlator is not None
    assert pipeline.stats.total_packets == 0


def test_pipeline_clean_traffic(clean_substation_packet):
    pipeline = HybridDetectionPipeline()
    alerts = pipeline.evaluate_packet(clean_substation_packet)
    assert len(alerts) == 0
    assert pipeline.stats.raw_alerts_total == 0
    assert pipeline.stats.confirmed_incidents == 0


def test_pipeline_detects_rule_violation():
    pipeline = HybridDetectionPipeline()
    # Length manipulation / MBAP length inconsistency (Rule R9)
    bad_pkt = ModbusPacket(
        timestamp=105.0,
        src_ip="192.168.1.100",
        dst_ip="192.168.1.5",
        src_port=45000,
        dst_port=502,
        transaction_id=101,
        unit_id=1,
        function_code=3,
        is_request=True,
        is_exception=False,
        payload_len=6,
        mbap_length=255,
        length_inconsistent=True,
    )
    alerts = pipeline.evaluate_packet(bad_pkt)
    assert len(alerts) >= 1
    assert any("length_manipulation" in a.attack_type or "R9" in " ".join(a.evidence) for a in alerts)
    assert pipeline.stats.rule_alerts >= 1


def test_pipeline_detects_fsm_orphan_response():
    pipeline = HybridDetectionPipeline()
    # Response without matching pending request
    orphan_resp = ModbusPacket(
        timestamp=110.0,
        src_ip="192.168.1.5",
        dst_ip="192.168.1.100",
        src_port=502,
        dst_port=45000,
        transaction_id=999,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=6,
        start_address=10,
        quantity=1,
        decoded_values=[42.0],
    )
    alerts = pipeline.evaluate_packet(orphan_resp)
    assert len(alerts) >= 1
    assert any("orphan" in a.id or any("orphan" in ev for ev in a.evidence) for a in alerts)
    assert pipeline.stats.fsm_alerts >= 1


def test_pipeline_detects_physical_invariant_violation():
    pipeline = HybridDetectionPipeline(
        invariant_config=CrossRegisterMonitorConfig(alert_cooldown_s=0.0)
    )
    prof = InvariantProfile(unit_id=1)
    hr35 = canonical_register_key(3, 35)
    prof.univariate[hr35] = UnivariateInvariant(min_value=2.0, max_value=16.0, mean=9.0, std=2.0, max_slew_rate=2.0)
    prof.actuator_sensor.append(
        ActuatorSensorInvariant(actuator_addr=0, actuator_state=1.0, sensor_reg=hr35, min_val=6.0, max_val=14.0, is_coil=True)
    )
    pipeline.set_invariant_profiles({1: prof})

    # Actuator update: Coil 0 = True
    p_act = ModbusPacket(
        timestamp=120.0,
        src_ip="185.175.0.5",
        dst_ip="185.175.0.3",
        src_port=502,
        dst_port=59250,
        transaction_id=201,
        unit_id=1,
        function_code=1,
        is_request=False,
        is_exception=False,
        payload_len=4,
        start_address=0,
        quantity=1,
        decoded_values=[True],
    )
    pipeline.evaluate_packet(p_act)

    # Injected Sensor: Reg 35 = 3.0 (violates Coil 0 == True requirement [6.0, 14.0])
    p_sens = ModbusPacket(
        timestamp=120.025,
        src_ip="185.175.0.5",
        dst_ip="185.175.0.3",
        src_port=502,
        dst_port=59252,
        transaction_id=202,
        unit_id=1,
        function_code=3,
        is_request=False,
        is_exception=False,
        payload_len=6,
        start_address=35,
        quantity=1,
        decoded_values=[3.0],
    )
    alerts = pipeline.evaluate_packet(p_sens)
    assert len(alerts) >= 1
    assert any("alt-act-sens" in a.id for a in alerts)
    assert pipeline.stats.invariant_alerts >= 1
    assert pipeline.stats.confirmed_incidents >= 1


def test_cli_execution_help():
    res = subprocess.run([sys.executable, "-m", "backend.cli", "--help"], capture_output=True, text=True)
    assert res.returncode == 0
    assert "Unified Industrial Modbus TCP" in res.stdout
