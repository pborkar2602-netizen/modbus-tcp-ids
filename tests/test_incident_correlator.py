"""
Unit Tests for Incident Correlator & Multi-Signal Burst Confirmation Engine.
Verifies:
- Immediate confirmation of deterministic exploits (length_manipulation, device_spoofing).
- Suppression of isolated single-packet soft anomalies (eliminating clean false alarms).
- Rapid confirmation of attack bursts (>= 2 timeouts/replays).
- Cross-engine multi-signal confirmation.
"""

import pytest
from backend.detectors.incident_correlator import (
    IncidentCorrelator,
    IncidentCorrelatorConfig,
)
from backend.schemas.contracts import Alert


def _make_alert(ts: float, attack_type: str, engine: str = "fsm", evidence: str = "test") -> Alert:
    return Alert(
        id=f"alt-{attack_type}-{int(ts)}",
        timestamp=ts,
        severity="high",
        confidence=0.85,
        risk_score=75.0,
        engines_triggered=[engine],  # type: ignore
        engine_scores={engine: 1.0},
        src_ip="192.168.1.10",
        dst_ip="192.168.1.50",
        unit_id=1,
        function_code=3,
        attack_type=attack_type,  # type: ignore
        explanation="Test alert explanation.",
        evidence=[evidence],
        status="open",
    )


def test_deterministic_exploit_confirms_immediately():
    """Verify length_manipulation confirms on first packet."""
    correlator = IncidentCorrelator()
    al = _make_alert(1000.0, "length_manipulation", engine="rule")
    confirmed = correlator.process_alert(al)
    assert len(confirmed) == 1
    assert confirmed[0].attack_type == "length_manipulation"


def test_isolated_soft_anomaly_suppressed():
    """Verify solitary timeouts separated by > 5s do not trigger incidents."""
    correlator = IncidentCorrelator(
        config=IncidentCorrelatorConfig(correlation_window_s=5.0, soft_anomaly_burst_threshold=2)
    )

    # First isolated timeout at t=1000.0
    al1 = _make_alert(1000.0, "unclassified_anomaly", engine="fsm", evidence="anomaly=response_timeout")
    confirmed1 = correlator.process_alert(al1)
    assert len(confirmed1) == 0  # Suppressed!

    # Second isolated timeout hours later at t=5000.0 (well outside 5s window)
    al2 = _make_alert(5000.0, "unclassified_anomaly", engine="fsm", evidence="anomaly=response_timeout")
    confirmed2 = correlator.process_alert(al2)
    assert len(confirmed2) == 0  # Still suppressed!


def test_burst_soft_anomalies_confirmed():
    """Verify consecutive timeouts within 5s window confirm incident."""
    correlator = IncidentCorrelator(
        config=IncidentCorrelatorConfig(correlation_window_s=5.0, soft_anomaly_burst_threshold=2)
    )

    al1 = _make_alert(1000.0, "unclassified_anomaly", engine="fsm", evidence="anomaly=response_timeout")
    assert len(correlator.process_alert(al1)) == 0

    # Second timeout arrives 0.5s later (burst)
    al2 = _make_alert(1000.5, "unclassified_anomaly", engine="fsm", evidence="anomaly=response_timeout")
    confirmed = correlator.process_alert(al2)
    assert len(confirmed) == 1
    assert "burst_confirmed" in confirmed[0].evidence[-1]


def test_cross_signal_confirmation():
    """Verify different anomaly types or engines within window confirm immediately."""
    correlator = IncidentCorrelator(
        config=IncidentCorrelatorConfig(correlation_window_s=5.0)
    )

    # FSM response timeout arrives at t=1000.0
    al1 = _make_alert(1000.0, "unclassified_anomaly", engine="fsm", evidence="anomaly=response_timeout")
    assert len(correlator.process_alert(al1)) == 0

    # Rule alert (e.g. rate flood or write burst) arrives at t=1000.2
    al2 = _make_alert(1000.2, "dos_flooding", engine="rule", evidence="rate_exceeded")
    confirmed = correlator.process_alert(al2)
    assert len(confirmed) == 1
    assert "cross_signal_consensus" in confirmed[0].evidence[-1]
