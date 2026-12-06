"""
Unit tests for CUSUM Stateful Process Residual Monitor (Urbina CCS '16).
"""

import pytest
from backend.detectors.cusum_monitor import CUSUMConfig, CUSUMResidualMonitor


def test_cusum_nominal_traffic():
    """Residuals smaller than drift allowance b do not accumulate and trigger zero alerts."""
    mon = CUSUMResidualMonitor(config=CUSUMConfig(drift_allowance=1.0, threshold=5.0))
    for i in range(20):
        # residual = 0.5 < b=1.0 -> S_k = max(0, S + 0.5 - 1.0) = 0
        al = mon.update_residual("185.175.0.5", 3, 35, residual=0.5, timestamp=100.0 + i)
        assert al is None


def test_cusum_persistent_drift_detection():
    """
    Persistent sub-threshold bias residual = 2.0 (with b=1.0) accumulates +1.0 per step.
    Over 6 steps, cumulative drift reaches 5.0 (tau), triggering an alert on step 5.
    """
    mon = CUSUMResidualMonitor(config=CUSUMConfig(drift_allowance=1.0, threshold=5.0, alert_cooldown_s=0.0))
    alerts = []
    for i in range(7):
        al = mon.update_residual("185.175.0.5", 3, 35, residual=2.0, timestamp=100.0 + i)
        if al:
            alerts.append(al)

    assert len(alerts) >= 1
    first = alerts[0]
    assert "alt-cusum" in first.id
    assert first.severity == "critical"
    assert "false_data_injection" == first.attack_type


def test_cusum_negative_drift_detection():
    """Negative residual accumulates on the negative side (S_k^-) and triggers alert."""
    mon = CUSUMResidualMonitor(config=CUSUMConfig(drift_allowance=0.5, threshold=3.0, alert_cooldown_s=0.0))
    alerts = []
    for i in range(10):
        al = mon.update_residual("185.175.0.8", 3, 8, residual=-1.5, timestamp=200.0 + i)
        if al:
            alerts.append(al)

    assert len(alerts) >= 1
    assert "negative" in alerts[0].explanation


def test_cusum_latch_bypass_protection_and_freeze_alert():
    """
    Verifies that:
    1. Benign repeated readings inside the deadband (|z| <= b) are suppressed after repeat >= 2.
    2. Additive sub-threshold bias with natural process dynamics (Urbina CCS '16) accumulates
       CUSUM drift deterministically, catching low-and-slow drift attacks.
    3. An adversary attempting zero-dynamics sensor freeze (constant value held for >= D_max)
       triggers a dedicated sensor freeze anomaly alert.
    """
    mon = CUSUMResidualMonitor(
        config=CUSUMConfig(drift_allowance=1.5, threshold=10.0, alert_cooldown_s=0.0, max_freeze_cycles=15)
    )
    # Calibrate channel: mean = 100.0, std = 10.0, b = 1.5, tau = 10.0
    clean_history = [100.0 + (i % 5) for i in range(100)]
    mon.calibrate_channel_from_values(
        dev_ip="185.175.0.5",
        fc=4,
        reg=5,
        clean_values=clean_history,
        drift_allowance_sigma=1.5,
        safety_factor=1.35,
        min_threshold=10.0,
    )

    # 1. Benign repeats inside deadband (|raw_z| <= 1.5): e.g. 102.0
    for i in range(5):
        al = mon.update_value("185.175.0.5", 4, 5, value=102.0, timestamp=100.0 + i)
        assert al is None, "Benign deadband repeats must not trigger alerts"

    # 2. Additive stealth drift with natural fluctuations (Urbina CCS '16):
    # Attacker injects +3.5 sigma bias on top of fluctuating sensor telemetry.
    # Because values fluctuate, I_dyn = 1 on every cycle; CUSUM accumulates +2.0/cycle and alarms.
    cusum_alerts = []
    for i in range(10):
        t = 200.0 + i * 1.0
        val = 135.0 + (1.0 if i % 2 == 0 else -1.0)
        al = mon.update_value("185.175.0.5", 4, 5, value=val, timestamp=t)
        if al and "alt-cusum" in al.id:
            cusum_alerts.append(al)

    assert len(cusum_alerts) >= 1, "Additive drift with process dynamics must trigger CUSUM alert"
    assert "alt-cusum" in cusum_alerts[0].id

    # 3. Sensor freeze / zero-dynamics hold:
    # Attacker freezes sensor at a constant value for >= 15 cycles.
    freeze_alerts = []
    for i in range(20):
        t = 300.0 + i * 1.0
        al = mon.update_value("185.175.0.5", 4, 5, value=135.0, timestamp=t)
        if al and "alt-freeze" in al.id:
            freeze_alerts.append(al)

    assert len(freeze_alerts) >= 1, "Frozen sensor telemetry exceeding D_max must trigger sensor freeze alert"
    assert "alt-freeze" in freeze_alerts[0].id
    assert "Sensor freeze anomaly" in freeze_alerts[0].explanation


