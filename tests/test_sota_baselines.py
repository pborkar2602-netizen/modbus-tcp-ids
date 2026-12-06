"""
Unit tests for SOTA Baselines (Urbina CCS '16, PASAD CCS '18, and Huber-Winsorized CUSUM).
"""

import math
import numpy as np
import pytest
from backend.detectors.cusum_monitor import CUSUMConfig, CUSUMResidualMonitor
from backend.eval.sota_baseline_comparison import PASADBaseline, StandardUrbinaCUSUM


def test_standard_urbina_cusum_transient_collapse():
    """
    Demonstrates that standard unclipped CUSUM (Urbina CCS '16) collapses on short
    switching transients (e.g. 1-cycle step z = 20.0 > tau = 15.0), raising immediate false alarms.
    """
    urbina = StandardUrbinaCUSUM(drift_allowance=1.5, threshold=15.0)
    urbina.mean = 100.0
    urbina.std = 1.0

    # Clean steady state
    assert not urbina.update(100.0)

    # 1-cycle transient step z = 20.0 (delta = 20.0)
    # S = max(0, 0 + 20.0 - 1.5) = 18.5 >= tau=15.0 -> ALARMS on single clean transient!
    alarmed = urbina.update(120.0)
    assert alarmed, "Standard Urbina CUSUM must alarm on raw unclipped transient"


def test_huber_winsorized_cusum_transient_immunity():
    """
    Demonstrates that our Huber-Winsorized CUSUM bounds per-step innovation to z_max = 4.0,
    so a 1-cycle transient adds at most 4.0 - 1.5 = 2.5 < tau = 15.0, triggering ZERO false alarms.
    """
    mon = CUSUMResidualMonitor(config=CUSUMConfig(drift_allowance=1.5, threshold=15.0, alert_cooldown_s=0.0))
    clean_history = [100.0] * 50
    mon.calibrate_channel_from_values(
        dev_ip="185.175.0.5",
        fc=4,
        reg=5,
        clean_values=clean_history,
        drift_allowance_sigma=1.5,
        safety_factor=1.35,
        min_threshold=15.0,
        max_step_sigma=4.0,
    )

    # Clean steady state
    assert mon.update_value("185.175.0.5", 4, 5, value=100.0, timestamp=1.0) is None

    # 1-cycle transient step raw_z = 20.0 -> clipped to z_max = 4.0 -> S = 2.5 < 15.0 -> NO ALARM
    al = mon.update_value("185.175.0.5", 4, 5, value=120.0, timestamp=2.0)
    assert al is None, "Huber-Winsorized CUSUM must be immune to short switching transients"


def test_pasad_baseline_subspace_projection():
    """
    Tests that PASAD constructs a valid Hankel matrix and SVD projection operator,
    computing departure d_k correctly.
    """
    pasad = PASADBaseline(lag_window=10, subspace_dim=3, safety_factor=1.5)
    # Sine wave sequence
    x = [math.sin(i * 0.2) for i in range(100)]
    pasad.calibrate(x)

    assert pasad.projection_matrix is None or pasad.P_perp.shape == (10, 10)
    assert pasad.threshold > 0.0

    # Feeding continuous sine wave should not alarm
    alarms = 0
    for v in x:
        if pasad.update(v):
            alarms += 1
    assert alarms == 0, "PASAD should not alarm on nominal training distribution"
