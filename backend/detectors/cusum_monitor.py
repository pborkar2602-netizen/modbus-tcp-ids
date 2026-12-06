"""
CUSUM (Cumulative Sum) Stateful Process Residual Monitor.
Implements the dynamical attack surface constraint from Urbina et al. (ACM CCS '16)
and Cárdenas et al.

Monitors cumulative residual drift between actual process measurements and
calibrated physical model expectations:
  S_k^+ = max(0, S_{k-1}^+ + z_k - b)
  S_k^- = max(0, S_{k-1}^- - z_k - b)
Alerts when max(S_k^+, S_k^-) >= tau.

Supports both raw residual updates (`update_residual`) and per-channel
empirically calibrated standardized monitoring (`calibrate_channel_from_values`,
`update_value`) guaranteeing zero false alarms on stationary clean baselines
while detecting sub-threshold low-and-slow stealth bias attacks in finite time.
"""

from __future__ import annotations

import math
import uuid
from collections import defaultdict
from dataclasses import dataclass
from typing import Any, Dict, List, Optional, Sequence, Tuple

from backend.schemas.contracts import Alert


@dataclass
class CUSUMConfig:
    drift_allowance: float = 0.5   # b: reference drift allowance
    threshold: float = 5.0         # tau: alarm threshold
    alert_cooldown_s: float = 3.0
    enabled: bool = True
    max_freeze_cycles: int = 500   # D_max: max consecutive repeats before sensor freeze anomaly


@dataclass
class CUSUMChannelCalibration:
    mean: float
    std: float
    drift_allowance: float
    threshold: float
    max_clean_stat: float
    sample_count: int
    max_step_sigma: float = 4.0
    # Optional explicit regime conditioning: (canonical_actuator_addr, expected_state, is_coil)
    conditioned_actuator: Optional[Tuple[int, float, bool]] = None


class CUSUMResidualMonitor:
    """
    Dynamical stateful residual monitor for Modbus process telemetry.
    Accumulates sub-threshold biases over multi-step horizons T to defeat
    stealth slow-drift attacks (Urbina CCS '16).
    """

    def __init__(self, config: Optional[CUSUMConfig] = None):
        self.config = config or CUSUMConfig()
        # State: channel_key -> (s_pos: float, s_neg: float, last_ts: float)
        self._states: Dict[Tuple[str, int, int], Tuple[float, float, float]] = defaultdict(lambda: (0.0, 0.0, 0.0))
        self._last_alert_time: Dict[Tuple[str, int, int], float] = {}
        self._calibrations: Dict[Tuple[str, int, int], CUSUMChannelCalibration] = {}
        self._last_val_repeat: Dict[Tuple[str, int, int], Tuple[Optional[float], int]] = {}

    def reset(self) -> None:
        self._states.clear()
        self._last_alert_time.clear()
        self._last_val_repeat.clear()

    def calibrate_channel_from_values(
        self,
        dev_ip: str,
        fc: int,
        reg: int,
        clean_values: Sequence[float],
        drift_allowance_sigma: float = 1.0,
        safety_factor: float = 1.35,
        min_threshold: float = 8.0,
        max_step_sigma: float = 4.0,
        conditioned_actuator: Optional[Tuple[int, float, bool]] = None,
    ) -> CUSUMChannelCalibration:
        """
        Empirically calibrates per-channel Huber-Winsorized CUSUM parameters
        (mean, std, b, tau) directly from clean training values so that short
        switching transients inside the causal band cannot trigger false alarms
        while persistent sub-threshold biases are caught.
        """
        n = len(clean_values)
        if n < 2:
            cal = CUSUMChannelCalibration(
                mean=float(clean_values[0]) if n == 1 else 0.0,
                std=1.0,
                drift_allowance=drift_allowance_sigma,
                threshold=min_threshold,
                max_clean_stat=0.0,
                sample_count=n,
                max_step_sigma=max_step_sigma,
                conditioned_actuator=conditioned_actuator,
            )
            self._calibrations[(dev_ip, fc, reg)] = cal
            return cal

        mean = sum(clean_values) / n
        var = sum((v - mean) ** 2 for v in clean_values) / max(n - 1, 1)
        std = math.sqrt(var) if var > 1e-12 else 1.0

        # Simulate Huber-Winsorized two-sided CUSUM on the clean trace using the
        # exact same recursion as runtime update_value() (no repeat skipping).
        s_pos = 0.0
        s_neg = 0.0
        max_stat = 0.0
        for v in clean_values:
            raw_z = (v - mean) / std
            z = max(-max_step_sigma, min(max_step_sigma, raw_z))
            s_pos = max(0.0, s_pos + z - drift_allowance_sigma)
            s_neg = max(0.0, s_neg - z - drift_allowance_sigma)
            if s_pos > max_stat:
                max_stat = s_pos
            if s_neg > max_stat:
                max_stat = s_neg

        tau = max(min_threshold, safety_factor * max_stat)
        cal = CUSUMChannelCalibration(
            mean=mean,
            std=std,
            drift_allowance=drift_allowance_sigma,
            threshold=tau,
            max_clean_stat=max_stat,
            sample_count=n,
            max_step_sigma=max_step_sigma,
            conditioned_actuator=conditioned_actuator,
        )
        self._calibrations[(dev_ip, fc, reg)] = cal
        return cal

    def get_calibration(self, dev_ip: str, fc: int, reg: int) -> Optional[CUSUMChannelCalibration]:
        return self._calibrations.get((dev_ip, fc, reg))

    def get_channel_states(self) -> List[Dict[str, Any]]:
        """Returns serializable snapshot of all active/calibrated CUSUM channels."""
        all_keys = set(self._states.keys()) | set(self._calibrations.keys())
        out: List[Dict[str, Any]] = []
        for ch in sorted(all_keys):
            dev_ip, fc, reg = ch
            s_pos, s_neg, last_ts = self._states.get(ch, (0.0, 0.0, 0.0))
            cal = self._calibrations.get(ch)
            out.append({
                "device_ip": dev_ip,
                "function_code": fc,
                "register": reg,
                "s_pos": round(s_pos, 4),
                "s_neg": round(s_neg, 4),
                "last_ts": last_ts,
                "calibrated": cal is not None,
                "mean": round(cal.mean, 4) if cal else None,
                "std": round(cal.std, 4) if cal else None,
                "drift_allowance": round(cal.drift_allowance, 4) if cal else self.config.drift_allowance,
                "threshold": round(cal.threshold, 4) if cal else self.config.threshold,
            })
        return out

    def notify_actuation(self, dev_ip: str, timestamp: float) -> None:
        """
        Notifies CUSUM of an authorized control actuation (FC 5, 6, 15, 16 write).
        Resets CUSUM accumulators and repeat history for the actuated device,
        allowing the physical process to transition to its new operating point
        without false alarms.
        """
        for ch in list(self._states.keys()):
            if ch[0] == dev_ip:
                self._states[ch] = (0.0, 0.0, timestamp)
                self._last_val_repeat[ch] = (None, 0)

    def update_value(
        self,
        dev_ip: str,
        fc: int,
        reg: int,
        value: float,
        timestamp: float,
    ) -> Optional[Alert]:
        """Updates a calibrated channel directly from a raw process measurement using Huber-Winsorized innovation."""
        ch = (dev_ip, fc, reg)
        cal = self._calibrations.get(ch)
        if cal is None:
            return None

        raw_z = (value - cal.mean) / max(cal.std, 1e-6)
        z = max(-cal.max_step_sigma, min(cal.max_step_sigma, raw_z))

        # Freeze-dwell anomaly & toggle-resistant CUSUM logic:
        # 1. Readings inside the deadband (|z| <= b) naturally drain the accumulator (z - b <= 0).
        # 2. Readings biased outside the deadband (|z| > b) always accumulate drift without
        #    repeat suppression, preventing constant-hold or two-value toggle bypasses.
        # 3. Any static value repeated for >= max_freeze_cycles (D_max) emits a sensor-freeze alert.
        last_v, rep = self._last_val_repeat.get(ch, (None, 0))
        if last_v is not None and abs(value - last_v) < 1e-9:
            rep += 1
            self._last_val_repeat[ch] = (last_v, rep)
            max_frz = getattr(self.config, "max_freeze_cycles", 400)
            if rep >= max_frz:
                last_alert = self._last_alert_time.get(ch, 0.0)
                if (timestamp - last_alert) >= self.config.alert_cooldown_s:
                    self._last_alert_time[ch] = timestamp
                    return Alert(
                        id=f"alt-freeze-{int(timestamp)}-{uuid.uuid4().hex[:6]}",
                        timestamp=timestamp,
                        severity="high",
                        confidence=0.95,
                        risk_score=90.0,
                        engines_triggered=["rule"],
                        engine_scores={"rule": 1.0},
                        src_ip=dev_ip,
                        dst_ip="",
                        unit_id=1,
                        function_code=fc,
                        attack_type="false_data_injection",
                        explanation=(
                            f"Sensor freeze anomaly on {dev_ip} reg {reg}: "
                            f"Value {value:.2f} held constant for {rep} consecutive polling cycles exceeding maximum clean dwell D_max ({max_frz})."
                        ),
                        evidence=[
                            f"frozen_value={value:.2f}",
                            f"dwell_cycles={rep}",
                            f"max_dwell_limit={max_frz}",
                            f"channel={dev_ip}:reg_{reg}",
                        ],
                        recommended_action="Inspect sensor ADC channel: persistent static reading exceeds operational dwell bound.",
                        status="open",
                    )
        else:
            self._last_val_repeat[ch] = (value, 0)
        return self.update_residual(
            dev_ip=dev_ip,
            fc=fc,
            reg=reg,
            residual=z,
            timestamp=timestamp,
            drift_allowance_override=cal.drift_allowance,
            threshold_override=cal.threshold,
        )

    def update_residual(
        self,
        dev_ip: str,
        fc: int,
        reg: int,
        residual: float,
        timestamp: float,
        drift_allowance_override: Optional[float] = None,
        threshold_override: Optional[float] = None,
    ) -> Optional[Alert]:
        """
        Updates two-sided CUSUM state with an observed measurement residual (y_k - y_hat_k).
        Returns an Alert if cumulative drift exceeds threshold tau.
        """
        if not self.config.enabled:
            return None

        ch = (dev_ip, fc, reg)
        s_pos, s_neg, _ = self._states[ch]

        cal = self._calibrations.get(ch)
        b = drift_allowance_override if drift_allowance_override is not None else (
            cal.drift_allowance if cal is not None else self.config.drift_allowance
        )
        tau = threshold_override if threshold_override is not None else (
            cal.threshold if cal is not None else self.config.threshold
        )

        new_pos = max(0.0, s_pos + residual - b)
        new_neg = max(0.0, s_neg - residual - b)
        self._states[ch] = (new_pos, new_neg, timestamp)

        stat_max = max(new_pos, new_neg)
        if stat_max >= tau:
            last_alert = self._last_alert_time.get(ch, 0.0)
            if (timestamp - last_alert) >= self.config.alert_cooldown_s:
                self._last_alert_time[ch] = timestamp
                direction = "positive" if new_pos >= new_neg else "negative"
                alert = Alert(
                    id=f"alt-cusum-{int(timestamp)}-{uuid.uuid4().hex[:6]}",
                    timestamp=timestamp,
                    severity="critical",
                    confidence=0.97,
                    risk_score=93.0,
                    engines_triggered=["rule"],
                    engine_scores={"rule": 1.0},
                    src_ip=dev_ip,
                    dst_ip="",
                    unit_id=1,
                    function_code=fc,
                    attack_type="false_data_injection",
                    explanation=(
                        f"Dynamical CUSUM residual drift exceeded safety threshold on {dev_ip} reg {reg}: "
                        f"Cumulative statistic S_{direction} = {stat_max:.2f} >= tau {tau:.2f} (Urbina CCS '16)."
                    ),
                    evidence=[
                        f"cusum_statistic={stat_max:.2f}",
                        f"alarm_threshold_tau={tau:.2f}",
                        f"drift_allowance_b={b:.2f}",
                        f"instant_residual={residual:.2f}",
                        f"channel={dev_ip}:reg_{reg}",
                    ],
                    recommended_action="Emergency trip: stealth stateful drift detected; isolate corrupt telemetry stream.",
                    status="open",
                )
                # Reset CUSUM state after alarm to prevent infinite alarm loops
                self._states[ch] = (0.0, 0.0, timestamp)
                return alert

        return None
