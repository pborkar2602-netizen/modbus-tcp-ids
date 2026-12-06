"""
Incident Correlator & Multi-Signal Burst Confirmation Engine.
Crushes clean false alarm rate (< 0.2 FA/h) while maintaining high attack recall:
- Deterministic structural exploits (R9 length_manipulation, R4 illegal_address, R1 spoofing,
  mutex violations) are confirmed immediately on a single frame.
- Soft timing/state anomalies (response_timeout, orphan_response, rtt_drift) require
  multi-signal confirmation or consecutive burst confirmation within a temporal correlation window.

Source Citations & Rationale:
- Synopsis Table 4 (p. 11), Report §3.2.4 (Multi-engine consensus & Alert aggregation).
- Slide 19: Incident response correlation and alert deduplication.
"""

import uuid
from collections import defaultdict, deque
from dataclasses import dataclass, field
from typing import Any, Deque, Dict, List, Optional, Set, Tuple

from backend.schemas.contracts import Alert


TIMING_STALL_ALERT_TYPES: Set[str] = {
    "delay_response",
    "orphan_response",
    "response_timeout",
}


def _extract_rtt_ms(evidence: List[str]) -> Optional[float]:
    for ev in evidence:
        if ev.startswith("rtt_ms="):
            try:
                return float(ev.split("=", 1)[1])
            except ValueError:
                return None
    return None


def filter_host_pause_coincidences(
    alerts: List[Dict[str, Any]],
    window_s: float = 0.5,
    max_rtt_ms: float = 25000.0,
) -> List[Dict[str, Any]]:
    """
    Filter SCADA-host/VM scheduling pause artifacts from timing & stall alert streams:
    1. Drop delay_response alerts whose rtt_ms exceeds max_rtt_ms (abandoned/VM-freeze stalls).
    2. Suppress timing/stall alerts when >= 2 distinct PLCs connected to the same client_ip
       emit timing/stall anomalies within +/- window_s of each other.
    """
    if not alerts:
        return []

    filtered_watchdog: List[Dict[str, Any]] = []
    by_client: Dict[str, List[Tuple[float, str, int]]] = defaultdict(list)

    for al in alerts:
        rtype = str(al.get("rule_or_type") or al.get("attack_type") or "")
        if rtype == "delay_response" or al.get("attack_type") == "delay_response":
            rtt_ms = _extract_rtt_ms(al.get("evidence") or [])
            if rtt_ms is not None and rtt_ms > max_rtt_ms:
                continue
        idx = len(filtered_watchdog)
        filtered_watchdog.append(al)

        if rtype in TIMING_STALL_ALERT_TYPES:
            if rtype == "orphan_response":
                client_ip = str(al.get("dst_ip", ""))
                plc_ip = str(al.get("src_ip", ""))
            else:
                client_ip = str(al.get("src_ip", ""))
                plc_ip = str(al.get("dst_ip", ""))
            by_client[client_ip].append((float(al["ts"]), plc_ip, idx))

    suppressed: Set[int] = set()
    for events in by_client.values():
        if len(events) < 2:
            continue
        events.sort(key=lambda item: item[0])
        n = len(events)
        left = 0
        right = 0
        plc_counts: Dict[str, int] = {}
        for i in range(n):
            t_i = events[i][0]
            hi = t_i + window_s
            while right < n and events[right][0] <= hi:
                plc = events[right][1]
                plc_counts[plc] = plc_counts.get(plc, 0) + 1
                right += 1
            lo = t_i - window_s
            while left < i and events[left][0] < lo:
                plc = events[left][1]
                cnt = plc_counts[plc] - 1
                if cnt <= 0:
                    del plc_counts[plc]
                else:
                    plc_counts[plc] = cnt
                left += 1
            if len(plc_counts) >= 2:
                suppressed.add(events[i][2])

    if not suppressed:
        return filtered_watchdog
    return [al for i, al in enumerate(filtered_watchdog) if i not in suppressed]


# Attack types and anomaly types that represent definitive deterministic protocol violations
DETERMINISTIC_IMMEDIATE_ATTACKS: Set[str] = {
    "length_manipulation",
    "device_spoofing",
    "register_probing",
    "illegal_register_access",
    "unauthorized_write_burst",
    "unauthorized_function_code",
    "function_code_misuse",
    "duplicate_tid",
    "replay_candidate",
    "tcp_exhaustion",
    "false_data_injection",
    "delay_response",
    "mitm",
    "process_boundary_violation",
    "process_slew_violation",
    "process_invariant_violation",
}


@dataclass
class IncidentCorrelatorConfig:
    correlation_window_s: float = 10.0
    soft_anomaly_burst_threshold: int = 2  # Min occurrences within window for soft anomalies
    incident_cooldown_s: float = 5.0


@dataclass
class RawAlertCandidate:
    alert: Alert
    timestamp: float


class IncidentCorrelator:
    """
    Correlates multi-engine alert streams and confirms operational incidents.
    """

    def __init__(self, config: Optional[IncidentCorrelatorConfig] = None):
        self.config = config or IncidentCorrelatorConfig()

        # Sliding candidate buffers: (dst_ip, unit_id) or (src_ip, dst_ip, unit_id) -> Deque[RawAlertCandidate]
        self._candidate_windows: Dict[Tuple[Any, ...], Deque[RawAlertCandidate]] = {}

        # Cooldown per confirmed incident: (dst_ip, attack_type) -> last_confirmed_ts
        self._last_confirmed_ts: Dict[Tuple[str, str], float] = {}

    def reset(self) -> None:
        self._candidate_windows.clear()
        self._last_confirmed_ts.clear()

    def _purge_old_candidates(self, win: Deque[RawAlertCandidate], cutoff: float) -> None:
        while win and win[0].timestamp < cutoff:
            win.popleft()

    def process_alert(self, alert: Alert) -> List[Alert]:
        """
        Processes an incoming raw Alert.
        Returns a list of confirmed incidents (0 or 1 Alert).
        """
        now = alert.timestamp
        ev_str = " ".join(alert.evidence)
        is_orphan = "anomaly=orphan_response" in ev_str or any(
            ev == "orphan_response" for ev in alert.evidence
        )
        device_key: Tuple[Any, ...] = (
            (alert.src_ip, alert.dst_ip, alert.unit_id)
            if is_orphan
            else (alert.dst_ip, alert.unit_id)
        )
        cutoff = now - self.config.correlation_window_s

        if device_key not in self._candidate_windows:
            self._candidate_windows[device_key] = deque()
        win = self._candidate_windows[device_key]
        self._purge_old_candidates(win, cutoff)

        # Policy 1: Immediate confirmation for deterministic structural attacks & volumetric floods
        is_deterministic = (
            alert.attack_type in DETERMINISTIC_IMMEDIATE_ATTACKS
            or "invariant=MUTUAL_EXCLUSION" in ev_str
            or "anomaly=duplicate_tid" in ev_str
            or "anomaly=replay_candidate" in ev_str
            or any("syn_rate=" in ev or "icmp_rate=" in ev for ev in alert.evidence)
        )

        if is_deterministic:
            cooldown_key = (alert.dst_ip, alert.attack_type)
            last_ts = self._last_confirmed_ts.get(cooldown_key)
            if last_ts is None or (now - last_ts) >= self.config.incident_cooldown_s:
                self._last_confirmed_ts[cooldown_key] = now
                win.append(RawAlertCandidate(alert, now))
                return [alert]
            return []

        # Policy 2: Soft / statistical anomalies require burst or cross-signal confirmation
        win.append(RawAlertCandidate(alert, now))

        # Check for cross-signal confirmation (multiple distinct engines or attack types)
        distinct_engines = {cand.alert.engines_triggered[0] for cand in win if cand.alert.engines_triggered}
        distinct_anomalies = {cand.alert.attack_type for cand in win}
        # Consecutive burst requires events across distinct packets (co-occurring alerts on the same frame do not constitute a temporal burst)
        distinct_packet_ts = {
            round(cand.alert.timestamp, 3)
            for cand in win
            if cand.alert.attack_type == alert.attack_type
        }
        same_type_count = len(distinct_packet_ts)

        is_confirmed = False
        confirmation_reason = ""

        # Condition 2a: Multi-engine or multi-type consensus within window
        # Note: Unrelated network timing stalls (delay_response/orphan/timeout) cannot cross-validate soft ML sequence transitions
        has_cross_consensus = False
        if len(distinct_engines) >= 2 or len(distinct_anomalies) >= 2:
            if alert.attack_type in ("ml_sequence_anomaly", "unclassified_anomaly"):
                non_timing = {cand.alert.attack_type for cand in win if cand.alert.attack_type not in TIMING_STALL_ALERT_TYPES}
                has_cross_consensus = len(non_timing) >= 2
            else:
                has_cross_consensus = True

        if has_cross_consensus:
            is_confirmed = True
            confirmation_reason = f"cross_signal_consensus(engines={distinct_engines}, anomalies={distinct_anomalies})"

        # Condition 2b: Consecutive burst of the same anomaly type (e.g. >= 2 timeouts)
        elif same_type_count >= self.config.soft_anomaly_burst_threshold:
            is_confirmed = True
            confirmation_reason = f"burst_confirmed(count={same_type_count}, window={self.config.correlation_window_s}s)"

        if is_confirmed:
            cooldown_key = (alert.dst_ip, alert.attack_type)
            last_ts = self._last_confirmed_ts.get(cooldown_key)
            if last_ts is None or (now - last_ts) >= self.config.incident_cooldown_s:
                self._last_confirmed_ts[cooldown_key] = now

                # Boost confidence and attach confirmation evidence
                boosted_conf = min(0.99, alert.confidence + 0.05)
                confirmed_alert = alert.model_copy(
                    update={
                        "confidence": boosted_conf,
                        "evidence": alert.evidence + [f"incident_correlation={confirmation_reason}"],
                    }
                )
                return [confirmed_alert]

        return []
