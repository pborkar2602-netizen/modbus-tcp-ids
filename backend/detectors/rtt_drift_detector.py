"""
Sub-Second Round-Trip Time (RTT) Drift Anomaly Detector.
Detects intentional latency manipulation, proxy buffering, and Delay Response attacks:
- Statistical RTT baseline tracking per connection flow using median & IQR (robust to outliers).
- Flags response delays that deviate significantly from nominal round-trip times.

Source Citations & Rationale:
- CIC Modbus 2023: delay_response attacks.
- Modbus Application Protocol Specification V1.1b3.
- Captures subtle timing manipulation before coarse response timeouts expire.
"""

import statistics
import uuid
from collections import deque
from dataclasses import dataclass
from typing import Deque, Dict, List, Optional, Tuple

from backend.schemas.contracts import Alert, ModbusPacket


@dataclass
class RTTDriftConfig:
    min_samples: int = 10  # Minimum samples to establish baseline
    window_size: int = 50  # Rolling window of recent transaction RTTs
    iqr_multiplier: float = 5.0  # Drift threshold: median + multiplier * IQR
    min_anomaly_rtt_s: float = 0.50  # Hard floor: only flag delays >= 500 ms to avoid jitter false alarms
    max_anomaly_rtt_s: float = 25.0  # Watchdog ceiling: pending requests older than 25s are abandoned/VM freezes
    alert_cooldown_s: float = 4.0


class RTTDriftDetector:
    """
    Tracks transaction request-to-response round-trip times and flags statistical latency drift.
    """

    def __init__(self, config: Optional[RTTDriftConfig] = None):
        self.config = config or RTTDriftConfig()

        # In-flight pending requests: (flow_key, transaction_id, unit_id) -> request_timestamp
        self._pending_requests: Dict[Tuple[Tuple[str, int, str, int], int, int], float] = {}

        # Rolling RTT history: endpoint_key (client_ip, server_ip, unit_id) -> deque of RTT floats
        self._rtt_history: Dict[Tuple[str, str, int], Deque[float]] = {}

        # Cooldown tracking: (target_ip, flow_key) -> last_alert_time
        self._last_alert_time: Dict[Tuple[str, str], float] = {}

    def process_packet(self, packet: ModbusPacket) -> List[Alert]:
        """
        Processes a packet, tracking request timestamps and evaluating response RTT.
        """
        # Directional client flow: (src_ip, src_port, dst_ip, dst_port)
        if packet.is_request:
            flow_key = (packet.src_ip, packet.src_port, packet.dst_ip, packet.dst_port)
            tx_key = (flow_key, packet.transaction_id, packet.unit_id)
            self._pending_requests[tx_key] = packet.timestamp
            if len(self._pending_requests) > 20000:
                for k in list(self._pending_requests.keys())[:5000]:
                    del self._pending_requests[k]
            return []

        # Server response: match with request flow (inverted IP/port)
        client_flow_key = (packet.dst_ip, packet.dst_port, packet.src_ip, packet.src_port)
        tx_key = (client_flow_key, packet.transaction_id, packet.unit_id)

        req_time = self._pending_requests.pop(tx_key, None)
        if req_time is None:
            return []

        rtt = packet.timestamp - req_time
        if rtt < 0 or rtt > self.config.max_anomaly_rtt_s:
            return []

        # Endpoint key: aggregates all transactions between client and PLC regardless of ephemeral client port
        endpoint_key = (packet.dst_ip, packet.src_ip, packet.unit_id)
        if endpoint_key not in self._rtt_history:
            self._rtt_history[endpoint_key] = deque(maxlen=self.config.window_size)
        history = self._rtt_history[endpoint_key]

        alerts: List[Alert] = []

        # Evaluate drift if sufficient baseline history exists
        if len(history) >= self.config.min_samples:
            sorted_history = sorted(history)
            n = len(sorted_history)
            q1 = sorted_history[n // 4]
            q3 = sorted_history[(3 * n) // 4]
            iqr = max(0.001, q3 - q1)
            med = statistics.median(sorted_history)

            drift_threshold = max(
                self.config.min_anomaly_rtt_s,
                med + (self.config.iqr_multiplier * iqr)
            )

            if rtt > drift_threshold:
                target_ip = packet.src_ip  # The PLC returning the delayed response
                cooldown_key = (target_ip, f"{packet.dst_ip}->{packet.src_ip}")
                last_time = self._last_alert_time.get(cooldown_key)
                now = packet.timestamp
                if last_time is None or (now - last_time) >= self.config.alert_cooldown_s:
                    self._last_alert_time[cooldown_key] = now
                    confidence = min(0.99, 0.85 + 0.14 * min(1.0, (rtt - drift_threshold) / 2.0))
                    alerts.append(
                        Alert(
                            id=f"alt-rttdrift-{int(now)}-{uuid.uuid4().hex[:6]}",
                            timestamp=now,
                            severity="high" if rtt >= 2.0 else "medium",
                            confidence=confidence,
                            risk_score=85.0 if rtt >= 2.0 else 70.0,
                            engines_triggered=["fsm"],
                            engine_scores={"fsm": 1.0},
                            src_ip=packet.dst_ip,  # Client
                            dst_ip=packet.src_ip,  # Server (PLC)
                            unit_id=packet.unit_id,
                            function_code=packet.function_code,
                            attack_type="delay_response",
                            explanation=(
                                f"Statistical RTT latency drift detected on transaction {packet.transaction_id}. "
                                f"Observed response RTT {rtt * 1000.0:.1f} ms significantly exceeds device baseline "
                                f"(median: {med * 1000.0:.1f} ms, threshold: {drift_threshold * 1000.0:.1f} ms)."
                            ),
                            evidence=[
                                f"rtt_ms={rtt * 1000.0:.2f}",
                                f"baseline_median_ms={med * 1000.0:.2f}",
                                f"threshold_ms={drift_threshold * 1000.0:.2f}",
                                f"iqr_ms={iqr * 1000.0:.2f}",
                                f"anomaly=rtt_drift",
                            ],
                            recommended_action="Inspect network path for MITM interception proxy or abnormal PLC CPU starvation.",
                            status="open",
                        )
                    )

        # Update baseline history only with non-anomalous samples
        if rtt <= 1.0:
            history.append(rtt)
        return alerts
