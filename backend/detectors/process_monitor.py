"""
Process-Value & Physical-State Monitor for Modbus ICS Networks.
Inspects decoded register and coil values against physical invariants:
1. Operational Value Envelope: min/max physical bounds per register address.
2. Physical Slew-Rate Limiter: maximum allowable rate of change |dV/dt| due to physical inertia.
3. Correlated State Invariants: mutually exclusive discrete coils/actuators.

Source Citations & Rationale:
- Report §3.2.4 (p. 11), Slide 19, Zhang et al. 2024 (False Data Injection).
- Synopsis Table 3 (p. 10), Report Table 1 (p. 6) (MITM value modification).
- CIC Modbus 2023: false_data_injection and compromised-ied sensor manipulation.
"""

import math
import uuid
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Set, Tuple, Union

from backend.schemas.contracts import Alert, ModbusPacket


def _get_reg_type(fc: int) -> str:
    """Maps Modbus function code to standard memory space category."""
    if fc in (1, 5, 15):
        return "coil"
    elif fc == 2:
        return "discrete_input"
    elif fc == 4:
        return "input_register"
    elif fc in (3, 6, 16, 23):
        return "holding_register"
    return "other"


@dataclass
class RegisterProfile:
    """Learned or configured physical state envelope for a specific register/coil."""
    min_value: float = -math.inf
    max_value: float = math.inf
    max_slew_rate: float = math.inf  # Maximum delta value per second
    last_value: Optional[float] = None
    last_timestamp: Optional[float] = None


@dataclass
class ProcessMonitorConfig:
    """Configuration for physical-state monitoring."""
    enable_slew_rate: bool = True
    enable_range_bounds: bool = True
    default_max_slew_rate: float = math.inf  # Only enforce slew-rate on configured profiles
    slew_min_dt_s: float = 0.05  # minimum dt to evaluate slew rate (avoid div-by-zero on microsecond duplicates)
    min_slew_delta: float = 1.5  # Ignore 1-LSB quantization noise ticks (delta_v <= 1.5)
    alert_cooldown_s: float = 3.0


class ProcessMonitor:
    """
    Physical process state monitor tracking sensor telemetry and actuator commands.
    Operates at Layer 7 (Process Semantics).
    """

    def __init__(
        self,
        config: Optional[ProcessMonitorConfig] = None,
        register_profiles: Optional[Dict[Tuple[str, int, Union[str, int], int], RegisterProfile]] = None,
    ):
        self.config = config or ProcessMonitorConfig()
        # Profiles keyed by (device_ip, unit_id, reg_type, register_address) or (device_ip, unit_id, register_address)
        self.profiles: Dict[Any, RegisterProfile] = register_profiles or {}

        # Pending requests for response start_address / function_code resolution:
        # (src_ip, dst_ip, unit_id, transaction_id) -> (start_address, function_code)
        self._pending_requests: Dict[Tuple[str, str, int, int], Tuple[int, int]] = {}

        # Mutual exclusion rules: Set of ((device_ip, unit_id, coil_a), (device_ip, unit_id, coil_b))
        self.mutual_exclusions: List[Tuple[Tuple[str, int, int], Tuple[str, int, int]]] = []

        # Current state cache for discrete coils: (device_ip, unit_id, coil_addr) -> bool
        self.coil_states: Dict[Tuple[str, int, int], bool] = {}

        # Alert cooldown tracking: (attack_type, device_key, addr) -> last_alert_time
        self._last_alert_time: Dict[Tuple[str, str, int], float] = {}

    def add_register_profile(
        self,
        device_ip: str,
        unit_id: int,
        address: int,
        min_value: float = -math.inf,
        max_value: float = math.inf,
        max_slew_rate: float = math.inf,
        reg_type: Optional[str] = None,
    ) -> None:
        if reg_type is not None:
            key = (device_ip, unit_id, reg_type, address)
        else:
            key = (device_ip, unit_id, address)
        self.profiles[key] = RegisterProfile(
            min_value=min_value,
            max_value=max_value,
            max_slew_rate=max_slew_rate,
        )

    def add_mutual_exclusion(
        self,
        device_ip: str,
        unit_id: int,
        coil_a: int,
        coil_b: int,
    ) -> None:
        self.mutual_exclusions.append(
            ((device_ip, unit_id, coil_a), (device_ip, unit_id, coil_b))
        )

    def evaluate_packet(self, packet: ModbusPacket) -> List[Alert]:
        """
        Evaluates a Modbus packet with decoded_values against physical state models.
        """
        # Maintain pending request map for Modbus read response address inheritance
        if packet.is_request:
            if packet.start_address is not None:
                req_key = (packet.src_ip, packet.dst_ip, packet.unit_id, packet.transaction_id)
                self._pending_requests[req_key] = (packet.start_address, packet.function_code)
                if len(self._pending_requests) > 20000:
                    for k in list(self._pending_requests.keys())[:5000]:
                        del self._pending_requests[k]
            if not packet.decoded_values:
                return []
            target_ip = packet.dst_ip
            unit_id = packet.unit_id
            start_addr = packet.start_address if packet.start_address is not None else 0
            fc = packet.function_code
        else:
            if not packet.decoded_values:
                return []
            target_ip = packet.src_ip
            unit_id = packet.unit_id
            req_key = (packet.dst_ip, packet.src_ip, packet.unit_id, packet.transaction_id)
            req_meta = self._pending_requests.pop(req_key, None)
            if req_meta is not None:
                start_addr = req_meta[0]
                fc = req_meta[1]
            else:
                start_addr = packet.start_address if packet.start_address is not None else 0
                fc = packet.function_code

        now = packet.timestamp
        reg_type = _get_reg_type(fc)
        alerts: List[Alert] = []

        for idx, val in enumerate(packet.decoded_values):
            reg_addr = start_addr + idx
            key_typed = (target_ip, unit_id, reg_type, reg_addr)
            key_untyped = (target_ip, unit_id, reg_addr)

            # Handle discrete boolean coils
            if isinstance(val, bool):
                self.coil_states[key_untyped] = val
                # Check mutual exclusion invariants
                for (d_ip_a, u_a, c_a), (d_ip_b, u_b, c_b) in self.mutual_exclusions:
                    if (target_ip == d_ip_a and unit_id == u_a and reg_addr == c_a) or \
                       (target_ip == d_ip_b and unit_id == u_b and reg_addr == c_b):
                        state_a = self.coil_states.get((d_ip_a, u_a, c_a), False)
                        state_b = self.coil_states.get((d_ip_b, u_b, c_b), False)
                        if state_a and state_b:
                            cooldown_key = ("false_data_injection", target_ip, c_a)
                            last_alert = self._last_alert_time.get(cooldown_key)
                            if last_alert is None or (now - last_alert) >= self.config.alert_cooldown_s:
                                self._last_alert_time[cooldown_key] = now
                                alerts.append(
                                    Alert(
                                        id=f"alt-fdi-mutex-{int(now)}-{uuid.uuid4().hex[:6]}",
                                        timestamp=now,
                                        severity="critical",
                                        confidence=0.98,
                                        risk_score=95.0,
                                        engines_triggered=["rule"],
                                        engine_scores={"rule": 1.0},
                                        src_ip=packet.src_ip,
                                        dst_ip=packet.dst_ip,
                                        unit_id=unit_id,
                                        function_code=fc,
                                        attack_type="false_data_injection",
                                        explanation=(
                                            f"Mutual exclusion physical invariant violated on {target_ip}. "
                                            f"Coils {c_a} and {c_b} cannot both be active simultaneously."
                                        ),
                                        evidence=[
                                            f"coil_{c_a}=True",
                                            f"coil_{c_b}=True",
                                            f"invariant=MUTUAL_EXCLUSION({c_a},{c_b})",
                                            f"device={target_ip}:unit_{unit_id}",
                                        ],
                                        recommended_action="Emergency trip: command safety shutdown on conflicting actuators.",
                                        status="open",
                                    )
                                )
                continue

            # Numeric registers (integers, floats)
            num_val = float(val)
            profile = self.profiles.get(key_typed) or self.profiles.get(key_untyped)
            if not profile:
                profile = RegisterProfile(max_slew_rate=self.config.default_max_slew_rate)
                self.profiles[key_typed] = profile

            # 1. Physical Value Bounds Check
            if self.config.enable_range_bounds:
                if num_val < profile.min_value or num_val > profile.max_value:
                    cooldown_key = ("false_data_injection", target_ip, reg_addr)
                    last_alert = self._last_alert_time.get(cooldown_key)
                    if last_alert is None or (now - last_alert) >= self.config.alert_cooldown_s:
                        self._last_alert_time[cooldown_key] = now
                        alerts.append(
                            Alert(
                                id=f"alt-fdi-bound-{int(now)}-{uuid.uuid4().hex[:6]}",
                                timestamp=now,
                                severity="high",
                                confidence=0.92,
                                risk_score=85.0,
                                engines_triggered=["rule"],
                                engine_scores={"rule": 1.0},
                                src_ip=packet.src_ip,
                                dst_ip=packet.dst_ip,
                                unit_id=unit_id,
                                function_code=fc,
                                attack_type="false_data_injection",
                                explanation=(
                                    f"Process measurement on {target_ip} register {reg_addr} "
                                    f"violated physical operating boundaries [{profile.min_value}, {profile.max_value}]."
                                ),
                                evidence=[
                                    f"value={num_val}",
                                    f"bounds=[{profile.min_value},{profile.max_value}]",
                                    f"register={reg_addr}",
                                    f"reg_type={reg_type}",
                                    f"device={target_ip}:unit_{unit_id}",
                                ],
                                recommended_action="Cross-check physical sensor instrumentation for fault or adversarial injection.",
                                status="open",
                            )
                        )

            # 2. Physical Slew-Rate Limiter (|dV/dt|)
            if self.config.enable_slew_rate:
                if profile.last_value is not None and profile.last_timestamp is not None:
                    dt = now - profile.last_timestamp
                    if dt >= self.config.slew_min_dt_s:
                        dv = abs(num_val - profile.last_value)
                        if dv > self.config.min_slew_delta:
                            slew_rate = dv / dt
                            if slew_rate > profile.max_slew_rate:
                                cooldown_key = ("false_data_injection", target_ip, reg_addr)
                                last_alert = self._last_alert_time.get(cooldown_key)
                                if last_alert is None or (now - last_alert) >= self.config.alert_cooldown_s:
                                    self._last_alert_time[cooldown_key] = now
                                    alerts.append(
                                        Alert(
                                            id=f"alt-fdi-slew-{int(now)}-{uuid.uuid4().hex[:6]}",
                                            timestamp=now,
                                            severity="high",
                                            confidence=0.90,
                                            risk_score=80.0,
                                            engines_triggered=["rule"],
                                            engine_scores={"rule": 1.0},
                                            src_ip=packet.src_ip,
                                            dst_ip=packet.dst_ip,
                                            unit_id=unit_id,
                                            function_code=fc,
                                            attack_type="false_data_injection",
                                            explanation=(
                                                f"Anomalous step-change in process register {reg_addr} exceeds maximum "
                                                f"physical slew rate ({profile.max_slew_rate:.1f} units/s)."
                                            ),
                                            evidence=[
                                                f"slew_rate={slew_rate:.2f} units/s",
                                                f"max_slew={profile.max_slew_rate:.1f}",
                                                f"delta_v={dv:.2f}",
                                                f"delta_t={dt:.3f}s",
                                                f"register={reg_addr}",
                                                f"reg_type={reg_type}",
                                            ],
                                            recommended_action="Isolate PLC analog input channel and verify transmitter calibration.",
                                            status="open",
                                        )
                                    )

            # Update state history
            profile.last_value = num_val
            profile.last_timestamp = now

        return alerts
