"""
Modbus Rule-Based Anomaly Detection Engine
Evaluates incoming streaming Modbus packets against baseline DeviceProfile and operational thresholds.

Sources:
- Modbus_Project_Synopsis_Set2_Jamila_Papers.docx §5.3 Module 3 (Rules R1-R8)
- Prajwal_STC_Seminar_Report_Modbus.docx §3.2.3 (Rule Engine Architecture)

Deferred:
- "Broadcast abuse" (cc1.docx §5.3): Modbus/TCP uses point-to-point unicast TCP sockets (RFC 793).
  Broadcast mapping in Modbus/TCP is vendor-specific or undefined; deferred per instructions.
"""

import uuid
from collections import deque
from typing import Deque, Dict, Iterable, List, Optional, Tuple, Union

from backend.detectors.rule_config import RuleEngineConfig
from backend.schemas.contracts import Alert, DeviceProfile, ModbusPacket, get_function_code_family


class RuleHit:
    """Internal structure capturing a raw rule violation before conversion to an Alert."""

    def __init__(
        self,
        rule_id: str,
        attack_type: str,
        evidence: List[str],
        explanation: str,
        recommended_action: str,
        packet: ModbusPacket,
    ):
        self.rule_id = rule_id
        self.attack_type = attack_type
        self.evidence = evidence
        self.explanation = explanation
        self.recommended_action = recommended_action
        self.packet = packet


class ModbusRuleEngine:
    """
    Streaming, per-packet rule detection engine.
    Maintains per-source sliding window history and alert cooldowns.
    """

    def __init__(
        self,
        profiles: Union[DeviceProfile, Dict[Tuple[str, int], DeviceProfile], List[DeviceProfile]],
        config: Optional[RuleEngineConfig] = None,
    ):
        """
        Initializes the engine with one or more device profiles and detection config.
        """
        self.config = config or RuleEngineConfig()

        # Index profiles by (device_ip, unit_id)
        self.profiles: Dict[Tuple[str, int], DeviceProfile] = {}
        if isinstance(profiles, DeviceProfile):
            self.profiles[(profiles.device_ip, profiles.unit_id)] = profiles
        elif isinstance(profiles, list):
            for p in profiles:
                self.profiles[(p.device_ip, p.unit_id)] = p
        elif isinstance(profiles, dict):
            self.profiles = profiles

        # Sliding window state per (source_ip, device_key)
        self._write_windows: Dict[Tuple[str, Tuple[str, int]], Deque[float]] = {}
        self._scan_windows: Dict[Tuple[str, Tuple[str, int]], Deque[Tuple[float, int, Optional[int]]]] = {}
        self._scan_target_counts: Dict[Tuple[str, Tuple[str, int]], Dict[Tuple[int, Optional[int]], int]] = {}
        self._rate_windows: Dict[Tuple[str, Tuple[str, int]], Deque[float]] = {}

        # Cooldown state: (rule_id, src_ip) -> last_alert_timestamp
        self._last_alert_time: Dict[Tuple[str, str], float] = {}

    def reset(self) -> None:
        """Reset sliding window state and alert cooldowns between evaluation sessions."""
        self._write_windows.clear()
        self._scan_windows.clear()
        self._scan_target_counts.clear()
        self._rate_windows.clear()
        self._last_alert_time.clear()

    def _get_profile(self, dst_ip: str, unit_id: int) -> Optional[DeviceProfile]:
        """Resolves the DeviceProfile for a given destination IP and unit ID."""
        key = (dst_ip, unit_id)
        if key in self.profiles:
            return self.profiles[key]
        # Fallback: if only one profile is registered, evaluate against it
        if len(self.profiles) == 1:
            return next(iter(self.profiles.values()))
        return None

    def evaluate_packet(self, packet: ModbusPacket) -> List[Alert]:
        """
        Evaluates a single Modbus packet against detection rules R1 to R9.
        Detection is strictly Modbus application layer; evaluations focus on requests
        targeting Modbus server/PLC profiles, except R9 which detects structural MBAP length
        manipulation on any frame (requests or responses).
        """
        now = packet.timestamp
        src_ip = packet.src_ip
        hits: List[RuleHit] = []

        # ----------------------------------------------------------------------
        # Rule R9: Length Manipulation (MBAP Length Inconsistency)
        # ----------------------------------------------------------------------
        if packet.length_inconsistent:
            # Expected lengths per Modbus Application Protocol Specification V1.1b3:
            # - Requests FC 1-6: 6 bytes (unit_id 1B + FC 1B + address 2B + qty/val 2B) (Spec Sec 6.1-6.6)
            # - Responses FC 5, 6: 6 bytes (unit_id 1B + FC 1B + address 2B + value 2B) (Spec Sec 6.5, 6.6)
            # - Exception responses (FC >= 128): 3 bytes (unit_id 1B + FC 1B + exception_code 1B) (Spec Sec 7)
            # - Otherwise: declared length contradicts PDU's own layout/byte count.
            fc = packet.function_code
            if packet.is_request and fc in (1, 2, 3, 4, 5, 6):
                exp_len_desc = "6 bytes (Spec Sec 6.1-6.6)"
            elif not packet.is_request and fc in (5, 6):
                exp_len_desc = "6 bytes (Spec Sec 6.5-6.6)"
            elif packet.is_exception or fc >= 128:
                exp_len_desc = "3 bytes (Spec Sec 7)"
            else:
                exp_len_desc = "contradicts PDU's own byte count"

            evidence_str = (
                f"Declared MBAP length {packet.mbap_length} bytes contradicts expected length "
                f"for FC {packet.function_code} ({exp_len_desc})."
            )

            hits.append(
                RuleHit(
                    rule_id="R9",
                    attack_type="length_manipulation",
                    evidence=[evidence_str],
                    explanation=(
                        f"Modbus MBAP header declares length {packet.mbap_length}, which contradicts the "
                        f"protocol layout requirement ({exp_len_desc}) for function code {fc}."
                    ),
                    recommended_action="Inspect client packets for frame fuzzing, buffer exploitation, or MBAP length tampering.",
                    packet=packet,
                )
            )

            # Convert hit to Alert with per-(rule, source) cooldown and return immediately
            # (R1-R8 must never evaluate length-inconsistent packets)
            return self._convert_hits_to_alerts(hits, now, src_ip, packet)

        # Rules R1-R8 guard: skip length-inconsistent packets
        if packet.length_inconsistent:
            return []

        # Detection is request-oriented: requests direct commands to PLC devices
        if not packet.is_request:
            return []

        profile = self._get_profile(packet.dst_ip, packet.unit_id)
        if not profile:
            return []

        device_key = (profile.device_ip, profile.unit_id)
        src_ip = packet.src_ip
        state_key = (src_ip, device_key)
        now = packet.timestamp

        hits: List[RuleHit] = []

        # ----------------------------------------------------------------------
        # Rule R1: Request from a source not in known_masters (device_spoofing)
        # ----------------------------------------------------------------------
        if profile.known_masters and src_ip not in profile.known_masters:
            hits.append(
                RuleHit(
                    rule_id="R1",
                    attack_type="device_spoofing",
                    evidence=[
                        f"Source IP {src_ip} is not in calibrated known_masters list {profile.known_masters} for device {device_key}."
                    ],
                    explanation="Modbus request originated from an unverified master IP address.",
                    recommended_action="Investigate source host authorization and isolate if unauthorized.",
                    packet=packet,
                )
            )

        # ----------------------------------------------------------------------
        # Rule R2: Write FC from a source not in known_masters (unauthorized_write_burst)
        # Justification: Modbus writes directly modify physical PLC outputs/actuators.
        # Writes by non-whitelisted sources indicate unauthorized control takeover.
        # ----------------------------------------------------------------------
        if (
            packet.function_code in self.config.write_function_codes
            and profile.known_masters
            and src_ip not in profile.known_masters
        ):
            hits.append(
                RuleHit(
                    rule_id="R2",
                    attack_type="unauthorized_write_burst",
                    evidence=[
                        f"Write function code FC {packet.function_code} issued by unauthorized source {src_ip} (known_masters: {profile.known_masters})."
                    ],
                    explanation="Unauthorized write operation attempted on PLC by an unverified master host.",
                    recommended_action="Immediately isolate offending source IP and audit PLC register states.",
                    packet=packet,
                )
            )

        # ----------------------------------------------------------------------
        # Rule R3: Function code not in allowed_function_codes (function_code_misuse)
        # ----------------------------------------------------------------------
        if (
            profile.allowed_function_codes
            and packet.function_code not in profile.allowed_function_codes
        ):
            hits.append(
                RuleHit(
                    rule_id="R3",
                    attack_type="function_code_misuse",
                    evidence=[
                        f"Function code FC {packet.function_code} not in calibrated allowed list {profile.allowed_function_codes}."
                    ],
                    explanation="Request invoked a Modbus function code outside the calibrated normal operational baseline.",
                    recommended_action="Verify client application configuration and inspect for diagnostic FC misuse.",
                    packet=packet,
                )
            )

        # ----------------------------------------------------------------------
        # Rule R4: Start address outside the profile's range (register_probing)
        # ----------------------------------------------------------------------
        if packet.start_address is not None:
            is_out_of_range = False
            range_info = ""

            family = get_function_code_family(packet.function_code)

            if profile.address_ranges:
                # Per-family address range enforcement
                if family is not None and family in profile.address_ranges:
                    fam_range = profile.address_ranges[family]
                    if len(fam_range) == 2:
                        fam_min, fam_max = fam_range[0], fam_range[1]
                        if packet.function_code in (5, 6):
                            span_end = packet.start_address
                        else:
                            span_end = (
                                packet.start_address + (packet.quantity - 1)
                                if packet.quantity is not None
                                else packet.start_address
                            )
                        if packet.start_address < fam_min or span_end > fam_max:
                            is_out_of_range = True
                            range_info = (
                                f"{family} span [{packet.start_address}, {span_end}] "
                                f"outside baseline [{fam_min}, {fam_max}]"
                            )
                # If family is not in profile.address_ranges, R4 does NOT fire (unprofiled family)
            else:
                # Legacy fallback when address_ranges is empty
                # Check read functions (FC 01, 02, 03, 04)
                if packet.function_code in {1, 2, 3, 4}:
                    min_r = profile.allowed_read_address_min
                    max_r = profile.allowed_read_address_max
                    if min_r is not None and packet.start_address < min_r:
                        is_out_of_range = True
                        range_info = f"read address {packet.start_address} < min {min_r}"
                    elif max_r is not None and packet.start_address > max_r:
                        is_out_of_range = True
                        range_info = f"read address {packet.start_address} > max {max_r}"

                # Check write functions (FC 05, 06, 15, 16)
                elif packet.function_code in self.config.write_function_codes:
                    min_w = profile.allowed_write_address_min
                    max_w = profile.allowed_write_address_max
                    if min_w is not None and packet.start_address < min_w:
                        is_out_of_range = True
                        range_info = f"write address {packet.start_address} < min {min_w}"
                    elif max_w is not None and packet.start_address > max_w:
                        is_out_of_range = True
                        range_info = f"write address {packet.start_address} > max {max_w}"

            if is_out_of_range:
                hits.append(
                    RuleHit(
                        rule_id="R4",
                        attack_type="register_probing",
                        evidence=[
                            f"Start address {packet.start_address} is outside profile baseline: {range_info}."
                        ],
                        explanation="Access to out-of-range register address detected, characteristic of register space exploration.",
                        recommended_action="Inspect client query for invalid memory address polling.",
                        packet=packet,
                    )
                )

        # ----------------------------------------------------------------------
        # Rule R5: Write burst - more than N writes within T seconds (unauthorized_write_burst)
        # ----------------------------------------------------------------------
        if packet.function_code in self.config.write_function_codes:
            if not (packet.is_retransmission and not self.config.count_retransmissions):
                if state_key not in self._write_windows:
                    self._write_windows[state_key] = deque()
                w_win = self._write_windows[state_key]

                # Prune expired timestamps
                cutoff_w = now - self.config.write_burst_window_s
                while w_win and w_win[0] < cutoff_w:
                    w_win.popleft()

                w_win.append(now)

                if len(w_win) > self.config.write_burst_max_count:
                    duration = round(now - w_win[0], 2)
                    hits.append(
                        RuleHit(
                            rule_id="R5",
                            attack_type="unauthorized_write_burst",
                            evidence=[
                                f"Observed {len(w_win)} write requests from {src_ip} in {duration:.2f}s (threshold: >{self.config.write_burst_max_count} within {self.config.write_burst_window_s}s)."
                            ],
                            explanation="Rapid burst of write commands detected within short time window, violating normal control cycle cadence.",
                            recommended_action="Inspect control logic pacing and verify whether rapid writes were operator-commanded.",
                            packet=packet,
                        )
                    )

        # ----------------------------------------------------------------------
        # Rule R6: Scan - more than N distinct addresses or unit IDs within T seconds (reconnaissance)
        # ----------------------------------------------------------------------
        if not (packet.is_retransmission and not self.config.count_retransmissions):
            if state_key not in self._scan_windows:
                self._scan_windows[state_key] = deque()
                self._scan_target_counts[state_key] = {}
            s_win = self._scan_windows[state_key]
            t_counts = self._scan_target_counts.setdefault(state_key, {})

            cutoff_s = now - self.config.scan_window_s
            while s_win and s_win[0][0] < cutoff_s:
                _, old_unit, old_addr = s_win.popleft()
                if old_addr is not None or old_unit != profile.unit_id:
                    t_key = (old_unit, old_addr)
                    prev_cnt = t_counts.get(t_key, 0)
                    if prev_cnt <= 1:
                        t_counts.pop(t_key, None)
                    else:
                        t_counts[t_key] = prev_cnt - 1

            s_win.append((now, packet.unit_id, packet.start_address))
            if packet.start_address is not None or packet.unit_id != profile.unit_id:
                t_key = (packet.unit_id, packet.start_address)
                t_counts[t_key] = t_counts.get(t_key, 0) + 1

            num_distinct_targets = len(t_counts)

            if num_distinct_targets > self.config.scan_max_distinct:
                hits.append(
                    RuleHit(
                        rule_id="R6",
                        attack_type="reconnaissance",
                        evidence=[
                            f"Observed {num_distinct_targets} distinct address/unit targets probed by {src_ip} within {self.config.scan_window_s}s (threshold: >{self.config.scan_max_distinct})."
                        ],
                        explanation="Multiple distinct unit IDs or register addresses probed sequentially in short timeframe, characteristic of network/device scanning.",
                        recommended_action="Quarantine source IP and investigate unauthorized network discovery activities.",
                        packet=packet,
                    )
                )

        # ----------------------------------------------------------------------
        # Rule R7: Request-rate flood - request rate above multiple of baseline peak (dos_flooding)
        # Modbus requests only.
        # ----------------------------------------------------------------------
        if not (packet.is_retransmission and not self.config.count_retransmissions):
            if state_key not in self._rate_windows:
                self._rate_windows[state_key] = deque()
            r_win = self._rate_windows[state_key]

            cutoff_r = now - self.config.rate_window_s
            while r_win and r_win[0] < cutoff_r:
                r_win.popleft()

            r_win.append(now)

            current_rate = len(r_win) / self.config.rate_window_s
            rate_threshold = max(
                self.config.rate_floor_rps,
                profile.max_requests_per_second * self.config.rate_multiplier,
            )

            if current_rate > rate_threshold:
                hits.append(
                    RuleHit(
                        rule_id="R7",
                        attack_type="dos_flooding",
                        evidence=[
                            f"Observed request rate {current_rate:.1f} req/s from {src_ip} (threshold: {rate_threshold:.1f} req/s, baseline peak {profile.max_requests_per_second:.1f} req/s * multiplier {self.config.rate_multiplier})."
                        ],
                        explanation="High-rate Modbus request flood detected exceeding device baseline processing capacity.",
                        recommended_action="Throttle or drop requests from source IP at gateway boundary.",
                        packet=packet,
                    )
                )

        # ----------------------------------------------------------------------
        # Rule R8: Write into configured protected register range (unauthorized_write_burst)
        # ----------------------------------------------------------------------
        if (
            packet.function_code in self.config.write_function_codes
            and packet.start_address is not None
        ):
            family = get_function_code_family(packet.function_code)
            if family is not None and family in self.config.protected_ranges:
                if packet.function_code in (5, 6):
                    req_end = packet.start_address
                else:
                    req_end = (
                        packet.start_address + (packet.quantity - 1)
                        if packet.quantity is not None
                        else packet.start_address
                    )
                for start_p, end_p in self.config.protected_ranges[family]:
                    if max(packet.start_address, start_p) <= min(req_end, end_p):
                        hits.append(
                            RuleHit(
                                rule_id="R8",
                                attack_type="unauthorized_write_burst",
                                evidence=[
                                    f"Write command to protected {family} span [{packet.start_address}, {req_end}] "
                                    f"overlapping critical safety range [{start_p}, {end_p}]."
                                ],
                                explanation="Write operation attempted against designated critical/safety-protected register range.",
                                recommended_action="Halt process actuation, revert register modifications, and verify safety interlocks.",
                                packet=packet,
                            )
                        )
                        break

        # Convert hits to Alerts with per-(rule, source) cooldown
        return self._convert_hits_to_alerts(hits, now, src_ip, packet)

    def _convert_hits_to_alerts(
        self, hits: List[RuleHit], now: float, src_ip: str, packet: ModbusPacket
    ) -> List[Alert]:
        alerts: List[Alert] = []
        for hit in hits:
            cooldown_key = (hit.rule_id, src_ip)
            last_alert_ts = self._last_alert_time.get(cooldown_key)

            if (
                last_alert_ts is not None
                and (now - last_alert_ts) < self.config.alert_cooldown_s
            ):
                # Cooldown active; suppress duplicate alert
                continue

            self._last_alert_time[cooldown_key] = now

            alert_id = f"alt-{hit.rule_id.lower()}-{int(now)}-{uuid.uuid4().hex[:6]}"
            alert = Alert(
                id=alert_id,
                timestamp=now,
                severity=self.config.rule_severities.get(hit.rule_id, "medium"),  # type: ignore
                confidence=self.config.rule_confidences.get(hit.rule_id, 0.85),
                risk_score=self.config.rule_risk_scores.get(hit.rule_id, 75.0),
                engines_triggered=["rule"],
                engine_scores={"rule": 1.0},
                src_ip=packet.src_ip,
                dst_ip=packet.dst_ip,
                unit_id=packet.unit_id,
                function_code=packet.function_code,
                attack_type=hit.attack_type,  # type: ignore
                explanation=hit.explanation,
                evidence=hit.evidence,
                recommended_action=hit.recommended_action,
                status="open",
                is_mock=packet.is_mock,
            )
            alerts.append(alert)

        return alerts

    def evaluate_stream(self, packets: Iterable[ModbusPacket]) -> List[Alert]:
        """Convenience method to evaluate an iterable/stream of Modbus packets."""
        all_alerts: List[Alert] = []
        for pkt in packets:
            all_alerts.extend(self.evaluate_packet(pkt))
        return all_alerts
