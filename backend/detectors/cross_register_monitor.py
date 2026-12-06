"""
Cross-Register & Actuator-Sensor Semantic Invariant Monitor.

Evaluates streaming Modbus packets against mined physical invariants in O(1) time:
- Request-response address pairing for FC 01-04 responses (whose wire PDU omits start_address)
- Hash-indexed lookup by channel / register address
- Pairwise Cross-Register & Cross-IED Affine Constraints
- Actuator-Sensor Contradictions with switching-transient guard
- Univariate Physical Envelopes & Dynamic Slew Limits
- Integrated Two-Sided CUSUM Stateful Residual Monitor (Urbina CCS '16)
"""

from __future__ import annotations

import uuid
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional, Tuple

from backend.detectors.cusum_monitor import CUSUMConfig, CUSUMResidualMonitor
from backend.ml.invariant_miner import (
    ActuatorSensorInvariant,
    InvariantProfile,
    PairwiseRelationInvariant,
    canonical_register_key,
    resolve_packet_values_with_pairing,
)
from backend.schemas.contracts import Alert, ModbusPacket


@dataclass
class CrossRegisterMonitorConfig:
    alert_cooldown_s: float = 3.0
    enable_univariate_bounds: bool = True
    enable_slew_rate: bool = True
    enable_pairwise: bool = True
    enable_actuator_sensor: bool = True
    enable_cusum: bool = True
    margin_stds: float = 3.0
    cusum_config: CUSUMConfig = field(
        default_factory=lambda: CUSUMConfig(drift_allowance=0.5, threshold=5.0, alert_cooldown_s=3.0)
    )


class CrossRegisterInvariantMonitor:
    """
    Stateful streaming monitor for cross-register physical invariants.
    Protects against adaptive stealth attacks that bypass syntactic rules,
    FSM state transitions, and single-register bounds.
    """

    def __init__(
        self,
        profiles: Optional[Dict[Any, InvariantProfile]] = None,
        config: Optional[CrossRegisterMonitorConfig] = None,
        cross_ied_invariants: Optional[List[PairwiseRelationInvariant]] = None,
    ):
        self.profiles: Dict[Any, InvariantProfile] = profiles or {}
        self.config = config or CrossRegisterMonitorConfig()
        self.cusum_monitor = CUSUMResidualMonitor(
            config=CUSUMConfig(
                drift_allowance=self.config.cusum_config.drift_allowance,
                threshold=self.config.cusum_config.threshold,
                alert_cooldown_s=self.config.alert_cooldown_s,
                enabled=self.config.enable_cusum,
            )
        )

        # Device state tables: dev_key -> {canon_addr: (timestamp, value)}
        self._current_regs: Dict[Any, Dict[int, Tuple[float, float]]] = defaultdict(dict)
        self._current_coils: Dict[Any, Dict[int, Tuple[float, bool]]] = defaultdict(dict)
        self._last_fc5_write_ts: Dict[Any, float] = {}
        # Pending request table for FC 01-04 read response address inheritance
        self._pending_requests: Dict[Tuple[str, str, int, int], Tuple[int, int, int]] = {}
        # Multi-device channel state table: (dev_ip, fc, raw_reg_addr) -> (timestamp, value)
        self._substation_channels: Dict[Tuple[str, int, int], Tuple[float, float]] = {}

        # Hash indexes for O(1) lookup per packet
        self.cross_ied_invariants: List[PairwiseRelationInvariant] = []
        self._cross_ied_by_channel: Dict[Tuple[str, int, int], List[PairwiseRelationInvariant]] = defaultdict(list)
        # Cache keyed by id(prof) -> (len_pair, pair_idx, len_act, act_coil_idx, act_reg_idx, act_sensor_idx)
        self._profile_index_cache: Dict[int, Tuple[Any, ...]] = {}

        self._last_alert_time: Dict[Tuple[str, Any, str], float] = {}
        self.set_cross_ied_invariants(cross_ied_invariants or [])

    def set_profile(self, target: Any, profile: InvariantProfile) -> None:
        self.profiles[target] = profile
        self._profile_index_cache.pop(id(profile), None)

    def set_cross_ied_invariants(self, invariants: List[PairwiseRelationInvariant]) -> None:
        self.cross_ied_invariants = list(invariants)
        self._cross_ied_by_channel.clear()
        for inv in self.cross_ied_invariants:
            ch_a = (inv.dev_a, inv.fc_a, inv.reg_a)
            ch_b = (inv.dev_b, inv.fc_b, inv.reg_b)
            self._cross_ied_by_channel[ch_a].append(inv)
            if ch_b != ch_a:
                self._cross_ied_by_channel[ch_b].append(inv)

    def reset(self) -> None:
        """Reset internal streaming states between PCAPs / evaluation scenarios."""
        self._current_regs.clear()
        self._current_coils.clear()
        self._last_fc5_write_ts.clear()
        self._pending_requests.clear()
        self._substation_channels.clear()
        self._last_alert_time.clear()
        self.cusum_monitor.reset()

    def _get_profile_indexes(self, prof: InvariantProfile) -> Tuple[
        Dict[int, List[PairwiseRelationInvariant]],
        Dict[int, List[ActuatorSensorInvariant]],
        Dict[int, List[ActuatorSensorInvariant]],
        Dict[int, List[ActuatorSensorInvariant]],
    ]:
        pid = id(prof)
        cached = self._profile_index_cache.get(pid)
        if cached is not None and cached[0] == len(prof.pairwise) and cached[2] == len(prof.actuator_sensor):
            return cached[1], cached[3], cached[4], cached[5]

        pair_idx: Dict[int, List[PairwiseRelationInvariant]] = defaultdict(list)
        for inv in prof.pairwise:
            pair_idx[inv.reg_a].append(inv)
            if inv.reg_b != inv.reg_a:
                pair_idx[inv.reg_b].append(inv)

        coil_idx: Dict[int, List[ActuatorSensorInvariant]] = defaultdict(list)
        actreg_idx: Dict[int, List[ActuatorSensorInvariant]] = defaultdict(list)
        sensor_idx: Dict[int, List[ActuatorSensorInvariant]] = defaultdict(list)
        for inv in prof.actuator_sensor:
            sensor_idx[inv.sensor_reg].append(inv)
            if inv.is_coil:
                coil_idx[inv.actuator_addr].append(inv)
            else:
                actreg_idx[inv.actuator_addr].append(inv)

        self._profile_index_cache[pid] = (
            len(prof.pairwise),
            pair_idx,
            len(prof.actuator_sensor),
            coil_idx,
            actreg_idx,
            sensor_idx,
        )
        return pair_idx, coil_idx, actreg_idx, sensor_idx

    def _resolve_profile_and_key(self, packet: ModbusPacket) -> Tuple[Optional[InvariantProfile], Any]:
        """Resolves profile and state key supporting (ip, unit_id), ip, and legacy unit_id."""
        uid = packet.unit_id
        dev_ip = packet.src_ip if (not packet.is_request and packet.src_ip) else (packet.dst_ip or "")

        if (dev_ip, uid) in self.profiles:
            return self.profiles[(dev_ip, uid)], (dev_ip, uid)
        if dev_ip in self.profiles:
            return self.profiles[dev_ip], dev_ip
        if uid in self.profiles:
            return self.profiles[uid], uid

        return None, (dev_ip, uid) if dev_ip else uid

    def _can_emit(self, cd_key: Tuple[str, Any, str], ts: float) -> bool:
        last_t = self._last_alert_time.get(cd_key, 0.0)
        if (ts - last_t) >= self.config.alert_cooldown_s:
            self._last_alert_time[cd_key] = ts
            return True
        return False

    def _make_alert(
        self,
        prefix: str,
        packet: ModbusPacket,
        fc: int,
        severity: str,
        confidence: float,
        risk_score: float,
        explanation: str,
        evidence: List[str],
        action: str,
    ) -> Alert:
        return Alert(
            id=f"{prefix}-{int(packet.timestamp)}-{uuid.uuid4().hex[:6]}",
            timestamp=packet.timestamp,
            severity=severity,
            confidence=confidence,
            risk_score=risk_score,
            engines_triggered=["rule"],
            engine_scores={"rule": 1.0},
            src_ip=packet.src_ip,
            dst_ip=packet.dst_ip,
            unit_id=packet.unit_id,
            function_code=fc,
            attack_type="false_data_injection",
            explanation=explanation,
            evidence=evidence,
            recommended_action=action,
            status="open",
        )

    def _check_actuator_sensor_pair(
        self,
        inv: ActuatorSensorInvariant,
        val: float,
        ts: float,
        other_ts: float,
        dev_key: Any,
        packet: ModbusPacket,
        fc: int,
        label_prefix: str,
        explanation: str,
        evidence_head: str,
        alerts: List[Alert],
    ) -> None:
        is_di_or_ir = (100000 <= inv.actuator_addr < 200000) or (300000 <= inv.sensor_reg < 400000)
        max_sync_dt = 1.0 if is_di_or_ir else 15.0
        if abs(ts - other_ts) > max_sync_dt:
            return
        if is_di_or_ir:
            if (ts - self._last_fc5_write_ts.get(dev_key, -1e9)) <= 6.0:
                return
        violation = inv.check_violation(val)
        if not violation:
            return
        cd_key = ("actuator_sensor", dev_key, f"{label_prefix}_{inv.actuator_addr}_reg_{inv.sensor_reg}")
        if self._can_emit(cd_key, ts):
            alerts.append(
                self._make_alert(
                    prefix="alt-act-sens",
                    packet=packet,
                    fc=fc,
                    severity="critical",
                    confidence=0.96,
                    risk_score=92.0,
                    explanation=explanation,
                    evidence=[
                        evidence_head,
                        f"expected_sensor_bounds=[{inv.min_val:.2f}, {inv.max_val:.2f}]",
                        f"violation={violation}",
                    ],
                    action="Emergency trip: command safety override on contradictory actuator.",
                )
            )

    def _update_cusum_on_invariant(
        self,
        dev_ip_str: str,
        fc: int,
        reg_key: int,
        inv: PairwiseRelationInvariant,
        val_a: float,
        val_b: float,
        ts: float,
        already_alerted: bool,
        alerts: List[Alert],
    ) -> None:
        if not self.config.enable_cusum:
            return
        residual = val_a - (inv.alpha * val_b + inv.beta)
        if residual > inv.max_diff:
            excess = (residual - inv.max_diff) / max(inv.std_diff, 1.0)
        elif residual < inv.min_diff:
            excess = (residual - inv.min_diff) / max(inv.std_diff, 1.0)
        else:
            excess = 0.0
        cusum_alert = self.cusum_monitor.update_residual(dev_ip_str, fc, reg_key, excess, ts)
        if cusum_alert is not None and not already_alerted:
            alerts.append(cusum_alert)

    def evaluate_packet(self, packet: ModbusPacket) -> List[Alert]:
        """
        Evaluates an observed Modbus packet (pairing requests/responses automatically).
        Returns a list of physical violation Alerts (0 or more).
        """
        prof, dev_key = self._resolve_profile_and_key(packet)
        ts = packet.timestamp
        dev_ip_str = packet.src_ip if (not packet.is_request and packet.src_ip) else (packet.dst_ip or "")
        if packet.is_request and packet.function_code in (5, 15):
            self._last_fc5_write_ts[dev_key] = ts
        if packet.is_request and packet.function_code in (5, 6, 15, 16):
            self.cusum_monitor.notify_actuation(dev_ip_str, ts)

        resolved = resolve_packet_values_with_pairing(packet, self._pending_requests)
        if resolved is None:
            return []

        if not prof and not self._cross_ied_by_channel:
            return []

        fc, start, vals = resolved
        uid = packet.unit_id
        alerts: List[Alert] = []
        dev_ip_str = packet.src_ip if (not packet.is_request and packet.src_ip) else (packet.dst_ip or "")

        # 1. Cross-IED Affine Invariants (hash-indexed O(1) lookup by channel)
        if self.config.enable_pairwise and self._cross_ied_by_channel and not packet.is_request and fc in (1, 2, 3, 4):
            updated_channels = set()
            for idx, val in enumerate(vals):
                ch = (dev_ip_str, fc, start + idx)
                self._substation_channels[ch] = (ts, float(val))
                updated_channels.add(ch)

            seen_invs = set()
            for ch in updated_channels:
                for inv in self._cross_ied_by_channel.get(ch, ()):
                    inv_id = id(inv)
                    if inv_id in seen_invs:
                        continue
                    seen_invs.add(inv_id)
                    ch_a = (inv.dev_a, inv.fc_a, inv.reg_a)
                    ch_b = (inv.dev_b, inv.fc_b, inv.reg_b)
                    st_a = self._substation_channels.get(ch_a)
                    st_b = self._substation_channels.get(ch_b)
                    if st_a is not None and st_b is not None:
                        ts_a, val_a = st_a
                        ts_b, val_b = st_b
                        if abs(ts_a - ts_b) <= 15.0:
                            violation = inv.check_violation(val_a, val_b, margin_stds=self.config.margin_stds)
                            fired = False
                            if violation:
                                cd_key = ("cross_ied_invariant", f"{inv.dev_a}_{inv.fc_a}_{inv.reg_a}", f"{inv.dev_b}_{inv.fc_b}_{inv.reg_b}")
                                if self._can_emit(cd_key, ts):
                                    fired = True
                                    alerts.append(
                                        self._make_alert(
                                            prefix="alt-crossied",
                                            packet=packet,
                                            fc=fc,
                                            severity="critical",
                                            confidence=0.98,
                                            risk_score=95.0,
                                            explanation=(
                                                f"Cross-IED physical invariant violated across controllers: "
                                                f"{inv.dev_a} Reg {inv.reg_a} and {inv.dev_b} Reg {inv.reg_b} contradicted learned physical law."
                                            ),
                                            evidence=[
                                                f"cross_ied_violation: {violation}",
                                                f"channel_a={inv.dev_a}:fc_{inv.fc_a}:reg_{inv.reg_a}={val_a:.2f}",
                                                f"channel_b={inv.dev_b}:fc_{inv.fc_b}:reg_{inv.reg_b}={val_b:.2f}",
                                                f"affine_model: va = {inv.alpha:.4f} * vb + {inv.beta:.2f} (R2={inv.r_squared:.4f})",
                                                f"expected_residual_range=[{inv.min_diff:.2f}, {inv.max_diff:.2f}]",
                                            ],
                                            action="Emergency trip: cross-controller telemetry mismatch detected; isolate spoofed IED.",
                                        )
                                    )
                            self._update_cusum_on_invariant(
                                dev_ip_str or str(dev_key),
                                fc,
                                inv.reg_a,
                                inv,
                                val_a,
                                val_b,
                                ts,
                                fired,
                                alerts,
                            )

        if not prof:
            return alerts

        _, coil_idx, actreg_idx, sensor_idx = self._get_profile_indexes(prof)
        pair_idx, _, _, _ = self._get_profile_indexes(prof)

        is_coil = fc in (1, 2, 5, 15)
        is_reg = fc in (3, 4, 6, 16)

        if is_coil:
            for idx, val in enumerate(vals):
                canon = canonical_register_key(fc, start + idx)
                bval = bool(val)
                self._current_coils[dev_key][canon] = (ts, bval)

                if self.config.enable_actuator_sensor:
                    for inv in coil_idx.get(canon, ()):
                        if bool(inv.actuator_state) == bval:
                            reg_state = self._current_regs[dev_key].get(inv.sensor_reg)
                            if reg_state is not None:
                                r_ts, r_val = reg_state
                                self._check_actuator_sensor_pair(
                                    inv=inv,
                                    val=r_val,
                                    ts=ts,
                                    other_ts=r_ts,
                                    dev_key=dev_key,
                                    packet=packet,
                                    fc=fc,
                                    label_prefix="coil",
                                    explanation=(
                                        f"Actuator-sensor physical contradiction on unit {uid}: "
                                        f"Actuator coil {canon}={bval} contradicted sensor {inv.sensor_reg}={r_val:.2f}."
                                    ),
                                    evidence_head=f"actuator_sensor_contradiction: coil_{canon}={bval}, reg_{inv.sensor_reg}={r_val:.2f}",
                                    alerts=alerts,
                                )

        elif is_reg:
            updated_addrs: List[int] = []
            for idx, val in enumerate(vals):
                raw_reg = start + idx
                canon = canonical_register_key(fc, raw_reg)
                fval = float(val)
                updated_addrs.append(canon)

                # Regime-conditioned CUSUM check:
                # Only accumulate CUSUM drift when the coupled discrete actuator is in the
                # operating regime matching the channel calibration (either via explicit
                # cal.conditioned_actuator or the invariant whose envelope contains cal.mean).
                in_conditioned_regime = True
                if self.config.enable_cusum and dev_ip_str and not packet.is_request:
                    cal = self.cusum_monitor.get_calibration(dev_ip_str, fc, raw_reg)
                    if cal is not None and cal.conditioned_actuator is not None:
                        act_addr, exp_state, act_is_coil = cal.conditioned_actuator
                        if act_is_coil:
                            c_state = self._current_coils[dev_key].get(act_addr)
                            if c_state is not None and c_state[1] != bool(exp_state):
                                in_conditioned_regime = False
                        else:
                            a_state = self._current_regs[dev_key].get(act_addr)
                            if a_state is not None and abs(a_state[1] - exp_state) >= 1e-3:
                                in_conditioned_regime = False
                    elif cal is not None and prof and sensor_idx:
                        for inv in sensor_idx.get(canon, ()):
                            if inv.min_val <= cal.mean <= inv.max_val:
                                if inv.is_coil:
                                    c_state = self._current_coils[dev_key].get(inv.actuator_addr)
                                    if c_state is not None and c_state[1] != bool(inv.actuator_state):
                                        in_conditioned_regime = False
                                        break
                                else:
                                    a_state = self._current_regs[dev_key].get(inv.actuator_addr)
                                    if a_state is not None and abs(a_state[1] - inv.actuator_state) >= 1e-3:
                                        in_conditioned_regime = False
                                        break

                if self.config.enable_cusum and dev_ip_str and not packet.is_request and in_conditioned_regime:
                    cusum_al = self.cusum_monitor.update_value(
                        dev_ip=dev_ip_str,
                        fc=fc,
                        reg=raw_reg,
                        value=fval,
                        timestamp=ts,
                    )
                    if cusum_al is not None:
                        alerts.append(cusum_al)

                # Univariate Physical Envelopes & Dynamic Slew Rate
                uni = prof.univariate.get(canon)
                if uni:
                    if self.config.enable_univariate_bounds:
                        margin = max(abs(uni.mean) * 0.05, uni.std * self.config.margin_stds, 1.0)
                        if fval < (uni.min_value - margin) or fval > (uni.max_value + margin):
                            cd_key = ("univariate_range", dev_key, f"reg_{canon}")
                            if self._can_emit(cd_key, ts):
                                alerts.append(
                                    self._make_alert(
                                        prefix="alt-range",
                                        packet=packet,
                                        fc=fc,
                                        severity="high",
                                        confidence=0.93,
                                        risk_score=85.0,
                                        explanation=(
                                            f"Out-of-bounds physical measurement on unit {uid} register {canon}: "
                                            f"value {fval:.2f} outside clean envelope [{uni.min_value:.2f}, {uni.max_value:.2f}]."
                                        ),
                                        evidence=[
                                            f"value={fval:.2f}",
                                            f"clean_envelope=[{uni.min_value:.2f}, {uni.max_value:.2f}]",
                                            f"register={canon}",
                                        ],
                                        action="Inspect transmitter calibration and isolate anomalous telemetry flow.",
                                    )
                                )

                    if self.config.enable_slew_rate and canon in self._current_regs[dev_key]:
                        prev_ts, prev_val = self._current_regs[dev_key][canon]
                        dt = ts - prev_ts
                        if 0.05 <= dt <= 10.0:
                            slew = abs(fval - prev_val) / dt
                            if slew > uni.max_slew_rate:
                                cd_key = ("slew_rate", dev_key, f"reg_{canon}")
                                if self._can_emit(cd_key, ts):
                                    alerts.append(
                                        self._make_alert(
                                            prefix="alt-slew",
                                            packet=packet,
                                            fc=fc,
                                            severity="high",
                                            confidence=0.91,
                                            risk_score=82.0,
                                            explanation=(
                                                f"Physical inertia violation on unit {uid} register {canon}: "
                                                f"slew rate {slew:.2f} units/s exceeds physical limit {uni.max_slew_rate:.2f}."
                                            ),
                                            evidence=[
                                                f"slew_rate={slew:.2f} units/s",
                                                f"max_slew={uni.max_slew_rate:.2f}",
                                                f"delta_v={abs(fval - prev_val):.2f}",
                                                f"delta_t={dt:.3f}s",
                                                f"register={canon}",
                                            ],
                                            action="Verify physical transmitter integrity and suppress artificial step-change.",
                                        )
                                    )

                self._current_regs[dev_key][canon] = (ts, fval)

            # Intra-device Pairwise Invariants (O(1) hash lookup) + CUSUM
            if self.config.enable_pairwise and pair_idx:
                seen_pairs = set()
                for canon in updated_addrs:
                    for inv in pair_idx.get(canon, ()):
                        inv_id = id(inv)
                        if inv_id in seen_pairs:
                            continue
                        seen_pairs.add(inv_id)
                        st_a = self._current_regs[dev_key].get(inv.reg_a)
                        st_b = self._current_regs[dev_key].get(inv.reg_b)
                        if st_a is not None and st_b is not None:
                            ts_a, val_a = st_a
                            ts_b, val_b = st_b
                            if abs(ts_a - ts_b) <= 10.0:
                                violation = inv.check_violation(val_a, val_b, margin_stds=self.config.margin_stds)
                                fired = False
                                if violation:
                                    cd_key = ("pairwise_invariant", dev_key, f"pair_{inv.reg_a}_{inv.reg_b}")
                                    if self._can_emit(cd_key, ts):
                                        fired = True
                                        alerts.append(
                                            self._make_alert(
                                                prefix="alt-pair",
                                                packet=packet,
                                                fc=fc,
                                                severity="critical",
                                                confidence=0.97,
                                                risk_score=94.0,
                                                explanation=(
                                                    f"Cross-register physical invariant violated on unit {uid}: "
                                                    f"Registers ({inv.reg_a}, {inv.reg_b}) violated learned algebraic constraint."
                                                ),
                                                evidence=[
                                                    f"cross_register_violation: {violation}",
                                                    f"val_{inv.reg_a}={val_a:.2f}, val_{inv.reg_b}={val_b:.2f}",
                                                    f"expected_diff_range=[{inv.min_diff:.2f}, {inv.max_diff:.2f}]",
                                                    f"mean_diff={inv.mean_diff:.2f}, std_diff={inv.std_diff:.2f}",
                                                ],
                                                action="Flag stealth physical spoofing attack; trigger cross-sensor sanity check.",
                                            )
                                        )
                                self._update_cusum_on_invariant(
                                    dev_ip_str or str(dev_key),
                                    fc,
                                    inv.reg_a,
                                    inv,
                                    val_a,
                                    val_b,
                                    ts,
                                    fired,
                                    alerts,
                                )

            # Actuator-Sensor Invariants (O(1) hash lookup)
            if self.config.enable_actuator_sensor and (actreg_idx or sensor_idx):
                for canon in updated_addrs:
                    # Updated discrete actuator register -> check coupled sensor
                    for inv in actreg_idx.get(canon, ()):
                        act_val = self._current_regs[dev_key][canon][1]
                        if abs(act_val - inv.actuator_state) < 1e-3:
                            reg_state = self._current_regs[dev_key].get(inv.sensor_reg)
                            if reg_state is not None:
                                r_ts, r_val = reg_state
                                self._check_actuator_sensor_pair(
                                    inv=inv,
                                    val=r_val,
                                    ts=ts,
                                    other_ts=r_ts,
                                    dev_key=dev_key,
                                    packet=packet,
                                    fc=fc,
                                    label_prefix="act",
                                    explanation=(
                                        f"Actuator-sensor physical contradiction on unit {uid}: "
                                        f"Actuator reg {inv.actuator_addr}={act_val:.2f} contradicted sensor {inv.sensor_reg}={r_val:.2f}."
                                    ),
                                    evidence_head=f"actuator_sensor_contradiction: act_reg_{inv.actuator_addr}={act_val:.2f}, reg_{inv.sensor_reg}={r_val:.2f}",
                                    alerts=alerts,
                                )

                    # Updated sensor register -> check coupled coil/DI or actuator register
                    for inv in sensor_idx.get(canon, ()):
                        val = self._current_regs[dev_key][canon][1]
                        if inv.is_coil:
                            c_state = self._current_coils[dev_key].get(inv.actuator_addr)
                            if c_state is not None:
                                c_ts, c_val = c_state
                                if c_val == bool(inv.actuator_state):
                                    self._check_actuator_sensor_pair(
                                        inv=inv,
                                        val=val,
                                        ts=ts,
                                        other_ts=c_ts,
                                        dev_key=dev_key,
                                        packet=packet,
                                        fc=fc,
                                        label_prefix="coil",
                                        explanation=(
                                            f"Actuator-sensor physical contradiction on unit {uid}: "
                                            f"Sensor {inv.sensor_reg}={val:.2f} contradicted actuator coil {inv.actuator_addr}={c_val}."
                                        ),
                                        evidence_head=f"actuator_sensor_contradiction: coil_{inv.actuator_addr}={c_val}, reg_{inv.sensor_reg}={val:.2f}",
                                        alerts=alerts,
                                    )
                        else:
                            act_state = self._current_regs[dev_key].get(inv.actuator_addr)
                            if act_state is not None:
                                a_ts, a_val = act_state
                                if abs(a_val - inv.actuator_state) < 1e-3:
                                    self._check_actuator_sensor_pair(
                                        inv=inv,
                                        val=val,
                                        ts=ts,
                                        other_ts=a_ts,
                                        dev_key=dev_key,
                                        packet=packet,
                                        fc=fc,
                                        label_prefix="act",
                                        explanation=(
                                            f"Actuator-sensor physical contradiction on unit {uid}: "
                                            f"Sensor {inv.sensor_reg}={val:.2f} contradicted actuator reg {inv.actuator_addr}={a_val:.2f}."
                                        ),
                                        evidence_head=f"actuator_sensor_contradiction: act_reg_{inv.actuator_addr}={a_val:.2f}, reg_{inv.sensor_reg}={val:.2f}",
                                        alerts=alerts,
                                    )

        return alerts
