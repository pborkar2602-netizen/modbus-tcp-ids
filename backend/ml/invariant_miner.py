"""
Automated Physical & Semantic Invariant Miner for Industrial Modbus Networks.

Discovers physical process invariants directly from clean operational traces
without requiring manual engineering schematics:
1. Univariate Physical Envelopes: robust range bounds [L, U] and dynamic slew-rate limits |dV/dt|.
2. Pairwise Cross-Register Algebraic Invariants: discovered linear constraints
   (e.g., V_a - V_b >= delta, V_a + V_b in [L, U], or strict ordering) governing coupled physical variables.
3. Actuator-Sensor Causal Invariants: conditional state bounds
   (e.g., Actuator_i == 0 => Sensor_j in [L_0, U_0]; Actuator_i == 1 => Sensor_j in [L_1, U_1]).
"""

from __future__ import annotations

import math
import statistics
from collections import defaultdict
from dataclasses import dataclass, field
from typing import Any, Dict, Iterable, List, Optional, Set, Tuple

from backend.schemas.contracts import ModbusPacket


def canonical_register_key(fc: int, raw_addr: int) -> int:
    """
    Maps Modbus (function_code, raw_address) into unconditionally non-colliding integer space
    per extended Modicon 6-digit industrial addressing across all 16-bit uint16 addresses (0..65535):
    - Coils (FC 1, 5, 15): 0 + raw_addr (000001-065536) -> range [0, 65535]
    - Discrete Inputs (FC 2): 100000 + raw_addr (100001-165536) -> range [100000, 165535]
    - Input Registers (FC 4): 300000 + raw_addr (300001-365536) -> range [300000, 365535]
    - Holding Registers (FC 3, 6, 16): 400000 + raw_addr (400001-465536) -> range [400000, 465535]

    Because table offsets are spaced by 100,000 and max raw_addr is 65535 (2^16 - 1),
    all 4 Modbus memory families are strictly and unconditionally disjoint across the
    entire Modbus specification address space.
    """
    if fc in (1, 5, 15):
        return raw_addr
    if fc == 2:
        return 100000 + raw_addr
    if fc == 4:
        return 300000 + raw_addr
    if fc in (3, 6, 16):
        return 400000 + raw_addr
    return raw_addr


def canonical_register_tuple(fc: int, raw_addr: int) -> Tuple[str, int]:
    """
    Returns explicit (data_table_name, raw_address) tuple identity:
    ('coils', addr), ('discrete_inputs', addr), ('input_registers', addr), ('holding_registers', addr).
    """
    if fc in (1, 5, 15):
        return ("coils", raw_addr)
    elif fc == 2:
        return ("discrete_inputs", raw_addr)
    elif fc == 4:
        return ("input_registers", raw_addr)
    elif fc in (3, 6, 16):
        return ("holding_registers", raw_addr)
    return ("unknown", raw_addr)


def parse_canonical_register_key(canon: int) -> Tuple[str, int]:
    """
    Inverts canonical integer key back into (data_table_name, raw_address).
    """
    tbl = canon // 100000
    addr = canon % 100000
    if tbl == 0:
        return ("coils", addr)
    elif tbl == 1:
        return ("discrete_inputs", addr)
    elif tbl == 3:
        return ("input_registers", addr)
    elif tbl == 4:
        return ("holding_registers", addr)
    return ("unknown", addr)


def resolve_packet_values_with_pairing(
    p: ModbusPacket,
    pending_requests: Dict[Tuple[str, str, int, int], Tuple[int, int, int]],
) -> Optional[Tuple[int, int, List[Any]]]:
    """
    Resolves (function_code, start_address, values) for a Modbus packet, pairing
    FC 01-04 read responses (whose wire PDU omits start_address) with their
    pending request's (start_address, quantity) via transaction_id.
    """
    if p.is_request:
        if p.start_address is not None:
            req_key = (p.src_ip or "", p.dst_ip or "", p.unit_id, p.transaction_id)
            pending_requests[req_key] = (p.function_code, p.start_address, p.quantity or 1)
            if len(pending_requests) > 50000:
                for k in list(pending_requests.keys())[:10000]:
                    del pending_requests[k]
        if not p.decoded_values:
            return None
        start = p.start_address if p.start_address is not None else 0
        return p.function_code, start, list(p.decoded_values)

    # Response packet
    req_key = (p.dst_ip or "", p.src_ip or "", p.unit_id, p.transaction_id)
    meta = pending_requests.pop(req_key, None)
    if not p.decoded_values:
        return None
    if meta is not None:
        fc_req, start, qty = meta
        fc = fc_req if fc_req in (1, 2, 3, 4, 5, 6, 15, 16) else p.function_code
        vals = list(p.decoded_values[:qty]) if fc in (1, 2) else list(p.decoded_values)
    else:
        if p.start_address is None:
            # Orphan read response without a paired preceding request: target register address is unknown
            return None
        fc = p.function_code
        start = p.start_address
        vals = list(p.decoded_values)
    return fc, start, vals


@dataclass
class UnivariateInvariant:
    """Learned physical operating envelope for a single continuous register."""
    min_value: float
    max_value: float
    max_slew_rate: float  # Maximum observed |dv/dt| (units/s)
    mean: float = 0.0
    std: float = 0.0
    sample_count: int = 0
    fc: int = 3

    def serialize(self) -> Dict[str, Any]:
        return {
            "min_value": self.min_value,
            "max_value": self.max_value,
            "max_slew_rate": self.max_slew_rate,
            "mean": round(self.mean, 4),
            "std": round(self.std, 4),
            "sample_count": self.sample_count,
            "fc": self.fc,
        }

    @classmethod
    def deserialize(cls, d: Dict[str, Any]) -> UnivariateInvariant:
        return cls(
            min_value=float(d["min_value"]),
            max_value=float(d["max_value"]),
            max_slew_rate=float(d["max_slew_rate"]),
            mean=float(d.get("mean", 0.0)),
            std=float(d.get("std", 0.0)),
            sample_count=int(d.get("sample_count", 0)),
            fc=int(d.get("fc", 3)),
        )


@dataclass
class PairwiseRelationInvariant:
    """
    Learned physical / affine constraint between a pair of co-polled or correlated registers.
    Represents affine invariant: (val_a - (alpha * val_b + beta)) in [min_diff, max_diff].
    When alpha=1.0 and beta=0.0, reduces to standard difference invariant: (val_a - val_b).
    """
    reg_a: int
    reg_b: int
    min_diff: float
    max_diff: float
    mean_diff: float = 0.0
    std_diff: float = 0.0
    sample_count: int = 0
    dev_a: str = ""
    dev_b: str = ""
    fc_a: int = 3
    fc_b: int = 3
    alpha: float = 1.0
    beta: float = 0.0
    r_squared: float = 1.0

    def check_violation(self, val_a: float, val_b: float, margin_stds: float = 3.0) -> Optional[str]:
        residual = val_a - (self.alpha * val_b + self.beta)
        # Use tolerance with 5% margin or 3 stds for empirical robustness
        margin = max(abs(self.mean_diff) * 0.05, self.std_diff * margin_stds, 0.5)
        tol_min = self.min_diff - margin
        tol_max = self.max_diff + margin
        if residual < tol_min:
            if self.alpha == 1.0 and self.beta == 0.0:
                return f"diff_underflow({val_a:.2f} - {val_b:.2f} = {residual:.2f} < min {self.min_diff:.2f})"
            return f"affine_underflow({val_a:.2f} - ({self.alpha:.2f}*{val_b:.2f} + {self.beta:.2f}) = {residual:.2f} < min {self.min_diff:.2f})"
        if residual > tol_max:
            if self.alpha == 1.0 and self.beta == 0.0:
                return f"diff_overflow({val_a:.2f} - {val_b:.2f} = {residual:.2f} > max {self.max_diff:.2f})"
            return f"affine_overflow({val_a:.2f} - ({self.alpha:.2f}*{val_b:.2f} + {self.beta:.2f}) = {residual:.2f} > max {self.max_diff:.2f})"
        return None

    def serialize(self) -> Dict[str, Any]:
        return {
            "reg_a": self.reg_a,
            "reg_b": self.reg_b,
            "min_diff": self.min_diff,
            "max_diff": self.max_diff,
            "mean_diff": round(self.mean_diff, 4),
            "std_diff": round(self.std_diff, 4),
            "sample_count": self.sample_count,
            "dev_a": self.dev_a,
            "dev_b": self.dev_b,
            "fc_a": self.fc_a,
            "fc_b": self.fc_b,
            "alpha": round(self.alpha, 6),
            "beta": round(self.beta, 4),
            "r_squared": round(self.r_squared, 4),
        }

    @classmethod
    def deserialize(cls, d: Dict[str, Any]) -> PairwiseRelationInvariant:
        return cls(
            reg_a=int(d["reg_a"]),
            reg_b=int(d["reg_b"]),
            min_diff=float(d["min_diff"]),
            max_diff=float(d["max_diff"]),
            mean_diff=float(d.get("mean_diff", 0.0)),
            std_diff=float(d.get("std_diff", 0.0)),
            sample_count=int(d.get("sample_count", 0)),
            dev_a=str(d.get("dev_a", "")),
            dev_b=str(d.get("dev_b", "")),
            fc_a=int(d.get("fc_a", 3)),
            fc_b=int(d.get("fc_b", 3)),
            alpha=float(d.get("alpha", 1.0)),
            beta=float(d.get("beta", 0.0)),
            r_squared=float(d.get("r_squared", 1.0)),
        )


@dataclass
class ActuatorSensorInvariant:
    """
    Learned causal relation between a discrete actuator (coil or actuator register) and continuous sensor (register).
    Condition: when actuator == state, register value must stay within [min_val, max_val].
    """
    actuator_addr: int = 0
    actuator_state: float = 0.0
    sensor_reg: int = 0
    min_val: float = 0.0
    max_val: float = 0.0
    sample_count: int = 0
    is_coil: bool = False
    actuator_fc: int = 1
    sensor_fc: int = 3

    def __init__(
        self,
        actuator_addr: Optional[int] = None,
        actuator_state: Optional[Any] = None,
        sensor_reg: int = 0,
        min_val: float = 0.0,
        max_val: float = 0.0,
        sample_count: int = 0,
        is_coil: Optional[bool] = None,
        coil_addr: Optional[int] = None,
        coil_state: Optional[Any] = None,
        actuator_fc: Optional[int] = None,
        sensor_fc: Optional[int] = None,
    ):
        if coil_addr is not None and actuator_addr is None:
            self.actuator_addr = int(coil_addr)
            self.is_coil = True if is_coil is None else is_coil
        else:
            self.actuator_addr = int(actuator_addr or 0)
            self.is_coil = False if is_coil is None else is_coil

        if coil_state is not None and actuator_state is None:
            self.actuator_state = 1.0 if coil_state else 0.0
        else:
            self.actuator_state = float(actuator_state or 0.0)

        self.sensor_reg = int(sensor_reg)
        self.min_val = float(min_val)
        self.max_val = float(max_val)
        self.sample_count = int(sample_count)
        self.actuator_fc = int(actuator_fc) if actuator_fc is not None else (1 if self.is_coil else 3)
        self.sensor_fc = int(sensor_fc) if sensor_fc is not None else 3

    @property
    def coil_addr(self) -> int:
        return self.actuator_addr

    @property
    def coil_state(self) -> Any:
        return bool(self.actuator_state) if self.is_coil else self.actuator_state

    def check_violation(self, val: float, margin_ratio: float = 0.05) -> Optional[str]:
        margin = max(abs(self.max_val - self.min_val) * margin_ratio, 1.0)
        prefix = f"coil_{self.actuator_addr}" if self.is_coil else f"actuator_reg_{self.actuator_addr}"
        if val < self.min_val - margin:
            return f"sensor_underflow_when_{prefix}_{self.actuator_state}(val={val:.2f} < {self.min_val:.2f})"
        if val > self.max_val + margin:
            return f"sensor_overflow_when_{prefix}_{self.actuator_state}(val={val:.2f} > {self.max_val:.2f})"
        return None

    def serialize(self) -> Dict[str, Any]:
        return {
            "actuator_addr": self.actuator_addr,
            "actuator_state": self.actuator_state,
            "sensor_reg": self.sensor_reg,
            "min_val": self.min_val,
            "max_val": self.max_val,
            "sample_count": self.sample_count,
            "is_coil": self.is_coil,
            "actuator_fc": self.actuator_fc,
            "sensor_fc": self.sensor_fc,
            "coil_addr": self.actuator_addr,
            "coil_state": bool(self.actuator_state) if self.is_coil else self.actuator_state,
        }

    @classmethod
    def deserialize(cls, d: Dict[str, Any]) -> ActuatorSensorInvariant:
        addr = d.get("actuator_addr", d.get("coil_addr", 0))
        state = d.get("actuator_state", d.get("coil_state", 0))
        is_coil = d.get("is_coil", "coil_addr" in d and "actuator_addr" not in d)
        return cls(
            actuator_addr=int(addr),
            actuator_state=float(state) if not is_coil else bool(state),
            sensor_reg=int(d["sensor_reg"]),
            min_val=float(d["min_val"]),
            max_val=float(d["max_val"]),
            sample_count=int(d.get("sample_count", 0)),
            is_coil=bool(is_coil),
            actuator_fc=d.get("actuator_fc"),
            sensor_fc=d.get("sensor_fc"),
        )


@dataclass
class InvariantProfile:
    """Container of all physical invariants for a single device (unit_id)."""
    unit_id: int
    univariate: Dict[int, UnivariateInvariant] = field(default_factory=dict)
    pairwise: List[PairwiseRelationInvariant] = field(default_factory=list)
    actuator_sensor: List[ActuatorSensorInvariant] = field(default_factory=list)

    def serialize(self) -> Dict[str, Any]:
        return {
            "unit_id": self.unit_id,
            "univariate": {str(k): v.serialize() for k, v in self.univariate.items()},
            "pairwise": [p.serialize() for p in self.pairwise],
            "actuator_sensor": [a.serialize() for a in self.actuator_sensor],
        }

    @classmethod
    def deserialize(cls, d: Dict[str, Any]) -> InvariantProfile:
        return cls(
            unit_id=int(d["unit_id"]),
            univariate={int(k): UnivariateInvariant.deserialize(v) for k, v in d.get("univariate", {}).items()},
            pairwise=[PairwiseRelationInvariant.deserialize(p) for p in d.get("pairwise", [])],
            actuator_sensor=[ActuatorSensorInvariant.deserialize(a) for a in d.get("actuator_sensor", [])],
        )


class AutomatedInvariantMiner:
    """
    Unsupervised statistical and causal invariant discovery engine.
    Ingests clean Modbus packets, constructs synchronized process state snapshots,
    and mines high-confidence invariants with zero manual engineering tags.
    """

    def __init__(self, min_samples: int = 50):
        self.min_samples = min_samples

    def mine_from_packets(self, packets: Iterable[ModbusPacket]) -> Dict[int, InvariantProfile]:
        """
        Mines physical invariants grouped by unit_id, resolving FC 01-04 read response
        register addresses via pending-request transaction_id pairing.
        """
        import scipy.stats as stats

        pending_requests: Dict[Tuple[str, str, int, int], Tuple[int, int, int]] = {}
        reg_series: Dict[int, Dict[int, List[Tuple[float, float]]]] = defaultdict(lambda: defaultdict(list))
        reg_fc: Dict[int, Dict[int, int]] = defaultdict(dict)
        coil_series: Dict[int, Dict[int, List[Tuple[float, bool]]]] = defaultdict(lambda: defaultdict(list))
        active_coils: Dict[int, Dict[int, bool]] = defaultdict(dict)
        active_regs: Dict[int, Dict[int, float]] = defaultdict(dict)
        active_coils_ts: Dict[int, Dict[int, float]] = defaultdict(dict)
        active_regs_ts: Dict[int, Dict[int, float]] = defaultdict(dict)
        last_coil_write_ts: Dict[int, float] = {}
        # Snapshot: (ts, regs_map, coils_map, regs_ts_map, coils_ts_map, dt_since_coil_write)
        sync_snapshots: Dict[int, List[Tuple[float, Dict[int, float], Dict[int, bool], Dict[int, float], Dict[int, float], float]]] = defaultdict(list)

        for p in packets:
            uid = p.unit_id
            ts = p.timestamp
            if p.is_request and p.function_code in (5, 15):
                last_coil_write_ts[uid] = ts

            resolved = resolve_packet_values_with_pairing(p, pending_requests)
            if resolved is None:
                continue

            fc, start, vals = resolved
            if fc in (1, 2, 5, 15):
                for idx, v in enumerate(vals):
                    canon = canonical_register_key(fc, start + idx)
                    bval = bool(v)
                    coil_series[uid][canon].append((ts, bval))
                    active_coils[uid][canon] = bval
                    active_coils_ts[uid][canon] = ts
                if active_regs[uid]:
                    dt_write = ts - last_coil_write_ts.get(uid, -1e9)
                    sync_snapshots[uid].append(
                        (ts, dict(active_regs[uid]), dict(active_coils[uid]), dict(active_regs_ts[uid]), dict(active_coils_ts[uid]), dt_write)
                    )
            elif fc in (3, 4, 6, 16):
                for idx, v in enumerate(vals):
                    canon = canonical_register_key(fc, start + idx)
                    fval = float(v)
                    reg_series[uid][canon].append((ts, fval))
                    reg_fc[uid][canon] = 3 if fc in (3, 6, 16) else fc
                    active_regs[uid][canon] = fval
                    active_regs_ts[uid][canon] = ts
                if active_regs[uid]:
                    dt_write = ts - last_coil_write_ts.get(uid, -1e9)
                    sync_snapshots[uid].append(
                        (ts, dict(active_regs[uid]), dict(active_coils[uid]), dict(active_regs_ts[uid]), dict(active_coils_ts[uid]), dt_write)
                    )

        profiles: Dict[int, InvariantProfile] = {}
        for uid in set(reg_series.keys()) | set(coil_series.keys()):
            prof = InvariantProfile(unit_id=uid)

            # 1. Mine Univariate Invariants (Range & Slew Rate)
            for addr, series in reg_series[uid].items():
                if len(series) < self.min_samples:
                    continue
                vals = [v for _, v in series]
                min_v = min(vals)
                max_v = max(vals)
                mean_v = statistics.mean(vals)
                std_v = statistics.stdev(vals) if len(vals) > 1 else 0.0

                max_slew = 0.0
                for i in range(1, len(series)):
                    t0, v0 = series[i - 1]
                    t1, v1 = series[i]
                    dt = t1 - t0
                    if 0.05 <= dt <= 10.0:
                        slew = abs(v1 - v0) / dt
                        if slew > max_slew:
                            max_slew = slew
                max_slew_margin = max(max_slew * 1.25, 2.0)
                prof.univariate[addr] = UnivariateInvariant(
                    min_value=min_v,
                    max_value=max_v,
                    max_slew_rate=max_slew_margin,
                    mean=mean_v,
                    std=std_v,
                    sample_count=len(vals),
                    fc=reg_fc[uid].get(addr, 3),
                )

            # 2. Mine Pairwise Cross-Register Algebraic / Affine Invariants (R^2 >= 0.85, non-constant)
            snapshots = sync_snapshots.get(uid, [])
            if len(snapshots) >= self.min_samples and len(prof.univariate) >= 2:
                common_regs = sorted(prof.univariate.keys())
                for i in range(len(common_regs)):
                    for j in range(i + 1, len(common_regs)):
                        ra = common_regs[i]
                        rb = common_regs[j]
                        va_vals: List[float] = []
                        vb_vals: List[float] = []
                        for _, r_map, _, r_ts_map, _, _ in snapshots:
                            if ra in r_map and rb in r_map:
                                if abs(r_ts_map[ra] - r_ts_map[rb]) <= 5.0:
                                    va_vals.append(r_map[ra])
                                    vb_vals.append(r_map[rb])
                        if len(va_vals) < self.min_samples:
                            continue
                        var_a = statistics.variance(va_vals) if len(va_vals) > 1 else 0.0
                        var_b = statistics.variance(vb_vals) if len(vb_vals) > 1 else 0.0
                        # Prune pure constant/zero pairs where neither channel varies
                        if var_a < 1e-6 and var_b < 1e-6:
                            continue

                        if var_a >= 1e-6 and var_b >= 1e-6 and len(set(va_vals)) >= 2 and len(set(vb_vals)) >= 2:
                            res = stats.linregress(vb_vals, va_vals)
                            r2 = float(res.rvalue ** 2) if not math.isnan(res.rvalue) else 0.0
                            if r2 < 0.85:
                                continue
                            slope = float(res.slope)
                            intercept = float(res.intercept)
                            if abs(slope - 1.0) < 0.02:
                                alpha, beta = 1.0, 0.0
                                residuals = [va_vals[k] - vb_vals[k] for k in range(len(va_vals))]
                            else:
                                alpha, beta = slope, intercept
                                residuals = [va_vals[k] - (alpha * vb_vals[k] + beta) for k in range(len(va_vals))]
                        else:
                            # One channel is constant and the other varies: retain only if tight bounded offset (spread <= 2.0)
                            residuals = [va_vals[k] - vb_vals[k] for k in range(len(va_vals))]
                            if (max(residuals) - min(residuals)) > 2.0:
                                continue
                            alpha, beta, r2 = 1.0, 0.0, 1.0

                        prof.pairwise.append(
                            PairwiseRelationInvariant(
                                reg_a=ra,
                                reg_b=rb,
                                min_diff=min(residuals),
                                max_diff=max(residuals),
                                mean_diff=statistics.mean(residuals),
                                std_diff=statistics.stdev(residuals) if len(residuals) > 1 else 0.0,
                                sample_count=len(va_vals),
                                fc_a=reg_fc[uid].get(ra, 3),
                                fc_b=reg_fc[uid].get(rb, 3),
                                alpha=alpha,
                                beta=beta,
                                r_squared=r2,
                            )
                        )

            # 3. Mine Actuator-Sensor Causal Invariants (require genuine conditional tightening)
            if snapshots:
                min_cond_samples = max(10, self.min_samples // 4)
                # 3a. Coils & Discrete Inputs
                if coil_series.get(uid):
                    for coil_addr in coil_series[uid]:
                        is_di = 100000 <= coil_addr < 200000
                        act_fc = 2 if is_di else 1
                        for reg_addr, uni in prof.univariate.items():
                            is_ir = 300000 <= reg_addr < 400000
                            sens_fc = 4 if is_ir else 3
                            global_span = uni.max_value - uni.min_value
                            for c_state in (False, True):
                                cond_vals: List[float] = []
                                for _, r_map, c_map, r_ts_map, c_ts_map, dt_write in snapshots:
                                    if reg_addr in r_map and coil_addr in c_map and c_map[coil_addr] == c_state:
                                        if is_di or is_ir:
                                            if abs(r_ts_map[reg_addr] - c_ts_map[coil_addr]) > 1.0 or dt_write <= 6.0:
                                                continue
                                        cond_vals.append(r_map[reg_addr])
                                if len(cond_vals) >= min_cond_samples:
                                    c_min = min(cond_vals)
                                    c_max = max(cond_vals)
                                    if global_span > 0:
                                        ratio = (c_max - c_min) / global_span
                                        max_allowed_ratio = 0.25 if (uni.sample_count >= 500 and len(cond_vals) < 0.10 * uni.sample_count) else 0.85
                                        if ratio > max_allowed_ratio:
                                            continue
                                    prof.actuator_sensor.append(
                                        ActuatorSensorInvariant(
                                            actuator_addr=coil_addr,
                                            actuator_state=1.0 if c_state else 0.0,
                                            sensor_reg=reg_addr,
                                            min_val=c_min,
                                            max_val=c_max,
                                            sample_count=len(cond_vals),
                                            is_coil=True,
                                            actuator_fc=act_fc,
                                            sensor_fc=sens_fc,
                                        )
                                    )
                # 3b. Discrete actuator registers (unique values in 2..4)
                for act_addr, series in reg_series[uid].items():
                    if 300000 <= act_addr < 400000:
                        continue  # Skip read-only Input Registers (FC 04)
                    u_vals = {v for _, v in series}
                    if 1 < len(u_vals) <= 4:
                        for act_val in sorted(u_vals):
                            for reg_addr, uni in prof.univariate.items():
                                if reg_addr == act_addr:
                                    continue
                                global_span = uni.max_value - uni.min_value
                                cond_vals = [
                                    r_map[reg_addr]
                                    for _, r_map, _, r_ts_map, _, _ in snapshots
                                    if reg_addr in r_map and r_map.get(act_addr) == act_val and abs(r_ts_map[reg_addr] - r_ts_map[act_addr]) <= 15.0
                                ]
                                if len(cond_vals) >= min_cond_samples:
                                    c_min = min(cond_vals)
                                    c_max = max(cond_vals)
                                    if global_span > 0:
                                        ratio = (c_max - c_min) / global_span
                                        max_allowed_ratio = 0.25 if (uni.sample_count >= 500 and len(cond_vals) < 0.10 * uni.sample_count) else 0.85
                                        if ratio > max_allowed_ratio:
                                            continue
                                    prof.actuator_sensor.append(
                                        ActuatorSensorInvariant(
                                            actuator_addr=act_addr,
                                            actuator_state=act_val,
                                            sensor_reg=reg_addr,
                                            min_val=c_min,
                                            max_val=c_max,
                                            sample_count=len(cond_vals),
                                            is_coil=False,
                                            actuator_fc=reg_fc[uid].get(act_addr, 3),
                                            sensor_fc=reg_fc[uid].get(reg_addr, 3),
                                        )
                                    )

            profiles[uid] = prof

        return profiles

    def mine_by_device_from_packets(
        self, packets: Iterable[ModbusPacket]
    ) -> Dict[Tuple[str, int], InvariantProfile]:
        """
        Mines per-IED InvariantProfiles keyed by (device_ip, unit_id) so multiple
        PLCs/IEDs sharing unit_id=1 never collide.
        """
        by_dev: Dict[Tuple[str, int], List[ModbusPacket]] = defaultdict(list)
        for p in packets:
            dev_ip = p.src_ip if (not p.is_request and p.src_ip) else (p.dst_ip or "")
            by_dev[(dev_ip, p.unit_id)].append(p)

        out: Dict[Tuple[str, int], InvariantProfile] = {}
        for (dev_ip, uid), dev_pkts in by_dev.items():
            uid_profs = self.mine_from_packets(dev_pkts)
            if uid in uid_profs:
                out[(dev_ip, uid)] = uid_profs[uid]
        return out

    def mine_cross_ied_invariants(
        self,
        packets: Iterable[ModbusPacket],
        sync_window_s: float = 5.5,
        min_r2: float = 0.85,
    ) -> List[PairwiseRelationInvariant]:
        """
        Mines multi-IED cross-controller physical and affine invariants.
        Pairs FC 01-04 read responses with their pending requests so start_address
        is always exact, and prunes zero-variance / uncorrelated pairs.
        """
        import scipy.stats as stats

        pending_requests: Dict[Tuple[str, str, int, int], Tuple[int, int, int]] = {}
        snapshots: List[Dict[Tuple[str, int, int], float]] = []
        curr_window: Dict[Tuple[str, int, int], float] = {}
        window_start: Optional[float] = None

        for p in packets:
            resolved = resolve_packet_values_with_pairing(p, pending_requests)
            if p.is_request or resolved is None:
                continue
            dev_ip = p.src_ip or ""
            if not dev_ip:
                continue
            fc, st, vals = resolved
            if fc not in (1, 2, 3, 4):
                continue
            ts = p.timestamp

            if window_start is None:
                window_start = ts

            if (ts - window_start) > sync_window_s:
                dev_ips = {ch[0] for ch in curr_window}
                if len(dev_ips) >= 2:
                    snapshots.append(dict(curr_window))
                curr_window.clear()
                window_start = ts

            for idx, val in enumerate(vals):
                channel = (dev_ip, fc, st + idx)
                curr_window[channel] = float(val)

        if curr_window:
            dev_ips = {ch[0] for ch in curr_window}
            if len(dev_ips) >= 2:
                snapshots.append(dict(curr_window))

        if len(snapshots) < self.min_samples:
            return []

        ch_presence: Dict[Tuple[str, int, int], Dict[int, float]] = defaultdict(dict)
        for s_idx, snap in enumerate(snapshots):
            for ch, val in snap.items():
                ch_presence[ch][s_idx] = val

        valid_channels = sorted([ch for ch, sdict in ch_presence.items() if len(sdict) >= self.min_samples])
        cross_invariants: List[PairwiseRelationInvariant] = []

        for i in range(len(valid_channels)):
            ch_a = valid_channels[i]
            dev_a, fc_a, reg_a = ch_a
            sdict_a = ch_presence[ch_a]

            for j in range(i + 1, len(valid_channels)):
                ch_b = valid_channels[j]
                dev_b, fc_b, reg_b = ch_b

                if dev_a == dev_b:
                    continue

                sdict_b = ch_presence[ch_b]
                common_idxs = sorted(sdict_a.keys() & sdict_b.keys())
                if len(common_idxs) < self.min_samples:
                    continue

                va_all = [sdict_a[k] for k in common_idxs]
                vb_all = [sdict_b[k] for k in common_idxs]

                var_a = statistics.variance(va_all) if len(va_all) > 1 else 0.0
                var_b = statistics.variance(vb_all) if len(vb_all) > 1 else 0.0
                # Reject constant / zero-variance channels (prevents trivial 0 == 0 coil invariants)
                if var_a < 1e-4 or var_b < 1e-4 or len(set(va_all)) < 2 or len(set(vb_all)) < 2:
                    continue

                res = stats.linregress(vb_all, va_all)
                r2 = float(res.rvalue ** 2) if not math.isnan(res.rvalue) else 0.0

                if r2 >= min_r2:
                    alpha = float(res.slope)
                    beta = float(res.intercept)
                    residuals = [va_all[k] - (alpha * vb_all[k] + beta) for k in range(len(va_all))]
                    cross_invariants.append(
                        PairwiseRelationInvariant(
                            reg_a=reg_a,
                            reg_b=reg_b,
                            min_diff=min(residuals),
                            max_diff=max(residuals),
                            mean_diff=statistics.mean(residuals),
                            std_diff=statistics.stdev(residuals) if len(residuals) > 1 else 0.0,
                            sample_count=len(common_idxs),
                            dev_a=dev_a,
                            dev_b=dev_b,
                            fc_a=fc_a,
                            fc_b=fc_b,
                            alpha=alpha,
                            beta=beta,
                            r_squared=r2,
                        )
                    )

        return cross_invariants
