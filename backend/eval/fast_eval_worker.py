"""
Single-pass mmap dual-parser detection evaluator for benchmark scoring.

Evaluates each PCAP simultaneously across:
  1) rule_bare      : ModbusRuleEngine (assembler ADUs, bare RuleEngineConfig)
  2) rule_v1        : ModbusRuleEngine (assembler ADUs, frozen v1 RuleEngineConfig)
  3) fsm_prod       : ModbusFSMEngine (assembler ADUs + wire clock + TID-mode replay + Rule i/ii)
  4) rule_v1_fastv1 : ModbusRuleEngine (fast_v1 segment ADUs, frozen v1 config)
  5) fsm_naive_v1   : ModbusFSMEngine (fast_v1 ADUs, wall-clock + legacy replay, Pitfall 3 baseline)

Enforces a hard read-only guard refusing held-out captures2/ and captures3/ packs.
"""

from __future__ import annotations

import mmap
import os
import socket
import struct
from collections import OrderedDict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine
from backend.detectors.rule_config import RuleEngineConfig
from backend.detectors.rule_engine import ModbusRuleEngine
from backend.detectors.transport_telemetry import TransportTelemetryDetector
from backend.detectors.process_monitor import ProcessMonitor
from backend.detectors.rtt_drift_detector import RTTDriftDetector
from backend.ml.anomaly_detector import (
    MarkovSequenceModel,
    UnsupervisedMLEngine,
    MLEngineConfig,
)
from backend.parser.assembler import (
    MAX_ADU_BUF,
    STALE_TIMEOUT_S,
    FlowAssemblerState,
    _check_early_pdu_length,
    _parse_global_header,
    _signed_seq_diff,
)
from backend.parser.fast_reader import _track_flow_retransmission, stream_pcap as stream_fast_v1
from backend.parser.modbus_parser import (
    extract_pdu_address_and_quantity,
    extract_pdu_values_and_byte_count,
)
from backend.schemas.contracts import DeviceProfile


class FastPkt:
    """Lightweight __slots__ mirror of ModbusPacket for fast high-volume evaluation."""

    __slots__ = (
        "timestamp",
        "src_ip",
        "dst_ip",
        "src_port",
        "dst_port",
        "transaction_id",
        "unit_id",
        "function_code",
        "is_request",
        "is_exception",
        "payload_len",
        "start_address",
        "quantity",
        "is_mock",
        "is_retransmission",
        "mbap_length",
        "length_inconsistent",
        "decoded_values",
        "adus_per_segment",
        "byte_count_inconsistent",
    )

    def __init__(
        self,
        timestamp: float,
        src_ip: str,
        dst_ip: str,
        src_port: int,
        dst_port: int,
        transaction_id: int,
        unit_id: int,
        function_code: int,
        is_request: bool,
        is_exception: bool,
        payload_len: int,
        start_address: Optional[int],
        quantity: Optional[int],
        is_mock: bool = False,
        is_retransmission: bool = False,
        mbap_length: Optional[int] = None,
        length_inconsistent: bool = False,
        decoded_values: Optional[List[Any]] = None,
        adus_per_segment: int = 1,
        byte_count_inconsistent: bool = False,
    ):
        self.timestamp = timestamp
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.transaction_id = transaction_id
        self.unit_id = unit_id
        self.function_code = function_code
        self.is_request = is_request
        self.is_exception = is_exception
        self.payload_len = payload_len
        self.start_address = start_address
        self.quantity = quantity
        self.is_mock = is_mock
        self.is_retransmission = is_retransmission
        self.mbap_length = mbap_length
        self.length_inconsistent = length_inconsistent
        self.decoded_values = decoded_values
        self.adus_per_segment = adus_per_segment
        self.byte_count_inconsistent = byte_count_inconsistent


def assert_not_held_out(rel_path: str) -> None:
    """Hard safety guard: held-out Frazao packs must never enter detector evaluation."""
    norm = rel_path.replace("\\", "/").lstrip("/")
    if norm.startswith("captures2/") or norm.startswith("captures3/"):
        raise ValueError(f"REFUSED: Held-out pack cannot be evaluated during dev/Step 1: {rel_path}")


def _extract_self_contained_pkts(
    payload: bytes,
    timestamp: float,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    is_request: bool,
    u_mbap,
) -> List[FastPkt]:
    """Exact mirror of assembler._parse_self_contained_adus_with_bytes_and_offset."""
    results: List[FastPkt] = []
    offset = 0
    payload_len = len(payload)
    while offset < payload_len:
        if payload_len - offset < 7:
            return []
        tx_id, proto_id, mbap_len, unit_id = u_mbap(payload, offset)
        if proto_id != 0:
            return []
        total_adu_len = 6 + mbap_len
        if payload_len - offset < total_adu_len or mbap_len < 2 or mbap_len > 254:
            return []
        pdu = payload[offset + 7 : offset + total_adu_len]
        fc = pdu[0]
        is_exc = fc >= 128
        start_addr, qty = (
            extract_pdu_address_and_quantity(fc, is_request, pdu)
            if (is_request and not is_exc)
            else (None, None)
        )
        values, bc_inc = extract_pdu_values_and_byte_count(fc, is_request, pdu)
        results.append(
            FastPkt(
                timestamp=timestamp,
                src_ip=src_ip,
                dst_ip=dst_ip,
                src_port=src_port,
                dst_port=dst_port,
                transaction_id=tx_id,
                unit_id=unit_id,
                function_code=fc,
                is_request=is_request,
                is_exception=is_exc,
                payload_len=len(pdu),
                start_address=start_addr,
                quantity=qty,
                is_mock=False,
                is_retransmission=True,
                mbap_length=mbap_len,
                length_inconsistent=False,
                decoded_values=values,
                adus_per_segment=1,
                byte_count_inconsistent=bc_inc,
            )
        )
        offset += total_adu_len
    seg_adus = len(results)
    for r in results:
        r.adus_per_segment = max(1, seg_adus)
    return results


def _compact_rule_alert(al, pkt: FastPkt, scenario: str, rel_path: str) -> Dict[str, Any]:
    rule_id = "R?"
    if al.attack_type == "length_manipulation":
        rule_id = "R9"
    elif al.evidence:
        ev0 = al.evidence[0]
        if "not in calibrated known_masters" in ev0:
            rule_id = "R1"
        elif "by unauthorized source" in ev0:
            rule_id = "R2"
        elif "not in calibrated allowed list" in ev0:
            rule_id = "R3"
        elif "outside profile baseline" in ev0:
            rule_id = "R4"
        elif "write requests" in ev0:
            rule_id = "R5"
        elif "distinct address/unit" in ev0:
            rule_id = "R6"
        elif "request rate" in ev0:
            rule_id = "R7"
        elif "protected" in ev0:
            rule_id = "R8"
    if rule_id == "R?":
        rule_id = al.attack_type or "unknown"
    return {
        "ts": float(al.timestamp),
        "src_ip": al.src_ip,
        "src_port": int(pkt.src_port),
        "dst_ip": al.dst_ip,
        "dst_port": int(pkt.dst_port),
        "client_flow": [pkt.src_ip, int(pkt.src_port), pkt.dst_ip, int(pkt.dst_port)],
        "unit_id": int(al.unit_id),
        "fc": int(al.function_code),
        "rule_or_type": rule_id,
        "type": rule_id,
        "attack_type": al.attack_type,
        "engine": al.engines_triggered[0] if al.engines_triggered else "rule",
        "scenario": scenario,
        "rel_path": rel_path,
        "evidence": list(al.evidence),
    }


def _compact_fsm_alert(
    al,
    pkt: FastPkt,
    scenario: str,
    rel_path: str,
    req_port_map: Dict[Tuple[str, str, int, int], int],
) -> Dict[str, Any]:
    atype = al.evidence[0].split("=", 1)[1] if al.evidence and "=" in al.evidence[0] else "unknown"
    if atype == "orphan_response":
        cflow = [pkt.dst_ip, int(pkt.dst_port), pkt.src_ip, int(pkt.src_port)]
        sp = int(pkt.src_port)
        dp = int(pkt.dst_port)
    elif atype == "response_timeout":
        tid_val = 0
        for item in al.evidence:
            if item.startswith("transaction_id="):
                tid_val = int(item.split("=", 1)[1])
                break
        cport = req_port_map.get((al.src_ip, al.dst_ip, int(al.unit_id), tid_val), 0)
        cflow = [al.src_ip, cport, al.dst_ip, 502]
        sp = cport
        dp = 502
    else:
        cflow = [pkt.src_ip, int(pkt.src_port), pkt.dst_ip, int(pkt.dst_port)]
        sp = int(pkt.src_port)
        dp = int(pkt.dst_port)
    return {
        "ts": float(al.timestamp),
        "src_ip": al.src_ip,
        "src_port": sp,
        "dst_ip": al.dst_ip,
        "dst_port": dp,
        "client_flow": cflow,
        "unit_id": int(al.unit_id),
        "fc": int(al.function_code),
        "rule_or_type": atype,
        "type": atype,
        "attack_type": al.attack_type,
        "engine": "fsm",
        "scenario": scenario,
        "rel_path": rel_path,
        "evidence": list(al.evidence),
    }


def _deserialize_profiles(profiles_json: Dict[str, Any]) -> Dict[Tuple[str, int], DeviceProfile]:
    out: Dict[Tuple[str, int], DeviceProfile] = {}
    for k, d in profiles_json.items():
        prof = DeviceProfile.model_validate(d)
        out[(prof.device_ip, prof.unit_id)] = prof
    return out


def _deserialize_fsm_state(fsm_json: Dict[str, Any]):
    allowed = {
        tuple(k.split("->")): {tuple(bg) for bg in v}
        for k, v in fsm_json["allowed_transitions"].items()
    }
    timeouts = {tuple(k.split("->")): float(v) for k, v in fsm_json["calibrated_timeouts"].items()}
    tid_modes = {tuple(k.split("->")): str(v) for k, v in fsm_json["tid_modes"].items()}
    tid_bwin = {tuple(k.split("->")): int(v) for k, v in fsm_json["tid_backward_windows"].items()}
    return allowed, timeouts, tid_modes, tid_bwin


def evaluate_pcap_worker(task: Tuple[str, str, str, str, Dict[str, Any]]) -> Dict[str, Any]:
    """
    Worker entrypoint evaluating a single PCAP with all 5 benchmark configurations.
    `task` = (dataset, scenario, rel_path, abs_path, bundle_dict)
    """
    dataset, scenario, rel_path, abs_path, bundle = task
    if not bundle.get("allow_held_out", False):
        assert_not_held_out(rel_path)
    pm_only = bool(bundle.get("_pm_only", False))
    skip_legacy = bool(bundle.get("_skip_legacy", False)) or pm_only

    rule_bare = None
    rule_v1 = None
    rule_v1_fastv1 = None
    fsm_prod = None
    fsm_naive_v1 = None
    transport_det = None
    rtt_drift_det = None

    if not pm_only:
        profiles = _deserialize_profiles(bundle["profiles"])
        v1_cfg_dict = bundle["v1_rule_config"]
        v1_cfg = RuleEngineConfig(
            write_function_codes=set(v1_cfg_dict["write_function_codes"]),
            write_burst_window_s=float(v1_cfg_dict["write_burst_window_s"]),
            write_burst_max_count=int(v1_cfg_dict["write_burst_max_count"]),
            scan_window_s=float(v1_cfg_dict["scan_window_s"]),
            scan_max_distinct=int(v1_cfg_dict["scan_max_distinct"]),
            rate_window_s=float(v1_cfg_dict["rate_window_s"]),
            rate_multiplier=float(v1_cfg_dict["rate_multiplier"]),
            rate_floor_rps=float(v1_cfg_dict["rate_floor_rps"]),
            count_retransmissions=bool(v1_cfg_dict["count_retransmissions"]),
            alert_cooldown_s=float(v1_cfg_dict["alert_cooldown_s"]),
        )

        allowed, timeouts_prod, tid_modes, tid_bwin = _deserialize_fsm_state(bundle["fsm_prod"])

        rule_bare = None if skip_legacy else ModbusRuleEngine(profiles=profiles, config=RuleEngineConfig())
        rule_v1 = ModbusRuleEngine(profiles=profiles, config=v1_cfg)
        rule_v1_fastv1 = None if skip_legacy else ModbusRuleEngine(profiles=profiles, config=v1_cfg)

        fsm_prod = ModbusFSMEngine(
            config=FSMConfig(
                alert_cooldown_s=5.0,
                enable_stall_aware_timeout=True,
                enable_tid_mode_replay=True,
            ),
            allowed_transitions=allowed,
            calibrated_timeouts=timeouts_prod,
            tid_modes=tid_modes,
            tid_backward_windows=tid_bwin,
        )
        if not skip_legacy:
            allowed_naive, timeouts_naive, _, _ = _deserialize_fsm_state(bundle["fsm_naive"])
            fsm_naive_v1 = ModbusFSMEngine(
                config=FSMConfig(
                    alert_cooldown_s=5.0,
                    enable_stall_aware_timeout=False,
                    enable_tid_mode_replay=False,
                ),
                allowed_transitions=allowed_naive,
                calibrated_timeouts=timeouts_naive,
            )

        transport_det = TransportTelemetryDetector(arp_profile=bundle.get("arp_profile"))
        rtt_drift_det = RTTDriftDetector()
        if "markov_model" in bundle:
            markov_model = MarkovSequenceModel.deserialize(bundle["markov_model"])
            ml_cfg_dict = bundle.get("ml_config", {})
            ml_engine = UnsupervisedMLEngine(
                config=MLEngineConfig(
                    anomaly_threshold=float(ml_cfg_dict.get("anomaly_threshold", 0.85)),
                    alert_cooldown_s=float(ml_cfg_dict.get("alert_cooldown_s", 5.0)),
                ),
                markov_model=markov_model,
            )
        else:
            ml_engine = None
    else:
        ml_engine = None

    process_mon = ProcessMonitor()
    if "process_profiles" in bundle:
        for pk_str, pdata in bundle["process_profiles"].items():
            parts = pk_str.split(":")
            if len(parts) == 4:
                dip, uid_s, rtype, addr_s = parts
                process_mon.add_register_profile(
                    device_ip=dip,
                    unit_id=int(uid_s),
                    address=int(addr_s),
                    min_value=float(pdata["min_value"]),
                    max_value=float(pdata["max_value"]),
                    max_slew_rate=float(pdata["max_slew_rate"]),
                    reg_type=rtype,
                )
            elif len(parts) == 3:
                dip, uid_s, addr_s = parts
                process_mon.add_register_profile(
                    device_ip=dip,
                    unit_id=int(uid_s),
                    address=int(addr_s),
                    min_value=float(pdata["min_value"]),
                    max_value=float(pdata["max_value"]),
                    max_slew_rate=float(pdata["max_slew_rate"]),
                )

    alerts_out: Dict[str, List[Dict[str, Any]]] = {
        "rule_bare": [],
        "rule_v1": [],
        "fsm_prod": [],
        "rule_v1_fastv1": [],
        "fsm_naive_v1": [],
        "transport_telemetry": [],
        "process_monitor": [],
        "rtt_drift": [],
        "ml": [],
    }
    seen_syn_flows: set[Tuple[str, int, str, int]] = set()
    req_port_map_prod: Dict[Tuple[str, str, int, int], int] = {}
    req_port_map_naive: Dict[Tuple[str, str, int, int], int] = {}

    wire_packets = 0
    port502_packets = 0
    v1_adus = 0
    asm_adus = 0
    asm_li_frames = 0
    first_ts: Optional[float] = None
    last_ts: Optional[float] = None

    v1_flow_table: OrderedDict = OrderedDict()
    asm_flow_table: OrderedDict = OrderedDict()
    ip_cache: Dict[bytes, str] = {}
    inet_ntoa = socket.inet_ntoa

    file_len = os.path.getsize(abs_path)
    if file_len >= 24:
        with open(abs_path, "rb") as f:
            mm = mmap.mmap(f.fileno(), 0, access=mmap.ACCESS_READ)
            mv = memoryview(mm)
            try:
                endian, time_divisor = _parse_global_header(mm[:24])
                u_rec = struct.Struct(f"{endian}IIII").unpack_from
                u_h = struct.Struct("!H").unpack_from
                u_hh = struct.Struct("!HH").unpack_from
                u_i = struct.Struct("!I").unpack_from
                u_mbap = struct.Struct("!HHHB").unpack_from

                pos = 24
                while pos + 16 <= file_len:
                    ts_sec, ts_frac, incl_len, _ = u_rec(mv, pos)
                    pos += 16
                    end = pos + incl_len
                    if end > file_len:
                        break
                    wire_packets += 1
                    timestamp = float(ts_sec) + (float(ts_frac) / time_divisor)
                    if first_ts is None:
                        first_ts = timestamp
                    last_ts = timestamp
                    if fsm_prod is not None:
                        fsm_prod.observe_wire_timestamp(timestamp)

                    if incl_len < 14:
                        pos = end
                        continue
                    eth_type = u_h(mv, pos + 12)[0]
                    io = pos + 14
                    while eth_type in (0x8100, 0x88A8):
                        if io + 4 > end:
                            break
                        eth_type = u_h(mv, io + 2)[0]
                        io += 4
                    if eth_type == 0x0806:
                        if io + 28 <= end and transport_det is not None:
                            op = u_h(mv, io + 6)[0]
                            smac = bytes(mv[io + 8 : io + 14]).hex(":")
                            sip_b = bytes(mv[io + 14 : io + 18])
                            tmac = bytes(mv[io + 18 : io + 24]).hex(":")
                            tip_b = bytes(mv[io + 24 : io + 28])
                            sip = ip_cache.get(sip_b)
                            if sip is None:
                                sip = inet_ntoa(sip_b)
                                ip_cache[sip_b] = sip
                            tip = ip_cache.get(tip_b)
                            if tip is None:
                                tip = inet_ntoa(tip_b)
                                ip_cache[tip_b] = tip
                            for al in transport_det.process_arp_packet(timestamp, op, smac, sip, tmac, tip):
                                alerts_out["transport_telemetry"].append(
                                    _compact_rule_alert(
                                        al,
                                        FastPkt(timestamp, sip, tip, 0, 0, 0, 1, 1, False, False, 0, None, None),
                                        scenario,
                                        rel_path,
                                    )
                                )
                        pos = end
                        continue

                    if eth_type != 0x0800 or io + 20 > end:
                        pos = end
                        continue

                    ver_ihl = mm[io]
                    if (ver_ihl >> 4) != 4:
                        pos = end
                        continue
                    ihl = (ver_ihl & 0x0F) * 4
                    if ihl < 20 or io + ihl > end:
                        pos = end
                        continue

                    ip_proto = mm[io + 9]
                    src_b = bytes(mv[io + 12 : io + 16])
                    dst_b = bytes(mv[io + 16 : io + 20])
                    src_ip = ip_cache.get(src_b)
                    if src_ip is None:
                        src_ip = inet_ntoa(src_b)
                        ip_cache[src_b] = src_ip
                    dst_ip = ip_cache.get(dst_b)
                    if dst_ip is None:
                        dst_ip = inet_ntoa(dst_b)
                        ip_cache[dst_b] = dst_ip

                    # ICMP transport telemetry
                    if ip_proto == 1:
                        if transport_det is not None:
                            for al in transport_det.process_icmp_packet(timestamp, src_ip, dst_ip):
                                alerts_out["transport_telemetry"].append(
                                    _compact_rule_alert(
                                        al,
                                        FastPkt(timestamp, src_ip, dst_ip, 0, 0, 0, 1, 1, False, False, 0, None, None),
                                        scenario,
                                        rel_path,
                                    )
                                )
                        pos = end
                        continue

                    if ip_proto != 6:
                        pos = end
                        continue

                    to = io + ihl
                    if to + 20 > end:
                        pos = end
                        continue
                    src_port, dst_port = u_hh(mv, to)
                    tcp_flags = mm[to + 13]

                    if transport_det is not None and (src_port == 502 or dst_port == 502):
                        for al in transport_det.process_tcp_packet(timestamp, src_ip, dst_ip, src_port, dst_port, tcp_flags):
                            alerts_out["transport_telemetry"].append(
                                _compact_rule_alert(
                                    al,
                                    FastPkt(timestamp, src_ip, dst_ip, src_port, dst_port, 0, 1, 1, False, False, 0, None, None),
                                    scenario,
                                    rel_path,
                                )
                            )

                    if src_port != 502 and dst_port != 502:
                        pos = end
                        continue
                    port502_packets += 1

                    if dst_port == 502 and (tcp_flags & 0x02) and not (tcp_flags & 0x10):
                        seen_syn_flows.add((src_ip, src_port, dst_ip, dst_port))

                    data_ofs = ((mm[to + 12] >> 4) & 0x0F) * 4
                    if data_ofs < 20:
                        pos = end
                        continue

                    payload_offset = to + data_ofs
                    ip_total_len = u_h(mv, io + 2)[0]
                    actual_tcp_len = ip_total_len - (ihl + data_ofs)
                    avail_len = min(actual_tcp_len, end - payload_offset)
                    if actual_tcp_len <= 0 or avail_len <= 0:
                        pos = end
                        continue

                    is_request = dst_port == 502
                    seq_num = u_i(mv, to + 4)[0]
                    flow_key = (src_ip, src_port, dst_ip, dst_port)
                    seg_payload = bytes(mv[payload_offset : payload_offset + avail_len])
                    seg_len = avail_len

                    # --- Stream A: fast_v1 segment parser ---
                    if not skip_legacy:
                        is_retx_v1 = _track_flow_retransmission(
                            v1_flow_table, flow_key, seq_num, actual_tcp_len, 200_000, None
                        )
                        v1_off = 0
                        while v1_off < seg_len:
                            rem = seg_len - v1_off
                            if rem < 7:
                                break
                            v1_tid, v1_pid, v1_mlen, v1_uid = u_mbap(seg_payload, v1_off)
                            if v1_pid != 0:
                                break
                            v1_tot_len = 6 + v1_mlen
                            if rem < v1_tot_len or v1_tot_len <= 7:
                                break
                            v1_pdu = seg_payload[v1_off + 7 : v1_off + v1_tot_len]
                            v1_fc = v1_pdu[0]
                            v1_exc = v1_fc >= 128
                            v1_sa, v1_qty = (
                                extract_pdu_address_and_quantity(v1_fc, is_request, v1_pdu)
                                if (is_request and not v1_exc)
                                else (None, None)
                            )
                            v1_pkt = FastPkt(
                                timestamp=timestamp,
                                src_ip=src_ip,
                                dst_ip=dst_ip,
                                src_port=src_port,
                                dst_port=dst_port,
                                transaction_id=v1_tid,
                                unit_id=v1_uid,
                                function_code=v1_fc,
                                is_request=is_request,
                                is_exception=v1_exc,
                                payload_len=len(v1_pdu),
                                start_address=v1_sa,
                                quantity=v1_qty,
                                is_mock=False,
                                is_retransmission=is_retx_v1,
                                mbap_length=None,
                                length_inconsistent=False,
                            )
                            v1_adus += 1
                            if v1_pkt.is_request and not v1_pkt.is_retransmission:
                                req_port_map_naive[(src_ip, dst_ip, v1_uid, v1_tid)] = src_port
                            for al in rule_v1_fastv1.evaluate_packet(v1_pkt):  # type: ignore[union-attr]
                                alerts_out["rule_v1_fastv1"].append(
                                    _compact_rule_alert(al, v1_pkt, scenario, rel_path)
                                )
                            for al in fsm_naive_v1.evaluate_packet(v1_pkt):  # type: ignore[union-attr]
                                alerts_out["fsm_naive_v1"].append(
                                    _compact_fsm_alert(al, v1_pkt, scenario, rel_path, req_port_map_naive)
                                )
                            v1_off += v1_tot_len

                    # --- Stream B: bounded assembler exact state machine ---
                    if flow_key in asm_flow_table:
                        flow = asm_flow_table[flow_key]
                        asm_flow_table.move_to_end(flow_key)
                    else:
                        if len(asm_flow_table) >= 200_000:
                            asm_flow_table.popitem(last=False)
                        flow = FlowAssemblerState(seq_num)
                        asm_flow_table[flow_key] = flow

                    if flow.last_seen_ts is not None and (timestamp - flow.last_seen_ts) > STALE_TIMEOUT_S:
                        if flow.buf:
                            flow.buf.clear()
                            flow.buf_start_ts = None
                        flow.next_seq = seq_num & 0xFFFFFFFF
                    elif flow.buf and flow.buf_start_ts is not None and (timestamp - flow.buf_start_ts) > STALE_TIMEOUT_S:
                        flow.buf.clear()
                        flow.buf_start_ts = None

                    flow.last_seen_ts = timestamp
                    seq_off = _signed_seq_diff(seq_num, flow.next_seq)

                    def _emit_asm_pkt(apkt: FastPkt) -> None:
                        if apkt.length_inconsistent:
                            nonlocal asm_li_frames
                            asm_li_frames += 1
                        nonlocal asm_adus
                        asm_adus += 1
                        if apkt.is_request and not apkt.is_retransmission and not apkt.length_inconsistent:
                            req_port_map_prod[(apkt.src_ip, apkt.dst_ip, apkt.unit_id, apkt.transaction_id)] = int(apkt.src_port)

                        if not skip_legacy and rule_bare is not None:
                            for al in rule_bare.evaluate_packet(apkt):
                                alerts_out["rule_bare"].append(_compact_rule_alert(al, apkt, scenario, rel_path))
                        if rule_v1 is not None:
                            for al in rule_v1.evaluate_packet(apkt):
                                alerts_out["rule_v1"].append(_compact_rule_alert(al, apkt, scenario, rel_path))
                        if fsm_prod is not None:
                            for al in fsm_prod.evaluate_packet(apkt):
                                comp = _compact_fsm_alert(al, apkt, scenario, rel_path, req_port_map_prod)
                                # Apply production Rule (i): orphan_response requires prior SYN on client flow
                                if comp["rule_or_type"] == "orphan_response":
                                    if tuple(comp["client_flow"]) not in seen_syn_flows:
                                        continue
                                alerts_out["fsm_prod"].append(comp)

                        # Step 2.3: Process Monitor & RTT Drift evaluation
                        for al in process_mon.evaluate_packet(apkt):
                            alerts_out["process_monitor"].append(_compact_rule_alert(al, apkt, scenario, rel_path))
                        if rtt_drift_det is not None:
                            for al in rtt_drift_det.process_packet(apkt):
                                alerts_out["rtt_drift"].append(_compact_rule_alert(al, apkt, scenario, rel_path))
                        if ml_engine is not None:
                            for al in ml_engine.process_packet(apkt):
                                alerts_out["ml"].append(_compact_rule_alert(al, apkt, scenario, rel_path))

                    if seq_off < 0:
                        if seq_off + seg_len <= 0:
                            for rpkt in _extract_self_contained_pkts(
                                seg_payload, timestamp, src_ip, dst_ip, src_port, dst_port, is_request, u_mbap
                            ):
                                _emit_asm_pkt(rpkt)
                            pos = end
                            continue
                        overlap_bytes = -seq_off
                        seg_to_append = seg_payload[overlap_bytes:]
                        flow.next_seq = (flow.next_seq + len(seg_to_append)) & 0xFFFFFFFF
                    elif seq_off > 0:
                        if flow.buf:
                            flow.buf.clear()
                            flow.buf_start_ts = None
                        flow.next_seq = (seq_num + seg_len) & 0xFFFFFFFF
                        seg_to_append = seg_payload
                    else:
                        flow.next_seq = (flow.next_seq + seg_len) & 0xFFFFFFFF
                        seg_to_append = seg_payload

                    if not flow.buf:
                        flow.buf_start_ts = timestamp
                    if seg_to_append:
                        flow.buf.extend(seg_to_append)

                    while True:
                        buf_len = len(flow.buf)
                        if buf_len < 7:
                            break
                        tx_id, proto_id, mbap_len, unit_id = u_mbap(flow.buf, 0)
                        if proto_id != 0:
                            flow.buf.clear()
                            flow.buf_start_ts = None
                            break
                        is_len_oob = mbap_len < 2 or mbap_len > 254
                        fc = flow.buf[7] if buf_len >= 8 else None
                        early_ok = (
                            _check_early_pdu_length(fc, is_request, mbap_len, flow.buf)
                            if (fc is not None and not is_len_oob)
                            else None
                        )

                        if is_len_oob or early_ok is False:
                            pdu_avail = bytes(flow.buf[7:])
                            sa, qty = (
                                extract_pdu_address_and_quantity(fc, is_request, pdu_avail)
                                if (fc is not None and is_request)
                                else (None, None)
                            )
                            values, bc_inc = (
                                extract_pdu_values_and_byte_count(fc, is_request, pdu_avail)
                                if fc is not None
                                else (None, False)
                            )
                            _emit_asm_pkt(
                                FastPkt(
                                    timestamp=timestamp,
                                    src_ip=src_ip,
                                    dst_ip=dst_ip,
                                    src_port=src_port,
                                    dst_port=dst_port,
                                    transaction_id=tx_id,
                                    unit_id=unit_id,
                                    function_code=fc if fc is not None else 0,
                                    is_request=is_request,
                                    is_exception=(fc is not None and fc >= 128),
                                    payload_len=len(pdu_avail),
                                    start_address=sa,
                                    quantity=qty,
                                    is_mock=False,
                                    is_retransmission=False,
                                    mbap_length=mbap_len,
                                    length_inconsistent=True,
                                    decoded_values=values,
                                    adus_per_segment=1,
                                    byte_count_inconsistent=bc_inc,
                                )
                            )
                            flow.buf.clear()
                            flow.buf_start_ts = None
                            break

                        if early_ok is None and fc is not None:
                            if buf_len >= MAX_ADU_BUF:
                                flow.buf.clear()
                                flow.buf_start_ts = None
                            break

                        total_adu_len = 6 + mbap_len
                        if buf_len < total_adu_len:
                            if buf_len >= MAX_ADU_BUF:
                                flow.buf.clear()
                                flow.buf_start_ts = None
                            break

                        pdu = bytes(flow.buf[7:total_adu_len])
                        func_code = pdu[0]
                        is_exc = func_code >= 128
                        sa, qty = (
                            extract_pdu_address_and_quantity(func_code, is_request, pdu)
                            if (is_request and not is_exc)
                            else (None, None)
                        )
                        values, bc_inc = extract_pdu_values_and_byte_count(func_code, is_request, pdu)
                        _emit_asm_pkt(
                            FastPkt(
                                timestamp=timestamp,
                                src_ip=src_ip,
                                dst_ip=dst_ip,
                                src_port=src_port,
                                dst_port=dst_port,
                                transaction_id=tx_id,
                                unit_id=unit_id,
                                function_code=func_code,
                                is_request=is_request,
                                is_exception=is_exc,
                                payload_len=len(pdu),
                                start_address=sa,
                                quantity=qty,
                                is_mock=False,
                                is_retransmission=False,
                                mbap_length=mbap_len,
                                length_inconsistent=False,
                                decoded_values=values,
                                adus_per_segment=1,
                                byte_count_inconsistent=bc_inc,
                            )
                        )

                        del flow.buf[:total_adu_len]
                        flow.buf_start_ts = timestamp if flow.buf else None

                    pos = end
            finally:
                mv.release()
                mm.close()

    return {
        "dataset": dataset,
        "scenario": scenario,
        "rel_path": rel_path,
        "wire_packets": wire_packets,
        "port502_packets": port502_packets,
        "v1_adus": v1_adus,
        "asm_adus": asm_adus,
        "asm_li_frames": asm_li_frames,
        "first_ts": first_ts,
        "last_ts": last_ts,
        "alerts": alerts_out,
    }


def run_reference_single_file(
    pcap_path: str,
    scenario: str,
    rel_path: str,
    bundle: Dict[str, Any],
) -> Dict[str, Any]:
    """Reference evaluation path using production stream_pcap_with_wire_ts & stream_fast_v1."""
    from scripts.common_audit import iter_raw_tcp_502, stream_pcap_with_wire_ts

    profiles = _deserialize_profiles(bundle["profiles"])
    v1_cfg_dict = bundle["v1_rule_config"]
    v1_cfg = RuleEngineConfig(
        write_function_codes=set(v1_cfg_dict["write_function_codes"]),
        write_burst_window_s=float(v1_cfg_dict["write_burst_window_s"]),
        write_burst_max_count=int(v1_cfg_dict["write_burst_max_count"]),
        scan_window_s=float(v1_cfg_dict["scan_window_s"]),
        scan_max_distinct=int(v1_cfg_dict["scan_max_distinct"]),
        rate_window_s=float(v1_cfg_dict["rate_window_s"]),
        rate_multiplier=float(v1_cfg_dict["rate_multiplier"]),
        rate_floor_rps=float(v1_cfg_dict["rate_floor_rps"]),
        count_retransmissions=bool(v1_cfg_dict["count_retransmissions"]),
        alert_cooldown_s=float(v1_cfg_dict["alert_cooldown_s"]),
    )
    allowed, timeouts_prod, tid_modes, tid_bwin = _deserialize_fsm_state(bundle["fsm_prod"])
    allowed_naive, timeouts_naive, _, _ = _deserialize_fsm_state(bundle["fsm_naive"])

    rule_bare = ModbusRuleEngine(profiles=profiles, config=RuleEngineConfig())
    rule_v1 = ModbusRuleEngine(profiles=profiles, config=v1_cfg)
    rule_v1_fastv1 = ModbusRuleEngine(profiles=profiles, config=v1_cfg)

    fsm_prod = ModbusFSMEngine(
        config=FSMConfig(alert_cooldown_s=5.0, enable_stall_aware_timeout=True, enable_tid_mode_replay=True),
        allowed_transitions=allowed,
        calibrated_timeouts=timeouts_prod,
        tid_modes=tid_modes,
        tid_backward_windows=tid_bwin,
    )
    fsm_naive_v1 = ModbusFSMEngine(
        config=FSMConfig(alert_cooldown_s=5.0, enable_stall_aware_timeout=False, enable_tid_mode_replay=False),
        allowed_transitions=allowed_naive,
        calibrated_timeouts=timeouts_naive,
    )

    seen_syn_flows: set[Tuple[str, int, str, int]] = set()
    for _, _, sip, sp, dip, dp, flags, _, _ in iter_raw_tcp_502(pcap_path):
        if sip is not None and dp == 502 and (flags & 0x02) and not (flags & 0x10):
            seen_syn_flows.add((sip, sp, dip, dp))

    alerts_out: Dict[str, List[Dict[str, Any]]] = {
        "rule_bare": [],
        "rule_v1": [],
        "fsm_prod": [],
        "rule_v1_fastv1": [],
        "fsm_naive_v1": [],
    }
    req_port_map_prod: Dict[Tuple[str, str, int, int], int] = {}
    req_port_map_naive: Dict[Tuple[str, str, int, int], int] = {}

    for pkt in stream_fast_v1(pcap_path):
        if pkt.is_request and not pkt.is_retransmission:
            req_port_map_naive[(pkt.src_ip, pkt.dst_ip, pkt.unit_id, pkt.transaction_id)] = pkt.src_port
        for al in rule_v1_fastv1.evaluate_packet(pkt):
            alerts_out["rule_v1_fastv1"].append(_compact_rule_alert(al, pkt, scenario, rel_path))
        for al in fsm_naive_v1.evaluate_packet(pkt):
            alerts_out["fsm_naive_v1"].append(_compact_fsm_alert(al, pkt, scenario, rel_path, req_port_map_naive))

    eof_out: Dict[str, Any] = {}
    for pkt, _, _ in stream_pcap_with_wire_ts(pcap_path, fsm_prod, eof_out=eof_out):
        if pkt.is_request and not pkt.is_retransmission and not pkt.length_inconsistent:
            req_port_map_prod[(pkt.src_ip, pkt.dst_ip, pkt.unit_id, pkt.transaction_id)] = pkt.src_port
        for al in rule_bare.evaluate_packet(pkt):
            alerts_out["rule_bare"].append(_compact_rule_alert(al, pkt, scenario, rel_path))
        for al in rule_v1.evaluate_packet(pkt):
            alerts_out["rule_v1"].append(_compact_rule_alert(al, pkt, scenario, rel_path))
        for al in fsm_prod.evaluate_packet(pkt):
            comp = _compact_fsm_alert(al, pkt, scenario, rel_path, req_port_map_prod)
            if comp["rule_or_type"] == "orphan_response" and tuple(comp["client_flow"]) not in seen_syn_flows:
                continue
            alerts_out["fsm_prod"].append(comp)

    return alerts_out
