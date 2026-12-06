"""
scripts/common_audit.py

Shared helpers for deterministic audit computation and raw PCAP frame verification.
"""

import json
import socket
import struct
import hashlib
from pathlib import Path
from typing import Dict, Generator, Iterable, List, Optional, Tuple

REPO_ROOT = Path(__file__).resolve().parent.parent
RESULTS_DIR = REPO_ROOT / "results"

from backend.parser.assembler import _parse_global_header


def sha256_16(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest()[:16]


def file_provenance(path: Path, rel_path: Optional[str] = None) -> dict:
    return {
        "rel_path": rel_path if rel_path is not None else path.name,
        "abs_path": str(path.resolve()),
        "size_bytes": int(path.stat().st_size),
        "sha256_16": sha256_16(path),
    }


def write_json(path: Path, data: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2)


def _extract_tcp_payload_ext(pkt_data: bytes) -> Tuple[Optional[str], Optional[int], Optional[str], Optional[int], int, int, int, bytes]:
    """
    Parses Ethernet (+802.1Q/802.1ad) / IPv4 / TCP from raw frame bytes.
    Returns (src_ip, src_port, dst_ip, dst_port, flags, seq_num, ack_num, tcp_payload_bytes).
    """
    if len(pkt_data) < 14:
        return None, None, None, None, 0, 0, 0, b""

    eth_type = struct.unpack("!H", pkt_data[12:14])[0]
    ip_offset = 14
    while eth_type in (0x8100, 0x88A8):
        if len(pkt_data) < ip_offset + 4:
            return None, None, None, None, 0, 0, 0, b""
        eth_type = struct.unpack("!H", pkt_data[ip_offset + 2 : ip_offset + 4])[0]
        ip_offset += 4

    if eth_type != 0x0800 or len(pkt_data) < ip_offset + 20:
        return None, None, None, None, 0, 0, 0, b""

    ip_hdr = pkt_data[ip_offset : ip_offset + 20]
    if (ip_hdr[0] >> 4) != 4 or ip_hdr[9] != 6:
        return None, None, None, None, 0, 0, 0, b""

    ihl = (ip_hdr[0] & 0x0F) * 4
    if ihl < 20 or len(pkt_data) < ip_offset + ihl:
        return None, None, None, None, 0, 0, 0, b""

    ip_total_len = struct.unpack("!H", ip_hdr[2:4])[0]
    src_ip = socket.inet_ntoa(ip_hdr[12:16])
    dst_ip = socket.inet_ntoa(ip_hdr[16:20])

    tcp_offset = ip_offset + ihl
    if len(pkt_data) < tcp_offset + 20:
        return None, None, None, None, 0, 0, 0, b""

    tcp_hdr = pkt_data[tcp_offset : tcp_offset + 20]
    src_port, dst_port = struct.unpack("!HH", tcp_hdr[:4])
    seq_num, ack_num = struct.unpack("!II", tcp_hdr[4:12])
    data_ofs = ((tcp_hdr[12] >> 4) & 0x0F) * 4
    flags = tcp_hdr[13]
    if data_ofs < 20:
        return src_ip, src_port, dst_ip, dst_port, flags, seq_num, ack_num, b""

    payload_offset = tcp_offset + data_ofs
    actual_tcp_len = ip_total_len - (ihl + data_ofs)
    if actual_tcp_len <= 0 or len(pkt_data) <= payload_offset:
        return src_ip, src_port, dst_ip, dst_port, flags, seq_num, ack_num, b""

    avail_len = min(actual_tcp_len, len(pkt_data) - payload_offset)
    return src_ip, src_port, dst_ip, dst_port, flags, seq_num, ack_num, pkt_data[payload_offset : payload_offset + avail_len]


def _extract_tcp_payload_from_frame(pkt_data: bytes) -> Tuple[Optional[str], Optional[int], Optional[str], Optional[int], int, int, bytes]:
    sip, sp, dip, dp, flags, seq_num, _, payload = _extract_tcp_payload_ext(pkt_data)
    return sip, sp, dip, dp, flags, seq_num, payload


def iter_raw_tcp_502_with_ack(
    pcap_path: str,
) -> Generator[Tuple[int, float, Optional[str], Optional[int], Optional[str], Optional[int], int, int, int, bytes], None, None]:
    """Yields 10-tuple including ack_num for every wire packet in PCAP."""
    with open(pcap_path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        endian, time_divisor = _parse_global_header(gh)
        hdr_fmt = f"{endian}IIII"
        fn = 0
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            fn += 1
            ts_sec, ts_frac, incl_len, _ = struct.unpack(hdr_fmt, rh)
            pkt_data = f.read(incl_len)
            if len(pkt_data) < incl_len:
                break
            ts = float(ts_sec) + (float(ts_frac) / time_divisor)
            sip, sp, dip, dp, flags, seq, ack, payload = _extract_tcp_payload_ext(pkt_data)
            if sip is not None and (sp == 502 or dp == 502):
                yield fn, ts, sip, sp, dip, dp, flags, seq, ack, payload
            else:
                yield fn, ts, None, None, None, None, 0, 0, 0, b""


def iter_raw_tcp_502(
    pcap_path: str,
) -> Generator[Tuple[int, float, Optional[str], Optional[int], Optional[str], Optional[int], int, int, bytes], None, None]:
    """
    Yields (frame_number_1based, timestamp, src_ip, src_port, dst_ip, dst_port, tcp_flags, seq_num, tcp_payload)
    for every raw wire packet in the PCAP (returns None fields if non-TCP/non-502).
    """
    with open(pcap_path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        endian, time_divisor = _parse_global_header(gh)
        hdr_fmt = f"{endian}IIII"
        fn = 0
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            fn += 1
            ts_sec, ts_frac, incl_len, _ = struct.unpack(hdr_fmt, rh)
            pkt_data = f.read(incl_len)
            if len(pkt_data) < incl_len:
                break
            ts = float(ts_sec) + (float(ts_frac) / time_divisor)
            sip, sp, dip, dp, flags, seq, payload = _extract_tcp_payload_from_frame(pkt_data)
            if sip is not None and (sp == 502 or dp == 502):
                yield fn, ts, sip, sp, dip, dp, flags, seq, payload
            else:
                yield fn, ts, None, None, None, None, 0, 0, b""


def read_raw_frames_adu(pcap_path: str, target_fns: Iterable[int]) -> Dict[int, dict]:
    """
    Batch re-reads specific 1-indexed wire frames from a raw PCAP file.
    Returns {fn: {"ts": float, "adu_hex": str, "wire_hex_16": str, "flow": str}}.
    If an ADU begins with MBAP inside the frame's TCP payload, adu_hex contains
    the TCP payload (MBAP onward).
    """
    wanted = {int(x) for x in target_fns if x is not None and int(x) > 0}
    if not wanted:
        return {}
    max_fn = max(wanted)
    found: Dict[int, dict] = {}

    with open(pcap_path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return found
        endian, time_divisor = _parse_global_header(gh)
        hdr_fmt = f"{endian}IIII"
        fn = 0
        while fn < max_fn:
            rh = f.read(16)
            if len(rh) < 16:
                break
            fn += 1
            ts_sec, ts_frac, incl_len, _ = struct.unpack(hdr_fmt, rh)
            if fn not in wanted:
                f.seek(incl_len, 1)
                continue
            pkt_data = f.read(incl_len)
            if len(pkt_data) < incl_len:
                break
            ts = float(ts_sec) + (float(ts_frac) / time_divisor)
            sip, sp, dip, dp, flags, seq, payload = _extract_tcp_payload_from_frame(pkt_data)
            found[fn] = {
                "ts": ts,
                "adu_hex": payload.hex(),
                "wire_hex_16": pkt_data[:16].hex(),
                "flow": f"{sip}:{sp}->{dip}:{dp}" if sip else "non-tcp",
                "flags": flags,
                "seq": seq,
            }
    return found


def read_raw_frame_adu(pcap_path: str, target_fn: int) -> Tuple[Optional[int], Optional[float], str, str]:
    res = read_raw_frames_adu(pcap_path, [target_fn])
    if target_fn in res:
        r = res[target_fn]
        return target_fn, r["ts"], r["adu_hex"], r["wire_hex_16"]
    return None, None, "", ""


def iter_wire_timestamps(pcap_path: str) -> Generator[Tuple[int, float], None, None]:
    """Fast header-only iterator yielding (frame_number_1based, timestamp) for all wire frames."""
    with open(pcap_path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        endian, time_divisor = _parse_global_header(gh)
        hdr_fmt = f"{endian}IIII"
        fn = 0
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            fn += 1
            ts_sec, ts_frac, incl_len, _ = struct.unpack(hdr_fmt, rh)
            f.seek(incl_len, 1)
            yield fn, float(ts_sec) + (float(ts_frac) / time_divisor)


def stream_pcap_with_wire_ts(
    pcap_path: str,
    fsm_engine,
    eof_out: Optional[dict] = None,
):
    """
    Streams stream_pcap_debug(pcap_path) while feeding EVERY wire frame timestamp
    in exact frame order to fsm_engine.observe_wire_timestamp(ts) prior to each ADU,
    and drains trailing wire frames up to EOF (recording last_wire_ts in eof_out).
    """
    from backend.parser.assembler import stream_pcap_debug

    wire_iter = iter_wire_timestamps(pcap_path)
    cur_wire_fn = 0
    last_wire_ts = 0.0
    first_wire_ts: Optional[float] = None

    for pkt, raw_adu, meta in stream_pcap_debug(pcap_path):
        target_fn = int(meta["end_frame_number"])
        while cur_wire_fn < target_fn:
            try:
                cur_wire_fn, wts = next(wire_iter)
            except StopIteration:
                break
            if first_wire_ts is None:
                first_wire_ts = wts
            last_wire_ts = wts
            fsm_engine.observe_wire_timestamp(wts)
        yield pkt, raw_adu, meta

    for cur_wire_fn, wts in wire_iter:
        if first_wire_ts is None:
            first_wire_ts = wts
        last_wire_ts = wts
        fsm_engine.observe_wire_timestamp(wts)

    if eof_out is not None:
        eof_out["first_wire_ts"] = first_wire_ts
        eof_out["last_wire_ts"] = last_wire_ts
        eof_out["wire_packets"] = cur_wire_fn


def merge_intervals(intervals: List[Tuple[float, float]]) -> Tuple[float, List[Tuple[float, float]]]:
    """Computes union of closed intervals [(start, end), ...] -> (total_seconds, merged_list)."""
    clean = [(float(a), float(b)) for a, b in intervals if float(b) >= float(a)]
    if not clean:
        return 0.0, []
    clean.sort(key=lambda x: (x[0], x[1]))
    merged: List[Tuple[float, float]] = [clean[0]]
    for s, e in clean[1:]:
        ps, pe = merged[-1]
        if s <= pe:
            if e > pe:
                merged[-1] = (ps, e)
        else:
            merged.append((s, e))
    tot = sum(e - s for s, e in merged)
    return float(tot), merged


def deduplicate_alerts_cross_interface(
    alerts: List[dict],
    window_s: float = 0.001,
) -> Tuple[List[dict], int]:
    """
    Deduplicates alerts across overlapping interface captures referring to the same flow,
    within <= window_s (1 ms), and the same alert type.
    Expects each item to contain 'type', 'ts', and 'client_flow' (or 'flow').
    Returns (deduplicated_list, duplicates_removed_count).
    """
    from collections import defaultdict

    grouped = defaultdict(list)
    for al in alerts:
        flow_raw = al.get("client_flow") or al.get("flow") or []
        key = (tuple(flow_raw), al["type"])
        grouped[key].append(al)

    deduped: List[dict] = []
    dups = 0
    for key in sorted(grouped):
        items = sorted(grouped[key], key=lambda x: (float(x["ts"]), x.get("rel_path", "")))
        last_kept_ts: Optional[float] = None
        for item in items:
            t = float(item["ts"])
            if last_kept_ts is not None and (t - last_kept_ts) <= window_s:
                dups += 1
            else:
                deduped.append(item)
                last_kept_ts = t
    deduped.sort(key=lambda x: (float(x["ts"]), x["type"]))
    return deduped, dups


def scan_pcap_time_bounds_and_gaps(pcap_path: str, stall_threshold_s: float = 5.0) -> dict:
    """
    Fast header-only pass over a PCAP returning time bounds, capture-wide silent gaps > stall_threshold_s,
    and exact normal inter-packet gap percentiles (excluding gaps > stall_threshold_s).
    """
    import math

    packets = 0
    first_ts: Optional[float] = None
    last_ts: Optional[float] = None
    high_fn = 0
    high_ts: Optional[float] = None
    stalls: List[dict] = []
    normal_gaps: List[float] = []
    non_mono = 0

    for fn, ts in iter_wire_timestamps(pcap_path):
        packets += 1
        if first_ts is None:
            first_ts = ts
        last_ts = ts
        if high_ts is None:
            high_ts = ts
            high_fn = fn
        else:
            dt = ts - high_ts
            if dt < 0.0:
                non_mono += 1
            elif dt > stall_threshold_s:
                stalls.append({
                    "prev_fn": high_fn,
                    "fn": fn,
                    "prev_ts": high_ts,
                    "ts": ts,
                    "gap_s": dt,
                })
                high_ts = ts
                high_fn = fn
            else:
                normal_gaps.append(dt)
                high_ts = ts
                high_fn = fn

    normal_gaps.sort()

    def _pct(q: float) -> float:
        if not normal_gaps:
            return 0.0
        idx = min(len(normal_gaps) - 1, max(0, int(math.floor(q * (len(normal_gaps) - 1)))))
        return float(normal_gaps[idx])

    dur = (last_ts - first_ts) if (first_ts is not None and last_ts is not None) else 0.0
    return {
        "packets": packets,
        "first_ts": first_ts or 0.0,
        "last_ts": last_ts or 0.0,
        "duration_s": dur,
        "hours": dur / 3600.0,
        "mean_pps": (packets / dur) if dur > 0 else 0.0,
        "non_monotonic_count": non_mono,
        "stall_count": len(stalls),
        "stall_total_s": sum(s["gap_s"] for s in stalls),
        "stalls": stalls,
        "normal_gaps_count": len(normal_gaps),
        "normal_gaps_p50_s": _pct(0.50),
        "normal_gaps_p99_s": _pct(0.99),
        "normal_gaps_p99_99_s": _pct(0.9999),
        "normal_gaps_max_s": float(normal_gaps[-1]) if normal_gaps else 0.0,
    }
