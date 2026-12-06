"""
Bounded In-Order Per-Flow Byte Assembler for Port-502 Modbus TCP Flows.
Workstream: Workstream 1 / Workstream 2

Replaces single-segment parsing with a bounded, in-order, per-flow byte assembler.
Maintains bounded memory, emits length-inconsistent frames, and recovers split ADUs
(such as Frazão clean FC 06 writes sent in 1-byte TCP segments).

Guarantees & Architecture (Task C):
1. State per directional flow (src_ip, src_port, dst_ip, dst_port):
   - next_seq: expected 32-bit TCP sequence number
   - buf: bytearray capped at 260 bytes (maximum valid Modbus TCP ADU length)
   - buf_start_ts: timestamp of the segment that started the current buffer
2. Flow table cap at 200,000 flows with LRU eviction (counted in stats.flow_table_evictions).
3. 32-bit modular sequence arithmetic: offset = signed 32-bit (seq - next_seq)
   - New flow: next_seq = seq.
   - offset < 0 and segment entirely before next_seq: retransmission.
     If it parses as complete, self-contained ADU(s) from its start, emit with
     is_retransmission=True; otherwise increment stats.retransmitted_unparsable_segments.
   - partial overlap: drop already-seen prefix, append rest, increment stats.partial_overlap_segments.
   - offset == 0: append to buffer.
   - offset > 0 (gap or out of order): discard buf (stats.discarded_partial_adus),
     set next_seq = seq + len, parse segment from its start.
4. Parsing loop on buf:
   - Wait for 7 bytes (MBAP header).
   - proto_id != 0: increment stats.skipped_bad_protocol_id, drop buf, resync next segment.
   - L outside 2..254: length_inconsistent (max ADU 260B = 7 + 253; general knowledge / spec §4).
   - Early length check: compare L with expected PDU layout per function code:
     * FC 1-4 requests: L == 6 (Spec §6.1-§6.4)
     * FC 1-4 responses: L == 3 + byte_count (Spec §6.1-§6.4)
     * FC 5, 6 requests and responses: L == 6 (Spec §6.5, §6.6)
     * FC 15, 16 requests: L == 7 + byte_count (Spec §6.11, §6.12)
     * FC 15, 16 responses: L == 6 (Spec §6.11, §6.12)
     * Exception responses (FC >= 128): L == 3 (Spec §7)
     On mismatch: emit ONE ModbusPacket with length_inconsistent=True, mbap_length=L,
     drop buf, and resync at next segment.
   - Unknown FCs: no early check; buffer up to 260 bytes, then discard.
5. Stale buffer check: if current packet timestamp - buf_start_ts > 5.0 s,
   discard buffer and increment stats.stale_partial_adus.
6. Emitted timestamp: timestamp of the segment that completes the ADU.
"""

import socket
import struct
from collections import OrderedDict
from typing import Generator, List, Optional, Tuple

from backend.schemas.contracts import ModbusPacket
from backend.parser.modbus_parser import (
    ParserStats,
    extract_pdu_address_and_quantity,
    extract_pdu_values_and_byte_count,
)

# Constants from libpcap
LINKTYPE_ETHERNET = 1
MAGIC_MICRO_LE = b"\xd4\xc3\xb2\xa1"
MAGIC_MICRO_BE = b"\xa1\xb2\xc3\xd4"
MAGIC_NANO_LE  = b"\x4d\x3c\xb2\xa1"
MAGIC_NANO_BE  = b"\xa1\xb2\x3c\x4d"

MAX_ADU_BUF = 260
STALE_TIMEOUT_S = 5.0
MAX_OOO_SEGMENTS = 8
MAX_OOO_BYTES = 2048
MAX_OOO_LOOKAHEAD = MAX_ADU_BUF


def _parse_global_header(raw_hdr: bytes) -> Tuple[str, float]:
    if len(raw_hdr) < 24:
        raise ValueError("PCAP global header is truncated (< 24 bytes)")
    magic = raw_hdr[:4]
    if magic == MAGIC_MICRO_LE:
        endian, time_divisor = "<", 1_000_000.0
    elif magic == MAGIC_MICRO_BE:
        endian, time_divisor = ">", 1_000_000.0
    elif magic == MAGIC_NANO_LE:
        endian, time_divisor = "<", 1_000_000_000.0
    elif magic == MAGIC_NANO_BE:
        endian, time_divisor = ">", 1_000_000_000.0
    else:
        raise ValueError(f"Unsupported PCAP magic number: 0x{magic.hex()}")
    network = struct.unpack(endian + "I", raw_hdr[20:24])[0]
    if network != LINKTYPE_ETHERNET:
        raise ValueError(f"Unsupported pcap link-type {network}: only LINKTYPE_ETHERNET (1) is supported")
    return endian, time_divisor


def _signed_seq_diff(a: int, b: int) -> int:
    """Signed 32-bit sequence difference (a - b)."""
    diff = (a - b) & 0xFFFFFFFF
    if diff >= 0x80000000:
        diff -= 0x100000000
    return diff


def _check_early_pdu_length(
    fc: int, is_request: bool, L: int, buf: bytes
) -> Optional[bool]:
    """
    Checks declared MBAP length L against expected PDU layout.
    Returns:
      True: valid length
      False: length inconsistent (mismatch confirmed)
      None: need more bytes to check (e.g. byte_count byte not yet present)
    """
    # Exception responses (Spec Section 7): FC >= 128
    if fc >= 128:
        if is_request:
            # Client request cannot carry exception FC; flag as inconsistent
            return False
        return (L == 3)

    # FC 01, 02, 03, 04 (Spec Sections 6.1, 6.2, 6.3, 6.4)
    if fc in (1, 2, 3, 4):
        if is_request:
            return (L == 6)
        else:
            # Response: UnitID(1) + FC(1) + ByteCount(1) + Data(N) -> L = 3 + ByteCount
            if len(buf) < 9:
                return None
            byte_count = buf[8]
            return (L == 3 + byte_count)

    # FC 05 (Write Single Coil - Spec Section 6.5)
    # FC 06 (Write Single Register - Spec Section 6.6)
    if fc in (5, 6):
        # Both request and response: UnitID(1) + FC(1) + Addr(2) + Value(2) -> L = 6
        return (L == 6)

    # FC 15 (Write Multiple Coils - Spec Section 6.11)
    # FC 16 (Write Multiple Registers - Spec Section 6.12)
    if fc in (15, 16):
        if is_request:
            # Request: UnitID(1) + FC(1) + Addr(2) + Qty(2) + ByteCount(1) + Values(N) -> L = 7 + ByteCount
            if len(buf) < 13:
                return None
            byte_count = buf[12]
            return (L == 7 + byte_count)
        else:
            # Response: UnitID(1) + FC(1) + Addr(2) + Qty(2) -> L = 6
            return (L == 6)

    # Unknown FCs: no early check
    return None


def _parse_self_contained_adus_with_bytes_and_offset(
    payload: bytes,
    timestamp: float,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    is_request: bool,
    is_retx: bool,
    stats: ParserStats,
) -> List[Tuple[ModbusPacket, bytes, int]]:
    """Attempts to parse complete, self-contained ADUs with raw bytes and byte offset from an isolated segment."""
    results = []
    offset = 0
    payload_len = len(payload)
    while offset < payload_len:
        if payload_len - offset < 7:
            return []
        tx_id, proto_id, mbap_len, unit_id = struct.unpack("!HHHB", payload[offset : offset + 7])
        if proto_id != 0:
            return []
        total_adu_len = 6 + mbap_len
        if payload_len - offset < total_adu_len or mbap_len < 2 or mbap_len > 254:
            return []
        adu_bytes = payload[offset : offset + total_adu_len]
        pdu = payload[offset + 7 : offset + total_adu_len]
        fc = pdu[0]
        is_exc = (fc >= 128)
        start_addr, qty = extract_pdu_address_and_quantity(fc, is_request, pdu)
        values, bc_inconsistent = extract_pdu_values_and_byte_count(fc, is_request, pdu)
        pkt = ModbusPacket(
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
            is_retransmission=is_retx,
            mbap_length=mbap_len,
            length_inconsistent=False,
            decoded_values=values,
            adus_per_segment=1,
            byte_count_inconsistent=bc_inconsistent,
        )
        results.append((pkt, adu_bytes, offset))
        offset += total_adu_len

    adus_count = len(results)
    for p, _, _ in results:
        p.adus_per_segment = max(1, adus_count)
    return results


def _parse_self_contained_adus_with_bytes(
    payload: bytes,
    timestamp: float,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    is_request: bool,
    is_retx: bool,
    stats: ParserStats,
) -> List[Tuple[ModbusPacket, bytes]]:
    """Attempts to parse complete, self-contained ADUs with their raw bytes from an isolated segment."""
    triples = _parse_self_contained_adus_with_bytes_and_offset(
        payload, timestamp, src_ip, dst_ip, src_port, dst_port,
        is_request, is_retx, stats,
    )
    return [(p, raw_b) for p, raw_b, _ in triples]


def _consume_chunks(chunks: List[Tuple[int, int, int]], consume_len: int) -> Tuple[int, int, int]:
    """Consumes consume_len bytes from chunk list, returning (first_seq, first_frame_number, segment_count)."""
    if not chunks:
        return 0, 0, 1
    first_seq = chunks[0][1]
    first_fn = chunks[0][2]
    rem = consume_len
    seg_count = 0
    while rem > 0 and chunks:
        c_len, c_seq, c_fn = chunks[0]
        seg_count += 1
        if c_len <= rem:
            rem -= c_len
            chunks.pop(0)
        else:
            chunks[0] = (c_len - rem, (c_seq + rem) & 0xFFFFFFFF, c_fn)
            rem = 0
    return first_seq, first_fn, max(1, seg_count)


def _parse_self_contained_adus(
    payload: bytes,
    timestamp: float,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    is_request: bool,
    is_retx: bool,
    stats: ParserStats,
) -> List[ModbusPacket]:
    """Attempts to parse complete, self-contained ADUs from an isolated segment."""
    pairs = _parse_self_contained_adus_with_bytes(
        payload, timestamp, src_ip, dst_ip, src_port, dst_port,
        is_request, is_retx, stats
    )
    return [p for p, _ in pairs]


class FlowAssemblerState:
    __slots__ = (
        "next_seq",
        "buf",
        "buf_start_ts",
        "last_seen_ts",
        "chunks",
        "ooo_segments",
        "syn_seq",
        "recent_buf",
        "recent_start_seq",
    )

    def __init__(self, init_seq: int):
        self.next_seq: int = init_seq & 0xFFFFFFFF
        self.buf: bytearray = bytearray()
        self.buf_start_ts: Optional[float] = None
        self.last_seen_ts: Optional[float] = None
        self.chunks: List[Tuple[int, int, int]] = []
        self.ooo_segments: dict = {}
        self.syn_seq: Optional[int] = None
        self.recent_buf: bytearray = bytearray()
        self.recent_start_seq: int = init_seq & 0xFFFFFFFF

    def check_overlap_conflict(self, seq_start: int, payload: bytes) -> bool:
        """Detects Ptacek-Newsham / Shankar-Paxson conflicting payload bytes on overlapping TCP sequence ranges."""
        plen = len(payload)
        if plen == 0:
            return False
        if self.recent_buf:
            rel = _signed_seq_diff(seq_start, self.recent_start_seq)
            r_start = max(0, rel)
            r_end = min(len(self.recent_buf), rel + plen)
            if r_end > r_start:
                p_start = r_start - rel
                p_end = p_start + (r_end - r_start)
                if self.recent_buf[r_start:r_end] != payload[p_start:p_end]:
                    return True
        for q_seq, (q_payload, _, _) in self.ooo_segments.items():
            rel_q = _signed_seq_diff(seq_start, q_seq)
            q_start = max(0, rel_q)
            q_end = min(len(q_payload), rel_q + plen)
            if q_end > q_start:
                p_start = q_start - rel_q
                p_end = p_start + (q_end - q_start)
                if q_payload[q_start:q_end] != payload[p_start:p_end]:
                    return True
        return False

    def record_recent_bytes(self, seq_start: int, data: bytes) -> None:
        if not data:
            return
        expected_end = (self.recent_start_seq + len(self.recent_buf)) & 0xFFFFFFFF
        if not self.recent_buf or _signed_seq_diff(seq_start, expected_end) != 0:
            self.recent_buf.clear()
            self.recent_start_seq = seq_start & 0xFFFFFFFF
        self.recent_buf.extend(data)
        if len(self.recent_buf) > MAX_ADU_BUF:
            trim = len(self.recent_buf) - MAX_ADU_BUF
            del self.recent_buf[:trim]
            self.recent_start_seq = (self.recent_start_seq + trim) & 0xFFFFFFFF


def _stream_pcap_core(
    pcap_path: str,
    stats: Optional[ParserStats] = None,
    max_tracked_flows: int = 200_000,
) -> Generator[Tuple[ModbusPacket, bytes, dict], None, None]:
    """
    Core streaming Modbus PCAP parser with bounded in-order per-flow byte assembly.
    Yields (packet, raw_adu_bytes, meta_dict) tuples.
    """
    if stats is None:
        stats = ParserStats()

    # Flow table: flow_key -> FlowAssemblerState
    flow_table: OrderedDict[Tuple[str, int, str, int], FlowAssemblerState] = OrderedDict()

    with open(pcap_path, "rb") as f:
        raw_global_hdr = f.read(24)
        if len(raw_global_hdr) < 24:
            return

        endian, time_divisor = _parse_global_header(raw_global_hdr)
        hdr_fmt = f"{endian}IIII"

        while True:
            pkt_hdr = f.read(16)
            if len(pkt_hdr) < 16:
                break

            stats.total_packets += 1
            cur_fn = stats.total_packets
            ts_sec, ts_frac, incl_len, orig_len = struct.unpack(hdr_fmt, pkt_hdr)
            pkt_data = f.read(incl_len)
            if len(pkt_data) < incl_len:
                break

            timestamp = float(ts_sec) + (float(ts_frac) / time_divisor)

            # --- Ethernet Layer ---
            if len(pkt_data) < 14:
                stats.skipped_non_ip += 1
                continue

            eth_type = struct.unpack("!H", pkt_data[12:14])[0]
            ip_offset = 14

            while eth_type in (0x8100, 0x88A8):
                if len(pkt_data) < ip_offset + 4:
                    stats.skipped_non_ip += 1
                    break
                eth_type = struct.unpack("!H", pkt_data[ip_offset + 2 : ip_offset + 4])[0]
                ip_offset += 4

            if eth_type != 0x0800:
                stats.skipped_non_ip += 1
                continue

            # --- IPv4 Layer ---
            if len(pkt_data) < ip_offset + 20:
                stats.skipped_non_ip += 1
                continue

            ip_hdr = pkt_data[ip_offset : ip_offset + 20]
            if (ip_hdr[0] >> 4) != 4:
                stats.skipped_non_ip += 1
                continue

            ihl = (ip_hdr[0] & 0x0F) * 4
            if ihl < 20 or len(pkt_data) < ip_offset + ihl:
                stats.skipped_non_ip += 1
                continue

            ip_total_len = struct.unpack("!H", ip_hdr[2:4])[0]
            if ip_hdr[9] != 6:  # TCP
                stats.skipped_non_tcp += 1
                continue

            src_ip = socket.inet_ntoa(ip_hdr[12:16])
            dst_ip = socket.inet_ntoa(ip_hdr[16:20])

            # --- TCP Layer ---
            tcp_offset = ip_offset + ihl
            if len(pkt_data) < tcp_offset + 20:
                stats.skipped_non_tcp += 1
                continue

            tcp_hdr = pkt_data[tcp_offset : tcp_offset + 20]
            src_port, dst_port = struct.unpack("!HH", tcp_hdr[:4])

            if src_port != 502 and dst_port != 502:
                stats.skipped_non_502 += 1
                continue

            stats.port_502_packets += 1
            is_request = (dst_port == 502)

            data_ofs = ((tcp_hdr[12] >> 4) & 0x0F) * 4
            if data_ofs < 20:
                continue

            payload_offset = tcp_offset + data_ofs
            actual_tcp_len = ip_total_len - (ihl + data_ofs)

            tcp_flags = tcp_hdr[13]
            is_fin = bool(tcp_flags & 0x01)
            is_syn = bool(tcp_flags & 0x02)
            is_rst = bool(tcp_flags & 0x04)
            is_ack = bool(tcp_flags & 0x10)
            seq_num = struct.unpack("!I", tcp_hdr[4:8])[0]
            flow_key = (src_ip, src_port, dst_ip, dst_port)

            if is_rst:
                if flow_key in flow_table:
                    rst_f = flow_table[flow_key]
                    rst_f.buf.clear()
                    rst_f.chunks.clear()
                    rst_f.recent_buf.clear()
                    rst_f.buf_start_ts = None
                rev_key = (dst_ip, dst_port, src_ip, src_port)
                if rev_key in flow_table:
                    rst_rf = flow_table[rev_key]
                    rst_rf.buf.clear()
                    rst_rf.chunks.clear()
                    rst_rf.recent_buf.clear()
                    rst_rf.buf_start_ts = None

            if is_syn:
                # SYN records initial sequence number (ISN); RFC 793 data starts at ISN + 1
                isn = seq_num & 0xFFFFFFFF
                if flow_key in flow_table:
                    syn_f = flow_table[flow_key]
                    syn_f.buf.clear()
                    syn_f.chunks.clear()
                    syn_f.recent_buf.clear()
                    syn_f.buf_start_ts = None
                    syn_f.ooo_segments.clear()
                    syn_f.syn_seq = isn
                    syn_f.next_seq = (isn + 1) & 0xFFFFFFFF
                    syn_f.recent_start_seq = (isn + 1) & 0xFFFFFFFF
                    syn_f.last_seen_ts = timestamp
                else:
                    if len(flow_table) >= max_tracked_flows:
                        flow_table.popitem(last=False)
                        stats.flow_table_evictions += 1
                    syn_f = FlowAssemblerState((isn + 1) & 0xFFFFFFFF)
                    syn_f.syn_seq = isn
                    syn_f.last_seen_ts = timestamp
                    flow_table[flow_key] = syn_f

            if actual_tcp_len <= 0:
                stats.skipped_empty_tcp_payload += 1
                continue

            avail_payload_len = min(actual_tcp_len, max(0, len(pkt_data) - payload_offset))
            if avail_payload_len <= 0:
                stats.skipped_empty_tcp_payload += 1
                continue

            seg_payload = pkt_data[payload_offset : payload_offset + avail_payload_len]
            seg_len = len(seg_payload)

            # --- Bounded Flow Table & Assembler State ---
            if flow_key in flow_table:
                flow = flow_table[flow_key]
                flow_table.move_to_end(flow_key)
            else:
                if len(flow_table) >= max_tracked_flows:
                    flow_table.popitem(last=False)
                    stats.flow_table_evictions += 1
                flow = FlowAssemblerState(seq_num)
                flow_table[flow_key] = flow

            if flow.syn_seq is not None:
                # If first data segment arrives with seq == ISN (handcrafted mocks) rather than ISN+1
                if (seq_num & 0xFFFFFFFF) == flow.syn_seq:
                    flow.next_seq = flow.syn_seq
                flow.syn_seq = None

            # --- Flow Idle & Buffer Timeout Check (5.0s of capture time) ---
            if flow.last_seen_ts is not None and (timestamp - flow.last_seen_ts) > STALE_TIMEOUT_S:
                if flow.buf:
                    stats.stale_partial_adus += 1
                    flow.buf.clear()
                    flow.chunks.clear()
                    flow.buf_start_ts = None
                flow.ooo_segments.clear()
                flow.next_seq = seq_num & 0xFFFFFFFF
            elif flow.buf and flow.buf_start_ts is not None and (timestamp - flow.buf_start_ts) > STALE_TIMEOUT_S:
                stats.stale_partial_adus += 1
                flow.buf.clear()
                flow.chunks.clear()
                flow.buf_start_ts = None
                flow.ooo_segments.clear()

            flow.last_seen_ts = timestamp

            # --- 32-bit Modular Sequence Alignment ---
            offset = _signed_seq_diff(seq_num, flow.next_seq)
            seg_seq_start = seq_num & 0xFFFFFFFF

            if offset < 0:
                # Segment starts before next_seq: check for conflicting TCP overlap / mutated retransmission
                if flow.check_overlap_conflict(seg_seq_start, seg_payload):
                    stats.conflicting_overlap_segments += 1
                seg_end_offset = offset + seg_len
                if seg_end_offset <= 0:
                    # Entire segment lies before next_seq: full retransmission
                    stats.retransmitted_segments += 1
                    retx_triples = _parse_self_contained_adus_with_bytes_and_offset(
                        seg_payload, timestamp, src_ip, dst_ip, src_port, dst_port,
                        is_request, is_retx=True, stats=stats
                    )
                    if retx_triples:
                        for p, raw_bytes, adu_off in retx_triples:
                            stats.parsed_frames += 1
                            stats.retransmitted_adus += 1
                            stats.function_code_counts[p.function_code] += 1
                            stats.unique_source_ips.add(src_ip)
                            meta = {
                                "first_seq": (seq_num + adu_off) & 0xFFFFFFFF,
                                "first_frame_number": cur_fn,
                                "end_frame_number": cur_fn,
                                "segment_count": 1,
                            }
                            yield p, raw_bytes, meta
                    else:
                        stats.retransmitted_unparsable_segments += 1
                    continue
                else:
                    # Partial overlap: prefix was already seen, rest is new
                    stats.partial_overlap_segments += 1
                    overlap_bytes = -offset
                    seg_payload = seg_payload[overlap_bytes:]
                    seg_len = len(seg_payload)
                    seg_seq_start = (seq_num + overlap_bytes) & 0xFFFFFFFF
                    # Now seg_payload is aligned with next_seq
                    offset = 0

            if offset > 0:
                # Gap or out of order segment
                if flow.check_overlap_conflict(seg_seq_start, seg_payload):
                    stats.conflicting_overlap_segments += 1
                curr_ooo_bytes = sum(len(p) for p, _, _ in flow.ooo_segments.values())
                if (
                    offset <= MAX_OOO_LOOKAHEAD
                    and len(flow.ooo_segments) < MAX_OOO_SEGMENTS
                    and (curr_ooo_bytes + seg_len) <= MAX_OOO_BYTES
                ):
                    # Buffer out-of-order segment for lookahead reassembly
                    flow.ooo_segments[seg_seq_start] = (seg_payload, timestamp, cur_fn)
                    stats.ooo_segments_queued += 1
                    continue
                else:
                    # Lookahead bounds exceeded or permanent gap: resync
                    if flow.buf:
                        stats.discarded_partial_adus += 1
                        flow.buf.clear()
                        flow.chunks.clear()
                        flow.buf_start_ts = None
                    flow.ooo_segments.clear()
                    flow.next_seq = (seq_num + seg_len) & 0xFFFFFFFF
                    seg_to_append = seg_payload
            else:
                # offset == 0 (in-order continuation): check overlap against queued OOO segments
                if flow.ooo_segments and flow.check_overlap_conflict(seg_seq_start, seg_payload):
                    stats.conflicting_overlap_segments += 1
                flow.next_seq = (flow.next_seq + seg_len) & 0xFFFFFFFF
                seg_to_append = seg_payload

            # Append segment data to flow buffer
            if not flow.buf:
                flow.buf_start_ts = timestamp
            if seg_to_append:
                flow.buf.extend(seg_to_append)
                flow.chunks.append((len(seg_to_append), seg_seq_start, cur_fn))
                flow.record_recent_bytes(seg_seq_start, seg_to_append)

            # Drain contiguous and overlapping queued out-of-order segments
            while flow.ooo_segments:
                q_seq = min(
                    flow.ooo_segments.keys(),
                    key=lambda s: _signed_seq_diff(s, flow.next_seq),
                )
                overlap = _signed_seq_diff(flow.next_seq, q_seq)
                if overlap < 0:
                    break
                ooo_payload, ooo_ts, ooo_fn = flow.ooo_segments.pop(q_seq)
                if overlap >= len(ooo_payload):
                    continue
                if overlap > 0:
                    ooo_payload = ooo_payload[overlap:]
                ooo_seq = flow.next_seq
                stats.ooo_segments_reassembled += 1
                ooo_len = len(ooo_payload)
                flow.next_seq = (flow.next_seq + ooo_len) & 0xFFFFFFFF
                flow.buf.extend(ooo_payload)
                flow.chunks.append((ooo_len, ooo_seq, ooo_fn))
                flow.record_recent_bytes(ooo_seq, ooo_payload)
                if ooo_ts > timestamp:
                    timestamp = ooo_ts

            # --- Parse Loop on Flow Buffer ---
            while True:
                buf_len = len(flow.buf)
                if buf_len < 7:
                    # Need at least 7 bytes for MBAP header
                    break

                tx_id, proto_id, mbap_len, unit_id = struct.unpack("!HHHB", flow.buf[:7])

                if proto_id != 0:
                    stats.skipped_bad_protocol_id += 1
                    flow.buf.clear()
                    flow.chunks.clear()
                    flow.buf_start_ts = None
                    break

                # Declared length L outside 2..254 means length_inconsistent
                # (Largest valid Modbus TCP ADU is 260B = 7B MBAP + 253B PDU;
                # general knowledge / Modbus Spec V1.1b3 Section 4).
                is_len_oob = (mbap_len < 2 or mbap_len > 254)

                # Early length check against PDU layout
                fc = flow.buf[7] if buf_len >= 8 else None
                early_ok = None
                if fc is not None and not is_len_oob:
                    early_ok = _check_early_pdu_length(fc, is_request, mbap_len, flow.buf)

                if is_len_oob or early_ok is False:
                    # Length inconsistency detected
                    stats.length_inconsistent_frames += 1
                    stats.unique_source_ips.add(src_ip)
                    if fc is not None:
                        stats.function_code_counts[fc] += 1

                    # Extract address/quantity if extractable from available PDU bytes
                    pdu_avail = bytes(flow.buf[7:])
                    start_addr, qty = (None, None)
                    values, bc_inconsistent = (None, False)
                    if fc is not None:
                        start_addr, qty = extract_pdu_address_and_quantity(fc, is_request, pdu_avail)
                        values, bc_inconsistent = extract_pdu_values_and_byte_count(fc, is_request, pdu_avail)

                    raw_bytes = bytes(flow.buf)
                    first_seq, first_fn, seg_cnt = _consume_chunks(flow.chunks, len(raw_bytes))
                    fc_val = fc if (fc is not None and fc >= 1) else 255
                    pkt = ModbusPacket(
                        timestamp=timestamp,
                        src_ip=src_ip,
                        dst_ip=dst_ip,
                        src_port=src_port,
                        dst_port=dst_port,
                        transaction_id=tx_id,
                        unit_id=unit_id,
                        function_code=fc_val,
                        is_request=is_request,
                        is_exception=(fc_val >= 128),
                        payload_len=len(pdu_avail),
                        start_address=start_addr,
                        quantity=qty,
                        is_mock=False,
                        is_retransmission=False,
                        mbap_length=mbap_len,
                        length_inconsistent=True,
                        decoded_values=values,
                        adus_per_segment=1,
                        byte_count_inconsistent=bc_inconsistent,
                    )
                    meta = {
                        "first_seq": first_seq,
                        "first_frame_number": first_fn,
                        "end_frame_number": cur_fn,
                        "segment_count": seg_cnt,
                    }
                    yield pkt, raw_bytes, meta

                    # Drop buffer and resync at next segment
                    flow.buf.clear()
                    flow.chunks.clear()
                    flow.buf_start_ts = None
                    break

                if early_ok is None and fc is not None:
                    # Need more bytes to perform early check or verify PDU
                    # But if buffer reached cap, discard
                    if buf_len >= MAX_ADU_BUF:
                        stats.discarded_partial_adus += 1
                        flow.buf.clear()
                        flow.chunks.clear()
                        flow.buf_start_ts = None
                    break

                # Standard ADU completion check
                total_adu_len = 6 + mbap_len
                if buf_len < total_adu_len:
                    # Awaiting more bytes for full ADU
                    if buf_len >= MAX_ADU_BUF:
                        stats.discarded_partial_adus += 1
                        flow.buf.clear()
                        flow.chunks.clear()
                        flow.buf_start_ts = None
                    break

                # Full ADU is assembled
                pdu = bytes(flow.buf[7:total_adu_len])
                func_code = pdu[0]
                is_exc = (func_code >= 128)
                start_addr, qty = extract_pdu_address_and_quantity(func_code, is_request, pdu)
                values, bc_inconsistent = extract_pdu_values_and_byte_count(func_code, is_request, pdu)

                stats.parsed_frames += 1
                stats.function_code_counts[func_code] += 1
                stats.unique_source_ips.add(src_ip)

                raw_bytes = bytes(flow.buf[:total_adu_len])
                first_seq, first_fn, seg_cnt = _consume_chunks(flow.chunks, total_adu_len)
                pkt = ModbusPacket(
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
                    start_address=start_addr,
                    quantity=qty,
                    is_mock=False,
                    is_retransmission=False,
                    mbap_length=mbap_len,
                    length_inconsistent=False,
                    decoded_values=values,
                    adus_per_segment=1,
                    byte_count_inconsistent=bc_inconsistent,
                )
                meta = {
                    "first_seq": first_seq,
                    "first_frame_number": first_fn,
                    "end_frame_number": cur_fn,
                    "segment_count": seg_cnt,
                }
                yield pkt, raw_bytes, meta

                # Consume completed ADU from buffer
                del flow.buf[:total_adu_len]
                if not flow.buf:
                    flow.buf_start_ts = None
                else:
                    # Buffer still has bytes from subsequent ADU; timestamp remains segment ts
                    flow.buf_start_ts = timestamp

            if is_fin and (flow.buf or flow.ooo_segments):
                if flow.buf:
                    stats.discarded_partial_adus += 1
                    flow.buf.clear()
                flow.chunks.clear()
                flow.buf_start_ts = None
                flow.ooo_segments.clear()


def stream_pcap_debug(
    pcap_path: str,
    stats: Optional[ParserStats] = None,
    max_tracked_flows: int = 200_000,
) -> Generator[Tuple[ModbusPacket, bytes, dict], None, None]:
    """
    Debug streaming Modbus PCAP parser yielding (packet, raw_adu_bytes, meta).
    meta contains first_seq, first_frame_number, end_frame_number, segment_count.
    """
    return _stream_pcap_core(pcap_path, stats=stats, max_tracked_flows=max_tracked_flows)


def stream_pcap_with_bytes(
    pcap_path: str,
    stats: Optional[ParserStats] = None,
    max_tracked_flows: int = 200_000,
) -> Generator[Tuple[ModbusPacket, bytes], None, None]:
    """
    Streaming Modbus PCAP parser with bounded in-order per-flow byte assembly.
    Yields (packet, raw_adu_bytes) tuples for full byte-level inspection.
    """
    for pkt, raw_bytes, _ in _stream_pcap_core(pcap_path, stats=stats, max_tracked_flows=max_tracked_flows):
        yield pkt, raw_bytes


def stream_pcap(
    pcap_path: str,
    stats: Optional[ParserStats] = None,
    max_tracked_flows: int = 200_000,
) -> Generator[ModbusPacket, None, None]:
    """
    Streaming Modbus PCAP parser with bounded in-order per-flow byte assembly.
    Emits normal ModbusPacket frames and length-inconsistent anomaly frames.
    """
    for pkt, _ in stream_pcap_with_bytes(pcap_path, stats=stats, max_tracked_flows=max_tracked_flows):
        yield pkt
