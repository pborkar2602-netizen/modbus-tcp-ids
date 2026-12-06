"""
Modbus TCP/RTU Streaming Parser.
Workstream: Workstream 2 (Ingestion & Testbed)
Decodes Modbus TCP frames manually using struct over Scapy's streaming PcapReader.
"""

import argparse
import csv
import struct
import sys
from collections import Counter
from dataclasses import dataclass, field
from typing import Generator, List, Optional, Set, Tuple, Union

from scapy.layers.inet import IP, TCP
from scapy.utils import PcapReader

from backend.schemas.contracts import ModbusPacket


# Known limitation per specifications:
# TCP stream reassembly across multiple TCP segments is out of scope for this step.
# Frames split across segment boundaries will be counted as skipped_truncated.


@dataclass
class ParserStats:
    total_packets: int = 0
    port_502_packets: int = 0
    parsed_frames: int = 0
    skipped_non_ip: int = 0
    skipped_non_tcp: int = 0
    skipped_non_502: int = 0
    skipped_empty_tcp_payload: int = 0
    skipped_short_mbap: int = 0
    skipped_bad_protocol_id: int = 0
    skipped_truncated_adu: int = 0
    retransmitted_segments: int = 0
    retransmitted_adus: int = 0
    partial_overlap_segments: int = 0
    flow_table_evictions: int = 0
    # Additional counters for bounded byte assembler (Task C):
    retransmitted_unparsable_segments: int = 0
    discarded_partial_adus: int = 0
    stale_partial_adus: int = 0
    ooo_segments_queued: int = 0
    ooo_segments_reassembled: int = 0
    conflicting_overlap_segments: int = 0
    length_inconsistent_frames: int = 0
    function_code_counts: Counter = field(default_factory=Counter)
    unique_source_ips: Set[str] = field(default_factory=set)

    def print_summary(self):
        print("=" * 60)
        print("MODBUS PCAP PARSER SUMMARY REPORT")
        print("=" * 60)
        print(f"Total Packets Processed:        {self.total_packets}")
        print(f"Port 502 Packets:               {self.port_502_packets}")
        print(f"Successfully Parsed ADU Frames: {self.parsed_frames}")
        print("-" * 60)
        print("Skipped Frames Breakdown:")
        print(f"  - Non-IP Packets:             {self.skipped_non_ip}")
        print(f"  - Non-TCP Packets:            {self.skipped_non_tcp}")
        print(f"  - Non-Port-502 Packets:       {self.skipped_non_502}")
        print(f"  - Empty TCP Payload (Handshake/ACK): {self.skipped_empty_tcp_payload}")
        print(f"  - Short MBAP Header (< 7 bytes):     {self.skipped_short_mbap}")
        print(f"  - Bad Protocol ID (!= 0):            {self.skipped_bad_protocol_id}")
        print(f"  - Truncated ADU / Split Segment:     {self.skipped_truncated_adu}")
        print(f"  - Retransmitted Segments:             {self.retransmitted_segments}")
        print(f"  - Retransmitted ADUs:                 {self.retransmitted_adus}")
        print(f"  - Retransmitted Unparsable Segments:  {self.retransmitted_unparsable_segments}")
        print(f"  - Partial Overlap Segments:           {self.partial_overlap_segments}")
        print(f"  - Discarded Partial ADUs (gap/OOD):   {self.discarded_partial_adus}")
        print(f"  - Out-of-Order Segments Queued:       {self.ooo_segments_queued}")
        print(f"  - Out-of-Order Segments Reassembled:  {self.ooo_segments_reassembled}")
        print(f"  - Conflicting TCP Overlap Segments:   {self.conflicting_overlap_segments}")
        print(f"  - Stale Partial ADUs (> 5s):          {self.stale_partial_adus}")
        print(f"  - Length-Inconsistent Frames:         {self.length_inconsistent_frames}")
        print(f"  - Flow Table Evictions:               {self.flow_table_evictions}")
        print("-" * 60)
        print(f"Unique Source IPs ({len(self.unique_source_ips)}): {sorted(list(self.unique_source_ips))}")
        print("Function Code Distribution:")
        for fc, cnt in sorted(self.function_code_counts.items()):
            desc = "Exception" if fc >= 128 else f"FC {fc:02d}"
            print(f"  - {desc} (code {fc:>3}): {cnt} frames")
        print("=" * 60)


def extract_pdu_address_and_quantity(
    function_code: int, is_request: bool, pdu_data: bytes
) -> Tuple[Optional[int], Optional[int]]:
    """
    Extract starting address and quantity from Modbus request PDU.
    Confirmed layouts from Modbus Application Protocol Specification V1.1b3:
    - FC 01: Section 6.1 (Read Coils) -> Starting Address (2 bytes), Quantity of Coils (2 bytes).
    - FC 02: Section 6.2 (Read Discrete Inputs) -> Starting Address (2 bytes), Quantity of Inputs (2 bytes).
    - FC 03: Section 6.3 (Read Holding Registers) -> Starting Address (2 bytes), Quantity of Registers (2 bytes).
    - FC 04: Section 6.4 (Read Input Registers) -> Starting Address (2 bytes), Quantity of Registers (2 bytes).
    - FC 05: Section 6.5 (Write Single Coil) -> Output Address (2 bytes), Output Value (2 bytes) -> quantity=1.
    - FC 06: Section 6.6 (Write Single Register) -> Register Address (2 bytes), Register Value (2 bytes) -> quantity=1.
    - FC 15: Section 6.11 (Write Multiple Coils) -> Starting Address (2 bytes), Quantity of Outputs (2 bytes).
    - FC 16: Section 6.12 (Write Multiple Registers) -> Starting Address (2 bytes), Quantity of Registers (2 bytes).
    For responses, exception frames (FC >= 128), or unconfirmed layouts (e.g. FC 20, 21, 23, 43),
    returns (None, None).
    """
    if function_code >= 128:
        return None, None

    # Length check: FC (1 byte) + start_addr (2 bytes) + qty/val (2 bytes) = 5 bytes min PDU
    if len(pdu_data) < 5:
        return None, None

    # Modbus Spec V1.1b3 Section 6.5 & 6.6:
    # FC 05 and FC 06 normal responses are an exact echo of the Address and Value in the request
    if function_code in (5, 6):
        start_addr, _ = struct.unpack(">HH", pdu_data[1:5])
        return start_addr, 1

    if not is_request:
        return None, None

    if function_code in (1, 2, 3, 4, 15, 16):
        start_addr, qty = struct.unpack(">HH", pdu_data[1:5])
        return start_addr, qty

    return None, None


def extract_pdu_values_and_byte_count(
    function_code: int, is_request: bool, pdu_data: bytes
) -> Tuple[Optional[List[Union[int, float, bool]]], bool]:
    """
    Extract decoded data values (coils as booleans, registers as 16-bit unsigned ints)
    and verify PDU byte_count field consistency.
    Returns:
        (decoded_values, byte_count_inconsistent)
    Confirmed layouts from Modbus Application Protocol Specification V1.1b3:
    - FC 01/02 Response: Byte Count (1 byte) + Coil Status (N bytes).
    - FC 03/04 Response: Byte Count (1 byte) + Register Values (N*2 bytes).
    - FC 05 Request/Response: Output Address (2 bytes) + Output Value (2 bytes, 0x0000=OFF, 0xFF00=ON).
    - FC 06 Request/Response: Register Address (2 bytes) + Register Value (2 bytes).
    - FC 15 Request: Starting Address (2) + Quantity (2) + Byte Count (1) + Coil Values (N bytes).
    - FC 16 Request: Starting Address (2) + Quantity (2) + Byte Count (1) + Register Values (N*2 bytes).
    - Exception (FC >= 128): Exception Code (1 byte).
    """
    if not pdu_data:
        return None, False

    pdu_len = len(pdu_data)

    # Exceptions
    if function_code >= 128:
        if pdu_len >= 2:
            return [pdu_data[1]], False
        return None, True

    # FC 01 (Read Coils) & FC 02 (Read Discrete Inputs)
    if function_code in (1, 2):
        if is_request:
            return None, False
        # Response: FC(1) + ByteCount(1) + Coils(N)
        if pdu_len < 2:
            return None, True
        byte_count = pdu_data[1]
        if pdu_len < 2 + byte_count:
            return None, True
        coils: List[Union[int, float, bool]] = []
        for b in pdu_data[2 : 2 + byte_count]:
            for bit_idx in range(8):
                coils.append(bool((b >> bit_idx) & 1))
        return coils, False

    # FC 03 (Read Holding Registers) & FC 04 (Read Input Registers)
    if function_code in (3, 4):
        if is_request:
            return None, False
        # Response: FC(1) + ByteCount(1) + Registers(N*2)
        if pdu_len < 2:
            return None, True
        byte_count = pdu_data[1]
        if byte_count % 2 != 0 or pdu_len < 2 + byte_count:
            return None, True
        num_regs = byte_count // 2
        regs: List[Union[int, float, bool]] = []
        for i in range(num_regs):
            val = struct.unpack(">H", pdu_data[2 + 2 * i : 4 + 2 * i])[0]
            regs.append(val)
        return regs, False

    # FC 05 (Write Single Coil)
    if function_code == 5:
        if pdu_len < 5:
            return None, True
        val_raw = struct.unpack(">H", pdu_data[3:5])[0]
        # In Modbus spec: 0x0000 = False, 0xFF00 = True. Any other value is non-standard.
        is_on = (val_raw == 0xFF00)
        return [is_on], False

    # FC 06 (Write Single Register)
    if function_code == 6:
        if pdu_len < 5:
            return None, True
        val_raw = struct.unpack(">H", pdu_data[3:5])[0]
        return [val_raw], False

    # FC 15 (Write Multiple Coils)
    if function_code == 15:
        if not is_request:
            return None, False
        # Request: FC(1) + Addr(2) + Qty(2) + ByteCount(1) + Values(N)
        if pdu_len < 6:
            return None, True
        qty = struct.unpack(">H", pdu_data[3:5])[0]
        byte_count = pdu_data[5]
        expected_bytes = (qty + 7) // 8
        if byte_count != expected_bytes or pdu_len < 6 + byte_count:
            return None, True
        coils = []
        for b in pdu_data[6 : 6 + byte_count]:
            for bit_idx in range(8):
                if len(coils) < qty:
                    coils.append(bool((b >> bit_idx) & 1))
        return coils, False

    # FC 16 (Write Multiple Registers)
    if function_code == 16:
        if not is_request:
            return None, False
        # Request: FC(1) + Addr(2) + Qty(2) + ByteCount(1) + Values(N*2)
        if pdu_len < 6:
            return None, True
        qty = struct.unpack(">H", pdu_data[3:5])[0]
        byte_count = pdu_data[5]
        expected_bytes = qty * 2
        if byte_count != expected_bytes or pdu_len < 6 + byte_count:
            return None, True
        regs = []
        for i in range(qty):
            val = struct.unpack(">H", pdu_data[6 + 2 * i : 8 + 2 * i])[0]
            regs.append(val)
        return regs, False

    return None, False


def parse_tcp_payload(
    payload: bytes,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    pkt_time: float,
    stats: ParserStats,
) -> Generator[ModbusPacket, None, None]:
    """
    Decodes one or more Modbus ADUs from a TCP payload using the MBAP length field.
    Assumption: dst_port == 502 indicates a client request; src_port == 502 indicates server response.
    """
    offset = 0
    payload_len = len(payload)

    # State assumption clearly documented:
    is_request = (dst_port == 502)

    while offset < payload_len:
        # Require at least 7 bytes for MBAP header
        if payload_len - offset < 7:
            stats.skipped_short_mbap += 1
            break

        tx_id, proto_id, mbap_len, unit_id = struct.unpack(">HHHB", payload[offset : offset + 7])

        # Require protocol_id == 0 (Modbus protocol identifier)
        if proto_id != 0:
            stats.skipped_bad_protocol_id += 1
            break

        # mbap_len counts bytes following length field: unit_id (1 byte) + PDU (N bytes)
        # Total ADU length = 6 header bytes (tx_id, proto_id, len) + mbap_len
        total_adu_len = 6 + mbap_len

        if payload_len - offset < total_adu_len:
            # Frame is truncated or fragmented across TCP segment
            stats.skipped_truncated_adu += 1
            break

        # Extract PDU bytes
        pdu = payload[offset + 7 : offset + total_adu_len]
        if not pdu:
            stats.skipped_short_mbap += 1
            break

        function_code = pdu[0]
        is_exception = (function_code >= 128)

        start_address, quantity = extract_pdu_address_and_quantity(
            function_code, is_request, pdu
        )

        packet_obj = ModbusPacket(
            timestamp=pkt_time,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            transaction_id=tx_id,
            unit_id=unit_id,
            function_code=function_code,
            is_request=is_request,
            is_exception=is_exception,
            payload_len=len(pdu),
            start_address=start_address,
            quantity=quantity,
            is_mock=False,
        )

        stats.parsed_frames += 1
        stats.function_code_counts[function_code] += 1
        stats.unique_source_ips.add(src_ip)

        yield packet_obj

        offset += total_adu_len


def stream_pcap_scapy(
    pcap_path: str, stats: Optional[ParserStats] = None
) -> Generator[ModbusPacket, None, None]:
    """
    Reference streaming parser using Scapy's PcapReader.
    Kept as the reference path; does not strip Ethernet trailer zero-padding.
    """
    if stats is None:
        stats = ParserStats()

    with PcapReader(pcap_path) as reader:
        for pkt in reader:
            stats.total_packets += 1

            if not pkt.haslayer(IP):
                stats.skipped_non_ip += 1
                continue

            ip_layer = pkt[IP]
            if not pkt.haslayer(TCP):
                stats.skipped_non_tcp += 1
                continue

            tcp_layer = pkt[TCP]
            src_port = tcp_layer.sport
            dst_port = tcp_layer.dport

            if src_port != 502 and dst_port != 502:
                stats.skipped_non_502 += 1
                continue

            stats.port_502_packets += 1

            payload = bytes(tcp_layer.payload)
            if not payload:
                stats.skipped_empty_tcp_payload += 1
                continue

            pkt_time = float(pkt.time)
            yield from parse_tcp_payload(
                payload=payload,
                src_ip=ip_layer.src,
                dst_ip=ip_layer.dst,
                src_port=src_port,
                dst_port=dst_port,
                pkt_time=pkt_time,
                stats=stats,
            )


def stream_pcap(
    pcap_path: str, stats: Optional[ParserStats] = None, reader: str = "assembler"
) -> Generator[ModbusPacket, None, None]:
    """
    Streams ModbusPacket frames from a PCAP file.
    Default reader: 'assembler' (bounded in-order per-flow byte assembler).
    Legacy reader: 'fast' or 'fast_v1' (single-segment fast reader).
    Reference reader: 'scapy' (Scapy-based reference path).
    """
    if reader in ("assembler", "fast"):
        from backend.parser.assembler import stream_pcap as assembler_stream
        return assembler_stream(pcap_path, stats=stats)
    elif reader == "fast_v1":
        from backend.parser.fast_reader import stream_pcap as fast_stream
        return fast_stream(pcap_path, stats=stats)
    elif reader == "scapy":
        return stream_pcap_scapy(pcap_path, stats=stats)
    else:
        raise ValueError(
            f"Unknown reader '{reader}'. Must be 'assembler', 'fast', 'fast_v1', or 'scapy'."
        )


def export_to_csv(packets: Generator[ModbusPacket, None, None], out_csv: str) -> int:
    """Exports parsed ModbusPacket objects to CSV."""
    import json
    fieldnames = [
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
        "is_retransmission",
        "mbap_length",
        "length_inconsistent",
        "decoded_values",
        "adus_per_segment",
        "byte_count_inconsistent",
    ]
    count = 0
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames)
        writer.writeheader()
        for p in packets:
            row = p.model_dump(exclude={"is_mock"})
            if row.get("decoded_values") is not None:
                row["decoded_values"] = json.dumps(row["decoded_values"])
            else:
                row["decoded_values"] = ""
            writer.writerow(row)
            count += 1
    return count


def main():
    parser = argparse.ArgumentParser(description="Streaming Modbus TCP/RTU PCAP Parser")
    parser.add_argument("pcap_file", help="Path to input .pcap file")
    parser.add_argument("--out", "-o", help="Optional path to output CSV file", default=None)
    parser.add_argument(
        "--reader",
        choices=["assembler", "fast", "fast_v1", "scapy"],
        default="assembler",
        help="PCAP parser engine: 'assembler' (bounded byte assembler), 'fast_v1' (single-segment), or 'scapy'. Default: assembler",
    )
    args = parser.parse_args()

    stats = ParserStats()

    if args.out:
        parsed_generator = stream_pcap(args.pcap_file, stats=stats, reader=args.reader)
        count = export_to_csv(parsed_generator, args.out)
        stats.print_summary()
        print(f"\nSuccessfully wrote {count} records to {args.out}")
    else:
        for _ in stream_pcap(args.pcap_file, stats=stats, reader=args.reader):
            pass
        stats.print_summary()


if __name__ == "__main__":
    main()
