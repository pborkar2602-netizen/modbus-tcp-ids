"""Parser package exports."""
from backend.parser.fast_reader import stream_pcap as stream_pcap_fast_v1
from backend.parser.assembler import (
    stream_pcap as stream_pcap_assembler,
    stream_pcap_with_bytes,
)
from backend.parser.modbus_parser import (
    stream_pcap as stream_pcap_scapy,
    parse_tcp_payload,
    ParserStats,
)

# Production default: bounded in-order per-flow byte assembler
stream_pcap = stream_pcap_assembler
stream_pcap_fast = stream_pcap_assembler

__all__ = [
    "stream_pcap",
    "stream_pcap_assembler",
    "stream_pcap_with_bytes",
    "stream_pcap_fast",
    "stream_pcap_fast_v1",
    "stream_pcap_scapy",
    "parse_tcp_payload",
    "ParserStats",
]
