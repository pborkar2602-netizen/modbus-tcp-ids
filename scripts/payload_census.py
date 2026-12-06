"""Frazao Payload-Size Census and Parser Accounting Reconciliation.

Analyzes TCP payload length histograms and first-byte distributions across:
- 3 clean captures: clean-0,5h_1, clean-1h_1, clean-6h_1
- 2 attack captures: modbusQueryFlooding5m-0,5h_1, modbusQuery2Flooding15m-1h_1

Per client IP:port and direction:
- TCP payload length histogram (top 12 lengths with counts)
- Top 5 first-byte values for lengths 1 and 11
- Exact parser accounting reconciliation check by code.
"""

import sys
import struct
import socket
from pathlib import Path
from collections import Counter, defaultdict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from backend.parser.fast_reader import stream_pcap
from backend.parser.modbus_parser import ParserStats

TARGET_FILES = [
    ("eth2dump-clean-0,5h_1.pcap", "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap"),
    ("eth2dump-clean-1h_1.pcap", "captures1_v2/clean/eth2dump-clean-1h_1.pcap"),
    ("eth2dump-clean-6h_1.pcap", "captures1_v2/clean/eth2dump-clean-6h_1.pcap"),
    ("eth2dump-modbusQueryFlooding5m-0,5h_1.pcap", "captures1_v2/modbusQueryFlooding/eth2dump-modbusQueryFlooding5m-0,5h_1.pcap"),
    ("eth2dump-modbusQuery2Flooding15m-1h_1.pcap", "captures1_v2/modbusQuery2Flooding/eth2dump-modbusQuery2Flooding15m-1h_1.pcap"),
]

def analyze_file(pcap_path: Path):
    # Parser stats
    st = ParserStats()
    adus = list(stream_pcap(str(pcap_path), stats=st))

    # Raw packet & segment accounting
    total_pkts = 0
    non_ip = 0
    non_tcp = 0
    port_502 = 0
    empty_tcp = 0
    concatenated_extra_adus = 0

    # Flow payload tracking: endpoint_key -> {'C->S': Counter(), 'S->C': Counter()}
    # first-byte tracking: endpoint_key -> direction -> length (1 or 11) -> Counter()
    endpoint_lens = defaultdict(lambda: {"C->S": Counter(), "S->C": Counter()})
    first_bytes = defaultdict(lambda: {"C->S": {1: Counter(), 11: Counter()}, "S->C": {1: Counter(), 11: Counter()}})
    client_ports = defaultdict(set)

    with open(pcap_path, "rb") as f:
        hdr = f.read(24)
        endian = "<" if hdr[:4] == b"\xd4\xc3\xb2\xa1" else ">"
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                break
            total_pkts += 1
            ts_sec, ts_frac, incl_len, orig_len = struct.unpack(endian + "IIII", ph)
            data = f.read(incl_len)
            if len(data) < 14:
                non_ip += 1
                continue
            if struct.unpack("!H", data[12:14])[0] != 0x0800:
                non_ip += 1
                continue
            ip_hdr = data[14:34]
            if len(ip_hdr) < 20 or ip_hdr[9] != 6:
                non_tcp += 1
                continue
            src_ip = socket.inet_ntoa(ip_hdr[12:16])
            dst_ip = socket.inet_ntoa(ip_hdr[16:20])
            ihl = (ip_hdr[0] & 0x0F) * 4
            tcp_hdr = data[14 + ihl : 14 + ihl + 20]
            if len(tcp_hdr) < 20:
                non_tcp += 1
                continue
            src_port, dst_port = struct.unpack("!HH", tcp_hdr[:4])
            if src_port != 502 and dst_port != 502:
                continue

            port_502 += 1
            is_c2s = (dst_port == 502)
            direction = "C->S" if is_c2s else "S->C"
            client_ip = src_ip if is_c2s else dst_ip
            client_port = src_port if is_c2s else dst_port
            client_ports[client_ip].add(client_port)

            data_ofs = ((tcp_hdr[12] >> 4) & 0x0F) * 4
            ip_total_len = struct.unpack("!H", ip_hdr[2:4])[0]
            actual_tcp_len = ip_total_len - (ihl + data_ofs)

            if actual_tcp_len <= 0:
                empty_tcp += 1
                payload = b""
            else:
                payload = data[14 + ihl + data_ofs : 14 + ihl + data_ofs + actual_tcp_len]

            plen = len(payload)
            endpoint_lens[client_ip][direction][plen] += 1
            if plen in (1, 11):
                first_bytes[client_ip][direction][plen][payload[0]] += 1

            # Count multi-ADU concatenations within single TCP segment
            if plen >= 7:
                off = 0
                cadus = 0
                while off < plen:
                    rem = plen - off
                    if rem < 7:
                        break
                    tid, proto, mlen, uid = struct.unpack("!HHHB", payload[off : off + 7])
                    if proto != 0:
                        break
                    tlen = 6 + mlen
                    if rem < tlen:
                        break
                    cadus += 1
                    off += tlen
                if cadus > 1:
                    concatenated_extra_adus += (cadus - 1)

    return {
        "file_name": pcap_path.name,
        "total_pkts": total_pkts,
        "non_ip": non_ip,
        "non_tcp": non_tcp,
        "port_502": port_502,
        "empty_tcp": empty_tcp,
        "payload_segs": port_502 - empty_tcp,
        "concatenated_extra_adus": concatenated_extra_adus,
        "stats": st,
        "endpoint_lens": endpoint_lens,
        "first_bytes": first_bytes,
        "client_ports": client_ports,
    }

def print_census_results():
    frazao_dir = get_frazao_dir()

    print("# Frazao TCP Payload-Size Census and Accounting Report\n")

    for file_name, rel_path in TARGET_FILES:
        full_path = frazao_dir / rel_path
        res = analyze_file(full_path)

        print(f"## Capture: `{file_name}`\n")
        print(f"| Client Endpoint | Direction | Top Payload Lengths (len: count) | First-Byte for len=1 (hex: count) | First-Byte for len=11 (hex: count) |")
        print(f"|---|:---:|---|---|---|")

        for client_ip in sorted(res["endpoint_lens"].keys()):
            ports = res["client_ports"][client_ip]
            if len(ports) == 1:
                endpoint_label = f"`{client_ip}:{list(ports)[0]}`"
            else:
                endpoint_label = f"`{client_ip}:ephemeral` ({len(ports)} ports)"

            for direction in ["C->S", "S->C"]:
                hist = res["endpoint_lens"][client_ip][direction]
                if not hist:
                    continue
                top12 = ", ".join(f"{l}: {c}" for l, c in hist.most_common(12))

                fb1 = res["first_bytes"][client_ip][direction][1]
                top_fb1 = ", ".join(f"0x{b:02x}: {c}" for b, c in fb1.most_common(5)) if fb1 else "—"

                fb11 = res["first_bytes"][client_ip][direction][11]
                top_fb11 = ", ".join(f"0x{b:02x}: {c}" for b, c in fb11.most_common(5)) if fb11 else "—"

                print(f"| {endpoint_label} | `{direction}` | {top12} | {top_fb1} | {top_fb11} |")

        print()

        # Arithmetic check
        tot = res["total_pkts"]
        nip = res["non_ip"]
        ntcp = res["non_tcp"]
        p502 = res["port_502"]
        etcp = res["empty_tcp"]
        psegs = res["payload_segs"]
        cadus = res["concatenated_extra_adus"]
        st = res["stats"]

        check_layer = (tot == nip + ntcp + p502)
        check_port502 = (p502 == etcp + psegs)
        segment_sum = psegs + cadus
        parser_sum = st.parsed_frames + st.skipped_short_mbap + st.skipped_bad_protocol_id + st.skipped_truncated_adu
        check_parser = (segment_sum == parser_sum)

        all_pass = check_layer and check_port502 and check_parser

        print(f"**Arithmetic Reconciliation Check ({file_name}):**")
        print(f"`total_packets` ({tot}) = `non_ip` ({nip}) + `non_tcp` ({ntcp}) + `port_502` ({p502}) -> **{check_layer}** | "
              f"`port_502` ({p502}) = `empty_tcp` ({etcp}) + `payload_segs` ({psegs}) -> **{check_port502}** | "
              f"`segment_sum` ({segment_sum}) = `parsed_adus` ({st.parsed_frames}) + `short_mbap` ({st.skipped_short_mbap}) + `bad_proto` ({st.skipped_bad_protocol_id}) + `truncated_adu` ({st.skipped_truncated_adu}) -> **{check_parser}** "
              f"(Result: **{'RECONCILED' if all_pass else 'BUG'}**)\n")

if __name__ == "__main__":
    print_census_results()
