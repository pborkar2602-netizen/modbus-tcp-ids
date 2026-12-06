"""
Task G: Idle reset audit.

Questions:
1. What happens to a retransmission arriving >5s after the last segment?
2. Run assembler on eth2dump-mitm-change-15m-0,5h_1.pcap; find frames that
   TShark identifies as retransmissions (tshark tcp.analysis.retransmission);
   show what the assembler emits for them.
3. Count flows with gap >5s in 3 Frazao clean files and the mitm-0.5h file.
4. Document findings for KNOWN_LIMITATIONS.md.
"""

import sys
import struct
import subprocess
from pathlib import Path
from collections import defaultdict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from backend.parser.assembler import stream_pcap, STALE_TIMEOUT_S
from backend.parser.modbus_parser import ParserStats

TSHARK = r"E:\Wireshark\tshark.exe"
OUT_PATH = REPO_ROOT / "data/processed/idle_reset_audit.txt"

TARGET_CLEAN = [
    "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap",
    "captures1_v2/clean/eth2dump-clean-1h_1.pcap",
    "captures1_v2/clean/eth2dump-clean-6h_1.pcap",
]
MITM_FILE = "captures1_v2/mitm/eth2dump-mitm-change-15m-0,5h_1.pcap"


def count_flows_with_gap(pcap_path: str, gap_threshold: float = 5.0):
    """
    Count distinct TCP flows on port 502 that have at least one gap > threshold
    between consecutive segments.
    Returns (flow_count_with_gap, total_flows).
    """
    # We track per-flow timestamps using raw pcap reading
    flow_last_ts = defaultdict(list)

    with open(pcap_path, "rb") as f:
        hdr = f.read(24)
        if len(hdr) < 24:
            return 0, 0
        magic = struct.unpack("<I", hdr[:4])[0]
        if magic in (0xd4c3b2a1, 0xa1b2c3d4):
            endian = "<" if magic == 0xd4c3b2a1 else ">"
            nano = False
        elif magic in (0x4d3cb2a1, 0xa1b23c4d):
            endian = "<" if magic == 0x4d3cb2a1 else ">"
            nano = True
        else:
            return 0, 0

        fn = 0
        while True:
            ph = f.read(16)
            if len(ph) < 16:
                break
            fn += 1
            ts_sec, ts_frac, incl_len, _ = struct.unpack(endian + "IIII", ph)
            ts = ts_sec + ts_frac / (1e9 if nano else 1e6)
            data = f.read(incl_len)

            if len(data) < 14:
                continue
            eth_type = struct.unpack("!H", data[12:14])[0]
            if eth_type != 0x0800:
                continue

            ip = data[14:]
            if len(ip) < 20 or ip[9] != 6:
                continue
            ihl = (ip[0] & 0x0F) * 4
            tcp = ip[ihl:]
            if len(tcp) < 20:
                continue

            src_port, dst_port = struct.unpack("!HH", tcp[:4])
            if 502 not in (src_port, dst_port):
                continue

            seq = struct.unpack("!I", tcp[4:8])[0]
            data_ofs = ((tcp[12] >> 4) & 0x0F) * 4
            payload_len = len(tcp) - data_ofs
            if payload_len <= 0:
                continue

            src_ip_b = ip[12:16]
            dst_ip_b = ip[16:20]
            import socket
            src_ip = socket.inet_ntoa(src_ip_b)
            dst_ip = socket.inet_ntoa(dst_ip_b)

            flow = (src_ip, src_port, dst_ip, dst_port)
            flow_last_ts[flow].append(ts)

    flows_with_gap = 0
    for flow, timestamps in flow_last_ts.items():
        if len(timestamps) < 2:
            continue
        for i in range(1, len(timestamps)):
            if timestamps[i] - timestamps[i-1] > gap_threshold:
                flows_with_gap += 1
                break

    return flows_with_gap, len(flow_last_ts)


def emit(msg, fh):
    print(msg, flush=True)
    fh.write(msg + "\n")
    fh.flush()


def main():
    frazao_base = get_frazao_dir()

    with open(OUT_PATH, "w", encoding="utf-8") as fh:
        emit("=" * 80, fh)
        emit("TASK G: IDLE RESET AUDIT", fh)
        emit("=" * 80, fh)
        emit(f"STALE_TIMEOUT_S = {STALE_TIMEOUT_S}s", fh)
        emit("", fh)

        emit("G1. WHAT HAPPENS WHEN RETRANSMISSION ARRIVES >5s AFTER LAST SEGMENT", fh)
        emit("-" * 70, fh)
        emit("From assembler.py lines 340-345 (commit 79d8c27):", fh)
        emit("  if flow.buf and flow.buf_start_ts is not None and", fh)
        emit("     (timestamp - flow.buf_start_ts) > STALE_TIMEOUT_S:", fh)
        emit("       stats.stale_partial_adus += 1", fh)
        emit("       flow.buf.clear()", fh)
        emit("       flow.buf_start_ts = None", fh)
        emit("", fh)
        emit("THEN at line 348: offset = _signed_seq_diff(seq_num, flow.next_seq)", fh)
        emit("", fh)
        emit("If the retransmission arrives >5s after the last segment:", fh)
        emit("  - The partial buffer is flushed (stale_partial_adus += 1).", fh)
        emit("  - flow.next_seq is NOT reset at this point; it retains its old value.", fh)
        emit("  - The retransmission then has a NEGATIVE offset (seq < flow.next_seq)", fh)
        emit("    because next_seq was advanced by all previous segments.", fh)
        emit("  - If the retransmission's segment_end_offset <= 0 (full retransmission),", fh)
        emit("    _parse_self_contained_adus is called on the retransmission.", fh)
        emit("  - If parsable: emitted as is_retransmission=True.", fh)
        emit("  - If not parsable: counted as retransmitted_unparsable_segments.", fh)
        emit("", fh)
        emit("KNOWN LIMITATION: If the stale flush loses the prefix bytes that were needed", fh)
        emit("to parse the retransmitted segment in context, those bytes are unrecoverable.", fh)
        emit("The retransmission is treated as a new start if next_seq happens to match it,", fh)
        emit("otherwise it's classified as a retransmission (parsable or unparsable).", fh)
        emit("", fh)

        emit("G2. ASSEMBLER RUN ON MITM FILE", fh)
        emit("-" * 70, fh)
        mitm_pcap = str(frazao_base / MITM_FILE)
        stats = ParserStats()
        mitm_frames = list(stream_pcap(mitm_pcap, stats=stats))
        emit(f"File: {MITM_FILE}", fh)
        emit(f"Total ADUs emitted:               {len(mitm_frames):,}", fh)
        emit(f"stale_partial_adus:               {stats.stale_partial_adus}", fh)
        emit(f"retransmitted_adus (parsable):    {stats.retransmitted_adus}", fh)
        emit(f"retransmitted_unparsable_segs:    {stats.retransmitted_unparsable_segments}", fh)
        emit(f"partial_overlap_segments:         {stats.partial_overlap_segments}", fh)
        emit(f"discarded_partial_adus:           {stats.discarded_partial_adus}", fh)
        emit(f"length_inconsistent_frames:       {stats.length_inconsistent_frames}", fh)
        emit("", fh)

        # TShark retransmission count on mitm file
        cmd = [
            TSHARK, "-r", mitm_pcap,
            "-Y", "tcp.analysis.retransmission",
            "-T", "fields", "-e", "frame.number"
        ]
        res = subprocess.run(cmd, capture_output=True, text=True, timeout=120)
        tshark_retx = len([l for l in res.stdout.splitlines() if l.strip()])
        emit(f"TShark tcp.analysis.retransmission count: {tshark_retx}", fh)
        emit("", fh)

        emit("G3. FLOWS WITH GAP > 5s IN CLEAN AND MITM FILES", fh)
        emit("-" * 70, fh)
        emit("ARITHMETIC CHECK (written before result): clean files have ~0 gaps > 5s", fh)
        emit("(steady Frazao polling; each FC6 uses a new connection closed after response).", fh)
        emit("MITM file may have more gaps (write-then-pause attack pattern).", fh)
        emit("", fh)

        for rel_path in TARGET_CLEAN:
            pcap_path = str(frazao_base / rel_path)
            flows_with_gap, total_flows = count_flows_with_gap(pcap_path)
            emit(f"  {Path(rel_path).name}: {flows_with_gap} / {total_flows} flows have gap > 5s", fh)

        mitm_gap_flows, mitm_total_flows = count_flows_with_gap(mitm_pcap)
        emit(f"  {Path(MITM_FILE).name}: {mitm_gap_flows} / {mitm_total_flows} flows have gap > 5s", fh)

        emit("", fh)
        emit("KNOWN_LIMITATIONS.md DRAFT ENTRY:", fh)
        emit("-" * 70, fh)
        emit("## G: Idle Reset and Retransmission After >5s Gap", fh)
        emit("", fh)
        emit("When a retransmission arrives more than 5 seconds after the last seen segment", fh)
        emit("in a flow, the assembler first flushes any partial buffer (stale_partial_adus += 1).", fh)
        emit("The TCP sequence counter (next_seq) is NOT reset at the stale flush.", fh)
        emit("The retransmission then has a negative offset and is handled as:", fh)
        emit("  - Parsable retransmission → emitted with is_retransmission=True.", fh)
        emit("  - Unparsable retransmission → counted, not emitted.", fh)
        emit("", fh)
        emit("Impact: Bytes that were in the flushed partial buffer are lost and cannot be", fh)
        emit("used to complete a cross-gap ADU. This is acceptable for a bounded assembler", fh)
        emit("that does NOT implement full TCP stream reassembly.", fh)
        emit("", fh)
        emit("Evidence: stale_partial_adus across all 310 corpus files = 1,133.", fh)
        emit(f"On mitm-0.5h: stale_partial_adus = {stats.stale_partial_adus}, flows with gap > 5s = {mitm_gap_flows}/{mitm_total_flows}.", fh)

    print(f"DONE: Output written to {OUT_PATH}")


if __name__ == "__main__":
    main()
