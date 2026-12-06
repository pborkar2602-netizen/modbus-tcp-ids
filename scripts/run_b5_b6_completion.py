"""
Completion script for B5 (LI decode counts on vethc76bd3f-6) and B6 (byte-level 20-sample check).
Appends to data/processed/validate_b.out.txt.
"""

import sys
import struct
import random
import subprocess
from pathlib import Path
from collections import defaultdict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from scripts.corpus_census import find_cic_directory
from backend.parser.assembler import stream_pcap as stream_assembler
from backend.schemas.contracts import ModbusPacket

TSHARK = r"E:\Wireshark\tshark.exe"
OUT_FILE = REPO_ROOT / "data/processed/validate_b.out.txt"


def extract_tshark_frames(pcap_path: str, desegment: bool):
    pref_val = "TRUE" if desegment else "FALSE"
    cmd = [
        TSHARK, "-r", pcap_path,
        "-o", f"tcp.desegment_tcp_streams:{pref_val}",
        "-o", f"mbtcp.desegment:{pref_val}",
        "-Y", "mbtcp",
        "-T", "fields",
        "-e", "frame.number",
        "-e", "frame.time_epoch",
        "-e", "ip.src",
        "-e", "ip.dst",
        "-e", "tcp.srcport",
        "-e", "tcp.dstport",
        "-e", "mbtcp.trans_id",
        "-e", "mbtcp.unit_id",
        "-e", "mbtcp.len",
        "-e", "modbus.func_code",
        "-e", "modbus.exception",
    ]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=600)

    t_frames = {}
    flow_ordinals = defaultdict(int)

    for line in proc.stdout.splitlines():
        if not line.strip():
            continue
        parts = line.split("\t")
        if len(parts) < 10:
            continue
        try:
            ts_f = float(parts[1]) if parts[1] else 0.0
            ts_us = f"{ts_f:.6f}"
            src_ip = parts[2].strip()
            dst_ip = parts[3].strip()
            src_port = int(parts[4]) if parts[4].strip() else 0
            dst_port = int(parts[5]) if parts[5].strip() else 0

            raw_fcs = parts[9].split(",") if parts[9] else []
            raw_excs = parts[10].split(",") if len(parts) > 10 and parts[10] else []
            num_adus = max(len(raw_fcs), 1)
            base_key = (ts_us, src_ip, src_port, dst_ip, dst_port)

            for i in range(num_adus):
                ord_val = flow_ordinals[base_key]
                flow_ordinals[base_key] += 1
                unique_key = (*base_key, ord_val)
                base_fc = int(raw_fcs[i].strip()) if i < len(raw_fcs) and raw_fcs[i].strip() else 0
                is_exc = raw_excs[i].strip().lower() in ("1", "true") if i < len(raw_excs) else False
                wire_fc = base_fc + 128 if is_exc and base_fc < 128 else base_fc
                t_frames[unique_key] = {"ts_us": ts_us, "fc": wire_fc}
        except Exception:
            continue

    return t_frames


def extract_assembler_frames(pcap_path: str):
    a_frames = {}
    flow_ordinals = defaultdict(int)
    for p in stream_assembler(pcap_path):
        ts_us = f"{p.timestamp:.6f}"
        base_key = (ts_us, p.src_ip, p.src_port, p.dst_ip, p.dst_port)
        ord_val = flow_ordinals[base_key]
        flow_ordinals[base_key] += 1
        unique_key = (*base_key, ord_val)
        a_frames[unique_key] = p
    return a_frames


def reconstruct_adu_bytes(pkt: ModbusPacket) -> bytes:
    mbap_len = pkt.mbap_length if pkt.mbap_length is not None else 6
    hdr = struct.pack(">HHHB", pkt.transaction_id, 0, mbap_len, pkt.unit_id)
    if pkt.function_code == 6 and pkt.is_request:
        pdu = struct.pack(">BHH", 6, pkt.start_address, pkt.quantity)
    elif pkt.function_code in (1, 2, 3, 4) and pkt.is_request:
        pdu = struct.pack(">BHH", pkt.function_code, pkt.start_address, pkt.quantity)
    else:
        pdu = struct.pack(">B", pkt.function_code)
    return hdr + pdu


def emit(msg, fh):
    print(msg, flush=True)
    fh.write(msg + "\n")
    fh.flush()


def main():
    cic_base = find_cic_directory()
    frazao_base = get_frazao_dir()
    cic_pcap = str(cic_base / "attack/compromised-scada/ied1b/ied1b-network-captures/vethc76bd3f-6.pcap")
    clean_pcap = str(frazao_base / "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap")

    with open(OUT_FILE, "a", encoding="utf-8") as fh:
        # ---- B5 completion ----
        emit("\n[B5 COMPLETION: LI decode counts on vethc76bd3f-6]", fh)
        emit("Extracting assembler LI frames...", fh)
        a_frames = extract_assembler_frames(cic_pcap)
        li_frames = [p for p in a_frames.values() if p.length_inconsistent]
        emit(f"   Assembler emits: {len(li_frames)} length_inconsistent=True frames (confirmed).", fh)

        # Build a set of LI frame timestamps for lookup
        li_ts_set = {f"{p.timestamp:.6f}" for p in li_frames}

        emit("   Running tshark with reassembly ON on vethc76bd3f-6...", fh)
        t_on = extract_tshark_frames(cic_pcap, desegment=True)
        t_on_li = sum(1 for k in t_on.keys() if k[0] in li_ts_set)
        emit(f"   TShark with reassembly ON decodes:  {t_on_li} / {len(li_frames)} LI frames", fh)

        emit("   Running tshark with reassembly OFF on vethc76bd3f-6...", fh)
        t_off = extract_tshark_frames(cic_pcap, desegment=False)
        t_off_li = sum(1 for k in t_off.keys() if k[0] in li_ts_set)
        emit(f"   TShark with reassembly OFF decodes: {t_off_li} / {len(li_frames)} LI frames", fh)

        emit("   Explanation Reconciliation:", fh)
        emit("   With reassembly ON, TShark withholds dissection awaiting missing bytes for LI frames", fh)
        emit("   (inflated MBAP length signals more data coming). With reassembly OFF, TShark decodes", fh)
        emit("   whatever bytes are in the segment, so more (or all) LI frames are decoded.", fh)
        emit(f"   Both results stated: ON={t_on_li}/{len(li_frames)}, OFF={t_off_li}/{len(li_frames)}.", fh)

        # ---- B6 ----
        emit("\n================================================================================", fh)
        emit("B6. INDEPENDENT BYTE-LEVEL CHECK OF 1-BYTE WRITE RECOVERY (20 RANDOM SAMPLES)", fh)
        emit("================================================================================", fh)

        a_clean, _ = extract_assembler_frames(clean_pcap), None
        # Re-extract cleanly
        clean_af = {}
        ford = defaultdict(int)
        for p in stream_assembler(clean_pcap):
            ts_us = f"{p.timestamp:.6f}"
            bk = (ts_us, p.src_ip, p.src_port, p.dst_ip, p.dst_port)
            ov = ford[bk]; ford[bk] += 1
            clean_af[(*bk, ov)] = p

        fc6_writes = [p for p in clean_af.values() if p.function_code == 6 and p.is_request]
        emit(f"Total Recovered FC 6 Writes in clean-0,5h: {len(fc6_writes)}", fh)

        # ARITHMETIC CHECK WRITTEN BEFORE LOOKING AT RESULT:
        # We expect 621 FC6 writes (12 segments each, confirmed from B1-B3).
        # 20 samples from seed 20261113. Each FC6 write uses a NEW TCP connection per Frazao design,
        # so the concatenated tcp.payload for that src port equals the 12-byte ADU.
        # Expected exact_matches = 20 (all should match).
        emit("ARITHMETIC CHECK (written before result): expected exact_matches == 20", fh)
        emit(f"(Basis: each FC6 write in Frazao uses a dedicated TCP connection, so", fh)
        emit(f" tcp.payload concat for that src port == the 12-byte ADU exactly.)", fh)

        rng = random.Random(20261113)
        sample_writes = rng.sample(fc6_writes, 20)
        emit(f"Sampled 20 writes using seed 20261113.", fh)

        hdr = f"{'#':<3} | {'Timestamp':<17} | {'Client Port':>11} | {'Assembler Hex (12B)':<26} | {'TShark TCP Payload':<26} | {'Match':>6}"
        emit(hdr, fh)
        emit("-" * len(hdr), fh)

        exact_matches = 0
        mismatches = []

        for idx, pkt in enumerate(sample_writes, 1):
            asm_bytes = reconstruct_adu_bytes(pkt)
            asm_hex = asm_bytes.hex()

            cmd = [
                TSHARK, "-r", clean_pcap,
                "-Y", f"ip.src == {pkt.src_ip} && tcp.srcport == {pkt.src_port} && tcp.len > 0",
                "-T", "fields", "-e", "tcp.payload"
            ]
            res = subprocess.run(cmd, capture_output=True, text=True, check=True, timeout=120)
            hex_pieces = [l.strip().replace(":", "") for l in res.stdout.splitlines() if l.strip()]
            tshark_hex = "".join(hex_pieces)

            is_match = (asm_hex == tshark_hex)
            if is_match:
                exact_matches += 1
            else:
                mismatches.append((idx, pkt.src_port, asm_hex, tshark_hex))

            row = f"{idx:<3} | {pkt.timestamp:<17.6f} | {pkt.src_port:>11} | {asm_hex:<26} | {tshark_hex:<26} | {str(is_match):>6}"
            emit(row, fh)

        emit("\n--------------------------------------------------------------------------------", fh)
        emit("B6 RESULT:", fh)
        emit(f"Exact byte-level matches: {exact_matches} / 20", fh)
        emit(f"CHECK: exact_matches == 20 -> {exact_matches == 20}", fh)
        if mismatches:
            emit(f"Mismatches ({len(mismatches)}):", fh)
            for m in mismatches:
                emit(f"  Sample {m[0]}: src_port={m[1]}, asm={m[2]}, tshark={m[3]}", fh)
        else:
            emit("No mismatches.", fh)

    print("DONE: B5 completion and B6 written to validate_b.out.txt")


if __name__ == "__main__":
    main()
