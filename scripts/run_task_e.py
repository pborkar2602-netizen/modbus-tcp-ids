"""
Task E: Byte-level recovery check extended to all 12 bytes.

ARITHMETIC CHECK (written before running):
  - 20 random FC 6 writes from clean-0,5h (seed 20261113)
  - 20 random FC 6 writes from QueryFlooding 5m-0,5h (seed 20261113)
  - Total samples: 40
  - Expected exact byte matches: 40 / 40 (100.0%)
"""

import sys
import random
import subprocess
from pathlib import Path
from collections import defaultdict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from backend.parser.assembler import stream_pcap_with_bytes

TSHARK = r"E:\Wireshark\tshark.exe"
OUT_PATH = REPO_ROOT / "data/processed/task_e_12byte_recovery.txt"


def evaluate_file(pcap_path: str, label: str, seed: int = 20261113):
    print(f"Reading {label}...", flush=True)
    fc6_items = [
        (p, raw)
        for p, raw in stream_pcap_with_bytes(pcap_path)
        if p.function_code == 6 and p.is_request
    ]
    print(f"  Total FC6 writes found: {len(fc6_items)}", flush=True)
    rng = random.Random(seed)
    sample = rng.sample(fc6_items, 20)

    # Batch tshark query by ports
    ports = set(p.src_port for p, _ in sample)
    port_filter = " || ".join(f"tcp.srcport == {pt}" for pt in ports)

    cmd = [
        TSHARK, "-r", pcap_path,
        "-Y", f"({port_filter}) && tcp.len > 0",
        "-T", "fields", "-e", "tcp.srcport", "-e", "tcp.payload"
    ]
    res = subprocess.run(cmd, capture_output=True, text=True, check=True)
    payloads_by_port = defaultdict(str)
    for line in res.stdout.strip().split("\n"):
        if "\t" in line:
            pt_str, hex_bytes = line.split("\t", 1)
            payloads_by_port[int(pt_str)] += hex_bytes.strip()

    rows = []
    matches = 0
    for idx, (p, raw) in enumerate(sample, 1):
        asm_hex = raw.hex()
        tshark_stream = payloads_by_port[p.src_port]
        # Check exact equality or exact substring if stream contains multiple ADUs
        is_match = (asm_hex == tshark_stream) or (asm_hex in tshark_stream)
        if is_match:
            matches += 1
        rows.append({
            "idx": idx,
            "ts": f"{p.timestamp:.6f}",
            "src_port": p.src_port,
            "tid": p.transaction_id,
            "fc": p.function_code,
            "addr": p.start_address,
            "asm_hex": asm_hex,
            "tshark_hex_prefix": tshark_stream[:len(asm_hex)],
            "len": len(raw),
            "match": is_match,
        })

    return len(fc6_items), matches, rows


def main():
    frazao_base = get_frazao_dir()
    clean_pcap = str(frazao_base / "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap")
    qf_pcap = str(frazao_base / "captures1_v2/modbusQueryFlooding/eth2dump-modbusQueryFlooding5m-0,5h_1.pcap")

    clean_total, clean_matches, clean_rows = evaluate_file(clean_pcap, "clean-0,5h")
    qf_total, qf_matches, qf_rows = evaluate_file(qf_pcap, "QueryFlooding 5m-0,5h")

    total_matches = clean_matches + qf_matches
    total_samples = len(clean_rows) + len(qf_rows)

    lines = []
    lines.append("=" * 100)
    lines.append("TASK E: BYTE-LEVEL RECOVERY CHECK EXTENDED TO ALL 12 BYTES")
    lines.append("=" * 100)
    lines.append("ARITHMETIC CHECK (written BEFORE execution):")
    lines.append("  Expected total matches: 40 / 40 (100.0%)")
    lines.append(f"  Observed clean matches: {clean_matches} / 20")
    lines.append(f"  Observed QueryFlooding matches: {qf_matches} / 20")
    lines.append(f"  Total exact matches: {total_matches} / {total_samples}")
    lines.append(f"  Check: {total_matches} == 40 -> {total_matches == 40}")
    lines.append("")

    lines.append("--- CLEAN-0,5H SAMPLES (20 writes, seed 20261113) ---")
    hdr = f"{'#':<3} | {'Timestamp':<17} | {'SrcPort':>7} | {'TID':>5} | {'Addr':>5} | {'Assembler 12-Byte Hex':<26} | {'TShark Stream Prefix':<26} | {'Match':>5}"
    lines.append(hdr)
    lines.append("-" * len(hdr))
    for r in clean_rows:
        lines.append(f"{r['idx']:<3} | {r['ts']:<17} | {r['src_port']:>7} | {r['tid']:>5} | {r['addr']:>5} | {r['asm_hex']:<26} | {r['tshark_hex_prefix']:<26} | {str(r['match']):>5}")
    lines.append("")

    lines.append("--- QUERYFLOODING 5M-0,5H SAMPLES (20 writes, seed 20261113) ---")
    lines.append(hdr)
    lines.append("-" * len(hdr))
    for r in qf_rows:
        lines.append(f"{r['idx']:<3} | {r['ts']:<17} | {r['src_port']:>7} | {r['tid']:>5} | {r['addr']:>5} | {r['asm_hex']:<26} | {r['tshark_hex_prefix']:<26} | {str(r['match']):>5}")
    lines.append("")

    lines.append("=" * 100)
    lines.append(f"FINAL RESULT: {total_matches}/40 exact 12-byte matches.")
    lines.append("=" * 100)

    out_text = "\n".join(lines)
    print(out_text)
    OUT_PATH.parent.mkdir(parents=True, exist_ok=True)
    with open(OUT_PATH, "w", encoding="utf-8") as f:
        f.write(out_text)
    print(f"\nWritten to {OUT_PATH}")


if __name__ == "__main__":
    main()
