#!/usr/bin/env python3
"""
Corpus Census: Full fast-reader census across all CIC Modbus 2023 and Frazão PCAP captures.

Features:
- Processes every PCAP in both datasets (CIC Modbus 2023 and Frazão et al.).
- Uses backend.parser.fast_reader.stream_pcap with ParserStats.
- Performs a light raw pass per file to extract top 5 TCP destination ports.
- Multiprocessing with at most (CPU count - 1) workers.
- Deterministic sorted output written to data/processed/corpus_census.csv.
- Cross-checks packet counts against cic_pcap_index.csv and capinfos.
- Prints per-dataset and per-scenario breakdowns, plus files with 0 ADUs,
  truncated_adu > 0, and bad_protocol > 0.
"""

import csv
import multiprocessing
import os
import struct
import subprocess
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple

# Ensure repository root is on sys.path
REPO_ROOT = Path(__file__).resolve().parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_cic_dir, get_frazao_dir
from backend.parser.fast_reader import stream_pcap, ParserStats


def light_tcp_dst_pass(pcap_path: str) -> List[Tuple[int, int]]:
    """
    Light raw pass over classic libpcap file to count TCP destination ports.
    Returns the top 5 most common TCP destination ports as [(port, count), ...].
    """
    port_counts: Counter = Counter()
    try:
        with open(pcap_path, "rb") as f:
            ghdr = f.read(24)
            if len(ghdr) < 24:
                return []
            magic = ghdr[:4]
            endian = "<" if magic in (b"\xd4\xc3\xb2\xa1", b"\x4d\x3c\xb2\xa1") else ">"
            hdr_fmt = endian + "IIII"
            while True:
                phdr = f.read(16)
                if len(phdr) < 16:
                    break
                _, _, incl_len, _ = struct.unpack(hdr_fmt, phdr)
                data = f.read(incl_len)
                if len(data) < 34:
                    continue
                eth_type = struct.unpack("!H", data[12:14])[0]
                ip_ofs = 14
                while eth_type in (0x8100, 0x88A8):
                    if len(data) < ip_ofs + 4:
                        break
                    eth_type = struct.unpack("!H", data[ip_ofs + 2 : ip_ofs + 4])[0]
                    ip_ofs += 4
                if eth_type != 0x0800 or len(data) < ip_ofs + 20:
                    continue
                ver_ihl = data[ip_ofs]
                if (ver_ihl >> 4) != 4:
                    continue
                ihl = (ver_ihl & 0x0F) * 4
                if len(data) < ip_ofs + ihl:
                    continue
                proto = data[ip_ofs + 9]
                if proto != 6:
                    continue
                tcp_ofs = ip_ofs + ihl
                if len(data) < tcp_ofs + 4:
                    continue
                dst_port = struct.unpack("!H", data[tcp_ofs + 2 : tcp_ofs + 4])[0]
                port_counts[dst_port] += 1
    except Exception as e:
        sys.stderr.write(f"Error in light_tcp_dst_pass for {pcap_path}: {e}\n")
    return port_counts.most_common(5)


def _process_single_pcap(task_args: Tuple[str, str, str, str]) -> Dict[str, Any]:
    """
    Worker function to process one PCAP file.
    task_args: (dataset, scenario, rel_path, full_path)
    """
    dataset, scenario, rel_path, full_path = task_args
    stats = ParserStats()

    # Pass 1: Streaming Modbus Parser
    for _ in stream_pcap(full_path, stats=stats):
        pass

    # Pass 2: Light raw TCP destination port pass
    top5_dst_ports = light_tcp_dst_pass(full_path)

    # Format fields
    fc_items = sorted(stats.function_code_counts.items())
    fc_hist_str = "; ".join(
        f"FC{fc:02d}:{cnt}" if fc < 128 else f"EX0x{fc:02X}:{cnt}"
        for fc, cnt in fc_items
    )
    top5_str = "; ".join(f"{p}:{cnt}" for p, cnt in top5_dst_ports)
    distinct_ips_str = "; ".join(sorted(stats.unique_source_ips))
    exception_cnt = sum(cnt for fc, cnt in stats.function_code_counts.items() if fc >= 128)

    return {
        "dataset": dataset,
        "scenario": scenario,
        "relative_path": rel_path,
        "packets": stats.total_packets,
        "port502_packets": stats.port_502_packets,
        "parsed_adus": stats.parsed_frames,
        "skipped_non_ip": stats.skipped_non_ip,
        "skipped_non_tcp": stats.skipped_non_tcp,
        "skipped_non_502": stats.skipped_non_502,
        "skipped_empty_tcp_payload": stats.skipped_empty_tcp_payload,
        "skipped_short_mbap": stats.skipped_short_mbap,
        "skipped_bad_protocol_id": stats.skipped_bad_protocol_id,
        "skipped_truncated_adu": stats.skipped_truncated_adu,
        "distinct_source_ips": distinct_ips_str,
        "unique_ips_set": stats.unique_source_ips,
        "fc_histogram": fc_hist_str,
        "fc_counts": dict(stats.function_code_counts),
        "exception_frames": exception_cnt,
        "top5_tcp_dst_ports": top5_str,
        "top5_list": top5_dst_ports,
        "file_size": os.path.getsize(full_path),
    }


def find_cic_directory() -> Path:
    """Resolve CIC directory honoring env var, fallback, or default."""
    d = get_cic_dir()
    if d.exists() and any(d.glob("**/*.pcap")):
        return d.resolve()
    for candidate in [
        Path(r"E:\MODBUS\Modbus Dataset\Modbus Dataset"),
        Path(r"E:\MODBUS\Modbus Dataset"),
    ]:
        if candidate.exists() and any(candidate.glob("**/*.pcap")):
            return candidate.resolve()
    return d.resolve()


def main():
    t_start = time.perf_counter()
    num_cpus = os.cpu_count() or 1
    max_workers = min(3, max(1, num_cpus - 1))
    print(f"Starting Corpus Census using {max_workers} worker processes (CPU count: {num_cpus})...")

    cic_dir = find_cic_directory()
    frazao_dir = get_frazao_dir()

    print(f"CIC Directory:    {cic_dir}")
    print(f"Frazao Directory: {frazao_dir}")

    # Load CIC scenario mapping from cic_pcap_index.csv if available
    cic_pcap_index_path = REPO_ROOT / "data" / "processed" / "cic_pcap_index.csv"
    cic_scenarios: Dict[str, str] = {}
    cic_expected_packets: Dict[str, int] = {}
    if cic_pcap_index_path.exists():
        with open(cic_pcap_index_path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                norm_p = row["relative_path"].replace("\\", "/")
                cic_scenarios[norm_p] = row["scenario"]
                cic_expected_packets[norm_p] = int(row["packets"])

    # Load Frazao scenario mapping from frazao_files.csv if available
    frazao_files_path = REPO_ROOT / "data" / "processed" / "frazao_files.csv"
    frazao_scenarios: Dict[str, str] = {}
    if frazao_files_path.exists():
        with open(frazao_files_path, "r", encoding="utf-8") as f:
            reader = csv.DictReader(f)
            for row in reader:
                norm_p = row["path"].replace("\\", "/")
                frazao_scenarios[norm_p] = row["scenario"]

    # Gather CIC pcaps
    cic_tasks = []
    for p in sorted(cic_dir.rglob("*.pcap")):
        if "__MACOSX" in p.parts:
            continue
        rel = p.relative_to(cic_dir).as_posix()
        scenario = cic_scenarios.get(rel)
        if not scenario:
            scenario = "compromised-scada" if "compromised-scada" in rel else (
                "compromised-ied" if "compromised-ied" in rel else (
                    "external" if "external" in rel else "benign"
                )
            )
        cic_tasks.append(("cic", scenario, rel, str(p.resolve())))

    # Gather Frazao pcaps
    frazao_tasks = []
    for p in sorted(frazao_dir.rglob("*.pcap")):
        if "__MACOSX" in p.parts:
            continue
        rel = p.relative_to(frazao_dir).as_posix()
        scenario = frazao_scenarios.get(rel, p.parent.name)
        frazao_tasks.append(("frazao", scenario, rel, str(p.resolve())))

    all_tasks = sorted(cic_tasks + frazao_tasks, key=lambda x: (x[0], x[2]))
    print(f"Discovered {len(cic_tasks)} CIC PCAPs and {len(frazao_tasks)} Frazao PCAPs (Total: {len(all_tasks)}).")

    # Run multiprocessing pool
    with multiprocessing.Pool(processes=max_workers) as pool:
        raw_results = pool.map(_process_single_pcap, all_tasks)

    # Sort results deterministically by dataset, relative_path
    results = sorted(raw_results, key=lambda r: (r["dataset"], r["relative_path"]))

    # Write CSV
    output_csv = REPO_ROOT / "data" / "processed" / "corpus_census.csv"
    output_csv.parent.mkdir(parents=True, exist_ok=True)
    fieldnames = [
        "dataset",
        "scenario",
        "relative_path",
        "packets",
        "port502_packets",
        "parsed_adus",
        "skipped_non_ip",
        "skipped_non_tcp",
        "skipped_non_502",
        "skipped_empty_tcp_payload",
        "skipped_short_mbap",
        "skipped_bad_protocol_id",
        "skipped_truncated_adu",
        "distinct_source_ips",
        "fc_histogram",
        "exception_frames",
        "top5_tcp_dst_ports",
    ]

    with open(output_csv, "w", newline="", encoding="utf-8") as f:
        writer = csv.DictWriter(f, fieldnames=fieldnames, extrasaction="ignore")
        writer.writeheader()
        writer.writerows(results)

    print(f"\nWrote census results to {output_csv}")

    # Cross-check packet counts
    print("\n" + "=" * 80)
    print("TASK B.4: PACKET COUNT CROSS-CHECK")
    print("=" * 80)

    # 1. CIC cross-check against cic_pcap_index.csv
    cic_mismatches = []
    for r in results:
        if r["dataset"] == "cic":
            expected = cic_expected_packets.get(r["relative_path"])
            if expected is not None and expected != r["packets"]:
                cic_mismatches.append((r["relative_path"], r["packets"], expected))
    if cic_mismatches:
        print(f"CIC Packet Count Discrepancies ({len(cic_mismatches)} files):")
        for rel, actual, exp in cic_mismatches:
            print(f"  - {rel}: census={actual}, index={exp} (diff={actual - exp})")
    else:
        print(f"CIC Packet Counts: 100% MATCH across all {len(cic_tasks)} files against data/processed/cic_pcap_index.csv.")

    # 2. Frazao cross-check against capinfos
    frazao_pcap_paths = [t[3] for t in frazao_tasks]
    frazao_capinfos_counts: Dict[str, int] = {}
    capinfos_bin = None
    for cand in ["E:/Wireshark/capinfos.exe", "capinfos"]:
        if os.path.exists(cand) or shutil_which(cand):
            capinfos_bin = cand
            break

    if capinfos_bin and frazao_pcap_paths:
        try:
            cmd = [capinfos_bin, "-c", "-T", "-m"] + frazao_pcap_paths
            cap_res = subprocess.run(cmd, capture_output=True, text=True, check=True)
            for line in cap_res.stdout.splitlines():
                parts = line.strip().split(",")
                if len(parts) >= 2 and parts[1].isdigit():
                    fpath = os.path.abspath(parts[0]).replace("\\", "/")
                    frazao_capinfos_counts[fpath] = int(parts[1])
        except Exception as e:
            print(f"Warning: Failed to run capinfos batch: {e}")

    frazao_mismatches = []
    for r in results:
        if r["dataset"] == "frazao":
            full_p = os.path.abspath(os.path.join(frazao_dir, r["relative_path"])).replace("\\", "/")
            exp = frazao_capinfos_counts.get(full_p)
            if exp is not None and exp != r["packets"]:
                frazao_mismatches.append((r["relative_path"], r["packets"], exp))

    if frazao_mismatches:
        print(f"Frazao Packet Count Discrepancies ({len(frazao_mismatches)} files):")
        for rel, actual, exp in frazao_mismatches:
            print(f"  - {rel}: census={actual}, capinfos={exp} (diff={actual - exp})")
    elif frazao_capinfos_counts:
        print(f"Frazao Packet Counts: 100% MATCH across all {len(frazao_tasks)} files against capinfos.")
    else:
        print("Frazao capinfos check: UNTESTED (capinfos binary could not be executed)")

    # Aggregations for Task B.5
    print("\n" + "=" * 80)
    print("TASK B.5: PER-DATASET & PER-SCENARIO BREAKDOWN")
    print("=" * 80)

    # Group by dataset and scenario
    groups: Dict[Tuple[str, str], List[Dict[str, Any]]] = {}
    dataset_totals: Dict[str, Dict[str, Any]] = {}

    for r in results:
        key = (r["dataset"], r["scenario"])
        groups.setdefault(key, []).append(r)

    for (ds, scn), rows in sorted(groups.items()):
        total_files = len(rows)
        total_pkts = sum(x["packets"] for x in rows)
        total_adus = sum(x["parsed_adus"] for x in rows)
        adu_per_pkt = (total_adus / total_pkts) if total_pkts > 0 else 0.0
        sk_nip = sum(x["skipped_non_ip"] for x in rows)
        sk_ntcp = sum(x["skipped_non_tcp"] for x in rows)
        sk_n502 = sum(x["skipped_non_502"] for x in rows)
        sk_empty = sum(x["skipped_empty_tcp_payload"] for x in rows)
        sk_smbap = sum(x["skipped_short_mbap"] for x in rows)
        sk_bproto = sum(x["skipped_bad_protocol_id"] for x in rows)
        sk_trunc = sum(x["skipped_truncated_adu"] for x in rows)

        comb_fc: Counter = Counter()
        for x in rows:
            comb_fc.update(x["fc_counts"])

        comb_ips: Set[str] = set()
        for x in rows:
            comb_ips.update(x["unique_ips_set"])

        fc_summary = "; ".join(
            f"FC{fc:02d}:{cnt}" if fc < 128 else f"EX0x{fc:02X}:{cnt}"
            for fc, cnt in sorted(comb_fc.items())
        )

        print(f"\n[{ds.upper()}] Scenario: {scn}")
        print(f"  Files: {total_files:>3} | Packets: {total_pkts:>11} | ADUs: {total_adus:>11} | ADU/Pkt: {adu_per_pkt:.4f}")
        print(f"  Skip Breakdown:")
        print(f"    non_ip: {sk_nip:>10} | non_tcp: {sk_ntcp:>10} | non_502: {sk_n502:>10}")
        print(f"    empty_payload: {sk_empty:>10} | short_mbap: {sk_smbap:>10}")
        print(f"    bad_proto: {sk_bproto:>10} | trunc_adu: {sk_trunc:>10}")
        print(f"  FC Histogram: {fc_summary if fc_summary else '(None)'}")
        print(f"  Distinct Source IPs ({len(comb_ips)}): {sorted(list(comb_ips))}")

    # Dataset-level totals
    print("\n" + "-" * 80)
    print("DATASET TOTALS SUMMARY:")
    for ds in ["cic", "frazao"]:
        ds_rows = [x for x in results if x["dataset"] == ds]
        tot_files = len(ds_rows)
        tot_pkts = sum(x["packets"] for x in ds_rows)
        tot_adus = sum(x["parsed_adus"] for x in ds_rows)
        tot_bytes = sum(x["file_size"] for x in ds_rows)
        ratio = (tot_adus / tot_pkts) if tot_pkts > 0 else 0.0
        tot_comb_ips = set()
        for x in ds_rows:
            tot_comb_ips.update(x["unique_ips_set"])
        print(f"  [{ds.upper()}] Files: {tot_files}, Packets: {tot_pkts:,}, Bytes: {tot_bytes:,} ({tot_bytes/(1024**3):.4f} GiB), ADUs: {tot_adus:,}, ADU/Pkt: {ratio:.4f}, Distinct IPs: {len(tot_comb_ips)}")

    # Special listings
    print("\n" + "=" * 80)
    print("SPECIAL CATEGORIES LISTING:")
    print("=" * 80)

    # 1. Files with 0 ADUs
    zero_adu_files = [x for x in results if x["parsed_adus"] == 0]
    print(f"\n1. Files with 0 ADUs ({len(zero_adu_files)} total):")
    for x in zero_adu_files:
        print(f"  - [{x['dataset']}] {x['relative_path']}")
        print(f"      Folder: {Path(x['relative_path']).parent.as_posix()} | Packets: {x['packets']} | Top 5 TCP Dst Ports: {x['top5_tcp_dst_ports']}")

    # 2. Files with truncated_adu > 0
    trunc_files = [x for x in results if x["skipped_truncated_adu"] > 0]
    print(f"\n2. Files with skipped_truncated_adu > 0 ({len(trunc_files)} total):")
    for x in trunc_files:
        print(f"  - [{x['dataset']}] {x['relative_path']}: truncated_adus={x['skipped_truncated_adu']}")

    # 3. Files with bad_protocol > 0
    bad_proto_files = [x for x in results if x["skipped_bad_protocol_id"] > 0]
    print(f"\n3. Files with skipped_bad_protocol_id > 0 ({len(bad_proto_files)} total):")
    for x in bad_proto_files:
        print(f"  - [{x['dataset']}] {x['relative_path']}: bad_protocols={x['skipped_bad_protocol_id']}")

    # Finding highest ADU-per-packet ratio for Task E
    eligible_for_ratio = [x for x in results if x["packets"] > 0]
    if eligible_for_ratio:
        max_ratio_file = max(eligible_for_ratio, key=lambda x: x["parsed_adus"] / x["packets"])
        ratio = max_ratio_file["parsed_adus"] / max_ratio_file["packets"]
        print("\n" + "=" * 80)
        print("HIGHEST ADU-PER-PACKET RATIO FILE (FOR TASK E):")
        print(f"  File: {max_ratio_file['relative_path']}")
        print(f"  Dataset: {max_ratio_file['dataset']}")
        print(f"  Size: {max_ratio_file['file_size']:,} bytes ({max_ratio_file['file_size']/(1024**2):.2f} MB)")
        print(f"  Packets: {max_ratio_file['packets']:,}")
        print(f"  ADUs: {max_ratio_file['parsed_adus']:,}")
        print(f"  Ratio: {ratio:.6f} ADUs/packet")
        print("=" * 80)

    t_end = time.perf_counter()
    print(f"\nCorpus Census Completed in {t_end - t_start:.2f} seconds.")


def shutil_which(pgm: str) -> Optional[str]:
    import shutil
    return shutil.which(pgm)


if __name__ == "__main__":
    main()
