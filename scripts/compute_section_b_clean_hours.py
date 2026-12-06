"""
scripts/compute_section_b_clean_hours.py

Computes Section B (Independent Clean Hours & Cross-Interface Pairing):
1. Time bounds, durations, and wire packet counts for ALL 8 CIC benign clean files
   (network-wide-normal-14..17, veth5bbeaa2-normal-13..16) and ALL 3 Frazao clean files
   (0,5h, 1h, 6h).
2. Full pairwise overlap seconds across all 11 files.
3. For every pair with overlap > 0, matches wire TCP packets within 1 ms across the two
   interface captures by (src_ip, src_port, dst_ip, dst_port, seq, payload) and records
   matched counts and fractions (both all TCP and port-502 TCP), plus verifies the three
   cited TID interface copies (9313, 51160, 25312).
4. Computes union-of-intervals independent clean hours for training, test, and full clean sets,
   comparing earlier naive sum against independent total hours.
Writes results/section_b_clean_hours.json and logs to results/section_b_progress.log.
"""

import bisect
import datetime
import hashlib
import os
import sys
import time
from collections import defaultdict
from concurrent.futures import ProcessPoolExecutor
from pathlib import Path

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.parser.assembler import stream_pcap_debug
from backend.paths import get_frazao_dir
from scripts.common_audit import (
    RESULTS_DIR,
    _extract_tcp_payload_from_frame,
    file_provenance,
    merge_intervals,
    scan_pcap_time_bounds_and_gaps,
    write_json,
)
from scripts.corpus_census import find_cic_directory

PROGRESS_LOG = RESULTS_DIR / "section_b_progress.log"


def log_msg(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line, flush=True)
    PROGRESS_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(PROGRESS_LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def _extract_tcp_packets_in_window(pcap_path_str: str, t_start: float, t_end: float):
    """Extracts compact TCP packet keys + timestamps inside [t_start - 0.002, t_end + 0.002]."""
    import struct
    from backend.parser.assembler import _parse_global_header

    lo = t_start - 0.002
    hi = t_end + 0.002
    buckets = defaultdict(list)  # (sip, sp, dip, dp, seq, digest, is_p502) -> [ts, ...]
    total_tcp = 0
    total_p502 = 0

    with open(pcap_path_str, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return buckets, 0, 0
        endian, time_divisor = _parse_global_header(gh)
        hdr_fmt = f"{endian}IIII"
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            ts_sec, ts_frac, incl_len, _ = struct.unpack(hdr_fmt, rh)
            ts = float(ts_sec) + (float(ts_frac) / time_divisor)
            if ts < lo or ts > hi:
                f.seek(incl_len, 1)
                continue
            pkt_data = f.read(incl_len)
            if len(pkt_data) < incl_len:
                break
            sip, sp, dip, dp, flags, seq, payload = _extract_tcp_payload_from_frame(pkt_data)
            if sip is None:
                continue
            total_tcp += 1
            is_p502 = (sp == 502 or dp == 502)
            if is_p502:
                total_p502 += 1
            pld_digest = hashlib.blake2b(payload, digest_size=12).digest() if payload else b""
            key = (sip, sp, dip, dp, seq, pld_digest, is_p502)
            buckets[key].append(ts)

    for key in buckets:
        buckets[key].sort()
    return buckets, total_tcp, total_p502


def _match_pair_overlap(args):
    rel_a, abs_a, rel_b, abs_b, ov_start, ov_end = args
    buck_a, tcp_a, p502_a = _extract_tcp_packets_in_window(abs_a, ov_start, ov_end)
    buck_b, tcp_b, p502_b = _extract_tcp_packets_in_window(abs_b, ov_start, ov_end)

    matched_tcp = 0
    matched_p502 = 0

    for key, ts_list_a in buck_a.items():
        ts_list_b = buck_b.get(key)
        if not ts_list_b:
            continue
        is_p502 = key[6]
        # 1-to-1 greedy two-pointer match within 1 ms (0.001 s)
        ia = 0
        ib = 0
        na = len(ts_list_a)
        nb = len(ts_list_b)
        pair_matches = 0
        while ia < na and ib < nb:
            diff = ts_list_a[ia] - ts_list_b[ib]
            if abs(diff) <= 0.001:
                pair_matches += 1
                ia += 1
                ib += 1
            elif diff < -0.001:
                ia += 1
            else:
                ib += 1
        matched_tcp += pair_matches
        if is_p502:
            matched_p502 += pair_matches

    return {
        "file_a": rel_a,
        "file_b": rel_b,
        "overlap_start_ts": ov_start,
        "overlap_end_ts": ov_end,
        "overlap_s": ov_end - ov_start,
        "tcp_pkts_a": tcp_a,
        "tcp_pkts_b": tcp_b,
        "matched_tcp_pkts": matched_tcp,
        "frac_tcp_a": round(matched_tcp / tcp_a, 6) if tcp_a else 0.0,
        "frac_tcp_b": round(matched_tcp / tcp_b, 6) if tcp_b else 0.0,
        "p502_pkts_a": p502_a,
        "p502_pkts_b": p502_b,
        "matched_p502_pkts": matched_p502,
        "frac_p502_a": round(matched_p502 / p502_a, 6) if p502_a else 0.0,
        "frac_p502_b": round(matched_p502 / p502_b, 6) if p502_b else 0.0,
    }


def _find_tid_matches(cic_dir: Path):
    """Locate cited TID examples across overlapping interface captures (same ADU within 1 ms)."""
    targets = [
        (
            "nw16 vs scada15 TID 9313",
            "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap",
            "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap",
            9313,
        ),
        (
            "nw16 vs scada15 TID 51160",
            "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap",
            "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap",
            51160,
        ),
        (
            "nw17 vs scada16 TID 25312",
            "benign/network-wide-pcap-capture/network-wide/network-wide-normal-17.pcap",
            "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap",
            25312,
        ),
    ]
    needed_files = sorted({r for _, ra, rb, _ in targets for r in (ra, rb)})
    wanted_tids = {9313, 51160, 25312}
    hits_by_file = defaultdict(list)
    for rel in needed_files:
        for pkt, raw_adu, meta in stream_pcap_debug(str(cic_dir / rel)):
            if pkt.transaction_id in wanted_tids:
                hits_by_file[rel].append({
                    "fn": int(meta["end_frame_number"]),
                    "ts": float(pkt.timestamp),
                    "is_req": bool(pkt.is_request),
                    "flow": f"{pkt.src_ip}:{pkt.src_port}->{pkt.dst_ip}:{pkt.dst_port}",
                    "tid": int(pkt.transaction_id),
                    "fc": int(pkt.function_code),
                    "adu_hex_24": raw_adu.hex()[:24],
                })

    examples = []
    for label, ra, rb, tid in targets:
        ha = [x for x in hits_by_file[ra] if x["tid"] == tid and x["is_req"]]
        hb = [x for x in hits_by_file[rb] if x["tid"] == tid and x["is_req"]]
        best = None
        for xa in ha:
            for xb in hb:
                if xa["flow"] == xb["flow"] and xa["adu_hex_24"] == xb["adu_hex_24"] and abs(xa["ts"] - xb["ts"]) <= 0.005:
                    best = (xa, xb, abs(xa["ts"] - xb["ts"]) * 1_000_000.0)
                    break
            if best:
                break
        if best:
            xa, xb, us = best
            examples.append({
                "label": label,
                "tid": tid,
                "file_a": ra,
                "fn_a": xa["fn"],
                "ts_a": xa["ts"],
                "file_b": rb,
                "fn_b": xb["fn"],
                "ts_b": xb["ts"],
                "dt_us": round(us, 2),
                "flow": xa["flow"],
                "fc": xa["fc"],
                "adu_hex_24": xa["adu_hex_24"],
            })
    return examples


def main():
    if PROGRESS_LOG.exists():
        PROGRESS_LOG.unlink()

    t0 = time.time()
    frazao_dir = get_frazao_dir()
    cic_dir = find_cic_directory()
    cic_idx = pd.read_csv(REPO_ROOT / "data/processed/cic_pcap_index.csv")

    file_specs = [
        ("Frazao", "frazao_test", "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap", frazao_dir / "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap"),
        ("Frazao", "frazao_test", "captures1_v2/clean/eth2dump-clean-1h_1.pcap", frazao_dir / "captures1_v2/clean/eth2dump-clean-1h_1.pcap"),
        ("Frazao", "frazao_train", "captures1_v2/clean/eth2dump-clean-6h_1.pcap", frazao_dir / "captures1_v2/clean/eth2dump-clean-6h_1.pcap"),
        ("CIC SCADA", "cic_train", "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap", cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap"),
        ("CIC NW", "cic_train", "benign/network-wide-pcap-capture/network-wide/network-wide-normal-14.pcap", cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-14.pcap"),
        ("CIC SCADA", "cic_train", "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-14.pcap", cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-14.pcap"),
        ("CIC NW", "cic_unused_overlaps_test", "benign/network-wide-pcap-capture/network-wide/network-wide-normal-15.pcap", cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-15.pcap"),
        ("CIC SCADA", "cic_test", "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap", cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap"),
        ("CIC NW", "cic_test", "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap", cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap"),
        ("CIC SCADA", "cic_test", "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap", cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap"),
        ("CIC NW", "cic_test", "benign/network-wide-pcap-capture/network-wide/network-wide-normal-17.pcap", cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-17.pcap"),
    ]

    log_msg(f"Scanning time bounds across {len(file_specs)} benign PCAPs...")
    files_info = []
    for ds, role, rel, full in file_specs:
        scan = scan_pcap_time_bounds_and_gaps(str(full), stall_threshold_s=5.0)
        # Cross-check against cic_pcap_index for CIC files
        idx_match = cic_idx[cic_idx["relative_path"] == rel]
        if len(idx_match) == 1:
            idx_pkts = int(idx_match.iloc[0]["packets"])
            assert idx_pkts == scan["packets"], f"Packet count mismatch on {rel}: {scan['packets']} != {idx_pkts}"
        prov = file_provenance(full, rel_path=rel)
        files_info.append({
            "dataset": ds,
            "role": role,
            "rel_path": rel,
            "abs_path": prov["abs_path"],
            "sha256_16": prov["sha256_16"],
            "wire_packets": scan["packets"],
            "first_ts": scan["first_ts"],
            "last_ts": scan["last_ts"],
            "first_ts_iso": datetime.datetime.utcfromtimestamp(scan["first_ts"]).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "last_ts_iso": datetime.datetime.utcfromtimestamp(scan["last_ts"]).strftime("%Y-%m-%d %H:%M:%S.%f"),
            "duration_s": round(scan["duration_s"], 6),
            "hours": round(scan["hours"], 4),
        })
        log_msg(f"  {rel}: pkts={scan['packets']:,}, hours={scan['hours']:.4f}")

    # Pairwise overlap across all 11 files
    pairwise_overlaps = []
    overlap_tasks = []
    n_files = len(files_info)
    for i in range(n_files):
        a = files_info[i]
        for j in range(i + 1, n_files):
            b = files_info[j]
            ov_s = min(a["last_ts"], b["last_ts"]) - max(a["first_ts"], b["first_ts"])
            if ov_s > 0.0:
                ov_start = max(a["first_ts"], b["first_ts"])
                ov_end = min(a["last_ts"], b["last_ts"])
                pairwise_overlaps.append({
                    "file_a": a["rel_path"],
                    "file_b": b["rel_path"],
                    "overlap_s": round(ov_s, 6),
                    "overlap_h": round(ov_s / 3600.0, 4),
                })
                overlap_tasks.append((a["rel_path"], a["abs_path"], b["rel_path"], b["abs_path"], ov_start, ov_end))

    log_msg(f"Found {len(overlap_tasks)} overlapping pairs out of {n_files * (n_files - 1) // 2}. Matching TCP packets within 1ms...")
    interface_pairing = []
    max_workers = min(4, os.cpu_count() or 1)
    executor = ProcessPoolExecutor(max_workers=max_workers)
    try:
        for res in executor.map(_match_pair_overlap, overlap_tasks):
            interface_pairing.append(res)
            log_msg(
                f"  Pair {Path(res['file_a']).name} <-> {Path(res['file_b']).name}: "
                f"ov={res['overlap_s']:.2f}s, matched_tcp={res['matched_tcp_pkts']:,}/{res['tcp_pkts_a']:,} "
                f"({res['frac_tcp_a']:.4f}), p502={res['matched_p502_pkts']:,}/{res['p502_pkts_a']:,} ({res['frac_p502_a']:.4f})"
            )
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    log_msg("Finding cited TID interface copy pairs (9313, 51160, 25312)...")
    tid_examples = _find_tid_matches(cic_dir)

    # Independent hours via interval union
    fz_test_ivs = [(f["first_ts"], f["last_ts"]) for f in files_info if f["role"] == "frazao_test"]
    fz_all_ivs = [(f["first_ts"], f["last_ts"]) for f in files_info if f["dataset"] == "Frazao"]
    cic_train_ivs = [(f["first_ts"], f["last_ts"]) for f in files_info if f["role"] == "cic_train"]
    cic_test_ivs = [(f["first_ts"], f["last_ts"]) for f in files_info if f["role"] == "cic_test"]
    cic_all8_ivs = [(f["first_ts"], f["last_ts"]) for f in files_info if f["dataset"] != "Frazao"]

    fz_test_s, fz_test_merged = merge_intervals(fz_test_ivs)
    fz_all_s, fz_all_merged = merge_intervals(fz_all_ivs)
    cic_train_s, cic_train_merged = merge_intervals(cic_train_ivs)
    cic_test_s, cic_test_merged = merge_intervals(cic_test_ivs)
    cic_all8_s, cic_all8_merged = merge_intervals(cic_all8_ivs)

    # Verify exact train-vs-test overlap for BOTH Frazao and CIC
    fz_train_ivs = [(f["first_ts"], f["last_ts"]) for f in files_info if f["role"] == "frazao_train"]
    fz_train_s, fz_train_merged = merge_intervals(fz_train_ivs)

    def _interval_overlap_total(ivs_a, ivs_b) -> float:
        ov_tot = 0.0
        for a0, a1 in ivs_a:
            for b0, b1 in ivs_b:
                ov = min(a1, b1) - max(a0, b0)
                if ov > 0.0:
                    ov_tot += ov
        return float(ov_tot)

    cic_train_test_overlap_s = _interval_overlap_total(cic_train_merged, cic_test_merged)
    fz_train_test_overlap_s = _interval_overlap_total(fz_train_merged, fz_test_merged)

    # Compute union minus train intervals (strictly out-of-sample test intervals)
    fz_oos_ivs = [(f["first_ts"], f["last_ts"]) for f in files_info if f["role"] == "frazao_test" and not any(min(f["last_ts"], t1) - max(f["first_ts"], t0) > 0.0 for t0, t1 in fz_train_merged)]
    fz_oos_s, _ = merge_intervals(fz_oos_ivs)

    naive_sum_test_h = sum(f["hours"] for f in files_info if f["role"] in ("frazao_test", "cic_test"))
    indep_test_h = (fz_test_s + cic_test_s) / 3600.0
    strictly_oos_indep_test_h = (fz_oos_s + cic_test_s) / 3600.0
    indep_all_clean_h = (fz_all_s + cic_all8_s) / 3600.0

    # Assign final train / test / both (overlaps profile file) annotations per file from measured intervals
    train_files = [f for f in files_info if f["role"] in ("frazao_train", "cic_train")]
    for f in files_info:
        if f["role"] in ("frazao_train", "cic_train"):
            f["split_status"] = "train (profile file)"
        elif f["role"] in ("frazao_test", "cic_test"):
            ov_trains = [
                Path(tf["rel_path"]).name
                for tf in train_files
                if min(f["last_ts"], tf["last_ts"]) - max(f["first_ts"], tf["first_ts"]) > 0.0
            ]
            if ov_trains:
                f["split_status"] = f"both (overlaps profile {', '.join(ov_trains)})"
            else:
                f["split_status"] = "test (independent out-of-sample)"
        else:
            f["split_status"] = "unused in train/test (overlaps test scada-15)"

    out = {
        "files": files_info,
        "total_pairs_checked": n_files * (n_files - 1) // 2,
        "pairwise_overlaps": pairwise_overlaps,
        "interface_pairing_1ms": interface_pairing,
        "cited_tid_examples": tid_examples,
        "independent_hours_summary": {
            "frazao_test_naive_h": round(sum(f["hours"] for f in files_info if f["role"] == "frazao_test"), 4),
            "frazao_test_independent_h": round(fz_test_s / 3600.0, 4),
            "frazao_train_vs_test_overlap_s": round(fz_train_test_overlap_s, 6),
            "frazao_strictly_oos_independent_h": round(fz_oos_s / 3600.0, 4),
            "frazao_all3_independent_h": round(fz_all_s / 3600.0, 4),
            "cic_train_3file_naive_h": round(sum(f["hours"] for f in files_info if f["role"] == "cic_train"), 4),
            "cic_train_3file_independent_h": round(cic_train_s / 3600.0, 4),
            "cic_test_4file_naive_h": round(sum(f["hours"] for f in files_info if f["role"] == "cic_test"), 4),
            "cic_test_4file_independent_h": round(cic_test_s / 3600.0, 4),
            "cic_train_vs_test_overlap_s": round(cic_train_test_overlap_s, 6),
            "cic_all8_independent_h": round(cic_all8_s / 3600.0, 4),
            "total_test_naive_sum_h": round(naive_sum_test_h, 4),
            "total_test_independent_h": round(indep_test_h, 4),
            "total_test_strictly_oos_independent_h": round(strictly_oos_indep_test_h, 4),
            "total_all11_independent_h": round(indep_all_clean_h, 4),
        },
        "elapsed_s": round(time.time() - t0, 2),
    }

    out_path = RESULTS_DIR / "section_b_clean_hours.json"
    write_json(out_path, out)
    log_msg(f"Section B complete in {out['elapsed_s']}s -> {out_path}")
    log_msg(
        f"Test hours comparison: earlier_naive={out['independent_hours_summary']['total_test_naive_sum_h']:.2f}h "
        f"vs independent_union={out['independent_hours_summary']['total_test_independent_h']:.2f}h "
        f"(strictly OOS={out['independent_hours_summary']['total_test_strictly_oos_independent_h']:.2f}h; "
        f"cic_ov={cic_train_test_overlap_s:.6f}s, fz_ov={fz_train_test_overlap_s:.2f}s)"
    )


if __name__ == "__main__":
    main()
