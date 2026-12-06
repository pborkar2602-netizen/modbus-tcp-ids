"""
scripts/compute_section_g.py

Computes Section G (Anomaly / CIC Attack Log Reconciliation):
- Loads 1,549 cached mbap_length_inconsistent frames + dynamically re-scans discrepancy PCAPs
  via stream_pcap_debug to extract all 108 extra LI frames (106 byte_count + 2 frazao mbap_len)
  with exact PCAP wire frame numbers and ADU bytes. Assert total == 1,657.
- Loads ALL 34 CIC attack/attacker log CSVs with exact scenario metadata.
- Part G.1: Rule (b) 7-bucket mutually exclusive matrix (scenario x class), explicitly documenting
  partnered vs unpartnered 'Starting' marker closure (min(t+120s, next_start)).
- Part G.2: 106 byte_count_inconsistent frames audit (distinct TargetIPs in compromised-ied logs,
  20 random samples with any-target nearest log within +-60s, full 106-frame gap histogram vs dst_ip
  185.175.0.2, src_ip 185.175.0.5, and any target, explaining the 0/22 vs 106/106 reversal).
- Part G.3: 20 random mbap_length_inconsistent frames (seed 20261113) + full CIC victim vs attacker test.
Writes results/section_g_anomalies_logs.json.
"""

import os
import re
import csv
import sys
import time
import json
import bisect
import random
import datetime
import functools
from pathlib import Path
from collections import defaultdict, Counter
from concurrent.futures import ProcessPoolExecutor, as_completed

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from scripts.corpus_census import find_cic_directory
from backend.parser.assembler import stream_pcap_debug
from scripts.correlate_all_truncated import (
    CORRUPT_0321_NAME,
    RECOVERED_0321,
    _parse_ts,
)
from scripts.common_audit import RESULTS_DIR, write_json


BUCKETS = [
    "inside_length_interval",
    "inside_other_interval",
    "within_5s_length_row",
    "within_5s_other_row",
    "outside_everything",
    "no_log_target_date",
    "no_logs_frazao",
]


def _cache_key(ev: dict):
    flow = tuple(ev["flow"])
    return (round(float(ev["ts"]), 4), flow, int(ev["tid"]), int(ev["declared_mbap_len"]))


def _asm_key(pkt):
    flow = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
    return (round(float(pkt.timestamp), 4), flow, int(pkt.transaction_id), int(pkt.mbap_length or 0))


SCADA_PAIR_NAMES = frozenset({
    "length manipulation",
    "stacked modbus frames",
    "payload injection",
    "query flooding",
    "replay",
    "brute force or specific",
})


@functools.lru_cache(maxsize=4096)
def _norm_attack_name(name: str) -> str:
    s = name.strip().strip('"').strip()
    s = re.sub(r"^Starting\s+", "", s, flags=re.IGNORECASE)
    s = re.sub(r"(\s*-\s*|\.+)\s*Complete$", "", s, flags=re.IGNORECASE)
    s = s.rstrip(". ").lower()
    return s


def _fast_parse_ts_utc(ts_str: str):
    """Parse CIC ISO timestamp string into (utc_epoch_float, YYYY-MM-DD) or (None, None)."""
    try:
        dt = datetime.datetime.fromisoformat(ts_str)
    except ValueError:
        dt = _parse_ts(ts_str)
        if dt is None:
            return None, None
    ts = dt.replace(tzinfo=datetime.timezone.utc).timestamp()
    date_str = ts_str[:10] if (len(ts_str) >= 10 and ts_str[4] == "-" and ts_str[7] == "-") else dt.strftime("%Y-%m-%d")
    return ts, date_str


def _load_attack_logs_fast(cic_dir: Path, log_fn=None):
    """Fast equivalent of load_all_attack_logs using fromisoformat + fail-loudly row checks."""
    log_files = sorted(
        list(cic_dir.glob("attack/**/attack logs/**/*.csv"))
        + list(cic_dir.glob("attack/**/attacker logs/**/*.csv"))
    )
    all_rows = []
    stats = []
    t0 = time.time()

    for idx, lf in enumerate(log_files, 1):
        src = RECOVERED_0321 if lf.name == CORRUPT_0321_NAME else lf
        rel_parts = lf.relative_to(cic_dir).parts
        scen = rel_parts[1] if len(rel_parts) >= 2 else "unknown"
        rows = 0
        loaded = 0
        skipped = Counter()
        first_bad = None
        first_ts = None
        last_ts = None

        with open(src, "r", encoding="utf-8-sig", newline="") as f:
            reader = csv.reader(f)
            next(reader, None)  # header
            for row in reader:
                rows += 1
                if len(row) < 2:
                    skipped["short_row"] += 1
                    first_bad = first_bad or row
                    continue
                ts_str = row[0].strip()
                if len(row) >= 4:
                    tgt_ip = row[1].strip()
                    atk_name = row[2].strip()
                    tx_raw = row[3].strip()
                    tx_id = int(tx_raw) if tx_raw.isdigit() else None
                elif len(row) == 3:
                    tgt_ip = row[1].strip()
                    atk_name = row[2].strip()
                    tx_id = None
                else:
                    tgt_ip = "185.175.0.4"
                    atk_name = row[1].strip()
                    tx_id = None

                ts, date_str = _fast_parse_ts_utc(ts_str)
                if ts is None:
                    skipped["bad_timestamp"] += 1
                    first_bad = first_bad or row
                    continue

                loaded += 1
                if first_ts is None or ts < first_ts:
                    first_ts = ts
                if last_ts is None or ts > last_ts:
                    last_ts = ts
                all_rows.append({
                    "ts": ts,
                    "date": date_str,
                    "scenario": scen,
                    "target_ip": tgt_ip,
                    "attack": atk_name,
                    "norm_name": _norm_attack_name(atk_name),
                    "tx_id": tx_id,
                    "file": lf.name,
                })

        stats.append({
            "file": lf.name,
            "path": lf,
            "source": src,
            "rows": rows,
            "loaded": loaded,
            "skipped": sum(skipped.values()),
            "reasons": dict(skipped),
            "first_bad": first_bad,
            "first_ts": first_ts,
            "last_ts": last_ts,
        })
        if log_fn is not None and (rows > 50_000 or idx % 5 == 0 or idx == len(log_files)):
            log_fn(f"CSV load {idx}/{len(log_files)}: {scen}/{lf.name} rows={loaded:,} ({time.time() - t0:.1f}s)")

    bad = [s for s in stats if s["skipped"] > 0 or s["loaded"] < s["rows"]]
    if bad:
        for s in bad:
            print(
                f"LOAD FAILURE: {s['file']} rows={s['rows']} loaded={s['loaded']} "
                f"skipped={s['reasons']} first_bad_row={s['first_bad']!r}",
                file=sys.stderr,
            )
        sys.exit(1)

    return all_rows, stats


def build_intervals_and_indices(cic_dir: Path, unpartnered_timeout_s: float = 120.0, log_fn=None):
    all_rows, stats = _load_attack_logs_fast(cic_dir, log_fn=log_fn)

    rows_by_scen = defaultdict(list)
    rows_by_target = defaultdict(list)
    interval_marker_rows = []
    log_dates_by_target = defaultdict(set)

    for entry in all_rows:
        scen = entry["scenario"]
        tgt = entry["target_ip"]
        rows_by_scen[scen].append(entry)
        rows_by_target[tgt].append(entry)
        log_dates_by_target[tgt].add(entry["date"])

        atk_low = entry["attack"].strip().strip('"').strip().lower()
        if scen == "compromised-ied":
            if atk_low.startswith("starting ") or atk_low.endswith("complete"):
                interval_marker_rows.append(entry)
        elif scen == "compromised-scada":
            if atk_low.endswith("complete") or entry["norm_name"] in SCADA_PAIR_NAMES:
                interval_marker_rows.append(entry)

    all_rows.sort(key=lambda x: x["ts"])
    all_ts = [x["ts"] for x in all_rows]

    by_target_sorted = {}
    by_target_ts = {}
    len_rows_by_target = {}
    len_ts_by_target = {}
    for tgt, lst in rows_by_target.items():
        lst.sort(key=lambda x: x["ts"])
        by_target_sorted[tgt] = lst
        by_target_ts[tgt] = [x["ts"] for x in lst]
        lr = [r for r in lst if "length" in r["norm_name"]]
        len_rows_by_target[tgt] = lr
        len_ts_by_target[tgt] = [r["ts"] for r in lr]

    intervals_by_target, raw_mstats = _build_intervals_from_rows(interval_marker_rows, unpartnered_timeout_s)
    marker_stats = {
        "starting_total": raw_mstats["starting_total"],
        "starting_partnered_complete": raw_mstats["starting_partnered_complete"],
        "starting_unpartnered_closed_120s": raw_mstats["starting_unpartnered_closed"],
        "scada_pair_total_starts": raw_mstats["scada_pair_total_starts"],
        "scada_pair_partnered_complete": raw_mstats["scada_pair_partnered_complete"],
        "scada_pair_unpartnered_closed_120s": raw_mstats["scada_pair_unpartnered_closed"],
    }

    ied_distinct_targets = sorted({e["target_ip"] for e in rows_by_scen.get("compromised-ied", [])})

    return {
        "all_rows": all_rows,
        "all_ts": all_ts,
        "interval_marker_rows": interval_marker_rows,
        "rows_by_scen": dict(rows_by_scen),
        "by_target_sorted": by_target_sorted,
        "by_target_ts": by_target_ts,
        "len_rows_by_target": len_rows_by_target,
        "len_ts_by_target": len_ts_by_target,
        "intervals_by_target": intervals_by_target,
        "log_dates_by_target": log_dates_by_target,
        "marker_stats": marker_stats,
        "ied_distinct_targets": ied_distinct_targets,
        "loader_file_count": len(stats),
        "total_log_rows": len(all_rows),
    }


def nearest_row_in_list(ts_val: float, rows: list, ts_list: list):
    if not rows:
        return None, None
    i = bisect.bisect_left(ts_list, ts_val)
    best = None
    best_gap = float("inf")
    for cand in (i - 1, i, i + 1):
        if 0 <= cand < len(rows):
            g = abs(ts_list[cand] - ts_val)
            if g < best_gap:
                best_gap = g
                best = rows[cand]
    return best, best_gap


def _scan_extra_li_file(args):
    ds, scen, rel, full_p_str, cached = args
    extra = []
    for pkt, raw_adu, meta in stream_pcap_debug(full_p_str):
        if not pkt.length_inconsistent:
            continue
        k = _asm_key(pkt)
        if k in cached:
            continue
        is_bc = (ds == "cic" and scen == "compromised-ied" and (pkt.mbap_length == 4) and len(raw_adu) >= 9)
        cls = "byte_count_inconsistent" if is_bc else "mbap_length_inconsistent"
        bc_val = int(raw_adu[8]) if is_bc else None
        extra.append({
            "source": "extra_rescan",
            "dataset": ds,
            "scenario": scen,
            "rel_path": rel,
            "abs_path": str(Path(full_p_str).resolve()),
            "fn": int(meta["end_frame_number"]),
            "ts": float(pkt.timestamp),
            "src_ip": pkt.src_ip,
            "src_port": int(pkt.src_port),
            "dst_ip": pkt.dst_ip,
            "dst_port": int(pkt.dst_port),
            "tid": int(pkt.transaction_id),
            "fc": int(pkt.function_code),
            "declared_mbap_len": int(pkt.mbap_length or 0),
            "pdu_byte_count": bc_val,
            "class": cls,
            "adu_hex": raw_adu.hex(),
        })
    return rel, extra


def load_all_1657_frames(cic_dir: Path, frazao_dir: Path, log_fn=None):
    cache_path = REPO_ROOT / "data/processed/length_inconsistent_cache.json"
    with open(cache_path, "r", encoding="utf-8") as f:
        cache = json.load(f)

    cache_keys_by_rel = defaultdict(set)
    frames = []
    for ev in cache:
        rel = ev["rel_path"]
        cache_keys_by_rel[rel].add(_cache_key(ev))
        flow = ev["flow"]
        p_hex = ev.get("payload_hex", "")
        fc = int(p_hex[14:16], 16) if len(p_hex) >= 16 else 1
        frames.append({
            "source": "cache",
            "dataset": ev["dataset"],
            "scenario": ev["scenario"],
            "rel_path": rel,
            "abs_path": str(((cic_dir if ev["dataset"] == "cic" else frazao_dir) / rel).resolve()),
            "fn": int(ev["fn"]),
            "ts": float(ev["ts"]),
            "src_ip": flow[0],
            "src_port": int(flow[1]),
            "dst_ip": flow[2],
            "dst_port": int(flow[3]),
            "tid": int(ev["tid"]),
            "fc": fc,
            "declared_mbap_len": int(ev["declared_mbap_len"]),
            "pdu_byte_count": None,
            "class": "mbap_length_inconsistent",
        })

    # Find discrepancy files dynamically from census CSV
    c_asm = pd.read_csv(REPO_ROOT / "data/processed/corpus_census_assembler.csv")
    expected_total = int(c_asm["length_inconsistent_frames"].sum())
    li_files = c_asm[c_asm["length_inconsistent_frames"] > 0]
    tasks = []
    for _, row in li_files.iterrows():
        rel = row["relative_path"]
        census_cnt = int(row["length_inconsistent_frames"])
        cached = cache_keys_by_rel.get(rel, set())
        if census_cnt <= len(cached):
            continue
        ds = row["dataset"]
        scen = row["scenario"]
        full_p = (cic_dir if ds == "cic" else frazao_dir) / rel
        tasks.append((ds, scen, rel, str(full_p), cached))

    t0 = time.time()
    if log_fn is not None:
        log_fn(f"Rescanning {len(tasks)} discrepancy PCAPs for extra LI frames...")
    extra_by_rel = {}
    max_workers = min(4, os.cpu_count() or 1)
    executor = ProcessPoolExecutor(max_workers=max_workers)
    try:
        fut_map = {executor.submit(_scan_extra_li_file, t): t[2] for t in tasks}
        done = 0
        for fut in as_completed(fut_map):
            rel, extra = fut.result()
            extra_by_rel[rel] = extra
            done += 1
            if log_fn is not None:
                log_fn(f"Rescan {done}/{len(tasks)}: {rel} (+{len(extra)} extra, {time.time() - t0:.1f}s)")
    finally:
        executor.shutdown(wait=False, cancel_futures=True)

    for rel in sorted(extra_by_rel):
        frames.extend(extra_by_rel[rel])

    assert len(frames) == expected_total, f"Expected {expected_total} total LI frames from census, got {len(frames)}"
    mbap_cnt = sum(1 for x in frames if x["class"] == "mbap_length_inconsistent")
    bc_cnt = sum(1 for x in frames if x["class"] == "byte_count_inconsistent")
    assert (mbap_cnt + bc_cnt) == len(frames), f"Class split {mbap_cnt}+{bc_cnt} != {len(frames)}"
    return frames


def gap_bucket(gap):
    if gap is None:
        return ">60s_or_none"
    if gap < 1.0:
        return "<1s"
    if gap <= 5.0:
        return "1s-5s"
    if gap <= 15.0:
        return "5s-15s"
    if gap <= 60.0:
        return "15s-60s"
    return ">60s_or_none"


def _build_intervals_from_rows(all_rows: list, unpartnered_timeout_s: float):
    intervals_by_target = defaultdict(list)
    marker_stats = {
        "starting_total": 0,
        "starting_partnered_complete": 0,
        "starting_unpartnered_closed": 0,
        "scada_pair_total_starts": 0,
        "scada_pair_partnered_complete": 0,
        "scada_pair_unpartnered_closed": 0,
    }
    grouped = defaultdict(list)
    for e in all_rows:
        grouped[(e["scenario"], e["target_ip"])].append(e)

    for (scen, tgt), evs in grouped.items():
        evs.sort(key=lambda x: x["ts"])
        open_starts = defaultdict(list)
        for e in evs:
            atk = e["attack"].strip().strip('"').strip()
            nn = e["norm_name"]
            is_start = atk.lower().startswith("starting ")
            is_comp = atk.lower().endswith("complete")

            if scen == "compromised-ied":
                if is_start:
                    marker_stats["starting_total"] += 1
                    open_starts[nn].append(e)
                elif is_comp and open_starts.get(nn):
                    st = open_starts[nn].pop(0)
                    marker_stats["starting_partnered_complete"] += 1
                    intervals_by_target[tgt].append({
                        "start": st["ts"],
                        "end": e["ts"],
                        "name": st["attack"],
                        "norm_name": nn,
                        "is_length": ("length" in nn),
                        "partnered": True,
                    })
            elif scen == "compromised-scada":
                if is_comp and open_starts.get(nn):
                    st = open_starts[nn].pop(0)
                    marker_stats["scada_pair_partnered_complete"] += 1
                    intervals_by_target[tgt].append({
                        "start": st["ts"],
                        "end": e["ts"],
                        "name": st["attack"],
                        "norm_name": nn,
                        "is_length": ("length" in nn),
                        "partnered": True,
                    })
                elif (not is_comp) and nn in ("length manipulation", "stacked modbus frames", "payload injection", "query flooding", "replay", "brute force or specific"):
                    marker_stats["scada_pair_total_starts"] += 1
                    open_starts[nn].append(e)

        leftover = [item for lst in open_starts.values() for item in lst]
        leftover.sort(key=lambda x: x["ts"])
        for idx, st in enumerate(leftover):
            next_ts = leftover[idx + 1]["ts"] if idx + 1 < len(leftover) else float("inf")
            end_ts = min(st["ts"] + unpartnered_timeout_s, next_ts)
            if st["scenario"] == "compromised-ied":
                marker_stats["starting_unpartnered_closed"] += 1
            else:
                marker_stats["scada_pair_unpartnered_closed"] += 1
            intervals_by_target[tgt].append({
                "start": st["ts"],
                "end": end_ts,
                "name": st["attack"],
                "norm_name": st["norm_name"],
                "is_length": ("length" in st["norm_name"]),
                "partnered": False,
            })

    return intervals_by_target, marker_stats


def _evaluate_venn_1549(cic_mbap_frames: list, log_idx: dict, unpartnered_timeout_s: float):
    intervals_by_target, _ = _build_intervals_from_rows(log_idx["interval_marker_rows"], unpartnered_timeout_s)
    len_rows_by_target = log_idx["len_rows_by_target"]
    len_ts_by_target = log_idx["len_ts_by_target"]
    log_dates_by_target = log_idx["log_dates_by_target"]

    by_scen = defaultdict(lambda: {
        "total": 0, "A_total": 0, "A_nearest_len_5s": 0, "B_total": 0,
        "A_and_B": 0, "A_only": 0, "B_only": 0, "neither": 0, "no_log_target_date": 0,
        "inside_other_interval": 0,
    })
    ied_other_interval_names = Counter()
    ied_other_partnered_counts = Counter()

    for fr in cic_mbap_frames:
        sc = fr["scenario"]
        tgt_ip = "185.175.0.4" if sc == "external" else fr["dst_ip"]
        date_str = datetime.datetime.utcfromtimestamp(fr["ts"]).strftime("%Y-%m-%d")

        s = by_scen[sc]
        s["total"] += 1
        if date_str not in log_dates_by_target.get(tgt_ip, set()):
            s["no_log_target_date"] += 1
            continue

        r_len, g_len = nearest_row_in_list(fr["ts"], len_rows_by_target.get(tgt_ip, []), len_ts_by_target.get(tgt_ip, []))
        cond_a = (r_len is not None and g_len <= 5.0)
        r_any, g_any = nearest_row_in_list(fr["ts"], log_idx["by_target_sorted"].get(tgt_ip, []), log_idx["by_target_ts"].get(tgt_ip, []))
        cond_a_nearest = (r_any is not None and g_any <= 5.0 and "length" in r_any["attack"].lower())
        if cond_a_nearest:
            s["A_nearest_len_5s"] += 1

        ivs = intervals_by_target.get(tgt_ip, [])
        in_len_ivs = [iv for iv in ivs if iv["start"] <= fr["ts"] <= iv["end"] and iv["is_length"]]
        cond_b = len(in_len_ivs) > 0
        other_ivs = [iv for iv in ivs if iv["start"] <= fr["ts"] <= iv["end"] and not iv["is_length"]]
        if (not cond_b) and other_ivs:
            s["inside_other_interval"] += 1
            if sc == "compromised-ied":
                nm = "; ".join(sorted({iv["name"] for iv in other_ivs}))
                ied_other_interval_names[nm] += 1
                part = "partnered" if any(iv["partnered"] for iv in other_ivs) else f"unpartnered_T{int(unpartnered_timeout_s)}s"
                ied_other_partnered_counts[part] += 1

        if cond_a:
            s["A_total"] += 1
        if cond_b:
            s["B_total"] += 1

        if cond_a and cond_b:
            s["A_and_B"] += 1
        elif cond_a and not cond_b:
            s["A_only"] += 1
        elif cond_b and not cond_a:
            s["B_only"] += 1
        else:
            s["neither"] += 1

    rows = []
    tot = {
        "total": 0, "A_total": 0, "A_nearest_len_5s": 0, "B_total": 0,
        "A_and_B": 0, "A_only": 0, "B_only": 0, "neither": 0, "no_log_target_date": 0,
        "inside_other_interval": 0,
    }
    for sc in sorted(by_scen):
        d = by_scen[sc]
        assert (d["A_and_B"] + d["A_only"] + d["B_only"] + d["neither"] + d["no_log_target_date"]) == d["total"]
        assert d["A_total"] == d["A_and_B"] + d["A_only"]
        assert d["B_total"] == d["A_and_B"] + d["B_only"]
        rows.append({"scenario": sc, **d})
        for k in tot:
            tot[k] += d[k]
    assert tot["total"] == len(cic_mbap_frames)
    assert (tot["A_and_B"] + tot["A_only"] + tot["B_only"] + tot["neither"] + tot["no_log_target_date"]) == len(cic_mbap_frames)

    return {
        "unpartnered_timeout_s": unpartnered_timeout_s,
        "rows": rows,
        "totals": tot,
        "ied_inside_other_interval_names": dict(ied_other_interval_names.most_common()),
        "ied_inside_other_partnered": dict(ied_other_partnered_counts),
    }


def _reconcile_legacy_1441(cic_mbap_frames: list, log_idx: dict):
    by_ip = log_idx["by_target_sorted"]
    by_ip_ts = log_idx["by_target_ts"]
    all_rows = log_idx["all_rows"]
    all_ts = log_idx["all_ts"]

    m_5s_all = 0
    m_5s_len_only = 0
    for fr in cic_mbap_frames:
        sc = fr["scenario"]
        if sc == "external":
            cand_r, cand_ts = all_rows, all_ts
        else:
            cand_r = by_ip.get(fr["dst_ip"], [])
            cand_ts = by_ip_ts.get(fr["dst_ip"], [])
            if not cand_r:
                cand_r = by_ip.get(fr["src_ip"], [])
                cand_ts = by_ip_ts.get(fr["src_ip"], [])
        best_r, best_g = nearest_row_in_list(fr["ts"], cand_r, cand_ts)
        if best_r is not None and best_g <= 5.0:
            m_5s_all += 1
            if "length" in best_r["attack"].lower():
                m_5s_len_only += 1
    return {
        "legacy_any_row_within_5s_inc_external_anylog": m_5s_all,
        "legacy_nearest_is_length_within_5s": m_5s_len_only,
    }


def _compute_bidirectional_fdi(bc_frames: list, log_idx: dict):
    ied_rows = log_idx["rows_by_scen"].get("compromised-ied", [])
    fdi_rows = [r for r in ied_rows if "false data injection" in r["attack"].lower()]
    fdi_rows_sorted = sorted(fdi_rows, key=lambda x: x["ts"])

    bc_with_fdi_5s = 0
    bc_by_rel = Counter()
    for fr in bc_frames:
        bc_by_rel[fr["rel_path"]] += 1
        rows_t = [r for r in fdi_rows_sorted if r["target_ip"] == fr["dst_ip"]]
        ts_t = [r["ts"] for r in rows_t]
        best_r, best_g = nearest_row_in_list(fr["ts"], rows_t, ts_t)
        if best_r is not None and best_g <= 5.0:
            bc_with_fdi_5s += 1

    bc_by_tgt = defaultdict(list)
    for fr in bc_frames:
        bc_by_tgt[fr["dst_ip"]].append(fr["ts"])
    for k in bc_by_tgt:
        bc_by_tgt[k].sort()

    fdi_matched = 0
    fdi_unmatched = 0
    fdi_unmatched_dates = Counter()
    fdi_matched_copy_counts = Counter()
    for r in fdi_rows_sorted:
        cands = bc_by_tgt.get(r["target_ip"], [])
        lo = bisect.bisect_left(cands, r["ts"] - 5.0)
        hi = bisect.bisect_right(cands, r["ts"] + 5.0)
        n_hits = hi - lo
        if n_hits > 0:
            fdi_matched += 1
            fdi_matched_copy_counts[n_hits] += 1
        else:
            fdi_unmatched += 1
            fdi_unmatched_dates[r["date"]] += 1

    return {
        "total_byte_count_frames": len(bc_frames),
        "byte_count_with_fdi_row_5s": bc_with_fdi_5s,
        "total_fdi_log_rows_compromised_ied": len(fdi_rows_sorted),
        "fdi_rows_with_byte_count_frame_5s": fdi_matched,
        "fdi_rows_without_byte_count_frame_5s": fdi_unmatched,
        "fdi_unmatched_by_date": dict(fdi_unmatched_dates),
        "fdi_distinct_target_ips": sorted({r["target_ip"] for r in fdi_rows_sorted}),
        "fdi_matched_frame_multiplicity_hist": {str(k): v for k, v in sorted(fdi_matched_copy_counts.items())},
        "byte_count_frames_by_capture": dict(bc_by_rel),
    }


def main():
    cic_dir = find_cic_directory()
    frazao_dir = get_frazao_dir()

    prog_log = RESULTS_DIR / "section_g_progress.log"
    if prog_log.exists():
        prog_log.unlink()

    def _log(msg: str):
        ts_s = datetime.datetime.now().strftime("%H:%M:%S")
        line = f"[{ts_s}] {msg}"
        print(line, flush=True)
        prog_log.parent.mkdir(parents=True, exist_ok=True)
        with open(prog_log, "a", encoding="utf-8") as lf:
            lf.write(line + "\n")

    _log("Section G: loading CIC attack log CSVs and discrepancy LI frames...")
    log_idx = build_intervals_and_indices(cic_dir, log_fn=_log)
    frames = load_all_1657_frames(cic_dir, frazao_dir, log_fn=_log)

    # Part G.1: Classify all 1,657 frames under Rule (b)
    matrix = defaultdict(lambda: {b: 0 for b in BUCKETS})
    for fr in frames:
        sc = fr["scenario"]
        cls = fr["class"]
        if fr["dataset"] == "frazao":
            matrix[(sc, cls)]["no_logs_frazao"] += 1
            continue

        # Target IP selection: victim (dst_ip) across all CIC scenarios (external -> 185.175.0.4)
        tgt_ip = "185.175.0.4" if sc == "external" else fr["dst_ip"]
        date_str = datetime.datetime.utcfromtimestamp(fr["ts"]).strftime("%Y-%m-%d")

        if date_str not in log_idx["log_dates_by_target"].get(tgt_ip, set()):
            matrix[(sc, cls)]["no_log_target_date"] += 1
            continue

        # Check intervals on tgt_ip
        ivs = log_idx["intervals_by_target"].get(tgt_ip, [])
        in_len = any(iv["start"] <= fr["ts"] <= iv["end"] and iv["is_length"] for iv in ivs)
        in_oth = (not in_len) and any(iv["start"] <= fr["ts"] <= iv["end"] for iv in ivs)

        if in_len:
            matrix[(sc, cls)]["inside_length_interval"] += 1
            continue
        if in_oth:
            matrix[(sc, cls)]["inside_other_interval"] += 1
            continue

        # Check +-5s per-row match on tgt_ip
        t_rows = log_idx["by_target_sorted"].get(tgt_ip, [])
        t_ts = log_idx["by_target_ts"].get(tgt_ip, [])
        best_r, best_g = nearest_row_in_list(fr["ts"], t_rows, t_ts)
        if best_r is not None and best_g <= 5.0:
            if "length" in best_r["attack"].lower():
                matrix[(sc, cls)]["within_5s_length_row"] += 1
            else:
                matrix[(sc, cls)]["within_5s_other_row"] += 1
        else:
            matrix[(sc, cls)]["outside_everything"] += 1

    rule_b_rows = []
    tot_buckets = {b: 0 for b in BUCKETS}
    for (sc, cls) in sorted(matrix):
        row_d = dict(matrix[(sc, cls)])
        row_tot = sum(row_d.values())
        rule_b_rows.append({"scenario": sc, "class": cls, **row_d, "total": row_tot})
        for b in BUCKETS:
            tot_buckets[b] += row_d[b]
    assert sum(tot_buckets.values()) == len(frames)

    # Part G.2: 106 byte_count_inconsistent audit + gap histogram + 20 samples
    bc_frames = [f for f in frames if f["class"] == "byte_count_inconsistent"]
    bc_sorted = sorted(bc_frames, key=lambda x: (x["rel_path"], x["fn"]))
    bc_sample20 = random.Random(20261113).sample(bc_sorted, 20)

    hist_dst_ip = Counter()
    hist_src_ip = Counter()
    hist_any_target = Counter()
    bc_atk_names_5s = Counter()

    for fr in bc_frames:
        # 1) Lookup by dst_ip (185.175.0.2 = victim HMI)
        r_d, g_d = nearest_row_in_list(fr["ts"], log_idx["by_target_sorted"].get(fr["dst_ip"], []), log_idx["by_target_ts"].get(fr["dst_ip"], []))
        hist_dst_ip[gap_bucket(g_d)] += 1
        if r_d is not None and g_d <= 5.0:
            bc_atk_names_5s[r_d["attack"]] += 1

        # 2) Lookup by src_ip (185.175.0.5 = server IED)
        _, g_s = nearest_row_in_list(fr["ts"], log_idx["by_target_sorted"].get(fr["src_ip"], []), log_idx["by_target_ts"].get(fr["src_ip"], []))
        hist_src_ip[gap_bucket(g_s)] += 1

        # 3) Lookup across ANY target in all logs
        _, g_a = nearest_row_in_list(fr["ts"], log_idx["all_rows"], log_idx["all_ts"])
        hist_any_target[gap_bucket(g_a)] += 1

    bc_samples_out = []
    for idx, fr in enumerate(bc_sample20, 1):
        r_any, g_any = nearest_row_in_list(fr["ts"], log_idx["all_rows"], log_idx["all_ts"])
        within_60 = (r_any is not None and g_any <= 60.0)
        bc_samples_out.append({
            "idx": idx,
            "rel_path": fr["rel_path"],
            "abs_path": fr["abs_path"],
            "fn": fr["fn"],
            "ts": fr["ts"],
            "src": f"{fr['src_ip']}:{fr['src_port']}",
            "dst": f"{fr['dst_ip']}:{fr['dst_port']}",
            "tid": fr["tid"],
            "fc": fr["fc"],
            "declared_mbap_len": fr["declared_mbap_len"],
            "pdu_byte_count": fr["pdu_byte_count"],
            "nearest_any_target_ip": r_any["target_ip"] if within_60 else "NONE_<=60s",
            "nearest_any_attack": r_any["attack"] if within_60 else "NONE_<=60s",
            "nearest_any_gap_s": round(g_any, 4) if within_60 else None,
        })

    # Part G.3: 20 random mbap_length_inconsistent CIC frames + aggregate victim vs attacker check
    mbap_cic = sorted(
        [f for f in frames if f["class"] == "mbap_length_inconsistent" and f["dataset"] == "cic"],
        key=lambda x: (x["rel_path"], x["fn"]),
    )
    mbap_sample20 = random.Random(20261113).sample(mbap_cic, 20)

    mbap_samples_out = []
    for idx, fr in enumerate(mbap_sample20, 1):
        r_any, g_any = nearest_row_in_list(fr["ts"], log_idx["all_rows"], log_idx["all_ts"])
        within_5 = (r_any is not None and g_any <= 5.0)
        tgt_found = r_any["target_ip"] if (r_any and g_any <= 60.0) else None
        if tgt_found == fr["dst_ip"]:
            key_role = "victim (dst_ip)"
        elif tgt_found == fr["src_ip"]:
            key_role = "attacker (src_ip)"
        elif tgt_found is None:
            key_role = "no_log_<=60s"
        else:
            key_role = f"other ({tgt_found})"

        mbap_samples_out.append({
            "idx": idx,
            "scenario": fr["scenario"],
            "rel_path": fr["rel_path"],
            "abs_path": fr["abs_path"],
            "fn": fr["fn"],
            "ts": fr["ts"],
            "src": f"{fr['src_ip']}:{fr['src_port']}",
            "dst": f"{fr['dst_ip']}:{fr['dst_port']}",
            "tid": fr["tid"],
            "declared_mbap_len": fr["declared_mbap_len"],
            "nearest_log_target_ip": tgt_found or "NONE",
            "nearest_log_attack": r_any["attack"] if (r_any and g_any <= 60.0) else "NONE",
            "nearest_log_gap_s": round(g_any, 4) if (r_any and g_any <= 60.0) else None,
            "keyed_by": key_role,
        })

    # Full CIC victim vs attacker aggregation
    victim_matches_all = 0
    attacker_matches_all = 0
    no_log_all = 0
    for fr in [f for f in frames if f["dataset"] == "cic"]:
        r_d, g_d = nearest_row_in_list(fr["ts"], log_idx["by_target_sorted"].get(fr["dst_ip"], []), log_idx["by_target_ts"].get(fr["dst_ip"], []))
        r_s, g_s = nearest_row_in_list(fr["ts"], log_idx["by_target_sorted"].get(fr["src_ip"], []), log_idx["by_target_ts"].get(fr["src_ip"], []))
        if r_d is not None and g_d <= 5.0:
            victim_matches_all += 1
        elif r_s is not None and g_s <= 5.0:
            attacker_matches_all += 1
        else:
            no_log_all += 1

    # Section G.1 & G.2: Non-exclusive Venn table for CIC mbap_length_inconsistent frames + sensitivity
    cic_mbap_frames = [f for f in frames if f["dataset"] == "cic" and f["class"] == "mbap_length_inconsistent"]
    fz_mbap_frames = [f for f in frames if f["dataset"] == "frazao"]
    assert len(cic_mbap_frames) + len(fz_mbap_frames) + len(bc_frames) == len(frames)

    _log(f"Evaluating Rule (b), non-exclusive Venn ({len(cic_mbap_frames)} CIC mbap), sensitivity 10s/120s/3600s, and bidirectional FDI...")
    venn_120 = _evaluate_venn_1549(cic_mbap_frames, log_idx, unpartnered_timeout_s=120.0)
    venn_10 = _evaluate_venn_1549(cic_mbap_frames, log_idx, unpartnered_timeout_s=10.0)
    venn_3600 = _evaluate_venn_1549(cic_mbap_frames, log_idx, unpartnered_timeout_s=3600.0)
    legacy_1441 = _reconcile_legacy_1441(cic_mbap_frames, log_idx)
    fdi_bidir = _compute_bidirectional_fdi(bc_frames, log_idx)

    out = {
        "total_flagged_frames": len(frames),
        "mbap_length_inconsistent_count": len(cic_mbap_frames) + len(fz_mbap_frames),
        "cic_mbap_length_inconsistent_count": len(cic_mbap_frames),
        "frazao_mbap_length_inconsistent_count": len(fz_mbap_frames),
        "byte_count_inconsistent_count": len(bc_frames),
        "log_loader_summary": {
            "files_loaded": log_idx["loader_file_count"],
            "total_rows": log_idx["total_log_rows"],
            "compromised_ied_distinct_target_ips": log_idx["ied_distinct_targets"],
            "marker_stats": log_idx["marker_stats"],
        },
        "rule_b_buckets": BUCKETS,
        "rule_b_table": rule_b_rows,
        "rule_b_totals": {**tot_buckets, "total": sum(tot_buckets.values())},
        "non_exclusive_venn_1549": venn_120,
        "legacy_1441_reconciliation": legacy_1441,
        "unpartnered_timeout_sensitivity": [
            {"timeout_s": 10.0, "totals": venn_10["totals"], "rows": venn_10["rows"]},
            {"timeout_s": 120.0, "totals": venn_120["totals"], "rows": venn_120["rows"]},
            {"timeout_s": 3600.0, "totals": venn_3600["totals"], "rows": venn_3600["rows"]},
        ],
        "byte_count_audit": {
            "count": len(bc_frames),
            "hist_by_dst_ip_185_175_0_2": dict(hist_dst_ip),
            "hist_by_src_ip_185_175_0_5": dict(hist_src_ip),
            "hist_by_any_target": dict(hist_any_target),
            "attack_names_within_5s_dst_ip": dict(bc_atk_names_5s),
            "bidirectional_fdi": fdi_bidir,
            "samples_20": bc_samples_out,
        },
        "mbap_victim_vs_attacker": {
            "all_cic_matched_dst_ip_5s": victim_matches_all,
            "all_cic_matched_src_ip_5s": attacker_matches_all,
            "all_cic_unmatched_5s": no_log_all,
            "samples_20": mbap_samples_out,
        },
    }

    out_path = RESULTS_DIR / "section_g_anomalies_logs.json"
    write_json(out_path, out)
    print(f"Section G written to {out_path}", flush=True)
    print("Rule (b) totals:", out["rule_b_totals"])
    print("Distinct TargetIPs in compromised-ied logs:", out["log_loader_summary"]["compromised_ied_distinct_target_ips"])
    print("106 byte_count hist vs .2:", dict(hist_dst_ip), "| vs .5:", dict(hist_src_ip), "| atk names <=5s:", dict(bc_atk_names_5s))
    print("All CIC victim (.dst_ip) vs attacker (.src_ip):", victim_matches_all, attacker_matches_all, no_log_all)


if __name__ == "__main__":
    main()
