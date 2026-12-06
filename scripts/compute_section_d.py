"""
scripts/compute_section_d.py

Computes Section D (Latency pairs & timestamp forensics in network-wide-normal-16.pcap):
- Mean packets/sec, total wire packets, capture duration
- Global timestamp monotonicity check and duplicate-capture within 1 ms check
- All Modbus request-response pairs (6-tuple + TID FIFO) and top 20 largest latency pairs
- Per-pair diagnostics: resp_fn - req_fn, packets in interval, same (client_port, tid) within +-120s,
  duplicates within 1 ms, 5 wire frames before request and 5 after response
- Pre-written deterministic classifier: mispaired / duplicate_capture / genuinely_late / timestamp_order_artefact / other
- Common-stall test for two-IED simultaneous ~40.6s response pairs
- T_response candidates: (a) 2.0 * max, (b) 2.0 * p99.9, (c) 2.0 * p99.99 after removing mispaired & duplicates
Writes results/section_d_latency_pairs.json.
"""

import sys
import math
from pathlib import Path
from collections import defaultdict, Counter, deque

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from scripts.corpus_census import find_cic_directory
from backend.parser.assembler import stream_pcap_debug
from scripts.common_audit import RESULTS_DIR, file_provenance, iter_raw_tcp_502, iter_raw_tcp_502_with_ack, write_json


def _percentile(sorted_vals, q: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, max(0, int(math.floor(q * (len(sorted_vals) - 1)))))
    return float(sorted_vals[idx])


def _fmt_flags(flags: int) -> str:
    names = []
    if flags & 0x02:
        names.append("SYN")
    if flags & 0x10:
        names.append("ACK")
    if flags & 0x08:
        names.append("PSH")
    if flags & 0x01:
        names.append("FIN")
    if flags & 0x04:
        names.append("RST")
    return "+".join(names) if names else "NONE"


def classify_pair(diag: dict) -> str:
    """Pre-written deterministic classification rules for latency pairs."""
    if diag["dt"] < 0 or diag["non_monotonic_in_interval"] > 0:
        return "timestamp_order_artefact"
    if diag["req_has_dup_1ms"] or diag["resp_has_dup_1ms"]:
        return "duplicate_capture"
    if diag["has_shorter_same_flow_tid_match"] or not diag["fc_valid"]:
        return "mispaired"
    if diag["fc_valid"]:
        return "genuinely_late"
    return "other"


def main():
    cic_dir = find_cic_directory()
    rel_path = "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap"
    nw16_path = cic_dir / rel_path
    print(f"Section D: Pass 1 (wire monotonicity & 1 ms duplicates) on {rel_path}...", flush=True)

    # Pass 1: Raw wire scan for monotonicity, mean pps, and 1 ms duplicates
    total_wire_pkts = 0
    t_first = None
    t_last = None
    prev_ts = None
    non_monotonic_events = []
    non_monotonic_fn_set = set()

    # Exact duplicate tracking: key = (sip, sp, dip, dp, seq, payload) -> list of (fn, ts)
    # Using fixed-size last-seen list per signature (O(1) memory if bounded or pruned, here 1.16M frames -> track only last seen!)
    last_tcp_by_sig = {}
    dup_pairs_all_tcp = {}      # fn -> {"peer_fn": ..., "dt_s": ..., "has_payload": bool}
    dup_pairs_payload_tcp = {}  # fn -> {"peer_fn": ..., "dt_s": ...}
    dup_total_all = 0
    dup_total_payload = 0

    for fn, ts, sip, sp, dip, dp, flags, seq, ack, payload in iter_raw_tcp_502_with_ack(str(nw16_path)):
        total_wire_pkts += 1
        if t_first is None:
            t_first = ts
        t_last = ts

        if prev_ts is not None and ts < prev_ts:
            non_monotonic_fn_set.add(fn)
            non_monotonic_events.append({
                "fn": fn,
                "prev_ts": prev_ts,
                "ts": ts,
                "jump_s": ts - prev_ts,
            })
        prev_ts = ts

        if sip is not None:
            sig = (sip, sp, dip, dp, seq, ack, flags, payload)
            prev = last_tcp_by_sig.get(sig)
            if prev is not None:
                p_fn, p_ts = prev
                dt_dup = abs(ts - p_ts)
                if dt_dup <= 0.001:
                    dup_total_all += 1
                    dup_pairs_all_tcp[fn] = {"peer_fn": p_fn, "dt_s": dt_dup, "has_payload": len(payload) > 0}
                    dup_pairs_all_tcp.setdefault(p_fn, {"peer_fn": fn, "dt_s": dt_dup, "has_payload": len(payload) > 0})
                    if len(payload) > 0:
                        dup_total_payload += 1
                        dup_pairs_payload_tcp[fn] = {"peer_fn": p_fn, "dt_s": dt_dup}
                        dup_pairs_payload_tcp.setdefault(p_fn, {"peer_fn": fn, "dt_s": dt_dup})
            last_tcp_by_sig[sig] = (fn, ts)

    last_tcp_by_sig.clear()
    duration_s = (t_last - t_first) if (t_first is not None and t_last is not None) else 0.0
    mean_pps = (total_wire_pkts / duration_s) if duration_s > 0 else 0.0
    max_backward_jump_s = min((e["jump_s"] for e in non_monotonic_events), default=0.0)

    print(
        f"  Wire pkts={total_wire_pkts}, dur={duration_s:.2f}s, mean_pps={mean_pps:.3f}, "
        f"non_monotonic={len(non_monotonic_events)}, dups_all={dup_total_all}, dups_payload={dup_total_payload}",
        flush=True,
    )

    # Pass 2: Stream Modbus ADUs via assembler debug iterator to form all request-response pairs
    print("Section D: Pass 2 (Modbus ADU pairing)...", flush=True)
    all_adus = []
    pending = defaultdict(deque)
    pairs = []

    for pkt, raw_adu, meta in stream_pcap_debug(str(nw16_path)):
        fn = meta["end_frame_number"]
        rec = {
            "fn": fn,
            "ts": pkt.timestamp,
            "src_ip": pkt.src_ip,
            "src_port": pkt.src_port,
            "dst_ip": pkt.dst_ip,
            "dst_port": pkt.dst_port,
            "tid": pkt.transaction_id,
            "uid": pkt.unit_id,
            "fc": pkt.function_code,
            "is_request": pkt.is_request,
            "is_exception": pkt.is_exception,
            "is_retx": pkt.is_retransmission,
            "client_port": pkt.src_port if pkt.is_request else pkt.dst_port,
            "adu_hex": raw_adu.hex(),
        }
        all_adus.append(rec)

        if pkt.is_retransmission or pkt.length_inconsistent:
            continue

        if pkt.is_request:
            tkey = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.unit_id, pkt.transaction_id)
            pending[tkey].append(rec)
        else:
            rkey = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port, pkt.unit_id, pkt.transaction_id)
            if pending.get(rkey):
                req = pending[rkey].popleft()
                dt = pkt.timestamp - req["ts"]
                fc_valid = (pkt.function_code == req["fc"]) or (
                    (pkt.is_exception or pkt.function_code >= 128) and pkt.function_code == req["fc"] + 128
                )
                pairs.append({
                    "dt": dt,
                    "req_fn": req["fn"],
                    "resp_fn": fn,
                    "req_ts": req["ts"],
                    "resp_ts": pkt.timestamp,
                    "client_ip": req["src_ip"],
                    "client_port": req["src_port"],
                    "server_ip": req["dst_ip"],
                    "server_port": req["dst_port"],
                    "unit_id": req["uid"],
                    "tid": req["tid"],
                    "req_fc": req["fc"],
                    "resp_fc": pkt.function_code,
                    "fc_valid": fc_valid,
                    "req_adu_hex": req["adu_hex"],
                    "resp_adu_hex": raw_adu.hex(),
                    "tkey": rkey,
                })

    # Index all ADUs by (client_port, tid) and also by 6-tuple for fast +-120s lookup
    adus_by_port_tid = defaultdict(list)
    adus_by_6tuple = defaultdict(list)
    for r in all_adus:
        adus_by_port_tid[(r["client_port"], r["tid"])].append(r)
        if r["is_request"]:
            adus_by_6tuple[(r["src_ip"], r["src_port"], r["dst_ip"], r["dst_port"], r["uid"], r["tid"])].append(r)
        else:
            adus_by_6tuple[(r["dst_ip"], r["dst_port"], r["src_ip"], r["src_port"], r["uid"], r["tid"])].append(r)

    # Check global mispaired / dup flags across ALL pairs for candidate T_response calculations
    clean_latencies = []
    removed_from_all = {"duplicate_capture": 0, "mispaired": 0, "negative_dt": 0}
    for p in pairs:
        is_dup = (p["req_fn"] in dup_pairs_all_tcp) or (p["resp_fn"] in dup_pairs_all_tcp)
        has_shorter = False
        for o in adus_by_6tuple[p["tkey"]]:
            if o["fn"] == p["req_fn"] or o["fn"] == p["resp_fn"]:
                continue
            if o["is_request"] and p["req_ts"] < o["ts"] <= p["resp_ts"]:
                if (p["resp_ts"] - o["ts"]) < p["dt"]:
                    has_shorter = True
                    break
            elif (not o["is_request"]) and p["req_ts"] <= o["ts"] < p["resp_ts"]:
                if (o["ts"] - p["req_ts"]) < p["dt"]:
                    has_shorter = True
                    break
        is_misp = has_shorter or (not p["fc_valid"])
        if p["dt"] < 0:
            removed_from_all["negative_dt"] += 1
            continue
        if is_dup:
            removed_from_all["duplicate_capture"] += 1
            continue
        if is_misp:
            removed_from_all["mispaired"] += 1
            continue
        clean_latencies.append(p["dt"])

    clean_latencies.sort()
    max_clean = clean_latencies[-1] if clean_latencies else 0.0
    p999_clean = _percentile(clean_latencies, 0.999)
    p9999_clean = _percentile(clean_latencies, 0.9999)

    t_resp_candidates = {
        "max_latency_s": max_clean,
        "p99_9_latency_s": p999_clean,
        "p99_99_latency_s": p9999_clean,
        "raw_pair_count": len(pairs),
        "clean_pair_count": len(clean_latencies),
        "removed_counts": removed_from_all,
        "candidates": [
            {
                "rule": "(a) 2.0 x max",
                "t_response_s": 2.0 * max_clean,
                "t_response_ceil_s": math.ceil(2.0 * max_clean),
                "detect_60s_unanswered_at_s": 2.0 * max_clean,
            },
            {
                "rule": "(b) 2.0 x p99.9",
                "t_response_s": 2.0 * p999_clean,
                "t_response_ceil_s": math.ceil(2.0 * p999_clean),
                "detect_60s_unanswered_at_s": 2.0 * p999_clean,
            },
            {
                "rule": "(c) 2.0 x p99.99",
                "t_response_s": 2.0 * p9999_clean,
                "t_response_ceil_s": math.ceil(2.0 * p9999_clean),
                "detect_60s_unanswered_at_s": 2.0 * p9999_clean,
            },
        ],
    }

    # Sort all pairs by dt descending and inspect top 20
    pairs_sorted = sorted(pairs, key=lambda x: x["dt"], reverse=True)
    top20 = pairs_sorted[:20]

    # Collect frame windows needed in Pass 3 (context +-5 frames around req_fn and resp_fn + all frames inside each top-20 interval)
    context_needed = set()
    top20_intervals = []
    for idx, p in enumerate(top20):
        lo = min(p["req_fn"], p["resp_fn"])
        hi = max(p["req_fn"], p["resp_fn"])
        top20_intervals.append((idx, lo, hi))
        for f_ctx in range(max(1, p["req_fn"] - 5), p["req_fn"]):
            context_needed.add(f_ctx)
        for f_ctx in range(p["resp_fn"] + 1, p["resp_fn"] + 6):
            context_needed.add(f_ctx)
        context_needed.add(p["req_fn"])
        context_needed.add(p["resp_fn"])

    print("Section D: Pass 3 (interval gaps & +-5 surrounding wire frames for top 20)...", flush=True)
    ctx_frames = {}
    interval_max_gap = [0.0] * len(top20)
    interval_non_mono = [0] * len(top20)
    interval_all_pkts = [0] * len(top20)

    prev_ts3 = None
    for fn, ts, sip, sp, dip, dp, flags, seq, payload in iter_raw_tcp_502(str(nw16_path)):
        gap = (ts - prev_ts3) if prev_ts3 is not None else 0.0
        is_nm = (prev_ts3 is not None and ts < prev_ts3)
        prev_ts3 = ts

        if fn in context_needed:
            ctx_frames[fn] = {
                "fn": fn,
                "ts": ts,
                "dt_prev_s": gap,
                "flow": f"{sip}:{sp}->{dip}:{dp}" if sip else "non-502/non-tcp",
                "flags": _fmt_flags(flags) if sip else "-",
                "payload_len": len(payload),
                "adu_hex": payload.hex()[:32] if payload else "",
            }

        for idx, lo, hi in top20_intervals:
            if lo < fn <= hi:
                interval_all_pkts[idx] += 1
                if gap > interval_max_gap[idx]:
                    interval_max_gap[idx] = gap
                if is_nm:
                    interval_non_mono[idx] += 1

    # Assemble top 20 full records
    top20_results = []
    class_counts = Counter()

    for idx, p in enumerate(top20):
        rfn = p["req_fn"]
        sfn = p["resp_fn"]
        fgap = sfn - rfn
        pkts_between = max(0, abs(fgap) - 1)

        others_120 = []
        has_shorter_same = False
        for o in adus_by_port_tid[(p["client_port"], p["tid"])]:
            if o["fn"] == rfn or o["fn"] == sfn:
                continue
            if (p["req_ts"] - 120.0) <= o["ts"] <= (p["resp_ts"] + 120.0):
                same_flow = (
                    (o["is_request"] and (o["src_ip"], o["src_port"], o["dst_ip"], o["dst_port"], o["uid"], o["tid"]) == p["tkey"])
                    or ((not o["is_request"]) and (o["dst_ip"], o["dst_port"], o["src_ip"], o["src_port"], o["uid"], o["tid"]) == p["tkey"])
                )
                if same_flow:
                    if o["is_request"] and p["req_ts"] < o["ts"] <= p["resp_ts"] and (p["resp_ts"] - o["ts"]) < p["dt"]:
                        has_shorter_same = True
                    elif (not o["is_request"]) and p["req_ts"] <= o["ts"] < p["resp_ts"] and (o["ts"] - p["req_ts"]) < p["dt"]:
                        has_shorter_same = True
                others_120.append({
                    "fn": o["fn"],
                    "ts": o["ts"],
                    "dir": "REQ" if o["is_request"] else "RESP",
                    "flow": f"{o['src_ip']}:{o['src_port']}->{o['dst_ip']}:{o['dst_port']}",
                    "fc": o["fc"],
                    "same_6tuple": same_flow,
                })

        req_dup = dup_pairs_all_tcp.get(rfn)
        resp_dup = dup_pairs_all_tcp.get(sfn)

        diag = {
            "rank": idx + 1,
            "dt": p["dt"],
            "req_fn": rfn,
            "resp_fn": sfn,
            "frame_gap": fgap,
            "packets_in_interval": pkts_between,
            "expected_pkts_at_mean_pps": p["dt"] * mean_pps,
            "max_inter_pkt_gap_in_interval_s": interval_max_gap[idx],
            "non_monotonic_in_interval": interval_non_mono[idx],
            "req_ts": p["req_ts"],
            "resp_ts": p["resp_ts"],
            "flow": f"{p['client_ip']}:{p['client_port']}->{p['server_ip']}:{p['server_port']}",
            "server_ip": p["server_ip"],
            "client_port": p["client_port"],
            "tid": p["tid"],
            "req_fc": p["req_fc"],
            "resp_fc": p["resp_fc"],
            "fc_valid": p["fc_valid"],
            "other_same_port_tid_within_120s": others_120,
            "has_shorter_same_flow_tid_match": has_shorter_same,
            "req_has_dup_1ms": req_dup is not None,
            "resp_has_dup_1ms": resp_dup is not None,
            "dup_details": {"req_dup": req_dup, "resp_dup": resp_dup},
            "req_adu_hex": p["req_adu_hex"],
            "resp_adu_hex": p["resp_adu_hex"],
            "context_before_req": [ctx_frames[f] for f in range(max(1, rfn - 5), rfn) if f in ctx_frames],
            "context_after_resp": [ctx_frames[f] for f in range(sfn + 1, sfn + 6) if f in ctx_frames],
        }
        cls = classify_pair(diag)
        diag["classification"] = cls
        class_counts[cls] += 1
        top20_results.append(diag)

    # Check two-IED ~40.6s simultaneous pairs specifically
    two_ied_40s = [r for r in top20_results if 39.0 <= r["dt"] <= 42.0]
    two_ied_summary = {
        "pairs_in_39_42s": [
            {
                "rank": r["rank"],
                "dt": r["dt"],
                "req_fn": r["req_fn"],
                "resp_fn": r["resp_fn"],
                "packets_in_interval": r["packets_in_interval"],
                "expected_pkts_at_mean_pps": r["expected_pkts_at_mean_pps"],
                "max_inter_pkt_gap_in_interval_s": r["max_inter_pkt_gap_in_interval_s"],
                "req_ts": r["req_ts"],
                "resp_ts": r["resp_ts"],
                "server_ip": r["server_ip"],
                "tid": r["tid"],
            }
            for r in two_ied_40s
        ],
        "capture_wide_stall_explained": all(
            r["max_inter_pkt_gap_in_interval_s"] >= 0.9 * r["dt"] for r in two_ied_40s
        ) if two_ied_40s else False,
    }

    assert sum(class_counts.values()) == 20

    out = {
        "provenance": file_provenance(nw16_path, rel_path=rel_path),
        "file_stats": {
            "total_wire_packets": total_wire_pkts,
            "t_first": t_first,
            "t_last": t_last,
            "duration_s": duration_s,
            "mean_pps": mean_pps,
            "monotonic_timestamps": len(non_monotonic_events) == 0,
            "non_monotonic_frame_count": len(non_monotonic_events),
            "max_backward_jump_s": max_backward_jump_s,
            "non_monotonic_samples": non_monotonic_events[:5],
            "duplicate_frames_1ms_all_tcp": dup_total_all,
            "duplicate_frames_1ms_with_payload": dup_total_payload,
        },
        "top20_pairs": top20_results,
        "classification_counts": dict(class_counts),
        "two_ied_common_stall_analysis": two_ied_summary,
        "t_response_candidates": t_resp_candidates,
    }

    out_path = RESULTS_DIR / "section_d_latency_pairs.json"
    write_json(out_path, out)
    print(f"Section D written to {out_path}", flush=True)
    print("Top-20 classification:", dict(class_counts))
    print("Two-IED 40.6s stall analysis:", two_ied_summary)
    print("T_response candidates:", t_resp_candidates["candidates"])


if __name__ == "__main__":
    main()
