"""
scripts/compute_section_c.py

Computes Section C (FSM clean-only validation across 6 out-of-sample clean captures):
- Frozen FSM config provenance (backend/detectors/fsm_engine.py sha256_16 + calibrated T_response dicts)
- Separate wire_packets, port502_packets, assembler_adus, requests, responses, and pcap index hours
- Full 6-type x 5-stage alert breakdown: raw, after_cooldown, after_rule_i, after_rule_ii, remaining
- Complete accounting of all raw illegal_transition occurrences
- Up to 5 gated/emitted examples per alert type with exact PCAP wire frame numbers for re-read
- Computes FA/h per type from pcap index hours
Writes results/section_c_fsm_clean.json.
"""

import sys
from pathlib import Path
from collections import defaultdict, Counter, deque

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.paths import get_frazao_dir
from scripts.corpus_census import find_cic_directory
from backend.parser.modbus_parser import ParserStats
from backend.parser.assembler import stream_pcap_debug
from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine
from scripts.common_audit import RESULTS_DIR, file_provenance, iter_raw_tcp_502, write_json

ALERT_TYPES = [
    "orphan_response",
    "duplicate_tid",
    "fc_mismatch",
    "response_timeout",
    "illegal_transition",
    "replay_candidate",
]

STAT_TO_TYPE = {
    "orphan_responses": "orphan_response",
    "duplicate_tids": "duplicate_tid",
    "fc_mismatches": "fc_mismatch",
    "timeouts": "response_timeout",
    "illegal_transitions": "illegal_transition",
    "replay_candidates": "replay_candidate",
}


def scan_syn_flows(pcap_path: Path):
    """Returns dict {(src_ip, src_port, dst_ip, dst_port): first_syn_ts} for client->502 SYNs."""
    first_syn = {}
    t_first = None
    t_last = None
    for fn, ts, sip, sp, dip, dp, flags, seq, payload in iter_raw_tcp_502(str(pcap_path)):
        if t_first is None:
            t_first = ts
        t_last = ts
        if sip is not None and dp == 502 and (flags & 0x02) and not (flags & 0x10):
            key = (sip, sp, dip, dp)
            if key not in first_syn:
                first_syn[key] = ts
    return first_syn, t_first or 0.0, t_last or 0.0


def evaluate_clean_file(
    label: str,
    rel_path: str,
    pcap_path: Path,
    hours: float,
    census_row: pd.Series,
    calib_engine: ModbusFSMEngine,
):
    print(f"Section C: analyzing {rel_path} ({hours:.2f}h)...", flush=True)
    first_syn_by_flow, t_first, t_last = scan_syn_flows(pcap_path)

    cfg = FSMConfig(alert_cooldown_s=5.0, warmup_window_s=60.0)
    eng = ModbusFSMEngine(
        config=cfg,
        allowed_transitions=calib_engine.allowed_transitions,
        calibrated_timeouts=calib_engine.calibrated_timeouts,
    )

    pstats = ParserStats()
    asm_adus = 0
    requests = 0
    responses = 0

    # Track active pending request metadata synchronized 1-to-1 with eng.pending
    # Keyed by (client_ip, client_port, server_ip, server_port, unit_id, tid) -> deque[(req_fn, req_ts, req_fc, first_fn)]
    pending_meta = defaultdict(deque)
    timed_out_by_6tuple = {}  # exact (cli_ip, cli_p, srv_ip, srv_p, uid, tid) -> req_ts
    timed_out_by_tid = {}     # (cli_ip, srv_ip, uid, tid) -> (req_fn, req_ts, cli_port)

    raw_events = defaultdict(list)
    emitted_alerts = []
    illegal_trans_details = []

    def _sync_expired_from_eng():
        expired_items = []
        for k_pm in list(pending_meta.keys()):
            q_pm = pending_meta[k_pm]
            q_eng = eng.pending.get(k_pm)
            eng_head_ts = q_eng[0].timestamp if q_eng else float("inf")
            while q_pm and (not q_eng or q_pm[0][1] < eng_head_ts - 1e-12):
                item = q_pm.popleft()
                expired_items.append((k_pm, item))
                timed_out_by_6tuple[k_pm] = item[1]
                timed_out_by_tid[(k_pm[0], k_pm[2], k_pm[4], k_pm[5])] = (item[0], item[1], k_pm[1])
            if not q_pm:
                del pending_meta[k_pm]
        return expired_items

    last_ts = t_first
    for pkt, raw_adu, meta in stream_pcap_debug(str(pcap_path), stats=pstats):
        asm_adus += 1
        last_ts = pkt.timestamp
        if pkt.is_request:
            requests += 1
        else:
            responses += 1

        if not (pkt.is_retransmission or pkt.length_inconsistent):
            if pkt.is_request:
                tkey = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.unit_id, pkt.transaction_id)
                pending_meta[tkey].append((meta["end_frame_number"], pkt.timestamp, pkt.function_code, meta["first_frame_number"]))
            else:
                rkey = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port, pkt.unit_id, pkt.transaction_id)
                if pending_meta.get(rkey):
                    pending_meta[rkey].popleft()

        prev_stats = dict(eng.stats)
        prev_flow_fc = eng.last_fc.get((pkt.src_ip, pkt.dst_ip)) if pkt.is_request else None

        alts = eng.evaluate_packet(pkt)

        # Sync any requests expired inside evaluate_packet
        diff_timeout = eng.stats["timeouts"] - prev_stats["timeouts"]
        expired_now = _sync_expired_from_eng() if diff_timeout > 0 else []
        if diff_timeout > 0:
            for idx_e in range(diff_timeout):
                if idx_e < len(expired_now):
                    ek, (erfn, ets, efc, _) = expired_now[idx_e]
                    raw_events["response_timeout"].append({
                        "frame_number": erfn,
                        "ts": ets,
                        "flow": [ek[0], ek[1], ek[2], ek[3]],
                        "tid": ek[5],
                        "fc": efc,
                        "is_eof_sweep": False,
                    })
                else:
                    raw_events["response_timeout"].append({
                        "frame_number": meta["end_frame_number"],
                        "ts": pkt.timestamp,
                        "flow": [pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port],
                        "tid": pkt.transaction_id,
                        "fc": pkt.function_code,
                        "is_eof_sweep": False,
                    })

        for skey, atype in STAT_TO_TYPE.items():
            if atype == "response_timeout":
                continue
            delta = eng.stats[skey] - prev_stats[skey]
            for _ in range(delta):
                ev = {
                    "frame_number": meta["end_frame_number"],
                    "ts": pkt.timestamp,
                    "flow": [pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port],
                    "tid": pkt.transaction_id,
                    "fc": pkt.function_code,
                    "is_eof_sweep": False,
                }
                if atype == "illegal_transition":
                    ev["prev_fc"] = prev_flow_fc
                    ev["curr_fc"] = pkt.function_code
                    ev["adu_hex"] = raw_adu.hex()
                    ev["emitted_after_cooldown"] = any(a.evidence[0] == "anomaly=illegal_transition" for a in alts)
                    illegal_trans_details.append({"rel_path": rel_path, **ev})
                raw_events[atype].append(ev)

        for a in alts:
            atype = a.evidence[0].split("=", 1)[1]
            ev_dict = dict(item.split("=", 1) for item in a.evidence if "=" in item)
            if atype == "orphan_response":
                client_flow = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port)
                syn_ts = first_syn_by_flow.get(client_flow)
                has_prior_syn = (syn_ts is not None and syn_ts <= pkt.timestamp)
                exact_6tuple = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port, pkt.unit_id, pkt.transaction_id)
                prior_to = (exact_6tuple in timed_out_by_6tuple) or (
                    (pkt.dst_ip, pkt.src_ip, pkt.unit_id, pkt.transaction_id) in timed_out_by_tid
                )
                emitted_alerts.append({
                    "type": atype,
                    "frame_number": meta["end_frame_number"],
                    "ts": a.timestamp,
                    "client_flow": list(client_flow),
                    "has_prior_syn": has_prior_syn,
                    "prior_timeout_on_same_flow_tid": prior_to,
                    "is_eof_sweep": False,
                    "tid": pkt.transaction_id,
                    "fc": pkt.function_code,
                })
            elif atype == "response_timeout":
                tid_val = int(ev_dict.get("transaction_id", 0))
                req_fn = None
                cflow = [a.src_ip, 0, a.dst_ip, 502]
                for ek, (erfn, _, _, _) in expired_now:
                    if ek[0] == a.src_ip and ek[2] == a.dst_ip and ek[4] == a.unit_id and ek[5] == tid_val:
                        req_fn = erfn
                        cflow = [ek[0], ek[1], ek[2], ek[3]]
                        break
                if req_fn is None and (a.src_ip, a.dst_ip, a.unit_id, tid_val) in timed_out_by_tid:
                    req_fn, _, cport = timed_out_by_tid[(a.src_ip, a.dst_ip, a.unit_id, tid_val)]
                    cflow = [a.src_ip, cport, a.dst_ip, 502]
                emitted_alerts.append({
                    "type": atype,
                    "frame_number": req_fn if req_fn is not None else meta["end_frame_number"],
                    "ts": a.timestamp,
                    "client_flow": cflow,
                    "has_prior_syn": True,
                    "is_eof_sweep": False,
                    "tid": tid_val,
                    "fc": a.function_code,
                })
            else:
                emitted_alerts.append({
                    "type": atype,
                    "frame_number": meta["end_frame_number"],
                    "ts": a.timestamp,
                    "client_flow": [pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port],
                    "has_prior_syn": True,
                    "is_eof_sweep": False,
                    "tid": pkt.transaction_id,
                    "fc": pkt.function_code,
                })

    # EOF sweep
    prev_timeouts_eof = eng.stats["timeouts"]
    sweep_alts = eng.sweep_timeouts(last_ts)
    eof_timeout_delta = eng.stats["timeouts"] - prev_timeouts_eof
    expired_eof = _sync_expired_from_eng() if eof_timeout_delta > 0 else []
    for idx_e in range(eof_timeout_delta):
        if idx_e < len(expired_eof):
            ek, (erfn, ets, efc, _) = expired_eof[idx_e]
            raw_events["response_timeout"].append({
                "frame_number": erfn,
                "ts": ets,
                "flow": [ek[0], ek[1], ek[2], ek[3]],
                "tid": ek[5],
                "fc": efc,
                "is_eof_sweep": True,
            })

    for a in sweep_alts:
        ev_dict = dict(item.split("=", 1) for item in a.evidence if "=" in item)
        tid_val = int(ev_dict.get("transaction_id", 0))
        req_fn = None
        cflow = [a.src_ip, 0, a.dst_ip, 502]
        for ek, (erfn, _, _, _) in expired_eof:
            if ek[0] == a.src_ip and ek[2] == a.dst_ip and ek[4] == a.unit_id and ek[5] == tid_val:
                req_fn = erfn
                cflow = [ek[0], ek[1], ek[2], ek[3]]
                break
        if req_fn is None and (a.src_ip, a.dst_ip, a.unit_id, tid_val) in timed_out_by_tid:
            req_fn, _, cport = timed_out_by_tid[(a.src_ip, a.dst_ip, a.unit_id, tid_val)]
            cflow = [a.src_ip, cport, a.dst_ip, 502]
        emitted_alerts.append({
            "type": "response_timeout",
            "frame_number": req_fn,
            "ts": a.timestamp,
            "client_flow": cflow,
            "has_prior_syn": True,
            "is_eof_sweep": True,
            "tid": tid_val,
            "fc": a.function_code,
        })

    # Stage counts per alert type
    stages = {t: {"raw": 0, "after_cooldown": 0, "after_rule_i": 0, "after_rule_ii": 0, "remaining": 0} for t in ALERT_TYPES}
    gated_examples = defaultdict(list)

    for skey, atype in STAT_TO_TYPE.items():
        stages[atype]["raw"] = int(eng.stats[skey])

    for al in emitted_alerts:
        t = al["type"]
        stages[t]["after_cooldown"] += 1

        suppressed_by = None
        if t == "orphan_response" and not al["has_prior_syn"]:
            suppressed_by = "Rule (i): orphan response on flow active prior to capture start (no prior client SYN)"
        else:
            stages[t]["after_rule_i"] += 1

        if suppressed_by is None:
            if t == "response_timeout" and al["is_eof_sweep"]:
                suppressed_by = "Rule (ii): request pending at capture termination (EOF sweep)"
            else:
                stages[t]["after_rule_ii"] += 1
                stages[t]["remaining"] += 1
                gated_examples[t].append({
                    "rel_path": rel_path,
                    "abs_path": str(pcap_path.resolve()),
                    "type": t,
                    "frame_number": al["frame_number"],
                    "ts": al["ts"],
                    "tid": al["tid"],
                    "fc": al["fc"],
                    "flow": al["client_flow"],
                    "prior_timeout_on_same_flow_tid": al.get("prior_timeout_on_same_flow_tid", False),
                    "suppressing_rule": "REMAINING (not suppressed by Rule i/ii)",
                })
        else:
            gated_examples[t].append({
                "rel_path": rel_path,
                "abs_path": str(pcap_path.resolve()),
                "type": t,
                "frame_number": al["frame_number"],
                "ts": al["ts"],
                "tid": al["tid"],
                "fc": al["fc"],
                "flow": al["client_flow"],
                "prior_timeout_on_same_flow_tid": al.get("prior_timeout_on_same_flow_tid", False),
                "suppressing_rule": suppressed_by,
            })

    # Verify stats invariants
    for t in ALERT_TYPES:
        s = stages[t]
        assert s["raw"] >= s["after_cooldown"] >= s["after_rule_i"] >= s["after_rule_ii"] == s["remaining"], f"Monotonicity fail {rel_path} {t}: {s}"

    return {
        "dataset": label,
        "rel_path": rel_path,
        "provenance": file_provenance(pcap_path, rel_path=rel_path),
        "hours": round(hours, 4),
        "wire_packets": int(census_row["packets"]),
        "port502_packets": int(census_row["port502_packets"]),
        "census_assembler_adus": int(census_row["parsed_adus"]),
        "assembler_adus": asm_adus,
        "requests": requests,
        "responses": responses,
        "stages": stages,
        "fa_per_hour_after_cooldown": {t: round(stages[t]["after_cooldown"] / hours, 4) for t in ALERT_TYPES},
        "fa_per_hour_remaining": {t: round(stages[t]["remaining"] / hours, 4) for t in ALERT_TYPES},
        "remaining_orphans_with_prior_timeout": sum(
            1 for ex in gated_examples.get("orphan_response", [])
            if ex["suppressing_rule"].startswith("REMAINING") and ex.get("prior_timeout_on_same_flow_tid")
        ),
        "gated_examples": dict(gated_examples),
        "illegal_transitions": illegal_trans_details,
    }


def main():
    frazao_dir = get_frazao_dir()
    cic_dir = find_cic_directory()

    c_asm = pd.read_csv(REPO_ROOT / "data/processed/corpus_census_assembler.csv")
    cic_idx = pd.read_csv(REPO_ROOT / "data/processed/cic_pcap_index.csv")

    # Calibrate 3 frozen engines
    cal_specs = [
        ("frazao", "captures1_v2/clean/eth2dump-clean-6h_1.pcap", frazao_dir / "captures1_v2/clean/eth2dump-clean-6h_1.pcap"),
        ("cic_nw", "benign/network-wide-pcap-capture/network-wide/network-wide-normal-14.pcap", cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-14.pcap"),
        ("cic_scada", "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap", cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap"),
    ]
    calib_engines = {}
    calib_provenance = {}
    for key, rel, full in cal_specs:
        print(f"Calibrating FSM ({key}) on {rel}...", flush=True)
        eng = ModbusFSMEngine(config=FSMConfig(alert_cooldown_s=5.0, warmup_window_s=60.0))
        eng.calibrate_from_packets(stream_pcap_debug_pkts := [p for p, _, _ in stream_pcap_debug(str(full))], k_timeout=2.0)
        calib_engines[key] = eng
        calib_provenance[key] = {
            "source_pcap": file_provenance(full, rel_path=rel),
            "calibrated_timeouts": {f"{k[0]}->{k[1]}": v for k, v in sorted(eng.calibrated_timeouts.items())},
            "transition_flows": {f"{k[0]}->{k[1]}": len(v) for k, v in sorted(eng.allowed_transitions.items())},
        }

    # Test files
    test_specs = [
        ("Frazao", "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap", frazao_dir / "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap", "frazao"),
        ("Frazao", "captures1_v2/clean/eth2dump-clean-1h_1.pcap", frazao_dir / "captures1_v2/clean/eth2dump-clean-1h_1.pcap", "frazao"),
        ("CIC NW", "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap", cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap", "cic_nw"),
        ("CIC NW", "benign/network-wide-pcap-capture/network-wide/network-wide-normal-17.pcap", cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-17.pcap", "cic_nw"),
        ("CIC SCADA", "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap", cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap", "cic_scada"),
        ("CIC SCADA", "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap", cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap", "cic_scada"),
    ]

    file_results = []
    for ds_label, rel, full, ckey in test_specs:
        c_row = c_asm[c_asm["relative_path"] == rel].iloc[0]
        if ckey == "frazao":
            # Compute hours directly from raw pcap first/last ts
            _, t0, t1 = scan_syn_flows(full)
            hours = (t1 - t0) / 3600.0
        else:
            idx_row = cic_idx[cic_idx["relative_path"] == rel].iloc[0]
            hours = (pd.to_datetime(idx_row["last_ts_raw"]) - pd.to_datetime(idx_row["first_ts_raw"])).total_seconds() / 3600.0

        res = evaluate_clean_file(ds_label, rel, full, hours, c_row, calib_engines[ckey])
        file_results.append(res)

    # Corpus totals
    totals = {
        "hours": round(sum(r["hours"] for r in file_results), 4),
        "wire_packets": sum(r["wire_packets"] for r in file_results),
        "port502_packets": sum(r["port502_packets"] for r in file_results),
        "assembler_adus": sum(r["assembler_adus"] for r in file_results),
        "requests": sum(r["requests"] for r in file_results),
        "responses": sum(r["responses"] for r in file_results),
        "stages": {
            t: {
                st: sum(r["stages"][t][st] for r in file_results)
                for st in ["raw", "after_cooldown", "after_rule_i", "after_rule_ii", "remaining"]
            }
            for t in ALERT_TYPES
        },
    }
    totals["stage_sums"] = {
        st: sum(totals["stages"][t][st] for t in ALERT_TYPES)
        for st in ["raw", "after_cooldown", "after_rule_i", "after_rule_ii", "remaining"]
    }
    totals["fa_per_hour_after_cooldown"] = {
        t: round(totals["stages"][t]["after_cooldown"] / totals["hours"], 4) for t in ALERT_TYPES
    }
    totals["fa_per_hour_remaining"] = {
        t: round(totals["stages"][t]["remaining"] / totals["hours"], 4) for t in ALERT_TYPES
    }

    # Collect up to 5 examples per type across all files
    examples_by_type = {}
    for t in ALERT_TYPES:
        ex_list = []
        for r in file_results:
            for ex in r["gated_examples"].get(t, []):
                if ex.get("frame_number") is not None:
                    ex_list.append(ex)
        # Prefer suppressed examples first so gated examples show their suppressing rule
        ex_list.sort(key=lambda x: (x["suppressing_rule"].startswith("REMAINING"), x["ts"]))
        examples_by_type[t] = ex_list[:5]

    all_illegal = [item for r in file_results for item in r["illegal_transitions"]]

    fsm_src = REPO_ROOT / "backend/detectors/fsm_engine.py"
    out = {
        "frozen_config": {
            "source_file": file_provenance(fsm_src, rel_path="backend/detectors/fsm_engine.py"),
            "alert_cooldown_s": 5.0,
            "warmup_window_s": 60.0,
            "min_bigram_observations": 100,
            "k_timeout": 2.0,
            "calibrations": calib_provenance,
        },
        "alert_types": ALERT_TYPES,
        "files": file_results,
        "totals": totals,
        "illegal_transitions_account": all_illegal,
        "examples_by_type": examples_by_type,
    }
    out_path = RESULTS_DIR / "section_c_fsm_clean.json"
    write_json(out_path, out)
    print(f"Section C written to {out_path}", flush=True)
    print("Stage sums:", totals["stage_sums"])
    print("Stages by type:", totals["stages"])
    print("Illegal transitions count:", len(all_illegal))


if __name__ == "__main__":
    main()
