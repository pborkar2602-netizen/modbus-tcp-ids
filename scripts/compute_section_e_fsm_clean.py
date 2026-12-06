"""
scripts/compute_section_e_fsm_clean.py

Computes Section E (FSM Clean Validation Redone):
- Evaluates all 6 out-of-sample clean test files (Frazao 0,5h & 1h; CIC nw-16, nw-17, scada-15, scada-16).
- Separate wire_packets, port502_packets, census_assembler_adus, assembler_adus, requests, responses, hours.
- 6-stage reduction per file and alert type:
    raw -> after_cooldown -> after_rule_i (SYN check) -> after_rule_ii (EOF timeout check)
    -> after_stall_aware -> after_replay_redesign (remaining).
- Removes global warmup_window_s and quantifies the exact warmup-removal delta.
- Prints cross-interface 1ms deduplicated alerts and FA/h per file AND per independent clean hour.
- Collects up to 5 REMAINING (unsuppressed) PCAP examples per remaining alert type, including
  remaining orphan responses with full raw TCP flow history (SYN seen? first frame of flow?).
- Prints all 8 legacy 2-file illegal_transitions with learned bigram sets & training counts,
  then retrains on strictly chronological 3 pre-test CIC files (scada-13, nw-14, scada-14;
  excluding nw-15 and future Jan 26-31 files) and reports new bigram counts & alerts.
- Evaluates Revised Gate C (G6): exact accounting AND 0 clean replay alerts AND every remaining
  alert class explained with PCAP re-read examples.
Writes results/section_e_fsm_clean.json and logs to results/section_e_progress.log.
"""

import datetime
import json
import sys
import time
from collections import Counter, defaultdict, deque
from pathlib import Path

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine
from backend.parser.assembler import stream_pcap_debug
from backend.parser.modbus_parser import ParserStats
from backend.paths import get_frazao_dir
from scripts.common_audit import (
    RESULTS_DIR,
    deduplicate_alerts_cross_interface,
    file_provenance,
    iter_raw_tcp_502,
    iter_wire_timestamps,
    stream_pcap_with_wire_ts,
    write_json,
)
from scripts.corpus_census import find_cic_directory

PROGRESS_LOG = RESULTS_DIR / "section_e_progress.log"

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

STAGES = [
    "raw",
    "after_cooldown",
    "after_rule_i",
    "after_rule_ii",
    "after_stall_aware",
    "after_replay_redesign",
]


def log_msg(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line, flush=True)
    PROGRESS_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(PROGRESS_LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def _fmt_tcp_flags(flags: int) -> str:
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


def _scan_flow_history(pcap_path: Path):
    """
    Single raw pass returning first_syn_by_flow, first_frame_by_bidir_flow, and time bounds.
    Canonical 4-tuple for client<->server flow uses min((sip,sp), (dip,dp)), max(...).
    """
    first_syn = {}
    first_frame_bidir = {}
    t_first = None
    t_last = None
    wire_cnt = 0

    for fn, ts, sip, sp, dip, dp, flags, seq, payload in iter_raw_tcp_502(str(pcap_path)):
        wire_cnt += 1
        if t_first is None:
            t_first = ts
        t_last = ts
        if sip is not None:
            if dp == 502 and (flags & 0x02) and not (flags & 0x10):
                ckey = (sip, sp, dip, dp)
                if ckey not in first_syn:
                    first_syn[ckey] = {"fn": fn, "ts": ts, "flags": _fmt_tcp_flags(flags)}
            ep_a = (sip, sp)
            ep_b = (dip, dp)
            bkey = (ep_a, ep_b) if ep_a <= ep_b else (ep_b, ep_a)
            if bkey not in first_frame_bidir:
                first_frame_bidir[bkey] = {
                    "fn": fn,
                    "ts": ts,
                    "src": f"{sip}:{sp}",
                    "dst": f"{dip}:{dp}",
                    "flags": _fmt_tcp_flags(flags),
                    "payload_len": len(payload),
                }
    return first_syn, first_frame_bidir, t_first or 0.0, t_last or 0.0, wire_cnt


def _run_fsm_mode(
    rel_path: str,
    pcap_path: Path,
    calib_engine: ModbusFSMEngine,
    first_syn_by_flow: dict,
    first_frame_bidir: dict,
    enable_stall_aware: bool,
    enable_replay_redesign: bool,
    warmup_cutoff_s: float = 0.0,
    t_start_wire: float = 0.0,
):
    """
    Runs ModbusFSMEngine in the requested mode without modifying global warmup in the engine,
    applying structural Rule (i) (SYN check) and Rule (ii) (EOF timeout check), and returning
    full stage counts, emitted remaining alert records, and illegal transition details.
    """
    cfg = FSMConfig(
        alert_cooldown_s=5.0,
        enable_stall_aware_timeout=enable_stall_aware,
        enable_tid_mode_replay=enable_replay_redesign,
    )
    eng = ModbusFSMEngine(
        config=cfg,
        allowed_transitions=calib_engine.allowed_transitions,
        calibrated_timeouts=calib_engine.calibrated_timeouts,
        tid_modes=calib_engine.tid_modes if enable_replay_redesign else {},
        tid_backward_windows=calib_engine.tid_backward_windows if enable_replay_redesign else {},
    )

    pending_meta = defaultdict(deque)
    timed_out_by_6tuple = {}
    timed_out_by_tid = {}
    flow_req_counts = defaultdict(int)
    flow_resp_counts = defaultdict(int)

    pstats = ParserStats()
    asm_adus = 0
    requests = 0
    responses = 0

    emitted_alerts = []
    illegal_details = []
    eof_info = {}

    def _sync_expired():
        expired = []
        for k_pm in list(pending_meta.keys()):
            q_pm = pending_meta[k_pm]
            q_eng = eng.pending.get(k_pm)
            eng_head_ts = q_eng[0].timestamp if q_eng else float("inf")
            while q_pm and (not q_eng or q_pm[0][1] < eng_head_ts - 1e-12):
                item = q_pm.popleft()
                expired.append((k_pm, item))
                timed_out_by_6tuple[k_pm] = item[1]
                timed_out_by_tid[(k_pm[0], k_pm[2], k_pm[4], k_pm[5])] = (item[0], item[1], k_pm[1])
            if not q_pm:
                del pending_meta[k_pm]
        return expired

    if enable_stall_aware:
        pkt_iter = stream_pcap_with_wire_ts(str(pcap_path), eng, eof_out=eof_info)
    else:
        pkt_iter = stream_pcap_debug(str(pcap_path), stats=pstats)

    last_ts = t_start_wire
    for pkt, raw_adu, meta in pkt_iter:
        asm_adus += 1
        last_ts = pkt.timestamp
        fn = int(meta["end_frame_number"])
        if pkt.is_request:
            requests += 1
        else:
            responses += 1

        if not (pkt.is_retransmission or pkt.length_inconsistent):
            if pkt.is_request:
                cflow = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port)
                flow_req_counts[cflow] += 1
                tkey = (pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port, pkt.unit_id, pkt.transaction_id)
                pending_meta[tkey].append((fn, pkt.timestamp, pkt.function_code))
            else:
                cflow = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port)
                flow_resp_counts[cflow] += 1
                rkey = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port, pkt.unit_id, pkt.transaction_id)
                if pending_meta.get(rkey):
                    pending_meta[rkey].popleft()

        prev_stats = dict(eng.stats)
        prev_fc = eng.last_fc.get((pkt.src_ip, pkt.dst_ip)) if pkt.is_request else None

        alts = eng.evaluate_packet(pkt)

        # Optional 60s capture-start filter for warmup ablation comparison only
        if warmup_cutoff_s > 0.0:
            alts = [a for a in alts if not (a.evidence and a.evidence[0] == "anomaly=orphan_response" and (a.timestamp - t_start_wire) < warmup_cutoff_s)]

        diff_to = eng.stats["timeouts"] - prev_stats["timeouts"]
        expired_now = _sync_expired() if diff_to > 0 else []

        diff_it = eng.stats["illegal_transitions"] - prev_stats["illegal_transitions"]
        if diff_it > 0:
            pair = (pkt.src_ip, pkt.dst_ip)
            illegal_details.append({
                "rel_path": rel_path,
                "abs_path": str(pcap_path.resolve()),
                "frame_number": fn,
                "ts": float(pkt.timestamp),
                "flow": [pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port],
                "pair": f"{pair[0]}->{pair[1]}",
                "tid": int(pkt.transaction_id),
                "prev_fc": prev_fc,
                "curr_fc": int(pkt.function_code),
                "learned_bigrams": [list(bg) for bg in sorted(calib_engine.allowed_transitions.get(pair, set()))],
                "emitted_after_cooldown": any(a.evidence and a.evidence[0] == "anomaly=illegal_transition" for a in alts),
            })

        for a in alts:
            atype = a.evidence[0].split("=", 1)[1]
            ev_dict = dict(item.split("=", 1) for item in a.evidence if "=" in item)
            if atype == "orphan_response":
                client_flow = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port)
                syn_info = first_syn_by_flow.get(client_flow)
                has_prior_syn = (syn_info is not None and syn_info["ts"] <= pkt.timestamp)
                exact_6 = (pkt.dst_ip, pkt.dst_port, pkt.src_ip, pkt.src_port, pkt.unit_id, pkt.transaction_id)
                prior_to = (exact_6 in timed_out_by_6tuple) or (
                    (pkt.dst_ip, pkt.src_ip, pkt.unit_id, pkt.transaction_id) in timed_out_by_tid
                )
                ep_a = (client_flow[0], client_flow[1])
                ep_b = (client_flow[2], client_flow[3])
                bkey = (ep_a, ep_b) if ep_a <= ep_b else (ep_b, ep_a)
                ff = first_frame_bidir.get(bkey, {})
                emitted_alerts.append({
                    "type": atype,
                    "rel_path": rel_path,
                    "abs_path": str(pcap_path.resolve()),
                    "frame_number": fn,
                    "ts": float(a.timestamp),
                    "client_flow": list(client_flow),
                    "has_prior_syn": has_prior_syn,
                    "syn_info": syn_info,
                    "first_frame_of_flow": ff,
                    "prior_reqs_on_flow": int(flow_req_counts.get(client_flow, 0)),
                    "prior_resps_on_flow": int(flow_resp_counts.get(client_flow, 0)),
                    "prior_timeout_on_same_flow_tid": prior_to,
                    "is_eof_sweep": False,
                    "tid": int(pkt.transaction_id),
                    "fc": int(pkt.function_code),
                    "explanation": a.explanation,
                })
            elif atype == "response_timeout":
                tid_val = int(ev_dict.get("transaction_id", 0))
                req_fn = None
                cflow = [a.src_ip, 0, a.dst_ip, 502]
                for ek, (erfn, _, _) in expired_now:
                    if ek[0] == a.src_ip and ek[2] == a.dst_ip and ek[4] == a.unit_id and ek[5] == tid_val:
                        req_fn = erfn
                        cflow = [ek[0], ek[1], ek[2], ek[3]]
                        break
                if req_fn is None and (a.src_ip, a.dst_ip, a.unit_id, tid_val) in timed_out_by_tid:
                    req_fn, _, cport = timed_out_by_tid[(a.src_ip, a.dst_ip, a.unit_id, tid_val)]
                    cflow = [a.src_ip, cport, a.dst_ip, 502]
                emitted_alerts.append({
                    "type": atype,
                    "rel_path": rel_path,
                    "abs_path": str(pcap_path.resolve()),
                    "frame_number": int(req_fn) if req_fn is not None else fn,
                    "ts": float(a.timestamp),
                    "client_flow": cflow,
                    "has_prior_syn": True,
                    "is_eof_sweep": False,
                    "tid": tid_val,
                    "fc": int(a.function_code),
                    "explanation": a.explanation,
                })
            else:
                emitted_alerts.append({
                    "type": atype,
                    "rel_path": rel_path,
                    "abs_path": str(pcap_path.resolve()),
                    "frame_number": fn,
                    "ts": float(a.timestamp),
                    "client_flow": [pkt.src_ip, pkt.src_port, pkt.dst_ip, pkt.dst_port],
                    "has_prior_syn": True,
                    "is_eof_sweep": False,
                    "tid": int(pkt.transaction_id),
                    "fc": int(pkt.function_code),
                    "explanation": a.explanation,
                })

    sweep_ts = float(eof_info.get("last_wire_ts", last_ts)) if enable_stall_aware else last_ts
    prev_to_eof = eng.stats["timeouts"]
    eof_alts = eng.sweep_timeouts(sweep_ts)
    eof_to_delta = eng.stats["timeouts"] - prev_to_eof
    expired_eof = _sync_expired() if eof_to_delta > 0 else []
    for a in eof_alts:
        ev_dict = dict(item.split("=", 1) for item in a.evidence if "=" in item)
        tid_val = int(ev_dict.get("transaction_id", 0))
        req_fn = None
        cflow = [a.src_ip, 0, a.dst_ip, 502]
        for ek, (erfn, _, _) in expired_eof:
            if ek[0] == a.src_ip and ek[2] == a.dst_ip and ek[4] == a.unit_id and ek[5] == tid_val:
                req_fn = erfn
                cflow = [ek[0], ek[1], ek[2], ek[3]]
                break
        if req_fn is None and (a.src_ip, a.dst_ip, a.unit_id, tid_val) in timed_out_by_tid:
            req_fn, _, cport = timed_out_by_tid[(a.src_ip, a.dst_ip, a.unit_id, tid_val)]
            cflow = [a.src_ip, cport, a.dst_ip, 502]
        emitted_alerts.append({
            "type": "response_timeout",
            "rel_path": rel_path,
            "abs_path": str(pcap_path.resolve()),
            "frame_number": int(req_fn) if req_fn is not None else 0,
            "ts": float(a.timestamp),
            "client_flow": cflow,
            "has_prior_syn": True,
            "is_eof_sweep": True,
            "tid": tid_val,
            "fc": int(a.function_code),
            "explanation": a.explanation,
        })

    # Compute raw & structurally gated counts + direct totals (avoid self-comparisons)
    raw_by_type = {atype: int(eng.stats[skey]) for skey, atype in STAT_TO_TYPE.items()}
    direct_raw_tot = sum(int(eng.stats[skey]) for skey in STAT_TO_TYPE)
    direct_cd_tot = len(emitted_alerts)

    cd_by_type = {t: 0 for t in ALERT_TYPES}
    cd_first_60s_by_type = {t: 0 for t in ALERT_TYPES}
    r1_by_type = {t: 0 for t in ALERT_TYPES}
    direct_r1_tot = 0
    r2_remaining = []

    for al in emitted_alerts:
        t = al["type"]
        cd_by_type[t] += 1
        if (al["ts"] - t_start_wire) < 60.0:
            cd_first_60s_by_type[t] += 1
        if t == "orphan_response" and not al["has_prior_syn"]:
            continue
        r1_by_type[t] += 1
        direct_r1_tot += 1
        if t == "response_timeout" and al["is_eof_sweep"]:
            continue
        r2_remaining.append(al)

    rem_by_type = {t: 0 for t in ALERT_TYPES}
    rem_first_60s_by_type = {t: 0 for t in ALERT_TYPES}
    for al in r2_remaining:
        rem_by_type[al["type"]] += 1
        if (al["ts"] - t_start_wire) < 60.0:
            rem_first_60s_by_type[al["type"]] += 1

    return {
        "assembler_adus": asm_adus,
        "requests": requests,
        "responses": responses,
        "raw": raw_by_type,
        "after_cooldown": cd_by_type,
        "after_rule_i": r1_by_type,
        "after_rule_ii": rem_by_type,
        "direct_totals": {
            "raw": direct_raw_tot,
            "after_cooldown": direct_cd_tot,
            "after_rule_i": direct_r1_tot,
            "after_rule_ii": len(r2_remaining),
        },
        "cd_first_60s_by_type": cd_first_60s_by_type,
        "rem_first_60s_by_type": rem_first_60s_by_type,
        "remaining_alerts": r2_remaining,
        "illegal_details": illegal_details,
    }


def _collect_bigram_counts(pcap_paths: list) -> dict:
    """Counts per-(pair, prev_fc, curr_fc) observations across training files for exact reporting."""
    counts = defaultdict(Counter)
    for rel, full in pcap_paths:
        last_fc = {}
        for pkt, _, _ in stream_pcap_debug(str(full)):
            if pkt.is_retransmission or pkt.length_inconsistent or not pkt.is_request:
                continue
            pair = (pkt.src_ip, pkt.dst_ip)
            prev = last_fc.get(pair)
            if prev is not None:
                counts[pair][(prev, pkt.function_code)] += 1
            last_fc[pair] = pkt.function_code
    out = {}
    for pair in sorted(counts):
        pstr = f"{pair[0]}->{pair[1]}"
        out[pstr] = {f"{a}->{b}": int(c) for (a, b), c in sorted(counts[pair].items())}
    return out


def main():
    if PROGRESS_LOG.exists():
        PROGRESS_LOG.unlink()

    t_start = time.time()
    frazao_dir = get_frazao_dir()
    cic_dir = find_cic_directory()

    sec_b_path = RESULTS_DIR / "section_b_clean_hours.json"
    if not sec_b_path.exists():
        raise FileNotFoundError(f"Missing Section B output: {sec_b_path}. Run compute_section_b_clean_hours.py first.")
    sec_b = json.loads(sec_b_path.read_text(encoding="utf-8"))
    b_hours = sec_b["independent_hours_summary"]

    c_asm = pd.read_csv(REPO_ROOT / "data/processed/corpus_census_assembler.csv")
    cic_idx = pd.read_csv(REPO_ROOT / "data/processed/cic_pcap_index.csv")

    # 1. Calibrate models:
    # (a) Frazao on clean-6h
    fz6_rel = "captures1_v2/clean/eth2dump-clean-6h_1.pcap"
    fz6_path = frazao_dir / fz6_rel
    log_msg(f"Calibrating Frazao FSM on {fz6_rel}...")
    fz6_wts = [ts for _, ts in iter_wire_timestamps(str(fz6_path))]
    fz6_pkts = [p for p, _, _ in stream_pcap_debug(str(fz6_path))]
    cal_fz_old = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=False, enable_tid_mode_replay=False))
    cal_fz_old.calibrate_from_packets(fz6_pkts, k_timeout=2.0)
    cal_fz_new = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=True, enable_tid_mode_replay=True))
    cal_fz_new.calibrate_from_packets(fz6_pkts, k_timeout=2.0, wire_timestamps=fz6_wts)

    # (b) CIC Legacy 2-file split (for reproducing the 8 illegal transitions & stage comparison)
    nw14_rel = "benign/network-wide-pcap-capture/network-wide/network-wide-normal-14.pcap"
    sc13_rel = "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap"
    sc14_rel = "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-14.pcap"

    log_msg("Calibrating CIC legacy 2-file split & chronological 3-file train set...")
    nw14_wts = [ts for _, ts in iter_wire_timestamps(str(cic_dir / nw14_rel))]
    nw14_pkts = [p for p, _, _ in stream_pcap_debug(str(cic_dir / nw14_rel))]
    sc13_wts = [ts for _, ts in iter_wire_timestamps(str(cic_dir / sc13_rel))]
    sc13_pkts = [p for p, _, _ in stream_pcap_debug(str(cic_dir / sc13_rel))]
    sc14_wts = [ts for _, ts in iter_wire_timestamps(str(cic_dir / sc14_rel))]
    sc14_pkts = [p for p, _, _ in stream_pcap_debug(str(cic_dir / sc14_rel))]

    cal_nw14_old = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=False, enable_tid_mode_replay=False))
    cal_nw14_old.calibrate_from_packets(nw14_pkts, k_timeout=2.0)

    cal_sc13_old = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=False, enable_tid_mode_replay=False))
    cal_sc13_old.calibrate_from_packets(sc13_pkts, k_timeout=2.0)

    # (c) CIC Chronological Pre-Test 3-File Model (scada-13, nw-14, scada-14; excludes nw-15 and Jan 26-31)
    cal_cic_3file = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=True, enable_tid_mode_replay=True))
    cal_cic_3file.calibrate_from_packets(sc13_pkts, k_timeout=2.0, wire_timestamps=sc13_wts)
    cal_cic_3file.calibrate_from_packets(nw14_pkts, k_timeout=2.0, wire_timestamps=nw14_wts)
    cal_cic_3file.calibrate_from_packets(sc14_pkts, k_timeout=2.0, wire_timestamps=sc14_wts)

    # Bigram observation counts for legacy 2-file vs chronological 3-file
    bigrams_nw14 = _collect_bigram_counts([(nw14_rel, cic_dir / nw14_rel)])
    bigrams_sc13 = _collect_bigram_counts([(sc13_rel, cic_dir / sc13_rel)])
    bigrams_cic_3file = _collect_bigram_counts([
        (sc13_rel, cic_dir / sc13_rel),
        (nw14_rel, cic_dir / nw14_rel),
        (sc14_rel, cic_dir / sc14_rel),
    ])

    test_specs = [
        ("Frazao", "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap", frazao_dir / "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap", cal_fz_old, cal_fz_new, "clean-6h"),
        ("Frazao", "captures1_v2/clean/eth2dump-clean-1h_1.pcap", frazao_dir / "captures1_v2/clean/eth2dump-clean-1h_1.pcap", cal_fz_old, cal_fz_new, "clean-6h"),
        ("CIC NW", "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap", cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap", cal_nw14_old, cal_cic_3file, "nw-14"),
        ("CIC NW", "benign/network-wide-pcap-capture/network-wide/network-wide-normal-17.pcap", cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-17.pcap", cal_nw14_old, cal_cic_3file, "nw-14"),
        ("CIC SCADA", "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap", cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap", cal_sc13_old, cal_cic_3file, "scada-13"),
        ("CIC SCADA", "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap", cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap", cal_sc13_old, cal_cic_3file, "scada-13"),
    ]

    file_results = []
    all_remaining_alerts = []
    all_legacy_illegal = []
    all_retrained_illegal = []
    warmup_cd_totals = Counter()
    warmup_rem_totals = Counter()

    for ds_label, rel, full, c_old, c_prod, legacy_train_name in test_specs:
        log_msg(f"Evaluating Section E stages on {rel}...")
        c_row = c_asm[c_asm["relative_path"] == rel].iloc[0]
        first_syn, first_bidir, t0, t1, wire_cnt = _scan_flow_history(full)

        if ds_label == "Frazao":
            hours = (t1 - t0) / 3600.0
        else:
            idx_row = cic_idx[cic_idx["relative_path"] == rel].iloc[0]
            hours = (pd.to_datetime(idx_row["last_ts_raw"]) - pd.to_datetime(idx_row["first_ts_raw"])).total_seconds() / 3600.0

        # Stage 1..4: Legacy baseline without warmup, non-stall-aware, legacy replay
        res_legacy = _run_fsm_mode(
            rel, full, c_old, first_syn, first_bidir,
            enable_stall_aware=False, enable_replay_redesign=False, t_start_wire=t0,
        )
        # Stage 5: Stall-aware timeouts + chronological calibration + wire clock, legacy replay (no warmup)
        res_stall = _run_fsm_mode(
            rel, full, c_prod, first_syn, first_bidir,
            enable_stall_aware=True, enable_replay_redesign=False, t_start_wire=t0,
        )
        # Stage 6 (Production): Stall-aware + TID-mode replay redesign + chronological calibration (no warmup)
        res_prod = _run_fsm_mode(
            rel, full, c_prod, first_syn, first_bidir,
            enable_stall_aware=True, enable_replay_redesign=True, t_start_wire=t0,
        )

        # Warmup ablation: extra alerts exposed by removing 60s warmup at after_cooldown and remaining
        for t in ALERT_TYPES:
            warmup_cd_totals[t] += res_prod["cd_first_60s_by_type"][t]
            warmup_rem_totals[t] += res_prod["rem_first_60s_by_type"][t]

        # Build 6-stage table per type
        stages = {}
        for t in ALERT_TYPES:
            stages[t] = {
                "raw": int(res_legacy["raw"][t]),
                "after_cooldown": int(res_legacy["after_cooldown"][t]),
                "after_rule_i": int(res_legacy["after_rule_i"][t]),
                "after_rule_ii": int(res_legacy["after_rule_ii"][t]),
                "after_stall_aware": int(res_stall["after_rule_ii"][t]),
                "after_replay_redesign": int(res_prod["after_rule_ii"][t]),
            }
            assert (
                stages[t]["raw"]
                >= stages[t]["after_cooldown"]
                >= stages[t]["after_rule_i"]
                >= stages[t]["after_rule_ii"]
            ), f"Monotonicity failed {rel} {t}"

        rem_cnt = sum(stages[t]["after_replay_redesign"] for t in ALERT_TYPES)
        direct_stage_totals = {
            "raw": res_legacy["direct_totals"]["raw"],
            "after_cooldown": res_legacy["direct_totals"]["after_cooldown"],
            "after_rule_i": res_legacy["direct_totals"]["after_rule_i"],
            "after_rule_ii": res_legacy["direct_totals"]["after_rule_ii"],
            "after_stall_aware": res_stall["direct_totals"]["after_rule_ii"],
            "after_replay_redesign": res_prod["direct_totals"]["after_rule_ii"],
        }
        all_remaining_alerts.extend(res_prod["remaining_alerts"])

        for it in res_legacy["illegal_details"]:
            it["training_source"] = legacy_train_name
            all_legacy_illegal.append(it)
        for it in res_prod["illegal_details"]:
            it["training_source"] = "CIC_3file_chrono" if ds_label != "Frazao" else "clean-6h"
            all_retrained_illegal.append(it)

        file_results.append({
            "dataset": ds_label,
            "rel_path": rel,
            "provenance": file_provenance(full, rel_path=rel),
            "hours": round(hours, 4),
            "wire_packets": int(c_row["packets"]),
            "port502_packets": int(c_row["port502_packets"]),
            "census_assembler_adus": int(c_row["parsed_adus"]),
            "assembler_adus": int(res_prod["assembler_adus"]),
            "requests": int(res_prod["requests"]),
            "responses": int(res_prod["responses"]),
            "stages": stages,
            "direct_stage_totals": direct_stage_totals,
            "remaining_total": rem_cnt,
            "fa_per_hour_remaining": {t: round(stages[t]["after_replay_redesign"] / hours, 4) for t in ALERT_TYPES},
            "fa_per_hour_total_remaining": round(rem_cnt / hours, 4),
            "warmup_removal_cd_first60s": res_prod["cd_first_60s_by_type"],
            "warmup_removal_rem_first60s": res_prod["rem_first_60s_by_type"],
        })

    # Corpus totals across all 6 files
    totals = {
        "naive_hours_sum": round(sum(r["hours"] for r in file_results), 4),
        "independent_test_hours": float(b_hours["total_test_independent_h"]),
        "strictly_oos_independent_test_hours": float(b_hours["total_test_strictly_oos_independent_h"]),
        "frazao_independent_test_hours": float(b_hours["frazao_test_independent_h"]),
        "frazao_strictly_oos_independent_hours": float(b_hours["frazao_strictly_oos_independent_h"]),
        "cic_independent_test_hours": float(b_hours["cic_test_4file_independent_h"]),
        "wire_packets": sum(r["wire_packets"] for r in file_results),
        "port502_packets": sum(r["port502_packets"] for r in file_results),
        "assembler_adus": sum(r["assembler_adus"] for r in file_results),
        "requests": sum(r["requests"] for r in file_results),
        "responses": sum(r["responses"] for r in file_results),
        "stages": {
            t: {st: sum(r["stages"][t][st] for r in file_results) for st in STAGES}
            for t in ALERT_TYPES
        },
    }
    totals["stage_sums"] = {
        st: sum(totals["stages"][t][st] for t in ALERT_TYPES)
        for st in STAGES
    }

    # Cross-interface deduplication (1 ms window, same flow, same type)
    deduped_remaining, cross_if_dups_removed = deduplicate_alerts_cross_interface(all_remaining_alerts, window_s=0.001)
    assert len(deduped_remaining) + cross_if_dups_removed == len(all_remaining_alerts) == totals["stage_sums"]["after_replay_redesign"]

    dedup_by_type = {t: 0 for t in ALERT_TYPES}
    for al in deduped_remaining:
        dedup_by_type[al["type"]] += 1

    indep_h = float(b_hours["total_test_independent_h"])
    oos_indep_h = float(b_hours["total_test_strictly_oos_independent_h"])
    totals["remaining_raw_count"] = len(all_remaining_alerts)
    totals["cross_interface_dups_removed"] = cross_if_dups_removed
    totals["remaining_dedup_count"] = len(deduped_remaining)
    totals["remaining_dedup_by_type"] = dedup_by_type
    totals["fa_per_hour_naive_raw"] = {
        t: round(totals["stages"][t]["after_replay_redesign"] / totals["naive_hours_sum"], 4)
        for t in ALERT_TYPES
    }
    totals["fa_per_hour_independent_dedup"] = {
        t: round(dedup_by_type[t] / indep_h, 4) for t in ALERT_TYPES
    }
    totals["fa_per_hour_strictly_oos_dedup"] = {
        t: round(dedup_by_type[t] / oos_indep_h, 4) for t in ALERT_TYPES
    }
    totals["total_fa_per_hour_independent_dedup"] = round(len(deduped_remaining) / indep_h, 4)
    totals["total_fa_per_hour_strictly_oos_dedup"] = round(len(deduped_remaining) / oos_indep_h, 4)

    # Deduplicated illegal transition count after 3-file chronological retrain
    retrained_illegal_dedup, _ = deduplicate_alerts_cross_interface(
        [a for a in all_remaining_alerts if a["type"] == "illegal_transition"], window_s=0.001
    )

    # Collect up to 5 REMAINING (NOT suppressed!) PCAP examples per remaining alert type
    remaining_examples_by_type = {}
    for t in ALERT_TYPES:
        rem_of_type = sorted(
            [al for al in all_remaining_alerts if al["type"] == t],
            key=lambda x: (x["ts"], x["rel_path"], x.get("frame_number", 0)),
        )
        # Prefer distinct (client_flow, round(ts, 2)) first, then top up to min(5, len)
        seen_keys = set()
        picked = []
        picked_ids = set()
        for idx_al, al in enumerate(rem_of_type):
            k = (tuple(al["client_flow"]), round(al["ts"], 2))
            if k not in seen_keys:
                seen_keys.add(k)
                picked.append(al)
                picked_ids.add(idx_al)
                if len(picked) >= 5:
                    break
        if len(picked) < min(5, len(rem_of_type)):
            for idx_al, al in enumerate(rem_of_type):
                if idx_al not in picked_ids:
                    picked.append(al)
                    picked_ids.add(idx_al)
                    if len(picked) >= 5:
                        break
        remaining_examples_by_type[t] = picked

    # Accounting & Revised Gate C (G6): verify per-type sums match independently tracked direct totals
    acct_ok = True
    for r in file_results:
        for st in STAGES:
            col_sum = sum(r["stages"][t][st] for t in ALERT_TYPES)
            if col_sum != r["direct_stage_totals"][st]:
                acct_ok = False
    for st in STAGES:
        direct_corp = sum(r["direct_stage_totals"][st] for r in file_results)
        if direct_corp != totals["stage_sums"][st]:
            acct_ok = False
    zero_clean_replay = (totals["stages"]["replay_candidate"]["after_replay_redesign"] == 0)
    every_remaining_explained = True
    for t in ALERT_TYPES:
        cnt = totals["stages"][t]["after_replay_redesign"]
        exs = remaining_examples_by_type[t]
        if cnt > 0 and (len(exs) != min(5, cnt) or any(not ex.get("frame_number") for ex in exs)):
            log_msg(f"MISSING EXAMPLES {t}: cnt={cnt}, len_exs={len(exs)}, fns={[e.get('frame_number') for e in exs]}")
            every_remaining_explained = False

    g6_pass = bool(acct_ok and zero_clean_replay and every_remaining_explained)
    assert acct_ok, "Section E stage accounting failed!"
    assert zero_clean_replay, f"Clean replay alerts != 0: {totals['stages']['replay_candidate']['after_replay_redesign']}"
    assert every_remaining_explained, "Not all remaining alert types have verified PCAP examples!"

    out = {
        "files": file_results,
        "totals": totals,
        "warmup_removal_ablation": {
            "global_warmup_removed": True,
            "extra_after_cooldown_by_type": dict(warmup_cd_totals),
            "extra_after_cooldown_total": sum(warmup_cd_totals.values()),
            "extra_remaining_by_type": dict(warmup_rem_totals),
            "extra_remaining_total": sum(warmup_rem_totals.values()),
        },
        "remaining_examples_by_type": remaining_examples_by_type,
        "illegal_transitions_audit": {
            "legacy_2file_count": len(all_legacy_illegal),
            "legacy_2file_events": all_legacy_illegal,
            "legacy_bigrams_nw14": bigrams_nw14,
            "legacy_bigrams_sc13": bigrams_sc13,
            "chronological_3file_train_files": [sc13_rel, nw14_rel, sc14_rel],
            "chronological_3file_excluded_future_or_overlapping": [
                "network-wide-normal-15.pcap (overlaps test scada-15)",
                "Jan 26-31 benign captures (post-test future)",
            ],
            "chronological_3file_bigrams": bigrams_cic_3file,
            "retrained_raw_count": len(all_retrained_illegal),
            "retrained_emitted_count": totals["stages"]["illegal_transition"]["after_replay_redesign"],
            "retrained_dedup_count": len(retrained_illegal_dedup),
            "retrained_events": all_retrained_illegal,
        },
        "revised_gate_c_g6": {
            "accounting_exact": acct_ok,
            "zero_clean_replay": zero_clean_replay,
            "every_remaining_explained": every_remaining_explained,
            "g6_pass": g6_pass,
        },
        "elapsed_s": round(time.time() - t_start, 2),
    }

    out_path = RESULTS_DIR / "section_e_fsm_clean.json"
    write_json(out_path, out)
    log_msg(f"Section E complete in {out['elapsed_s']}s -> {out_path}")
    log_msg(f"Stage sums: {totals['stage_sums']}")
    log_msg(
        f"Remaining raw={totals['remaining_raw_count']}, cross_if_dups_removed={cross_if_dups_removed}, "
        f"dedup={totals['remaining_dedup_count']}, indep_FA/h={totals['total_fa_per_hour_independent_dedup']:.4f}, G6={g6_pass}"
    )


if __name__ == "__main__":
    main()
