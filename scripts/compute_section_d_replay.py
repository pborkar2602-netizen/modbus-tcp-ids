"""
scripts/compute_section_d_replay.py

Computes Section D (TID-Mode Calibration, Clean-File 0-Replay Verification & Diagnostic):
- D.1: Per-(master, device) TID incrementality learning (share strictly increasing mod 65536,
       min, max, repeat count, backward count, learned window, mode: incrementing vs static)
       from clean training files (Frazao clean-6h, CIC 3-file chronological train, plus Lemay ref).
- D.4a: Runs redesigned FSM on all 6 clean test files and asserts 0 replay alerts (raw & emitted)
        on every file, printing pair modes and applicability ('not applicable' for static pairs).
- D.4b: Diagnostic only (no tuning/scoring): summarizes CIC compromised-scada 'Replay' log rows
        and runs redesigned FSM on one overlapping PCAP
        (attack/compromised-scada/ied1b/ied1b-network-captures/vethc76bd3f-7.pcap),
        reporting alerts inside vs outside Replay intervals and observed wire TID behavior.
Writes results/section_d_replay.json and logs to results/section_d_progress.log.
"""

import datetime
import sys
import time
from collections import defaultdict
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine
from backend.parser.assembler import stream_pcap_debug
from backend.paths import get_frazao_dir
from scripts.common_audit import (
    RESULTS_DIR,
    file_provenance,
    iter_wire_timestamps,
    stream_pcap_with_wire_ts,
    write_json,
)
from scripts.corpus_census import find_cic_directory
from scripts.compute_section_g import _load_attack_logs_fast

PROGRESS_LOG = RESULTS_DIR / "section_d_progress.log"


def log_msg(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line, flush=True)
    PROGRESS_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(PROGRESS_LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def _run_replay_on_file(rel_path: str, pcap_path: Path, calib_eng: ModbusFSMEngine):
    cfg = FSMConfig(
        alert_cooldown_s=5.0,
        enable_stall_aware_timeout=True,
        enable_tid_mode_replay=True,
    )
    eng = ModbusFSMEngine(
        config=cfg,
        allowed_transitions=calib_eng.allowed_transitions,
        calibrated_timeouts=calib_eng.calibrated_timeouts,
        tid_modes=calib_eng.tid_modes,
        tid_backward_windows=calib_eng.tid_backward_windows,
    )
    observed_pairs = set()
    eof_info = {}
    emitted_replay = []

    for pkt, _, meta in stream_pcap_with_wire_ts(str(pcap_path), eng, eof_out=eof_info):
        if not (pkt.is_retransmission or pkt.length_inconsistent) and pkt.is_request:
            observed_pairs.add((pkt.src_ip, pkt.dst_ip))
        for al in eng.evaluate_packet(pkt):
            if al.attack_type == "replay_attack":
                emitted_replay.append({
                    "frame_number": int(meta["end_frame_number"]),
                    "ts": float(al.timestamp),
                    "src": al.src_ip,
                    "dst": al.dst_ip,
                    "tid": pkt.transaction_id,
                    "fc": al.function_code,
                    "evidence": al.evidence,
                })
    eng.sweep_timeouts(float(eof_info.get("last_wire_ts", 0.0)))

    pair_modes = {}
    for p in sorted(observed_pairs):
        mode = calib_eng.tid_modes.get(p, "uncalibrated_incrementing")
        pair_modes[f"{p[0]}->{p[1]}"] = "static (not applicable)" if mode == "static" else mode

    return {
        "rel_path": rel_path,
        "raw_replay_candidates": int(eng.stats["replay_candidates"]),
        "emitted_replay_alerts": len(emitted_replay),
        "completed_transactions": int(eng.stats["completed_transactions"]),
        "pair_modes": pair_modes,
        "alerts": emitted_replay,
    }


def _build_replay_intervals(cic_dir: Path):
    all_rows, _ = _load_attack_logs_fast(cic_dir, log_fn=log_msg)
    replay_rows = [
        {
            "ts": r["ts"],
            "target_ip": r["target_ip"],
            "attack": r["attack"].strip(),
            "tx_id": r["tx_id"],
            "file": r["file"],
        }
        for r in all_rows
        if r["scenario"] == "compromised-scada" and "replay" in r["attack"].lower()
    ]
    replay_rows.sort(key=lambda x: x["ts"])

    # Pair 'Replay' -> 'Replay - Complete' per target_ip
    by_tgt = defaultdict(list)
    for r in replay_rows:
        by_tgt[r["target_ip"]].append(r)

    intervals = []
    for tgt, rows in sorted(by_tgt.items()):
        open_starts = []
        for r in rows:
            nm = r["attack"].lower()
            if nm.endswith("complete"):
                if open_starts:
                    st = open_starts.pop(0)
                    intervals.append({"target_ip": tgt, "start": st["ts"], "end": r["ts"], "partnered": True})
            elif "replay" in nm:
                open_starts.append(r)
        for st in open_starts:
            intervals.append({"target_ip": tgt, "start": st["ts"], "end": st["ts"] + 120.0, "partnered": False})
    intervals.sort(key=lambda x: x["start"])
    return replay_rows, intervals


def main():
    if PROGRESS_LOG.exists():
        PROGRESS_LOG.unlink()

    t_start = time.time()
    frazao_dir = get_frazao_dir()
    cic_dir = find_cic_directory()

    # 1. Calibrate on training files
    log_msg("D.1: Calibrating Frazao clean-6h...")
    fz6_path = frazao_dir / "captures1_v2/clean/eth2dump-clean-6h_1.pcap"
    fz6_wts = [ts for _, ts in iter_wire_timestamps(str(fz6_path))]
    fz6_pkts = [p for p, _, _ in stream_pcap_debug(str(fz6_path))]
    cal_fz = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=True, enable_tid_mode_replay=True))
    cal_fz.calibrate_from_packets(fz6_pkts, k_timeout=2.0, wire_timestamps=fz6_wts)

    log_msg("D.1: Calibrating CIC 3-file chronological training set...")
    cic_train_rels = [
        "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap",
        "benign/network-wide-pcap-capture/network-wide/network-wide-normal-14.pcap",
        "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-14.pcap",
    ]
    cal_cic = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=True, enable_tid_mode_replay=True))
    for trel in cic_train_rels:
        tp = cic_dir / trel
        wts = [ts for _, ts in iter_wire_timestamps(str(tp))]
        pkts = [p for p, _, _ in stream_pcap_debug(str(tp))]
        cal_cic.calibrate_from_packets(pkts, k_timeout=2.0, wire_timestamps=wts)

    # Cross-domain Lemay reference training capture
    lemay_poll_path = REPO_ROOT / "data/raw/lemay_fernandez/Modbus_polling_only_6RTU(2).pcap"
    lemay_wts = [ts for _, ts in iter_wire_timestamps(str(lemay_poll_path))]
    lemay_pkts = [p for p, _, _ in stream_pcap_debug(str(lemay_poll_path))]
    cal_lemay = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=True, enable_tid_mode_replay=True))
    cal_lemay.calibrate_from_packets(lemay_pkts, k_timeout=2.0, wire_timestamps=lemay_wts)

    learned_pairs = []
    for train_name, c_eng in [
        ("Frazao_clean_6h", cal_fz),
        ("CIC_3file_train", cal_cic),
        ("Lemay_polling_only_ref", cal_lemay),
    ]:
        for pair, st in sorted(c_eng.tid_calibration_stats.items()):
            note = "not applicable (static TID)" if st["tid_mode"] == "static" else "active (<65536 lookback + backward check)"
            learned_pairs.append({
                "train_set": train_name,
                **st,
                "replay_rule_status": note,
            })

    # 2. Clean-file validation across all 6 test clean files (must emit 0 replay alerts)
    clean_specs = [
        ("captures1_v2/clean/eth2dump-clean-0,5h_1.pcap", frazao_dir / "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap", cal_fz),
        ("captures1_v2/clean/eth2dump-clean-1h_1.pcap", frazao_dir / "captures1_v2/clean/eth2dump-clean-1h_1.pcap", cal_fz),
        ("benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap", cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap", cal_cic),
        ("benign/network-wide-pcap-capture/network-wide/network-wide-normal-17.pcap", cic_dir / "benign/network-wide-pcap-capture/network-wide/network-wide-normal-17.pcap", cal_cic),
        ("benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap", cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap", cal_cic),
        ("benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap", cic_dir / "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap", cal_cic),
    ]
    clean_validation = []
    for rel, full, c_eng in clean_specs:
        log_msg(f"D.4 clean check: {rel}...")
        res = _run_replay_on_file(rel, full, c_eng)
        assert res["raw_replay_candidates"] == 0, f"Clean replay fail on {rel}: {res['raw_replay_candidates']}"
        assert res["emitted_replay_alerts"] == 0, f"Clean replay alerts fail on {rel}: {res['emitted_replay_alerts']}"
        clean_validation.append(res)

    # 3. Diagnostic only on one overlapping compromised-scada PCAP
    log_msg("D.4 diagnostic: evaluating CIC compromised-scada Replay logs on vethc76bd3f-7.pcap...")
    replay_rows, replay_intervals = _build_replay_intervals(cic_dir)
    diag_rel = "attack/compromised-scada/ied1b/ied1b-network-captures/vethc76bd3f-7.pcap"
    diag_path = cic_dir / diag_rel

    # Determine PCAP time span
    diag_wts = [ts for _, ts in iter_wire_timestamps(str(diag_path))]
    t_min = diag_wts[0]
    t_max = diag_wts[-1]

    overlapping_rows = [r for r in replay_rows if t_min <= r["ts"] <= t_max]
    overlapping_intervals = [
        iv for iv in replay_intervals
        if iv["target_ip"] == "185.175.0.5" and not (iv["end"] < t_min or iv["start"] > t_max)
    ]

    diag_res = _run_replay_on_file(diag_rel, diag_path, cal_cic)
    inside_cnt = 0
    outside_cnt = 0
    for al in diag_res["alerts"]:
        in_win = any(iv["start"] - 1.0 <= al["ts"] <= iv["end"] + 1.0 for iv in overlapping_intervals)
        if in_win:
            inside_cnt += 1
        else:
            outside_cnt += 1

    # Also inspect wire TID behavior targeting 185.175.0.5 inside Replay windows vs entire file
    window_req_tids = []
    for pkt, _, meta in stream_pcap_debug(str(diag_path)):
        if pkt.is_request and pkt.dst_ip == "185.175.0.5" and not (pkt.is_retransmission or pkt.length_inconsistent):
            if any(iv["start"] - 2.0 <= pkt.timestamp <= iv["end"] + 2.0 for iv in overlapping_intervals):
                window_req_tids.append({
                    "fn": int(meta["end_frame_number"]),
                    "ts": float(pkt.timestamp),
                    "src": f"{pkt.src_ip}:{pkt.src_port}",
                    "fc": int(pkt.function_code),
                    "tid": int(pkt.transaction_id),
                })

    out = {
        "learned_pair_tid_modes": learned_pairs,
        "clean_validation_files": clean_validation,
        "clean_total_raw_replay": sum(r["raw_replay_candidates"] for r in clean_validation),
        "clean_total_emitted_replay": sum(r["emitted_replay_alerts"] for r in clean_validation),
        "clean_zero_pass": (sum(r["emitted_replay_alerts"] for r in clean_validation) == 0),
        "cic_scada_replay_diagnostic": {
            "total_scada_replay_log_rows": len(replay_rows),
            "total_scada_replay_intervals": len(replay_intervals),
            "diagnostic_pcap": diag_rel,
            "diagnostic_pcap_provenance": file_provenance(diag_path, rel_path=diag_rel),
            "pcap_t_start": t_min,
            "pcap_t_end": t_max,
            "overlapping_log_rows_count": len(overlapping_rows),
            "overlapping_intervals_for_185_175_0_5": overlapping_intervals,
            "fsm_raw_replay_candidates": diag_res["raw_replay_candidates"],
            "fsm_emitted_replay_alerts": diag_res["emitted_replay_alerts"],
            "alerts_inside_replay_windows": inside_cnt,
            "alerts_outside_replay_windows": outside_cnt,
            "sample_alerts": diag_res["alerts"][:10],
            "wire_requests_near_replay_windows_count": len(window_req_tids),
            "wire_requests_near_replay_sample": window_req_tids[:20],
        },
        "elapsed_s": round(time.time() - t_start, 2),
    }

    out_path = RESULTS_DIR / "section_d_replay.json"
    write_json(out_path, out)
    log_msg(f"Section D complete in {out['elapsed_s']}s -> {out_path}")


if __name__ == "__main__":
    main()
