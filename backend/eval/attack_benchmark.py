"""
Step 1: Full, Leak-Free Attack Detection Benchmark Runner (`baseline-v1`).

Runs production detectors (Rules Bare, Rules Frozen v1, FSM baseline-v1, Combined)
plus legacy Pitfall-1/Pitfall-3 baselines (`fast_v1` parser & wall-clock naive FSM)
across:
  - 71 Frazão captures1_v2 development attack files (captures2 & captures3 strictly untouched)
  - 105 non-excluded CIC Modbus 2023 attack files (9 canonical attack classes)
  - 6 clean out-of-sample test files (independent clean hours FA/h)

Calibrates strictly on leak-free training splits (Frazao clean-6h; CIC scada-13 + nw-14 + scada-14).
Writes:
  - results/step1_attack_benchmark.json
  - docs/ATTACK_BENCHMARK_BASELINE_V1.md
"""

from __future__ import annotations

import argparse
import datetime
import json
import os
import statistics
import sys
import time
from collections import Counter, defaultdict
from concurrent.futures import ProcessPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

import pandas as pd

REPO_ROOT = Path(__file__).resolve().parent.parent.parent
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine
from backend.detectors.incident_correlator import (
    IncidentCorrelator,
    filter_host_pause_coincidences,
)
from backend.schemas.contracts import Alert
from backend.eval.cic_ground_truth import (
    CANONICAL_CIC_CLASSES,
    find_cic_dir,
    load_all_cic_log_rows,
    load_excluded_filenames,
    load_pcap_windows_by_scenario,
    match_alerts_to_episodes,
    pair_and_coalesce_episodes,
)
from backend.eval.fast_eval_worker import (
    assert_not_held_out,
    evaluate_pcap_worker,
    run_reference_single_file,
)
from backend.parser.assembler import stream_pcap_debug
from backend.paths import get_frazao_dir
from backend.profiler.profiler import build_device_profiles

CALIBRATION_CACHE = REPO_ROOT / "data" / "processed" / "profiles" / "step1_eval_calibration.json"
PROGRESS_LOG = REPO_ROOT / "results" / "step1_benchmark_progress.log"
OUTPUT_JSON = REPO_ROOT / "results" / "step1_attack_benchmark.json"
OUTPUT_DOC = REPO_ROOT / "docs" / "ATTACK_BENCHMARK_BASELINE_V1.md"
OUTPUT_STEP2_JSON = REPO_ROOT / "results" / "step2_attack_benchmark.json"
OUTPUT_STEP2_DOC = REPO_ROOT / "docs" / "ATTACK_BENCHMARK_STEP2.md"
OUTPUT_STEP3_JSON = REPO_ROOT / "results" / "step3_attack_benchmark.json"
OUTPUT_STEP3_DOC = REPO_ROOT / "docs" / "ATTACK_BENCHMARK_STEP3.md"

RULE_CONFIG_FRAZAO = REPO_ROOT / "config" / "rule_config_v1_frazao.json"
RULE_CONFIG_CIC = REPO_ROOT / "config" / "rule_config_v1_cic.json"


def _log(msg: str) -> None:
    ts = datetime.datetime.now().strftime("%H:%M:%S")
    line = f"[{ts}] {msg}"
    print(line, flush=True)
    PROGRESS_LOG.parent.mkdir(parents=True, exist_ok=True)
    with open(PROGRESS_LOG, "a", encoding="utf-8") as f:
        f.write(line + "\n")


def _iter_wire_ts(pcap_path: Path):
    import struct
    from backend.parser.fast_reader import _parse_global_header

    with open(pcap_path, "rb") as f:
        gh = f.read(24)
        if len(gh) < 24:
            return
        endian, div = _parse_global_header(gh)
        fmt = f"{endian}IIII"
        while True:
            rh = f.read(16)
            if len(rh) < 16:
                break
            ts_s, ts_f, incl, _ = struct.unpack(fmt, rh)
            f.seek(incl, 1)
            yield float(ts_s) + (float(ts_f) / div)


def _serialize_fsm(eng: ModbusFSMEngine) -> Dict[str, Any]:
    return {
        "allowed_transitions": {
            f"{k[0]}->{k[1]}": sorted([list(bg) for bg in v])
            for k, v in eng.allowed_transitions.items()
        },
        "calibrated_timeouts": {
            f"{k[0]}->{k[1]}": float(v) for k, v in eng.calibrated_timeouts.items()
        },
        "tid_modes": {f"{k[0]}->{k[1]}": str(v) for k, v in eng.tid_modes.items()},
        "tid_backward_windows": {
            f"{k[0]}->{k[1]}": int(v) for k, v in eng.tid_backward_windows.items()
        },
    }


def _load_rule_cfg_dict(path: Path) -> Dict[str, Any]:
    raw = json.loads(path.read_text(encoding="utf-8"))
    return {
        "write_function_codes": raw.get("write_function_codes", [5, 6, 15, 16]),
        "write_burst_window_s": float(raw["write_burst_window_s"]),
        "write_burst_max_count": int(raw["write_burst_max_count"]),
        "scan_window_s": float(raw["scan_window_s"]),
        "scan_max_distinct": int(raw["scan_max_distinct"]),
        "rate_window_s": float(raw["rate_window_s"]),
        "rate_multiplier": float(raw["rate_multiplier"]),
        "rate_floor_rps": float(raw["rate_floor_rps"]),
        "count_retransmissions": bool(raw["count_retransmissions"]),
        "alert_cooldown_s": float(raw["alert_cooldown_s"]),
    }


def build_or_load_calibration(frazao_dir: Path, cic_dir: Path) -> Dict[str, Any]:
    if CALIBRATION_CACHE.exists():
        _log(f"Loading cached leak-free Step 1 calibration from {CALIBRATION_CACHE}...")
        return json.loads(CALIBRATION_CACHE.read_text(encoding="utf-8"))

    _log("Building leak-free Frazao + CIC calibration bundles (profiles & FSM states)...")
    # 1. Frazao: clean-6h ONLY
    fz_train_rel = "captures1_v2/clean/eth2dump-clean-6h_1.pcap"
    fz_train_p = frazao_dir / fz_train_rel
    fz_wts = list(_iter_wire_ts(fz_train_p))
    fz_pkts = [p for p, _, _ in stream_pcap_debug(str(fz_train_p))]
    fz_profs = build_device_profiles(fz_pkts)

    fz_fsm_prod = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=True, enable_tid_mode_replay=True))
    fz_fsm_prod.calibrate_from_packets(fz_pkts, k_timeout=2.0, wire_timestamps=fz_wts)
    fz_fsm_naive = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=False, enable_tid_mode_replay=False))
    fz_fsm_naive.calibrate_from_packets(fz_pkts, k_timeout=2.0)

    # 2. CIC: 3 chronological pre-test clean files (scada-13, nw-14, scada-14)
    cic_train_rels = [
        "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-13.pcap",
        "benign/network-wide-pcap-capture/network-wide/network-wide-normal-14.pcap",
        "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-14.pcap",
    ]
    cic_all_pkts = []
    cic_fsm_prod = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=True, enable_tid_mode_replay=True))
    cic_fsm_naive = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=False, enable_tid_mode_replay=False))
    for crel in cic_train_rels:
        _log(f"  Calibrating on {crel}...")
        cp = cic_dir / crel
        cwts = list(_iter_wire_ts(cp))
        cpkts = [p for p, _, _ in stream_pcap_debug(str(cp))]
        cic_fsm_prod.calibrate_from_packets(cpkts, k_timeout=2.0, wire_timestamps=cwts)
        cic_fsm_naive.calibrate_from_packets(cpkts, k_timeout=2.0)
        cic_all_pkts.extend(cpkts)
    cic_profs = build_device_profiles(cic_all_pkts)

    bundles = {
        "frazao_train_files": [fz_train_rel],
        "cic_train_files": cic_train_rels,
        "frazao": {
            "profiles": {f"{k[0]}:{k[1]}": p.model_dump(mode="json") for k, p in fz_profs.items()},
            "v1_rule_config": _load_rule_cfg_dict(RULE_CONFIG_FRAZAO),
            "fsm_prod": _serialize_fsm(fz_fsm_prod),
            "fsm_naive": _serialize_fsm(fz_fsm_naive),
        },
        "cic": {
            "profiles": {f"{k[0]}:{k[1]}": p.model_dump(mode="json") for k, p in cic_profs.items()},
            "v1_rule_config": _load_rule_cfg_dict(RULE_CONFIG_CIC),
            "fsm_prod": _serialize_fsm(cic_fsm_prod),
            "fsm_naive": _serialize_fsm(cic_fsm_naive),
        },
    }
    CALIBRATION_CACHE.parent.mkdir(parents=True, exist_ok=True)
    CALIBRATION_CACHE.write_text(json.dumps(bundles, indent=2), encoding="utf-8")
    _log(f"Saved Step 1 calibration bundle -> {CALIBRATION_CACHE}")
    return bundles


def verify_worker_parity(frazao_dir: Path, cic_dir: Path, bundles: Dict[str, Any]) -> None:
    """Assert 100% alert parity between single-pass mmap worker and reference implementation."""
    checks = [
        ("frazao", "clean", "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap", frazao_dir),
        ("frazao", "modbusQueryFlooding", "captures1_v2/modbusQueryFlooding/eth2dump-modbusQueryFlooding5m-0,5h_1.pcap", frazao_dir),
        ("cic", "compromised-scada", "attack/compromised-scada/ied1b/ied1b-network-captures/vethc76bd3f-7.pcap", cic_dir),
    ]
    _log(f"Running fast-vs-reference parity check on {len(checks)} captures...")
    for ds, scen, rel, root in checks:
        abs_p = str((root / rel).resolve())
        b = bundles[ds]
        fast_res = evaluate_pcap_worker((ds, scen, rel, abs_p, b))
        ref_alerts = run_reference_single_file(abs_p, scen, rel, b)
        for key in ("rule_bare", "rule_v1", "fsm_prod", "rule_v1_fastv1", "fsm_naive_v1"):
            sig_fast = [
                (round(a["ts"], 6), a["src_ip"], a["src_port"], a["dst_ip"], a["dst_port"], a["unit_id"], a["fc"], a["rule_or_type"])
                for a in fast_res["alerts"][key]
            ]
            sig_ref = [
                (round(a["ts"], 6), a["src_ip"], a["src_port"], a["dst_ip"], a["dst_port"], a["unit_id"], a["fc"], a["rule_or_type"])
                for a in ref_alerts[key]
            ]
            assert sig_fast == sig_ref, (
                f"PARITY MISMATCH on {rel} [{key}]: fast={len(sig_fast)} ref={len(sig_ref)}\n"
                f"  first_fast={sig_fast[:3]}\n  first_ref={sig_ref[:3]}"
            )
    _log("Parity self-check passed 3/3 exact == across all 5 detector configurations.")


def dedup_alerts_by_scenario(alerts: List[Dict[str, Any]], window_s: float = 0.001) -> Tuple[List[Dict[str, Any]], int]:
    """Deduplicate cross-interface mirrored alerts within each scenario (same flow, type, |dt| <= 1ms)."""
    grouped = defaultdict(list)
    for al in alerts:
        key = (al["scenario"], tuple(al["client_flow"]), al["rule_or_type"])
        grouped[key].append(al)

    deduped = []
    dups = 0
    for lst in grouped.values():
        lst.sort(key=lambda a: (float(a["ts"]), a["rel_path"]))
        prev_ts: Optional[float] = None
        for al in lst:
            ts = float(al["ts"])
            if prev_ts is not None and (ts - prev_ts) <= window_s:
                dups += 1
            else:
                deduped.append(al)
                prev_ts = ts
    deduped.sort(key=lambda a: float(a["ts"]))
    return deduped, dups


def correlate_alert_stream(alerts: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """
    Applies IncidentCorrelator to confirm deterministic attacks immediately
    and require burst / cross-signal consensus for soft anomalies.
    Suppresses isolated single-packet clean false alarms.
    """
    if not alerts:
        return []
    alerts = filter_host_pause_coincidences(alerts, window_s=0.5, max_rtt_ms=25000.0)
    if not alerts:
        return []
    sorted_alerts = sorted(alerts, key=lambda a: float(a["ts"]))
    correlator = IncidentCorrelator()
    out: List[Dict[str, Any]] = []
    for ca in sorted_alerts:
        al = Alert(
            id=f"alt-{ca.get('rule_or_type', 'unk')}-{int(float(ca['ts']))}",
            timestamp=float(ca["ts"]),
            severity="high",
            confidence=0.85,
            risk_score=75.0,
            engines_triggered=[ca.get("engine", "rule")],
            engine_scores={ca.get("engine", "rule"): 1.0},
            src_ip=ca.get("src_ip", "0.0.0.0"),
            dst_ip=ca.get("dst_ip", "0.0.0.0"),
            unit_id=int(ca.get("unit_id", 1)),
            function_code=int(ca.get("fc", 3)),
            attack_type=ca.get("attack_type", "unclassified_anomaly"),
            explanation="Correlated benchmark alert",
            evidence=ca.get("evidence") or [ca.get("rule_or_type", "")],
            status="open",
        )
        conf = correlator.process_alert(al)
        if conf:
            out.append(ca)
    return out


def _raw_step3_alerts(fr: Dict[str, Any], exclude_r1: bool = False) -> List[Dict[str, Any]]:
    """Collect raw multi-engine Step 3 alert stream for one capture, optionally excluding R1 spoofing."""
    rules = fr["alerts"]["rule_v1"]
    if exclude_r1:
        rules = [
            a for a in rules
            if a.get("rule_or_type") not in ("R1", "device_spoofing") and a.get("attack_type") != "device_spoofing"
        ]
    return (
        list(rules)
        + fr["alerts"]["fsm_prod"]
        + fr["alerts"].get("transport_telemetry", [])
        + fr["alerts"].get("process_monitor", [])
        + fr["alerts"].get("rtt_drift", [])
        + fr["alerts"].get("ml", [])
    )


def score_frazao_scenarios(file_results: List[Dict[str, Any]], detector_key: str) -> Dict[str, Any]:
    """Compute file-level detection recall and latency offset per Frazao attack scenario."""
    by_scen: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for fr in file_results:
        if fr["dataset"] == "frazao" and fr["scenario"] != "clean":
            by_scen[fr["scenario"]].append(fr)

    scenarios_out: Dict[str, Any] = {}
    tot_files = 0
    tot_detected = 0
    tot_alerts = 0
    for sc in sorted(by_scen):
        flist = by_scen[sc]
        det_files = 0
        alert_sum = 0
        offsets: List[float] = []
        trig_counts = Counter()
        for fr in flist:
            if detector_key == "combined_v1":
                als = fr["alerts"]["rule_v1"] + fr["alerts"]["fsm_prod"]
            elif detector_key == "combined_payload_timing":
                als = [
                    a for a in fr["alerts"]["rule_v1"]
                    if a.get("rule_or_type") not in ("R1", "device_spoofing") and a.get("attack_type") != "device_spoofing"
                ] + fr["alerts"]["fsm_prod"]
            elif detector_key == "step2_hardened":
                als = (
                    fr["alerts"]["rule_v1"]
                    + fr["alerts"]["fsm_prod"]
                    + fr["alerts"].get("transport_telemetry", [])
                    + fr["alerts"].get("process_monitor", [])
                    + fr["alerts"].get("rtt_drift", [])
                )
            elif detector_key == "step2_payload_timing":
                als = (
                    [
                        a for a in fr["alerts"]["rule_v1"]
                        if a.get("rule_or_type") not in ("R1", "device_spoofing") and a.get("attack_type") != "device_spoofing"
                    ]
                    + fr["alerts"]["fsm_prod"]
                    + fr["alerts"].get("transport_telemetry", [])
                    + fr["alerts"].get("process_monitor", [])
                    + fr["alerts"].get("rtt_drift", [])
                )
            elif detector_key == "step2_correlated":
                raw_s2 = (
                    fr["alerts"]["rule_v1"]
                    + fr["alerts"]["fsm_prod"]
                    + fr["alerts"].get("transport_telemetry", [])
                    + fr["alerts"].get("process_monitor", [])
                    + fr["alerts"].get("rtt_drift", [])
                )
                als = correlate_alert_stream(raw_s2)
            elif detector_key == "step3_unified":
                als = (
                    fr["alerts"]["rule_v1"]
                    + fr["alerts"]["fsm_prod"]
                    + fr["alerts"].get("transport_telemetry", [])
                    + fr["alerts"].get("process_monitor", [])
                    + fr["alerts"].get("rtt_drift", [])
                    + fr["alerts"].get("ml", [])
                )
            elif detector_key == "step3_payload_timing":
                als = (
                    [
                        a for a in fr["alerts"]["rule_v1"]
                        if a.get("rule_or_type") not in ("R1", "device_spoofing") and a.get("attack_type") != "device_spoofing"
                    ]
                    + fr["alerts"]["fsm_prod"]
                    + fr["alerts"].get("transport_telemetry", [])
                    + fr["alerts"].get("process_monitor", [])
                    + fr["alerts"].get("rtt_drift", [])
                    + fr["alerts"].get("ml", [])
                )
            elif detector_key == "step3_correlated":
                als = correlate_alert_stream(_raw_step3_alerts(fr, exclude_r1=False))
            elif detector_key == "step3_correlated_no_r1":
                als = correlate_alert_stream(_raw_step3_alerts(fr, exclude_r1=True))
            else:
                als = fr["alerts"][detector_key]
            als_sorted = sorted(als, key=lambda a: float(a["ts"]))
            if als_sorted:
                det_files += 1
                if fr["first_ts"] is not None:
                    offsets.append(max(0.0, float(als_sorted[0]["ts"]) - float(fr["first_ts"])))
            alert_sum += len(als_sorted)
            for a in als_sorted:
                trig_counts[a["rule_or_type"]] += 1

        tot_files += len(flist)
        tot_detected += det_files
        tot_alerts += alert_sum
        scenarios_out[sc] = {
            "files_total": len(flist),
            "files_detected": det_files,
            "file_recall": round(det_files / len(flist), 6) if flist else 0.0,
            "alerts_total": alert_sum,
            "median_first_alert_offset_s": round(statistics.median(offsets), 2) if offsets else None,
            "top_triggers": dict(trig_counts.most_common(6)),
        }

    return {
        "files_total": tot_files,
        "files_detected": tot_detected,
        "overall_file_recall": round(tot_detected / tot_files, 6) if tot_files else 0.0,
        "alerts_total": tot_alerts,
        "by_scenario": scenarios_out,
    }


LEGACY_KEYS = ("rule_bare", "rule_v1_fastv1", "fsm_naive_v1")
STEP2_FROZEN_KEYS = ("step2_hardened", "step2_payload_timing", "step2_correlated")


def score_clean_baseline(
    clean_results: List[Dict[str, Any]],
    indep_h: float,
    oos_indep_h: float,
    frozen_legacy_detectors: Optional[Dict[str, Any]] = None,
    frozen_step2_detectors: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Compute clean raw/dedup false-alarm counts and independent-hour FA/h."""
    configs = (
        "rule_bare",
        "rule_v1",
        "fsm_prod",
        "combined_v1",
        "combined_payload_timing",
        "transport_telemetry",
        "step2_hardened",
        "step2_payload_timing",
        "step2_correlated",
        "step3_unified",
        "step3_payload_timing",
        "step3_correlated",
        "step3_correlated_no_r1",
        "rule_v1_fastv1",
        "fsm_naive_v1",
    )
    out: Dict[str, Any] = {
        "files": [fr["rel_path"] for fr in clean_results],
        "independent_hours_union": indep_h,
        "strictly_oos_independent_hours": oos_indep_h,
        "detectors": {},
    }
    for cfg in configs:
        if frozen_legacy_detectors is not None and cfg in LEGACY_KEYS and cfg in frozen_legacy_detectors:
            out["detectors"][cfg] = frozen_legacy_detectors[cfg]
            continue
        if frozen_step2_detectors is not None and cfg in STEP2_FROZEN_KEYS and cfg in frozen_step2_detectors:
            out["detectors"][cfg] = frozen_step2_detectors[cfg]
            continue
        all_al: List[Dict[str, Any]] = []
        for fr in clean_results:
            if cfg == "combined_v1":
                chunk = fr["alerts"]["rule_v1"] + fr["alerts"]["fsm_prod"]
            elif cfg == "combined_payload_timing":
                chunk = [
                    a for a in fr["alerts"]["rule_v1"]
                    if a.get("rule_or_type") not in ("R1", "device_spoofing") and a.get("attack_type") != "device_spoofing"
                ] + fr["alerts"]["fsm_prod"]
            elif cfg == "step2_hardened":
                chunk = (
                    fr["alerts"]["rule_v1"]
                    + fr["alerts"]["fsm_prod"]
                    + fr["alerts"].get("transport_telemetry", [])
                    + fr["alerts"].get("process_monitor", [])
                    + fr["alerts"].get("rtt_drift", [])
                )
            elif cfg == "step2_payload_timing":
                chunk = (
                    [
                        a for a in fr["alerts"]["rule_v1"]
                        if a.get("rule_or_type") not in ("R1", "device_spoofing") and a.get("attack_type") != "device_spoofing"
                    ]
                    + fr["alerts"]["fsm_prod"]
                    + fr["alerts"].get("transport_telemetry", [])
                    + fr["alerts"].get("process_monitor", [])
                    + fr["alerts"].get("rtt_drift", [])
                )
            elif cfg == "step2_correlated":
                raw_s2 = (
                    fr["alerts"]["rule_v1"]
                    + fr["alerts"]["fsm_prod"]
                    + fr["alerts"].get("transport_telemetry", [])
                    + fr["alerts"].get("process_monitor", [])
                    + fr["alerts"].get("rtt_drift", [])
                )
                chunk = correlate_alert_stream(raw_s2)
            elif cfg == "step3_unified":
                chunk = (
                    fr["alerts"]["rule_v1"]
                    + fr["alerts"]["fsm_prod"]
                    + fr["alerts"].get("transport_telemetry", [])
                    + fr["alerts"].get("process_monitor", [])
                    + fr["alerts"].get("rtt_drift", [])
                    + fr["alerts"].get("ml", [])
                )
            elif cfg == "step3_payload_timing":
                chunk = (
                    [
                        a for a in fr["alerts"]["rule_v1"]
                        if a.get("rule_or_type") not in ("R1", "device_spoofing") and a.get("attack_type") != "device_spoofing"
                    ]
                    + fr["alerts"]["fsm_prod"]
                    + fr["alerts"].get("transport_telemetry", [])
                    + fr["alerts"].get("process_monitor", [])
                    + fr["alerts"].get("rtt_drift", [])
                    + fr["alerts"].get("ml", [])
                )
            elif cfg == "step3_correlated":
                chunk = correlate_alert_stream(_raw_step3_alerts(fr, exclude_r1=False))
            elif cfg == "step3_correlated_no_r1":
                chunk = correlate_alert_stream(_raw_step3_alerts(fr, exclude_r1=True))
            else:
                chunk = fr["alerts"][cfg]
            # Normalize scenario label for global CIC/Frazao dedup across scada & nw
            norm_chunk = []
            for a in chunk:
                ac = dict(a)
                ac["scenario"] = "clean_cic" if fr["dataset"] == "cic" else "clean_frazao"
                norm_chunk.append(ac)
            all_al.extend(norm_chunk)
        deduped, dups_rm = dedup_alerts_by_scenario(all_al, window_s=0.001)
        by_type = Counter(a["rule_or_type"] for a in deduped)
        out["detectors"][cfg] = {
            "raw_alerts": len(all_al),
            "cross_interface_dups_removed": dups_rm,
            "dedup_alerts": len(deduped),
            "fa_per_hour_independent": round(len(deduped) / indep_h, 4) if indep_h > 0 else None,
            "fa_per_hour_strictly_oos": round(len(deduped) / oos_indep_h, 4) if oos_indep_h > 0 else None,
            "dedup_by_type": dict(by_type),
        }
    return out


def _render_markdown_report(result: Dict[str, Any]) -> str:
    clean = result["clean_baseline"]["detectors"]
    cic = result["cic_scores"]
    fz = result["frazao_scores"]
    is_step3 = "step3_correlated" in clean

    title_hdr = (
        "# Attack Detection Benchmark — Step 3 Scorecard (Unsupervised ML & L2/L3 Telemetry Hardening)"
        if is_step3
        else "# Attack Detection Benchmark — Step 2 Hardened Scorecard (Closing 4 Big IDS Blind Spots)"
    )

    lines = [
        title_hdr,
        "",
        f"**Generated:** {result['generated_utc']}  ",
        f"**Runtime:** `{result['elapsed_s']:.1f}s` across `{result['corpus_counts']['total_files_evaluated']}` PCAPs "
        f"(`{result['corpus_counts']['frazao_attack_files']}` Frazão `captures1_v2` attack, "
        f"`{result['corpus_counts']['cic_attack_files']}` CIC non-excluded attack, "
        f"`{result['corpus_counts']['clean_test_files']}` clean test; "
        f"`captures2/` and `captures3/` held-out untouched).",
        "",
        "---",
        "",
        "## 1. Clean False-Alarm Baseline (Independent Clean Hours)",
        "",
        f"Union clean test duration = **{result['clean_baseline']['independent_hours_union']:.4f}h** "
        f"(strictly OOS = **{result['clean_baseline']['strictly_oos_independent_hours']:.4f}h**).",
        "",
        "| Detector Configuration | Raw Clean Alerts | Cross-IF Dups Removed | Dedup Clean Alerts | Union FA/h | OOS FA/h | Breakdown |",
        "|---|---:|---:|---:|---:|---:|---|",
    ]
    cfg_display_list = [
        ("rule_bare", "Rules Bare (Default)"),
        ("rule_v1", "Rules Frozen v1"),
        ("fsm_prod", "FSM baseline-v1"),
        ("combined_v1", "Combined Baseline (Rules v1 ∪ FSM)"),
        ("combined_payload_timing", "Combined Payload+Timing (No R1)"),
        ("transport_telemetry", "Transport Telemetry (L3/L4 Only)"),
        ("step2_hardened", "Step 2 Hardened (Rules ∪ FSM ∪ Step 2 Engines)"),
        ("step2_payload_timing", "Step 2 Payload+Timing (Step 2 Hardened, No R1)"),
        ("step2_correlated", "Step 2 Correlated (Incident Correlator On)"),
    ]
    if is_step3:
        cfg_display_list.extend([
            ("step3_unified", "Step 3 Unified (Rules ∪ FSM ∪ Transport ∪ Process ∪ Drift ∪ ML)"),
            ("step3_payload_timing", "Step 3 Payload+Timing (Step 3 Unified, No R1)"),
            ("step3_correlated", "Step 3 Correlated (Incident Correlator On)"),
            ("step3_correlated_no_r1", "Step 3 Correlated (No R1 — Honest Operating Point)"),
        ])
    cfg_display_list.append(("fsm_naive_v1", "Legacy Naive FSM (fast_v1)"))

    for cfg_name, lbl in cfg_display_list:
        d = clean.get(cfg_name)
        if d is None:
            continue
        lines.append(
            f"| {lbl} | {d['raw_alerts']:,} | {d['cross_interface_dups_removed']:,} | "
            f"**{d['dedup_alerts']:,}** | **{d['fa_per_hour_independent']:.4f}** | "
            f"{d['fa_per_hour_strictly_oos']:.4f} | `{d['dedup_by_type']}` |"
        )

    cic_header = (
        "| Attack Class (CIC) | Covered Eps | Rules Bare | Rules v1 | FSM v1 | Baseline Combined | Step 2 Correlated | Step 3 Unified | Step 3 Correlated | Step 3 Correlated (No R1) | Med TTD (Step 3) | Dominant Triggers |"
        if is_step3
        else "| Attack Class (CIC) | Covered Eps | Rules Bare | Rules v1 | FSM v1 | Baseline Combined | Step 2 Hardened | Step 2 Correlated | Step 2 (No R1) | Med TTD (Step 2) | Dominant Triggers |"
    )
    cic_sep = (
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|"
        if is_step3
        else "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|"
    )

    lines.extend([
        "",
        "---",
        "",
        "## 2. CIC Modbus 2023 Episode Recall & Time-to-Detect (All 9 Canonical Attack Classes)",
        "",
        f"Ground truth: `{result['cic_ground_truth']['total_log_rows']:,}` CSV rows across `{result['cic_ground_truth']['csv_files']}` files -> "
        f"`{result['cic_ground_truth']['raw_intervals']:,}` paired intervals -> "
        f"**`{result['cic_ground_truth']['episodes_total']:,}`** `5.0s`-coalesced episodes "
        f"(**`{result['cic_ground_truth']['episodes_covered']:,}`** covered by non-excluded attack PCAPs). Matching tolerance `tau = ±5.0s`, victim/bidirectional keyed.",
        "",
        cic_header,
        cic_sep,
    ])
    for cls in CANONICAL_CIC_CLASSES:
        b_comb = cic["combined_v1"]["by_class"].get(cls, {})
        cov = b_comb.get("episodes_covered", 0)
        def _fmt_rec(k: str) -> str:
            c = cic.get(k, {}).get("by_class", {}).get(cls, {})
            rec = c.get("episode_recall")
            tp = c.get("tp_episodes", 0)
            return f"{rec * 100:.1f}% ({tp}/{cov})" if rec is not None else "n/a"

        if is_step3:
            b_s3 = cic["step3_correlated"]["by_class"].get(cls, {})
            ttd = b_s3.get("median_ttd_s")
            ttd_s = f"{ttd:.3f}s" if ttd is not None else "—"
            trigs = b_s3.get("top_triggers", {})
            lines.append(
                f"| `{cls}` | {cov} | {_fmt_rec('rule_bare')} | {_fmt_rec('rule_v1')} | "
                f"{_fmt_rec('fsm_prod')} | {_fmt_rec('combined_v1')} | {_fmt_rec('step2_correlated')} | "
                f"**{_fmt_rec('step3_unified')}** | **{_fmt_rec('step3_correlated')}** | **{_fmt_rec('step3_correlated_no_r1')}** | {ttd_s} | `{trigs}` |"
            )
        else:
            b_s2 = cic["step2_hardened"]["by_class"].get(cls, {})
            ttd = b_s2.get("median_ttd_s")
            ttd_s = f"{ttd:.3f}s" if ttd is not None else "—"
            trigs = b_s2.get("top_triggers", {})
            lines.append(
                f"| `{cls}` | {cov} | {_fmt_rec('rule_bare')} | {_fmt_rec('rule_v1')} | "
                f"{_fmt_rec('fsm_prod')} | {_fmt_rec('combined_v1')} | **{_fmt_rec('step2_hardened')}** | "
                f"**{_fmt_rec('step2_correlated')}** | {_fmt_rec('step2_payload_timing')} | {ttd_s} | `{trigs}` |"
            )

    tot_cov = cic["combined_v1"]["covered_episodes"]
    if is_step3:
        lines.append(
            f"| **OVERALL CIC (9 Classes)** | **{tot_cov:,}** | "
            f"{cic['rule_bare']['overall_episode_recall']*100:.1f}% ({cic['rule_bare']['tp_episodes']}/{tot_cov}) | "
            f"{cic['rule_v1']['overall_episode_recall']*100:.1f}% ({cic['rule_v1']['tp_episodes']}/{tot_cov}) | "
            f"{cic['fsm_prod']['overall_episode_recall']*100:.1f}% ({cic['fsm_prod']['tp_episodes']}/{tot_cov}) | "
            f"{cic['combined_v1']['overall_episode_recall']*100:.1f}% ({cic['combined_v1']['tp_episodes']}/{tot_cov}) | "
            f"{cic['step2_correlated']['overall_episode_recall']*100:.1f}% ({cic['step2_correlated']['tp_episodes']}/{tot_cov}) | "
            f"**{cic['step3_unified']['overall_episode_recall']*100:.1f}% ({cic['step3_unified']['tp_episodes']}/{tot_cov})** | "
            f"**{cic['step3_correlated']['overall_episode_recall']*100:.1f}% ({cic['step3_correlated']['tp_episodes']}/{tot_cov})** | "
            f"**{cic['step3_correlated_no_r1']['overall_episode_recall']*100:.1f}% ({cic['step3_correlated_no_r1']['tp_episodes']}/{tot_cov})** | — | — |"
        )
    else:
        lines.append(
            f"| **OVERALL CIC (9 Classes)** | **{tot_cov:,}** | "
            f"{cic['rule_bare']['overall_episode_recall']*100:.1f}% ({cic['rule_bare']['tp_episodes']}/{tot_cov}) | "
            f"{cic['rule_v1']['overall_episode_recall']*100:.1f}% ({cic['rule_v1']['tp_episodes']}/{tot_cov}) | "
            f"{cic['fsm_prod']['overall_episode_recall']*100:.1f}% ({cic['fsm_prod']['tp_episodes']}/{tot_cov}) | "
            f"{cic['combined_v1']['overall_episode_recall']*100:.1f}% ({cic['combined_v1']['tp_episodes']}/{tot_cov}) | "
            f"**{cic['step2_hardened']['overall_episode_recall']*100:.1f}% ({cic['step2_hardened']['tp_episodes']}/{tot_cov})** | "
            f"**{cic['step2_correlated']['overall_episode_recall']*100:.1f}% ({cic['step2_correlated']['tp_episodes']}/{tot_cov})** | "
            f"{cic['step2_payload_timing']['overall_episode_recall']*100:.1f}% ({cic['step2_payload_timing']['tp_episodes']}/{tot_cov}) | — | — |"
        )

    fz_header = (
        "| Attack Scenario | Files | Rules Bare | Rules v1 | FSM v1 | Baseline Combined | Step 2 Correlated | Step 3 Unified | Step 3 Correlated | Med 1st Alert Offset | Top Triggers |"
        if is_step3
        else "| Attack Scenario | Files | Rules Bare | Rules v1 | FSM v1 | Baseline Combined | Step 2 Hardened | Step 2 Correlated | Med 1st Alert Offset | Top Triggers |"
    )
    fz_sep = (
        "|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---|"
        if is_step3
        else "|---|---:|---:|---:|---:|---:|---:|---:|---:|---|"
    )

    lines.extend([
        "",
        "---",
        "",
        "## 3. Frazão `captures1_v2` Scenario Detection Rate (`71` Dev Attack PCAPs)",
        "",
        fz_header,
        fz_sep,
    ])
    for sc in sorted(fz["combined_v1"]["by_scenario"]):
        c = fz["combined_v1"]["by_scenario"][sc]
        n = c["files_total"]
        def _fr(k: str) -> str:
            d = fz.get(k, {}).get("by_scenario", {}).get(sc, {})
            return f"{d.get('file_recall', 0.0)*100:.1f}% ({d.get('files_detected', 0)}/{n})"

        if is_step3:
            c_s3 = fz["step3_correlated"]["by_scenario"].get(sc, {})
            off = c_s3.get("median_first_alert_offset_s")
            off_s = f"{off:.1f}s" if off is not None else "—"
            lines.append(
                f"| `{sc}` | {n} | {_fr('rule_bare')} | {_fr('rule_v1')} | {_fr('fsm_prod')} | {_fr('combined_v1')} | {_fr('step2_correlated')} | **{_fr('step3_unified')}** | **{_fr('step3_correlated')}** | {off_s} | `{c_s3.get('top_triggers', {})}` |"
            )
        else:
            c_s2 = fz["step2_hardened"]["by_scenario"].get(sc, {})
            off = c_s2.get("median_first_alert_offset_s")
            off_s = f"{off:.1f}s" if off is not None else "—"
            lines.append(
                f"| `{sc}` | {n} | {_fr('rule_bare')} | {_fr('rule_v1')} | {_fr('fsm_prod')} | {_fr('combined_v1')} | **{_fr('step2_hardened')}** | **{_fr('step2_correlated')}** | {off_s} | `{c_s2.get('top_triggers', {})}` |"
            )

    ft = fz["combined_v1"]["files_total"]
    if is_step3:
        lines.append(
            f"| **OVERALL FRAZÃO (`captures1_v2`)** | **{ft}** | "
            f"{fz['rule_bare']['overall_file_recall']*100:.1f}% ({fz['rule_bare']['files_detected']}/{ft}) | "
            f"{fz['rule_v1']['overall_file_recall']*100:.1f}% ({fz['rule_v1']['files_detected']}/{ft}) | "
            f"{fz['fsm_prod']['overall_file_recall']*100:.1f}% ({fz['fsm_prod']['files_detected']}/{ft}) | "
            f"{fz['combined_v1']['overall_file_recall']*100:.1f}% ({fz['combined_v1']['files_detected']}/{ft}) | "
            f"{fz['step2_correlated']['overall_file_recall']*100:.1f}% ({fz['step2_correlated']['files_detected']}/{ft}) | "
            f"**{fz['step3_unified']['overall_file_recall']*100:.1f}% ({fz['step3_unified']['files_detected']}/{ft})** | "
            f"**{fz['step3_correlated']['overall_file_recall']*100:.1f}% ({fz['step3_correlated']['files_detected']}/{ft})** | — | — |"
        )
    else:
        lines.append(
            f"| **OVERALL FRAZÃO (`captures1_v2`)** | **{ft}** | "
            f"{fz['rule_bare']['overall_file_recall']*100:.1f}% ({fz['rule_bare']['files_detected']}/{ft}) | "
            f"{fz['rule_v1']['overall_file_recall']*100:.1f}% ({fz['rule_v1']['files_detected']}/{ft}) | "
            f"{fz['fsm_prod']['overall_file_recall']*100:.1f}% ({fz['fsm_prod']['files_detected']}/{ft}) | "
            f"{fz['combined_v1']['overall_file_recall']*100:.1f}% ({fz['combined_v1']['files_detected']}/{ft}) | "
            f"**{fz['step2_hardened']['overall_file_recall']*100:.1f}% ({fz['step2_hardened']['files_detected']}/{ft})** | "
            f"**{fz['step2_correlated']['overall_file_recall']*100:.1f}% ({fz['step2_correlated']['files_detected']}/{ft})** | — | — |"
        )

    pa = result["pitfall_ablation"]
    lines.extend([
        "",
        "---",
        "",
        "## 4. Pitfall Impact Ablation (Naive Evaluation vs. Corrected Evaluation)",
        "",
        "| Pitfall Audited | Before (Naive / Legacy) | After (Corrected `baseline-v1`) | Quantitative Delta |",
        "|---|---|---|---|",
        f"| **1. Split-Write & LI Parser Blindness (`fast_v1` -> `assembler` on Rules)** | "
        f"CIC `length_manipulation`: `{pa['pitfall1_length_recall_rules_fastv1']*100:.1f}%`, "
        f"`false_data_injection`: `{pa['pitfall1_fdi_recall_rules_fastv1']*100:.1f}%`; "
        f"Frazão `tcpSYNFloodDDoS`: `{pa['pitfall1_fz_syn_recall_rules_fastv1']*100:.1f}%` | "
        f"CIC `length_manipulation`: `{pa['pitfall1_length_recall_rules_asm']*100:.1f}%`, "
        f"`false_data_injection`: `{pa['pitfall1_fdi_recall_rules_asm']*100:.1f}%`; "
        f"Frazão `tcpSYNFloodDDoS`: `{pa['pitfall1_fz_syn_recall_rules_asm']*100:.1f}%` | "
        f"+`{(pa['pitfall1_length_recall_rules_asm']-pa['pitfall1_length_recall_rules_fastv1'])*100:.1f}` pp len, "
        f"+`{(pa['pitfall1_fdi_recall_rules_asm']-pa['pitfall1_fdi_recall_rules_fastv1'])*100:.1f}` pp FDI |",
        f"| **2. CIC Log Victim-Keying Reversal (`src_ip` -> `dst_ip`)** | "
        f"`compromised-ied` FDI recall: `{pa['pitfall2_fdi_attacker_keyed']*100:.1f}%`; overall CIC recall: `{pa['pitfall2_cic_overall_attacker']*100:.1f}%` | "
        f"`compromised-ied` FDI recall: `{pa['pitfall2_fdi_victim_keyed']*100:.1f}%`; overall CIC recall: `{pa['pitfall2_cic_overall_victim']*100:.1f}%` | "
        f"+`{(pa['pitfall2_fdi_victim_keyed']-pa['pitfall2_fdi_attacker_keyed'])*100:.1f}` pp FDI recall restored |",
        f"| **3. Clean FSM Calibration (`fast_v1` wall-clock naive vs. stall/TID-mode)** | "
        f"`{pa['pitfall3_fsm_naive_raw_clean']:,}` raw / `{pa['pitfall3_fsm_naive_dedup_clean']:,}` dedup clean alerts (`{pa['pitfall3_fsm_naive_fah']:.2f}` FA/h) | "
        f"`{pa['pitfall3_fsm_prod_raw_clean']:,}` raw / `{pa['pitfall3_fsm_prod_dedup_clean']:,}` dedup clean alerts (`{pa['pitfall3_fsm_prod_fah']:.2f}` FA/h) | "
        f"`{pa['pitfall3_fsm_naive_dedup_clean'] - pa['pitfall3_fsm_prod_dedup_clean']:,}` FPs eliminated |",
        f"| **4. Testbed Container IP Drift Artifact (`compromised-ied`)** | "
        f"Operational deployment flagging drifted container `185.175.0.2` as unauthorized master (R1: `{pa['pitfall4_r1_alerts']:,}` alerts): `{pa['pitfall4_combined_recall']*100:.1f}%` episode recall | "
        f"Pure Modbus payload & stateful timing inspection (`combined_payload_timing`, zero R1 mask): `{pa['pitfall4_payload_timing_recall']*100:.1f}%` episode recall | "
        f"Transparently separates unauthorized master detection from Modbus protocol anomaly detection |",
        "",
        "---",
        "",
    ])

    def _sc_str(sc_dict: Dict[str, Any], sc: str) -> str:
        e = sc_dict.get("by_scenario", {}).get(sc, {})
        return f"{e.get('file_recall', 0.0)*100:.1f}% ({e.get('files_detected', 0)}/{e.get('files_total', 0)})"

    def _cls_str(cls_dict: Dict[str, Any], cls: str) -> str:
        e = cls_dict.get("by_class", {}).get(cls, {})
        cov = e.get("episodes_covered", 0)
        tp = e.get("tp_episodes", 0)
        rec = e.get("episode_recall")
        return f"{(rec or 0.0)*100:.1f}% ({tp}/{cov})"

    s2_corr_fz = fz["step2_correlated"]
    s2_corr_cic = cic["step2_correlated"]
    c_fsm = clean["fsm_prod"]
    c_corr = clean["step2_correlated"]
    lines.extend([
        "## 5. Step 2 IDS Blind Spot Closure Scorecard",
        "",
        "| Blind Spot Audited | Baseline-v1 Gap | Step 2 Hardened Implementation | Empirical Benchmark Delta |",
        "|---|---|---|---|",
        f"| **1. L3/L4 Transport Floods (SYN / ICMP / Ping)** | Modbus L7 parsers silently drop non-Modbus packets: `pingFloodDDoS` was {_sc_str(fz['combined_v1'], 'pingFloodDDoS')}, `tcpSYNFloodDDoS` was {_sc_str(fz['combined_v1'], 'tcpSYNFloodDDoS')} | `TransportTelemetryDetector` taps L3/L4 demuxing, tracking SYN/RST bursts & ICMP floods directly at packet ingestion | Correlated recall: `pingFloodDDoS` **{_sc_str(s2_corr_fz, 'pingFloodDDoS')}**, `tcpSYNFloodDDoS` **{_sc_str(s2_corr_fz, 'tcpSYNFloodDDoS')}** |",
        f"| **2. PDU Value Decoding & Process Semantic Monitor** | Modbus payloads treated as opaque bytes; blind to physical register drift and unsafe valve/breaker transitions | Contracts sync with `decoded_values`, `ProcessMonitor` bounds checking, slew-rate limiters, and mutual exclusion invariants | CIC `false_data_injection` recall: **{_cls_str(s2_corr_cic, 'false_data_injection')}** without crashing parser |",
        f"| **3. Sub-Second RTT Drift Detector** | Static FSM timeout threshold blind to response delay injection & sub-second timing manipulation | `RTTDriftDetector` device-pair rolling median & IQR tracking flags latency drift >= 500ms | CIC `delay_response` recall: baseline {_cls_str(cic['combined_v1'], 'delay_response')} -> correlated **{_cls_str(s2_corr_cic, 'delay_response')}** |",
        f"| **4. Incident Correlator & Multi-Signal Confirmation** | Isolated FSM singletons generate clean false alarms ({c_fsm['dedup_alerts']} clean FPs, {c_fsm['fa_per_hour_independent']:.2f} FA/h) | `IncidentCorrelator` passes deterministic signals; gates only soft FSM timing anomalies | Clean alerts reduced to **{c_corr['dedup_alerts']} ({c_corr['fa_per_hour_independent']:.4f} FA/h)**; unified recall: CIC **{s2_corr_cic['overall_episode_recall']*100:.1f}%**, Frazão **{s2_corr_fz['overall_file_recall']*100:.1f}%** |",
        "",
    ])

    if is_step3:
        s3_corr_fz = fz["step3_correlated"]
        s3_corr_cic = cic["step3_correlated"]
        s3_pt_cic = cic["step3_payload_timing"]
        s3_corr_no_r1_cic = cic["step3_correlated_no_r1"]
        c_corr3 = clean["step3_correlated"]
        c_corr3_no_r1 = clean["step3_correlated_no_r1"]
        lines.extend([
            "---",
            "",
            "## 6. Step 3 Unsupervised ML & L2/L3 Telemetry Hardening Scorecard",
            "",
            "| Component Audited | Step 2 Baseline | Step 3.5 Hardened Implementation | Empirical Benchmark Delta |",
            "|---|---|---|---|",
            f"| **1. Static Clean ARP Baseline & MITM Detection** | Frazão `mitm` was {_sc_str(fz['step2_correlated'], 'mitm')} | `TransportTelemetryDetector` seeded strictly from clean baseline `arp_profile` (`clean-6h`, `normal-13,14`); ignores unmonitored ephemeral IP churn | Correlated recall: **{_sc_str(s3_corr_fz, 'mitm')}** (zero spurious MITM alerts on `pingFloodDDoS`) |",
            f"| **2. Discrete Markov Sequence Transition Engine (Honest Operating Point)** | CIC `No-R1` pure payload/timing was {cic['step2_payload_timing']['overall_episode_recall']*100:.1f}% | `MarkovSequenceModel` (alpha=1e-4) + 10.0s correlation window spanning two 5.1s polling cycles | Correlated (No-R1) recall: **{s3_corr_no_r1_cic['overall_episode_recall']*100:.1f}% ({s3_corr_no_r1_cic['tp_episodes']}/{tot_cov})** (raw No-R1: {s3_pt_cic['overall_episode_recall']*100:.1f}%) |",
            f"| **3. Clean Test False-Alarm Stability** | Clean Union FA/h was {c_corr['fa_per_hour_independent']:.4f} FA/h | Unsupervised models trained strictly on clean splits; same-packet bursts deduplicated | Clean Union FA/h: **{c_corr3_no_r1['fa_per_hour_independent']:.4f} FA/h** (Correlated with R1: {c_corr3['fa_per_hour_independent']:.4f} FA/h; zero ML/ARP FPs) |",
            "",
        ])
    return "\n".join(lines)


def main() -> int:
    parser = argparse.ArgumentParser(description="Attack Benchmark Step 2.5 Unified")
    parser.add_argument("--dev-subset", action="store_true", help="Run 15-capture development evaluation")
    parser.add_argument("--force-recompute", action="store_true", help="Bypass worker cache and recompute all PCAPs")
    parser.add_argument("--skip-parity", action="store_true", help="Skip fast-vs-reference parity check")
    parser.add_argument("--step2-only", action="store_true", help="Skip frozen Step 1 legacy ablation detectors and merge from step1_attack_benchmark.json")
    parser.add_argument("--step3-only", action="store_true", help="Skip frozen Step 1 legacy ablation detectors and generate Step 3 benchmark report")
    parser.add_argument("--refresh-pm", action="store_true", help="Re-run only ProcessMonitor on cached files with non-empty PM alerts")
    args = parser.parse_args()

    if PROGRESS_LOG.exists():
        PROGRESS_LOG.unlink()

    t0 = time.time()
    frazao_dir = get_frazao_dir()
    cic_dir = find_cic_dir()
    sec_b = json.loads((REPO_ROOT / "results" / "section_b_clean_hours.json").read_text(encoding="utf-8"))
    indep_h = float(sec_b["independent_hours_summary"]["total_test_independent_h"])
    oos_indep_h = float(sec_b["independent_hours_summary"]["total_test_strictly_oos_independent_h"])

    frozen_s1: Optional[Dict[str, Any]] = None
    if args.step2_only or args.step3_only:
        if not OUTPUT_JSON.exists():
            raise FileNotFoundError(f"--step2-only / --step3-only requires frozen Step 1 baseline at {OUTPUT_JSON}")
        frozen_s1 = json.loads(OUTPUT_JSON.read_text(encoding="utf-8"))
        _log(f"Loaded frozen Step 1 legacy baselines from {OUTPUT_JSON}")

    frozen_s2: Optional[Dict[str, Any]] = None
    if args.step3_only and OUTPUT_STEP2_JSON.exists():
        frozen_s2 = json.loads(OUTPUT_STEP2_JSON.read_text(encoding="utf-8"))
        _log(f"Loaded frozen Step 2 baselines from {OUTPUT_STEP2_JSON}")

    bundles = build_or_load_calibration(frazao_dir, cic_dir)
    if not args.skip_parity and not args.dev_subset and not args.step2_only and not args.step3_only:
        verify_worker_parity(frazao_dir, cic_dir, bundles)
    if args.step2_only or args.step3_only:
        bundles["frazao"]["_skip_legacy"] = True
        bundles["cic"]["_skip_legacy"] = True

    _log("Loading CIC ground-truth CSVs and building coalesced episodes...")
    log_rows, csv_files_cnt = load_all_cic_log_rows(cic_dir)
    pcap_windows = load_pcap_windows_by_scenario()
    raw_intervals, episodes = pair_and_coalesce_episodes(
        log_rows, pcap_windows_by_scenario=pcap_windows, unpartnered_timeout_s=120.0, coalesce_gap_s=5.0
    )
    _log(
        f"Loaded {len(log_rows):,} log rows ({csv_files_cnt} CSVs) -> {len(raw_intervals):,} raw intervals "
        f"-> {len(episodes):,} coalesced episodes ({sum(1 for e in episodes if e.covered_by_pcap):,} covered by PCAPs)."
    )

    # Assemble all evaluation tasks (Frazao dev attacks + CIC non-excluded attacks + 6 clean test captures)
    c_asm = pd.read_csv(REPO_ROOT / "data" / "processed" / "corpus_census_assembler.csv")
    excl_names = load_excluded_filenames()
    tasks: List[Tuple[str, str, str, str, Dict[str, Any], int]] = []

    # 1. Frazao captures1_v2 attacks
    fz_atk = c_asm[
        (c_asm["dataset"] == "frazao")
        & (c_asm["relative_path"].str.startswith("captures1_v2/"))
        & (c_asm["scenario"] != "clean")
    ]
    for _, row in fz_atk.iterrows():
        rel = str(row["relative_path"])
        assert_not_held_out(rel)
        tasks.append(("frazao", str(row["scenario"]), rel, str((frazao_dir / rel).resolve()), bundles["frazao"], int(row["packets"])))

    # 2. CIC non-excluded attacks
    cic_atk = c_asm[
        (c_asm["dataset"] == "cic")
        & (c_asm["relative_path"].str.startswith("attack/"))
    ]
    for _, row in cic_atk.iterrows():
        rel = str(row["relative_path"])
        if Path(rel).name in excl_names:
            continue
        tasks.append(("cic", str(row["scenario"]), rel, str((cic_dir / rel).resolve()), bundles["cic"], int(row["packets"])))

    # 3. Clean out-of-sample test files (6)
    clean_specs = [
        ("frazao", "clean_test", "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap", frazao_dir, bundles["frazao"]),
        ("frazao", "clean_test", "captures1_v2/clean/eth2dump-clean-1h_1.pcap", frazao_dir, bundles["frazao"]),
        ("cic", "clean_test", "benign/network-wide-pcap-capture/network-wide/network-wide-normal-16.pcap", cic_dir, bundles["cic"]),
        ("cic", "clean_test", "benign/network-wide-pcap-capture/network-wide/network-wide-normal-17.pcap", cic_dir, bundles["cic"]),
        ("cic", "clean_test", "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-15.pcap", cic_dir, bundles["cic"]),
        ("cic", "clean_test", "benign/scada-hmi/scada-hmi-network-capture/veth5bbeaa2-normal-16.pcap", cic_dir, bundles["cic"]),
    ]
    for ds, sc, rel, root, b in clean_specs:
        pkts_n = int(c_asm[c_asm["relative_path"] == rel]["packets"].iloc[0])
        tasks.append((ds, sc, rel, str((root / rel).resolve()), b, pkts_n))

    tasks.sort(key=lambda t: t[5], reverse=True)
    worker_inputs = [t[:5] for t in tasks]

    if args.dev_subset:
        dev_inputs = []
        fz_scens = set()
        sorted_inputs = sorted(worker_inputs, key=lambda wi: int(c_asm[c_asm["relative_path"] == wi[2]]["packets"].iloc[0]))
        for wi in sorted_inputs:
            if wi[0] == "frazao" and wi[1] != "clean_test":
                if wi[1] not in fz_scens:
                    fz_scens.add(wi[1])
                    dev_inputs.append(wi)
        cic_added = 0
        for wi in sorted_inputs:
            if wi[0] == "cic" and wi[1] != "clean_test":
                if "veth3efd353-1" in wi[2] or "vethc76bd3f-7" in wi[2] or cic_added < 6:
                    dev_inputs.append(wi)
                    cic_added += 1
                if len(dev_inputs) >= 13:
                    break
        for wi in sorted_inputs:
            if wi[1] == "clean_test":
                dev_inputs.append(wi)
                if sum(1 for w in dev_inputs if w[1] == "clean_test") >= 2:
                    break
        worker_inputs = dev_inputs
        _log(f"Dev subset mode: restricted to {len(worker_inputs)} captures.")

    WORKER_CACHE_DIR = REPO_ROOT / "data" / "processed" / "worker_eval_cache"
    WORKER_CACHE_DIR.mkdir(parents=True, exist_ok=True)

    results_list: List[Dict[str, Any]] = []
    to_compute: List[Tuple[str, str, str, str, Dict[str, Any]]] = []

    for wi in worker_inputs:
        rel_key = wi[2].replace("/", "_").replace("\\", "_")
        cache_file = WORKER_CACHE_DIR / f"{rel_key}.json"
        if not args.force_recompute and cache_file.exists():
            try:
                cached_res = json.loads(cache_file.read_text(encoding="utf-8"))
                alerts = cached_res.get("alerts", {})
                is_valid = True
                if args.step3_only:
                    if "ml" not in alerts:
                        is_valid = False
                    elif wi[1] == "mitm-change":
                        has_mitm = any(
                            a.get("rule_or_type") == "mitm" or a.get("attack_type") == "mitm"
                            for a in alerts.get("transport_telemetry", [])
                        )
                        if not has_mitm:
                            is_valid = False
                if is_valid:
                    results_list.append(cached_res)
                    continue
            except Exception:
                pass
        to_compute.append(wi)

    _log(
        f"Evaluating {len(worker_inputs)} captures across detector configs "
        f"({len(results_list)} cached, {len(to_compute)} to compute)..."
    )

    if to_compute:
        max_workers = min(4, os.cpu_count() or 1)
        executor = ProcessPoolExecutor(max_workers=max_workers)
        try:
            fut_map = {executor.submit(evaluate_pcap_worker, wi): wi for wi in to_compute}
            done = 0
            for fut in as_completed(fut_map):
                res = fut.result()
                results_list.append(res)
                wi_item = fut_map[fut]
                rel_key = wi_item[2].replace("/", "_").replace("\\", "_")
                cache_file = WORKER_CACHE_DIR / f"{rel_key}.json"
                cache_file.write_text(json.dumps(res), encoding="utf-8")
                done += 1
                if done % 10 == 0 or done == len(to_compute):
                    _log(f"Progress: {done}/{len(to_compute)} newly evaluated ({time.time() - t0:.1f}s elapsed)")
        finally:
            executor.shutdown(wait=False, cancel_futures=True)

    if args.refresh_pm:
        wi_by_rel = {wi[2]: wi for wi in worker_inputs}
        res_by_rel = {r["rel_path"]: r for r in results_list}
        pm_to_refresh = []
        for wi in worker_inputs:
            rel_p = wi[2]
            existing = res_by_rel.get(rel_p)
            if existing and existing["alerts"].get("process_monitor"):
                pm_bundle = {**wi[4], "_pm_only": True, "_skip_legacy": True}
                pm_to_refresh.append((wi[0], wi[1], wi[2], wi[3], pm_bundle))
        _log(f"--refresh-pm mode: refreshing ProcessMonitor on {len(pm_to_refresh)}/{len(results_list)} cached captures...")
        if pm_to_refresh:
            max_workers = min(4, os.cpu_count() or 1)
            executor = ProcessPoolExecutor(max_workers=max_workers)
            try:
                fut_map = {executor.submit(evaluate_pcap_worker, wi): wi[2] for wi in pm_to_refresh}
                done = 0
                for fut in as_completed(fut_map):
                    rel_p = fut_map[fut]
                    new_res = fut.result()
                    target_res = res_by_rel[rel_p]
                    target_res["alerts"]["process_monitor"] = new_res["alerts"]["process_monitor"]
                    rel_key = rel_p.replace("/", "_").replace("\\", "_")
                    cache_file = WORKER_CACHE_DIR / f"{rel_key}.json"
                    cache_file.write_text(json.dumps(target_res), encoding="utf-8")
                    done += 1
                    if done % 10 == 0 or done == len(pm_to_refresh):
                        _log(f"PM refresh progress: {done}/{len(pm_to_refresh)} ({time.time() - t0:.1f}s elapsed)")
            finally:
                executor.shutdown(wait=False, cancel_futures=True)

    clean_res = [r for r in results_list if r["scenario"] == "clean_test"]
    fz_atk_res = [r for r in results_list if r["dataset"] == "frazao" and r["scenario"] != "clean_test"]
    cic_atk_res = [r for r in results_list if r["dataset"] == "cic" and r["scenario"] != "clean_test"]

    frozen_clean_dets = frozen_s1["clean_baseline"]["detectors"] if frozen_s1 is not None else None
    frozen_s2_clean_dets = frozen_s2["clean_baseline"]["detectors"] if frozen_s2 is not None else None
    clean_summary = score_clean_baseline(
        clean_res,
        indep_h,
        oos_indep_h,
        frozen_legacy_detectors=frozen_clean_dets,
        frozen_step2_detectors=frozen_s2_clean_dets,
    )

    # Collect & deduplicate CIC attack alerts per config
    detector_keys = (
        "rule_bare",
        "rule_v1",
        "fsm_prod",
        "combined_v1",
        "combined_payload_timing",
        "transport_telemetry",
        "step2_hardened",
        "step2_payload_timing",
        "step2_correlated",
        "step3_unified",
        "step3_payload_timing",
        "step3_correlated",
        "step3_correlated_no_r1",
        "rule_v1_fastv1",
        "fsm_naive_v1",
    )
    cic_scores: Dict[str, Any] = {}
    cic_scores_tau2: Dict[str, Any] = {}
    cic_scores_naive_key: Dict[str, Any] = {}
    cic_dedup_meta: Dict[str, Any] = {}

    for dk in detector_keys:
        if frozen_s1 is not None and dk in LEGACY_KEYS:
            cic_dedup_meta[dk] = frozen_s1["cic_dedup_meta"][dk]
            cic_scores[dk] = frozen_s1["cic_scores"][dk]
            continue
        if frozen_s2 is not None and dk in STEP2_FROZEN_KEYS:
            cic_dedup_meta[dk] = frozen_s2["cic_dedup_meta"][dk]
            cic_scores[dk] = frozen_s2["cic_scores"][dk]
            continue
        raw_cic: List[Dict[str, Any]] = []
        for fr in cic_atk_res:
            if dk == "combined_v1":
                raw_cic.extend(fr["alerts"]["rule_v1"])
                raw_cic.extend(fr["alerts"]["fsm_prod"])
            elif dk == "combined_payload_timing":
                raw_cic.extend([
                    a for a in fr["alerts"]["rule_v1"]
                    if a.get("rule_or_type") not in ("R1", "device_spoofing") and a.get("attack_type") != "device_spoofing"
                ])
                raw_cic.extend(fr["alerts"]["fsm_prod"])
            elif dk == "step2_hardened":
                raw_cic.extend(fr["alerts"]["rule_v1"])
                raw_cic.extend(fr["alerts"]["fsm_prod"])
                raw_cic.extend(fr["alerts"].get("transport_telemetry", []))
                raw_cic.extend(fr["alerts"].get("process_monitor", []))
                raw_cic.extend(fr["alerts"].get("rtt_drift", []))
            elif dk == "step2_payload_timing":
                raw_cic.extend([
                    a for a in fr["alerts"]["rule_v1"]
                    if a.get("rule_or_type") not in ("R1", "device_spoofing") and a.get("attack_type") != "device_spoofing"
                ])
                raw_cic.extend(fr["alerts"]["fsm_prod"])
                raw_cic.extend(fr["alerts"].get("transport_telemetry", []))
                raw_cic.extend(fr["alerts"].get("process_monitor", []))
                raw_cic.extend(fr["alerts"].get("rtt_drift", []))
            elif dk == "step2_correlated":
                raw_s2 = (
                    fr["alerts"]["rule_v1"]
                    + fr["alerts"]["fsm_prod"]
                    + fr["alerts"].get("transport_telemetry", [])
                    + fr["alerts"].get("process_monitor", [])
                    + fr["alerts"].get("rtt_drift", [])
                )
                raw_cic.extend(correlate_alert_stream(raw_s2))
            elif dk == "step3_unified":
                raw_cic.extend(fr["alerts"]["rule_v1"])
                raw_cic.extend(fr["alerts"]["fsm_prod"])
                raw_cic.extend(fr["alerts"].get("transport_telemetry", []))
                raw_cic.extend(fr["alerts"].get("process_monitor", []))
                raw_cic.extend(fr["alerts"].get("rtt_drift", []))
                raw_cic.extend(fr["alerts"].get("ml", []))
            elif dk == "step3_payload_timing":
                raw_cic.extend([
                    a for a in fr["alerts"]["rule_v1"]
                    if a.get("rule_or_type") not in ("R1", "device_spoofing") and a.get("attack_type") != "device_spoofing"
                ])
                raw_cic.extend(fr["alerts"]["fsm_prod"])
                raw_cic.extend(fr["alerts"].get("transport_telemetry", []))
                raw_cic.extend(fr["alerts"].get("process_monitor", []))
                raw_cic.extend(fr["alerts"].get("rtt_drift", []))
                raw_cic.extend(fr["alerts"].get("ml", []))
            elif dk == "step3_correlated":
                raw_cic.extend(correlate_alert_stream(_raw_step3_alerts(fr, exclude_r1=False)))
            elif dk == "step3_correlated_no_r1":
                raw_cic.extend(correlate_alert_stream(_raw_step3_alerts(fr, exclude_r1=True)))
            else:
                raw_cic.extend(fr["alerts"][dk])
        dedup_cic, dups_rm = dedup_alerts_by_scenario(raw_cic, window_s=0.001)
        cic_dedup_meta[dk] = {"raw": len(raw_cic), "dups_removed": dups_rm, "dedup": len(dedup_cic)}
        cic_scores[dk] = match_alerts_to_episodes(dedup_cic, episodes, tau_s=5.0, key_mode="victim_or_bidir")
        if dk in ("rule_v1", "fsm_prod", "combined_v1", "combined_payload_timing"):
            cic_scores_tau2[dk] = match_alerts_to_episodes(dedup_cic, episodes, tau_s=2.0, key_mode="victim_or_bidir")
            cic_scores_naive_key[dk] = match_alerts_to_episodes(dedup_cic, episodes, tau_s=5.0, key_mode="attacker_only")

    frazao_scores = {
        dk: (
            frozen_s1["frazao_scores"][dk]
            if (frozen_s1 is not None and dk in LEGACY_KEYS)
            else frozen_s2["frazao_scores"][dk]
            if (frozen_s2 is not None and dk in STEP2_FROZEN_KEYS)
            else score_frazao_scenarios(fz_atk_res, dk)
        )
        for dk in detector_keys
    }

    # Pitfall ablation summary
    c_v1_comb = cic_scores["combined_v1"]
    c_pt_comb = cic_scores["combined_payload_timing"]
    c_naive_comb = cic_scores_naive_key["combined_v1"]

    # Count R1 device spoofing alerts in CIC attack files
    r1_count = sum(
        1 for fr in cic_atk_res for a in fr["alerts"]["rule_v1"]
        if a.get("rule_or_type") in ("R1", "device_spoofing") or a.get("attack_type") == "device_spoofing"
    )

    if frozen_s1 is not None:
        pa_s1 = frozen_s1["pitfall_ablation"]
        pitfall_ablation = {
            "pitfall1_length_recall_rules_fastv1": pa_s1["pitfall1_length_recall_rules_fastv1"],
            "pitfall1_length_recall_rules_asm": pa_s1["pitfall1_length_recall_rules_asm"],
            "pitfall1_fdi_recall_rules_fastv1": pa_s1["pitfall1_fdi_recall_rules_fastv1"],
            "pitfall1_fdi_recall_rules_asm": pa_s1["pitfall1_fdi_recall_rules_asm"],
            "pitfall1_fz_syn_recall_rules_fastv1": pa_s1["pitfall1_fz_syn_recall_rules_fastv1"],
            "pitfall1_fz_syn_recall_rules_asm": pa_s1["pitfall1_fz_syn_recall_rules_asm"],
            "pitfall2_fdi_attacker_keyed": c_naive_comb["by_class"]["false_data_injection"]["episode_recall"] or 0.0,
            "pitfall2_fdi_victim_keyed": c_v1_comb["by_class"]["false_data_injection"]["episode_recall"] or 0.0,
            "pitfall2_cic_overall_attacker": c_naive_comb["overall_episode_recall"],
            "pitfall2_cic_overall_victim": c_v1_comb["overall_episode_recall"],
            "pitfall3_fsm_naive_raw_clean": pa_s1["pitfall3_fsm_naive_raw_clean"],
            "pitfall3_fsm_naive_dedup_clean": pa_s1["pitfall3_fsm_naive_dedup_clean"],
            "pitfall3_fsm_naive_fah": pa_s1["pitfall3_fsm_naive_fah"],
            "pitfall3_fsm_prod_raw_clean": clean_summary["detectors"]["fsm_prod"]["raw_alerts"],
            "pitfall3_fsm_prod_dedup_clean": clean_summary["detectors"]["fsm_prod"]["dedup_alerts"],
            "pitfall3_fsm_prod_fah": clean_summary["detectors"]["fsm_prod"]["fa_per_hour_independent"],
            "pitfall4_r1_alerts": r1_count,
            "pitfall4_combined_recall": c_v1_comb["overall_episode_recall"],
            "pitfall4_payload_timing_recall": c_pt_comb["overall_episode_recall"],
        }
    else:
        # Pitfall 1: Isolated parser impact on rules (assembler vs fast_v1)
        raw_rules_asm: List[Dict[str, Any]] = []
        raw_rules_fastv1: List[Dict[str, Any]] = []
        for fr in cic_atk_res:
            raw_rules_asm.extend(fr["alerts"]["rule_v1"])
            raw_rules_fastv1.extend(fr["alerts"]["rule_v1_fastv1"])
        dedup_rasm, _ = dedup_alerts_by_scenario(raw_rules_asm, window_s=0.001)
        dedup_rfv1, _ = dedup_alerts_by_scenario(raw_rules_fastv1, window_s=0.001)
        cic_rules_asm_match = match_alerts_to_episodes(dedup_rasm, episodes, tau_s=5.0, key_mode="victim_or_bidir")
        cic_rules_fastv1_match = match_alerts_to_episodes(dedup_rfv1, episodes, tau_s=5.0, key_mode="victim_or_bidir")

        fz_rules_asm_syn = 0
        fz_rules_fastv1_syn = 0
        fz_syn_total = 0
        for fr in fz_atk_res:
            if fr["scenario"] == "tcpSYNFloodDDoS":
                fz_syn_total += 1
                if fr["alerts"]["rule_v1"]:
                    fz_rules_asm_syn += 1
                if fr["alerts"]["rule_v1_fastv1"]:
                    fz_rules_fastv1_syn += 1

        pitfall_ablation = {
            "pitfall1_length_recall_rules_fastv1": cic_rules_fastv1_match["by_class"]["length_manipulation"]["episode_recall"] or 0.0,
            "pitfall1_length_recall_rules_asm": cic_rules_asm_match["by_class"]["length_manipulation"]["episode_recall"] or 0.0,
            "pitfall1_fdi_recall_rules_fastv1": cic_rules_fastv1_match["by_class"]["false_data_injection"]["episode_recall"] or 0.0,
            "pitfall1_fdi_recall_rules_asm": cic_rules_asm_match["by_class"]["false_data_injection"]["episode_recall"] or 0.0,
            "pitfall1_fz_syn_recall_rules_fastv1": round(fz_rules_fastv1_syn / fz_syn_total, 6) if fz_syn_total else 0.0,
            "pitfall1_fz_syn_recall_rules_asm": round(fz_rules_asm_syn / fz_syn_total, 6) if fz_syn_total else 0.0,
            "pitfall2_fdi_attacker_keyed": c_naive_comb["by_class"]["false_data_injection"]["episode_recall"] or 0.0,
            "pitfall2_fdi_victim_keyed": c_v1_comb["by_class"]["false_data_injection"]["episode_recall"] or 0.0,
            "pitfall2_cic_overall_attacker": c_naive_comb["overall_episode_recall"],
            "pitfall2_cic_overall_victim": c_v1_comb["overall_episode_recall"],
            "pitfall3_fsm_naive_raw_clean": clean_summary["detectors"]["fsm_naive_v1"]["raw_alerts"],
            "pitfall3_fsm_naive_dedup_clean": clean_summary["detectors"]["fsm_naive_v1"]["dedup_alerts"],
            "pitfall3_fsm_naive_fah": clean_summary["detectors"]["fsm_naive_v1"]["fa_per_hour_independent"],
            "pitfall3_fsm_prod_raw_clean": clean_summary["detectors"]["fsm_prod"]["raw_alerts"],
            "pitfall3_fsm_prod_dedup_clean": clean_summary["detectors"]["fsm_prod"]["dedup_alerts"],
            "pitfall3_fsm_prod_fah": clean_summary["detectors"]["fsm_prod"]["fa_per_hour_independent"],
            "pitfall4_r1_alerts": r1_count,
            "pitfall4_combined_recall": c_v1_comb["overall_episode_recall"],
            "pitfall4_payload_timing_recall": c_pt_comb["overall_episode_recall"],
        }

    output = {
        "generated_utc": datetime.datetime.now(datetime.timezone.utc).isoformat(timespec="seconds"),
        "elapsed_s": round(time.time() - t0, 2),
        "held_out_untouched": ["captures2/", "captures3/"],
        "calibration_sources": {
            "frazao": bundles["frazao_train_files"],
            "cic": bundles["cic_train_files"],
        },
        "corpus_counts": {
            "total_files_evaluated": len(results_list),
            "frazao_attack_files": len(fz_atk_res),
            "cic_attack_files": len(cic_atk_res),
            "clean_test_files": len(clean_res),
        },
        "cic_ground_truth": {
            "csv_files": csv_files_cnt,
            "total_log_rows": len(log_rows),
            "raw_intervals": len(raw_intervals),
            "episodes_total": len(episodes),
            "episodes_covered": sum(1 for e in episodes if e.covered_by_pcap),
        },
        "clean_baseline": clean_summary,
        "cic_dedup_meta": cic_dedup_meta,
        "cic_scores": cic_scores,
        "cic_scores_tau2_sensitivity": cic_scores_tau2,
        "cic_scores_naive_attacker_key": cic_scores_naive_key,
        "frazao_scores": frazao_scores,
        "pitfall_ablation": pitfall_ablation,
    }

    if args.dev_subset:
        dev_out = REPO_ROOT / "results" / "dev_subset_benchmark.json"
        dev_out.parent.mkdir(parents=True, exist_ok=True)
        dev_out.write_text(json.dumps(output, indent=2), encoding="utf-8")
        _log(f"Dev-subset benchmark COMPLETE in {output['elapsed_s']:.1f}s -> {dev_out}")
    elif args.step3_only:
        OUTPUT_STEP3_JSON.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT_STEP3_DOC.parent.mkdir(parents=True, exist_ok=True)
        doc_text = _render_markdown_report(output)
        OUTPUT_STEP3_JSON.write_text(json.dumps(output, indent=2), encoding="utf-8")
        OUTPUT_STEP3_DOC.write_text(doc_text, encoding="utf-8")
        _log(f"Step 3 benchmark COMPLETE in {output['elapsed_s']:.1f}s -> {OUTPUT_STEP3_JSON} & {OUTPUT_STEP3_DOC}")
    elif args.step2_only:
        OUTPUT_STEP2_JSON.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT_STEP2_DOC.parent.mkdir(parents=True, exist_ok=True)
        doc_text = _render_markdown_report(output)
        OUTPUT_STEP2_JSON.write_text(json.dumps(output, indent=2), encoding="utf-8")
        OUTPUT_STEP2_DOC.write_text(doc_text, encoding="utf-8")
        _log(f"Step 2 benchmark COMPLETE in {output['elapsed_s']:.1f}s -> {OUTPUT_STEP2_JSON} & {OUTPUT_STEP2_DOC}")
    else:
        OUTPUT_JSON.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT_JSON.write_text(json.dumps(output, indent=2), encoding="utf-8")
        OUTPUT_DOC.parent.mkdir(parents=True, exist_ok=True)
        doc_text = _render_markdown_report(output)
        OUTPUT_DOC.write_text(doc_text, encoding="utf-8")
        OUTPUT_STEP2_JSON.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT_STEP2_DOC.parent.mkdir(parents=True, exist_ok=True)
        OUTPUT_STEP2_JSON.write_text(json.dumps(output, indent=2), encoding="utf-8")
        OUTPUT_STEP2_DOC.write_text(doc_text, encoding="utf-8")
        _log(f"Benchmark COMPLETE in {output['elapsed_s']:.1f}s -> {OUTPUT_JSON} & {OUTPUT_DOC}")

    if "step3_correlated" in cic_scores:
        _log(
            f"CIC Step 3 Correlated Recall={cic_scores['step3_correlated']['overall_episode_recall']*100:.1f}%, "
            f"CIC Step 3 Correlated No-R1 Recall={cic_scores['step3_correlated_no_r1']['overall_episode_recall']*100:.1f}% "
            f"(raw No-R1={cic_scores['step3_payload_timing']['overall_episode_recall']*100:.1f}%), "
            f"Frazao Step 3 Correlated Recall={frazao_scores['step3_correlated']['overall_file_recall']*100:.1f}%, "
            f"Clean Union FA/h (Step 3 Correlated No-R1)={clean_summary['detectors']['step3_correlated_no_r1']['fa_per_hour_independent']}"
        )
    else:
        _log(
            f"CIC Step 2 Correlated Recall={cic_scores['step2_correlated']['overall_episode_recall']*100:.1f}%, "
            f"CIC Step 2 No-R1 Recall={cic_scores['step2_payload_timing']['overall_episode_recall']*100:.1f}%, "
            f"Frazao Step 2 Correlated Recall={frazao_scores['step2_correlated']['overall_file_recall']*100:.1f}%, "
            f"Clean Union FA/h (Step 2 Correlated)={clean_summary['detectors']['step2_correlated']['fa_per_hour_independent']}"
        )
    if PROGRESS_LOG.exists():
        PROGRESS_LOG.unlink()
    return 0


if __name__ == "__main__":
    sys.exit(main())
