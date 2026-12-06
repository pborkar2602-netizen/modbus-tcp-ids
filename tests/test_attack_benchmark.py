"""Unit and parity tests for Step 1 attack-detection benchmark harness (backend.eval)."""

from __future__ import annotations

from pathlib import Path
import json
import pytest

from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine
from backend.eval.cic_ground_truth import (
    CANONICAL_CIC_CLASSES,
    AttackEpisode,
    canonical_cic_class,
    match_alerts_to_episodes,
    pair_and_coalesce_episodes,
)
from backend.eval.fast_eval_worker import (
    assert_not_held_out,
    evaluate_pcap_worker,
    run_reference_single_file,
)
from backend.parser.assembler import stream_pcap
from backend.paths import get_frazao_dir
from backend.profiler.profiler import build_device_profiles


def test_canonical_cic_class_all_nine():
    samples = [
        ("Starting Length manipulation...", ("length_manipulation", "start")),
        ("Length manipulation - Complete", ("length_manipulation", "end")),
        ("Starting Frame Stacking...", ("frame_stacking", "start")),
        ("Stacked Modbus Frames - Complete", ("frame_stacking", "end")),
        ("Starting Payload Injection...", ("payload_injection", "start")),
        ("Payload injection - Complete", ("payload_injection", "end")),
        ("Starting Query flooding..", ("query_flooding", "start")),
        ("Query flooding. Complete", ("query_flooding", "end")),
        ("Delay Response Attack: Delaying response by 8267 milliseconds", ("delay_response", "start")),
        ("Delay response: Sending response to client", ("delay_response", "end")),
        ("False Data Injection Attack", ("false_data_injection", "point")),
        ("Baseline Replay: In position", ("baseline_replay", "point")),
        ("Replay - Complete", ("baseline_replay", "end")),
        ("Recon. Range: 125", ("reconnaissance", "start")),
        ("Recon. Complete", ("reconnaissance", "end")),
        ("Brute force or specific coil. Address: 13", ("brute_force_write", "start")),
        ("Brute force or specific - Complete", ("brute_force_write", "end")),
    ]
    seen = set()
    for raw, exp in samples:
        got = canonical_cic_class(raw)
        assert got == exp, f"{raw} -> {got} != {exp}"
        seen.add(got[0])
    assert seen == set(CANONICAL_CIC_CLASSES)
    assert canonical_cic_class("Something Unlisted")[0] == "unknown"


def test_pair_and_coalesce_episodes():
    rows = [
        # Two query flood bursts 2s apart -> coalesce into 1 episode (<= 5s gap)
        {"scenario": "compromised-scada", "target_ip": "185.175.0.5", "canonical_class": "query_flooding", "kind": "start", "ts": 100.0},
        {"scenario": "compromised-scada", "target_ip": "185.175.0.5", "canonical_class": "query_flooding", "kind": "end", "ts": 102.0},
        {"scenario": "compromised-scada", "target_ip": "185.175.0.5", "canonical_class": "query_flooding", "kind": "start", "ts": 105.0},
        {"scenario": "compromised-scada", "target_ip": "185.175.0.5", "canonical_class": "query_flooding", "kind": "end", "ts": 108.0},
        # Third burst 15s later -> separate episode
        {"scenario": "compromised-scada", "target_ip": "185.175.0.5", "canonical_class": "query_flooding", "kind": "start", "ts": 125.0},
        # Unpartnered start closed at min(t+120, next)
    ]
    raw_ivs, eps = pair_and_coalesce_episodes(
        rows,
        pcap_windows_by_scenario={"compromised-scada": [(90.0, 260.0)]},
        unpartnered_timeout_s=120.0,
        coalesce_gap_s=5.0,
    )
    assert len(raw_ivs) == 3
    assert len(eps) == 2
    assert eps[0].start_ts == 100.0 and eps[0].end_ts == 108.0 and eps[0].raw_interval_count == 2
    assert eps[1].start_ts == 125.0 and eps[1].end_ts == 245.0 and eps[1].partnered_all is False
    assert all(e.covered_by_pcap for e in eps)


def test_stale_start_expiration_prevents_multiday_collapse():
    """Unpartnered start older than unpartnered_timeout_s must expire rather than pairing with events days later."""
    rows = [
        # Start on Day 1 (t=100.0) with no partner
        {"scenario": "external", "target_ip": "185.175.0.2", "canonical_class": "brute_force_write", "kind": "start", "ts": 100.0},
        # Day 30 event (t=2,500,000.0): paired start and end
        {"scenario": "external", "target_ip": "185.175.0.2", "canonical_class": "brute_force_write", "kind": "start", "ts": 2500000.0},
        {"scenario": "external", "target_ip": "185.175.0.2", "canonical_class": "brute_force_write", "kind": "end", "ts": 2500010.0},
    ]
    raw_ivs, eps = pair_and_coalesce_episodes(
        rows,
        pcap_windows_by_scenario={"external": [(50.0, 3000000.0)]},
        unpartnered_timeout_s=120.0,
        coalesce_gap_s=5.0,
    )
    assert len(raw_ivs) == 2
    assert len(eps) == 2
    # Day 1 start capped at t + 120.0s (not merged with Day 30!)
    assert eps[0].start_ts == 100.0 and eps[0].end_ts == 220.0 and eps[0].partnered_all is False
    # Day 30 episode is cleanly separated
    assert eps[1].start_ts == 2500000.0 and eps[1].end_ts == 2500010.0 and eps[1].partnered_all is True



def test_held_out_guard_rejects_captures2_and_3():
    assert_not_held_out("captures1_v2/mitm/eth2dump-mitm-change-1m-0,5h_1.pcap")
    with pytest.raises(ValueError, match="Held-out"):
        assert_not_held_out("captures2/modbusQueryFlooding/eth2dump-foo.pcap")
    with pytest.raises(ValueError, match="Held-out"):
        assert_not_held_out("/captures3/tcpSYNFloodDDoS/eth2dump-foo.pcap")


def test_victim_vs_attacker_keyed_matching_and_ttd():
    eps = [
        AttackEpisode(
            episode_id="ep-0001",
            scenario="compromised-ied",
            target_ip="185.175.0.2",
            canonical_class="false_data_injection",
            start_ts=1000.0,
            end_ts=1000.0,
            raw_interval_count=1,
            partnered_all=True,
            covered_by_pcap=True,
            date_utc="2023-03-25",
        )
    ]
    alerts = [
        {
            "ts": 1000.25,
            "src_ip": "185.175.0.5",
            "dst_ip": "185.175.0.2",
            "rule_or_type": "R9",
            "scenario": "compromised-ied",
        }
    ]
    res_victim = match_alerts_to_episodes(alerts, eps, tau_s=5.0, key_mode="victim_or_bidir")
    res_atk = match_alerts_to_episodes(alerts, eps, tau_s=5.0, key_mode="attacker_only")
    assert res_victim["tp_episodes"] == 1
    assert res_victim["by_class"]["false_data_injection"]["median_ttd_s"] == pytest.approx(0.25)
    assert res_atk["tp_episodes"] == 0


def test_fast_worker_exact_parity_on_clean_05h():
    pcap = get_frazao_dir() / "captures1_v2" / "clean" / "eth2dump-clean-0,5h_1.pcap"
    if not pcap.exists():
        pytest.skip("Frazao clean-0,5h PCAP not present")

    pkts = list(stream_pcap(str(pcap)))
    profs = build_device_profiles(pkts)
    fsm_prod = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=True, enable_tid_mode_replay=True))
    fsm_prod.calibrate_from_packets(pkts, k_timeout=2.0)
    fsm_naive = ModbusFSMEngine(config=FSMConfig(enable_stall_aware_timeout=False, enable_tid_mode_replay=False))
    fsm_naive.calibrate_from_packets(pkts, k_timeout=2.0)

    cfg_v1 = json.loads(Path("config/rule_config_v1_frazao.json").read_text(encoding="utf-8"))
    bundle = {
        "profiles": {f"{k[0]}:{k[1]}": p.model_dump(mode="json") for k, p in profs.items()},
        "v1_rule_config": {
            "write_function_codes": [5, 6, 15, 16],
            "write_burst_window_s": float(cfg_v1["write_burst_window_s"]),
            "write_burst_max_count": int(cfg_v1["write_burst_max_count"]),
            "scan_window_s": float(cfg_v1["scan_window_s"]),
            "scan_max_distinct": int(cfg_v1["scan_max_distinct"]),
            "rate_window_s": float(cfg_v1["rate_window_s"]),
            "rate_multiplier": float(cfg_v1["rate_multiplier"]),
            "rate_floor_rps": float(cfg_v1["rate_floor_rps"]),
            "count_retransmissions": bool(cfg_v1["count_retransmissions"]),
            "alert_cooldown_s": float(cfg_v1["alert_cooldown_s"]),
        },
        "fsm_prod": {
            "allowed_transitions": {f"{k[0]}->{k[1]}": sorted([list(bg) for bg in v]) for k, v in fsm_prod.allowed_transitions.items()},
            "calibrated_timeouts": {f"{k[0]}->{k[1]}": float(v) for k, v in fsm_prod.calibrated_timeouts.items()},
            "tid_modes": {f"{k[0]}->{k[1]}": str(v) for k, v in fsm_prod.tid_modes.items()},
            "tid_backward_windows": {f"{k[0]}->{k[1]}": int(v) for k, v in fsm_prod.tid_backward_windows.items()},
        },
        "fsm_naive": {
            "allowed_transitions": {f"{k[0]}->{k[1]}": sorted([list(bg) for bg in v]) for k, v in fsm_naive.allowed_transitions.items()},
            "calibrated_timeouts": {f"{k[0]}->{k[1]}": float(v) for k, v in fsm_naive.calibrated_timeouts.items()},
            "tid_modes": {},
            "tid_backward_windows": {},
        },
    }

    rel = "captures1_v2/clean/eth2dump-clean-0,5h_1.pcap"
    fast_res = evaluate_pcap_worker(("frazao", "clean", rel, str(pcap), bundle))
    ref_res = run_reference_single_file(str(pcap), "clean", rel, bundle)

    for key in ("rule_bare", "rule_v1", "fsm_prod", "rule_v1_fastv1", "fsm_naive_v1"):
        sig_fast = [(round(a["ts"], 6), a["src_ip"], a["dst_ip"], a["rule_or_type"]) for a in fast_res["alerts"][key]]
        sig_ref = [(round(a["ts"], 6), a["src_ip"], a["dst_ip"], a["rule_or_type"]) for a in ref_res[key]]
        assert sig_fast == sig_ref, f"Mismatch on {key}: fast={len(sig_fast)} ref={len(sig_ref)}"
