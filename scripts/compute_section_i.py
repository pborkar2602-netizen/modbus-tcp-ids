"""
scripts/compute_section_i.py

Computes Section I (Rule Engine & Lemay Ground-Truth Smoke Tests):
- Official Rule taxonomy from docs/RULES.md (R1-R8) + R9
- Frozen v1 configs provenance (config/rule_config_v1_frazao.json, config/rule_config_v1_cic.json)
- Runs ModbusRuleEngine (profiled on normal.pcap) across all 4 synthetic PCAPs under:
  1. Bare defaults (RuleEngineConfig())
  2. Frozen v1 Frazao (config/rule_config_v1_frazao.json)
  3. Frozen v1 CIC (config/rule_config_v1_cic.json)
- Runs Lemay SCADA (Modbus_polling_only, send_a_fake_command, CnC_uploading_exe) via
  stream_pcap_debug with ModbusRuleEngine + ModbusFSMEngine, attaching ground-truth
  *_labeled.csv rows [fn-2 .. fn+2] near every emitted alert (NO PASS labels).
Writes results/section_i_smoke_tests.json.
"""

import sys
from pathlib import Path
from collections import Counter, defaultdict

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from backend.parser.assembler import stream_pcap, stream_pcap_debug
from backend.profiler.profiler import build_device_profiles
from backend.detectors.rule_config import RuleEngineConfig
from backend.detectors.rule_engine import ModbusRuleEngine
from backend.detectors.fsm_engine import FSMConfig, ModbusFSMEngine
from scripts.common_audit import (
    RESULTS_DIR,
    file_provenance,
    iter_wire_timestamps,
    stream_pcap_with_wire_ts,
    write_json,
)

RULES_TAXONOMY = [
    {"id": "R1", "name": "Unwhitelisted Master", "attack_type": "device_spoofing"},
    {"id": "R2", "name": "Unauthorized Write Command", "attack_type": "unauthorized_write_burst"},
    {"id": "R3", "name": "Function Code Misuse", "attack_type": "function_code_misuse"},
    {"id": "R4", "name": "Register Address Probing", "attack_type": "register_probing"},
    {"id": "R5", "name": "Write Burst", "attack_type": "unauthorized_write_burst"},
    {"id": "R6", "name": "Reconnaissance / Scan", "attack_type": "reconnaissance"},
    {"id": "R7", "name": "Modbus Query Flood", "attack_type": "dos_flooding"},
    {"id": "R8", "name": "Protected Register Access", "attack_type": "unauthorized_write_burst"},
    {"id": "R9", "name": "Length Manipulation", "attack_type": "length_manipulation"},
]


def load_lemay_labels(csv_path: Path):
    labels = {}
    ones_frames = []
    with open(csv_path, "r", encoding="utf-8", errors="ignore") as f:
        for line in f:
            line = line.strip()
            if not line or ";" not in line:
                continue
            parts = line.split(";")
            if parts[0].isdigit():
                fn = int(parts[0])
                lbl = int(parts[1])
                labels[fn] = lbl
                if lbl == 1:
                    ones_frames.append(fn)
    return labels, ones_frames


def main():
    synth_dir = REPO_ROOT / "data/synthetic"
    norm_path = synth_dir / "normal.pcap"
    norm_pkts = list(stream_pcap(str(norm_path)))
    synth_profiles = build_device_profiles(norm_pkts)

    cfg_fz_path = REPO_ROOT / "config/rule_config_v1_frazao.json"
    cfg_cic_path = REPO_ROOT / "config/rule_config_v1_cic.json"

    configs = [
        ("bare_default", "RuleEngineConfig() defaults", None, RuleEngineConfig()),
        ("frozen_v1_frazao", "config/rule_config_v1_frazao.json", file_provenance(cfg_fz_path, "config/rule_config_v1_frazao.json"), RuleEngineConfig.from_json(cfg_fz_path)),
        ("frozen_v1_cic", "config/rule_config_v1_cic.json", file_provenance(cfg_cic_path, "config/rule_config_v1_cic.json"), RuleEngineConfig.from_json(cfg_cic_path)),
    ]

    synth_files = [
        "normal.pcap",
        "attack_write_burst.pcap",
        "attack_scan.pcap",
        "attack_query_flood.pcap",
    ]

    synth_results = []
    for cfg_key, cfg_label, cfg_prov, cfg_obj in configs:
        for fn in synth_files:
            fp = synth_dir / fn
            eng = ModbusRuleEngine(synth_profiles, config=cfg_obj)
            adus = 0
            alerts_by_rule = Counter()
            for pkt, _, _ in stream_pcap_debug(str(fp)):
                adus += 1
                for a in eng.evaluate_packet(pkt):
                    rid = a.id.split("-")[1].upper()
                    alerts_by_rule[rid] += 1
            synth_results.append({
                "config_key": cfg_key,
                "config_label": cfg_label,
                "file": fn,
                "adus": adus,
                "total_alerts": sum(alerts_by_rule.values()),
                "alerts_by_rule": {k: alerts_by_rule[k] for k in sorted(alerts_by_rule)},
            })

    # Lemay evaluation (held-out cross-domain; bare defaults profiled on polling_only)
    lemay_dir = REPO_ROOT / "data/raw/lemay_fernandez"
    lemay_norm_pcap = lemay_dir / "Modbus_polling_only_6RTU(2).pcap"
    lemay_norm_wts = [ts for _, ts in iter_wire_timestamps(str(lemay_norm_pcap))]
    lemay_norm_pkts = list(stream_pcap(str(lemay_norm_pcap)))
    lemay_profiles = build_device_profiles(lemay_norm_pkts)

    lemay_profile_allowed_fcs = {}
    for (dev_ip, uid), prof in sorted(lemay_profiles.items()):
        lemay_profile_allowed_fcs[f"{dev_ip}:uid{uid}"] = sorted(int(fc) for fc in prof.allowed_function_codes)

    lemay_fsm_cal = ModbusFSMEngine(config=FSMConfig(alert_cooldown_s=5.0))
    lemay_fsm_cal.calibrate_from_packets(lemay_norm_pkts, k_timeout=2.0, wire_timestamps=lemay_norm_wts)

    lemay_specs = [
        ("Modbus_polling_only_6RTU(2).pcap", "Modbus_polling_only_6RTU_labeled.csv"),
        ("send_a_fake_command_modbus_6RTU_with_operate.pcap", "send_a_fake_command_modbus_6RTU_with_operate_labeled.csv"),
        ("CnC_uploading_exe_modbus_6RTU_with_operate.pcap", "CnC_uploading_exe_modbus_6RTU_with_operate_labeled.csv"),
    ]

    lemay_results = []
    for p_name, csv_name in lemay_specs:
        p_path = lemay_dir / p_name
        c_path = lemay_dir / csv_name
        labels_map, ones_frames = load_lemay_labels(c_path)

        r_eng = ModbusRuleEngine(lemay_profiles, config=RuleEngineConfig())
        f_eng = ModbusFSMEngine(
            config=FSMConfig(alert_cooldown_s=5.0),
            allowed_transitions=lemay_fsm_cal.allowed_transitions,
            calibrated_timeouts=lemay_fsm_cal.calibrated_timeouts,
            tid_modes=lemay_fsm_cal.tid_modes,
            tid_backward_windows=lemay_fsm_cal.tid_backward_windows,
        )

        adus = 0
        rule_alerts = []
        fsm_alerts = []
        rule_counts = Counter()
        fsm_counts = Counter()
        eof_info = {}

        for pkt, _, meta in stream_pcap_with_wire_ts(str(p_path), f_eng, eof_out=eof_info):
            adus += 1
            fn = meta["end_frame_number"]
            nearby_csv = [
                {"frame": k, "label": labels_map[k]}
                for k in range(max(1, fn - 2), fn + 3)
                if k in labels_map
            ]
            for a in r_eng.evaluate_packet(pkt):
                rid = a.id.split("-")[1].upper()
                rule_counts[rid] += 1
                rule_alerts.append({
                    "engine": "rule",
                    "rule_or_type": rid,
                    "attack_type": a.attack_type,
                    "frame_number": fn,
                    "ts": a.timestamp,
                    "src": f"{pkt.src_ip}:{pkt.src_port}",
                    "dst": f"{pkt.dst_ip}:{pkt.dst_port}",
                    "fc": pkt.function_code,
                    "exact_csv_label": labels_map.get(fn),
                    "nearby_csv_rows": nearby_csv,
                })
            for a in f_eng.evaluate_packet(pkt):
                atype = a.evidence[0].split("=", 1)[1] if a.evidence else a.attack_type
                fsm_counts[atype] += 1
                fsm_alerts.append({
                    "engine": "fsm",
                    "rule_or_type": atype,
                    "attack_type": a.attack_type,
                    "frame_number": fn,
                    "ts": a.timestamp,
                    "src": f"{pkt.src_ip}:{pkt.src_port}",
                    "dst": f"{pkt.dst_ip}:{pkt.dst_port}",
                    "fc": pkt.function_code,
                    "exact_csv_label": labels_map.get(fn),
                    "nearby_csv_rows": nearby_csv,
                })

        for a in f_eng.sweep_timeouts(float(eof_info.get("last_wire_ts", 0.0))):
            atype = a.evidence[0].split("=", 1)[1] if a.evidence else a.attack_type
            fsm_counts[atype] += 1
            fsm_alerts.append({
                "engine": "fsm",
                "rule_or_type": atype,
                "attack_type": a.attack_type,
                "frame_number": 0,
                "ts": a.timestamp,
                "src": f"{a.src_ip}:0",
                "dst": f"{a.dst_ip}:502",
                "fc": a.function_code,
                "exact_csv_label": None,
                "nearby_csv_rows": [],
            })

        lemay_results.append({
            "pcap_rel_path": f"data/raw/lemay_fernandez/{p_name}",
            "csv_rel_path": f"data/raw/lemay_fernandez/{csv_name}",
            "provenance": file_provenance(p_path, f"data/raw/lemay_fernandez/{p_name}"),
            "csv_total_rows": len(labels_map),
            "csv_label_1_count": len(ones_frames),
            "csv_label_1_span": [ones_frames[0], ones_frames[-1]] if ones_frames else [],
            "adus": adus,
            "rule_alerts_total": len(rule_alerts),
            "rule_alerts_by_id": dict(sorted(rule_counts.items())),
            "fsm_alerts_total": len(fsm_alerts),
            "fsm_alerts_by_type": dict(sorted(fsm_counts.items())),
            "alerts_with_nearby_csv": rule_alerts + fsm_alerts,
        })

    fake_res = next(lr for lr in lemay_results if "send_a_fake_command" in lr["pcap_rel_path"])
    fake_all = fake_res["alerts_with_nearby_csv"]
    frame_4785_alerts = [a for a in fake_all if a["frame_number"] == 4785]
    benign_fc5_r3_alerts = [
        a for a in fake_all
        if a["engine"] == "rule" and a["rule_or_type"] == "R3" and a["fc"] == 5 and a["exact_csv_label"] == 0
    ]

    out = {
        "rules_taxonomy": RULES_TAXONOMY,
        "docs_rules_provenance": file_provenance(REPO_ROOT / "docs/RULES.md", "docs/RULES.md"),
        "frozen_configs": {
            "frazao_v1": file_provenance(cfg_fz_path, "config/rule_config_v1_frazao.json"),
            "cic_v1": file_provenance(cfg_cic_path, "config/rule_config_v1_cic.json"),
        },
        "synthetic_results": synth_results,
        "lemay_profile_allowed_fcs": lemay_profile_allowed_fcs,
        "lemay_fake_command_audit": {
            "target_attack_frame": 4785,
            "frame_4785_rules_fired": [a["rule_or_type"] for a in frame_4785_alerts if a["engine"] == "rule"],
            "frame_4785_attack_types": [a["attack_type"] for a in frame_4785_alerts],
            "benign_fc5_r3_false_alerts_count": len(benign_fc5_r3_alerts),
            "benign_fc5_r3_frames": [a["frame_number"] for a in benign_fc5_r3_alerts],
            "benign_fc5_explanation": (
                f"Polling-only baseline profiles contain FC {sorted({fc for fcs in lemay_profile_allowed_fcs.values() for fc in fcs})} only; "
                "benign FC 5 coils in send_a_fake_command trigger R3 because the profile lacks legitimate FC 5 operations."
            ),
            "rule_alerts_total": fake_res["rule_alerts_total"],
            "rule_alerts_by_id": fake_res["rule_alerts_by_id"],
            "fsm_alerts_total": fake_res["fsm_alerts_total"],
            "fsm_alerts_by_type": fake_res["fsm_alerts_by_type"],
        },
        "lemay_results": lemay_results,
    }
    out_path = RESULTS_DIR / "section_i_smoke_tests.json"
    write_json(out_path, out)
    print(f"Section I written to {out_path}", flush=True)
    for r in synth_results:
        print(f"  {r['config_key']:<18} | {r['file']:<26} | total={r['total_alerts']:>3} | {r['alerts_by_rule']}")
    for lr in lemay_results:
        print(f"  Lemay {lr['pcap_rel_path']}: rule={lr['rule_alerts_total']} {lr['rule_alerts_by_id']}, fsm={lr['fsm_alerts_total']} {lr['fsm_alerts_by_type']}, csv_1s={lr['csv_label_1_count']} {lr['csv_label_1_span']}")


if __name__ == "__main__":
    main()
