"""
Unit tests for RuleEngineConfig serialization, deserialization, and validation.
Covers:
- Round-trip serialization (to_json -> from_json)
- Rejection of unknown configuration keys (raises ValueError)
- Preservation of defaults when keys are omitted
- Handling of metadata / provenance keys starting with '_'
- Loading from disk file paths (frozen v1 configs)
"""

import json
import pytest
from pathlib import Path
from backend.detectors.rule_config import RuleEngineConfig

REPO_ROOT = Path(__file__).resolve().parent.parent

def test_rule_config_defaults():
    cfg = RuleEngineConfig()
    assert cfg.write_burst_window_s == 2.0
    assert cfg.write_burst_max_count == 5
    assert cfg.rate_multiplier == 3.0
    assert cfg.rate_floor_rps == 10.0
    assert cfg.count_retransmissions is False

def test_rule_config_round_trip(tmp_path):
    orig = RuleEngineConfig(
        write_burst_max_count=8,
        scan_max_distinct=12,
        rate_floor_rps=45.5,
        count_retransmissions=True,
    )
    
    # In-memory round trip
    json_str = orig.to_json()
    loaded = RuleEngineConfig.from_json(json_str)
    assert orig == loaded
    
    # Disk round trip
    cfg_file = tmp_path / "test_config.json"
    orig.to_json(cfg_file)
    assert cfg_file.exists()
    disk_loaded = RuleEngineConfig.from_json(cfg_file)
    assert orig == disk_loaded

def test_rule_config_unknown_key_rejected():
    payload = {
        "rate_floor_rps": 50.0,
        "unrecognized_anomaly_param": 999,
    }
    with pytest.raises(ValueError, match="Unknown configuration key: unrecognized_anomaly_param"):
        RuleEngineConfig.from_json(json.dumps(payload))

def test_rule_config_missing_keys_use_default():
    # Only supply write_burst_max_count, all other fields should be defaults
    payload = {
        "write_burst_max_count": 9
    }
    cfg = RuleEngineConfig.from_json(json.dumps(payload))
    assert cfg.write_burst_max_count == 9
    # Check defaults
    assert cfg.write_burst_window_s == 2.0
    assert cfg.scan_window_s == 5.0
    assert cfg.scan_max_distinct == 5
    assert cfg.rate_multiplier == 3.0
    assert cfg.rate_floor_rps == 10.0
    assert cfg.count_retransmissions is False

def test_rule_config_ignores_metadata_keys():
    payload = {
        "_provenance": {"note": "sample test provenance"},
        "_observed_metrics": {"peak": 42},
        "rate_floor_rps": 38.0
    }
    cfg = RuleEngineConfig.from_json(json.dumps(payload))
    assert cfg.rate_floor_rps == 38.0
    assert cfg.write_burst_max_count == 5

def test_rule_config_load_frozen_v1_configs():
    fz_path = REPO_ROOT / "config/rule_config_v1_frazao.json"
    cic_path = REPO_ROOT / "config/rule_config_v1_cic.json"
    
    assert fz_path.exists()
    assert cic_path.exists()
    
    fz_cfg = RuleEngineConfig.from_json(fz_path)
    assert fz_cfg.write_burst_max_count == 3
    assert fz_cfg.scan_max_distinct == 5
    assert fz_cfg.rate_multiplier == 2.0
    assert fz_cfg.rate_floor_rps == 38.0
    
    cic_cfg = RuleEngineConfig.from_json(cic_path)
    assert cic_cfg.write_burst_max_count == 4
    assert cic_cfg.scan_max_distinct == 20
    assert cic_cfg.rate_multiplier == 2.0
    assert cic_cfg.rate_floor_rps == 100.0

def test_rule_config_file_not_found():
    with pytest.raises(FileNotFoundError):
        RuleEngineConfig.from_json("nonexistent_path_to_rule_config_12345.json")
