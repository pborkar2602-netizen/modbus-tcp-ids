"""
Tests for Dataset Manifest Access Control (backend/datasets/manifest.py)
"""

import os
import json
import pytest
from backend.datasets.manifest import list_files, load_exclusions, load_frazao_split


def test_development_lists_only_captures1_v2():
    """Verify role='development' returns exclusively files from captures1_v2."""
    files = list_files("development")
    assert len(files) > 0
    assert all(f.startswith("captures1_v2/") for f in files)
    assert not any(f.startswith("captures2/") for f in files)
    assert not any(f.startswith("captures3/") for f in files)


def test_held_out_without_env_var_raises(monkeypatch):
    """Verify requesting role='held_out' raises PermissionError when FINAL_EVAL is not set."""
    monkeypatch.delenv("FINAL_EVAL", raising=False)
    with pytest.raises(PermissionError) as exc_info:
        list_files("held_out")
    assert "FINAL_EVAL=1" in str(exc_info.value)


def test_held_out_with_env_var_works(monkeypatch):
    """Verify requesting role='held_out' succeeds when FINAL_EVAL=1 is set."""
    monkeypatch.setenv("FINAL_EVAL", "1")
    files = list_files("held_out")
    assert len(files) > 0
    assert all(f.startswith("captures2/") or f in files and f.startswith("captures3/") for f in files)
    assert not any(f.startswith("captures1_v2/") for f in files)


def test_exclusions_respected(tmp_path, monkeypatch):
    """Verify files recorded in exclusions are omitted from returned lists."""
    # Create temporary split and exclusion files
    dummy_split = {
        "counts": {"development": 2, "held_out": 0, "total": 2},
        "files": [
            {"relative_path": "captures1_v2/clean/test1.pcap", "role": "development"},
            {"relative_path": "captures1_v2/clean/test2.pcap", "role": "development"},
        ]
    }
    dummy_excl = {
        "exclusions": [
            {
                "filename": "test2.pcap",
                "reason": "Test exclusion",
                "decision_date": "2026-11-08"
            }
        ]
    }
    split_file = str(tmp_path / "split.json")
    excl_file = str(tmp_path / "excl.json")

    with open(split_file, "w") as f:
        json.dump(dummy_split, f)
    with open(excl_file, "w") as f:
        json.dump(dummy_excl, f)

    res = list_files("development", split_path=split_file, exclusions_path=excl_file)
    assert res == ["captures1_v2/clean/test1.pcap"]
    assert "captures1_v2/clean/test2.pcap" not in res
