"""
Dataset Manifest Module
Provides role-based dataset access with strict held-out access controls and evaluation exclusions.

Source Citations:
- Modbus_Project_Synopsis_Set2_Jamila_Papers.docx §5.1 & Table 2
- Approved Decisions (docs/DECISIONS.md, 2026-11-08)
"""

import json
import os
from typing import Dict, List, Set, Optional


DEFAULT_EXCLUSIONS_PATH = os.path.join("config", "eval_exclusions.json")
DEFAULT_FRAZAO_SPLIT_PATH = os.path.join("config", "frazao_split.json")


def load_exclusions(config_path: str = DEFAULT_EXCLUSIONS_PATH) -> Set[str]:
    """
    Loads excluded filenames from evaluation exclusions config.
    """
    if not os.path.exists(config_path):
        return set()

    with open(config_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    exclusions = set()
    for item in data.get("exclusions", []):
        if "filename" in item:
            exclusions.add(item["filename"])
    return exclusions


def load_frazao_split(config_path: str = DEFAULT_FRAZAO_SPLIT_PATH) -> Dict:
    """
    Loads the Frazão dataset split manifest.
    """
    if not os.path.exists(config_path):
        raise FileNotFoundError(f"Manifest file not found: {config_path}")

    with open(config_path, "r", encoding="utf-8") as f:
        return json.load(f)


def list_files(
    role: str,
    dataset: str = "frazao",
    split_path: Optional[str] = None,
    exclusions_path: Optional[str] = None,
) -> List[str]:
    """
    Lists relative dataset file paths by role ('development' or 'held_out').

    Access Control:
    - Held-out files are strictly guarded and may be requested ONLY when the
      environment variable FINAL_EVAL=1 is explicitly set.
    - Files specified in eval_exclusions.json are strictly excluded.
    """
    valid_roles = {"development", "held_out"}
    if role not in valid_roles:
        raise ValueError(f"Invalid role '{role}'. Must be one of: {sorted(valid_roles)}")

    if role == "held_out":
        final_eval = os.environ.get("FINAL_EVAL", "").strip()
        if final_eval != "1":
            raise PermissionError(
                "Access to held-out evaluation dataset files is restricted. "
                "Set environment variable FINAL_EVAL=1 to request held-out files for final evaluation."
            )

    excl_path = exclusions_path or DEFAULT_EXCLUSIONS_PATH
    exclusions = load_exclusions(excl_path)

    if dataset == "frazao":
        s_path = split_path or DEFAULT_FRAZAO_SPLIT_PATH
        split_data = load_frazao_split(s_path)
        result = []
        for entry in split_data.get("files", []):
            if entry.get("role") == role:
                rel_path = entry["relative_path"]
                base_name = os.path.basename(rel_path)
                if rel_path not in exclusions and base_name not in exclusions:
                    result.append(rel_path)
        return result
    else:
        raise ValueError(f"Unsupported dataset '{dataset}'. Currently supported: 'frazao'")
