"""Centralized dataset and artifact path resolution module.

Provides environment-variable configurable paths for raw external benchmark datasets:
- FRAZAO_DIR: path to Frazão et al. dataset (default: <repo_root>/data/raw/frazao)
- CIC_DIR: path to CIC Modbus 2023 dataset (default: <repo_root>/data/raw/cic_modbus_2023)
"""

import os
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent

# Default dataset locations relative to repository root
DEFAULT_FRAZAO_DIR = REPO_ROOT / "data" / "raw" / "frazao"
DEFAULT_CIC_DIR = REPO_ROOT / "data" / "raw" / "cic_modbus_2023"


def get_frazao_dir() -> Path:
    """Return path to Frazão dataset root directory from FRAZAO_DIR env var or default."""
    env_val = os.environ.get("FRAZAO_DIR")
    if env_val:
        return Path(env_val).resolve()
    return DEFAULT_FRAZAO_DIR.resolve()


def get_cic_dir() -> Path:
    """Return path to CIC Modbus 2023 dataset root directory from CIC_DIR env var or default."""
    env_val = os.environ.get("CIC_DIR")
    if env_val:
        return Path(env_val).resolve()
    return DEFAULT_CIC_DIR.resolve()
