"""
Test for CIC XLSX Timestamp Recovery Verification Script
"""

import os
import pytest
from scripts.verify_cic_xlsx import CSV_PATH, XLSX_PATH, verify_and_recover


def test_verify_cic_xlsx_recovery():
    """Verify row-by-row parity and timestamp recovery for 03-21-2023 attack logs."""
    if not os.path.exists(CSV_PATH) or not os.path.exists(XLSX_PATH):
        pytest.skip("CIC dataset attack logs not available on host; skipping.")

    success = verify_and_recover()
    assert success is True
    out_path = os.path.join("data", "processed", "cic_log_0321_recovered.csv")
    assert os.path.exists(out_path)
