"""
Unit tests for scripts/lint_reports.py (Section J AST-aware integrity rules).
"""

import json
import tempfile
from pathlib import Path

from scripts.lint_reports import ALLOWLIST_PATH, lint_file


def _load_allowlist():
    data = json.loads(ALLOWLIST_PATH.read_text(encoding="utf-8"))
    return data["allowed_integers"], list(data["allowed_string_tokens"].keys())


def _lint_code(code: str):
    allowed_ints, allowed_toks = _load_allowlist()
    with tempfile.TemporaryDirectory() as tmp:
        p = Path(tmp) / "sample_report.py"
        p.write_text(code, encoding="utf-8")
        return lint_file(p, allowed_ints, allowed_toks)


def test_lint_fails_on_unlisted_int_ge_100():
    v = _lint_code("x = 1657\nprint(x)\n")
    assert any("Integer literal 1657 >= 100" in msg for msg in v)


def test_lint_fails_on_data_numbers_in_print_strings():
    v = _lint_code('print("1,441 of 1,549 frames (93.0%)")\n')
    assert len(v) >= 1


def test_lint_fails_on_constant_status_cell():
    v = _lint_code('x = 10\nprint(f"{x} | PASS")\n')
    assert any("Constant status cell" in msg for msg in v)


def test_lint_fails_on_hardcoded_table_rows():
    code = (
        'rows = [\n'
        '    ("row_a", 12, 34),\n'
        '    ("row_b", 56, 78),\n'
        ']\n'
    )
    v = _lint_code(code)
    assert any("Hardcoded table data structure" in msg for msg in v)


def test_lint_passes_on_clean_fstring_format_specs_and_allowlisted_tokens():
    code = (
        'val = 12.345\n'
        'cnt = 10\n'
        'st = "OK" if cnt > 0 else "BAD"\n'
        'print(f"1. Port 502 FC 6 summary: {val:>12.2f} {cnt:>8d} -> {st}")\n'
    )
    v = _lint_code(code)
    assert v == [], f"Unexpected lint violations: {v}"
