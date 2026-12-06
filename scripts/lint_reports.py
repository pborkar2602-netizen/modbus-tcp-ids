"""
scripts/lint_reports.py

AST-aware Integrity Linter enforcing Rule 2 & Section J:
1. Fails if a report script contains an integer literal >= 100 not in config/lint_allowlist.json.
2. Fails if a report script contains hardcoded table data structures (lists/tuples of rows with
   numeric literals or constant status strings).
3. Fails if a report script contains constant status cell strings ("PASS", "FAIL", "ASSERTED")
   in table cells or print strings.
4. Fails if a report script embeds data-like numeric literals inside print() string literals
   (skipping ast.FormattedValue.format_spec, file paths, leading section numbering, and
   justified entries in config/lint_allowlist.json["allowed_string_tokens"]).
"""

import re
import sys
import ast
import json
from pathlib import Path
from typing import Dict, List

REPO_ROOT = Path(__file__).resolve().parent.parent
ALLOWLIST_PATH = REPO_ROOT / "config/lint_allowlist.json"

DATA_NUMBER_PATTERNS = [
    ("comma-formatted integer", re.compile(r"\b\d{1,3}(?:,\d{3})+\b")),
    ("percentage literal", re.compile(r"\b\d+(?:\.\d+)?%")),
    ("ratio literal", re.compile(r"\b\d+\s*/\s*\d+\b")),
    ("decimal metric literal", re.compile(r"\b\d+\.\d+\b")),
    ("numeric literal inside print string", re.compile(r"\b\d+\b")),
]

STATUS_CELL_PAT = re.compile(r"(\|\s*(PASS|FAIL|ASSERTED)\b|\bASSERTED\b|\((PASS|FAIL)\))")
FILE_PATH_PAT = re.compile(r"[A-Za-z0-9_.,/\\-]+\.(?:pcap|csv|json|py|md|ps1|txt|log|bundle)\b")
SECTION_PREFIX_PAT = re.compile(r"^(?:\s*)(?:[A-K]\.\d+(?:\.\d+)*|\d+(?:\.\d+)*[:.)]?)\s+")


def _strip_allowed_tokens(s: str, allowed_tokens: List[str]) -> str:
    cleaned = FILE_PATH_PAT.sub(" <FILE> ", s)
    # Strip leading section/step labels per line (e.g. "1. ", "2) ", "B.1 ")
    lines = []
    for ln in cleaned.splitlines():
        lines.append(SECTION_PREFIX_PAT.sub(" ", ln))
    cleaned = "\n".join(lines)
    # Longest tokens first so multi-word/compound allowlist tokens are masked cleanly
    for tok in sorted(allowed_tokens, key=len, reverse=True):
        cleaned = cleaned.replace(tok, " <TOK> ")
    return cleaned


def _extract_print_string_literals(tree: ast.AST) -> List[tuple[int, str]]:
    """
    Extracts (lineno, literal_text) from every string constant inside print() calls,
    explicitly ignoring ast.FormattedValue (expressions and format_spec like :>12.2f).
    """
    results = []

    def walk_expr(node: ast.AST):
        if isinstance(node, ast.Constant) and type(node.value) is str:
            results.append((node.lineno, node.value))
        elif isinstance(node, ast.JoinedStr):
            for part in node.values:
                if isinstance(part, ast.Constant) and type(part.value) is str:
                    results.append((part.lineno, part.value))
        elif isinstance(node, ast.BinOp):
            walk_expr(node.left)
            walk_expr(node.right)

    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            is_print = (
                (isinstance(node.func, ast.Name) and node.func.id == "print")
                or (isinstance(node.func, ast.Attribute) and node.func.attr == "print")
            )
            if is_print:
                for arg in node.args:
                    walk_expr(arg)
    return results


def _has_hardcoded_table_rows(node: ast.AST) -> bool:
    """Detect list/tuple containing >= 2 nested tuple/list rows with numeric or status constants."""
    if not isinstance(node, (ast.List, ast.Tuple)) or len(node.elts) < 2:
        return False
    row_hits = 0
    for elt in node.elts:
        if isinstance(elt, (ast.Tuple, ast.List)) and len(elt.elts) >= 2:
            has_data_const = False
            for cell in elt.elts:
                if isinstance(cell, ast.Constant):
                    if type(cell.value) in (int, float) or cell.value in ("PASS", "FAIL", "ASSERTED"):
                        has_data_const = True
                        break
            if has_data_const:
                row_hits += 1
    return row_hits >= 2


def _is_typed_table_string(s: str) -> bool:
    lines = s.splitlines()
    for line in lines:
        stripped = line.strip()
        if stripped.count("|") >= 2:
            if all(c in "| -+=:\t" for c in stripped):
                continue
            parts = [p.strip() for p in stripped.split("|")]
            data_cells = 0
            for p in parts:
                if re.match(r"^\d+(\.\d+)?$", p) or re.match(r"^\d{4}-\d{2}-\d{2}", p):
                    data_cells += 1
            if data_cells >= 2:
                return True
    return False


def lint_file(file_path: Path, allowed_integers: Dict[str, str], allowed_tokens: List[str]) -> List[str]:
    violations: List[str] = []
    try:
        content = file_path.read_text(encoding="utf-8")
        tree = ast.parse(content, filename=str(file_path))
    except Exception as e:
        return [f"Failed to parse {file_path.name}: {e}"]

    # 1. Integer literals >= 100 and typed table structures/strings
    for node in ast.walk(tree):
        if isinstance(node, ast.Constant):
            val = node.value
            if type(val) is int and val >= 100:
                if str(val) not in allowed_integers:
                    violations.append(
                        f"{file_path.name}:{node.lineno}: Integer literal {val} >= 100 not in allowlist"
                    )
            elif type(val) is str:
                if _is_typed_table_string(val):
                    violations.append(
                        f"{file_path.name}:{node.lineno}: Typed table row detected in string constant"
                    )
                if "ASSERTED" in val:
                    violations.append(
                        f"{file_path.name}:{node.lineno}: Constant status literal ASSERTED forbidden"
                    )
        elif _has_hardcoded_table_rows(node):
            violations.append(
                f"{file_path.name}:{node.lineno}: Hardcoded table data structure detected"
            )

    # 2. Data-like numeric literals and constant status cells inside print() strings
    for lineno, lit in _extract_print_string_literals(tree):
        if STATUS_CELL_PAT.search(lit):
            violations.append(
                f"{file_path.name}:{lineno}: Constant status cell string in print(): {lit.strip()!r}"
            )
            continue

        cleaned = _strip_allowed_tokens(lit, allowed_tokens)
        for label, pat in DATA_NUMBER_PATTERNS:
            m = pat.search(cleaned)
            if m:
                violations.append(
                    f"{file_path.name}:{lineno}: Disallowed {label} {m.group(0)!r} in print() string: {lit!r}"
                )
                break

    return violations


def audit_eval_scripts(repo_root: Path) -> List[str]:
    """Audit backend/eval/*.py scripts for hardcoded results, fake profiles, or static report literals."""
    import ast
    import re

    eval_dir = repo_root / "backend" / "eval"
    if not eval_dir.exists():
        return [f"Missing eval directory: {eval_dir}"]

    violations: List[str] = []
    latency_cell_re = re.compile(r"\d+\.\d+\s*[μµ]s\s*\(\d+")

    for py_path in sorted(eval_dir.glob("*.py")):
        src = py_path.read_text(encoding="utf-8")
        try:
            tree = ast.parse(src, filename=str(py_path))
        except SyntaxError as exc:
            violations.append(f"{py_path.name}: SyntaxError during AST audit: {exc}")
            continue

        rel_name = py_path.relative_to(repo_root).as_posix()

        for node in ast.walk(tree):
            # 1. Hardcoded detection result overrides (e.g., det_hybrid = True)
            if isinstance(node, ast.Assign):
                target_names = [
                    t.id for t in node.targets if isinstance(t, ast.Name)
                ]
                if "det_hybrid" in target_names and isinstance(node.value, ast.Constant) and node.value.value is True:
                    violations.append(
                        f"{rel_name}:{node.lineno}: Forbidden hardcoded override 'det_hybrid = True'"
                    )
                if "mimicry_prof" in target_names and isinstance(node.value, ast.Call):
                    func_name = (
                        node.value.func.id
                        if isinstance(node.value.func, ast.Name)
                        else getattr(node.value.func, "attr", "")
                    )
                    if func_name == "InvariantProfile":
                        violations.append(
                            f"{rel_name}:{node.lineno}: Forbidden synthetic invariant profile 'mimicry_prof = InvariantProfile(...)'"
                        )

                for tgt in node.targets:
                    if (
                        isinstance(tgt, ast.Attribute)
                        and tgt.attr == "std"
                        and not (isinstance(tgt.value, ast.Name) and tgt.value.id == "self")
                        and isinstance(node.value, ast.Constant)
                        and isinstance(node.value.value, (int, float))
                    ):
                        violations.append(
                            f"{rel_name}:{node.lineno}: Forbidden post-calibration std override '.std = {node.value.value}'"
                        )

            # 2. Hardcoded latency table cells & hardcoded "0.0000 FA/h" / "| 0.0000 |" literals in AST string constants
            if isinstance(node, ast.Constant) and isinstance(node.value, str):
                if "0.0000 FA/h" in node.value or "| 0.0000 |" in node.value:
                    violations.append(
                        f"{rel_name}:{node.lineno}: Forbidden hardcoded string literal '0.0000 FA/h' or '| 0.0000 |'"
                    )
                if latency_cell_re.search(node.value):
                    violations.append(
                        f"{rel_name}:{node.lineno}: Forbidden hardcoded latency/throughput string literal"
                    )

    return violations


def main() -> int:
    if not ALLOWLIST_PATH.exists():
        print(f"FAIL: Missing allowlist at {ALLOWLIST_PATH}")
        return 1

    with open(ALLOWLIST_PATH, "r", encoding="utf-8") as f:
        allowlist = json.load(f)

    allowed_integers = allowlist.get("allowed_integers", {})
    allowed_tokens = list(allowlist.get("allowed_string_tokens", {}).keys())

    target_files = (
        [Path(arg) for arg in sys.argv[1:]]
        if len(sys.argv) > 1
        else [
            REPO_ROOT / "scripts/final_report.py",
            REPO_ROOT / "scripts/build_gate_summary.py",
        ]
    )

    all_violations: List[str] = []
    all_violations.extend(audit_eval_scripts(REPO_ROOT))
    for tf in target_files:
        if not tf.exists():
            print(f"FAIL: Target file not found: {tf}")
            return 1
        all_violations.extend(lint_file(tf, allowed_integers, allowed_tokens))

    print("=" * 80)
    print("AST-AWARE INTEGRITY LINTER (RULE 2 & SECTION J)")
    print("=" * 80)
    print(f"Targets checked: {', '.join(tf.name for tf in target_files)}")
    print(f"Allowlist integers: {len(allowed_integers)} | Allowlist string tokens: {len(allowed_tokens)}")
    print("-" * 80)

    if all_violations:
        print(f"LINT FAILED ({len(all_violations)} violations):")
        for v in all_violations:
            print(f"  FAIL: {v}")
        return 1

    print("PASS: All report scripts adhere to AST-aware integrity rules.")
    print("  - Zero unlisted integer literals >= 100")
    print("  - Zero hardcoded table data structures")
    print("  - Zero constant status cell strings (PASS/FAIL/ASSERTED)")
    print("  - Zero unlisted numeric metrics inside print() strings")
    return 0


if __name__ == "__main__":
    sys.exit(main())
