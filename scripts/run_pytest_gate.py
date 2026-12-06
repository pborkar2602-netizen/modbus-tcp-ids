"""
scripts/run_pytest_gate.py

Runs `pytest -q` and saves structured summary + raw tail to results/section_a_pytest.json
for Gate G1 verification. Fails non-zero if pytest fails.
"""

import re
import subprocess
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT))

from scripts.common_audit import RESULTS_DIR, write_json


def main() -> int:
    proc = subprocess.run(
        [sys.executable, "-m", "pytest", "-q"],
        cwd=str(REPO_ROOT),
        capture_output=True,
        text=True,
    )
    stdout = proc.stdout or ""
    stderr = proc.stderr or ""
    lines = (stdout + "\n" + stderr).strip().splitlines()
    tail = lines[-15:] if len(lines) > 15 else lines

    passed = 0
    failed = 0
    errors = 0
    summary_line = ""
    for ln in reversed(lines):
        m_p = re.search(r"(\d+)\s+passed", ln)
        m_f = re.search(r"(\d+)\s+failed", ln)
        m_e = re.search(r"(\d+)\s+error", ln)
        if m_p or m_f or m_e:
            summary_line = ln.strip()
            if m_p:
                passed = int(m_p.group(1))
            if m_f:
                failed = int(m_f.group(1))
            if m_e:
                errors = int(m_e.group(1))
            break

    out = {
        "returncode": int(proc.returncode),
        "passed": passed,
        "failed": failed,
        "errors": errors,
        "summary_line": summary_line,
        "tail": tail,
        "pass": (proc.returncode == 0 and failed == 0 and errors == 0 and passed > 0),
    }
    write_json(RESULTS_DIR / "section_a_pytest.json", out)
    print("\n".join(tail))
    return 0 if out["pass"] else 1


if __name__ == "__main__":
    sys.exit(main())
