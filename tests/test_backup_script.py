"""
Unit tests for scripts/backup.ps1 and scripts/verify_bundle.py.
Uses an isolated temporary git repository and temporary backup directories.
"""

import shutil
import subprocess
import tempfile
import time
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
BACKUP_PS1 = REPO_ROOT / "scripts/backup.ps1"
VERIFY_PY = REPO_ROOT / "scripts/verify_bundle.py"


def _init_temp_repo(repo_dir: Path) -> str:
    subprocess.run(["git", "init", str(repo_dir)], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.name", "Test User"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "config", "user.email", "test@example.com"], check=True)
    (repo_dir / "file.txt").write_text("v1\n", encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "file.txt"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", "commit 1"], check=True, capture_output=True)
    subprocess.run(["git", "-C", str(repo_dir), "tag", "-a", "v0", "-m", "tag v0"], check=True)
    res = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    return res.stdout.strip()


def _add_commit(repo_dir: Path, text: str, msg: str) -> str:
    (repo_dir / "file.txt").write_text(text, encoding="utf-8")
    subprocess.run(["git", "-C", str(repo_dir), "add", "file.txt"], check=True)
    subprocess.run(["git", "-C", str(repo_dir), "commit", "-m", msg], check=True, capture_output=True)
    res = subprocess.run(["git", "-C", str(repo_dir), "rev-parse", "HEAD"], check=True, capture_output=True, text=True)
    return res.stdout.strip()


def test_backup_happy_path_and_second_commit():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        repo_dir = tmp_path / "repo"
        dir_e = tmp_path / "backups_e"
        dir_c = tmp_path / "backups_c"

        head1 = _init_temp_repo(repo_dir)
        res1 = subprocess.run(
            [
                "powershell", "-ExecutionPolicy", "Bypass", "-File", str(BACKUP_PS1),
                "-RepoDir", str(repo_dir),
                "-BackupDirE", str(dir_e),
                "-BackupDirC", str(dir_c),
                "-SkipOneDrive",
            ],
            capture_output=True, text=True, check=False,
        )
        assert res1.returncode == 0, f"backup.ps1 failed:\n{res1.stdout}\n{res1.stderr}"
        bundles_1 = list(dir_e.glob("modbus-ids_*.bundle"))
        assert len(bundles_1) == 1
        assert len(list(dir_c.glob("modbus-ids_*.bundle"))) == 1

        heads1 = subprocess.run(
            ["git", "bundle", "list-heads", str(bundles_1[0])],
            capture_output=True, text=True, check=True,
        ).stdout
        assert head1 in heads1
        assert "refs/tags/v0" in heads1

        time.sleep(1.1)
        head2 = _add_commit(repo_dir, "v2\n", "commit 2")
        assert head2 != head1

        res2 = subprocess.run(
            [
                "powershell", "-ExecutionPolicy", "Bypass", "-File", str(BACKUP_PS1),
                "-RepoDir", str(repo_dir),
                "-BackupDirE", str(dir_e),
                "-BackupDirC", str(dir_c),
                "-SkipOneDrive",
            ],
            capture_output=True, text=True, check=False,
        )
        assert res2.returncode == 0, f"backup.ps1 failed on commit 2:\n{res2.stdout}\n{res2.stderr}"
        bundles_2 = sorted(dir_e.glob("modbus-ids_*.bundle"))
        assert len(bundles_2) == 2

        from scripts.verify_bundle import compute_sha256
        assert compute_sha256(bundles_2[0]) != compute_sha256(bundles_2[1])


def test_verify_bundle_fails_on_head_mismatch():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        repo_dir = tmp_path / "repo"
        dir_e = tmp_path / "backups_e"
        dir_e.mkdir()

        _init_temp_repo(repo_dir)
        stale_bundle = dir_e / "modbus-ids_20260101_000001.bundle"
        subprocess.run(
            ["git", "-C", str(repo_dir), "bundle", "create", str(stale_bundle), "--all"],
            check=True, capture_output=True,
        )
        _add_commit(repo_dir, "v2\n", "commit 2")

        res = subprocess.run(
            ["python", str(VERIFY_PY), "--repo", str(repo_dir), "--bundle", str(stale_bundle), "--backup-dir", str(dir_e)],
            capture_output=True, text=True, check=False,
        )
        assert res.returncode != 0
        assert "FAIL: bundle ref mismatch" in res.stdout


def test_verify_bundle_fails_on_duplicate_sha256_when_head_changed():
    with tempfile.TemporaryDirectory() as tmp:
        tmp_path = Path(tmp)
        repo_dir = tmp_path / "repo"
        dir_e = tmp_path / "backups_e"
        dir_e.mkdir()

        _init_temp_repo(repo_dir)
        bundle_a = dir_e / "modbus-ids_20260101_000001.bundle"
        subprocess.run(
            ["git", "-C", str(repo_dir), "bundle", "create", str(bundle_a), "--all"],
            check=True, capture_output=True,
        )
        _add_commit(repo_dir, "v2\n", "commit 2")
        bundle_b = dir_e / "modbus-ids_20260101_000002.bundle"
        shutil.copy2(bundle_a, bundle_b)

        res = subprocess.run(
            ["python", str(VERIFY_PY), "--repo", str(repo_dir), "--bundle", str(bundle_b), "--backup-dir", str(dir_e)],
            capture_output=True, text=True, check=False,
        )
        assert res.returncode != 0
        assert "FAIL: duplicate bundle SHA256" in res.stdout
        assert "FAIL: bundle ref mismatch" in res.stdout
