"""
scripts/verify_bundle.py

Verifies a git bundle against the live repository:
1. Parses `git show-ref --heads --tags` + `git rev-parse HEAD` from --repo.
2. Parses `git bundle list-heads <bundle>`.
3. Prints both tables and fails non-zero if any ref (heads, tags, HEAD) differs.
4. Computes SHA256 of <bundle> and checks other `*.bundle` files in --backup-dir;
   fails non-zero if <bundle> has an identical SHA256 to an older bundle whose
   recorded HEAD differs from the repo's current HEAD.
"""

import sys
import hashlib
import argparse
import subprocess
from pathlib import Path
from typing import Dict


def compute_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while chunk := f.read(65536):
            h.update(chunk)
    return h.hexdigest().upper()


def get_repo_refs(repo_dir: Path) -> Dict[str, str]:
    refs: Dict[str, str] = {}
    res_head = subprocess.run(
        ["git", "-C", str(repo_dir), "rev-parse", "HEAD"],
        capture_output=True, text=True, check=True,
    )
    refs["HEAD"] = res_head.stdout.strip()

    res_refs = subprocess.run(
        ["git", "-C", str(repo_dir), "show-ref", "--heads", "--tags"],
        capture_output=True, text=True, check=False,
    )
    if res_refs.returncode == 0:
        for line in res_refs.stdout.strip().splitlines():
            line = line.strip()
            if not line:
                continue
            sha, ref = line.split(None, 1)
            refs[ref] = sha
    elif res_refs.returncode != 1:
        raise RuntimeError(f"git show-ref failed: {res_refs.stderr}")
    return refs


def get_bundle_refs(bundle_path: Path) -> Dict[str, str]:
    res = subprocess.run(
        ["git", "bundle", "list-heads", str(bundle_path)],
        capture_output=True, text=True, check=True,
    )
    refs: Dict[str, str] = {}
    for line in res.stdout.strip().splitlines():
        line = line.strip()
        if not line:
            continue
        sha, ref = line.split(None, 1)
        refs[ref] = sha
    return refs


def verify_bundle(repo_dir: Path, bundle_path: Path, backup_dir: Path) -> int:
    if not bundle_path.is_file():
        print(f"FAIL: Bundle file not found: {bundle_path}")
        return 1

    expected = get_repo_refs(repo_dir)
    actual = get_bundle_refs(bundle_path)
    new_sha256 = compute_sha256(bundle_path)
    current_head = expected["HEAD"]

    print(f"Bundle Verification: {bundle_path.name} (SHA256={new_sha256})")
    print("Expected Repo Refs (git show-ref --heads --tags + HEAD):")
    for ref in sorted(expected):
        print(f"  {expected[ref]}  {ref}")

    print("Actual Bundle Heads (git bundle list-heads):")
    for ref in sorted(actual):
        print(f"  {actual[ref]}  {ref}")

    failed = False

    # Check duplicate SHA256 against older bundles in backup_dir when HEAD differs
    if backup_dir.is_dir():
        for other in sorted(backup_dir.glob("*.bundle")):
            if other.resolve() == bundle_path.resolve():
                continue
            old_sha256 = compute_sha256(other)
            if old_sha256 == new_sha256:
                try:
                    old_refs = get_bundle_refs(other)
                    old_head = old_refs.get("HEAD", "")
                except Exception:
                    old_head = ""
                if current_head != old_head:
                    print(
                        f"FAIL: duplicate bundle SHA256 ({new_sha256}) matches older bundle "
                        f"{other.name} (old_head={old_head}) while HEAD changed to {current_head}"
                    )
                    failed = True

    missing = sorted(set(expected) - set(actual))
    extra = sorted(set(actual) - set(expected))
    diff = sorted(r for r in (set(expected) & set(actual)) if expected[r] != actual[r])

    if missing or extra or diff:
        print(f"FAIL: bundle ref mismatch (missing={missing}, extra={extra}, diff={diff})")
        failed = True

    if failed:
        return 1

    print("OK: bundle refs match repo exactly; SHA256 check passed")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="Verify git bundle refs and SHA256 uniqueness across HEAD changes")
    parser.add_argument("--repo", required=True, help="Path to git repository")
    parser.add_argument("--bundle", required=True, help="Path to git bundle to verify")
    parser.add_argument("--backup-dir", required=True, help="Backup directory to scan for duplicate SHA256")
    args = parser.parse_args()

    return verify_bundle(
        repo_dir=Path(args.repo).resolve(),
        bundle_path=Path(args.bundle).resolve(),
        backup_dir=Path(args.backup_dir).resolve(),
    )


if __name__ == "__main__":
    sys.exit(main())
