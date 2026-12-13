"""Download pinned corpora and verify their integrity (see configs/corpora_manifest.json)."""
import argparse
import hashlib
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
MANIFEST = ROOT / "configs" / "corpora_manifest.json"
LOCKFILE = ROOT / "configs" / "corpora_files_sha256.json"
CORPORA_DIR = ROOT / "corpora"


def sha256_of(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def fetch(name: str, spec: dict) -> None:
    """Clone the repository, check out the pinned commit, copy matching files."""
    dest = CORPORA_DIR / name
    if dest.exists():
        shutil.rmtree(dest)
    dest.mkdir(parents=True)
    with tempfile.TemporaryDirectory() as tmp:
        repo = Path(tmp) / "repo"
        subprocess.run(["git", "clone", "--quiet", spec["url"], str(repo)], check=True)
        subprocess.run(["git", "-C", str(repo), "checkout", "--quiet", spec["commit"]], check=True)
        src = repo / spec["subdir"]
        for f in sorted(src.rglob(spec["include"])):
            target = dest / f.relative_to(src)
            target.parent.mkdir(parents=True, exist_ok=True)
            shutil.copy2(f, target)


def hash_corpus(name: str) -> dict:
    """Map 'corpus/relative/path.tf' to its SHA-256 for every .tf file on disk."""
    base = CORPORA_DIR / name
    return {p.relative_to(CORPORA_DIR).as_posix(): sha256_of(p) for p in sorted(base.rglob("*.tf"))}


def compare(current: dict, expected: dict) -> list:
    problems = []
    for f in sorted(set(current) | set(expected)):
        if f not in expected:
            problems.append(f"unexpected file: {f}")
        elif f not in current:
            problems.append(f"missing file: {f}")
        elif current[f] != expected[f]:
            problems.append(f"hash mismatch: {f}")
    return problems


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--write-lock", action="store_true",
                    help="record hashes for corpora that have no lock entry yet")
    ap.add_argument("--verify-only", action="store_true",
                    help="do not download; verify the files already on disk")
    args = ap.parse_args()

    corpora = json.loads(MANIFEST.read_text())["corpora"]
    lock = json.loads(LOCKFILE.read_text()) if LOCKFILE.exists() else {}
    failed = False

    for name, spec in corpora.items():
        if not args.verify_only:
            fetch(name, spec)
        current = hash_corpus(name)

        if name not in lock:
            if args.write_lock:
                lock[name] = current
                print(f"{name}: recorded {len(current)} file hashes")
            else:
                print(f"{name}: no lock entry (run with --write-lock)")
                failed = True
            continue

        problems = compare(current, lock[name])
        if problems:
            failed = True
            print(f"{name}: FAILED")
            for p in problems:
                print(f"  {p}")
        else:
            print(f"{name}: OK ({len(current)} files match the lockfile)")

    if args.write_lock:
        LOCKFILE.write_text(json.dumps(lock, indent=2, sort_keys=True) + "\n")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
