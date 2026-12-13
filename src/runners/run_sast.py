"""Run Checkov and Trivy on a corpus and save the raw output (not versioned).

Per-corpus options come from configs/corpora_manifest.json:
  scan_subdir  folder to scan inside the corpus (default: the corpus folder)
  var_file     Terraform variables file passed to both tools (path relative to the project root)
Both tools get the same options on every corpus; Checkov runs the terraform and secrets frameworks.
"""
import argparse
import hashlib
import json
import subprocess
import sys
import time
from datetime import datetime, timezone

from src.download_corpora import CORPORA_DIR, LOCKFILE, MANIFEST, ROOT, compare, hash_corpus

RAW_DIR = ROOT / "results" / "raw" / "sast"


def tool_version(cmd):
    proc = subprocess.run(cmd, capture_output=True, text=True)
    return (proc.stdout or proc.stderr).strip()


def run(cmd, log_path, ok_codes):
    """Run one command, save its output in a log file, return a summary."""
    start = time.monotonic()
    proc = subprocess.run(cmd, capture_output=True, text=True)
    log_path.write_text(
        f"$ {' '.join(cmd)}\n\n--- stdout ---\n{proc.stdout}\n--- stderr ---\n{proc.stderr}"
    )
    return {
        "command": cmd,
        "exit_code": proc.returncode,
        "ok": proc.returncode in ok_codes,
        "seconds": round(time.monotonic() - start, 2),
    }


def run_checkov(scan_dir, out_dir, var_file):
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = ["checkov", "-d", str(scan_dir),
           "--framework", "terraform", "secrets",
           "--download-external-modules", "false",
           "--skip-download",
           "-o", "json", "--output-file-path", str(out_dir)]
    if var_file:
        cmd += ["--var-file", str(var_file)]
    return run(cmd, out_dir / "run.log", ok_codes={0, 1})  # 1 = findings reported


def run_trivy(scan_dir, out_dir, var_file):
    out_dir.mkdir(parents=True, exist_ok=True)
    cmd = ["trivy", "fs", "--scanners", "misconfig,secret",
           "--tf-exclude-downloaded-modules",
           "--skip-check-update",
           "--format", "json", "--output", str(out_dir / "trivy.json")]
    if var_file:
        cmd += ["--tf-vars", str(var_file)]
    cmd.append(str(scan_dir))
    return run(cmd, out_dir / "run.log", ok_codes={0})


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--corpus", default="terragoat_aws")
    ap.add_argument("--run-id", default=datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
    ap.add_argument("--tools", nargs="+", default=["checkov", "trivy"],
                    choices=["checkov", "trivy"])
    ap.add_argument("--no-var-file", action="store_true",
                    help="check only: ignore the corpus var_file (never for scored runs)")
    ap.add_argument("--source-dir", help="copy of the corpus to scan, relative to the project root (e.g. corpora_anon/sadcloud); lockfile check skipped")
    args = ap.parse_args()

    spec = json.loads(MANIFEST.read_text())["corpora"].get(args.corpus)
    if spec is None:
        print(f"{args.corpus}: not in {MANIFEST.relative_to(ROOT)}. Stop.")
        return 2
    corpus_dir = (ROOT / args.source_dir) if args.source_dir else CORPORA_DIR / args.corpus
    scan_dir = corpus_dir / spec.get("scan_subdir", "")
    var_file = None if args.no_var_file or "var_file" not in spec else ROOT / spec["var_file"]
    if var_file and not var_file.exists():
        print(f"{var_file} not found. Stop.")
        return 2

    # 1. The corpus must match the lockfile before any scan.
    lock = json.loads(LOCKFILE.read_text())
    if args.corpus not in lock:
        print(f"{args.corpus}: no lock entry. Stop.")
        return 2
    current = hash_corpus(args.corpus)
    problems = [] if args.source_dir else compare(current, lock[args.corpus])
    if problems:
        print(f"{args.corpus}: corpus does not match the lockfile. Stop.")
        for p in problems:
            print(f"  {p}")
        return 2

    # 2. Never overwrite an old run.
    base = RAW_DIR / args.corpus / args.run_id
    if base.exists():
        print(f"{base} already exists. Use another --run-id.")
        return 2
    base.mkdir(parents=True)

    # 3. Run the tools.
    meta = {
        "run_id": args.run_id,
        "source_dir": args.source_dir,
        "corpus": args.corpus,
        "files_verified": len(current),
        "scan_dir": scan_dir.relative_to(ROOT).as_posix(),
        "var_file": None if var_file is None else {
            "path": var_file.relative_to(ROOT).as_posix(),
            "sha256": hashlib.sha256(var_file.read_bytes()).hexdigest(),
            "content": var_file.read_text(),
        },
        "started_at": datetime.now(timezone.utc).isoformat(),
        "versions": {},
        "runs": {},
    }
    failed = False
    if "checkov" in args.tools:
        meta["versions"]["checkov"] = tool_version(["checkov", "--version"])
        meta["runs"]["checkov"] = run_checkov(scan_dir, base / "checkov", var_file)
    if "trivy" in args.tools:
        meta["versions"]["trivy"] = tool_version(["trivy", "--version"])
        meta["runs"]["trivy"] = run_trivy(scan_dir, base / "trivy", var_file)

    for name, r in meta["runs"].items():
        status = "OK" if r["ok"] else "FAILED"
        print(f"{name}: {status} (exit code {r['exit_code']}, {r['seconds']} s)")
        failed = failed or not r["ok"]

    (base / "run_meta.json").write_text(json.dumps(meta, indent=2) + "\n")
    print(f"saved in {base.relative_to(ROOT)}")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
