#!/usr/bin/env bash
# env_check.sh - read-only check of the benchmark environment.
# It changes nothing: no install, no update, no file outside REPORT_DIR.
# Usage (from the repository root, .venv active):
#   bash scripts/env_check.sh [corpus_dir] [run_dir]
# Defaults: corpus_dir=corpora/terragoat_aws
#           run_dir=the newest folder in results/raw/sast/terragoat_aws/
# The report is written to env_reports/env_check_<date>.txt

CORPUS="${1:-corpora/terragoat_aws}"
RUN_DIR="${2:-$(ls -d results/raw/sast/terragoat_aws/*/ 2>/dev/null | sort -V | tail -1)}"
RUN_DIR="${RUN_DIR%/}"
REPORT_DIR="env_reports"
mkdir -p "$REPORT_DIR"
REPORT="$REPORT_DIR/env_check_$(date -u +%Y%m%dT%H%M%SZ).txt"
TMP="$(mktemp -d)"
# A dead proxy: any internet call fails, local calls (Ollama) still work.
OFFLINE=(env HTTPS_PROXY=http://127.0.0.1:9 HTTP_PROXY=http://127.0.0.1:9 \
         https_proxy=http://127.0.0.1:9 http_proxy=http://127.0.0.1:9 \
         NO_PROXY=localhost,127.0.0.1 no_proxy=localhost,127.0.0.1)

section() { printf '\n==================== %s ====================\n' "$1"; }
run()     { printf '$ %s\n' "$*"; "$@" 2>&1; printf '(exit code: %s)\n' "$?"; }

{
section "0. Report"
echo "Date (UTC): $(date -u)"
echo "Repository: $(pwd)"
echo "Corpus:     $CORPUS"
echo "Run folder: $RUN_DIR"

section "1. Operating system and hardware"
run cat /etc/os-release
run uname -a
command -v wsl.exe >/dev/null && run wsl.exe --version
run nvidia-smi --query-gpu=name,memory.total,driver_version --format=csv
run nproc
run free -h

section "2. Python and virtual environment"
echo "VIRTUAL_ENV=${VIRTUAL_ENV:-<not active>}"
run python --version
run which python
run pip --version
echo "--- pip packages (full list) ---"
pip freeze 2>&1

section "3. Scanner and tool versions"
run checkov --version
run trivy --version
run terraform version
run jq --version
run git --version
run apt-mark showhold

section "4. Trivy rule bundle and cache"
ls -la "$HOME/.cache/trivy" 2>&1
ls -la "$HOME/.cache/trivy/policy" 2>&1
find "$HOME/.cache/trivy/policy" -maxdepth 2 -name "*.json" -exec sh -c 'echo "--- $1"; cat "$1"; echo' _ {} \; 2>&1

section "5. Ollama and models"
run ollama --version
run ollama list
for m in gemma4:12b deepseek-r1:14b; do
  run ollama show "$m"
done

section "6. Repository state"
run git rev-parse HEAD
run git status --short
run git log -1 --format='%H %ad %s' --date=iso

section "7. Corpus"
echo "Number of .tf files: $(ls "$CORPUS"/*.tf 2>/dev/null | wc -l)"
echo "--- sha256 of each .tf file (fingerprint of the corpus) ---"
sha256sum "$CORPUS"/*.tf 2>&1
echo "--- resource and data blocks per file ---"
grep -cE '^\s*(resource|data)\s+"' "$CORPUS"/*.tf 2>&1
echo "--- total resource + data blocks ---"
grep -hE '^\s*(resource|data)\s+"' "$CORPUS"/*.tf | wc -l

section "8. Runner options (code)"
grep -rnE --include=*.py --exclude-dir=.venv --exclude-dir=__pycache__ \
  -e "--skip-download|--download-external-modules|--skip-check-update|--tf-exclude-downloaded-modules|--scanners|--framework" . 2>&1

section "9. Anything that adds or removes rules (expected: nothing)"
echo "--- options in code ---"
grep -rnE --include=*.py --include=*.sh --include=*.yaml --include=*.yml --include=*.toml \
  --exclude-dir=.venv --exclude-dir=__pycache__ --exclude=env_check.sh \
  -e "--external-checks-dir|--external-checks-git|--config-check|--skip-check |--skip-check\"|--check |--check\"|--skip-policy|--ignorefile|--ignore-policy" . 2>&1
echo "--- config files the tools read automatically ---"
find . -path ./.venv -prune -o \( -name ".checkov.y*ml" -o -name "trivy.yaml" -o -name ".trivyignore*" \) -print 2>&1
echo "--- suppression comments in the corpus ---"
grep -rnE "checkov:skip|trivy:ignore|tfsec:ignore" "$CORPUS" 2>&1
echo "(end of section 9)"

section "10. Baseline run: commands and metadata"
for f in "$RUN_DIR/checkov/run.log" "$RUN_DIR/trivy/run.log"; do
  echo "--- first line of $f ---"; head -1 "$f" 2>&1
done
echo "--- run_meta.json ---"
cat "$RUN_DIR/run_meta.json" 2>&1

section "11. Baseline run: results summary"
CK="$RUN_DIR/checkov/results_json.json"
TR="$RUN_DIR/trivy/trivy.json"
echo "--- Checkov summary per check type ---"
jq -c 'if type=="array" then .[] else . end | {check_type, passed: .summary.passed, failed: .summary.failed, skipped: .summary.skipped}' "$CK" 2>&1
echo "--- Checkov: failed Terraform checks, distinct resources, distinct rules ---"
jq '[.[] | select(.check_type=="terraform") | .results.failed_checks[]] | {hits: length, resources: (map(.file_path+"|"+.resource)|unique|length), rules: (map(.check_id)|unique|length)}' "$CK" 2>&1
echo "--- Trivy: misconfigurations (hits, distinct resources, distinct rules), secrets, targets ---"
jq '{hits: ([.Results[].Misconfigurations // [] | length] | add), resources: ([.Results[] | .Target as $t | (.Misconfigurations // [])[] | $t+"|"+.CauseMetadata.Resource] | unique | length), rules: ([.Results[].Misconfigurations // [] | .[].ID] | unique | length), secrets: ([.Results[].Secrets // [] | length] | add), targets: [.Results[] | .Target + " (" + .Class + ")"]}' "$TR" 2>&1
echo "--- Trivy: severity counts ---"
jq -c '[.Results[].Misconfigurations // [] | .[].Severity] | group_by(.) | map({(.[0]): length}) | add' "$TR" 2>&1
echo "--- Resources flagged by Trivy but not by Checkov (expected: none if Trivy is still inside Checkov) ---"
comm -13 <(jq -r '.[] | select(.check_type=="terraform") | .results.failed_checks[] | .resource' "$CK" | sort -u) \
         <(jq -r '.Results[].Misconfigurations // [] | .[].CauseMetadata.Resource' "$TR" | sort -u) 2>&1
echo "--- Trivy: rules skipped in the baseline run ---"
grep -c "Module will be skipped" "$RUN_DIR/trivy/run.log" 2>&1
echo "--- Trivy: findings reported on the root module target \".\" ---"
jq -c '.Results[] | select(.Target==".") | .Misconfigurations[]? | {ID, Resource: .CauseMetadata.Resource, Files: [.CauseMetadata.Occurrences[]?.Filename]}' "$TR" 2>&1

section "12. Offline test (network blocked) - same options as the baseline"
echo "--- Checkov ---"
"${OFFLINE[@]}" checkov -d "$CORPUS" --download-external-modules false --skip-download -o json > "$TMP/checkov.json" 2> "$TMP/checkov.err"
echo "exit code: $? (Checkov returns 1 when it finds failed checks; that is normal)"
jq '[.[] | select(.check_type=="terraform") | .summary.failed] | add' "$TMP/checkov.json" 2>&1
grep -iE "error|connection|timed out|proxy" "$TMP/checkov.err" | head -5
echo "--- Trivy ---"
"${OFFLINE[@]}" trivy fs --scanners misconfig,secret --tf-exclude-downloaded-modules --skip-check-update \
  --format json --output "$TMP/trivy.json" "$CORPUS" 2> "$TMP/trivy.err"
echo "exit code: $?"
jq '[.Results[].Misconfigurations // [] | length] | add' "$TMP/trivy.json" 2>&1
grep -iE "error|fail|connection|timed out|proxy|skipped" "$TMP/trivy.err" | head -5
echo "--- Ollama (local call with the blocked proxy settings) ---"
"${OFFLINE[@]}" curl -s --max-time 120 http://127.0.0.1:11434/api/tags | jq -r '.models[].name' 2>&1

section "End"
echo "Temporary files: $TMP (safe to delete)"
} > "$REPORT" 2>&1

echo "Report written to: $REPORT"
