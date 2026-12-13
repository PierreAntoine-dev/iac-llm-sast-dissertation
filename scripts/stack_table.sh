#!/usr/bin/env bash
# stack_table.sh - read-only table of the technical stack used by the study.
# Every value is read on the machine (nothing typed by hand). It changes nothing.
# Usage (from the repository root):  bash scripts/stack_table.sh [output folder]
# Default output folder: env_reports/ (not versioned). Writes stack_table_<date>.tsv and .html.
# Ollama is started temporarily with the models of $HOME/.ollama/models if no server is running,
# and stopped again at the end.
set -u
OUT_DIR="${1:-env_reports}"
mkdir -p "$OUT_DIR"
DAY="$(date +%F)"
T="$OUT_DIR/stack_table_$DAY.tsv"
H="$OUT_DIR/stack_table_$DAY.html"

SRV=""
if ! curl -s localhost:11434/api/version >/dev/null 2>&1; then
  OLLAMA_MODELS="$HOME/.ollama/models" nohup ollama serve >/tmp/ollama_stack_table.log 2>&1 &
  SRV=$!
  for i in $(seq 1 20); do curl -s localhost:11434/api/version >/dev/null 2>&1 && break; sleep 1; done
fi

WIN=$( (cd /mnt/c && cmd.exe /c ver) 2>/dev/null | tr -d '\r' | grep -oE '[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+')
WSLV=$(wslinfo --wsl-version 2>/dev/null || echo n/a)
CPU=$(grep -m1 'model name' /proc/cpuinfo | cut -d: -f2 | sed 's/^ //')
RAM=$(free -g | awk '/Mem:/{print $2" GiB"}')
GPU=$(nvidia-smi --query-gpu=name --format=csv,noheader)
MEM=$(nvidia-smi --query-gpu=memory.total --format=csv,noheader)
DRV=$(nvidia-smi --query-gpu=driver_version --format=csv,noheader)
CUDA=$(nvidia-smi | grep -oE 'CUDA (UMD )?Version: *[0-9.]+' | awk '{print $NF}')
OS=$(. /etc/os-release; echo "$PRETTY_NAME")
KER=$(uname -r)
PY=$(python3.14 --version | cut -d' ' -f2)
GIT=$(git --version | awk '{print $3}')
CK=$(checkov --version)
CKD=$("$HOME/.local/share/pipx/venvs/checkov/bin/python" -c "import importlib.metadata as m;print('parser bc-python-hcl2 '+m.version('bc-python-hcl2')+'; secrets bc-detect-secrets '+m.version('bc-detect-secrets'))")
TV=$(trivy --version | awk '/^Version:/{print $2; exit}')
TB=$(trivy --version | awk '/Digest:/{print $2; exit}')
TD=$(trivy --version | awk '/DownloadedAt:/{print $2; exit}')
OL=$(curl -s localhost:11434/api/version | sed -E 's/.*"version":"([^"]+)".*/\1/')
mid(){ ollama list | awk -v m="$1" '$1==m{print $2}'; }
mq(){ ollama show "$1" | awk '$1=="quantization"{print $2; exit}'; }
mp(){ ollama show "$1" | awk '$1=="parameters"{print $2; exit}'; }
wd(){ python3 -c "import json,sys;d=json.load(open(sys.argv[1]));print([l['digest'] for l in d['layers'] if l['mediaType'].endswith('.model')][0])" "$HOME/.ollama/models/manifests/registry.ollama.ai/library/$1"; }
GI=$(mid gemma4:12b); GQ=$(mq gemma4:12b); GP=$(mp gemma4:12b); GW=$(wd gemma4/12b)
DI=$(mid deepseek-r1:14b); DQ=$(mq deepseek-r1:14b); DP=$(mp deepseek-r1:14b); DW=$(wd deepseek-r1/14b)
[ -n "$SRV" ] && kill "$SRV"

r(){ printf '%s\t%s\t%s\t%s\t%s\t%s\n' "$@"; }
ROWS=$(
r "Host" "Windows 11" "build $WIN" "-" "Host operating system" "not controlled from the VM"
r "Host" "WSL" "$WSLV" "-" "Virtualisation layer running the VM" "not controlled from the VM"
r "Host" "CPU" "$CPU" "-" "Scanners, pipeline scripts" "-"
r "Host" "Memory available to the VM" "$RAM" "-" "-" "-"
r "Host" "GPU" "$GPU" "driver $DRV, CUDA $CUDA, $MEM" "LLM inference" "not controlled from the VM"
r "Virtual machine" "Ubuntu (WSL2)" "$OS" "kernel $KER" "Runs the whole pipeline" "automatic updates disabled"
r "Virtual machine" "Python" "$PY" "Ubuntu package" "Pipeline scripts (normalisation, matching, metrics)" "apt hold"
r "Virtual machine" "Git" "$GIT" "noreply identity, pre-commit hook" "Version control of code and configuration" "-"
r "Static scanners" "Checkov" "$CK" "$CKD" "Static scanner (SAST), full built-in rule set" "pipx pin"
r "Static scanners" "Trivy" "$TV" "check bundle $TB (downloaded $TD)" "Static scanner (SAST), full built-in rule set" "apt hold; rule update disabled"
r "LLM runtime and models" "Ollama" "$OL" "local API, port 11434" "Local LLM runtime" "manual install, no auto-update"
r "LLM runtime and models" "gemma4:12b" "$GQ, $GP parameters" "ID $GI; weights $GW" "LLM under test" "content digest"
r "LLM runtime and models" "deepseek-r1:14b" "$DQ, $DP parameters" "ID $DI; weights $DW" "LLM under test" "content digest"
)
{ printf 'Section\tComponent\tVersion\tIdentifier\tRole in the study\tKept fixed by\n'; echo "$ROWS"; } > "$T"
echo "$ROWS" | awk -F'\t' -v d="$DAY" 'BEGIN{print "<html><head><meta charset=\"utf-8\"><style>table{border-collapse:collapse;font-family:Calibri,Arial,sans-serif;font-size:10pt}th,td{border:1px solid #808080;padding:3px 6px;vertical-align:top;text-align:left}th{background:#d9d9d9}td.s{background:#f2f2f2;font-weight:bold}td.i{word-break:break-all;font-size:9pt}</style></head><body><table><tr><th>Component</th><th>Version</th><th>Identifier</th><th>Role in the study</th><th>Kept fixed by</th></tr>"}
{if($1!=p){print "<tr><td class=\"s\" colspan=\"5\">"$1"</td></tr>";p=$1} print "<tr><td>"$2"</td><td>"$3"</td><td class=\"i\">"$4"</td><td>"$5"</td><td>"$6"</td></tr>"}
END{print "</table><p style=\"font-family:Calibri;font-size:9pt\">Table: Technical stack, values read in the virtual machine on " d ".</p></body></html>"}' > "$H"
column -t -s $'\t' "$T"
echo
echo "saved: $H"
echo "saved: $T"
