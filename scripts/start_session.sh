# Session start. Use: msc   (= source <project folder>/scripts/start_session.sh)
# v2 (12 Dec 2026): the project folder is found from this script's location (same file in the
# development environment and in the clone); findrule uses configs/rule_to_category.csv when it exists.
# Models: $HOME/.ollama/models only (copy used by every recorded run). Never the systemd service.
PROJ="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "$PROJ" || return 1
source .venv/bin/activate
export OLLAMA_MODELS="$HOME/.ollama/models"
EXP_GEMMA=6114515d63c1; EXP_DS=c333b7232bdb
if ! ollama list >/dev/null 2>&1; then
  nohup ollama serve > "$HOME/ollama_serve.log" 2>&1 &
  for i in $(seq 1 20); do ollama list >/dev/null 2>&1 && break; sleep 1; done
fi
ok=1
check() { if [ "$2" = "$3" ]; then echo "  OK   $1: $2"; else echo "  STOP $1: got '$2', expected '$3'"; ok=0; fi; }
echo "== session check"
check "GPU" "$(nvidia-smi --query-gpu=name --format=csv,noheader 2>/dev/null)" "NVIDIA GeForce RTX 5080 Laptop GPU"
check "Ollama" "$(ollama --version 2>/dev/null | grep -oE '[0-9]+\.[0-9]+\.[0-9]+' | tail -1)" "0.40.10"
check "gemma4:12b" "$(ollama list | awk '$1=="gemma4:12b"{print $2}')" "$EXP_GEMMA"
check "deepseek-r1:14b" "$(ollama list | awk '$1=="deepseek-r1:14b"{print $2}')" "$EXP_DS"
check "Checkov" "$(checkov --version 2>/dev/null)" "3.3.30"
check "Trivy" "$(trivy --version 2>/dev/null | awk 'NR==1{print $2}')" "0.76.1"
check "models folder" "$OLLAMA_MODELS" "$HOME/.ollama/models"
[ $ok = 1 ] && echo "== READY" || echo "== NOT READY: run nothing, paste this output to Claude"
showblock() { python3 "$PROJ/scripts/showblock.py" "$@"; }
findrule() { local m="$PROJ/configs/rule_to_category.csv"; [ -f "$m" ] || m="$PROJ/configs/rule_to_category_draft2.csv"; grep -i "$1" "$m" | grep -i "${2:-.}" | cut -d, -f1-4 | sort -u; }
