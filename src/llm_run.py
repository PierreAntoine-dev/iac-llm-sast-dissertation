"""Run the LLMs on Terraform files and record every answer with its metadata. Version of 8 Dec 2026.

One prompt per file, zero-shot, JSON schema imposed, thinking on, developer sampling settings
(DeepSeek top_k = Ollama default 40, now sent explicitly), one result file per call (never
overwritten), one line of metadata per call in calls.jsonl. Prints metrics only, never the findings.
The prompt is read from a text file (--prompt, default configs/prompt_frozen.txt = V1); it must
contain the placeholders {name} and {code}; its SHA-256 is recorded in every call's metadata.
The "hallucinated" count printed here is a raw check before normalisation (no prefix, copy-index
or attribute rules); the reported count of unknown addresses comes from src/normalise.py.
"""
import argparse, hashlib, json, re, subprocess, time, urllib.request
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OLLAMA = "http://localhost:11434"

SETTINGS = {
    "gemma4:12b":      {"temperature": 1.0, "top_p": 0.95, "top_k": 64, "num_ctx": 32768, "num_predict": 16384},
    "deepseek-r1:14b": {"temperature": 0.6, "top_p": 0.95, "top_k": 40, "num_ctx": 16384, "num_predict": 8192},
}
CATEGORIES = ["admin_by_default", "encryption_in_transit", "encryption_at_rest", "access_policy",
              "logging_monitoring", "ip_address_binding", "hardcoded_secret", "outdated_feature",
              "outside_taxonomy"]
SCHEMA = {
    "type": "object",
    "properties": {"findings": {"type": "array", "items": {
        "type": "object",
        "properties": {"address": {"type": "string"}, "category": {"type": "string", "enum": CATEGORIES},
                       "line": {"type": "integer"}, "explanation": {"type": "string"}},
        "required": ["address", "category", "line", "explanation"]}}},
    "required": ["findings"],
}
DEFAULT_PROMPT = "configs/prompt_frozen.txt"   # V1, frozen 18 Nov 2026 (SHA-256 733727120dce...)

BLOCK = re.compile(r'^\s*(resource|data)\s+"?([\w-]+)"?\s+"?([\w-]+)"?|^\s*provider\s+"?([\w-]+)"?', re.M)

def blocks_in(text):
    out = set()
    for m in BLOCK.finditer(text):
        if m.group(4): out.add(f"provider.{m.group(4)}")
        elif m.group(1) == "data": out.add(f"data.{m.group(2)}.{m.group(3)}")
        else: out.add(f"{m.group(2)}.{m.group(3)}")
    return out

def post(path, body, timeout=3600):
    req = urllib.request.Request(OLLAMA + path, data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    return json.load(urllib.request.urlopen(req, timeout=timeout))

def model_digest(model):
    tags = json.load(urllib.request.urlopen(OLLAMA + "/api/tags"))
    return next((m["digest"] for m in tags["models"] if m["name"] == model), None)

def gpu_now():
    mem = subprocess.run(["nvidia-smi", "--query-gpu=memory.used", "--format=csv,noheader"], capture_output=True, text=True).stdout.strip()
    ps = subprocess.run(["ollama", "ps"], capture_output=True, text=True).stdout.strip().splitlines()
    return mem, (ps[-1].split()[4:7] if len(ps) > 1 else [])

def call(model, opts, seed, prompt):
    body = {"model": model, "prompt": prompt, "stream": False, "think": True, "format": SCHEMA,
            "keep_alive": 0, "options": dict(opts, seed=seed)}
    t = time.time(); r = post("/api/generate", body); r["_seconds"] = round(time.time() - t, 1)
    return r

def check(r, known):
    try:
        data = json.loads(r.get("response") or "")
        findings = data["findings"]; ok = isinstance(findings, list)
    except Exception:
        return "invalid_json", 0, 0, 0
    bad = [f for f in findings if not isinstance(f, dict) or f.get("category") not in CATEGORIES or "address" not in f]
    addr = [f.get("address", "").strip() for f in findings if isinstance(f, dict)]
    modules = [x for x in addr if x.startswith("module.")]
    halluc = [x for x in addr if x not in known and not x.startswith("module.")]
    return ("valid" if ok and not bad else "schema_error"), len(findings), len(halluc), len(modules)

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run-id", required=True); ap.add_argument("--models", nargs="+", required=True)
    ap.add_argument("--seeds", nargs="+", type=int, required=True); ap.add_argument("--files", nargs="+", required=True)
    ap.add_argument("--repeat", type=int, default=1)
    ap.add_argument("--prompt", default=DEFAULT_PROMPT, help="prompt text file (default: frozen V1)")
    a = ap.parse_args()
    prompt_path = Path(a.prompt) if Path(a.prompt).is_absolute() else ROOT / a.prompt
    template = prompt_path.read_text(encoding="utf-8")
    if "{name}" not in template or "{code}" not in template:
        raise SystemExit(f"prompt file {a.prompt} must contain {{name}} and {{code}}")
    prompt_sha = hashlib.sha256(template.encode()).hexdigest()
    print(f"prompt: {a.prompt} sha256 {prompt_sha}", flush=True)
    files = []
    for f in a.files:
        if f.startswith("@"):
            base, lst = f[1:].split(":", 1)
            files += [f"{base}/{x.strip()}" for x in Path(lst).read_text().splitlines() if x.strip()]
        else:
            files.append(f)
    out = ROOT / "results" / "raw" / "llm" / a.run_id; out.mkdir(parents=True, exist_ok=True)
    log = open(out / "calls.jsonl", "a")
    for model in a.models:
        digest = model_digest(model)
        for f in files:
            path = (ROOT / f); text = path.read_text()
            code = "\n".join(f"{i:4d}| {l}" for i, l in enumerate(text.splitlines(), 1))
            prompt = template.format(name=path.name, code=code)
            known = blocks_in(text)
            if not known:
                print(f"skip (no resource/data/provider block) {f}"); continue
            for seed in a.seeds:
                for rep in range(1, a.repeat + 1):
                    stem = f"{model.replace(':', '_')}__{f.replace('/', '__')}__s{seed}__r{rep}"
                    if (out / f"{stem}.json").exists():
                        print(f"skip (exists) {stem}"); continue
                    opts = dict(SETTINGS[model]); attempt = 1
                    r = call(model, opts, seed, prompt)
                    if r.get("done_reason") == "length":
                        opts = dict(opts, num_ctx=opts["num_ctx"] * 2, num_predict=opts["num_predict"] * 2); attempt = 2
                        r = call(model, opts, seed, prompt)
                    status, n, halluc, mods = check(r, known)
                    mem, proc = gpu_now()
                    meta = {"time": datetime.now(timezone.utc).isoformat(), "run_id": a.run_id, "model": model,
                            "model_digest": digest, "file": f, "file_sha256": hashlib.sha256(text.encode()).hexdigest(),
                            "prompt_file": a.prompt, "prompt_sha256": prompt_sha, "seed": seed, "repeat": rep,
                            "attempt": attempt, "options": opts, "done_reason": r.get("done_reason"),
                            "prompt_tokens": r.get("prompt_eval_count"), "output_tokens": r.get("eval_count"),
                            "seconds": r["_seconds"], "thinking_chars": len(r.get("thinking") or ""),
                            "empty_thinking": not (r.get("thinking") or "").strip(), "status": status,
                            "findings": n, "hallucinated_addresses": halluc, "module_addresses": mods,
                            "load_seconds": round((r.get("load_duration") or 0) / 1e9, 1), "gpu_memory_used": mem, "processor": proc,
                            "response_sha256": hashlib.sha256((r.get("response") or "").encode()).hexdigest()}
                    (out / f"{stem}.json").write_text(json.dumps({"meta": meta, "raw": r}, indent=1))
                    log.write(json.dumps(meta) + "\n"); log.flush()
                    tot = (meta["prompt_tokens"] or 0) + (meta["output_tokens"] or 0)
                    print(f"{model:16} {f.split('/')[-1]:14} s{seed} r{rep} try{attempt} {str(meta['done_reason']):6} "
                          f"tokens {meta['prompt_tokens']}+{meta['output_tokens']}={tot}/{opts['num_ctx']} "
                          f"think {meta['thinking_chars']:6} {status:12} n={n:3} halluc={halluc} mod={mods} load={meta['load_seconds']}s "
                          f"{meta['seconds']:6}s GPU {mem} {' '.join(proc)}", flush=True)

if __name__ == "__main__":
    main()
