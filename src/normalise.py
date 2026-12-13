#!/usr/bin/env python3
"""Normaliser: scanner alerts and LLM findings -> keys (file, address, category). Version of 8 Dec 2026.

Keys: file = path relative to the corpus folder; address = type.name | data.type.name |
provider.name | variable.name, taken from our own parser of the .tf file (top-level blocks,
line ranges), never from the tool; category = Verdet et al. category (snake_case) or outside_taxonomy.
LLM addresses (in this order): leading "resource." removed; "var." -> "variable."; copy index
removed ([0], ["a"]); module.* kept apart; a known block + attribute cut back to the block;
anything else = "unknown:" (false positive); anonymised names translated back.

Usage (from the project root):
  python3 src/normalise.py sast --corpus terragoat_aws --run final [--mapping configs/rule_to_category.csv]
  python3 src/normalise.py llm --run calib1 [--show]     (--show only allowed on cloudgoat_dev)
Prints counts only; findings of the test corpora are never printed.
"""
import argparse, csv, glob, json, os, re, sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
TOP = re.compile(r'^(resource|data|provider|module|variable|output|locals|terraform)\b')
CATS = {"admin_by_default", "encryption_in_transit", "encryption_at_rest", "access_policy",
        "logging_monitoring", "ip_address_binding", "hardcoded_secret", "outdated_feature",
        "outside_taxonomy"}
ALIAS = {"hard_coded_secret": "hardcoded_secret", "hard_coded_secrets": "hardcoded_secret",
         "hardcoded_secrets": "hardcoded_secret", "logging_and_monitoring": "logging_monitoring",
         "logging": "logging_monitoring", "outside": "outside_taxonomy",
         "ip_binding": "ip_address_binding"}
DUPS = set()          # (file, address) seen twice in one file (e.g. two provider "aws" blocks)


# ---------- parser ----------
def blocks(path):
    """Top-level blocks: list of (start, end, kind, address or None); lines 1-based."""
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    found = []
    for i, l in enumerate(lines, 1):
        m = TOP.match(l)
        if not m:
            continue
        kind = m.group(1)
        labels = [x.strip('"') for x in l[m.end():].split("{")[0].split()]
        addr = None
        if kind == "resource" and len(labels) >= 2:
            addr = f"{labels[0]}.{labels[1]}"
        elif kind == "data" and len(labels) >= 2:
            addr = f"data.{labels[0]}.{labels[1]}"
        elif kind == "provider" and labels:
            addr = f"provider.{labels[0]}"
        elif kind == "variable" and labels:
            addr = f"variable.{labels[0]}"
        found.append([i, None, kind, addr])
    for j, b in enumerate(found):
        b[1] = found[j + 1][0] - 1 if j + 1 < len(found) else len(lines)
    seen = set()
    for b in found:
        if b[3] and b[3] in seen:
            DUPS.add((path, b[3]))
        seen.add(b[3])
    return [tuple(b) for b in found]


def find_block(bl, line):
    for b in bl:
        if b[0] <= line <= b[1]:
            return b
    return None


# ---------- helpers ----------
def norm_rule(r):
    return re.sub(r'^AVD-', '', (r or "").strip())


def norm_cat(c):
    c = re.sub(r'[^a-z]+', '_', (c or "").strip().lower()).strip('_')
    return ALIAS.get(c, c)


def load_mapping(path):
    with open(path, newline="", encoding="utf-8") as f:
        r = csv.DictReader(f)
        cols = r.fieldnames or []
        low = {c.lower(): c for c in cols}
        rid = next((low[c] for c in ("rule", "rule_id", "check_id", "id") if c in low), None)
        cat = low.get("category") or next((c for c in cols if "category" in c.lower()), None)
        if not rid or not cat:
            sys.exit(f"Mapping columns not recognised: {cols}")
        mp = {norm_rule(row[rid]): norm_cat(row[cat]) for row in r}
    bad = sorted({c for c in mp.values() if c not in CATS})
    print(f"mapping: {len(mp)} rules (columns '{rid}', '{cat}')")
    if bad:
        sys.exit(f"Unknown category values after normalisation: {bad}")
    return mp


def corpus_paths(key, source_dir=None):
    man = json.load(open(os.path.join(ROOT, "configs", "corpora_manifest.json")))
    man = man.get("corpora", man)
    root = os.path.normpath(os.path.join(ROOT, source_dir)) if source_dir else os.path.join(ROOT, "corpora", key)
    scan_dir = os.path.normpath(os.path.join(root, man[key].get("scan_subdir", "")))
    index = sorted(os.path.relpath(p, root) for p in glob.glob(os.path.join(root, "**", "*.tf"), recursive=True))
    return root, scan_dir, index


def resolve(p, scan_dir, root, index):
    cands = [p] if os.path.isabs(p) else []
    cands += [os.path.join(scan_dir, p.lstrip("/")), os.path.join(root, p.lstrip("/"))]
    for c in cands:
        c = os.path.normpath(c)
        if os.path.isfile(c) and c.startswith(root + os.sep):
            return os.path.relpath(c, root)
    s = p.lstrip("/")
    while s.startswith("../"):
        s = s[3:]
    hits = [f for f in index if f == s or f.endswith("/" + s)]
    return hits[0] if len(hits) == 1 else None


def tool_tail(res):
    res = re.sub(r'\[[^\]]*\]', '', res or "")
    return re.sub(r'^(module\.[\w-]+\.)+', '', res)


# ---------- scanners ----------
def checkov_alerts(path):
    d = json.load(open(path))
    for rep in (d if isinstance(d, list) else [d]):
        for c in rep.get("results", {}).get("failed_checks", []):
            yield dict(rule=c["check_id"], path=c.get("file_abs_path") or c["file_path"],
                       line=(c.get("file_line_range") or [0])[0], resource=c.get("resource", ""))


def trivy_alerts(path):
    d = json.load(open(path))
    for res in d.get("Results") or []:
        t = res.get("Target", "")
        for m in res.get("Misconfigurations") or []:
            if m.get("Status", "FAIL") != "FAIL":
                continue
            cm = m.get("CauseMetadata") or {}
            yield dict(rule=m.get("AVDID") or m.get("ID"), path=t,
                       line=cm.get("StartLine") or 0, resource=cm.get("Resource", ""))
        for s in res.get("Secrets") or []:
            yield dict(rule=s.get("RuleID"), path=t, line=s.get("StartLine") or 0, resource="")


def run_sast(a):
    mapping = load_mapping(os.path.join(ROOT, a.mapping))
    root, scan_dir, index = corpus_paths(a.corpus, a.source_dir)
    base = os.path.join(ROOT, "results", "raw", "sast", a.corpus, a.run)
    out_dir = os.path.join(ROOT, "results", "normalised", a.corpus, a.run)
    os.makedirs(out_dir, exist_ok=True)
    for tool, fn, rel_json in (("checkov", checkov_alerts, "checkov/results_json.json"),
                               ("trivy", trivy_alerts, "trivy/trivy.json")):
        keys = defaultdict(lambda: {"rules": set(), "lines": set(), "n": 0})
        st, cache, examples = Counter(), {}, defaultdict(list)
        for al in fn(os.path.join(base, rel_json)):
            st["alerts"] += 1
            rule = norm_rule(al["rule"])
            cat = mapping.get(rule)
            if cat is None:
                st["rule not in mapping"] += 1
                examples["rule not in mapping"].append(rule)
                continue
            rel = resolve(al["path"], scan_dir, root, index)
            if rel is None:
                st["file not resolved"] += 1
                examples["file not resolved"].append(al["path"])
                continue
            if rel not in cache:
                cache[rel] = blocks(os.path.join(root, rel))
            b = find_block(cache[rel], al["line"])
            if not b or not b[3]:
                st["not in a resource/data/provider block"] += 1
                examples["not in a resource/data/provider block"].append(f"{rule} {rel} L{al['line']} ({b[2] if b else 'no block'})")
                continue
            tail = tool_tail(al["resource"])
            if tail and "." in tail and not re.fullmatch(r'[0-9a-f]{40}', tail) \
                    and not re.fullmatch(r'module\.[\w-]+', tail) \
                    and b[3] not in (tail, "data." + tail, "provider." + tail.split(".")[0]):
                st["tool address differs from parser"] += 1
                examples["tool address differs from parser"].append(f"{rule} {rel}: tool {al['resource']} / parser {b[3]}")
            k = keys[(rel, b[3], cat)]
            k["rules"].add(rule); k["lines"].add(al["line"]); k["n"] += 1
        with open(os.path.join(out_dir, f"{tool}.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["corpus", "file", "address", "category", "rules", "alerts"])
            for (rel, addr, cat), v in sorted(keys.items()):
                w.writerow([a.corpus, rel, addr, cat, ";".join(sorted(v["rules"])), v["n"]])
        cats = Counter(c for (_, _, c) in keys)
        intax = sum(n for c, n in cats.items() if c != "outside_taxonomy")
        print(f"\n== {a.corpus} / {tool}: {st['alerts']} alerts -> {len(keys)} keys "
              f"({intax} in the 8 categories, {cats['outside_taxonomy']} outside taxonomy)")
        for c in sorted(CATS):
            if cats[c]:
                print(f"   {c}: {cats[c]}")
        for s, n in st.items():
            if s != "alerts":
                print(f"   ! {s}: {n}   e.g. {examples[s][:4]}")
    for p, addr in sorted(DUPS):
        print(f"   ! same address twice in one file: {os.path.relpath(p, root)} {addr}")
    print(f"\nwritten: {os.path.relpath(out_dir, ROOT)}/checkov.csv, trivy.csv")


# ---------- LLMs ----------
def name_back(corpus, d, _cache={}):
    if corpus not in _cache:
        _cache[corpus] = json.load(open(os.path.join(ROOT, "corpora_anon", f"{corpus}.name_map.json")))
    nm = _cache[corpus]
    back = {v: k for k, v in nm["blocks"].get(d, {}).items()}
    back.update({f"variable.{v}": f"variable.{k}" for k, v in nm["variables"].get(d, {}).items()})
    return back


FN = re.compile(r'^(?P<model>.+?)__(?P<file>.+)__s(?P<seed>\d+)__r(?P<rep>\d+)\.json$')


def run_llm(a):
    run_dir = os.path.join(ROOT, "results", "raw", "llm", a.run)
    per = defaultdict(lambda: defaultdict(set))       # (model, corpus, rel) -> seed -> {(addr, cat)}
    modules = defaultdict(list)
    st = defaultdict(Counter)
    for fp in sorted(glob.glob(os.path.join(run_dir, "*.json"))):
        m = FN.match(os.path.basename(fp))
        if not m:
            continue
        model, parts, seed = m["model"], m["file"].split("__"), int(m["seed"])
        if parts[0] not in ("corpora", "corpora_anon") or len(parts) < 3:
            st[model]["file name not understood"] += 1
            continue
        corpus, rel = parts[1], "/".join(parts[2:])
        addrs = {b[3] for b in blocks(os.path.join(ROOT, parts[0], corpus, rel)) if b[3]}
        back = name_back(corpus, os.path.dirname(rel)) if parts[0] == "corpora_anon" else {}
        cell = per[(model, corpus, rel)]
        cell[seed]
        try:
            findings = json.loads(json.load(open(fp))["raw"]["response"])["findings"]
        except Exception:
            st[model]["invalid answer"] += 1
            continue
        st[model]["valid answers"] += 1
        for f in findings:
            st[model]["findings"] += 1
            ad, cat = str(f.get("address", "")).strip(), f.get("category", "")
            if cat not in CATS:
                st[model]["category not in schema"] += 1
            if ad.startswith("resource."):
                ad = ad[len("resource."):]
                st[model]["'resource.' prefix removed"] += 1
            if ad.startswith("var."):
                ad = "variable." + ad[len("var."):]
                st[model]["'var.' changed to 'variable.'"] += 1
            no_index = re.sub(r'\[[^\]]*\]', '', ad)          # copy index: aws_instance.web[0] -> aws_instance.web
            if no_index != ad:
                ad = no_index
                st[model]["copy index removed"] += 1
            if ad.startswith("module."):
                st[model]["module address (apart)"] += 1
                modules[model].append((corpus, rel, ad, cat, seed))
                continue
            if ad not in addrs:
                parent = [x for x in addrs if ad.startswith(x + ".")]
                if len(parent) == 1:
                    ad = parent[0]
                    st[model]["attribute suffix removed"] += 1
            if ad not in addrs:
                st[model]["unknown address (counted FP)"] += 1
                ad = "unknown:" + ad
            if ad in back:
                ad = back[ad]
                st[model]["anonymised name translated back"] += 1
            cell[seed].add((ad, cat))
    out_dir = os.path.join(ROOT, "results", "normalised", "llm", a.run)
    os.makedirs(out_dir, exist_ok=True)
    for model in sorted(st):
        rows, spread, short = [], Counter(), 0
        for (mo, corpus, rel), seeds in sorted(per.items()):
            if mo != model:
                continue
            if len(seeds) < 3:
                short += 1
            cnt = Counter(k for s in seeds.values() for k in s)
            for s, ks in seeds.items():
                spread[s] += len(ks)
            for (ad, cat), n in sorted(cnt.items()):
                found_in = sorted(s for s, ks in seeds.items() if (ad, cat) in ks)
                rows.append([corpus, rel, ad, cat, ";".join(map(str, found_in)), int(n >= 2)])
        with open(os.path.join(out_dir, f"{model}.csv"), "w", newline="") as f:
            w = csv.writer(f)
            w.writerow(["corpus", "file", "address", "category", "seeds", "majority"])
            w.writerows(rows)
        maj = sum(r[5] for r in rows)
        print(f"\n== {a.run} / {model}: union {len(rows)} keys, majority (2 of 3) {maj}; "
              f"keys per seed {dict(sorted(spread.items()))}")
        for s, n in st[model].items():
            print(f"   {s}: {n}")
        if short:
            print(f"   ! files with fewer than 3 seeds: {short}")
        if a.show:
            for r in rows:
                if r[0] == "cloudgoat_dev":
                    print("   " + " | ".join(map(str, r)))
            if any(r[0] != "cloudgoat_dev" for r in rows):
                print("   (keys of the test corpora not shown)")
    print(f"\nwritten: {os.path.relpath(out_dir, ROOT)}/<model>.csv")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    sp = p.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("sast")
    s.add_argument("--corpus", required=True)
    s.add_argument("--run", required=True)
    s.add_argument("--mapping", default="configs/rule_to_category.csv")
    s.add_argument("--source-dir")
    l = sp.add_parser("llm")
    l.add_argument("--run", required=True)
    l.add_argument("--show", action="store_true")
    a = p.parse_args()
    run_sast(a) if a.cmd == "sast" else run_llm(a)