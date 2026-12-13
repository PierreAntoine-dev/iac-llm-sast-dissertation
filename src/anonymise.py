#!/usr/bin/env python3
"""DRAFT anonymiser: copies a corpus to corpora_anon/<corpus>/ for the LLMs.

  python3 src/anonymise.py make  --corpus terragoat_aws
  python3 src/anonymise.py check --corpus terragoat_aws --orig-run draft1 --anon-run anon1

make:  removes Yor tags and comments, renames revealing block and variable names (fixed word
       list), replaces repository names in values; writes the name map next to the copy
       (corpora_anon/<corpus>.name_map.json). Prints counts and names only, never values.
check: compares the normalised scanner keys of the original and anonymised corpus (after
       translating anonymised addresses back with the name map). Any difference = stop.
"""
import argparse, csv, glob, json, os, re, shutil, sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
WORDS = re.compile(r'public|exposed|secret|insecure|vuln|open|plain|cleartext|unencrypt|disabled'
                   r'|disallowed|no_|without|allow|weak|bad', re.I)
YOR = re.compile(r'^\s*(git_commit|git_file|git_last_modified_at|git_last_modified_by|git_modifiers'
                 r'|git_org|git_repo|yor_trace)\s*=')
REPO = re.compile(r'terragoat|sadcloud|bridgecrew', re.I)
HEREDOC = re.compile(r'<<-?\s*"?([A-Za-z_]\w*)"?\s*$')
BLOCK = re.compile(r'^(resource|data)\s+"?([\w-]+)"?\s+"?([\w-]+)"?')
VARDECL = re.compile(r'^variable\s+"?([\w-]+)"?')
MODULE = re.compile(r'^module\s+"?([\w-]+)"?')


def strip_comments(line, state):
    """Remove comments outside strings. state['block'] = inside /* */. Returns new line."""
    out, i, in_str, n = [], 0, False, len(line)
    while i < n:
        c, two = line[i], line[i:i + 2]
        if state["block"]:
            if two == "*/":
                state["block"] = False; i += 2
            else:
                i += 1
            continue
        if in_str:
            out.append(c)
            if c == "\\" and i + 1 < n:
                out.append(line[i + 1]); i += 2; continue
            if c == '"':
                in_str = False
            i += 1
            continue
        if c == '"':
            in_str = True; out.append(c); i += 1; continue
        if c == "#" or two == "//":
            break
        if two == "/*":
            state["block"] = True; i += 2; continue
        out.append(c); i += 1
    return "".join(out).rstrip()


def keep_case(m):
    w = m.group(0)
    return "ACME" if w.isupper() else ("Acme" if w[0].isupper() else "acme")


def make(a):
    src = os.path.join(ROOT, "corpora", a.corpus)
    dst = os.path.join(ROOT, "corpora_anon", a.corpus)
    files = sorted(os.path.relpath(p, src) for p in glob.glob(os.path.join(src, "**", "*.tf"), recursive=True))
    texts = {f: open(os.path.join(src, f), encoding="utf-8").read().splitlines() for f in files}
    st = Counter()

    # pass 1: names to rename, per folder (a Terraform module = a folder)
    blocks, vars_ = defaultdict(dict), defaultdict(dict)
    nb, nv = Counter(), Counter()
    for f in files:
        d = os.path.dirname(f)
        for l in texts[f]:
            m = BLOCK.match(l)
            if m and WORDS.search(m.group(3)):
                nb[d] += 1
                new = f"res{nb[d]:02d}"
                pre = "data." if m.group(1) == "data" else ""
                blocks[d][f"{pre}{m.group(2)}.{m.group(3)}"] = f"{pre}{m.group(2)}.{new}"
            m = VARDECL.match(l)
            if m and WORDS.search(m.group(1)) and m.group(1) not in vars_[d]:
                nv[d] += 1
                vars_[d][m.group(1)] = f"setting_{nv[d]:02d}"

    # pass 2: transform
    for f in files:
        d = os.path.dirname(f)
        out, state, heredoc, module_dir = [], {"block": False}, None, None
        for l in texts[f]:
            line = l
            if heredoc:                                   # inside a heredoc: content, no comment removal
                if line.strip() == heredoc:
                    heredoc = None
            else:
                if YOR.match(line):
                    st["Yor tag lines removed"] += 1
                    continue
                had = line.strip() != ""
                line = strip_comments(line, state)
                if had and line.strip() == "":
                    st["comment lines removed"] += 1
                    continue
                if line != l.rstrip():
                    st["end-of-line comments removed"] += 1
                m = HEREDOC.search(line)
                if m:
                    heredoc = m.group(1)
                mm = MODULE.match(line)
                if mm:
                    module_dir = "?"                       # resolved when the source line is read
                elif module_dir and re.match(r'^\}', line):
                    module_dir = None
                elif module_dir:
                    sm = re.match(r'^\s*source\s*=\s*"([^"]+)"', line)
                    if sm:
                        module_dir = os.path.normpath(os.path.join(d, sm.group(1)))
                    else:
                        am = re.match(r'^(\s*)([\w-]+)(\s*=)', line)
                        if am and module_dir in vars_ and am.group(2) in vars_[module_dir]:
                            line = am.group(1) + vars_[module_dir][am.group(2)] + line[am.end(2):]
                            st["module arguments renamed"] += 1
            # renames apply everywhere, including heredocs and interpolations
            for old, new in blocks[d].items():
                if old.startswith("data."):
                    t, n = old.split(".")[1:]
                    line2 = re.sub(rf'^data(\s+"?){re.escape(t)}("?\s+"?){re.escape(n)}\b', rf'data\g<1>{t}\g<2>{new.split(".")[2]}', line)
                    line2 = re.sub(rf'\bdata\.{re.escape(t)}\.{re.escape(n)}(?![\w-])', new, line2)
                else:
                    t, n = old.split(".")
                    line2 = re.sub(rf'^resource(\s+"?){re.escape(t)}("?\s+"?){re.escape(n)}\b', rf'resource\g<1>{t}\g<2>{new.split(".")[1]}', line)
                    line2 = re.sub(rf'(?<![\w.-]){re.escape(t)}\.{re.escape(n)}(?![\w-])', new, line2)
                if line2 != line:
                    st["block name occurrences renamed"] += 1
                line = line2
            for old, new in vars_[d].items():
                line2 = re.sub(rf'^variable(\s+"?){re.escape(old)}\b', rf'variable\g<1>{new}', line)
                line2 = re.sub(rf'\bvar\.{re.escape(old)}(?![\w-])', f"var.{new}", line2)
                if line2 != line:
                    st["variable occurrences renamed"] += 1
                line = line2
            line2 = REPO.sub(keep_case, line)
            if line2 != line:
                st["repository names replaced"] += 1
            out.append(line2)
        if heredoc:
            sys.exit(f"{f}: heredoc {heredoc} not closed; stop")
        os.makedirs(os.path.dirname(os.path.join(dst, f)) or dst, exist_ok=True)
        open(os.path.join(dst, f), "w", encoding="utf-8").write("\n".join(out) + "\n")

    # leftovers: identifiers still containing a word of the list (names only)
    left = Counter()
    for f in files:
        body = open(os.path.join(dst, f), encoding="utf-8").read()
        if re.search(r'^(resource|data|provider)\b', body, re.M):
            for v in re.findall(r'^variable\s+"?([\w-]+)', body, re.M):
                left[f"{f}: variable {v} declared in a file sent to the LLMs (description kept)"] += 1
        for l in body.splitlines():
            for m in re.finditer(r'\b(?:local|module)\.([\w-]+)|^(?:output|locals|module)\s+"?([\w-]+)', l):
                name = m.group(1) or m.group(2)
                if name and WORDS.search(name):
                    left[f"{f}: {name}"] += 1
    name_map = {"corpus": a.corpus, "word_list": WORDS.pattern,
                "blocks": {d: m for d, m in blocks.items() if m},
                "variables": {d: m for d, m in vars_.items() if m}, "counts": dict(st)}
    json.dump(name_map, open(os.path.join(ROOT, "corpora_anon", f"{a.corpus}.name_map.json"), "w"), indent=1)
    print(f"== {a.corpus}: {len(files)} files -> corpora_anon/{a.corpus}/")
    print(f"   blocks renamed: {sum(len(m) for m in blocks.values())}; variables renamed: {sum(len(m) for m in vars_.values())}")
    for k, v in st.items():
        print(f"   {k}: {v}")
    for k in sorted(left):
        print(f"   ! to look at: {k}")
    print(f"   name map: corpora_anon/{a.corpus}.name_map.json")


def check(a):
    nm = json.load(open(os.path.join(ROOT, "corpora_anon", f"{a.corpus}.name_map.json")))
    back = {d: {v: k for k, v in m.items()} for d, m in nm["blocks"].items()}
    ok = True
    for tool in ("checkov", "trivy"):
        def load(run, translate):
            rows = set()
            with open(os.path.join(ROOT, "results", "normalised", a.corpus, run, f"{tool}.csv")) as f:
                for r in csv.DictReader(f):
                    addr = r["address"]
                    if translate:
                        addr = back.get(os.path.dirname(r["file"]), {}).get(addr, addr)
                    rows.add((r["file"], addr, r["category"], r["rules"]))
            return rows
        o, n = load(a.orig_run, False), load(a.anon_run, True)
        if o == n:
            print(f"{a.corpus} {tool}: IDENTICAL ({len(o)} keys with the same rules)")
        else:
            ok = False
            print(f"{a.corpus} {tool}: DIFFERENT")
            for r in sorted(o - n)[:10]:
                print(f"   only original:   {' | '.join(r)}")
            for r in sorted(n - o)[:10]:
                print(f"   only anonymised: {' | '.join(r)}")
    sys.exit(0 if ok else 1)


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    sp = p.add_subparsers(dest="cmd", required=True)
    m = sp.add_parser("make"); m.add_argument("--corpus", required=True)
    c = sp.add_parser("check"); c.add_argument("--corpus", required=True)
    c.add_argument("--orig-run", default="draft1"); c.add_argument("--anon-run", default="anon1")
    a = p.parse_args()
    make(a) if a.cmd == "make" else check(a)
