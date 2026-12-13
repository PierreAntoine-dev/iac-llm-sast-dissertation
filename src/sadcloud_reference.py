#!/usr/bin/env python3
"""DRAFT: candidate table for the sadcloud documented reference (kept apart from the oracle).

  python3 src/sadcloud_reference.py            -> configs/sadcloud_reference_draft.csv

One row per documented finding flag (a bool variable passed to a sadcloud module):
module, flag, description, enabled by all_findings, blocks the flag controls, how it controls
them (count / for_each = block exists or not; attribute = value set through an expression),
set_by_variable, and empty columns for the author (Verdet category, in the 8 categories,
detectable in code, note). Original files only (corpora/sadcloud). Prints counts only.
"""
import csv, glob, os, re, sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
from normalise import blocks, find_block  # same parser as the keys

CORPUS = os.path.join(ROOT, "corpora", "sadcloud")
ROOT_DIR = "sadcloud"                      # folder with the root module (scan_subdir)


def variables(d):
    """variable name -> {description, type, default} for all .tf files of folder d."""
    out = {}
    for f in glob.glob(os.path.join(CORPUS, d, "*.tf")):
        cur = None
        for l in open(f, encoding="utf-8"):
            m1 = re.match(r'^variable\s+"?([\w-]+)"?\s*\{(.*)\}\s*$', l)   # one-line form
            if m1:
                v = out.setdefault(m1.group(1), {"description": "", "type": "", "default": ""})
                for k in ("description", "type", "default"):
                    mm = re.search(rf'{k}\s*=\s*("[^"]*"|\S+)', m1.group(2))
                    if mm:
                        v[k] = mm.group(1).strip('"')
                cur = None
                continue
            m = re.match(r'^variable\s+"?([\w-]+)"?', l)
            if m:
                cur = out.setdefault(m.group(1), {"description": "", "type": "", "default": ""})
                continue
            if cur is not None:
                if re.match(r'^\}', l):
                    cur = None
                    continue
                for k in ("description", "type", "default"):
                    mm = re.match(rf'^\s*{k}\s*=\s*(.+?)\s*$', l)
                    if mm:
                        cur[k] = mm.group(1).strip('"')
    return out


def module_calls():
    """[(module name, module folder, {argument: expression})] from the root module."""
    calls = []
    for f in sorted(glob.glob(os.path.join(CORPUS, ROOT_DIR, "*.tf"))):
        name, args, src = None, {}, None
        for l in open(f, encoding="utf-8"):
            m = re.match(r'^module\s+"?([\w-]+)"?', l)
            if m:
                name, args, src = m.group(1), {}, None
                continue
            if name and re.match(r'^\}', l):
                calls.append((name, src, args)); name = None
                continue
            if name:
                sm = re.match(r'^\s*source\s*=\s*"([^"]+)"', l)
                if sm:
                    src = os.path.normpath(os.path.join(ROOT_DIR, sm.group(1)))
                    continue
                am = re.match(r'^\s*([\w-]+)\s*=\s*(.+?)\s*$', l)
                if am:
                    args[am.group(1)] = am.group(2)
    return calls


def uses(d, flag):
    """Where var.<flag> is used in folder d: [(file, address, how)]."""
    res = []
    for f in sorted(glob.glob(os.path.join(CORPUS, d, "*.tf"))):
        rel = os.path.relpath(f, CORPUS)
        bl = blocks(f)
        for i, l in enumerate(open(f, encoding="utf-8"), 1):
            if re.search(rf'\bvar\.{re.escape(flag)}(?![\w-])', l):
                b = find_block(bl, i)
                addr = b[3] if b and b[3] else f"({b[2] if b else 'no block'})"
                ind = len(l) - len(l.lstrip())
                if re.match(r'^\s*count\s*=', l):
                    how = "count_absent" if re.search(r'\?\s*0\s*:', l) else "count"   # flag on -> block removed / created
                elif re.match(r'^\s*for_each\s*=', l):
                    how = "dynamic" if ind > 2 else "for_each"   # nested block content / block exists
                else:
                    how = "attribute"                   # value set through an expression
                res.append((rel, addr, how))
    return res


def main():
    root_vars = variables(ROOT_DIR)
    rows, st = [], Counter()
    for name, src, args in module_calls():
        if not src:
            st["module call without source"] += 1
            continue
        mvars = variables(src)
        for arg, expr in sorted(args.items()):
            v = mvars.get(arg, {})
            is_flag = v.get("type") == "bool" or v.get("default") in ("true", "false")
            if not is_flag:
                continue
            u = uses(src, arg)
            hows = sorted({h for _, _, h in u})
            addrs = sorted({f"{f}:{a}" for f, a, _ in u})
            desc = (root_vars.get(arg) or {}).get("description") or v.get("description", "")
            rows.append({
                "module": name, "flag": arg, "description": desc,
                "enabled_by_all_findings": int("all_findings" in expr),
                "blocks": ";".join(addrs), "n_blocks": len({a for a in addrs}),
                "controls": ";".join(hows),
                "set_by_variable": int("attribute" in hows or "dynamic" in hows),
                "key_block": addrs[0] if len(addrs) == 1 else "",
                "verdet_category": "", "detectable_in_code": "", "note": ""})
    out = os.path.join(ROOT, "configs", "sadcloud_reference_draft.csv")
    with open(out, "w", newline="") as f:
        w = csv.DictWriter(f, fieldnames=list(rows[0].keys()))
        w.writeheader(); w.writerows(rows)
    n = len(rows)
    print(f"== sadcloud documented flags: {n} (modules: {len({r['module'] for r in rows})})")
    print(f"   enabled by all_findings: {sum(r['enabled_by_all_findings'] for r in rows)}; not enabled: {n - sum(r['enabled_by_all_findings'] for r in rows)}")
    print(f"   controlling 0 block: {sum(r['n_blocks'] == 0 for r in rows)}; 1 block: {sum(r['n_blocks'] == 1 for r in rows)}; several: {sum(r['n_blocks'] > 1 for r in rows)}")
    print(f"   flag removes a block (count_absent): {sum('count_absent' in r['controls'] for r in rows)}")
    for r in rows:
        if r["n_blocks"] == 0:
            print(f"   ! flag controlling no block: {r['module']} / {r['flag']}")
    print(f"   set_by_variable (attribute expression): {sum(r['set_by_variable'] for r in rows)}; only count/for_each: {n - sum(r['set_by_variable'] for r in rows)}")
    for k, v in st.items():
        print(f"   ! {k}: {v}")
    print(f"written: {os.path.relpath(out, ROOT)}  (author fills: key_block if empty, verdet_category, detectable_in_code, note)")


if __name__ == "__main__":
    main()
