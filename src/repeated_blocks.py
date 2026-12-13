#!/usr/bin/env python3
"""Groups of near-identical repeated blocks (Chapter 3, section 3.6, "Key trade-off"). Version of 9 Dec 2026.

  python3 src/repeated_blocks.py --corpora terragoat_aws sadcloud --out configs/repeated_groups.csv

Reads the original .tf files of each corpus only (no tool output: it can run before any result).
Two resource or data blocks are in the same group when they are in the same folder (Terraform
module) of the same corpus, have the same type, and have identical content once these are removed:
  - the block name (second label);
  - the top-level attributes name, name_prefix, identifier, cluster_identifier, tags, tags_all
    (with their whole value when it spans several lines);
  - comments, blank lines and spacing.
Only top-level attributes are removed: a nested "name" (for example inside a parameter block)
is kept, because it can change the meaning. References to other blocks are kept as written.
Groups have at least 2 blocks; blocks of different folders are never grouped (decision of 9 Dec:
copies within the same code, not similar code in separate modules or scenarios).
Output (one row per group): group_id, corpus, folder, type, n_blocks, members ("file:address; ..."), keep. The author reviews the list and may set keep = no for a
group; the reviewed list is committed (dated) before any result is seen, then used by
src/stats.py --collapse-groups. Prints counts only.
"""
import argparse, csv, glob, os, re, sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
from normalise import blocks  # same parser and addresses as the keys

IGNORED = ("name", "name_prefix", "identifier", "cluster_identifier", "tags", "tags_all")
ATTR = re.compile(r'^\s*([A-Za-z_][\w-]*)\s*=\s*(.*)$')


def strip_comments(line):
    """Remove # and // comments outside double-quoted strings (block comments handled by the caller)."""
    out, in_str, i = [], False, 0
    while i < len(line):
        c = line[i]
        if c == '"' and (i == 0 or line[i - 1] != "\\"):
            in_str = not in_str
        if not in_str and (c == "#" or line.startswith("//", i)):
            break
        out.append(c); i += 1
    return "".join(out).rstrip()


def depth_change(line):
    """Net change of { [ ( nesting on a line, ignoring characters inside double-quoted strings."""
    d, in_str = 0, False
    for i, c in enumerate(line):
        if c == '"' and (i == 0 or line[i - 1] != "\\"):
            in_str = not in_str
        elif not in_str:
            d += c in "{[(" ; d -= c in "}])"
    return d


def signature(lines):
    """Normalised content of one block (list of source lines, header first)."""
    header = lines[0]
    labels = re.findall(r'"([^"]+)"|(\S+)', header.split("{")[0])
    labels = [a or b for a, b in labels]               # ['resource', 'aws_x', 'name'] or ['data', ...]
    out, depth, skip_until, in_block_comment = [f"{labels[0]} {labels[1] if len(labels) > 1 else ''}"], 1, None, False
    for raw in lines[1:]:
        line = raw
        if in_block_comment:
            if "*/" in line:
                line, in_block_comment = line.split("*/", 1)[1], False
            else:
                continue
        if "/*" in line:
            before, after = line.split("/*", 1)
            line = before
            if "*/" not in after:
                in_block_comment = True
        line = strip_comments(line)
        if not line.strip():
            continue
        if skip_until is not None:                    # inside the multi-line value of an ignored attribute
            depth += depth_change(line)
            if depth <= skip_until:
                skip_until = None
            continue
        m = ATTR.match(line)
        if depth == 1 and m and m.group(1) in IGNORED:
            d = depth_change(line)
            if d > 0:                                 # value continues on the next lines
                skip_until, depth = depth, depth + d
            continue
        depth += depth_change(line)
        out.append(" ".join(line.split()))
    return "\n".join(out)


def find_groups(corpus_dir):
    """{(folder, type, signature): [(file, address)]} for groups of 2 or more resource/data blocks."""
    sig = defaultdict(list)
    for path in sorted(glob.glob(os.path.join(corpus_dir, "**", "*.tf"), recursive=True)):
        rel = os.path.relpath(path, corpus_dir)
        lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
        for start, end, kind, addr in blocks(path):
            if kind not in ("resource", "data") or not addr:
                continue
            body = lines[start - 1:end]
            t = addr.split(".")[1] if kind == "data" else addr.split(".")[0]
            sig[(os.path.dirname(rel), t, signature(body))].append((rel, addr))
    return {k: v for k, v in sig.items() if len(v) >= 2}


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--corpora", nargs="+", required=True)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    rows, n = [], 0
    for corpus in a.corpora:
        groups = find_groups(os.path.join(ROOT, "corpora", corpus))
        for (folder, t, _), members in sorted(groups.items(), key=lambda kv: (kv[0][0], kv[0][1], kv[1])):
            n += 1
            rows.append([f"G{n:02d}", corpus, folder or ".", t, len(members),
                         "; ".join(f"{f}:{ad}" for f, ad in sorted(members)), "yes"])
        print(f"== {corpus}: {len(groups)} groups, {sum(len(m) for m in groups.values())} blocks in groups")
    os.makedirs(os.path.dirname(os.path.join(ROOT, a.out)) or ".", exist_ok=True)
    with open(os.path.join(ROOT, a.out), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["group_id", "corpus", "folder", "type", "n_blocks", "members", "keep"])
        w.writerows(rows)
    for r in rows:
        print(f"   {r[0]} {r[1]} {r[2]} {r[3]}: {r[4]} blocks")
    print(f"written: {a.out} (review it: set keep = no for a group you reject; then commit it before any result)")


if __name__ == "__main__":
    main()
