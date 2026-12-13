#!/usr/bin/env python3
"""Recall on the sadcloud documented reference (Chapter 3, sections 3.2 and 3.4). Version of 12 Dec 2026 (v3: alternatives with "|").

  python3 src/documented_recall.py --reference configs/sadcloud_reference.csv --sast-run final \
      --llm-run final --oracle results/oracle/v1/items.csv --out results/documented_recall [--scanners-only]

The documented reference is the list of misconfigurations documented by the sadcloud authors,
mapped by the author to the study key (src/sadcloud_reference.py writes the draft; the author fills
key_block, verdet_category, detectable_in_code). It is independent of the tools and is NOT merged
into the oracle. A row is a documented item when:
  - enabled_by_all_findings = 1 (the study runs sadcloud with all_findings = true);
  - verdet_category holds one or more of the eight categories (";"-separated: one item per category);
    rows marked excluded or outside_taxonomy, or left empty, are not items (counted apart);
  - key_block = "file:address" (file relative to the sadcloud corpus folder).
Alternatives (decided 12 Dec, documented reference only): "|" inside key_block ("file:a|file:b") or
inside one category ("access_policy|ip_address_binding") means ONE item that a system finds if it
reports any of the alternative keys; ";" between categories still means separate items. No finding
may validate two items: if the alternative keys of two different items overlap, the script stops.
Items with detectable_in_code = no are listed apart and left out of the denominator (no tool of the
study can see them). Several rows with the same key count as one item.

For each system (Checkov, Trivy, each LLM majority set, and the 8 scanner-LLM intersections and
unions): documented recall = documented items whose key the system reports / documented items,
with a Wilson 95% interval; also on the set_by_variable subgroup (misconfiguration set through a
variable expression). Gap check against the oracle: documented items absent from the oracle, and
documented items the author judged FP in the oracle (contradiction to check).
--scanners-only: Checkov and Trivy only. Use it before the adjudication: the no-bias rule forbids
looking at LLM findings on sadcloud before the adjudication is finished.
Outputs in --out: recall.csv, items.csv, not_detectable.csv. Prints counts and recall values only.
"""
import argparse, csv, math, os, re, sys
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
CATS = {"admin_by_default", "encryption_in_transit", "encryption_at_rest", "access_policy",
        "logging_monitoring", "ip_address_binding", "hardcoded_secret", "outdated_feature"}
SCANNERS = ("checkov", "trivy")
ALIAS = {"hard_coded_secret": "hardcoded_secret", "hard_coded_secrets": "hardcoded_secret", "hardcoded_secrets": "hardcoded_secret",
         "logging_and_monitoring": "logging_monitoring", "logging": "logging_monitoring", "ip_binding": "ip_address_binding"}


def norm_cat(c):
    """'Logging and monitoring', 'Encryption at rest' -> logging_monitoring, encryption_at_rest (same rules as normalise.py)."""
    c = re.sub(r'[^a-z]+', '_', (c or "").strip().lower()).strip('_')
    return ALIAS.get(c, c)


def wilson(k, n, z=1.959964):
    if n == 0:
        return (0.0, 0.0)
    ph = k / n
    den = 1 + z * z / n
    c = (ph + z * z / (2 * n)) / den
    h = z * math.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n)) / den
    return (max(0.0, c - h), min(1.0, c + h))


def _alts(kb, cat_part, corpus):
    """'f:a|f:b' and 'c1|c2' -> set of alternative keys (corpus, file, address, category), or None."""
    blocks = [x.strip() for x in kb.split("|") if x.strip()]
    cats = [norm_cat(c) for c in cat_part.split("|") if c.strip()]
    if not blocks or any(":" not in b for b in blocks) or not cats or any(c not in CATS for c in cats):
        return None
    return {(corpus, *[y.strip() for y in b.rsplit(":", 1)], c) for b in blocks for c in cats}


def documented_items(rows, corpus="sadcloud"):
    """rows of the reference -> (items {primary key: info with 'alts'}, not_detectable {key: info}, skipped counts).
    Raises ValueError if two different items share an alternative key (one finding would validate two items)."""
    items, hidden, skipped, by_alts = {}, {}, defaultdict(int), {}
    for r in rows:
        if str(r.get("enabled_by_all_findings", "")).strip() != "1":
            skipped["not enabled by all_findings"] += 1
            continue
        parts = [c.strip() for c in (r.get("verdet_category") or "").split(";") if c.strip()]
        parts = [p for p in parts if all(norm_cat(c) in CATS for c in p.split("|") if c.strip())]
        if not parts:
            skipped["no category of the eight (empty, excluded or outside_taxonomy)"] += 1
            continue
        kb = (r.get("key_block") or "").strip()
        detect = (r.get("detectable_in_code") or "").strip().lower()
        for part in parts:
            cats = [norm_cat(c) for c in part.split("|") if c.strip()]
            info = {"module": r.get("module", ""), "flag": r.get("flag", ""),
                    "set_by_variable": str(r.get("set_by_variable", "")).strip() == "1", "note": r.get("note", "")}
            if detect == "no":
                hidden[(r.get("module", ""), r.get("flag", ""), "|".join(cats))] = info
                continue
            alts = _alts(kb, part, corpus) if detect == "yes" else None
            if alts is None:
                skipped["detectable_in_code not yes/no or key_block missing"] += 1
                continue
            fa = frozenset(alts)
            if fa in by_alts:                                   # same item written on several rows
                items[by_alts[fa]]["set_by_variable"] |= info["set_by_variable"]
                continue
            for other, k in by_alts.items():
                if fa & other:
                    raise ValueError(f"documented items overlap on {sorted(fa & other)[0][1:]}: "
                                     f"{r.get('module')}/{r.get('flag')} and {items[k]['module']}/{items[k]['flag']}")
            b0 = [x.strip() for x in kb.split("|") if x.strip()][0].rsplit(":", 1)
            key = (corpus, b0[0].strip(), b0[1].strip(), cats[0])   # primary key: first block, first category
            info["alts"] = fa
            items[key] = info
            by_alts[fa] = key
    return items, hidden, skipped


def recall_rows(items, systems):
    """One row per system: n, found, recall, Wilson interval, and the set_by_variable subgroup."""
    out = []
    sbv = {k for k, v in items.items() if v["set_by_variable"]}
    for name, keys in systems.items():
        found = {k for k, v in items.items() if v["alts"] & keys}
        n, k = len(items), len(found)
        lo, hi = wilson(k, n)
        ks = len(found & sbv)
        out.append([name, n, k, round(k / n, 4) if n else "", round(lo, 4), round(hi, 4),
                    len(sbv), ks, round(ks / len(sbv), 4) if sbv else ""])
    return out


def load_systems(sast_run, llm_run, scanners_only, corpus="sadcloud"):
    systems, models = {}, []
    for tool in SCANNERS:
        keys = set()
        for r in csv.DictReader(open(os.path.join(ROOT, "results", "normalised", corpus, sast_run, f"{tool}.csv"))):
            if r["category"] != "outside_taxonomy":
                keys.add((corpus, r["file"], r["address"], r["category"]))
        systems[tool] = keys
    if not scanners_only:
        d = os.path.join(ROOT, "results", "normalised", "llm", llm_run)
        for fn in sorted(os.listdir(d)):
            if fn.endswith(".csv"):
                m = fn[:-4]; models.append(m)
                systems[m] = {(r["corpus"], r["file"], r["address"], r["category"])
                              for r in csv.DictReader(open(os.path.join(d, fn)))
                              if r["corpus"] == corpus and r["majority"] == "1" and r["category"] != "outside_taxonomy"}
        for s in SCANNERS:
            for m in models:
                systems[f"{s}&{m}"] = systems[s] & systems[m]
                systems[f"{s}|{m}"] = systems[s] | systems[m]
    return systems


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--reference", required=True)
    p.add_argument("--sast-run", required=True)
    p.add_argument("--llm-run", default="")
    p.add_argument("--oracle", default="")
    p.add_argument("--out", required=True)
    p.add_argument("--scanners-only", action="store_true")
    p.add_argument("--corpus", default="sadcloud", help="corpus folder name of sadcloud")
    a = p.parse_args()
    if not a.scanners_only and not a.llm_run:
        sys.exit("STOP: give --llm-run, or --scanners-only before the adjudication (no-bias rule)")
    rows = list(csv.DictReader(open(os.path.join(ROOT, a.reference), encoding="utf-8-sig")))
    try:
        items, hidden, skipped = documented_items(rows, a.corpus)
    except ValueError as e:
        sys.exit(f"STOP: {e}")
    systems = load_systems(a.sast_run, a.llm_run, a.scanners_only, a.corpus)
    rec = recall_rows(items, systems)
    oracle = {}
    if a.oracle:
        for r in csv.DictReader(open(os.path.join(ROOT, a.oracle))):
            if r["corpus"] == a.corpus:
                oracle[(r["corpus"], r["file"], r["address"], r["category"])] = r["label"]
    def olabel(alts):
        labels = {oracle[x] for x in alts if x in oracle}
        return "TP" if "TP" in labels else ("FP" if "FP" in labels else "not in oracle")
    out = os.path.join(ROOT, a.out)
    os.makedirs(out, exist_ok=True)
    with open(os.path.join(out, "recall.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["system", "documented_items", "found", "recall", "wilson_lo", "wilson_hi",
                    "set_by_variable_items", "set_by_variable_found", "set_by_variable_recall"])
        w.writerows(rec)
    with open(os.path.join(out, "items.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["file", "address", "category", "alternatives", "module", "flag", "set_by_variable", "found_by", "oracle_label"])
        for k, v in sorted(items.items()):
            found_by = ";".join(n for n in systems if "&" not in n and "|" not in n and v["alts"] & systems[n])
            alt = ";".join(f"{x[2]}/{x[3]}" for x in sorted(v["alts"]) if x != k)
            w.writerow([k[1], k[2], k[3], alt, v["module"], v["flag"], int(v["set_by_variable"]), found_by,
                        olabel(v["alts"]) if a.oracle else ""])
    with open(os.path.join(out, "not_detectable.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["module", "flag", "category", "note"])
        for (mod, flag, c), v in sorted(hidden.items()):
            w.writerow([mod, flag, c, v["note"]])
    print(f"== sadcloud documented reference: {len(items)} documented items visible in the code "
          f"({sum(v['set_by_variable'] for v in items.values())} set_by_variable); {len(hidden)} not detectable in code (listed apart)")
    for s, n in sorted(skipped.items()):
        print(f"   rows skipped, {s}: {n}")
    if a.scanners_only:
        print("   scanners only (LLMs left out until the adjudication is finished)")
    for r in rec:
        print(f"   {r[0]:<26} found {r[2]:3} of {r[1]:3}  recall {r[3]}  [{r[4]}, {r[5]}]  set_by_variable {r[7]}/{r[6]}")
    if a.oracle:
        missing = [k for k, v in items.items() if olabel(v["alts"]) == "not in oracle"]
        fp = [k for k, v in items.items() if olabel(v["alts"]) == "FP"]
        nobody = [k for k, v in items.items() if not any(v["alts"] & systems[n] for n in systems)]
        print(f"   gap check: {len(missing)} documented items not in the oracle ({len(nobody)} found by no tool); "
              f"{len(fp)} documented items judged FP in the oracle (contradiction to check)")
    print(f"written: {a.out}/recall.csv, items.csv, not_detectable.csv")


if __name__ == "__main__":
    main()
