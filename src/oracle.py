#!/usr/bin/env python3
"""Build the oracle from the author's adjudication sheets (version of 8 Dec 2026).

  python3 src/oracle.py --adjudication adjudication/terragoat_aws adjudication/sadcloud --out results/oracle/v1

For each adjudication folder (made by src/adjudication_sheet.py and filled by the author):
- every row of sheet.csv must have decision TP or FP; a TP row must have tier 1, 2a or 2b;
- every item of hidden.csv with selected = 1 must have a decision in sheet.csv;
- items with selected = 0 (keys found in a single LLM run only) are not oracle items and are skipped.
Since 8 Dec every candidate is adjudicated (no sampling, no cap, Chapter 3 section 3.6), so the only
labels are TP and FP.
Writes <out>/items.csv: corpus, file, address, category, stratum, label, tier, tools.
Prints counts only. Stops without writing if any problem is found.
"""
import argparse, csv, os, sys
from collections import Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--adjudication", nargs="+", required=True)
    p.add_argument("--out", required=True)
    a = p.parse_args()
    rows, problems = [], []
    for folder in a.adjudication:
        d = os.path.join(ROOT, folder)
        dec = {}
        for r in csv.DictReader(open(os.path.join(d, "sheet.csv"), encoding="utf-8-sig")):
            decision, tier = r["decision"].strip().upper(), r["tier"].strip().lower()
            if decision not in ("TP", "FP"):
                problems.append(f"{folder}: {r['item_id']} decision missing or not TP/FP")
            elif decision == "TP" and tier not in ("1", "2a", "2b"):
                problems.append(f"{folder}: {r['item_id']} TP without tier 1/2a/2b")
            dec[r["item_id"]] = (decision, tier if decision == "TP" else "")
        for h in csv.DictReader(open(os.path.join(d, "hidden.csv"))):
            if h["selected"] != "1":
                continue                                    # single-run LLM key: counted elsewhere, not an oracle item
            if h["item_id"] not in dec:
                problems.append(f"{folder}: {h['item_id']} in hidden.csv but not in sheet.csv")
                continue
            label, tier = dec[h["item_id"]]
            rows.append([h["corpus"], h["file"], h["address"], h["category"], h["stratum"], label, tier, h["tools"]])
    if problems:
        print("STOP, oracle not written:")
        for x in problems[:30]:
            print("  " + x)
        if len(problems) > 30:
            print(f"  ... {len(problems) - 30} more")
        sys.exit(1)
    os.makedirs(os.path.join(ROOT, a.out), exist_ok=True)
    with open(os.path.join(ROOT, a.out, "items.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["corpus", "file", "address", "category", "stratum", "label", "tier", "tools"])
        w.writerows(rows)
    for corpus in sorted({r[0] for r in rows}):
        c = Counter(r[5] for r in rows if r[0] == corpus)
        t = Counter(r[6] for r in rows if r[0] == corpus and r[5] == "TP")
        print(f"== {corpus}: " + ", ".join(f"{k} {v}" for k, v in sorted(c.items()))
              + " | tiers of TP: " + ", ".join(f"{k} {v}" for k, v in sorted(t.items())))
    print(f"written: {a.out}/items.csv")


if __name__ == "__main__":
    main()
