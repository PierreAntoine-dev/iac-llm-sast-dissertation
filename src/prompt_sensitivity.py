#!/usr/bin/env python3
"""Prompt sensitivity check (Chapter 3, section 3.3). Version of 8 Dec 2026.

  python3 src/prompt_sensitivity.py --v1 calib_v1 --v2 calib_v2 --out results/prompt_sensitivity

Inputs: normalised LLM runs (results/normalised/llm/<run>/<model>.csv, columns corpus, file,
address, category, seeds, majority) of the same files, models and seeds, one run per prompt
variant. Only the CloudGoat calibration files are used (development set, never scored).
Keys = (corpus, file, address, category); outside_taxonomy keys are left out; unknown addresses
are kept (they are findings of the model).
Per model:
  - Jaccard |A n B| / |A u B| between the majority sets (2 of 3 seeds) of V1 and V2;
  - baseline: Jaccard between seeds of the same variant (3 pairs per variant: mean, min, max),
    compared with the Jaccard between seeds of different variants (9 pairs: mean, min, max);
  - number of findings per category in each variant's majority set.
Descriptive only: no test, no adjudication (it measures stability, not accuracy).
Outputs in --out: jaccard.csv, categories.csv. Prints counts and Jaccard values only.
"""
import argparse, csv, itertools, os, sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def jaccard(a, b):
    """|A n B| / |A u B|; 1.0 when both sets are empty (identical: both found nothing)."""
    u = a | b
    return len(a & b) / len(u) if u else 1.0


def summary(values):
    return (round(sum(values) / len(values), 4), round(min(values), 4), round(max(values), 4)) if values else ("", "", "")


def load(run):
    """model -> (majority set, {seed: set}, files)."""
    d = os.path.join(ROOT, "results", "normalised", "llm", run)
    if not os.path.isdir(d):
        sys.exit(f"STOP: no normalised run {run} (run src/normalise.py llm --run {run} first)")
    out = {}
    for fn in sorted(os.listdir(d)):
        if not fn.endswith(".csv"):
            continue
        maj, seeds, files = set(), defaultdict(set), set()
        for r in csv.DictReader(open(os.path.join(d, fn))):
            files.add((r["corpus"], r["file"]))
            if r["category"] == "outside_taxonomy":
                continue
            k = (r["corpus"], r["file"], r["address"], r["category"])
            if r["majority"] == "1":
                maj.add(k)
            for s in r["seeds"].split(";"):
                if s:
                    seeds[s].add(k)
        out[fn[:-4]] = (maj, seeds, files)
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--v1", required=True, help="normalised run made with prompt V1")
    p.add_argument("--v2", required=True, help="normalised run made with prompt V2")
    p.add_argument("--out", required=True)
    a = p.parse_args()
    r1, r2 = load(a.v1), load(a.v2)
    models = sorted(set(r1) & set(r2))
    if set(r1) != set(r2):
        print(f"   ! models not in both runs (left out): {sorted(set(r1) ^ set(r2))}")
    os.makedirs(os.path.join(ROOT, a.out), exist_ok=True)
    jrows, crows = [], []
    for m in models:
        (m1, s1, f1), (m2, s2, f2) = r1[m], r2[m]
        if f1 != f2:
            print(f"   ! {m}: the two runs do not cover the same files ({len(f1)} vs {len(f2)}); only common files are compared")
            common = f1 & f2
            keep = lambda ks: {k for k in ks if (k[0], k[1]) in common}
            m1, m2 = keep(m1), keep(m2)
            s1 = {s: keep(v) for s, v in s1.items()}; s2 = {s: keep(v) for s, v in s2.items()}
        seeds = sorted(set(s1) & set(s2))
        within1 = [jaccard(s1[x], s1[y]) for x, y in itertools.combinations(sorted(s1), 2)]
        within2 = [jaccard(s2[x], s2[y]) for x, y in itertools.combinations(sorted(s2), 2)]
        across = [jaccard(s1[x], s2[y]) for x in sorted(s1) for y in sorted(s2)]
        jrows.append([m, len(m1), len(m2), len(m1 & m2), round(jaccard(m1, m2), 4),
                      *summary(within1), *summary(within2), *summary(across), ";".join(seeds)])
        c1, c2 = Counter(k[3] for k in m1), Counter(k[3] for k in m2)
        for c in sorted(set(c1) | set(c2)):
            crows.append([m, c, c1[c], c2[c]])
    with open(os.path.join(ROOT, a.out, "jaccard.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["model", "v1_majority_keys", "v2_majority_keys", "common_keys", "jaccard_majority_v1_v2",
                    "within_v1_mean", "within_v1_min", "within_v1_max", "within_v2_mean", "within_v2_min", "within_v2_max",
                    "across_mean", "across_min", "across_max", "seeds"])
        w.writerows(jrows)
    with open(os.path.join(ROOT, a.out, "categories.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["model", "category", "v1_majority_keys", "v2_majority_keys"])
        w.writerows(crows)
    print(f"== prompt sensitivity: V1 = {a.v1}, V2 = {a.v2}")
    for r in jrows:
        print(f"   {r[0]:<18} majority sets: V1 {r[1]}, V2 {r[2]}, common {r[3]}, Jaccard {r[4]} | "
              f"seed pairs: within V1 {r[5]}, within V2 {r[8]}, across V1-V2 {r[11]}")
    print(f"written: {a.out}/jaccard.csv, categories.csv")


if __name__ == "__main__":
    main()
