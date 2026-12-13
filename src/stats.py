#!/usr/bin/env python3
"""Metrics, intervals and exploratory tests (Chapter 3, section 3.5). Version of 8 Dec 2026.

  python3 src/stats.py --oracle results/oracle/v1/items.csv --sast-run final --llm-run final \
      --corpora terragoat_aws sadcloud --out results/stats/v1 [--exclude-tier 2b] \
      [--oracle-scope scanners] [--collapse-groups configs/repeated_groups.csv] [--B 10000] [--seed 2026]

Systems: checkov, trivy, each LLM (keys found by 2 of 3 seeds), and for each scanner-LLM pair
their intersection and union. Keys in the 8 categories only.
Labels (oracle from src/oracle.py): TP = true positive; FP = false positive; unknown LLM address
= false positive. A system key absent from the oracle is counted as not_in_oracle (should be 0:
a warning is printed otherwise).
Recall denominator: oracle TP items of the corpus. F1 = 2TP / (2TP + FP + FN); precision = 0 when
TP + FP = 0 (the number of bootstrap draws where this happens is reported per system).
Inference: paired bootstrap resampling files, stratified by corpus (B resamples, fixed seed):
percentile 95% intervals; 20 tests on F1 (RQ1: each scanner vs each LLM = 4; RQ3: each
combination vs each of its two tools = 16), two-sided bootstrap p-values, Holm over the 20.
Complementary: Wilson 95% intervals of precision and recall, exact McNemar on oracle TP items.
Sensitivity / robustness (the removed oracle items are also removed from every system):
  --exclude-tier 2b       without Tier 2b items;
  --oracle-scope scanners only the oracle items found by at least one scanner (robustness view);
  --collapse-groups FILE  near-identical repeated blocks counted once (list made by
                          src/repeated_blocks.py, groups with keep = yes): per group and category,
                          a tool finds the item if it found at least one copy; the item is TP if at
                          least one copy is TP; the group is placed in the file of its first member.
Spread across seeds: counts only (single-run keys are not adjudicated, so no per-seed precision).
Outputs: metrics.csv, tests.csv, spread.csv in --out. Prints a summary.
"""
import argparse, csv, math, os, random
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
POS = ("TP",)
SCANNERS = ("checkov", "trivy")


# ---------- pure functions (unit-tested) ----------
def prf(tp, fp, fn):
    p = tp / (tp + fp) if tp + fp else 0.0
    r = tp / (tp + fn) if tp + fn else 0.0
    f = 2 * tp / (2 * tp + fp + fn) if tp else 0.0
    return p, r, f


def wilson(k, n, z=1.959964):
    if n == 0:
        return (0.0, 0.0)
    ph = k / n
    den = 1 + z * z / n
    c = (ph + z * z / (2 * n)) / den
    h = z * math.sqrt(ph * (1 - ph) / n + z * z / (4 * n * n)) / den
    return (max(0.0, c - h), min(1.0, c + h))


def mcnemar_exact(b, c):
    n = b + c
    if n == 0:
        return 1.0
    k = min(b, c)
    cdf = sum(math.comb(n, i) for i in range(k + 1)) / 2 ** n
    return min(1.0, 2 * cdf)


def holm(ps):
    m = len(ps)
    order = sorted(range(m), key=lambda i: ps[i])
    adj, running = [0.0] * m, 0.0
    for rank, i in enumerate(order):
        running = max(running, min(1.0, (m - rank) * ps[i]))
        adj[i] = running
    return adj


def boot_p(diffs):
    B = len(diffs)
    le = sum(1 for d in diffs if d <= 0)
    ge = sum(1 for d in diffs if d >= 0)
    return min(1.0, 2 * min((le + 1) / (B + 1), (ge + 1) / (B + 1)))


def pct(xs, q):
    s = sorted(xs)
    i = (len(s) - 1) * q
    lo, hi = math.floor(i), math.ceil(i)
    return s[lo] + (s[hi] - s[lo]) * (i - lo)


# ---------- data ----------
def dropped_items(rows, exclude_tier="", scope="all"):
    """Oracle keys removed by a sensitivity or robustness option (removed from oracle and systems)."""
    drop = set()
    for k, (lab, tier, tools) in rows.items():
        if exclude_tier and tier == exclude_tier:
            drop.add(k)
        if scope == "scanners" and not set(tools.split(";")) & set(SCANNERS):
            drop.add(k)
    return drop


def load_groups(path):
    """(corpus, file, address) -> (corpus, representative file, "group:<id>") for groups kept by the author."""
    m = {}
    for r in csv.DictReader(open(os.path.join(ROOT, path))):
        if r["keep"].strip().lower() != "yes":
            continue
        members = sorted(tuple(x.strip().rsplit(":", 1)) for x in r["members"].split(";") if x.strip())
        for f, ad in members:
            m[(r["corpus"], f, ad)] = (r["corpus"], members[0][0], f"group:{r['group_id']}")
    return m


def collapse_key(k, groups):
    g = groups.get(k[:3])
    return (*g, k[3]) if g else k


def collapse_oracle(oracle, groups):
    """Merge the items of a group: TP if at least one copy is TP (tier of the first TP copy).
    Prints a warning for groups whose copies received different decisions (to check)."""
    out, labels = {}, defaultdict(set)
    for k, (lab, tier) in sorted(oracle.items()):
        ck = collapse_key(k, groups)
        labels[ck].add(lab)
        if ck not in out or (lab == "TP" and out[ck][0] != "TP"):
            out[ck] = (lab, tier)
    mixed = sorted(f"{ck[2]} {ck[3]}" for ck, ls in labels.items() if len(ls) > 1)
    if mixed:
        print(f"   ! repeated-block groups whose copies have different decisions (check the adjudication): {mixed}")
    return out


def load(a):
    rows = {}
    for r in csv.DictReader(open(os.path.join(ROOT, a.oracle))):
        rows[(r["corpus"], r["file"], r["address"], r["category"])] = (r["label"], r["tier"], r.get("tools", ""))
    drop = dropped_items(rows, a.exclude_tier, a.oracle_scope)
    oracle = {k: v[:2] for k, v in rows.items() if k not in drop}
    systems, seeds_sets, models = defaultdict(set), defaultdict(lambda: defaultdict(set)), []
    for corpus in a.corpora:
        for tool in ("checkov", "trivy"):
            for r in csv.DictReader(open(os.path.join(ROOT, "results", "normalised", corpus, a.sast_run, f"{tool}.csv"))):
                if r["category"] != "outside_taxonomy":
                    systems[tool].add((corpus, r["file"], r["address"], r["category"]))
    llm_dir = os.path.join(ROOT, "results", "normalised", "llm", a.llm_run)
    for fn in sorted(os.listdir(llm_dir)):
        if not fn.endswith(".csv"):
            continue
        model = fn[:-4]; models.append(model)
        for r in csv.DictReader(open(os.path.join(llm_dir, fn))):
            if r["corpus"] not in a.corpora or r["category"] == "outside_taxonomy":
                continue
            k = (r["corpus"], r["file"], r["address"], r["category"])
            if r["majority"] == "1":
                systems[model].add(k)
            for s in r["seeds"].split(";"):
                if s:
                    seeds_sets[model][s].add(k)
    for s in systems:
        systems[s] -= drop
    if a.collapse_groups:
        groups = load_groups(a.collapse_groups)
        oracle = collapse_oracle(oracle, groups)
        for s in list(systems):
            systems[s] = {collapse_key(k, groups) for k in systems[s]}
        for m in seeds_sets:
            for sd in seeds_sets[m]:
                seeds_sets[m][sd] = {collapse_key(k, groups) for k in seeds_sets[m][sd]}
    for s in SCANNERS:
        for m in models:
            systems[f"{s}&{m}"] = systems[s] & systems[m]
            systems[f"{s}|{m}"] = systems[s] | systems[m]
    return oracle, systems, seeds_sets, models, len(drop)


def label(oracle, k):
    if k[2].startswith("unknown:"):
        return "FP"
    lab = oracle.get(k, ("not_in_oracle", ""))[0]
    return "TP" if lab in POS else lab


def per_file_counts(oracle, keys):
    """file -> [tp, fp, fn, not_in_oracle] for one system."""
    c = defaultdict(lambda: [0, 0, 0, 0])
    positives = {k for k, v in oracle.items() if v[0] in POS}
    for k in keys:
        lab = label(oracle, k)
        f = (k[0], k[1])
        if lab == "TP":
            c[f][0] += 1
        elif lab == "FP":
            c[f][1] += 1
        else:
            c[f][3] += 1
    for k in positives - keys:
        c[(k[0], k[1])][2] += 1
    return c


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--oracle", required=True)
    p.add_argument("--sast-run", required=True)
    p.add_argument("--llm-run", required=True)
    p.add_argument("--corpora", nargs="+", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--exclude-tier", default="")
    p.add_argument("--oracle-scope", choices=("all", "scanners"), default="all")
    p.add_argument("--collapse-groups", default="", help="repeated-block groups (src/repeated_blocks.py output)")
    p.add_argument("--B", type=int, default=10000)
    p.add_argument("--seed", type=int, default=2026)
    a = p.parse_args()
    oracle, systems, seeds_sets, models, n_dropped = load(a)
    names = ["checkov", "trivy"] + models + [f"{s}{op}{m}" for s in ("checkov", "trivy") for m in models for op in ("&", "|")]
    counts = {n: per_file_counts(oracle, systems[n]) for n in names}
    positives = {k for k, v in oracle.items() if v[0] in POS}
    files = sorted({f for n in names for f in counts[n]} | {(k[0], k[1]) for k in positives})
    strata = {c: [f for f in files if f[0] == c] for c in a.corpora}

    def totals(n, sample):
        t = [0, 0, 0, 0]
        for f in sample:
            x = counts[n].get(f)
            if x:
                for i in range(4):
                    t[i] += x[i]
        return t

    rng = random.Random(a.seed)
    boot = defaultdict(list)                     # name -> list of (p, r, f)
    no_finding = defaultdict(int)                # name -> draws where TP + FP = 0 (precision set to 0)
    for _ in range(a.B):
        sample = [f for c in a.corpora for f in rng.choices(strata[c], k=len(strata[c]))] if files else []
        for n in names:
            tp, fp, fn, _na = totals(n, sample)
            boot[n].append(prf(tp, fp, fn))
            if tp + fp == 0:
                no_finding[n] += 1

    os.makedirs(os.path.join(ROOT, a.out), exist_ok=True)
    out = lambda x: os.path.join(ROOT, a.out, x)
    with open(out("metrics.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["system", "scope", "tp", "fp", "fn", "not_in_oracle", "precision", "recall", "f1", "fdr",
                    "precision_lo", "precision_hi", "recall_lo", "recall_hi", "f1_lo", "f1_hi",
                    "precision_wilson_lo", "precision_wilson_hi", "recall_wilson_lo", "recall_wilson_hi",
                    "draws_without_finding"])
        for n in names:
            for scope in ["pooled"] + a.corpora:
                fs = files if scope == "pooled" else strata[scope]
                tp, fp, fn, na = totals(n, fs)
                pr, rc, f1 = prf(tp, fp, fn)
                fdr = round(1 - pr, 4) if tp + fp else ""
                ci = [("", "")] * 3
                if scope == "pooled":
                    ci = [(pct([b[i] for b in boot[n]], .025), pct([b[i] for b in boot[n]], .975)) for i in range(3)]
                wp, wr = wilson(tp, tp + fp), wilson(tp, tp + fn)
                w.writerow([n, scope, tp, fp, fn, na] + [round(x, 4) for x in (pr, rc, f1)] + [fdr]
                           + [x if x == "" else round(x, 4) for pair in ci for x in pair]
                           + [round(x, 4) for x in (*wp, *wr)]
                           + [no_finding[n] if scope == "pooled" else ""])

    tests = []
    for s in ("checkov", "trivy"):
        for m in models:
            tests.append(("RQ1", s, m))
    for s in ("checkov", "trivy"):
        for m in models:
            for op in ("&", "|"):
                tests.append(("RQ3", f"{s}{op}{m}", s))
                tests.append(("RQ3", f"{s}{op}{m}", m))
    rows = []
    for rq, A, Bn in tests:
        fa = prf(*totals(A, files)[:3])[2]
        fb = prf(*totals(Bn, files)[:3])[2]
        diffs = [boot[A][i][2] - boot[Bn][i][2] for i in range(a.B)]
        found_a = systems[A] & positives
        found_b = systems[Bn] & positives
        rows.append([rq, A, Bn, round(fa, 4), round(fb, 4), round(fa - fb, 4),
                     round(pct(diffs, .025), 4), round(pct(diffs, .975), 4), boot_p(diffs),
                     mcnemar_exact(len(found_a - found_b), len(found_b - found_a))])
    adj = holm([r[8] for r in rows])
    with open(out("tests.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["rq", "system_a", "system_b", "f1_a", "f1_b", "f1_diff", "diff_lo", "diff_hi",
                    "p_bootstrap", "p_holm", "p_mcnemar_recall"])
        for r, ph in zip(rows, adj):
            w.writerow(r[:8] + [round(r[8], 5), round(ph, 5), round(r[9], 5)])

    with open(out("spread.csv"), "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow(["model", "seed", "keys", "in_majority_set", "single_run_only", "unknown_addresses"])
        for m in models:
            for s, keys in sorted(seeds_sets[m].items()):
                in_maj = keys & systems[m]
                single = {k for k in keys if sum(k in ks for ks in seeds_sets[m].values()) == 1}
                w.writerow([m, s, len(keys), len(in_maj), len(single), sum(1 for k in keys if k[2].startswith("unknown:"))])

    print(f"== oracle TP items: {len(positives)}; files: {len(files)}; B = {a.B}; seed {a.seed}"
          + (f"; excluding tier {a.exclude_tier}" if a.exclude_tier else "")
          + ("; robustness view: oracle items found by at least one scanner" if a.oracle_scope == "scanners" else "")
          + (f"; oracle items removed by the option: {n_dropped}" if n_dropped else "")
          + (f"; repeated blocks collapsed ({a.collapse_groups})" if a.collapse_groups else ""))
    for n in names[:2 + len(models)]:
        tp, fp, fn, na = totals(n, files)
        print(f"   {n:<18} P {prf(tp, fp, fn)[0]:.3f}  R {prf(tp, fp, fn)[1]:.3f}  F1 {prf(tp, fp, fn)[2]:.3f}  (tp {tp}, fp {fp}, fn {fn})"
              f"  draws without finding {no_finding[n]}")
    missing = {n: totals(n, files)[3] for n in names if totals(n, files)[3]}
    if missing:
        print(f"   ! keys not in the oracle (check the adjudication folders): {missing}")
    print(f"   tests on F1: {len(rows)}; p < 0.05 after Holm: {sum(1 for x in adj if x < 0.05)}")
    print(f"written: {a.out}/metrics.csv, tests.csv, spread.csv")


if __name__ == "__main__":
    main()
