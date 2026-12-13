#!/usr/bin/env python3
"""Intra-rater re-labelling (Chapter 3, section 3.6). Version of 8 Dec 2026.

Step 1, draw (at least two weeks after the adjudication is finished):
  python3 src/relabel.py draw --adjudication adjudication/terragoat_aws adjudication/sadcloud \
      --out relabel/round1 [--share 0.15] [--seed 2026] [--mapping configs/rule_to_category.csv]
  - reads the filled sheet.csv of each adjudication folder (every row must be TP or FP);
  - stratified random sample: in each stratum (corpus x first decision) ceil(share x N) items,
    so TP and FP of both corpora are always represented;
  - writes <out>/sheet.csv (blind: new ids R001..., random order, no first decision, no tier),
    <out>/view.html (code of each block, secrets masked, same aids as the adjudication view)
    and <out>/key.csv (link to the first decision: do not open before re-labelling).
Step 2, the author fills the decision column (TP or FP) of <out>/sheet.csv, decision only.
Step 3, agreement:
  python3 src/relabel.py agree --relabel relabel/round1 [--B 10000] [--seed 2026]
  - percent agreement, Cohen's kappa, Gwet's AC1 (two ratings: first and second decision),
    95% percentile intervals by bootstrap over items (B resamples, fixed seed);
  - writes <out>/agreement.csv (overall and per corpus) and <out>/disagreements.csv.
Prints counts and agreement values only.
"""
import argparse, csv, datetime, html, math, os, random, sys
from collections import Counter, defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


# ---------- agreement measures (unit-tested) ----------
def agreement(pairs):
    """pairs: list of (first, second) with values 'TP'/'FP'. Returns (po, kappa, ac1); None if undefined."""
    n = len(pairs)
    if n == 0:
        return None, None, None
    po = sum(a == b for a, b in pairs) / n
    pa = sum(a == "TP" for a, _ in pairs) / n          # share of TP, first rating
    pb = sum(b == "TP" for _, b in pairs) / n          # share of TP, second rating
    pe_k = pa * pb + (1 - pa) * (1 - pb)               # Cohen: chance agreement from the two margins
    kappa = (po - pe_k) / (1 - pe_k) if pe_k < 1 else None
    pi = (pa + pb) / 2                                 # Gwet AC1, two categories: pe = 2 pi (1 - pi)
    pe_g = 2 * pi * (1 - pi)
    ac1 = (po - pe_g) / (1 - pe_g) if pe_g < 1 else None
    return po, kappa, ac1


def pct(xs, q):
    s = sorted(xs)
    i = (len(s) - 1) * q
    lo, hi = math.floor(i), math.ceil(i)
    return s[lo] + (s[hi] - s[lo]) * (i - lo)


def stratified_sample(items, share, rng):
    """items: list of dicts with 'corpus' and 'decision'. ceil(share x N) per stratum."""
    strata = defaultdict(list)
    for it in items:
        strata[(it["corpus"], it["decision"])].append(it)
    chosen, sizes = [], {}
    for s in sorted(strata):
        n = math.ceil(share * len(strata[s]))
        chosen += rng.sample(strata[s], n)
        sizes[s] = (len(strata[s]), n)
    return chosen, sizes


# ---------- step 1 ----------
def draw(a):
    import adjudication_sheet as A                    # same code view, masking and aids as the adjudication
    items, problems = [], []
    for folder in a.adjudication:
        for r in csv.DictReader(open(os.path.join(ROOT, folder, "sheet.csv"), encoding="utf-8-sig")):
            d = r["decision"].strip().upper()
            if d not in ("TP", "FP"):
                problems.append(f"{folder}: {r['item_id']} has no TP/FP decision")
            items.append(dict(r, decision=d, folder=folder))
    if problems:
        print("STOP, the adjudication is not finished:")
        for p in problems[:20]:
            print("  " + p)
        sys.exit(1)
    rng = random.Random(a.seed)
    chosen, sizes = stratified_sample(items, a.share, rng)
    rng.shuffle(chosen)
    out = os.path.join(ROOT, a.out)
    if os.path.exists(os.path.join(out, "key.csv")):
        sys.exit(f"STOP: {a.out} already contains a draw; choose another --out")
    os.makedirs(out, exist_ok=True)
    rules = A.load_rules(a.mapping)
    ids = [f"R{i + 1:03d}" for i in range(len(chosen))]
    with open(os.path.join(out, "sheet.csv"), "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["item_id", "corpus", "file", "address", "category", "registry", "reference_rules", "decision", "note"])
        for i, it in zip(ids, chosen):
            refs = "; ".join(f"{r[1]}: {r[2]}" for r in A.reference_rules(rules, it["address"], it["category"])) \
                or "(none in the taxonomy table)"
            w.writerow([i, it["corpus"], it["file"], it["address"], it["category"], A.registry_url(it["address"]), refs, "", ""])
    with open(os.path.join(out, "key.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["relabel_id", "folder", "item_id", "corpus", "file", "address", "category", "first_decision", "drawn_on"])
        today = datetime.date.today().isoformat()
        for i, it in zip(ids, chosen):
            w.writerow([i, it["folder"], it["item_id"], it["corpus"], it["file"], it["address"], it["category"], it["decision"], today])
    with open(os.path.join(out, "view.html"), "w", encoding="utf-8") as f:
        f.write("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Re-labelling view</title>"
                "<style>body{font-family:sans-serif;max-width:60em;margin:auto}pre{background:#f4f4f4;padding:.6em;"
                "overflow-x:auto;font-size:.85em}h2{margin-top:2em;font-size:1.05em}</style></head><body>"
                f"<h1>Re-labelling view ({len(chosen)} items)</h1><p>Decide each item again (TP or FP) against the "
                "Verdet et al. (2025) guideline of its category, without looking at the first adjudication.</p>")
        for i, it in zip(ids, chosen):
            f.write(f"<h2>{i} | {html.escape(it['file'])} | {html.escape(it['address'])} | {html.escape(it['category'])}</h2>"
                    f"<p><a href='{A.registry_url(it['address'])}' target='_blank'>Terraform Registry</a></p>"
                    f"<pre>{html.escape(A.excerpt(it['corpus'], it['file'], it['address']))}</pre>")
            refs = A.reference_rules(rules, it["address"], it["category"])
            f.write("<p><b>Reference rules for this resource type and category</b>:</p><ul>"
                    + ("".join(f"<li>{html.escape(r[1])}: {html.escape(r[2])}</li>" for r in refs)
                       or "<li>none in the taxonomy table: judge with the category definition</li>") + "</ul>")
            if "sadcloud" in it["corpus"]:
                f.write("<p><b>Study configuration:</b> all_findings = true (every sadcloud misconfiguration flag is true).</p>")
            for rf, raddr, code in A.referenced_blocks(it["corpus"], it["file"], it["address"], it["category"]):
                if not rf:
                    f.write(f"<p><i>{html.escape(raddr)}</i></p>")
                    continue
                f.write(f"<details><summary>Related block: {html.escape(raddr)} in {html.escape(rf)}</summary>"
                        f"<pre>{html.escape(code)}</pre></details>")
        f.write("</body></html>")
    if A.AWS_KEY.search(open(os.path.join(out, "view.html"), encoding="utf-8").read()):
        os.remove(os.path.join(out, "view.html"))
        sys.exit("STOP: an AWS key pattern survived masking; view.html deleted. Report to Claude (do not paste the value).")
    print(f"== re-labelling draw (share {a.share}, seed {a.seed}): {len(chosen)} of {len(items)} adjudicated items")
    for (corpus, dec), (n_all, n_drawn) in sorted(sizes.items()):
        print(f"   {corpus} {dec}: {n_drawn} drawn of {n_all}")
    print(f"written: {a.out}/sheet.csv, view.html, key.csv (do not open key.csv before re-labelling)")


# ---------- step 3 ----------
def agree(a):
    d = os.path.join(ROOT, a.relabel)
    second = {r["item_id"]: r["decision"].strip().upper()
              for r in csv.DictReader(open(os.path.join(d, "sheet.csv"), encoding="utf-8-sig"))}
    missing = sorted(i for i, v in second.items() if v not in ("TP", "FP"))
    if missing:
        print(f"STOP: {len(missing)} items without a TP/FP decision, e.g. {missing[:10]}")
        sys.exit(1)
    key = list(csv.DictReader(open(os.path.join(d, "key.csv"))))
    rows = [(k["corpus"], k["first_decision"], second[k["relabel_id"]], k) for k in key]
    rng = random.Random(a.seed)
    out_rows = []
    for scope in ["all"] + sorted({r[0] for r in rows}):
        pairs = [(f, s) for c, f, s, _ in rows if scope == "all" or c == scope]
        po, kappa, ac1 = agreement(pairs)
        boots, undefined = ([], [], []), Counter()
        for _ in range(a.B):
            res = agreement([pairs[rng.randrange(len(pairs))] for _ in pairs])
            for j, v in enumerate(res):
                if v is None:
                    undefined[j] += 1
                else:
                    boots[j].append(v)
        ci = [(round(pct(b, .025), 4), round(pct(b, .975), 4)) if b else ("", "") for b in boots]
        rnd = lambda v: "" if v is None else round(v, 4)
        out_rows.append([scope, len(pairs), sum(f == s for f, s in pairs),
                         rnd(po), *ci[0], rnd(kappa), *ci[1], rnd(ac1), *ci[2],
                         undefined[1], undefined[2]])
    with open(os.path.join(d, "agreement.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["scope", "n_items", "n_agree", "percent_agreement", "pa_lo", "pa_hi", "cohen_kappa", "kappa_lo",
                    "kappa_hi", "gwet_ac1", "ac1_lo", "ac1_hi", "draws_kappa_undefined", "draws_ac1_undefined"])
        w.writerows(out_rows)
    with open(os.path.join(d, "disagreements.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["relabel_id", "folder", "item_id", "corpus", "file", "address", "category", "first_decision", "second_decision"])
        for c, fd, sd, k in rows:
            if fd != sd:
                w.writerow([k["relabel_id"], k["folder"], k["item_id"], c, k["file"], k["address"], k["category"], fd, sd])
    print(f"== intra-rater agreement (B = {a.B}, seed {a.seed})")
    for r in out_rows:
        print(f"   {r[0]:<14} n {r[1]:3}  agreement {r[3]}  kappa {r[6]} [{r[7]}, {r[8]}]  AC1 {r[9]} [{r[10]}, {r[11]}]")
    print(f"written: {a.relabel}/agreement.csv, disagreements.csv")


if __name__ == "__main__":
    p = argparse.ArgumentParser()
    sp = p.add_subparsers(dest="cmd", required=True)
    s = sp.add_parser("draw")
    s.add_argument("--adjudication", nargs="+", required=True)
    s.add_argument("--out", required=True)
    s.add_argument("--share", type=float, default=0.15)
    s.add_argument("--seed", type=int, default=2026)
    s.add_argument("--mapping", default="configs/rule_to_category.csv")
    g = sp.add_parser("agree")
    g.add_argument("--relabel", required=True)
    g.add_argument("--B", type=int, default=10000)
    g.add_argument("--seed", type=int, default=2026)
    a = p.parse_args()
    sys.path.insert(0, os.path.join(ROOT, "src"))
    draw(a) if a.cmd == "draw" else agree(a)
