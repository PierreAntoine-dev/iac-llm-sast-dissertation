"""Draft: build the rule-to-category mapping from the Verdet et al. replication files
and the rules that actually fired on the core corpora (TerraGoat + sadcloud)."""
import argparse, csv, json, collections, re, sys

CAT = {"Encryption at rest": "encryption_at_rest", "Encryption in transit": "encryption_in_transit",
       "Access policy": "access_policy", "Logging/Monitoring": "logging_monitoring",
       "IP Address binding": "ip_address_binding", "Admin by default": "admin_by_default",
       "Hard-coded secret": "hardcoded_secret", "Outdated feature": "outdated_feature"}

def norm_trivy(i):
    i = (i or "").strip().upper()
    return i[4:] if i.startswith("AVD-") else i

def read_csv(path):
    return list(csv.DictReader(open(path, encoding="utf-8-sig")))

def load_verdet(vdir):
    m, conflicts = {}, []
    def put(key, cat, src):
        if key in m and m[key][0] != cat:
            conflicts.append((key, m[key], (cat, src))); return
        m.setdefault(key, (cat, src))
    for r in read_csv(f"{vdir}/aws/csv/policies.csv"):
        if r["Selected"].strip().upper() == "TRUE":
            put(("checkov", r["Type"].strip()), CAT[r["Category"].strip()], "verdet_checkov_policies")
    for r in read_csv(f"{vdir}/comparison_notebook/evaluation_tools/Policy Mapping - Tools.csv"):
        if r["Selected"].strip().upper() != "TRUE": continue
        cat = CAT[r["Category"].strip()]
        for code in re.split(r"[;,/ ]+", r.get("Code_Checkov") or ""):
            if code.strip() not in ("", "-", "N/A"): put(("checkov", code.strip()), cat, "verdet_tools_file")
        for code in re.split(r"[;,/ ]+", r.get("Code_Tfsec") or ""):
            if code.strip() not in ("", "-", "N/A"): put(("trivy", norm_trivy(code)), cat, "verdet_tools_file")
    return m, conflicts

def fired_checkov(path, fired, corpus):
    data = json.load(open(path))
    for block in (data if isinstance(data, list) else [data]):
        for c in block.get("results", {}).get("failed_checks", []):
            fired[("checkov", c["check_id"])]["name"] = c.get("check_name", "")
            fired[("checkov", c["check_id"])][corpus] += 1

def fired_trivy(path, fired, corpus):
    data = json.load(open(path))
    for res in data.get("Results", []) or []:
        for m in res.get("Misconfigurations", []) or []:
            if m.get("Status", "FAIL") != "FAIL": continue
            rid = norm_trivy(m.get("AVDID") or m.get("ID"))
            fired[("trivy", rid)]["name"] = m.get("Title", ""); fired[("trivy", rid)][corpus] += 1
        for s in res.get("Secrets", []) or []:
            fired[("trivy", s["RuleID"])]["name"] = s.get("Title", ""); fired[("trivy", s["RuleID"])][corpus] += 1

def corpus_of(path):
    p = path.lower()
    if "sadcloud" in p: return "sadcloud"
    if "terragoat" in p: return "terragoat"
    sys.exit(f"Cannot tell the corpus from the path: {path}")

def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--verdet", required=True); ap.add_argument("--checkov", nargs="+", required=True)
    ap.add_argument("--trivy", nargs="+", required=True); ap.add_argument("--extension")
    ap.add_argument("--out", required=True)
    a = ap.parse_args()
    verdet, conflicts = load_verdet(a.verdet)
    ext = {(r["tool"].strip(), r["rule_id"].strip()): r for r in read_csv(a.extension)} if a.extension else {}
    fired = collections.defaultdict(collections.Counter)
    for f in a.checkov: fired_checkov(f, fired, corpus_of(f))
    for f in a.trivy: fired_trivy(f, fired, corpus_of(f))
    rows = []
    for (tool, rid), cnt in sorted(fired.items()):
        name = cnt.pop("name", ""); key = (tool, rid)
        if key in verdet:
            cat, src, kind, ref, why = verdet[key][0], verdet[key][1], "strict", rid, ""
        elif key in ext:
            e = ext[key]; cat, src, kind, ref, why = e["category"], "extension_by_analogy", "analogy", e.get("verdet_ref", ""), e.get("reason", "")
        else:
            cat, src, kind, ref, why = "outside_taxonomy", "not_in_verdet", "outside", "", "Not selected by Verdet et al. (strict option)"
        rows.append(dict(tool=tool, rule_id=rid, rule_name=name, category=cat, mapping=kind, source=src,
                         verdet_ref=ref, reason=why, fired_terragoat=cnt["terragoat"], fired_sadcloud=cnt["sadcloud"]))
    with open(a.out, "w", newline="") as fh:
        w = csv.DictWriter(fh, fieldnames=list(rows[0].keys())); w.writeheader(); w.writerows(rows)
    print(f"Rules fired: {len(rows)} (checkov {sum(r['tool']=='checkov' for r in rows)}, trivy {sum(r['tool']=='trivy' for r in rows)})")
    print("By mapping:", collections.Counter(r["mapping"] for r in rows).most_common())
    print("By category:", collections.Counter(r["category"] for r in rows).most_common())
    print("Verdet conflicts (same rule, two categories; first kept):", len(conflicts))
    for c in conflicts: print("  ", c)
    unused = [k for k in ext if k not in fired]
    if unused: print("Extension rules that did not fire:", unused)
    out = sorted((r for r in rows if r["mapping"] == "outside"), key=lambda r: -(r["fired_terragoat"] + r["fired_sadcloud"]))
    print("\nTop 25 Outside Taxonomy rules by number of alerts:")
    for r in out[:25]:
        print(f"  {r['tool']:7} {r['rule_id']:18} tg={r['fired_terragoat']:3} sad={r['fired_sadcloud']:3}  {r['rule_name'][:75]}")
    print(f"\nWritten: {a.out}")

if __name__ == "__main__":
    main()
