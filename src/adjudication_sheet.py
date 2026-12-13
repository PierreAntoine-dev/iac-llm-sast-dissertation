#!/usr/bin/env python3
"""Blind adjudication sheet (Chapter 3, section 3.6 rules; version of 8 Dec 2026).

  python3 src/adjudication_sheet.py --corpus terragoat_aws --sast-run final --llm-run final \
      --out adjudication/terragoat_aws [--files configs/calibration_files.txt] [--seed 2026]

Candidates = keys (file, address, category) in the 8 categories from the normalised outputs:
scanners (results/normalised/<corpus>/<sast-run>/{checkov,trivy}.csv) and LLMs
(results/normalised/llm/<llm-run>/<model>.csv). An LLM key is a candidate only if it is in that
model's majority set (found in at least 2 of the 3 seeds, column majority = 1). LLM keys found in
a single run are counted and listed in hidden.csv, never adjudicated. Excluded: outside_taxonomy,
unknown LLM addresses (counted false positives without review), module addresses.

Strata (every candidate is adjudicated, no sampling, no cap):
  consensus   = both scanners
  single_sast = exactly one scanner
  llm_only    = no scanner, at least one LLM majority set
Outputs in --out:
  sheet.csv      blind sheet for the author (no tool names): item_id, corpus, file, address,
                 category, decision (TP/FP), tier (1/2a/2b), doc_ref, note
  view.html      the same items with the code of the block (secrets masked), for reading
  hidden.csv     item_id -> stratum, tools, seeds, majority, single-run LLMs (do not open before deciding)
Prints counts only.
"""
import argparse, csv, glob, html, os, random, re, sys
from collections import defaultdict, Counter

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "src"))
from normalise import blocks  # same parser as the keys

SECRET_ATTR = re.compile(r'^(\s*(?:export\s+)?"?[\w-]*(password|passwd|secret|token|access_key|secret_key|private_key|credential)[\w-]*"?\s*[=:]\s*)(.+)$', re.I)
AWS_KEY = re.compile(r'(A3T[A-Z0-9]|AKIA|ASIA|AGPA|AIDA|AROA|ANPA|ANVA)[A-Z0-9]{16}')
LONG_TOKEN = re.compile(r'(?<![\w/+])[A-Za-z0-9/+]{32,}={0,2}(?![\w/+])')


ENUM_VALUES = re.compile(r'^\s*"?(required|optional|enabled|disabled|true|false|none)"?\s*(#.*)?$', re.I)


TF_REF = re.compile(r'^\s*"?(\$\{)?\s*((var|local|data|module)\.|aws_\w+\.)')


def mask(line):
    """Hide literal secret values only. v4 (12 Dec): Terraform references (var., local., data., module.,
    aws_<type>.<name>, also inside "${...}") are never masked (v3 masked aws_ references by mistake),
    and the mask says that a literal value is written in clear in the file."""
    m = SECRET_ATTR.match(line)
    if m and not TF_REF.match(m.group(3)) and not ENUM_VALUES.match(m.group(3)):
        line = m.group(1) + '"***masked: literal value written in clear in the file***"'
    line = AWS_KEY.sub("***masked: AWS key written in clear***", line)
    return LONG_TOKEN.sub("***masked: long token written in clear***", line)


def excerpt(corpus, rel, address):
    path = os.path.join(ROOT, "corpora", corpus, rel)
    if not os.path.isfile(path):
        return "(file not found)"
    lines = open(path, encoding="utf-8", errors="replace").read().splitlines()
    for b in blocks(path):
        if b[3] == address:
            return "\n".join(f"{n:4} {mask(lines[n - 1])}" for n in range(b[0], b[1] + 1))
    return "(block not found)"


SYNONYMS = {"instance": ["EC2", "instance"], "s3": ["S3"], "db": ["RDS", "database"], "rds": ["RDS"],
            "security": ["security group"], "iam": ["IAM"], "cloudwatch": ["CloudWatch"], "log": ["log group", "logging"],
            "lambda": ["Lambda"], "eks": ["EKS"], "elasticsearch": ["Elasticsearch", "OpenSearch"], "ebs": ["EBS"],
            "kms": ["KMS"], "vpc": ["VPC"], "subnet": ["subnet"], "lb": ["load balancer", "ELB", "ALB"], "elb": ["ELB", "load balancer"],
            "sqs": ["SQS"], "sns": ["SNS"], "ecr": ["ECR"], "redshift": ["Redshift"], "cloudtrail": ["CloudTrail"],
            "neptune": ["Neptune"], "dynamodb": ["DynamoDB"], "ecs": ["ECS"], "glue": ["Glue"], "secretsmanager": ["Secrets Manager"],
            "cloudfront": ["CloudFront"], "api": ["API Gateway"], "sagemaker": ["SageMaker"], "efs": ["EFS"], "elasticache": ["ElastiCache"],
            "ses": ["SES"], "config": ["Config"], "acm": ["ACM", "certificate"], "route": ["route"], "ami": ["AMI"], "launch": ["launch"],
            "provider": ["provider", "credentials"], "variable": ["secret", "credentials"]}


def registry_url(address):
    parts = address.split(".")
    t = parts[1] if parts[0] in ("data", "variable", "provider") and len(parts) > 2 else parts[0]
    if parts[0] in ("variable", "provider"):
        return "https://developer.hashicorp.com/terraform/language/values/variables" if parts[0] == "variable" \
            else "https://registry.terraform.io/providers/hashicorp/aws/latest/docs"
    kind = "data-sources" if parts[0] == "data" else "resources"
    return f"https://registry.terraform.io/providers/hashicorp/aws/latest/docs/{kind}/{t.replace('aws_', '', 1)}"


def load_rules(path):
    rules = []
    with open(os.path.join(ROOT, path), newline="", encoding="utf-8") as f:
        rd = csv.reader(f); next(rd, None)
        for row in rd:
            if len(row) >= 4:
                rules.append((row[0], row[1], row[2], row[3].strip().lower()))
    return rules


def reference_rules(rules, address, category, cap=8):
    """Taxonomy rules of the same category whose description names the resource type.
    v4 (12 Dec): every word of the type must match (AND), falling back to any word (OR) only when
    AND finds nothing; at most `cap` rules (less keyword noise)."""
    parts = address.split(".")
    t = parts[1] if parts[0] == "data" and len(parts) > 2 else parts[0]
    words = [w for w in t.replace("aws_", "", 1).split("_") if w][:2]
    groups = [SYNONYMS.get(w, [w]) for w in words]
    same = [r for r in rules if r[3] == category]
    hit = lambda r, g: any(k.lower() in r[2].lower() for k in g)
    hits = [r for r in same if groups and all(hit(r, g) for g in groups)]
    if not hits:
        hits = [r for r in same if any(hit(r, g) for g in groups)]
    return sorted(set(hits))[:cap]


NAMING_VARS = re.compile(r'^(cgid|cg_?id|region|aws_region|profile|aws_profile|scenario[-_]name|name|name_prefix|prefix|'
                         r'project|environment|env|stage|owner|tags|default_tags)$', re.I)
POLICY_TYPES = re.compile(r'^(data\.)?aws_(iam_\w+|\w*_policy(_attachment)?|s3_bucket_acl|s3_bucket_public_access_block)\.')


def _index(corpus, rel):
    """All named blocks of the item's folder: {address: (file relative to the corpus, lines, first line)}."""
    folder = os.path.dirname(os.path.join(ROOT, "corpora", corpus, rel))
    index = {}
    for f in sorted(glob.glob(os.path.join(folder, "*.tf"))):
        lines = open(f, encoding="utf-8", errors="replace").read().splitlines()
        for b in blocks(f):
            if b[3]:
                index[b[3]] = (os.path.relpath(f, os.path.join(ROOT, "corpora", corpus)), lines[b[0] - 1:b[1]], b[0])
    return index


def _refers(body, other):
    """True if the text `body` references the block `other`."""
    if other.startswith("variable."):
        return re.search(rf'\bvar\.{re.escape(other[len("variable."):])}(?![\w-])', body) is not None
    return re.search(rf'(?<![\w.-]){re.escape(other)}(?![\w-])', body) is not None


def _keep(other, index, category, item_file):
    """Category filter (lever 2, 12 Dec): which referenced blocks help to judge this category."""
    if other.startswith("variable."):
        if NAMING_VARS.match(other[len("variable."):]):
            return False                                   # names, region, scenario id: never decisive
        if category == "hardcoded_secret":                 # a secret needs a written value: variables with a default
            return any(re.match(r'\s*default\s*=', l) for l in index[other][1])
        return True                                        # effective value: the variable may decide
    if category in ("admin_by_default", "access_policy"):
        return bool(POLICY_TYPES.match(other))             # IAM chain: profile, role, policies, attachments, documents
    if category == "hardcoded_secret":
        return False
    return index[other][0] == item_file                    # other categories: same-file references only


def referenced_blocks(corpus, rel, address, category=None, cap=12):
    """Blocks that help to judge the item: [(file, label, code)].
    category None = v3 behaviour (every reference, 2 levels). With a category (v4, 12 Dec):
    - admin_by_default, access_policy: the IAM/policy chain, 2 levels forward (instance -> profile -> role)
      plus the policy blocks that refer to the item and what they reference (role <- attachment -> policy,
      bucket <- bucket policy -> policy document);
    - hardcoded_secret: referenced variables that have a default;
    - other categories: same-file references, 1 level;
    - naming variables (cgid, region, scenario name, tags...) are never shown.
    At most `cap` blocks; the number left out is stated."""
    index = _index(corpus, rel)
    if address not in index:
        return []
    item_file = index[address][0]
    depth_max = 2 if category in (None, "admin_by_default", "access_policy") else 1
    out, seen, frontier = [], {address}, [(address, 1)]

    def show(other, label):
        f, lines, start = index[other]
        code = "\n".join(f"{start + i:4} {mask(l)}" for i, l in enumerate(lines[:40]))
        if len(lines) > 40:
            code += f"\n     ... ({len(lines) - 40} more lines)"
        out.append((f, label, code))

    while frontier:                                        # forward references
        cur, depth = frontier.pop(0)
        body = "\n".join(index[cur][1])
        for other in index:
            if other in seen or not _refers(body, other):
                continue
            if category is not None and not _keep(other, index, category, item_file):
                continue
            seen.add(other)
            show(other, other if depth == 1 else f"{other} (via {cur})")
            if depth < depth_max:
                frontier.append((other, depth + 1))
    if category in ("admin_by_default", "access_policy"):  # reverse: policy blocks that point to the item
        for other in list(index):
            if other in seen or not POLICY_TYPES.match(other) or not _refers("\n".join(index[other][1]), address):
                continue
            seen.add(other)
            show(other, f"{other} (refers to this block)")
            for nxt in index:                              # and what that policy block references
                if nxt not in seen and _refers("\n".join(index[other][1]), nxt) and _keep(nxt, index, category, item_file):
                    seen.add(nxt)
                    show(nxt, f"{nxt} (via {other})")
    if len(out) > cap:
        left = len(out) - cap
        out = out[:cap] + [("", f"{left} more referenced blocks not shown", "")]
    return out


def main():
    p = argparse.ArgumentParser()
    p.add_argument("--corpus", required=True)
    p.add_argument("--sast-run", required=True)
    p.add_argument("--llm-run", required=True)
    p.add_argument("--out", required=True)
    p.add_argument("--files", help="optional list of files to keep (paths relative to the corpus folder)")
    p.add_argument("--seed", type=int, default=2026)
    p.add_argument("--mapping", default="configs/rule_to_category.csv", help="rule-to-category table (reference rules shown to the adjudicator)")
    a = p.parse_args()
    rng = random.Random(a.seed)
    keep = None
    if a.files:
        keep = {l.strip() for l in open(os.path.join(ROOT, a.files)) if l.strip() and not l.startswith("#")}

    tools = defaultdict(set)                       # key -> scanners + LLMs whose majority set has the key
    single = defaultdict(set)                      # key -> LLMs that found it in one run only (not adjudicated)
    llm_info = defaultdict(dict)                   # key -> model -> (seeds, majority)
    st = Counter()
    for tool in ("checkov", "trivy"):
        f = os.path.join(ROOT, "results", "normalised", a.corpus, a.sast_run, f"{tool}.csv")
        for r in csv.DictReader(open(f)):
            if keep is not None and r["file"] not in keep:
                continue
            if r["category"] == "outside_taxonomy":
                st[f"{tool}: outside_taxonomy keys (not adjudicated)"] += 1
                continue
            tools[(r["file"], r["address"], r["category"])].add(tool)
    models = []
    for f in sorted(glob.glob(os.path.join(ROOT, "results", "normalised", "llm", a.llm_run, "*.csv"))):
        model = os.path.basename(f)[:-4]; models.append(model)
        for r in csv.DictReader(open(f)):
            if r["corpus"] != a.corpus or (keep is not None and r["file"] not in keep):
                continue
            maj = r["majority"].strip() == "1"
            kind = "majority" if maj else "single run"
            if r["category"] == "outside_taxonomy":
                st[f"{model}: outside_taxonomy keys, {kind} (not adjudicated)"] += 1
                continue
            if r["address"].startswith("unknown:"):
                st[f"{model}: unknown-address keys, {kind} (not adjudicated; false positives if majority)"] += 1
                continue
            k = (r["file"], r["address"], r["category"])
            llm_info[k][model] = (r["seeds"], r["majority"])
            (tools if maj else single)[k].add(model)
    if keep is not None:
        tools = {k: v for k, v in tools.items() if k[0] in keep}
        single = {k: v for k, v in single.items() if k[0] in keep}

    strata = defaultdict(list)
    for k, t in sorted(tools.items()):
        n_sast = len(t & {"checkov", "trivy"})
        strata["consensus" if n_sast == 2 else "single_sast" if n_sast == 1 else "llm_only"].append(k)
    single_only = sorted(k for k in single if k not in tools)   # found by one LLM run only, by nobody else
    strata["llm_single_run"] = single_only

    selected = set(tools)                          # every candidate is adjudicated (no sampling, no cap)
    for model in models:
        n_maj = sum(1 for k in strata["llm_only"] if model in tools[k])
        n_one = sum(1 for k in single_only if model in single[k])
        st[f"{model}: llm_only majority keys {n_maj} (adjudicated); single-run-only keys {n_one} (counted, not adjudicated)"] += 0

    by_block = defaultdict(list)
    for k in sorted(selected):
        by_block[(k[0], k[1])].append(k)
    block_order = sorted(by_block)
    rng.shuffle(block_order)                      # blocks in random order; a block's categories together
    items = [k for blk in block_order for k in by_block[blk]]
    rules = load_rules(a.mapping)
    ids = {k: f"{a.corpus[:2].upper()}{i + 1:03d}" for i, k in enumerate(items)}
    os.makedirs(os.path.join(ROOT, a.out), exist_ok=True)
    out = lambda n: os.path.join(ROOT, a.out, n)
    with open(out("sheet.csv"), "w", newline="", encoding="utf-8-sig") as f:
        w = csv.writer(f)
        w.writerow(["item_id", "corpus", "file", "address", "category", "registry", "reference_rules",
                    "decision", "tier", "doc_ref", "note"])
        for k in items:
            refs = "; ".join(f"{r[1]}: {r[2]}" for r in reference_rules(rules, k[1], k[2])) or "(none in the taxonomy table)"
            w.writerow([ids[k], a.corpus, k[0], k[1], k[2], registry_url(k[1]), refs, "", "", "", ""])
    with open(out("hidden.csv"), "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["item_id", "corpus", "file", "address", "category", "stratum", "selected", "tools", "single_run_llms"]
                   + [f"{m}_seeds" for m in models] + [f"{m}_majority" for m in models])
        for s, ks in strata.items():
            for k in ks:
                info = llm_info.get(k, {})
                w.writerow([ids.get(k, ""), a.corpus, *k, s, int(k in selected), ";".join(sorted(tools.get(k, ()))),
                            ";".join(sorted(single.get(k, ())))]
                           + [info.get(m, ("", ""))[0] for m in models] + [info.get(m, ("", ""))[1] for m in models])
    with open(out("view.html"), "w", encoding="utf-8") as f:
        f.write("<!DOCTYPE html><html><head><meta charset='utf-8'><title>Adjudication view</title>"
                "<style>body{font-family:sans-serif;max-width:60em;margin:auto}pre{background:#f4f4f4;padding:.6em;"
                "overflow-x:auto;font-size:.85em}h2{margin-top:2em;font-size:1.05em}</style></head><body>"
                f"<h1>Adjudication view: {html.escape(a.corpus)} ({len(items)} items)</h1>"
                "<p>Decide each item against the Verdet et al. (2025) guideline of its category. "
                "Tool names are hidden. Secrets are masked. Related blocks are filtered by category "
                "(IAM and policy chain for admin_by_default and access_policy; variables with a default for "
                "hardcoded_secret; same-file references otherwise; names, region and scenario variables hidden).</p>"
                + ("<p><b>Study configuration:</b> all_findings = true, so every misconfiguration flag of the "
                   "sadcloud modules is true, whatever the default shown in a variable block.</p>"
                   if "sadcloud" in a.corpus else ""))
        for k in items:
            url = registry_url(k[1])
            f.write(f"<h2>{ids[k]} | {html.escape(k[0])} | {html.escape(k[1])} | {html.escape(k[2])}</h2>"
                    f"<p><a href='{url}' target='_blank'>Terraform Registry: {html.escape(k[1].split('.')[0] if not k[1].startswith('data.') else k[1].split('.')[1])}</a></p>"
                    f"<pre>{html.escape(excerpt(a.corpus, k[0], k[1]))}</pre>")
            refs = reference_rules(rules, k[1], k[2])
            f.write("<p><b>Reference rules for this resource type and category</b> (study taxonomy; not the tools that flagged it):</p><ul>"
                    + ("".join(f"<li>{html.escape(r[1])}: {html.escape(r[2])}</li>" for r in refs) or "<li>none in the taxonomy table: judge with the category definition</li>")
                    + "</ul>")
            for rf, raddr, code in referenced_blocks(a.corpus, k[0], k[1], k[2]):
                if not rf:
                    f.write(f"<p><i>{html.escape(raddr)}</i></p>")
                    continue
                hint = (" (variable: gives the effective value; not a tier 2 relation)" if raddr.startswith("variable.")
                        else " (same file: tier 2a if it decides)" if rf == k[0] else " (other file: tier 2b if it decides)")
                f.write(f"<details><summary>Related block: {html.escape(raddr)} in {html.escape(rf)}{hint}</summary>"
                        f"<pre>{html.escape(code)}</pre></details>")
        f.write("</body></html>")

    leak = AWS_KEY.search(open(out("view.html"), encoding="utf-8").read())
    if leak:
        os.remove(out("view.html"))
        sys.exit("STOP: an AWS key pattern survived masking; view.html deleted. Report to Claude (do not paste the value).")
    print(f"== {a.corpus}: candidate keys {len(tools)} (block order seed {a.seed})")
    for s in ("consensus", "single_sast", "llm_only"):
        n_sel = sum(1 for k in strata[s] if k in selected)
        print(f"   {s}: {len(strata[s])} candidates, {n_sel} in the sheet")
    print(f"   llm_single_run: {len(single_only)} keys found in one LLM run only (counted, not in the sheet)")
    print(f"   items to adjudicate: {len(items)}")
    for k in sorted(st):
        print(f"   {k}" + (f": {st[k]}" if st[k] else ""))
    print(f"written: {a.out}/sheet.csv, view.html, hidden.csv (open hidden.csv only after deciding)")


if __name__ == "__main__":
    main()
