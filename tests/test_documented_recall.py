"""Tests for src/documented_recall.py on invented data only (no real sadcloud output is read).
Run from the project root:  python3 -m unittest tests/test_documented_recall.py
"""
import csv, os, shutil, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "src"))
from documented_recall import documented_items, recall_rows

REF = [  # module, flag, enabled, key_block, category, detectable, set_by_variable
    ("s3", "no_encryption", "1", "modules/aws/s3/main.tf:aws_s3_bucket.b", "encryption_at_rest", "yes", "0"),
    ("s3", "no_logging", "1", "modules/aws/s3/main.tf:aws_s3_bucket.b", "Logging and monitoring", "yes", "1"),
    ("s3", "dup_same_key", "1", "modules/aws/s3/main.tf:aws_s3_bucket.b", "encryption_at_rest", "yes", "0"),
    ("ec2", "two_cats", "1", "modules/aws/ec2/main.tf:aws_instance.i", "encryption_at_rest;logging_monitoring", "yes", "0"),
    ("ct", "not_configured", "1", "", "logging_monitoring", "no", "0"),
    ("net", "needs_network", "1", "", "excluded", "", "0"),
    ("iam", "off", "0", "modules/aws/iam/main.tf:aws_iam_policy.p", "admin_by_default", "yes", "0"),
]
ROWS = [dict(zip(["module", "flag", "enabled_by_all_findings", "key_block", "verdet_category", "detectable_in_code", "set_by_variable"], r)) for r in REF]
K = lambda f, a, c: ("sadcloud", f, a, c)
S3, EC2 = "modules/aws/s3/main.tf", "modules/aws/ec2/main.tf"


class TestDocumentedRecall(unittest.TestCase):
    def test_items(self):
        items, hidden, skipped = documented_items(ROWS)
        self.assertEqual(set(items), {K(S3, "aws_s3_bucket.b", "encryption_at_rest"), K(S3, "aws_s3_bucket.b", "logging_monitoring"),
                                      K(EC2, "aws_instance.i", "encryption_at_rest"), K(EC2, "aws_instance.i", "logging_monitoring")})
        self.assertTrue(items[K(S3, "aws_s3_bucket.b", "logging_monitoring")]["set_by_variable"])
        self.assertEqual(len(hidden), 1)                         # not detectable in code: listed apart
        self.assertEqual(sum(skipped.values()), 2)               # excluded row + not enabled by all_findings

    def test_recall(self):
        items, _, _ = documented_items(ROWS)
        systems = {"checkov": {K(S3, "aws_s3_bucket.b", "encryption_at_rest"), K(S3, "aws_s3_bucket.b", "logging_monitoring"),
                               K(S3, "aws_s3_bucket.other", "access_policy")},
                   "trivy": set()}
        r = {x[0]: x for x in recall_rows(items, systems)}
        self.assertEqual(r["checkov"][1:4], [4, 2, 0.5])          # 2 of 4 documented items; extra key ignored
        self.assertEqual(r["checkov"][6:9], [1, 1, 1.0])          # set_by_variable subgroup: 1 of 1
        self.assertEqual(r["trivy"][1:4], [4, 0, 0.0])

    def test_end_to_end(self):
        T = tempfile.mkdtemp()
        try:
            os.makedirs(f"{T}/src"); os.makedirs(f"{T}/configs")
            shutil.copy(os.path.join(HERE, "src", "documented_recall.py"), f"{T}/src/")
            with open(f"{T}/configs/ref.csv", "w", newline="") as f:
                w = csv.DictWriter(f, fieldnames=ROWS[0].keys()); w.writeheader(); w.writerows(ROWS)
            def write(path, header, rows):
                os.makedirs(os.path.dirname(f"{T}/{path}"), exist_ok=True)
                with open(f"{T}/{path}", "w", newline="") as f:
                    w = csv.writer(f); w.writerow(header); w.writerows(rows)
            sh = ["corpus", "file", "address", "category", "rules", "alerts"]
            write("results/normalised/sadcloud/s1/checkov.csv", sh, [list(K(S3, "aws_s3_bucket.b", "encryption_at_rest")) + ["r", 1]])
            write("results/normalised/sadcloud/s1/trivy.csv", sh, [list(K(EC2, "aws_instance.i", "logging_monitoring")) + ["r", 1]])
            write("results/normalised/llm/l1/m1.csv", ["corpus", "file", "address", "category", "seeds", "majority"],
                  [list(K(EC2, "aws_instance.i", "encryption_at_rest")) + ["1;2", 1], list(K(S3, "aws_s3_bucket.b", "logging_monitoring")) + ["3", 0]])
            write("oracle/items.csv", ["corpus", "file", "address", "category", "stratum", "label", "tier", "tools"],
                  [list(K(S3, "aws_s3_bucket.b", "encryption_at_rest")) + ["single_sast", "TP", "1", "checkov"],
                   list(K(EC2, "aws_instance.i", "logging_monitoring")) + ["single_sast", "FP", "", "trivy"]])
            run = lambda *x: subprocess.run([sys.executable, "src/documented_recall.py", "--reference", "configs/ref.csv",
                                            "--sast-run", "s1", "--out", "dr", *x], cwd=T, capture_output=True, text=True)
            r = run()
            self.assertIn("STOP", r.stdout + r.stderr)                       # LLMs need --llm-run or --scanners-only
            r = run("--scanners-only")
            rec = {x["system"]: x for x in csv.DictReader(open(f"{T}/dr/recall.csv"))}
            self.assertEqual(set(rec), {"checkov", "trivy"})                 # no LLM before the adjudication
            r = run("--llm-run", "l1", "--oracle", "oracle/items.csv")
            rec = {x["system"]: x for x in csv.DictReader(open(f"{T}/dr/recall.csv"))}
            self.assertEqual(rec["m1"]["found"], "1")                        # majority key only (single-run key ignored)
            self.assertEqual(rec["checkov|m1"]["found"], "2")
            self.assertEqual(rec["checkov&m1"]["found"], "0")
            self.assertIn("2 documented items not in the oracle", r.stdout)
            self.assertIn("1 documented items judged FP", r.stdout)          # contradiction flagged
        finally:
            shutil.rmtree(T)

    def test_alternatives(self):
        """'|' = one item found through any alternative block or category; ';' = separate items."""
        rows = [dict(zip(["module", "flag", "enabled_by_all_findings", "key_block", "verdet_category", "detectable_in_code", "set_by_variable"], r)) for r in [
            ("s3", "public", "1", f"{S3}:data.aws_iam_policy_document.p|{S3}:aws_s3_bucket_policy.p", "access_policy", "yes", "0"),
            ("rds", "public", "1", "m/rds.tf:aws_db_instance.d", "access_policy|ip_address_binding", "yes", "1"),
            ("rds", "enc", "1", "m/rds.tf:aws_db_instance.d", "encryption_at_rest", "yes", "0"),
            ("sg", "plain", "1", "m/sg.tf:aws_security_group.g", "ip_address_binding;encryption_in_transit", "yes", "0")]]
        items, _, _ = documented_items(rows)
        self.assertEqual(len(items), 5)                           # s3 1 + rds 2 + sg 2
        systems = {"a": {K(S3, "aws_s3_bucket_policy.p", "access_policy"),        # second block of the s3 item
                         K("m/rds.tf", "aws_db_instance.d", "ip_address_binding"),  # second category of the rds item
                         K("m/sg.tf", "aws_security_group.g", "ip_address_binding")},
                   "b": {K(S3, "data.aws_iam_policy_document.p", "access_policy"),
                         K(S3, "aws_s3_bucket_policy.p", "access_policy")}}     # both blocks: still one item
        r = {x[0]: x for x in recall_rows(items, systems)}
        self.assertEqual(r["a"][1:3], [5, 3])
        self.assertEqual(r["b"][1:3], [5, 1])

    def test_overlap_stops(self):
        """One finding must never validate two documented items."""
        rows = [dict(zip(["module", "flag", "enabled_by_all_findings", "key_block", "verdet_category", "detectable_in_code", "set_by_variable"], r)) for r in [
            ("eks", "public", "1", "m/eks.tf:aws_eks_cluster.c", "access_policy|ip_address_binding", "yes", "0"),
            ("eks", "global", "1", "m/eks.tf:aws_eks_cluster.c", "ip_address_binding", "yes", "0")]]
        with self.assertRaises(ValueError):
            documented_items(rows)


if __name__ == "__main__":
    unittest.main()
