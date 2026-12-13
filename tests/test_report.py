"""End-to-end test of src/report.py on invented data (stats.py then report.py). No real output is read.
Run from the project root:  python3 -m unittest tests/test_report.py
"""
import csv, os, shutil, subprocess, sys, tempfile, unittest
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class TestReport(unittest.TestCase):
    def test_tables(self):
        T = tempfile.mkdtemp()
        try:
            os.makedirs(f"{T}/src")
            for f in ("stats.py", "report.py"):
                shutil.copy(os.path.join(HERE, "src", f), f"{T}/src/")
            def write(path, header, rows):
                os.makedirs(os.path.dirname(f"{T}/{path}"), exist_ok=True)
                with open(f"{T}/{path}", "w", newline="") as f:
                    w = csv.writer(f); w.writerow(header); w.writerows(rows)
            K = lambda c, i, cat: [c, f"f{i}.tf", f"aws_x.b{i}", cat]
            # oracle: tg: k1 TP enc (tier 1), k2 TP log (2a), k3 FP; sc: k4 TP enc (2b), k5 TP access (1)
            write("oracle/items.csv", ["corpus", "file", "address", "category", "stratum", "label", "tier", "tools"], [
                K("tg", 1, "encryption_at_rest") + ["consensus", "TP", "1", "checkov;trivy;m1"],
                K("tg", 2, "logging_monitoring") + ["llm_only", "TP", "2a", "m1"],
                K("tg", 3, "access_policy") + ["single_sast", "FP", "", "checkov"],
                K("sc", 4, "encryption_at_rest") + ["single_sast", "TP", "2b", "trivy"],
                K("sc", 5, "access_policy") + ["single_sast", "TP", "1", "checkov"]])
            sh = ["corpus", "file", "address", "category", "rules", "alerts"]
            write("results/normalised/tg/s1/checkov.csv", sh, [K("tg", 1, "encryption_at_rest") + ["r", 1], K("tg", 3, "access_policy") + ["r", 1],
                                                              K("tg", 9, "outside_taxonomy") + ["r", 1]])
            write("results/normalised/tg/s1/trivy.csv", sh, [K("tg", 1, "encryption_at_rest") + ["r", 1]])
            write("results/normalised/sc/s1/checkov.csv", sh, [K("sc", 5, "access_policy") + ["r", 1]])
            write("results/normalised/sc/s1/trivy.csv", sh, [K("sc", 4, "encryption_at_rest") + ["r", 1], K("sc", 8, "outside_taxonomy") + ["r", 1]])
            lh = ["corpus", "file", "address", "category", "seeds", "majority"]
            write("results/normalised/llm/l1/m1.csv", lh, [K("tg", 1, "encryption_at_rest") + ["1;2;3", 1], K("tg", 2, "logging_monitoring") + ["1;2", 1],
                                                          K("tg", 7, "access_policy") + ["3", 0]])
            write("results/normalised/llm/l1/m2.csv", lh, [])
            base = ["--oracle", "oracle/items.csv", "--sast-run", "s1", "--llm-run", "l1", "--corpora", "tg", "sc", "--B", "200"]
            for out, extra in (("st", []), ("st2b", ["--exclude-tier", "2b"])):
                r = subprocess.run([sys.executable, "src/stats.py", *base, "--out", out, *extra], cwd=T, capture_output=True, text=True)
                self.assertEqual(r.returncode, 0, r.stderr)
            r = subprocess.run([sys.executable, "src/report.py", "--stats", "st", "--oracle", "oracle/items.csv", "--sast-run", "s1",
                                "--llm-run", "l1", "--corpora", "tg", "sc", "--out", "rep", "--sensitivity", "no_tier_2b=st2b"],
                               cwd=T, capture_output=True, text=True)
            self.assertEqual(r.returncode, 0, r.stderr)
            t1 = {(x["system"], x["scope"]): x for x in csv.DictReader(open(f"{T}/rep/T1_rq1_metrics.csv"))}
            self.assertEqual((t1[("checkov", "pooled")]["TP"], t1[("checkov", "pooled")]["FP"], t1[("checkov", "pooled")]["FN"]), ("2", "1", "2"))
            self.assertEqual(t1[("checkov", "pooled")]["outside taxonomy share"], "1/4 (25%)")
            self.assertEqual(t1[("trivy", "sc")]["outside taxonomy share"], "1/2 (50%)")
            self.assertEqual(t1[("m1", "pooled")]["TP"], "2")                   # single-run key ignored
            t3 = {x["category"]: x for x in csv.DictReader(open(f"{T}/rep/T3_rq2_categories.csv"))}
            self.assertEqual((t3["all"]["oracle TP"], t3["all"]["checkov found"], t3["all"]["m1 only"], t3["all"]["trivy only"]), ("4", "2", "1", "1"))
            self.assertEqual(t3["encryption_at_rest"]["m1 missed"], "1")
            t4 = {x["tier"]: x for x in csv.DictReader(open(f"{T}/rep/T4_rq2_tiers.csv"))}
            self.assertEqual((t4["2b"]["oracle TP"], t4["2b"]["trivy found"], t4["2b"]["m1 found"]), ("1", "1", "0"))
            self.assertEqual(len(list(csv.DictReader(open(f"{T}/rep/T2_rq1_tests.csv")))), 4)
            self.assertEqual(len(list(csv.DictReader(open(f"{T}/rep/T6_rq3_tests.csv")))), 16)
            t7 = {x["system"]: x for x in csv.DictReader(open(f"{T}/rep/T7_sensitivity.csv"))}
            self.assertNotEqual(t7["trivy"]["F1 primary"], t7["trivy"]["F1 no_tier_2b"])   # trivy loses its 2b item
            self.assertIn("T1 (RQ1)", open(f"{T}/rep/tables.md").read())
        finally:
            shutil.rmtree(T)


if __name__ == "__main__":
    unittest.main()
