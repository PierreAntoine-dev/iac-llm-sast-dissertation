"""Unit tests for src/stats.py on small invented data with known answers.
Run from the project root:  python3 -m unittest tests/test_stats.py
"""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
from stats import prf, wilson, mcnemar_exact, holm, boot_p, pct, dropped_items


class TestStats(unittest.TestCase):
    def test_prf(self):
        self.assertEqual(prf(8, 2, 2), (0.8, 0.8, 0.8))
        self.assertEqual(prf(0, 0, 5), (0.0, 0.0, 0.0))
        p, r, f = prf(6, 2, 4)
        self.assertAlmostEqual(p, 0.75); self.assertAlmostEqual(r, 0.6); self.assertAlmostEqual(f, 12 / 18)

    def test_wilson(self):          # textbook value for 8/10
        lo, hi = wilson(8, 10)
        self.assertAlmostEqual(lo, 0.4902, places=3); self.assertAlmostEqual(hi, 0.9433, places=3)

    def test_mcnemar(self):         # all 5 discordant pairs on one side: p = 2 * (1/2)^5
        self.assertAlmostEqual(mcnemar_exact(0, 5), 0.0625)
        self.assertEqual(mcnemar_exact(0, 0), 1.0)
        self.assertEqual(mcnemar_exact(3, 3), 1.0)

    def test_holm(self):            # sorted p: .01*3=.03, .03*2=.06, .04*1 -> monotone .06
        self.assertEqual([round(x, 4) for x in holm([0.01, 0.04, 0.03])], [0.03, 0.06, 0.06])

    def test_boot_p(self):
        self.assertAlmostEqual(boot_p([0.1] * 999), 2 / 1000)      # never crosses zero
        self.assertEqual(boot_p([-1, 1] * 500), 1.0)               # centred on zero

    def test_pct(self):
        self.assertEqual(pct([1, 2, 3, 4, 5], 0.5), 3)

    def test_dropped_items(self):   # tier filter and robustness view (oracle items found by >= 1 scanner)
        rows = {"a": ("TP", "1", "checkov;gemma"), "b": ("TP", "2b", "trivy"), "c": ("TP", "1", "gemma"),
                "d": ("FP", "", "deepseek;gemma")}
        self.assertEqual(dropped_items(rows), set())
        self.assertEqual(dropped_items(rows, exclude_tier="2b"), {"b"})
        self.assertEqual(dropped_items(rows, scope="scanners"), {"c", "d"})
        self.assertEqual(dropped_items(rows, "2b", "scanners"), {"b", "c", "d"})


if __name__ == "__main__":
    unittest.main()
