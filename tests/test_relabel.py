"""Unit tests for src/relabel.py on small invented data with known answers.
Run from the project root:  python3 -m unittest tests/test_relabel.py
"""
import os, random, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
from relabel import agreement, stratified_sample


def table(tt, tf, ft, ff):          # first/second decision counts -> list of pairs
    return [("TP", "TP")] * tt + [("TP", "FP")] * tf + [("FP", "TP")] * ft + [("FP", "FP")] * ff


class TestRelabel(unittest.TestCase):
    def test_textbook_kappa(self):  # classic 2x2 example (n = 50): po 0.70, pe 0.50, kappa 0.40
        po, k, ac1 = agreement(table(20, 5, 10, 15))
        self.assertAlmostEqual(po, 0.70); self.assertAlmostEqual(k, 0.40)
        self.assertAlmostEqual(ac1, (0.70 - 0.495) / (1 - 0.495))      # pi = 0.55, pe = 2 x 0.55 x 0.45

    def test_prevalence_paradox(self):  # 90% agreement, almost all TP: kappa near 0, AC1 high
        po, k, ac1 = agreement(table(90, 5, 5, 0))
        self.assertAlmostEqual(po, 0.90); self.assertAlmostEqual(k, (0.90 - 0.905) / 0.095)
        self.assertAlmostEqual(ac1, (0.90 - 0.095) / 0.905)
        self.assertLess(k, 0); self.assertGreater(ac1, 0.85)

    def test_all_tp(self):          # one category only: kappa undefined, AC1 = 1
        po, k, ac1 = agreement(table(10, 0, 0, 0))
        self.assertEqual((po, k, ac1), (1.0, None, 1.0))

    def test_stratified(self):      # ceil(15%) in each corpus x decision stratum
        items = [{"corpus": c, "decision": d} for c, d, n in (("t", "TP", 60), ("t", "FP", 20), ("s", "TP", 100), ("s", "FP", 7))
                 for _ in range(n)]
        chosen, sizes = stratified_sample(items, 0.15, random.Random(1))
        self.assertEqual(sizes, {("s", "FP"): (7, 2), ("s", "TP"): (100, 15), ("t", "FP"): (20, 3), ("t", "TP"): (60, 9)})
        self.assertEqual(len(chosen), 29)


if __name__ == "__main__":
    unittest.main()
