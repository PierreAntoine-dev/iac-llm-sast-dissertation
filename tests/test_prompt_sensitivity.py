"""Unit tests for src/prompt_sensitivity.py. Run from the project root:
python3 -m unittest tests/test_prompt_sensitivity.py
"""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
from prompt_sensitivity import jaccard, summary


class TestPromptSensitivity(unittest.TestCase):
    def test_jaccard(self):
        self.assertEqual(jaccard({1, 2, 3}, {2, 3, 4}), 0.5)      # 2 common / 4 in the union
        self.assertEqual(jaccard({1}, {2}), 0.0)
        self.assertEqual(jaccard(set(), set()), 1.0)              # both found nothing: identical

    def test_summary(self):
        self.assertEqual(summary([0.5, 1.0, 0.0]), (0.5, 0.0, 1.0))


if __name__ == "__main__":
    unittest.main()
