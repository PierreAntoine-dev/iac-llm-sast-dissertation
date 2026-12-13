"""Unit tests for src/repeated_blocks.py (normalised block content). Run from the project root:
python3 -m unittest tests/test_repeated_blocks.py
"""
import os, sys, unittest
sys.path.insert(0, os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "src"))
from repeated_blocks import signature

A = '''resource "aws_rds_cluster" "a" {
  cluster_identifier = "a-cluster"  # first copy
  storage_encrypted  = false
  tags = {
    Name = "a"
  }
}'''.splitlines()
B = '''resource "aws_rds_cluster" "b" {
  cluster_identifier = "b-cluster"
  storage_encrypted = false
  tags = { Name = "b" }
}'''.splitlines()
C = '''resource "aws_rds_cluster" "c" {
  cluster_identifier = "c-cluster"
  storage_encrypted  = true
}'''.splitlines()
P1 = '''resource "aws_db_parameter_group" "p1" {
  name = "p1"
  parameter {
    name  = "require_secure_transport"
    value = "1"
  }
}'''.splitlines()
P2 = [l.replace("p1", "p2").replace("require_secure_transport", "general_log") for l in P1]


class TestRepeatedBlocks(unittest.TestCase):
    def test_naming_ignored(self):      # name label, identifier, multi-line or one-line tags, comments, spacing
        self.assertEqual(signature(A), signature(B))

    def test_setting_differs(self):     # a security setting differs: not the same content
        self.assertNotEqual(signature(A), signature(C))

    def test_nested_name_kept(self):    # nested "name" inside a parameter block is meaningful
        self.assertNotEqual(signature(P1), signature(P2))


if __name__ == "__main__":
    unittest.main()
