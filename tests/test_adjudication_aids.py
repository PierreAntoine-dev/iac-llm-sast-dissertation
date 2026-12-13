"""Tests for the category-filtered aids of src/adjudication_sheet.py (v4, 12 Dec 2026), invented files only.
Run from the project root:  python3 -m unittest tests/test_adjudication_aids.py
"""
import os, shutil, sys, tempfile, unittest
HERE = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(HERE, "src"))
import adjudication_sheet as A

MAIN = '''variable "cgid" {
  default = "x"
}
variable "region" {
  default = "us-east-1"
}
variable "db_password" {
  default = "not-a-real-secret"
}
variable "whitelist" {
  type = list(string)
}
resource "aws_vpc" "v" {
  cidr_block = "10.0.0.0/16"
}
resource "aws_subnet" "s" {
  vpc_id = aws_vpc.v.id
}
resource "aws_iam_role" "r" {
  name = "role-${var.cgid}"
}
resource "aws_iam_policy" "p" {
  policy = "{}"
}
resource "aws_iam_role_policy_attachment" "a" {
  role       = aws_iam_role.r.name
  policy_arn = aws_iam_policy.p.arn
}
resource "aws_iam_instance_profile" "ip" {
  role = aws_iam_role.r.name
}
resource "aws_instance" "i" {
  subnet_id            = aws_subnet.s.id
  iam_instance_profile = aws_iam_instance_profile.ip.name
  tags = { Name = "i-${var.cgid}" }
}
resource "aws_db_instance" "d" {
  password  = var.db_password
  subnet_id = aws_subnet.s.id
  region    = var.region
}
resource "aws_security_group" "g" {
  cidr_blocks = var.whitelist
}
'''
OTHER = '''resource "aws_s3_bucket" "b" {
  bucket = "x"
}
'''


class TestAids(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.T = tempfile.mkdtemp()
        cls.old_root = A.ROOT
        A.ROOT = cls.T
        os.makedirs(f"{cls.T}/corpora/tc")
        open(f"{cls.T}/corpora/tc/main.tf", "w").write(MAIN)
        open(f"{cls.T}/corpora/tc/other.tf", "w").write(OTHER)

    @classmethod
    def tearDownClass(cls):
        A.ROOT = cls.old_root
        shutil.rmtree(cls.T)

    def labels(self, address, category):
        return [x[1].split(" ")[0] for x in A.referenced_blocks("tc", "main.tf", address, category)]

    def test_iam_chain(self):
        got = self.labels("aws_instance.i", "admin_by_default")
        self.assertIn("aws_iam_instance_profile.ip", got)          # instance -> profile
        self.assertIn("aws_iam_role.r", got)                       # profile -> role (2nd level)
        self.assertNotIn("aws_subnet.s", got)                      # network block filtered out
        self.assertNotIn("variable.cgid", got)                     # naming variable hidden

    def test_reverse_policy(self):
        got = self.labels("aws_iam_role.r", "access_policy")
        self.assertIn("aws_iam_role_policy_attachment.a", got)     # attachment refers to the role
        self.assertIn("aws_iam_policy.p", got)                     # and the policy it attaches
        self.assertIn("aws_iam_instance_profile.ip", got)

    def test_secret_variables(self):
        got = self.labels("aws_db_instance.d", "hardcoded_secret")
        self.assertEqual(got, ["variable.db_password"])            # default only; region hidden; subnet out

    def test_other_category_same_file(self):
        got = self.labels("aws_db_instance.d", "encryption_at_rest")
        self.assertIn("aws_subnet.s", got)                         # same-file reference, 1 level
        self.assertNotIn("aws_vpc.v", got)                         # no 2nd level
        self.assertNotIn("variable.region", got)

    def test_variable_without_default_kept_for_effective_value(self):
        got = self.labels("aws_security_group.g", "ip_address_binding")
        self.assertEqual(got, ["variable.whitelist"])

    def test_v3_behaviour_without_category(self):
        got = self.labels("aws_instance.i", None)
        self.assertIn("aws_subnet.s", got)
        self.assertIn("variable.cgid", got)

    def test_reference_rules_and(self):
        rules = [("checkov", "R1", "Ensure IAM role allows only specific principals", "access_policy"),
                 ("checkov", "R2", "Ensure IAM policies are attached only to groups", "access_policy"),
                 ("trivy", "R3", "S3 bucket has public access", "access_policy")]
        self.assertEqual([r[1] for r in A.reference_rules(rules, "aws_iam_role.r", "access_policy")], ["R1"])
        self.assertEqual([r[1] for r in A.reference_rules(rules, "aws_iam_user.u", "access_policy")], ["R1", "R2"])  # OR fallback

    def test_mask_keeps_references(self):
        """v3 bug (CloudGoat beanstalk_secrets): secret_id = aws_secretsmanager_secret.x.id was masked."""
        self.assertIn("aws_secretsmanager_secret.f.id", A.mask("  secret_id     = aws_secretsmanager_secret.f.id"))
        self.assertIn("var.final_flag", A.mask("  secret_string = var.final_flag"))
        self.assertIn('"${aws_iam_role.r.arn}"', A.mask('  secret_arn = "${aws_iam_role.r.arn}"'))
        self.assertIn("written in clear", A.mask('  password = "hunter2"'))
        self.assertNotIn("hunter2", A.mask('  password = "hunter2"'))


if __name__ == "__main__":
    unittest.main()
