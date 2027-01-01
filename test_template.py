import unittest

import policy_lens

ANY = {"Effect": "Allow", "Action": "*", "Resource": "*"}


def template(statements, kind="AWS::IAM::Role"):
    return {"Resources": {"R": {"Type": kind, "Properties": {
        "Policies": [{"PolicyName": "p", "PolicyDocument": {"Statement": statements}}]}}}}


class TemplateTests(unittest.TestCase):
    def test_policies_inside_a_template_are_checked_and_named(self):
        found = policy_lens.audit_policy(template([ANY]), "t.json")["findings"]
        self.assertEqual(found[0]["path"], "Resources.R.Properties.Policies[0].PolicyDocument Statement[0].Action")

    def test_both_sides_of_a_condition_are_checked(self):
        choice = {"Fn::If": ["Prod", ANY, {"Ref": "AWS::NoValue"}]}
        found = policy_lens.audit_policy(template([choice]), "t.json")["findings"]
        self.assertIn("Wildcard action: *", [item["evidence"] for item in found])
        self.assertNotIn("structure", [item["category"] for item in found])

    def test_a_substituted_arn_is_read(self):
        statement = {"Effect": "Allow", "Action": "iam:PassRole",
                     "Resource": {"Fn::Sub": "arn:${AWS::Partition}:iam::${AWS::AccountId}:role/*"}}
        found = policy_lens.audit_policy(template([statement]), "t.json")["findings"]
        self.assertIn("iam:PassRole on every role", [item["evidence"] for item in found])

    def test_a_template_without_policies_is_clean(self):
        plain = {"Resources": {"B": {"Type": "AWS::S3::Bucket"}}}
        self.assertEqual(policy_lens.audit_policy(plain, "t.json")["findings"], [])

    def test_web_firewall_rules_are_not_policies(self):
        acl = {"Resources": {"W": {"Type": "AWS::WAFv2::WebACL", "Properties": {
            "Rules": [{"Statement": {"RateBasedStatement": {"Limit": 100}}}]}}}}
        self.assertEqual(policy_lens.audit_policy(acl, "t.json")["findings"], [])


if __name__ == "__main__":
    unittest.main()
