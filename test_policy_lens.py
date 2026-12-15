import unittest

import policy_lens


class PolicyLensTests(unittest.TestCase):
    def test_wildcard_policy_finding(self):
        report = policy_lens.audit_policy({
            "Statement": [{
                "Effect": "Allow",
                "Principal": "*",
                "Action": "*",
                "Resource": "*",
            }],
        }, "test.json")
        categories = {item["category"] for item in report["findings"]}
        self.assertIn("identity", categories)
        self.assertIn("permissions", categories)

    def test_scoped_policy_is_clean(self):
        report = policy_lens.audit_policy({
            "Statement": [{
                "Effect": "Allow",
                "Principal": {"AWS": "arn:aws:iam::123456789012:role/App"},
                "Action": "s3:GetObject",
                "Resource": "arn:aws:s3:::bucket/file",
                "Condition": {"StringEquals": {"AWS:Username": "app"}},
            }],
        }, "test.json")
        self.assertEqual(report["findings"], [])

    def test_missing_effect_finding(self):
        report = policy_lens.audit_policy({
            "Statement": [{"Action": "s3:GetObject", "Resource": "*"}],
        }, "test.json")
        self.assertTrue(report["findings"])


if __name__ == "__main__":
    unittest.main()
