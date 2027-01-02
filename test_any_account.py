import unittest

import policy_lens


def identity(principal):
    policy = {"Statement": [{"Effect": "Allow", "Principal": {"AWS": principal}, "Action": "sts:AssumeRole"}]}
    return [f["evidence"] for f in policy_lens.audit_policy(policy, "p.json")["findings"] if f["category"] == "identity"]


class AnyAccountTest(unittest.TestCase):
    def test_root_of_every_account(self):
        self.assertEqual(identity("arn:aws:iam::*:root"), ["Broad principal wildcard"])

    def test_one_account_is_fine(self):
        self.assertEqual(identity("arn:aws:iam::123456789012:root"), [])


if __name__ == "__main__":
    unittest.main()
