import unittest

import policy_lens


def identity(arn):
    policy = {"Statement": [{"Effect": "Allow", "Principal": "*", "Action": "sqs:SendMessage", "Resource": "q",
                             "Condition": {"ArnLike": {"aws:PrincipalArn": arn}}}]}
    return any(f["category"] == "identity" for f in policy_lens.audit_policy(policy, "p.json")["findings"])


class OpenConditionTest(unittest.TestCase):
    def test_every_account_is_no_limit(self):
        self.assertTrue(identity("arn:aws:iam::*:role/*"))
        self.assertTrue(identity("arn:aws:iam::*:*"))

    def test_one_account_is_a_limit(self):
        self.assertFalse(identity("arn:aws:iam::123456789012:role/*"))


if __name__ == "__main__":
    unittest.main()
