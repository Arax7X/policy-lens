import unittest

import policy_lens


def reported(effect, action, resource):
    document = {"Statement": [{"Effect": effect, "Action": action, "Resource": resource}]}
    return [f["evidence"] for f in policy_lens.audit_policy(document, "p.json")["findings"]]


class LambdaTest(unittest.TestCase):
    def test_each_action_on_everything_is_reported(self):
        for action in ['lambda:updatefunctioncode']:
            with self.subTest(action):
                self.assertIn('Can change the code of every function', reported("Allow", action, "*"))

    def test_a_deny_or_a_named_resource_is_left_alone(self):
        action = 'lambda:updatefunctioncode'
        self.assertNotIn('Can change the code of every function', reported("Deny", action, "*"))
        self.assertNotIn('Can change the code of every function', reported("Allow", action, "arn:aws:service:eu-west-1:111122223333:thing/one"))


if __name__ == "__main__":
    unittest.main()
