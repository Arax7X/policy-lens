import unittest

import policy_lens


def reported(effect, action, resource):
    document = {"Statement": [{"Effect": effect, "Action": action, "Resource": resource}]}
    return [f["evidence"] for f in policy_lens.audit_policy(document, "p.json")["findings"]]


class LogsTest(unittest.TestCase):
    def test_each_action_on_everything_is_reported(self):
        for action in ['logs:deleteloggroup', 'logs:deletelogstream', 'ec2:deleteflowlogs', 'securityhub:disablesecurityhub', 'guardduty:disassociatefrommasteraccount']:
            with self.subTest(action):
                self.assertIn('Can delete logs and switch off security monitoring', reported("Allow", action, "*"))

    def test_a_deny_or_a_named_resource_is_left_alone(self):
        action = 'logs:deleteloggroup'
        self.assertNotIn('Can delete logs and switch off security monitoring', reported("Deny", action, "*"))
        self.assertNotIn('Can delete logs and switch off security monitoring', reported("Allow", action, "arn:aws:service:eu-west-1:111122223333:thing/one"))


if __name__ == "__main__":
    unittest.main()
