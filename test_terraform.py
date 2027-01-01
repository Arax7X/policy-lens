import json
import unittest

import policy_lens

ANY = json.dumps({"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]})


def plan(resources, changes=()):
    return {"format_version": "1.2", "resource_changes": list(changes),
            "planned_values": {"root_module": {"child_modules": [{"resources": resources}]}}}


def audit(document):
    return policy_lens.audit_policy(document, "plan.json")["findings"]


class TerraformTests(unittest.TestCase):
    def test_policy_strings_in_any_module_are_checked_and_named(self):
        found = audit(plan([{"address": "module.a.aws_iam_policy.p", "mode": "managed",
                             "values": {"policy": ANY, "name": "p"}}]))
        self.assertEqual(found[0]["path"], "module.a.aws_iam_policy.p.policy Statement[0].Action")

    def test_data_sources_are_not_counted_twice(self):
        self.assertEqual(audit(plan([{"address": "data.aws_iam_policy_document.d", "mode": "data",
                                      "values": {"json": ANY}}])), [])

    def test_a_policy_not_yet_known_is_said_not_passed_over(self):
        found = audit(plan([], [{"address": "aws_iam_role.r",
                                 "change": {"after_unknown": {"assume_role_policy": True}}}]))
        self.assertEqual([(item["severity"], item["path"]) for item in found],
                         [("low", "aws_iam_role.r.assume_role_policy")])


if __name__ == "__main__":
    unittest.main()
