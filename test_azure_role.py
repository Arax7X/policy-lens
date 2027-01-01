import unittest

import policy_lens


def evidence(document):
    return [f["evidence"] for f in policy_lens.audit_policy(document, "x.json")["findings"]]


class AzureTest(unittest.TestCase):
    def test_everything(self):
        self.assertEqual(evidence({"Actions": ["*"], "AssignableScopes": ["/subscriptions/1"]}),
                         ["Role allows every action"])

    def test_grants_access_at_root(self):
        document = {"properties": {"assignableScopes": ["/"], "permissions": [
            {"actions": ["Microsoft.Authorization/roleAssignments/write"]}]}}
        self.assertEqual(len(evidence(document)), 2)

    def test_reader(self):
        self.assertEqual(evidence({"Actions": ["*/read"], "AssignableScopes": ["/subscriptions/1"]}), [])


if __name__ == "__main__":
    unittest.main()
