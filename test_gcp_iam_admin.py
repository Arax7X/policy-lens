import unittest

import policy_lens


def evidence(role):
    document = {"bindings": [{"role": role, "members": ["user:a@example.com"]}]}
    return [f["evidence"] for f in policy_lens.audit_policy(document, "g.json")["findings"]]


class IamAdminTest(unittest.TestCase):
    def test_access_admins(self):
        self.assertEqual(evidence("roles/resourcemanager.projectIamAdmin"),
                         ["roles/resourcemanager.projectIamAdmin lets its holders give themselves any role"])
        self.assertEqual(len(evidence("roles/iam.securityAdmin")), 1)

    def test_ordinary_role(self):
        self.assertEqual(evidence("roles/storage.objectViewer"), [])


if __name__ == "__main__":
    unittest.main()
