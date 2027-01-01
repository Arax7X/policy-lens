import unittest

import policy_lens


def evidence(document):
    return [f["evidence"] for f in policy_lens.audit_policy(document, "x.json")["findings"]]


class GcpTest(unittest.TestCase):
    def test_public_member(self):
        self.assertEqual(evidence({"bindings": [{"role": "roles/viewer", "members": ["allUsers"]}]}),
                         ["roles/viewer is granted to allUsers"])

    def test_basic_role_on_service_account(self):
        binding = {"role": "roles/editor", "members": ["serviceAccount:a@b.test", "user:c@d.test"]}
        self.assertEqual(evidence({"bindings": [binding]}), ["1 service account(s) hold roles/editor"])

    def test_personal_account_as_owner(self):
        self.assertEqual(evidence({"bindings": [{"role": "roles/owner", "members": ["user:a@gmail.com"]}]}),
                         ["1 personal Gmail account(s) hold roles/owner"])

    def test_ordinary_binding(self):
        self.assertEqual(evidence({"bindings": [{"role": "roles/viewer", "members": ["user:c@d.test"]}]}), [])


if __name__ == "__main__":
    unittest.main()
