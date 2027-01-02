import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path

import policy_lens


def run(document):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "roles.json"
        path.write_text(json.dumps(document))
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(io.StringIO()):
            status = policy_lens.main([str(path), "--json"])
    return status, json.loads(out.getvalue()) if out.getvalue() else None


def role(name, *actions):
    return {"roleName": name, "assignableScopes": ["/subscriptions/x"],
            "permissions": [{"actions": list(actions)}]}


class RoleListTests(unittest.TestCase):
    def test_every_role_in_the_list_is_checked_and_named(self):
        status, reports = run([role("reader", "Microsoft.Storage/read"), role("ops", "*")])
        self.assertEqual(status, 1)
        self.assertEqual([item["path"] for item in reports[0]["findings"]], ["ops actions"])

    def test_other_lists_are_still_refused(self):
        self.assertEqual(run([{"Effect": "Allow"}])[0], 2)
        self.assertEqual(run([])[0], 2)


if __name__ == "__main__":
    unittest.main()
