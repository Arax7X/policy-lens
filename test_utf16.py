import contextlib
import io
import tempfile
import unittest
from pathlib import Path

import policy_lens


class Utf16Tests(unittest.TestCase):
    def test_a_file_saved_by_powershell_is_checked(self):
        policy = '{"Statement": [{"Effect": "Allow", "Action": "*", "Resource": "*"}]}'
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / "role.json"
            path.write_bytes(policy.encode("utf-16"))
            output = io.StringIO()
            with contextlib.redirect_stdout(output):
                self.assertEqual(policy_lens.main([str(path)]), 1)
        self.assertIn("Wildcard action", output.getvalue())


if __name__ == "__main__":
    unittest.main()
