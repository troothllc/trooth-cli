# SPDX-License-Identifier: Apache-2.0
# Copyright (c) 2026 Trooth, LLC
import tomllib, unittest, pathlib
ROOT = pathlib.Path(__file__).resolve().parents[1]
class SemantoPackage(unittest.TestCase):
    def test_depends_on_the_reader(self):
        p = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
        self.assertEqual(p["name"], "semanto")
        self.assertIn("trooth>=0.6.0", p["dependencies"])
    def test_version_matches(self):
        p = tomllib.loads((ROOT / "pyproject.toml").read_text())["project"]
        self.assertIn(f'"{p["version"]}"', (ROOT / "semanto" / "__init__.py").read_text())
if __name__ == "__main__":
    unittest.main()
