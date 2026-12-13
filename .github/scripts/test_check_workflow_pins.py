#!/usr/bin/env python3
"""Fixture test for check_workflow_pins.py (E10: RED on a fixture before the rule exists).
Every fixture starts with `# expect: <text>`; empty means the guard must pass it, else it must report a problem containing <text>.
Run: python3 test_check_workflow_pins.py
"""
import importlib.util, os, glob, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures", "workflow_pins")
spec = importlib.util.spec_from_file_location("pins", os.path.join(HERE, "check_workflow_pins.py"))
pins = importlib.util.module_from_spec(spec)
spec.loader.exec_module(pins)


def expectation(path):
    with open(path, encoding="utf-8") as fh:
        first = fh.readline()
    assert first.startswith("# expect:"), path
    return first[len("# expect:"):].strip()


class Fixtures(unittest.TestCase):
    def paths(self):
        return sorted(glob.glob(os.path.join(FIX, "*.yml")) + glob.glob(os.path.join(FIX, "*.yaml")) + glob.glob(os.path.join(FIX, "composite", "action.yml")))

    def test_every_fixture(self):
        self.assertGreaterEqual(len(self.paths()), 23)
        for p in self.paths():
            want, got = expectation(p), pins.check(p)
            with self.subTest(fixture=os.path.relpath(p, FIX)):
                if not want:
                    self.assertEqual(got, [], "expected PASS")
                else:
                    self.assertTrue(any(want in g for g in got), f"expected a problem containing {want!r}, got {got!r}")

    def test_directory_scan_reads_yaml_and_composite_actions(self):
        names = [os.path.relpath(f, FIX).replace("\\", "/") for f in pins.files([FIX])]
        self.assertIn("bad_unquoted_ok_yaml.yaml", names)
        self.assertIn("composite/action.yml", names)

    def test_exit_codes(self):
        self.assertEqual(pins.run([os.path.join(FIX, "ok_pinned.yml")]), 0)
        self.assertEqual(pins.run([os.path.join(FIX, "bad_tag_ref.yml")]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
