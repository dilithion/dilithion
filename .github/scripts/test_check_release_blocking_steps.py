#!/usr/bin/env python3
"""Fixture test for check_release_blocking_steps.py (E10: each rule is shown RED on a fixture before the code).

Every fixture under fixtures/release_blocking/ starts with `# expect: <text>`. An empty expectation means the guard must
pass it; otherwise the guard must report a problem containing <text>. Run: python3 test_check_release_blocking_steps.py
"""
import importlib.util, os, sys, glob, unittest

HERE = os.path.dirname(os.path.abspath(__file__))
FIX = os.path.join(HERE, "fixtures", "release_blocking")
spec = importlib.util.spec_from_file_location("guard", os.path.join(HERE, "check_release_blocking_steps.py"))
guard = importlib.util.module_from_spec(spec)
spec.loader.exec_module(guard)


def expectation(path):
    with open(path, encoding="utf-8") as fh:
        first = fh.readline()
    assert first.startswith("# expect:"), path
    return first[len("# expect:"):].strip()


class Fixtures(unittest.TestCase):
    def test_every_fixture(self):
        paths = sorted(glob.glob(os.path.join(FIX, "*.yml")) + glob.glob(os.path.join(FIX, "*.yaml")))
        self.assertGreaterEqual(len(paths), 88)
        for p in paths:
            want, got = expectation(p), guard.check(p)
            with self.subTest(fixture=os.path.basename(p)):
                if not want:
                    self.assertEqual(got, [], "expected PASS")
                else:
                    self.assertTrue(any(want in g for g in got), f"expected a problem containing {want!r}, got {got!r}")

    def test_yaml_extension_is_read(self):
        names = [os.path.basename(f) for f in guard.files([FIX])]
        self.assertIn("bad_yaml_extension.yaml", names)

    def test_negative_tag_pattern_is_still_a_release_workflow(self):
        # tags: ['v*', '!v*.*.*.*'] must classify as a release workflow: the bad fixture is only caught if it does.
        got = guard.check(os.path.join(FIX, "bad_negative_pattern_still_release.yml"))
        self.assertTrue(got)

    def test_tag_filters_are_evaluated_in_order_last_match_wins(self):
        f, s = guard.tags_filter_fires, guard.SAMPLE_TAG
        self.assertEqual(s, "v0-rehearsal-v460-r1")
        self.assertFalse(f(["v*", "!v0-rehearsal-*"], s))
        self.assertTrue(f(["v*", "!v0-rehearsal-*", "v0-*"], s))             # a later positive re-includes it (R2 B1)
        self.assertTrue(f(["!v0-rehearsal-*", "v*"], s))                      # the exclusion came first: the later include wins
        self.assertFalse(f(["v*", "!v*.*.*.*", "!v0-rehearsal-*"], s))
        self.assertTrue(f(["v*", "!v0-rehearsal-*"], "v4.6.0"))              # a release tag still fires
        self.assertTrue(f(["v*", "!v*.*.*.*"], "v4.6.0"))
        self.assertFalse(f(["v*", "!v*.*.*.*"], "v4.6.0.1"))                  # a four-part hotfix tag is excluded
        self.assertTrue(f(["!v*"], s))                  # no positive pattern: an invalid filter, treated as firing

    def test_trigger_classification(self):
        t = lambda on: guard.tag_trigger(guard.events_of({"on": on}), guard.SAMPLE_TAG)
        self.assertEqual(t({"push": {"branches": ["main"]}})[:2], (False, False))
        self.assertEqual(t({"push": None})[:2], (True, True))
        self.assertEqual(t(["push"])[:2], (True, True))
        self.assertEqual(t("push")[:2], (True, True))
        self.assertEqual(t({"push": {"paths": ["a"]}})[:2], (True, True))     # a paths filter does not stop a tag
        self.assertEqual(t({"push": {"tags-ignore": ["nothing"]}})[:2], (True, True))
        self.assertEqual(t({"push": {"tags-ignore": ["v0-*"]}})[:2], (True, False))
        self.assertEqual(t({"create": None})[:2], (True, True))
        self.assertEqual(t({"workflow_run": {}})[:2], (True, True))
        self.assertEqual(t({"workflow_dispatch": None})[:2], (False, False))

    def test_publishing_detection(self):
        pub = lambda step: guard.is_publishing(step)
        self.assertTrue(pub({"run": "gh  release upload v1 x --clobber"}))
        self.assertTrue(pub({"run": "gh\trelease create v1"}))
        self.assertTrue(pub({"run": "gh api -X POST repos/o/r/releases -f tag_name=v1"}))
        self.assertTrue(pub({"run": "curl https://api.github.com/repos/o/r/releases"}))
        self.assertTrue(pub({"uses": "actions/github-script@abc"}))
        self.assertTrue(pub({"uses": "ncipollo/release-action@abc"}))
        self.assertTrue(pub({"uses": "actions/attest@abc"}))
        self.assertTrue(pub({"env": {"T": "${{ secrets.RELEASE_PAT }}"}, "run": "x"}))
        self.assertFalse(pub({"env": {"T": "${{ secrets.GITHUB_TOKEN }}"}, "run": "x"}))
        self.assertFalse(pub({"run": "cd releases && ls -l releases/x.zip"}))     # the packaging folder is named releases

    def test_file_name_prefix_rule(self):
        base = os.path.join(HERE, "fixtures", "release_blocking_set")
        self.assertEqual(guard.run([os.path.join(base, "bad_prefix")]), 1)
        self.assertEqual(guard.run([os.path.join(base, "ok_no_prefix")]), 0)
        problems = guard.check_set(guard.files([os.path.join(base, "bad_prefix")]))
        self.assertTrue(any("build-linux.yml.bak.yml" in p and "prefix" in p for p in problems))

    def test_real_workflows_pass(self):
        self.assertEqual(guard.run([os.path.join(HERE, "..", "workflows")]), 0)

    def test_main_exit_codes(self):
        self.assertEqual(guard.run([os.path.join(FIX, "ok_release.yml")]), 0)
        self.assertEqual(guard.run([os.path.join(FIX, "bad_job_level_if.yml")]), 1)


if __name__ == "__main__":
    unittest.main(verbosity=2)
