#!/usr/bin/env python3
"""Offline tests for scripts/ci/assemble_release.py and scripts/ci/verify_release.sh (no network).

A stub `gh` (written into a temp dir and named by GH_BIN) answers `run list`, `run view --log`, `run download`, `api` and
`attestation verify` from a fixture tree, and records every call. RED cases must fail closed (exit 1, nothing
published); the GREEN cases must produce SHA256SUMS.txt over every asset. The stub applies the one flag rule that the
review of 11 Dec found the old stub missing: `gh attestation verify` refuses --owner together with --repo. Two tests
(RealGhFlags) run the REAL `gh` with the flag sets the scripts build, so flag validation is tested for real.

Run: python3 scripts/ci/test_assemble_release.py
"""
import hashlib
import importlib.util
import json
import os
import shlex
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPT = os.path.join(HERE, "assemble_release.py")
TAG = "v4.6.0"
REH_TAG = "v0-rehearsal-v460-r1"      # the Saturday rehearsal tag, written out literally (review R2 M-A)
PUBLIC_REPO = "dilithion/dilithion"
COMMIT = "a" * 40
OWNER_REPO = "dilithion/dilithion-private"

WORKFLOWS = ["build-linux.yml", "build-dilv-linux.yml", "build-windows.yml",
             "build-dilv-windows.yml", "build-macos.yml", "build-dilv-macos.yml"]

# workflow -> [(artifact name, asset file names)]
LAYOUT = {
    "build-linux.yml": [("dilithion-4.6.0-mainnet-linux-x64", ["dilithion-v4.6.0-mainnet-linux-x64.tar.gz"])],
    "build-dilv-linux.yml": [("dilv-4.6.0-mainnet-linux-x64", ["dilv-v4.6.0-mainnet-linux-x64.tar.gz"])],
    "build-windows.yml": [("dilithion-4.6.0-mainnet-windows-x64", ["dilithion-v4.6.0-mainnet-windows-x64.zip"])],
    "build-dilv-windows.yml": [("dilv-4.6.0-mainnet-windows-x64", ["dilv-v4.6.0-mainnet-windows-x64.zip"])],
    "build-macos.yml": [("dilithion-4.6.0-mainnet-macos-arm64", ["dilithion-v4.6.0-mainnet-macos-arm64.tar.gz"]),
                        ("dilithion-4.6.0-mainnet-macos-x64", ["dilithion-v4.6.0-mainnet-macos-x64.tar.gz"])],
    "build-dilv-macos.yml": [("dilv-4.6.0-mainnet-macos-arm64", ["dilv-v4.6.0-mainnet-macos-arm64.tar.gz"]),
                             ("dilv-4.6.0-mainnet-macos-x64", ["dilv-v4.6.0-mainnet-macos-x64.tar.gz"])],
}
# the eight public names for TAG, written out literally (independent of the script's own computation)
EXPECTED_NAMES = sorted([
    "dilithion-v4.6.0-mainnet-linux-x64.tar.gz", "dilv-v4.6.0-mainnet-linux-x64.tar.gz",
    "dilithion-v4.6.0-mainnet-windows-x64.zip", "dilv-v4.6.0-mainnet-windows-x64.zip",
    "dilithion-v4.6.0-mainnet-macos-x64.tar.gz", "dilithion-v4.6.0-mainnet-macos-arm64.tar.gz",
    "dilv-v4.6.0-mainnet-macos-x64.tar.gz", "dilv-v4.6.0-mainnet-macos-arm64.tar.gz"])
# the eight rehearsal asset names, literally: the normal names with the rehearsal tag in the tag's place
REH_NAMES = sorted([
    "dilithion-v0-rehearsal-v460-r1-mainnet-linux-x64.tar.gz", "dilv-v0-rehearsal-v460-r1-mainnet-linux-x64.tar.gz",
    "dilithion-v0-rehearsal-v460-r1-mainnet-windows-x64.zip", "dilv-v0-rehearsal-v460-r1-mainnet-windows-x64.zip",
    "dilithion-v0-rehearsal-v460-r1-mainnet-macos-x64.tar.gz", "dilithion-v0-rehearsal-v460-r1-mainnet-macos-arm64.tar.gz",
    "dilv-v0-rehearsal-v460-r1-mainnet-macos-x64.tar.gz", "dilv-v0-rehearsal-v460-r1-mainnet-macos-arm64.tar.gz"])


def layout_for(tag):
    """LAYOUT for any tag: the artifact dir names and asset file names, as the build workflows name them."""
    def one(chain, plat, ext, arch=None):
        base = "%s-%s-mainnet-%s" % (chain, tag, plat if arch is None else "%s-%s" % (plat, arch))
        return (base, [base + ext])
    out = {}
    for chain, infix in (("dilithion", ""), ("dilv", "dilv-")):
        out["build-%slinux.yml" % infix] = [one(chain, "linux", ".tar.gz", "x64")]
        out["build-%swindows.yml" % infix] = [one(chain, "windows", ".zip", "x64")]
        out["build-%smacos.yml" % infix] = [one(chain, "macos", ".tar.gz", "arm64"), one(chain, "macos", ".tar.gz", "x64")]
    return out


SUMS_NAME = {
    "build-linux.yml": "SHA256SUMS-linux-dil.txt",
    "build-dilv-linux.yml": "SHA256SUMS-linux-dilv.txt",
    "build-windows.yml": "SHA256SUMS-windows-dil.txt",
    "build-dilv-windows.yml": "SHA256SUMS-windows-dilv.txt",
    "build-macos.yml": "SHA256SUMS-macos-dil.txt",
    "build-dilv-macos.yml": "SHA256SUMS-macos-dilv.txt",
}

STUB = r'''
import json, os, shutil, sys
fix = os.environ["FIX"]
args = sys.argv[1:]
with open(os.path.join(fix, "calls.log"), "a", encoding="utf-8", errors="replace") as f:
    f.write(json.dumps(args) + "\n")
def opt(name):
    return args[args.index(name) + 1] if name in args else None
if args[:2] == ["run", "list"]:
    p = os.path.join(fix, "runs", opt("--workflow") + ".json")
    sys.stdout.write(open(p, encoding="utf-8").read() if os.path.exists(p) else "[]")
elif args[:2] == ["run", "view"]:
    p = os.path.join(fix, "logs", args[2] + ".log")
    if not os.path.exists(p):
        sys.stderr.write("no log\n"); sys.exit(1)
    sys.stdout.write(open(p, encoding="utf-8").read())
elif args[:2] == ["run", "download"]:
    src = os.path.join(fix, "artifacts", args[2])
    if os.path.isdir(src):
        shutil.copytree(src, opt("--dir"), dirs_exist_ok=True)
elif args[:1] == ["api"]:
    parts = args[1].split("/")
    if "ref" in parts and "tags" in parts:
        p = os.path.join(fix, "tagref.json")
    elif "tags" in parts:
        p = os.path.join(fix, "tagobj", parts[-1] + ".json")
    else:
        p = ""
    if not p or not os.path.exists(p):
        sys.stderr.write("gh: Not Found (HTTP 404)\n"); sys.exit(1)
    sys.stdout.write(open(p, encoding="utf-8").read())
elif args[:2] == ["attestation", "verify"]:
    # what cobra does before any network call: --owner and --repo are one exclusive group, and one of them is needed
    if opt("--owner") is not None and opt("--repo") is not None:
        sys.stderr.write("if any flags in the group [owner repo] are set none of the others can be; [owner repo] were all set\n")
        sys.exit(1)
    if opt("--owner") is None and opt("--repo") is None:
        sys.stderr.write("one of --owner or --repo required\n"); sys.exit(2)
    fails = os.path.join(fix, "attest_fail")
    bad = open(fails, encoding="utf-8").read().split("\n") if os.path.exists(fails) else []
    if os.path.basename(args[2]) in bad:
        sys.stderr.write("verification failed\n"); sys.exit(1)
    sys.stdout.write("Loaded digest sha256 ok\n")
else:
    sys.stderr.write("stub gh: unhandled %r\n" % (args,)); sys.exit(3)
'''


def sha(data):
    return hashlib.sha256(data).hexdigest()


def load_module():
    spec = importlib.util.spec_from_file_location("assemble_release", SCRIPT)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


class Fixture:
    """A complete, valid release set under a temp dir; tests then break one thing."""

    def __init__(self, event="push", star=(), tag=TAG):
        self.tag = tag
        self.layout = LAYOUT if tag == TAG else layout_for(tag)
        self.root = tempfile.mkdtemp(prefix="assemble-test-")
        self.fix = os.path.join(self.root, "fix")
        self.out = os.path.join(self.root, "out")
        self.stub = os.path.join(self.root, "stub_gh.py")
        for d in ("runs", "logs", "artifacts"):
            os.makedirs(os.path.join(self.fix, d))
        with open(self.stub, "w", encoding="utf-8") as f:
            f.write(STUB)
        self.event = event
        self.star = set(star)   # workflows whose per-job sums use GNU's binary marker `<hex> *<name>` (MSYS2 does)
        self.runs = {}      # workflow -> list of run dicts
        self.ids = {}       # workflow -> run id of the good run
        for i, wf in enumerate(WORKFLOWS):
            rid = 1000 + i
            self.ids[wf] = rid
            self.runs[wf] = [self.run_row(rid, "success")]
            self.write_artifacts(wf, rid)
            self.write_log(rid, tag, COMMIT)
        self.set_tag(COMMIT)
        self.flush()

    def run_row(self, rid, conclusion, event=None, branch=None, sha_=COMMIT):
        event = event or self.event
        return {"databaseId": rid, "headBranch": branch or (self.tag if event == "push" else "main"),
                "headSha": sha_,
                "event": event, "conclusion": conclusion,
                "status": "completed" if conclusion else "in_progress"}

    def write_log(self, rid, tag, commit, proof=True, extra=""):
        with open(os.path.join(self.fix, "logs", "%d.log" % rid), "w", encoding="utf-8") as f:
            f.write("build\tStep\t2026-12-11T00:00:00Z noise\n")
            f.write(extra)
            if proof:
                f.write("build\tAssert\t2026-12-11T00:00:01Z OK: dilithion-node version.o returns %s; built_commit=%s\n"
                        % (tag, commit))

    def set_tag(self, commit, annotated_via=None):
        """The tag's ref as the GitHub API shows it: a lightweight tag points at a commit, an annotated one at a tag object."""
        with open(os.path.join(self.fix, "tagref.json"), "w", encoding="utf-8") as f:
            if annotated_via:
                json.dump({"ref": "refs/tags/" + self.tag, "object": {"sha": annotated_via, "type": "tag"}}, f)
                os.makedirs(os.path.join(self.fix, "tagobj"), exist_ok=True)
                with open(os.path.join(self.fix, "tagobj", annotated_via + ".json"), "w", encoding="utf-8") as g:
                    json.dump({"sha": annotated_via, "object": {"sha": commit, "type": "commit"}}, g)
            else:
                json.dump({"ref": "refs/tags/" + self.tag, "object": {"sha": commit, "type": "commit"}}, f)

    def write_artifacts(self, wf, rid):
        base = os.path.join(self.fix, "artifacts", str(rid))
        lines = []
        layout = self.layout[wf]
        for art, names in layout:
            # one artifact is downloaded flat, several into per-artifact subdirectories (gh's behaviour)
            d = base if len(layout) == 1 else os.path.join(base, art)
            os.makedirs(d, exist_ok=True)
            for n in names:
                data = ("payload of %s\n" % n).encode()
                with open(os.path.join(d, n), "wb") as f:
                    f.write(data)
                lines.append("%s %s%s\n" % (sha(data), "*" if wf in self.star else " ", n))
        d = base if len(layout) == 1 else os.path.join(base, layout[0][0])
        with open(os.path.join(d, SUMS_NAME[wf]), "w", encoding="utf-8", newline="") as f:
            f.write("".join(lines))

    def flush(self):
        for wf, rows in self.runs.items():
            with open(os.path.join(self.fix, "runs", wf + ".json"), "w", encoding="utf-8") as f:
                json.dump(rows, f)

    def art_dir(self, wf):
        base = os.path.join(self.fix, "artifacts", str(self.ids[wf]))
        return base if len(self.layout[wf]) == 1 else os.path.join(base, self.layout[wf][0][0])

    def add_to_job_sums(self, wf, name, data=b"extra"):
        """Add a file to a run's artifact AND list it in that run's own sums file (a self-consistent extra asset)."""
        d = self.art_dir(wf)
        with open(os.path.join(d, name), "wb") as f:
            f.write(data)
        with open(os.path.join(d, SUMS_NAME[wf]), "a", encoding="utf-8", newline="") as f:
            f.write("%s  %s\n" % (sha(data), name))

    def run(self, tag=None, event=None, extra=(), repo=OWNER_REPO):
        tag = self.tag if tag is None else tag
        env = dict(os.environ)
        env["FIX"] = self.fix
        env["GH_BIN"] = " ".join(shlex.quote(p.replace("\\", "/")) for p in (sys.executable, self.stub))
        cmd = [sys.executable, SCRIPT, "--tag", tag, "--source-event", event or self.event,
               "--repo", repo, "--out", self.out] + list(extra)
        return subprocess.run(cmd, env=env, capture_output=True, text=True, timeout=120)

    def calls(self):
        p = os.path.join(self.fix, "calls.log")
        return [json.loads(x) for x in open(p, encoding="utf-8")] if os.path.exists(p) else []

    def published(self):
        return os.path.isdir(self.out) and os.listdir(self.out)


class Base(unittest.TestCase):
    def assertFailsClosed(self, fx, r, needle):
        self.assertEqual(r.returncode, 1, "expected exit 1, got %d\nstdout:%s\nstderr:%s" % (r.returncode, r.stdout, r.stderr))
        self.assertIn(needle, r.stderr + r.stdout)
        self.assertFalse(os.path.exists(os.path.join(fx.out, "SHA256SUMS.txt")), "SHA256SUMS.txt written on a failing run")


class Green(Base):
    def check_complete(self, fx, r):
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(os.listdir(fx.out)), sorted(EXPECTED_NAMES + ["SHA256SUMS.txt"]))
        text = open(os.path.join(fx.out, "SHA256SUMS.txt"), encoding="utf-8", newline="").read()
        want = "".join("%s  %s\n" % (sha(open(os.path.join(fx.out, n), "rb").read()), n) for n in sorted(EXPECTED_NAMES))
        self.assertEqual(text, want)
        verified = [c[2] for c in fx.calls() if c[:2] == ["attestation", "verify"]]
        self.assertEqual(sorted(os.path.basename(v) for v in verified), sorted(EXPECTED_NAMES))

    def test_complete_push_set(self):
        fx = Fixture("push")
        self.check_complete(fx, fx.run())

    def test_complete_dispatch_set_proves_by_log(self):
        fx = Fixture("workflow_dispatch")
        # an older success that proves another tag, and a newer one that proves ours
        wf = "build-linux.yml"
        fx.runs[wf].append(fx.run_row(900, "success"))
        fx.write_log(900, "v4.5.2", "b" * 40)
        fx.flush()
        self.check_complete(fx, fx.run())

    def test_dispatch_skips_newer_run_that_proves_a_different_tag(self):
        fx = Fixture("workflow_dispatch")
        wf = "build-linux.yml"
        fx.runs[wf].append(fx.run_row(2000, "success"))     # newer, other tag
        fx.write_log(2000, "v9.9.9", COMMIT)
        fx.flush()
        self.check_complete(fx, fx.run())

    def test_dispatch_ignores_a_newer_failed_run_for_another_tag(self):
        fx = Fixture("workflow_dispatch")
        wf = "build-linux.yml"
        fx.runs[wf].append(fx.run_row(2001, "failure"))
        fx.write_log(2001, "v4.5.2", COMMIT, proof=False, extra="build\tRun actions/checkout\tref: v4.5.2\n")
        fx.flush()
        self.check_complete(fx, fx.run())

    def test_dispatch_takes_only_the_newest_proof_even_if_an_older_one_names_another_commit(self):
        fx = Fixture("workflow_dispatch")
        wf = "build-linux.yml"
        fx.runs[wf].append(fx.run_row(900, "success"))      # older run for the same tag, other commit: never looked at
        fx.write_log(900, TAG, "b" * 40)
        fx.flush()
        self.check_complete(fx, fx.run())

    def test_annotated_tag_is_dereferenced_to_its_commit(self):
        fx = Fixture("push")
        fx.set_tag(COMMIT, annotated_via="9" * 40)
        r = fx.run()
        self.check_complete(fx, r)
        self.assertTrue(any(c[:1] == ["api"] and c[1].endswith("/git/tags/" + "9" * 40) for c in fx.calls()), fx.calls())

    def test_windows_sums_in_gnu_binary_mode_are_accepted(self):
        # M1: MSYS2 sha256sum writes `<hex> *<name>`
        fx = Fixture("push", star=("build-windows.yml", "build-dilv-windows.yml"))
        self.check_complete(fx, fx.run())

    def test_attestation_flags_pin_repo_workflow_ref_and_digest(self):
        # H2: --repo (never with --owner), the asset's own build workflow, the tag's ref and commit, no self-hosted runners
        fx = Fixture("push")
        r = fx.run(extra=["--pin-signer-workflow"])
        self.check_complete(fx, r)
        wf_of = {n: wf for wf, lay in LAYOUT.items() for _, ns in lay for n in ns}
        seen = 0
        for c in fx.calls():
            if c[:2] != ["attestation", "verify"]:
                continue
            seen += 1
            name = os.path.basename(c[2])
            self.assertNotIn("--owner", c)
            self.assertEqual(c[c.index("--repo") + 1], OWNER_REPO)
            self.assertEqual(c[c.index("--signer-workflow") + 1], "%s/.github/workflows/%s" % (OWNER_REPO, wf_of[name]))
            self.assertEqual(c[c.index("--source-ref") + 1], "refs/tags/" + TAG)
            self.assertEqual(c[c.index("--source-digest") + 1], COMMIT)
            self.assertIn("--deny-self-hosted-runners", c)
        self.assertEqual(seen, 8)

    def test_dispatch_attestation_source_ref_is_the_dispatching_branch(self):
        fx = Fixture("workflow_dispatch")
        r = fx.run(extra=["--pin-signer-workflow"])
        self.check_complete(fx, r)
        for c in fx.calls():
            if c[:2] == ["attestation", "verify"]:
                self.assertEqual(c[c.index("--source-ref") + 1], "refs/heads/main")
                self.assertEqual(c[c.index("--source-digest") + 1], COMMIT)   # the run's own head, which M-D requires to be the tag's commit

    def test_expected_assets_are_computed_from_the_tag(self):
        mod = load_module()
        self.assertEqual(sorted(mod.expected_assets(TAG)), EXPECTED_NAMES)
        self.assertEqual(len(mod.expected_assets("v4.6.0-rc1")), 8)
        self.assertTrue(all("v4.6.0-rc1" in n for n in mod.expected_assets("v4.6.0-rc1")))
        # v4.6.0 must not accept the names of v4.6.0.1 or v4.6.0-rc1
        self.assertFalse(set(mod.expected_assets(TAG)) & set(mod.expected_assets("v4.6.0.1")))
        self.assertFalse(set(mod.expected_assets(TAG)) & set(mod.expected_assets("v4.6.0-rc1")))


class Red(Base):
    def test_missing_workflow_run(self):
        fx = Fixture()
        fx.runs["build-windows.yml"] = []
        fx.flush()
        self.assertFailsClosed(fx, fx.run(), "build-windows.yml")

    def test_failed_run(self):
        fx = Fixture()
        fx.runs["build-dilv-macos.yml"] = [fx.run_row(1005, "failure")]
        fx.flush()
        self.assertFailsClosed(fx, fx.run(), "build-dilv-macos.yml")

    def test_newest_run_in_progress(self):
        fx = Fixture()
        fx.runs["build-linux.yml"].append(fx.run_row(1500, ""))
        fx.flush()
        self.assertFailsClosed(fx, fx.run(), "build-linux.yml")

    def test_run_for_a_different_tag_does_not_count(self):
        fx = Fixture()
        fx.runs["build-linux.yml"] = [fx.run_row(1000, "success", branch="v4.5.2")]
        fx.flush()
        self.assertFailsClosed(fx, fx.run(), "build-linux.yml")

    def test_failed_attestation(self):
        fx = Fixture()
        with open(os.path.join(fx.fix, "attest_fail"), "w") as f:
            f.write("dilv-v4.6.0-mainnet-windows-x64.zip\n")
        r = fx.run()
        self.assertFailsClosed(fx, r, "dilv-v4.6.0-mainnet-windows-x64.zip")
        self.assertIn("FAIL", r.stdout + r.stderr)

    def test_per_job_sums_mismatch(self):
        fx = Fixture()
        p = os.path.join(fx.art_dir("build-windows.yml"), SUMS_NAME["build-windows.yml"])
        text = open(p, encoding="utf-8").read()
        open(p, "w", encoding="utf-8").write("0" * 64 + text[64:])
        self.assertFailsClosed(fx, fx.run(), "mismatch")

    def test_asset_not_listed_in_job_sums(self):
        fx = Fixture()
        p = os.path.join(fx.art_dir("build-linux.yml"), SUMS_NAME["build-linux.yml"])
        open(p, "w", encoding="utf-8").write("")
        self.assertFailsClosed(fx, fx.run(), "not listed")

    def test_sums_entry_with_no_file(self):
        fx = Fixture()
        p = os.path.join(fx.art_dir("build-linux.yml"), SUMS_NAME["build-linux.yml"])
        open(p, "a", encoding="utf-8").write("%s  ghost.tar.gz\n" % ("1" * 64))
        self.assertFailsClosed(fx, fx.run(), "ghost.tar.gz")

    def test_malformed_sums_line(self):
        fx = Fixture()
        p = os.path.join(fx.art_dir("build-linux.yml"), SUMS_NAME["build-linux.yml"])
        open(p, "a", encoding="utf-8").write("not a sums line\n")
        self.assertFailsClosed(fx, fx.run(), "malformed")

    def test_sums_line_with_two_markers_is_malformed(self):
        fx = Fixture()
        p = os.path.join(fx.art_dir("build-linux.yml"), SUMS_NAME["build-linux.yml"])
        open(p, "a", encoding="utf-8").write("%s  *ghost.tar.gz\n" % ("1" * 64))
        self.assertFailsClosed(fx, fx.run(), "malformed")

    def test_run_without_sums_file(self):
        fx = Fixture()
        os.remove(os.path.join(fx.art_dir("build-linux.yml"), SUMS_NAME["build-linux.yml"]))
        self.assertFailsClosed(fx, fx.run(), "build-linux.yml")

    def test_run_without_assets(self):
        fx = Fixture()
        shutil.rmtree(os.path.join(fx.fix, "artifacts", str(fx.ids["build-dilv-linux.yml"])))
        self.assertFailsClosed(fx, fx.run(), "build-dilv-linux.yml")

    def test_asset_name_leading_dash(self):
        fx = Fixture()
        d = fx.art_dir("build-linux.yml")
        open(os.path.join(d, "-rf.tar.gz"), "wb").write(b"x")
        self.assertFailsClosed(fx, fx.run(), "unsafe asset name")

    def test_asset_name_with_space(self):
        fx = Fixture()
        open(os.path.join(fx.art_dir("build-linux.yml"), "a b.tar.gz"), "wb").write(b"x")
        self.assertFailsClosed(fx, fx.run(), "unsafe asset name")

    def test_asset_name_with_newline(self):
        fx = Fixture()
        try:
            open(os.path.join(fx.art_dir("build-linux.yml"), "evil\nname.tar.gz"), "wb").write(b"x")
        except OSError:
            self.skipTest("this filesystem cannot hold a newline in a file name (run on Linux)")
        self.assertFailsClosed(fx, fx.run(), "unsafe asset name")

    def test_asset_name_with_trailing_newline(self):
        # L2: `$` matched before a trailing newline, so match() let `x.tar.gz\n` through the name filter
        fx = Fixture()
        try:
            open(os.path.join(fx.art_dir("build-linux.yml"), "evil.tar.gz\n"), "wb").write(b"x")
        except OSError:
            self.skipTest("this filesystem cannot hold a newline in a file name (run on Linux)")
        self.assertFailsClosed(fx, fx.run(), "unsafe asset name")

    def test_tag_with_trailing_newline(self):
        # L2: TAG_RE accepted `v4.6.0\n`
        fx = Fixture()
        self.assertFailsClosed(fx, fx.run(tag=TAG + "\n"), "not of the form")

    def test_duplicate_asset_name_across_runs(self):
        fx = Fixture()
        n = LAYOUT["build-linux.yml"][0][1][0]
        data = open(os.path.join(fx.art_dir("build-linux.yml"), n), "rb").read()
        open(os.path.join(fx.art_dir("build-dilv-linux.yml"), n), "wb").write(data)
        self.assertFailsClosed(fx, fx.run(), "duplicate")

    def test_runs_built_different_commits(self):
        fx = Fixture("push")
        fx.runs["build-macos.yml"] = [fx.run_row(1004, "success", sha_="c" * 40)]
        fx.flush()
        self.assertFailsClosed(fx, fx.run(), "commit")

    def test_dispatch_with_no_log_proof(self):
        fx = Fixture("workflow_dispatch")
        fx.write_log(fx.ids["build-windows.yml"], "v4.5.2", COMMIT)
        self.assertFailsClosed(fx, fx.run(), "build-windows.yml")

    def test_dispatch_log_proves_two_commits(self):
        fx = Fixture("workflow_dispatch")
        with open(os.path.join(fx.fix, "logs", "%d.log" % fx.ids["build-macos.yml"]), "a") as f:
            f.write("build\tAssert\tt OK: dilithion-node version.o returns %s; built_commit=%s\n" % (TAG, "d" * 40))
        self.assertFailsClosed(fx, fx.run(), "commit")

    def test_bad_tag_argument(self):
        fx = Fixture()
        self.assertFailsClosed(fx, fx.run(tag="v4.6.0; rm -rf /"), "tag")

    def test_non_empty_out_dir(self):
        fx = Fixture()
        os.makedirs(fx.out)
        open(os.path.join(fx.out, "stale.bin"), "wb").write(b"x")
        r = fx.run()
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn("not empty", r.stderr + r.stdout)

    # ---- M3: the exact eight assets, both ways
    def test_extra_self_consistent_asset_is_refused(self):
        fx = Fixture()
        fx.add_to_job_sums("build-linux.yml", "dilithion-v4.6.0-mainnet-linux-x64-debug.tar.gz")
        self.assertFailsClosed(fx, fx.run(), "unexpected asset")

    def test_missing_macos_leg_is_refused(self):
        fx = Fixture()
        arm = "dilithion-v4.6.0-mainnet-macos-arm64.tar.gz"
        d = os.path.join(fx.fix, "artifacts", str(fx.ids["build-macos.yml"]), "dilithion-4.6.0-mainnet-macos-arm64")
        shutil.rmtree(d)
        self.assertFailsClosed(fx, fx.run(), "missing")

    def test_oddly_named_macos_asset_is_refused(self):
        fx = Fixture()
        d = os.path.join(fx.fix, "artifacts", str(fx.ids["build-macos.yml"]), "dilithion-4.6.0-mainnet-macos-x64")
        old, new = "dilithion-v4.6.0-mainnet-macos-x64.tar.gz", "dilithion-v4.6.0-mainnet-macos-x86.tar.gz"
        os.rename(os.path.join(d, old), os.path.join(d, new))
        # the sums file sits in the first artifact directory (arm64); rewrite whichever holds it
        for root, _, names in os.walk(os.path.join(fx.fix, "artifacts", str(fx.ids["build-macos.yml"]))):
            if SUMS_NAME["build-macos.yml"] in names:
                p = os.path.join(root, SUMS_NAME["build-macos.yml"])
                open(p, "w", encoding="utf-8", newline="").write(open(p, encoding="utf-8").read().replace(old, new))
        self.assertFailsClosed(fx, fx.run(), "unexpected asset")

    def test_names_of_a_longer_version_do_not_satisfy_the_tag(self):
        # tag v4.6.0 must not accept v4.6.0-rc1 names (the old substring test would)
        fx = Fixture()
        wf = "build-linux.yml"
        old = "dilithion-v4.6.0-mainnet-linux-x64.tar.gz"
        new = "dilithion-v4.6.0-rc1-mainnet-linux-x64.tar.gz"
        d = fx.art_dir(wf)
        os.rename(os.path.join(d, old), os.path.join(d, new))
        p = os.path.join(d, SUMS_NAME[wf])
        open(p, "w", encoding="utf-8", newline="").write(open(p, encoding="utf-8").read().replace(old, new))
        self.assertFailsClosed(fx, fx.run(), "unexpected asset")

    # ---- M7: the set is tied to the tag's commit
    def test_push_runs_built_a_commit_that_is_not_the_tags(self):
        fx = Fixture("push")
        fx.set_tag("e" * 40)    # the tag moved after the six runs
        self.assertFailsClosed(fx, fx.run(), "tag")

    def test_dispatch_runs_built_a_commit_that_is_not_the_tags(self):
        fx = Fixture("workflow_dispatch")
        fx.set_tag("e" * 40)
        self.assertFailsClosed(fx, fx.run(), "tag")

    def test_push_log_built_commit_differs_from_run_head(self):
        fx = Fixture("push")
        fx.write_log(fx.ids["build-macos.yml"], TAG, "d" * 40)
        self.assertFailsClosed(fx, fx.run(), "commit")

    def test_push_run_without_build_log_proof(self):
        fx = Fixture("push")
        fx.write_log(fx.ids["build-windows.yml"], TAG, COMMIT, proof=False)
        self.assertFailsClosed(fx, fx.run(), "build-windows.yml")

    def test_tag_that_cannot_be_resolved(self):
        fx = Fixture("push")
        os.remove(os.path.join(fx.fix, "tagref.json"))
        self.assertFailsClosed(fx, fx.run(), "resolve")

    def test_dispatch_newest_run_for_the_tag_failed_never_falls_back_to_an_older_success(self):
        fx = Fixture("workflow_dispatch")
        wf = "build-linux.yml"
        fx.runs[wf].append(fx.run_row(2500, "failure"))     # newer than the good run 1000, for the same tag, failed
        fx.write_log(2500, TAG, COMMIT)
        fx.flush()
        self.assertFailsClosed(fx, fx.run(), wf)

    def test_dispatch_newer_failed_run_that_names_the_tag_without_the_proof_line(self):
        # a run that failed before its version check prints no proof, but its checkout step shows build_ref
        fx = Fixture("workflow_dispatch")
        wf = "build-linux.yml"
        fx.runs[wf].append(fx.run_row(2501, "failure"))
        fx.write_log(2501, TAG, COMMIT, proof=False, extra="build\tRun actions/checkout\tref: %s\n" % TAG)
        fx.flush()
        self.assertFailsClosed(fx, fx.run(), wf)

    def test_dispatch_newer_run_with_unreadable_log_is_refused(self):
        fx = Fixture("workflow_dispatch")
        wf = "build-linux.yml"
        fx.runs[wf].append(fx.run_row(2502, ""))            # still running, no log yet
        fx.flush()
        self.assertFailsClosed(fx, fx.run(), wf)

    # ---- H2 (assembler side): gh accepts the flag set
    def test_attestation_never_passes_owner_and_repo_together(self):
        fx = Fixture()
        r = fx.run(extra=["--pin-signer-workflow"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for c in fx.calls():
            if c[:2] == ["attestation", "verify"]:
                self.assertFalse("--owner" in c and "--repo" in c)

    def test_attestation_requires_the_pin_flag_to_set_signer_workflow(self):
        fx = Fixture()
        r = fx.run()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for c in fx.calls():
            if c[:2] == ["attestation", "verify"]:
                self.assertNotIn("--signer-workflow", c)
                self.assertIn("--source-ref", c)        # the ref and digest pins are not optional
                self.assertIn("--source-digest", c)


class RehearsalTag(Base):
    """R2 M-A: the rehearsal tag v0-rehearsal-v460-r1 is accepted ONLY by a dispatch run against a repo other than the public
    one, and refused for the public repo. R2 M-D: a dispatch run must start from the tag's own commit."""

    def fx_reh(self, event="workflow_dispatch"):
        return Fixture(event, tag=REH_TAG)

    def test_rehearsal_tag_is_accepted_in_rehearsal_mode(self):
        fx = self.fx_reh()
        r = fx.run(extra=["--pin-signer-workflow"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertEqual(sorted(os.listdir(fx.out)), sorted(REH_NAMES + ["SHA256SUMS.txt"]))
        verified = [c for c in fx.calls() if c[:2] == ["attestation", "verify"]]
        self.assertEqual(sorted(os.path.basename(c[2]) for c in verified), sorted(REH_NAMES))
        for c in verified:
            self.assertEqual(c[c.index("--source-ref") + 1], "refs/heads/main")
            self.assertEqual(c[c.index("--source-digest") + 1], COMMIT)

    def test_expected_assets_for_the_rehearsal_tag_are_the_normal_names_with_that_tag(self):
        mod = load_module()
        self.assertEqual(sorted(mod.expected_assets(REH_TAG)), REH_NAMES)

    def test_rehearsal_tag_is_refused_for_the_public_repo(self):
        fx = self.fx_reh()
        r = fx.run(repo=PUBLIC_REPO)
        self.assertFailsClosed(fx, r, "only for a rehearsal")
        self.assertEqual(fx.calls(), [], "refused before any gh call")

    def test_rehearsal_tag_is_refused_for_the_public_repo_in_any_letter_case(self):
        fx = self.fx_reh()
        self.assertFailsClosed(fx, fx.run(repo="Dilithion/Dilithion"), "only for a rehearsal")

    def test_rehearsal_tag_is_refused_on_a_push_event_even_for_the_private_repo(self):
        fx = self.fx_reh(event="push")
        self.assertFailsClosed(fx, fx.run(), "only for a rehearsal")

    def test_malformed_rehearsal_tags_are_refused(self):
        fx = self.fx_reh()
        for bad in ("v0-rehearsal-", "v0-rehearsal-x y", "v0-rehearsal-r1\n", "v0-rehearsal-r1;ls", "xv0-rehearsal-r1", "v0-rehearsal-r_1"):
            self.assertFailsClosed(fx, fx.run(tag=bad), "not of the form")

    def test_a_public_release_tag_is_still_accepted_for_the_public_repo(self):
        fx = Fixture("push")
        r = fx.run(repo=PUBLIC_REPO, extra=["--pin-signer-workflow"])
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_tag_grammar_has_one_owner_for_both_scripts(self):
        # E1: neither script carries its own copy of the grammar; both read scripts/ci/release_tags.cfg
        conf = os.path.join(HERE, "release_tags.cfg")
        self.assertTrue(os.path.isfile(conf), "scripts/ci/release_tags.cfg is the one owner of the tag grammar")
        for path in (SCRIPT, VERIFY):
            text = open(path, encoding="utf-8").read()
            self.assertNotIn("v0-rehearsal", text, "%s carries a copy of the rehearsal tag grammar" % os.path.basename(path))
            self.assertNotIn("[0-9]+\\.[0-9]+\\.[0-9]+", text, "%s carries a copy of the release tag grammar" % os.path.basename(path))
            self.assertIn("release_tags.cfg", text)

    # ---- M-D
    def test_dispatch_run_that_started_from_another_commit_is_refused(self):
        fx = Fixture("workflow_dispatch")
        fx.runs["build-windows.yml"] = [fx.run_row(1002, "success", sha_="f" * 40)]
        fx.flush()
        self.assertFailsClosed(fx, fx.run(), "head")

    def test_dispatch_runs_that_started_from_different_commits_are_refused(self):
        # a fold commit landed on the branch between two of the six dispatches
        fx = self.fx_reh()
        fx.runs["build-dilv-macos.yml"] = [fx.run_row(1005, "success", sha_="c" * 40)]
        fx.flush()
        self.assertFailsClosed(fx, fx.run(), "head")

    def test_dispatch_head_equal_to_the_tag_commit_passes(self):
        fx = Fixture("workflow_dispatch")
        r = fx.run()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)


class CiRunsThisFile(unittest.TestCase):
    def test_ci_yml_guard_step_runs_this_test_file(self):
        # R2 L-8: this file ran in no workflow, which is how the rehearsal-tag defect (M-A) escaped
        ci = os.path.join(HERE, "..", "..", ".github", "workflows", "ci.yml")
        text = open(ci, encoding="utf-8").read()
        self.assertIn("python3 -W ignore::ResourceWarning scripts/ci/test_assemble_release.py", text)


VERIFY = os.path.join(HERE, "verify_release.sh")
BAD_FLAG_TEXT = ("unknown flag", "unknown shorthand", "if any flags in the group", "flag needs an argument",
                 "invalid argument", "required flag", "invalid value")


def real_gh_env(root):
    """An environment in which the real gh gets past its sign-in check with a dummy token (it checks the sign-in BEFORE it
    validates flags, so a signed-out gh would hide a bad flag set). Flags are validated next; then the one API call
    fails with 401 (or a network error), which is all these tests need. No real credential is used or read."""
    conf = os.path.join(root, "ghconf")
    os.makedirs(conf, exist_ok=True)
    return {"GH_CONFIG_DIR": conf, "GH_TOKEN": "ghp_" + "d" * 36, "GITHUB_TOKEN": "", "GH_HOST": "github.com"}


class VerifyBase(Base):
    def make_folder(self, names=None, with_sums=True, star=False, sub="release"):
        d = os.path.join(self.fx.root, sub)
        os.makedirs(d, exist_ok=True)
        lines = ""
        for n in (EXPECTED_NAMES if names is None else names):
            data = ("payload %s\n" % n).encode()
            with open(os.path.join(d, n), "wb") as f:
                f.write(data)
            lines += "%s %s%s\n" % (sha(data), "*" if star else " ", n)
        if with_sums:
            with open(os.path.join(d, "SHA256SUMS.txt"), "w", newline="") as f:
                f.write(lines)
        return d

    def setUp(self):
        self.fx = Fixture()
        self.dir = self.make_folder()
        self.names = list(EXPECTED_NAMES)

    def verify(self, tag=TAG, d=None, env_extra=None, real_gh=False):
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("no bash")
        env = dict(os.environ)
        env["FIX"] = self.fx.fix
        for k in ("ATTEST_REPO", "SOURCE_REF", "SUMS_SOURCE_REF", "ATTEST_OWNER", "SOURCE_DIGEST", "SUMS_SOURCE_DIGEST", "LEGACY_JOB_SUMS"):
            env.pop(k, None)
        if real_gh:
            env.pop("GH_BIN", None)
            env.update(real_gh_env(self.fx.root))
        else:
            # verify_release.sh splits GH_BIN on blanks, so a python path with spaces goes through a wrapper script
            wrap = os.path.join(self.fx.root, "gh_wrap.sh")
            with open(wrap, "w", newline="\n") as f:
                f.write('#!/bin/bash\nexec %s %s "$@"\n' % (shlex.quote(sys.executable.replace("\\", "/")),
                                                             shlex.quote(self.fx.stub.replace("\\", "/"))))
            env["GH_BIN"] = "bash " + wrap.replace("\\", "/")
        env.update(env_extra or {})
        return subprocess.run([bash, VERIFY.replace("\\", "/"), (d or self.dir).replace("\\", "/"), tag],
                              env=env, capture_output=True, text=True, timeout=180)

    def assertVerifyFails(self, r, needle):
        self.assertEqual(r.returncode, 1, r.stdout + r.stderr)
        self.assertIn(needle, r.stdout + r.stderr)
        self.assertNotIn("RESULT: PASS", r.stdout)

    def attest_calls(self):
        return [c for c in self.fx.calls() if c[:2] == ["attestation", "verify"]]


class VerifyRelease(VerifyBase):
    """scripts/ci/verify_release.sh <dir> <tag>: what the hub and any user run on a downloaded release folder."""

    def test_complete_folder_passes(self):
        r = self.verify()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for n in self.names:
            self.assertIn("PASS attestation %s" % n, r.stdout)
            self.assertIn("PASS sha256 %s" % n, r.stdout)
        self.assertIn("PASS attestation SHA256SUMS.txt", r.stdout)
        self.assertIn("RESULT: PASS (8 assets", r.stdout)

    def test_gnu_binary_marker_in_sums_passes(self):
        # M1: `<hex> *<name>`
        d = self.make_folder(star=True)
        r = self.verify(d=d)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_tampered_asset(self):
        with open(os.path.join(self.dir, self.names[0]), "ab") as f:
            f.write(b"x")
        self.assertVerifyFails(self.verify(), "FAIL sha256 %s" % self.names[0])

    def test_unlisted_extra_file(self):
        with open(os.path.join(self.dir, "extra-%s.zip" % TAG), "wb") as f:
            f.write(b"x")
        self.assertVerifyFails(self.verify(), "unexpected file")

    def test_listed_file_missing(self):
        os.remove(os.path.join(self.dir, self.names[1]))
        self.assertVerifyFails(self.verify(), self.names[1])

    def test_failed_attestation_of_one_asset(self):
        with open(os.path.join(self.fx.fix, "attest_fail"), "w") as f:
            f.write(self.names[1] + "\n")
        self.assertVerifyFails(self.verify(), "FAIL attestation %s" % self.names[1])

    def test_failed_attestation_of_sums_file(self):
        with open(os.path.join(self.fx.fix, "attest_fail"), "w") as f:
            f.write("SHA256SUMS.txt\n")
        self.assertVerifyFails(self.verify(), "FAIL attestation SHA256SUMS.txt")

    def test_missing_sums_file(self):
        os.remove(os.path.join(self.dir, "SHA256SUMS.txt"))
        self.assertVerifyFails(self.verify(), "SHA256SUMS.txt")

    def test_malformed_sums_line(self):
        with open(os.path.join(self.dir, "SHA256SUMS.txt"), "a") as f:
            f.write("garbage\n")
        self.assertVerifyFails(self.verify(), "malformed")

    def test_sums_line_with_two_markers_is_malformed(self):
        with open(os.path.join(self.dir, "SHA256SUMS.txt"), "a") as f:
            f.write("%s  *ghost.zip\n" % ("1" * 64))
        self.assertVerifyFails(self.verify(), "malformed")

    def test_asset_without_the_tag_in_its_name(self):
        n = "dilithion-v9.9.9-mainnet-linux-x64.tar.gz"
        os.rename(os.path.join(self.dir, self.names[0]), os.path.join(self.dir, n))
        text = open(os.path.join(self.dir, "SHA256SUMS.txt")).read().replace(self.names[0], n)
        open(os.path.join(self.dir, "SHA256SUMS.txt"), "w", newline="").write(text)
        self.assertVerifyFails(self.verify(), "unexpected file")

    def test_leading_dash_name(self):
        open(os.path.join(self.dir, "-rf-%s.zip" % TAG), "wb").write(b"x")
        self.assertVerifyFails(self.verify(), "unsafe")

    def test_bad_tag(self):
        self.assertVerifyFails(self.verify(tag="v4.6.0 x"), "tag")

    def test_tag_with_trailing_newline(self):
        if os.name == "nt":
            self.skipTest("Windows drops a trailing newline from a command-line argument (run in WSL or Linux)")
        self.assertVerifyFails(self.verify(tag=TAG + "\n"), "tag")

    def test_missing_directory(self):
        self.assertVerifyFails(self.verify(d=os.path.join(self.dir, "nope")), "not a directory")

    # ---- M3: exactly the eight assets for the tag, both ways
    def test_a_missing_asset_is_refused_even_if_sums_agree(self):
        n = self.names[3]
        os.remove(os.path.join(self.dir, n))
        text = "".join(l for l in open(os.path.join(self.dir, "SHA256SUMS.txt")).read().splitlines(True) if n not in l)
        open(os.path.join(self.dir, "SHA256SUMS.txt"), "w", newline="").write(text)
        self.assertVerifyFails(self.verify(), "missing")

    def test_names_of_a_longer_version_do_not_satisfy_the_tag(self):
        n = self.names[0]
        new = n.replace("v4.6.0", "v4.6.0.1")
        os.rename(os.path.join(self.dir, n), os.path.join(self.dir, new))
        text = open(os.path.join(self.dir, "SHA256SUMS.txt")).read().replace(n, new)
        open(os.path.join(self.dir, "SHA256SUMS.txt"), "w", newline="").write(text)
        self.assertVerifyFails(self.verify(), "unexpected file")
        r = self.verify()
        self.assertIn("missing", r.stdout + r.stderr)

    def test_rc_names_do_not_satisfy_a_final_tag(self):
        n = self.names[0]
        new = n.replace("v4.6.0", "v4.6.0-rc1")
        os.rename(os.path.join(self.dir, n), os.path.join(self.dir, new))
        text = open(os.path.join(self.dir, "SHA256SUMS.txt")).read().replace(n, new)
        open(os.path.join(self.dir, "SHA256SUMS.txt"), "w", newline="").write(text)
        self.assertVerifyFails(self.verify(), "unexpected file")

    def test_sums_file_listing_an_extra_name_is_refused(self):
        with open(os.path.join(self.dir, "SHA256SUMS.txt"), "a") as f:
            f.write("%s  bonus-%s.zip\n" % ("1" * 64, TAG))
        self.assertVerifyFails(self.verify(), "bonus-%s.zip" % TAG)

    # ---- M4: a folder from `gh release download`
    def test_per_job_sums_files_fail_the_release_folder(self):
        # L-6: the build jobs no longer put SHA256SUMS-*.txt on the Release, so a stray one is a planted file
        for n in ("SHA256SUMS-linux-dil.txt", "SHA256SUMS-macos-arm64-dilv.txt"):
            open(os.path.join(self.dir, n), "w").write("not checked\n")
        r = self.verify()
        self.assertVerifyFails(r, "FAIL per-job checksum list SHA256SUMS-linux-dil.txt")
        self.assertIn("FAIL per-job checksum list SHA256SUMS-macos-arm64-dilv.txt", r.stdout)
        self.assertNotIn("SKIP", r.stdout)

    def test_per_job_sums_files_are_skipped_with_a_note_only_in_legacy_mode(self):
        for n in ("SHA256SUMS-linux-dil.txt", "SHA256SUMS-macos-arm64-dilv.txt"):
            open(os.path.join(self.dir, n), "w").write("not checked\n")
        r = self.verify(env_extra={"LEGACY_JOB_SUMS": "1"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        self.assertIn("SKIP SHA256SUMS-linux-dil.txt", r.stdout)
        self.assertIn("SKIP SHA256SUMS-macos-arm64-dilv.txt", r.stdout)

    def test_any_other_file_fails(self):
        open(os.path.join(self.dir, "README.txt"), "w").write("hi\n")
        self.assertVerifyFails(self.verify(), "unexpected file README.txt")

    def test_sums_look_alike_file_fails(self):
        open(os.path.join(self.dir, "SHA256SUMS.txt.bak"), "w").write("x\n")
        self.assertVerifyFails(self.verify(), "unexpected file")

    # ---- H2: the attestation flag set
    def test_attestation_flags_default_to_the_public_repo_tag_and_per_asset_workflow(self):
        r = self.verify()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        calls = self.attest_calls()
        self.assertEqual(len(calls), 9)
        wf_of = {"linux-x64": None}
        for c in calls:
            name = os.path.basename(c[2])
            self.assertNotIn("--owner", c)
            self.assertEqual(c[c.index("--repo") + 1], "dilithion/dilithion")
            self.assertIn("--deny-self-hosted-runners", c)
            signer = c[c.index("--signer-workflow") + 1]
            if name == "SHA256SUMS.txt":
                self.assertEqual(signer, "dilithion/dilithion/.github/workflows/release-assemble.yml")
                self.assertEqual(c[c.index("--source-ref") + 1], "refs/heads/main")
                continue
            self.assertEqual(c[c.index("--source-ref") + 1], "refs/tags/" + TAG)
            chain = "dilv-" if name.startswith("dilv-") else ""
            plat = "windows" if "windows" in name else "macos" if "macos" in name else "linux"
            self.assertEqual(signer, "dilithion/dilithion/.github/workflows/build-%s%s.yml" % (chain, plat))

    def test_rehearsal_parameters_change_the_repo_and_refs(self):
        r = self.verify(env_extra={"ATTEST_REPO": "dilithion/dilithion-private", "SOURCE_REF": "refs/heads/ci/rp-x",
                                   "SUMS_SOURCE_REF": "refs/heads/ci/rp-x"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for c in self.attest_calls():
            self.assertEqual(c[c.index("--repo") + 1], "dilithion/dilithion-private")
            self.assertEqual(c[c.index("--source-ref") + 1], "refs/heads/ci/rp-x")
            self.assertTrue(c[c.index("--signer-workflow") + 1].startswith("dilithion/dilithion-private/.github/workflows/"))

    def test_attest_owner_variable_is_not_a_way_to_pass_owner_with_repo(self):
        r = self.verify(env_extra={"ATTEST_OWNER": "dilithion"})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for c in self.attest_calls():
            self.assertNotIn("--owner", c)

    def test_bad_attest_repo_value_is_refused(self):
        self.assertVerifyFails(self.verify(env_extra={"ATTEST_REPO": "dilithion"}), "ATTEST_REPO")


class VerifyRehearsalAndPins(VerifyBase):
    """R2 M-A (verifier side), L-2 (source digest pin)."""
    REH_ENV = {"ATTEST_REPO": "dilithion/dilithion-private", "SOURCE_REF": "refs/heads/ci/rp-x", "SUMS_SOURCE_REF": "refs/heads/ci/rp-x"}

    def reh_folder(self):
        return self.make_folder(names=REH_NAMES, sub="release-rehearsal")

    def test_rehearsal_tag_passes_in_rehearsal_mode(self):
        r = self.verify(tag=REH_TAG, d=self.reh_folder(), env_extra=self.REH_ENV)
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for n in REH_NAMES:
            self.assertIn("PASS attestation %s" % n, r.stdout)
        self.assertIn("RESULT: PASS (8 assets + SHA256SUMS.txt, tag %s" % REH_TAG, r.stdout)
        for c in self.attest_calls():
            name = os.path.basename(c[2])
            if name != "SHA256SUMS.txt":
                self.assertTrue(c[c.index("--signer-workflow") + 1].startswith("dilithion/dilithion-private/.github/workflows/build-"))

    def test_rehearsal_tag_is_refused_for_the_public_repo_by_default(self):
        r = self.verify(tag=REH_TAG, d=self.reh_folder())
        self.assertVerifyFails(r, "only for a rehearsal")
        self.assertEqual(self.attest_calls(), [], "refused before any attestation call")

    def test_rehearsal_tag_is_refused_when_the_public_repo_is_named_explicitly(self):
        for repo in ("dilithion/dilithion", "Dilithion/Dilithion"):
            r = self.verify(tag=REH_TAG, d=self.reh_folder(), env_extra=dict(self.REH_ENV, ATTEST_REPO=repo))
            self.assertVerifyFails(r, "only for a rehearsal")

    def test_malformed_rehearsal_tags_are_refused(self):
        for bad in ("v0-rehearsal-", "v0-rehearsal-x y", "v0-rehearsal-r1;ls", "xv0-rehearsal-r1", "v0-rehearsal-r_1"):
            r = self.verify(tag=bad, d=self.reh_folder(), env_extra=self.REH_ENV)
            self.assertVerifyFails(r, "not of the form")

    def test_rehearsal_tag_requires_both_refs_explicitly(self):
        # R3 M-1: the defaults (refs/tags/<tag>, refs/heads/main) cannot be right for a rehearsal dispatched from a branch
        for drop in (("SOURCE_REF",), ("SUMS_SOURCE_REF",), ("SOURCE_REF", "SUMS_SOURCE_REF")):
            env = {k: v for k, v in self.REH_ENV.items() if k not in drop}
            r = self.verify(tag=REH_TAG, d=self.reh_folder(), env_extra=env)
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            msg = r.stdout + r.stderr
            self.assertIn("SOURCE_REF", msg)
            self.assertIn("SUMS_SOURCE_REF", msg)
            self.assertIn("SOURCE_REF=refs/heads/release/v460-public-squash-r2", msg)
            self.assertEqual(self.attest_calls(), [], "refused before any attestation call")
        # both set: gets past the check (here the stub gh lets the whole run pass)
        r = self.verify(tag=REH_TAG, d=self.reh_folder(), env_extra=dict(self.REH_ENV, SOURCE_REF="refs/heads/release/v460-public-squash-r2",
                                                                         SUMS_SOURCE_REF="refs/heads/release/v460-public-squash-r2"))
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_release_tag_defaults_for_the_refs_are_unchanged(self):
        self.assertEqual(self.verify().returncode, 0)
        for c in self.attest_calls():
            self.assertEqual(c[c.index("--source-ref") + 1], "refs/tags/" + TAG if os.path.basename(c[2]) != "SHA256SUMS.txt" else "refs/heads/main")

    def test_crlf_release_tags_cfg_is_read_correctly(self):
        # R3 L-6: a CRLF copy of the cfg must not leave a trailing CR in the regexes (it would make every tag fail)
        bash = shutil.which("bash")
        if not bash:
            self.skipTest("no bash")
        d = os.path.join(self.fx.root, "crlf")
        os.makedirs(d, exist_ok=True)
        with open(VERIFY, "rb") as f:
            script = f.read()
        with open(os.path.join(d, "verify_release.sh"), "wb") as f:
            f.write(script)
        with open(os.path.join(HERE, "release_tags.cfg"), "rb") as f:
            cfg = f.read().replace(b"\r\n", b"\n")
        with open(os.path.join(d, "release_tags.cfg"), "wb") as f:
            f.write(cfg.replace(b"\n", b"\r\n"))
        real = globals()["VERIFY"]
        globals()["VERIFY"] = os.path.join(d, "verify_release.sh")
        try:
            r = self.verify()
        finally:
            globals()["VERIFY"] = real
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    def test_a_release_tag_still_passes_for_the_public_repo(self):
        r = self.verify()
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)

    # ---- L-2
    def test_source_digest_is_pinned_on_every_asset_and_printed(self):
        r = self.verify(env_extra={"SOURCE_DIGEST": COMMIT})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        calls = self.attest_calls()
        self.assertEqual(len(calls), 9)
        for c in calls:
            if os.path.basename(c[2]) == "SHA256SUMS.txt":
                self.assertNotIn("--source-digest", c)   # release-assemble ran from main, not the tag's commit
            else:
                self.assertEqual(c[c.index("--source-digest") + 1], COMMIT)
        self.assertIn("commit %s" % COMMIT, r.stdout.splitlines()[-1])

    def test_sums_source_digest_is_pinned_when_given(self):
        r = self.verify(env_extra={"SUMS_SOURCE_DIGEST": "b" * 40})
        self.assertEqual(r.returncode, 0, r.stdout + r.stderr)
        for c in self.attest_calls():
            if os.path.basename(c[2]) == "SHA256SUMS.txt":
                self.assertEqual(c[c.index("--source-digest") + 1], "b" * 40)
            else:
                self.assertNotIn("--source-digest", c)

    def test_no_source_digest_by_default_and_the_result_line_says_so(self):
        r = self.verify()
        for c in self.attest_calls():
            self.assertNotIn("--source-digest", c)
        self.assertIn("commit not pinned", r.stdout.splitlines()[-1])

    def test_malformed_source_digest_is_refused(self):
        for bad in ("abc", "A" * 40, "g" * 40, COMMIT + "0", COMMIT[:-1] + " "):
            r = self.verify(env_extra={"SOURCE_DIGEST": bad})
            self.assertVerifyFails(r, "SOURCE_DIGEST")
        r = self.verify(env_extra={"SUMS_SOURCE_DIGEST": "xyz"})
        self.assertVerifyFails(r, "SUMS_SOURCE_DIGEST")

    def test_a_failed_attestation_with_a_pinned_digest_fails(self):
        with open(os.path.join(self.fx.fix, "attest_fail"), "w") as f:
            f.write(self.names[0] + "\n")
        r = self.verify(env_extra={"SOURCE_DIGEST": COMMIT})
        self.assertVerifyFails(r, "FAIL attestation %s" % self.names[0])

    def test_real_gh_accepts_the_digest_flag_set(self):
        if not shutil.which("gh"):
            self.skipTest("gh is not installed")
        r = self.verify(real_gh=True, env_extra={"SOURCE_DIGEST": COMMIT})
        out = (r.stdout + r.stderr).lower()
        self.assertIn("fail attestation", out)
        for bad in BAD_FLAG_TEXT:
            self.assertNotIn(bad, out)


class RealGhFlags(VerifyBase):
    """gh validates its flags before any network call, so a signed-out gh on a dummy file shows whether the flag set is
    accepted: it must fail for authentication or network reasons only, never for flag validation."""

    def setUp(self):
        if not shutil.which("gh"):
            self.skipTest("gh is not installed: the real flag-validation tests need the GitHub CLI")
        super().setUp()

    def assertNoFlagError(self, text):
        low = text.lower()
        for bad in BAD_FLAG_TEXT:
            self.assertNotIn(bad, low, "gh rejected the flag set: " + text[-600:])

    def test_positive_control_gh_does_reject_owner_with_repo(self):
        # proves this harness can see a flag-validation error (the 11 Dec review's defect: --owner with --repo)
        dummy = os.path.join(self.fx.root, "dummy.bin")
        open(dummy, "wb").write(b"x")
        env = dict(os.environ)
        env.update(real_gh_env(self.fx.root))
        p = subprocess.run(["gh", "attestation", "verify", dummy, "--owner", "dilithion", "--repo", "dilithion/dilithion"],
                           env=env, capture_output=True, text=True, timeout=120)
        self.assertNotEqual(p.returncode, 0)
        self.assertIn("if any flags in the group", (p.stdout + p.stderr).lower())

    def test_verify_release_flag_set_is_accepted_by_real_gh_default_mode(self):
        r = self.verify(real_gh=True)
        out = r.stdout + r.stderr
        self.assertEqual(r.returncode, 1, out)           # dummy token, so the attestation checks fail ...
        self.assertIn("FAIL attestation", out)           # ... after the script reached gh for the assets
        self.assertNoFlagError(out)

    def test_verify_release_flag_set_is_accepted_by_real_gh_rehearsal_mode(self):
        r = self.verify(real_gh=True, env_extra={"ATTEST_REPO": "dilithion/dilithion-private",
                                                 "SOURCE_REF": "refs/heads/ci/rp-x", "SUMS_SOURCE_REF": "refs/heads/ci/rp-x"})
        out = r.stdout + r.stderr
        self.assertIn("FAIL attestation", out)
        self.assertNoFlagError(out)

    def test_assembler_flag_set_is_accepted_by_real_gh(self):
        mod = load_module()
        dummy = os.path.join(self.fx.root, "dummy.bin")
        open(dummy, "wb").write(b"x")
        env = dict(os.environ)
        env.update(real_gh_env(self.fx.root))
        for pin in (True, False):
            cmd = mod.attest_cmd(dummy, "dilithion/dilithion", "build-linux.yml", pin, "refs/tags/" + TAG, COMMIT)
            p = subprocess.run(["gh"] + cmd, env=env, capture_output=True, text=True, timeout=120)
            self.assertNotEqual(p.returncode, 0)
            self.assertNoFlagError(p.stdout + p.stderr)


if __name__ == "__main__":
    unittest.main(verbosity=1)
