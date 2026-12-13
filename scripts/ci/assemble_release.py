#!/usr/bin/env python3
"""Assemble a Dilithion release from the six release-build runs. Fails closed. Standard library only.

Used by .github/workflows/release-assemble.yml; testable offline (GH_BIN names a stub `gh`; see
test_assemble_release.py). For one release tag it:

  -1. checks the tag against release_tags.cfg (shared with verify_release.sh): a release tag vX.Y.Z[-suffix] for any repo; a
     rehearsal tag only for --source-event workflow_dispatch against a repo other than the public one;
  0. resolves the tag to its commit through the API (an annotated tag is dereferenced to the commit it points at);
  1. finds the run of each of the six release workflows that built the tag, and requires the `built_commit` that its
     BUILD job logged (`OK: <binary> version.o returns <tag>; built_commit=<sha>`, from
     .github/scripts/assert_version_stamp.sh) to equal the tag's commit, in both modes:
     - source_event=push: the newest `push` run on branch <tag>; it must be a success and its head sha must equal that commit;
     - source_event=workflow_dispatch: the run's head sha must ALSO equal that commit (a tag push runs the tagged commit's own
       workflow files, so a dispatch from another head proves a pair Sunday will not run). Only the NEWEST dispatch run whose build_ref is the tag counts. A run is for the tag if
       its log proves it (the line above) or names the tag as a whole token (a run that failed before its version check
       still shows build_ref in its checkout step); a newer non-success run for the tag, or a newer run whose log cannot be
       read, fails the job: it never falls back to an older success;
     any workflow with no such run, or whose run did not succeed, fails the whole job;
  2. downloads every artifact of each run; every file is a release asset, except `SHA256SUMS-<platform>-<chain>.txt`,
     the run's own checksum list; refuses any file name outside [A-Za-z0-9][A-Za-z0-9._+-]* (a newline, space, leading
     dash or backslash would corrupt a `sha256sum` line or be read as an option), symlinks, and duplicate names;
  3. requires the assets to be EXACTLY the eight names computed from the tag (see expected_assets), each from its own
     workflow: an extra, missing, renamed or wrong-tag file fails, and so does a count other than eight;
  4. checks each run's own SHA256SUMS-*.txt against the files it produced, both ways (an asset not listed, a listed
     file that does not exist, a different hash all fail). Sums lines are `<64 hex>  <name>` or GNU's binary form
     `<64 hex> *<name>` (MSYS2's sha256sum writes the latter);
  5. runs `gh attestation verify <file> --repo <repo> --source-ref <ref> --source-digest <sha> --deny-self-hosted-runners`
     on every asset, plus `--signer-workflow <repo>/.github/workflows/<its build workflow>` with --pin-signer-workflow
     (never --owner: gh rejects --owner together with --repo). Push mode: ref refs/tags/<tag>, digest = the tag's commit.
     Dispatch mode: the ref the build was dispatched from (refs/heads/<run's branch>, or --source-ref) and the run's own
     head sha, because that is what a dispatched build attests. All failures are reported, then it fails;
  6. writes SHA256SUMS.txt (standard `sha256sum` format, sorted, two spaces) and copies assets plus it into --out.
     --out is written only when every check passed.
The workflow then attests SHA256SUMS.txt and uploads --out as the artifact `release-<tag>`. The release command must upload
SHA256SUMS.txt to the GitHub Release and verify a fresh `gh release download` with scripts/ci/verify_release.sh first.
"""
import argparse
import hashlib
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
import tempfile

WORKFLOWS = ["build-linux.yml", "build-dilv-linux.yml", "build-windows.yml",
             "build-dilv-windows.yml", "build-macos.yml", "build-dilv-macos.yml"]
# Every pattern is used with fullmatch (L2): `$` would also match before a trailing newline.
# The tag grammar and the public repo name live in release_tags.cfg, shared with verify_release.sh (E1, review R2 M-A).
SAFE_NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9._+-]*")
JOB_SUMS = re.compile(r"SHA256SUMS-[A-Za-z0-9][A-Za-z0-9._+-]*\.txt")
# `<hex>  <name>` (text mode) or `<hex> *<name>` (GNU binary marker, what MSYS2 sha256sum writes)
SUMS_LINE = re.compile(r"([0-9a-fA-F]{64}) [ *]([A-Za-z0-9][A-Za-z0-9._+-]*)")
HEX40 = re.compile(r"[0-9a-f]{40}")
MAX_DISPATCH_RUNS_TO_PROVE = 15

# The macOS matrix arches, as the workflows build them: .github/workflows/build-macos.yml lines 28-33 and
# .github/workflows/build-dilv-macos.yml lines 28-33 (`strategy.matrix.include`: arch: x64 on macos-15-intel, arch: arm64 on
# macos-15). Change this constant together with those lines; test_assemble_release.py lists the eight names literally.
MACOS_ARCHES = ("x64", "arm64")
# (asset prefix, workflow infix): build-linux.yml / build-dilv-linux.yml and so on
CHAINS = (("dilithion", ""), ("dilv", "dilv-"))


def expected_assets(tag):
    """The eight public asset names for `tag`, each mapped to the workflow that builds it. Exact names, never prefixes."""
    out = {}
    for prefix, infix in CHAINS:
        out["%s-%s-mainnet-linux-x64.tar.gz" % (prefix, tag)] = "build-%slinux.yml" % infix
        out["%s-%s-mainnet-windows-x64.zip" % (prefix, tag)] = "build-%swindows.yml" % infix
        for arch in MACOS_ARCHES:
            out["%s-%s-mainnet-macos-%s.tar.gz" % (prefix, tag, arch)] = "build-%smacos.yml" % infix
    return out


class Fail(Exception):
    pass


def load_tag_rules(path=None):
    """(public repo, release tag pattern, rehearsal tag pattern) from release_tags.cfg, the one owner of the tag grammar."""
    path = path or os.path.join(os.path.dirname(os.path.abspath(__file__)), "release_tags.cfg")
    vals = {}
    try:
        with open(path, encoding="utf-8") as f:
            for line in f.read().splitlines():
                if line.strip() and not line.startswith("#") and "=" in line:
                    k, v = line.split("=", 1)
                    vals[k.strip()] = v.strip()
    except OSError as e:
        raise Fail("cannot read %s: %s" % (path, e))
    try:
        res = [re.compile(vals[k].lstrip("^").rstrip("$")) for k in ("RELEASE_TAG_RE", "REHEARSAL_TAG_RE")]
        public = vals["PUBLIC_REPO"].lower()
    except (KeyError, re.error) as e:
        raise Fail("%s is incomplete or malformed: %r" % (path, e))
    return public, res[0], res[1]


def check_tag(tag, repo, source_event):
    """Refuse a tag the release rules do not allow for this repo and event (review R2 M-A). A rehearsal tag passes only in
    rehearsal mode: a workflow_dispatch run against a repo that is not the public one."""
    public, release_re, rehearsal_re = load_tag_rules()
    if release_re.fullmatch(tag):
        return
    if rehearsal_re.fullmatch(tag):
        if source_event == "workflow_dispatch" and repo.lower() != public:
            return
        raise Fail("tag %r is a rehearsal tag, accepted only for a rehearsal (--source-event workflow_dispatch against a repo "
                   "other than %s); this run is %s against %s" % (tag, public, source_event, repo))
    raise Fail("tag %r is not of the form vX.Y.Z[-suffix] (or a rehearsal tag); see release_tags.cfg" % tag)


def gh(args, timeout=900):
    cmd = shlex.split(os.environ.get("GH_BIN", "gh")) + list(args)
    env = dict(os.environ)
    env.pop("GH_REPO", None)  # `gh attestation verify --repo` would read it as a scope; every call passes its own flags
    try:
        p = subprocess.run(cmd, capture_output=True, text=True, encoding="utf-8", errors="replace",
                           timeout=timeout, env=env)
    except (OSError, subprocess.TimeoutExpired) as e:
        raise Fail("gh could not run: %s" % e)
    return p


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def proven_commits(log, tag):
    """Commits named by `... version.o returns <tag>; built_commit=<sha>` lines of a run log."""
    pat = re.compile(r"version\.o returns %s; built_commit=([0-9a-f]+)(?![0-9a-f])" % re.escape(tag))
    return {m.group(1) for line in log.splitlines() for m in [pat.search(line)] if m}


def resolve_tag_commit(tag, repo):
    """The commit the tag points at now, through the API; an annotated tag is dereferenced (a few levels at most)."""
    p = gh(["api", "repos/%s/git/ref/tags/%s" % (repo, tag)])
    if p.returncode != 0:
        raise Fail("cannot resolve tag %s in %s: %s" % (tag, repo, p.stderr.strip()[-300:]))
    for _ in range(5):
        try:
            obj = json.loads(p.stdout)["object"]
            kind, sha = obj["type"], str(obj["sha"])
        except (ValueError, KeyError, TypeError):
            raise Fail("cannot resolve tag %s in %s: the API answer was not a ref object" % (tag, repo))
        if not HEX40.fullmatch(sha):
            raise Fail("cannot resolve tag %s in %s: malformed sha %r" % (tag, repo, sha[:60]))
        if kind == "commit":
            return sha
        if kind != "tag":
            raise Fail("cannot resolve tag %s in %s: it points at a %s, not a commit" % (tag, repo, kind))
        p = gh(["api", "repos/%s/git/tags/%s" % (repo, sha)])
        if p.returncode != 0:
            raise Fail("cannot resolve tag %s in %s: tag object %s: %s" % (tag, repo, sha, p.stderr.strip()[-300:]))
    raise Fail("cannot resolve tag %s in %s: too many nested tag objects" % (tag, repo))


def names_tag(log, tag):
    """True when the log shows the tag as a whole token (a run whose checkout step printed `ref: <tag>`)."""
    return re.search(r"(?<![A-Za-z0-9._+-])%s(?![A-Za-z0-9_+-]|\.[A-Za-z0-9])" % re.escape(tag), log) is not None


def one_built_commit(wf, rid, log, tag):
    commits = proven_commits(log, tag)
    if len(commits) > 1:
        raise Fail("%s: run %s proves more than one built commit for %s: %s" % (wf, rid, tag, sorted(commits)))
    if not commits:
        raise Fail("%s: the build log of run %s has no `version.o returns %s; built_commit=` line" % (wf, rid, tag))
    c = commits.pop()
    if not HEX40.fullmatch(c):
        raise Fail("%s: run %s names a malformed built_commit" % (wf, rid))
    return c


def find_run(wf, tag, event, repo, tag_commit):
    """(run id, built commit, run head sha, run head branch) of the one run that built `tag`; built commit == tag_commit."""
    p = gh(["run", "list", "--repo", repo, "--workflow", wf, "--limit", "100", "--json",
            "databaseId,headBranch,headSha,event,conclusion,status"])
    if p.returncode != 0:
        raise Fail("%s: gh run list failed: %s" % (wf, p.stderr.strip()[-300:]))
    try:
        rows = json.loads(p.stdout)
    except ValueError:
        raise Fail("%s: gh run list did not return JSON" % wf)
    if event == "push":
        mine = sorted((r for r in rows if r.get("event") == "push" and r.get("headBranch") == tag),
                      key=lambda r: r["databaseId"])
        if not mine:
            raise Fail("%s: no push run for tag %s" % (wf, tag))
        r = mine[-1]
        if r.get("conclusion") != "success":
            raise Fail("%s: newest run for %s (id %s) is not a success (status=%s conclusion=%s)"
                       % (wf, tag, r["databaseId"], r.get("status"), r.get("conclusion")))
        if not HEX40.fullmatch(str(r.get("headSha"))):
            raise Fail("%s: run %s has no usable head sha" % (wf, r["databaseId"]))
        lg = gh(["run", "view", str(r["databaseId"]), "--repo", repo, "--log"])
        if lg.returncode != 0:
            raise Fail("%s: cannot read the log of run %s: %s" % (wf, r["databaseId"], lg.stderr.strip()[-200:]))
        c = one_built_commit(wf, r["databaseId"], lg.stdout, tag)
        if c != r["headSha"]:
            raise Fail("%s: run %s built_commit %s is not its head commit %s" % (wf, r["databaseId"], c, r["headSha"]))
        if c != tag_commit:
            raise Fail("%s: run %s built_commit %s is not tag %s's commit %s" % (wf, r["databaseId"], c, tag, tag_commit))
        return r["databaseId"], c, r["headSha"], r.get("headBranch")
    # dispatch: walk the dispatch runs newest first; the first one that is for this tag decides, success or not
    disp = sorted((r for r in rows if r.get("event") == "workflow_dispatch"), key=lambda r: r["databaseId"], reverse=True)
    for r in disp[:MAX_DISPATCH_RUNS_TO_PROVE]:
        rid = r["databaseId"]
        lg = gh(["run", "view", str(rid), "--repo", repo, "--log"])
        if lg.returncode != 0:
            raise Fail("%s: cannot read the log of dispatch run %s (status=%s conclusion=%s), so it cannot be ruled out as the "
                       "newest run for %s: %s" % (wf, rid, r.get("status"), r.get("conclusion"), tag, lg.stderr.strip()[-200:]))
        proven = proven_commits(lg.stdout, tag)
        if r.get("conclusion") != "success":
            if proven or names_tag(lg.stdout, tag):
                raise Fail("%s: the newest dispatch run for %s (id %s) is not a success (status=%s conclusion=%s); "
                           "an older success is never used" % (wf, tag, rid, r.get("status"), r.get("conclusion")))
            continue
        if not proven:
            continue
        c = one_built_commit(wf, rid, lg.stdout, tag)
        if c != tag_commit:
            raise Fail("%s: run %s built_commit %s is not tag %s's commit %s" % (wf, rid, c, tag, tag_commit))
        if not HEX40.fullmatch(str(r.get("headSha"))):
            raise Fail("%s: run %s has no usable head sha" % (wf, rid))
        if r["headSha"] != tag_commit:
            # A dispatch runs the workflow files of the commit it was dispatched from. A tag push on Sunday runs the TAGGED
            # commit's files, so a rehearsal from any other head proves a workflow-and-source pair Sunday will not run (R2 M-D).
            raise Fail("%s: dispatch run %s started from head %s, not tag %s's commit %s; a rehearsal must run the tagged "
                       "commit's own workflows (tag again, then re-dispatch all six)" % (wf, rid, r["headSha"], tag, tag_commit))
        return rid, c, r["headSha"], r.get("headBranch")
    raise Fail("%s: no dispatch run proves it built %s (looked at %d)" % (wf, tag, min(len(disp), MAX_DISPATCH_RUNS_TO_PROVE)))


def attest_cmd(path, repo, wf, pin, source_ref, source_digest):
    """The `gh attestation verify` argument list for one asset. --repo, never --owner (gh refuses both together)."""
    cmd = ["attestation", "verify", os.path.abspath(path), "--repo", repo,
           "--source-ref", source_ref, "--source-digest", source_digest, "--deny-self-hosted-runners"]
    if pin:
        cmd += ["--signer-workflow", "%s/.github/workflows/%s" % (repo, wf)]
    return cmd


def download(run_id, wf, repo, dest):
    os.makedirs(dest)
    p = gh(["run", "download", str(run_id), "--repo", repo, "--dir", dest])
    if p.returncode != 0:
        raise Fail("%s: gh run download %s failed: %s" % (wf, run_id, p.stderr.strip()[-300:]))
    files = []
    for root, dirs, names in os.walk(dest, followlinks=False):
        for n in names:
            path = os.path.join(root, n)
            st = os.lstat(path)
            if not (os.path.isfile(path) and not os.path.islink(path)) or st.st_nlink < 1:
                raise Fail("%s: %r is not a regular file" % (wf, n))
            files.append((n, path))
        for d in dirs:
            if os.path.islink(os.path.join(root, d)):
                raise Fail("%s: %r is a symlink" % (wf, d))
    return files


def parse_sums(path, label):
    out = {}
    with open(path, "rb") as f:
        raw = f.read()
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError:
        raise Fail("%s: malformed (not UTF-8)" % label)
    for i, line in enumerate(text.split("\n"), 1):
        line = line.rstrip("\r")
        if line == "" and i == len(text.split("\n")):
            continue
        m = SUMS_LINE.fullmatch(line)
        if not m:
            raise Fail("%s: malformed sums line %d: %r" % (label, i, line[:80]))
        h, name = m.group(1).lower(), m.group(2)
        if name in out and out[name] != h:
            raise Fail("%s: %s listed twice with different hashes (mismatch)" % (label, name))
        out[name] = h
    return out


def main(argv):
    ap = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    ap.add_argument("--tag", required=True)
    ap.add_argument("--source-event", default="push", choices=["push", "workflow_dispatch"])
    ap.add_argument("--repo", required=True, help="owner/repo whose workflow runs are read")
    ap.add_argument("--out", required=True)
    ap.add_argument("--pin-signer-workflow", action="store_true",
                    help="also require each asset to be signed by its own build workflow in --repo (the release workflow always passes it)")
    ap.add_argument("--source-ref", default="",
                    help="git ref the builds ran from. Default: refs/tags/<tag> (push mode), refs/heads/<branch the run was dispatched from> (dispatch mode)")
    ap.add_argument("--summary", default=os.environ.get("GITHUB_STEP_SUMMARY", ""))
    a = ap.parse_args(argv)
    errors = []

    check_tag(a.tag, a.repo, a.source_event)
    if os.path.exists(a.out) and os.listdir(a.out):
        raise Fail("--out %s is not empty" % a.out)

    # 0-1. the tag's commit, then the six runs
    commit = resolve_tag_commit(a.tag, a.repo)
    print("TAG  %s -> %s" % (a.tag, commit))
    runs = {}
    for wf in WORKFLOWS:
        try:
            runs[wf] = find_run(wf, a.tag, a.source_event, a.repo, commit)
            print("RUN  %-24s id=%s built_commit=%s" % (wf, runs[wf][0], runs[wf][1]))
        except Fail as e:
            errors.append(str(e))
    if errors:
        raise Fail("\n".join(errors))
    if {c for _, c, _, _ in runs.values()} != {commit}:
        raise Fail("the six runs did not build the tag's commit %s: %s" % (commit, ", ".join("%s=%s" % (w, runs[w][1]) for w in WORKFLOWS)))
    want = expected_assets(a.tag)

    # 2-3. download and classify
    work = tempfile.mkdtemp(prefix="assemble-")
    assets = {}       # name -> (path, workflow)
    per_run = {}      # wf -> (assets {name: path}, sums {name: hash} with the sums file label)
    for wf in WORKFLOWS:
        try:
            files = download(runs[wf][0], wf, a.repo, os.path.join(work, wf))
            mine, sums_files = {}, []
            for name, path in files:
                if not SAFE_NAME.fullmatch(name):
                    raise Fail("%s: unsafe asset name %r" % (wf, name))
                if name == "SHA256SUMS.txt":
                    raise Fail("%s: an artifact carries SHA256SUMS.txt, which only this job may write" % wf)
                if JOB_SUMS.fullmatch(name):
                    sums_files.append((name, path))
                    continue
                if name in assets or name in mine:
                    raise Fail("%s: duplicate asset name %s (also from %s)" % (wf, name, assets.get(name, ("", wf))[1]))
                mine[name] = path
            if not mine:
                raise Fail("%s: run %s produced no assets" % (wf, runs[wf][0]))
            mine_want = {n for n, w in want.items() if w == wf}
            for n in sorted(set(mine) - mine_want):
                raise Fail("%s: unexpected asset %s (the %s release of this workflow is exactly: %s)"
                           % (wf, n, a.tag, ", ".join(sorted(mine_want))))
            for n in sorted(mine_want - set(mine)):
                raise Fail("%s: missing asset %s" % (wf, n))
            if not sums_files:
                raise Fail("%s: run %s produced no SHA256SUMS-*.txt" % (wf, runs[wf][0]))
            listed = {}
            for sname, spath in sums_files:
                for n, h in parse_sums(spath, "%s/%s" % (wf, sname)).items():
                    if n in listed and listed[n] != h:
                        raise Fail("%s: %s has two different hashes across its sums files (mismatch)" % (wf, n))
                    listed[n] = h
            for n, path in sorted(mine.items()):
                if n not in listed:
                    raise Fail("%s: asset %s is not listed in the run's SHA256SUMS-*.txt" % (wf, n))
                got = sha256_file(path)
                if got != listed[n]:
                    raise Fail("%s: hash mismatch for %s: file %s, run's sums file %s" % (wf, n, got, listed[n]))
            for n in sorted(listed):
                if n not in mine:
                    raise Fail("%s: SHA256SUMS lists %s but the run produced no such asset" % (wf, n))
            for n, path in mine.items():
                assets[n] = (path, wf)
        except Fail as e:
            errors.append(str(e))
    if errors:
        raise Fail("\n".join(errors))
    if sorted(assets) != sorted(want) or len(assets) != len(want):
        raise Fail("the release is not exactly the %d expected assets: got %d" % (len(want), len(assets)))

    # 5. attestations
    results = {}
    for n in sorted(assets):
        path, wf = assets[n]
        rid, _, head_sha, head_branch = runs[wf]
        if a.source_event == "push":
            ref, digest = a.source_ref or "refs/tags/" + a.tag, commit
        else:
            ref, digest = a.source_ref or "refs/heads/%s" % head_branch, head_sha
        p = gh(attest_cmd(path, a.repo, wf, a.pin_signer_workflow, ref, digest))
        results[n] = (p.returncode == 0)
        if p.returncode == 0:
            print("PASS attestation %s" % n)
        else:
            print("FAIL attestation %s: %s" % (n, (p.stderr.strip() or p.stdout.strip())[-300:]))
            errors.append("attestation verify failed for %s" % n)
    if errors:
        raise Fail("\n".join(errors))

    # 6. SHA256SUMS.txt and publish
    names = sorted(assets)
    hashes = {n: sha256_file(assets[n][0]) for n in names}
    sums_text = "".join("%s  %s\n" % (hashes[n], n) for n in names)
    stage = os.path.join(work, "stage")
    os.makedirs(stage)
    for n in names:
        shutil.copyfile(assets[n][0], os.path.join(stage, n))
    with open(os.path.join(stage, "SHA256SUMS.txt"), "w", encoding="utf-8", newline="") as f:
        f.write(sums_text)
    os.makedirs(a.out, exist_ok=True)
    for n in os.listdir(stage):
        shutil.copyfile(os.path.join(stage, n), os.path.join(a.out, n))

    lines = ["## Release %s assembled" % a.tag, "", "Built commit: `%s`" % commit, "",
             "| Asset | SHA-256 | Workflow | Run | Attestation |", "|---|---|---|---|---|"]
    for n in names:
        lines.append("| %s | `%s` | %s | %s | %s |" % (n, hashes[n], assets[n][1], runs[assets[n][1]][0],
                                                    "verified" if results[n] else "FAILED"))
    lines += ["", "SHA256SUMS.txt covers %d assets." % len(names), ""]
    text = "\n".join(lines)
    print(text)
    if a.summary:
        with open(a.summary, "a", encoding="utf-8") as f:
            f.write(text + "\n")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main(sys.argv[1:]))
    except Fail as e:
        sys.stderr.write("FAIL: %s\n" % e)
        sys.exit(1)
