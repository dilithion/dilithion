#!/usr/bin/env python3
"""Fail when a release-blocking step can be skipped by a path that builds a release (E22 retro, v4.6.0 tag run, 11 Dec 2026).

The v4.6.0 version-stamp check carried `if: startsWith(github.ref, 'refs/tags/')`. Every release build from 17 Sep to
11 Dec was a manual dispatch, which skipped it, so the check first ran on the v4.6.0 tag and failed there.

Which workflows are checked. A workflow is TAG-REACHABLE when a tag can start it: `on.push` with `tags`, with `tags-ignore`, or
with no ref filter at all (a `paths` filter alone does not stop a tag), or an `on.create`, `on.release` or `on.workflow_run`
trigger. A tag-reachable workflow is a RELEASE workflow when `on.push.tags` holds a positive pattern, or when any step publishes
(see rule 16), or any job or the top level holds a write permission. A negative pattern such as '!v*.*.*.*' (hotfix tags are
built by the Linux workflows only) does not make a workflow any less of a release workflow. Release workflows are checked by the
rules below; others are not read (review R2 M-B).

Layout the rules enforce: BUILD job(s) (version, clean-tree, smoke, sums, upload-artifact; read-only), then an ATTEST job
(id-token + attestations; first-party actions only), then an UPLOAD job (contents: write; the one third-party action). Splitting
attest from upload keeps the third-party release action away from the OIDC token (review R2 L-3).

Rules, for every release workflow:
  1. a step whose name contains "BLOCKING" either has no `if:`, or its `if:` covers a tag push
     (`startsWith(github.ref, 'refs/tags/')`);
  2. if the workflow can also be dispatched by hand, it must declare a `build_ref` input (the release-by-dispatch path),
     and every conditional BLOCKING step must also cover it (`inputs.build_ref`);
  3. a BLOCKING condition must not negate the tag or build_ref test (`!startsWith(...)`, `!inputs.build_ref`,
     `github.ref != ...`): a negated test covers the opposite path while still containing the right words;
  4. no BUILD job (one that holds a BLOCKING step or uploads an artifact) has a job-level `if:`;
  5. a BLOCKING step has no `continue-on-error` (a failure there would not stop the run);
  6. EVERY job that uploads an artifact holds the three checks every release build must run, as BLOCKING steps: the version
     stamp, the clean-tree check and the clean-room smoke test (review R2 M-C: a second, unchecked job could feed the publish job);
  7. no trigger can start the workflow on the private rehearsal tag `v0-rehearsal-v460-r1`. The tag filters are evaluated the way
     GitHub does (in order, the last matching pattern wins; `tags-ignore`; an unfiltered `push`, `create`, `release` and
     `workflow_run` always fire), so a later 'v0-*' that re-includes the tag, or an unfiltered trigger, fails (review R2 M-B);
  8. conditions are EXACT canonical strings, never substrings: a BLOCKING step's `if:` is `startsWith(github.ref, 'refs/tags/') ||
     inputs.build_ref` (or the tag test alone when there is no dispatch), the attest job's is the same, the Release upload's is
     UPLOAD_COND below (push event, the public repository, a v* tag, not a rehearsal tag);
  9. `continue-on-error` in ANY form (an expression, a string) on a BLOCKING step, or on any job, is a failure;
 10. order: version, clean-tree and smoke come before every artifact upload, and NOTHING but the SHA256SUMS writer sits between
     the smoke step and the artifact upload (a step there could change the asset after the checks);
 11. the attest and upload jobs `need` a build job, re-check the per-job sums (a `sha256sum` step) before the first publishing step,
     run only allowlisted actions (attest: download-artifact, attest-build-provenance; upload: download-artifact, softprops), have no
     checkout, no network fetcher in `run:` (curl, wget, git clone, pip, npm, gh ...), and download only the build job's own
     artifact by name (no `run-id`, `repository` or `github-token`; the name equals the build job's upload name);
 12. no build job holds a write permission, the top level holds none, and every actions/checkout step sets
     `persist-credentials: false`;
 13. softprops/action-gh-release sets `fail_on_unmatched_files: true` and `overwrite_files: false` (a re-run of a published tag
     must not overwrite the shipped asset, review R2 L-4);
 14. the get_version step refuses a tag-ref run whose build_ref differs from the tag, checks a push tag against the tag format,
     and gives a dev build the version dev-<first 12 of the commit>;
 15. write permissions are granted only where they are used: `contents: write` only in the upload job; `id-token: write` and
     `attestations: write` only in the attest job; the attest job holds no `contents: write`, the upload job holds no `id-token`
     or `attestations` write; no other job holds a write;
 16. a step PUBLISHES when it attests (actions/attest*), uses an action whose name has "release" or is actions/github-script, runs
     `gh ... release` (any spacing) or a `releases` API path (repos/.../releases, api.github.com ..., gh api ...), or uses a
     `secrets.*` token other than GITHUB_TOKEN. Publishing steps live only in the attest and upload jobs, never in the build job
     or any other job; one job never holds both an attest and an upload step;
 17. the BLOCKING steps call the real scripts: the version step runs assert_version_stamp.sh, the clean-tree step
     assert_clean_tree.sh, and the smoke step prints CLEAN-ROOM PASS and can print CLEAN-ROOM FAIL;
 18. in a set of workflow files, no file name has another workflow's file name as a prefix (gh's --signer-workflow is an
     unanchored prefix match, review R2 INFO-2);
 19. a job on a macOS runner that runs test_dilithion first runs `sudo ifconfig lo0 alias 127.0.0.2 up` (macOS loopback has only
     127.0.0.1, and the RPC limiter suites bind 127.0.0.2 and refuse to skip; rehearsal r1, 12 Dec 2026);
 20. every `brew install` runs with HOMEBREW_NO_AUTO_UPDATE=1 and HOMEBREW_NO_INSTALL_UPGRADE=1 (workflow, job or step env): Homebrew
     is Tier 3 on Intel macOS from September 2026, so a refresh or upgrade compiles from source (cmake 26 min on 12 Dec).
Reads *.yml and *.yaml. A file that does not parse is a failure, not a skip.
Usage: check_release_blocking_steps.py [workflow dir or files...]   (default .github/workflows). Exit 1 on any problem.
Test: test_check_release_blocking_steps.py (fixtures in fixtures/release_blocking/).
"""
import sys, glob, os, re
try:
    import yaml
except ImportError:
    print("check_release_blocking_steps: PyYAML is required (pip install pyyaml)"); sys.exit(2)

SAMPLE_TAG = "v0-rehearsal-v460-r1"
SAMPLE_TAGS = (SAMPLE_TAG, "v0-rehearsal-v460-r2", "v0-rehearsal-x")   # rule 7 tests every one (R3 L-3)
TAG_COND = "startsWith(github.ref, 'refs/tags/')"
RELEASE_PATH = "startsWith(github.ref, 'refs/tags/') || inputs.build_ref"
REHEARSAL_REFUSAL = "!startsWith(github.ref_name, 'v0-rehearsal-')"
UPLOAD_COND = ("github.event_name == 'push' && github.repository == 'dilithion/dilithion' && "
               "startsWith(github.ref, 'refs/tags/v') && !startsWith(github.ref_name, 'v0-rehearsal-')")
TAG_RE_TEXT = r"^v[0-9]+\.[0-9]+\.[0-9]+(\.[0-9]+)?(-[A-Za-z0-9.]+)?$"
ATTEST_USES_ALLOWED = ("actions/download-artifact@", "actions/attest-build-provenance@")
UPLOAD_USES_ALLOWED = ("actions/download-artifact@", "softprops/action-gh-release@")
# (label, name needle, text the run must contain: the real script, or the smoke test's pass and fail lines)
REQUIRED_STEPS = (("version stamp", "Assert binary version stamp", ("assert_version_stamp.sh",)),
                  ("clean tree", "tracked file", ("assert_clean_tree.sh",)),
                  ("clean-room smoke test", "smoke", ("CLEAN-ROOM PASS", "CLEAN-ROOM FAIL")))
NEGATION = re.compile(r"!")                   # `!x` or `!=`: a negated test covers the opposite path while still naming the right words
FETCHER = re.compile(r"(?<![\w./-])(curl|wget|git\s+(?:clone|fetch|pull|submodule)|pip3?|npm|npx|yarn|pnpm|apt(?:-get)?|brew|choco|"
                     r"docker|gh|ssh|scp|nc|ncat|telnet|Invoke-WebRequest|Invoke-RestMethod|iwr|irm)(?![\w-])", re.I)
GH_RELEASE = re.compile(r"(?<![\w-])gh(?:[ \t]+\S+)*?[ \t]+release(?![\w-])")
RELEASES_API = re.compile(r"(?:api\.github\.com|uploads\.github\.com|(?<![\w.-])repos/|(?<![\w-])gh[ \t]+api)[^\n]*?releases(?![\w-])", re.I)
FOREIGN_SECRET = re.compile(r"secrets\s*\.\s*(?!GITHUB_TOKEN\b)\w+|secrets\s*\[", re.I)
EXPR = re.compile(r"\$\{\{.*?\}\}")


def files(args):
    out = []
    for a in (args or [".github/workflows"]):
        if os.path.isdir(a):
            out += sorted(glob.glob(os.path.join(a, "*.yml")) + glob.glob(os.path.join(a, "*.yaml")))
        else:
            out.append(a)
    return out


def is_true(v):
    return v is True or str(v).strip().lower() == "true"


def is_false(v):
    return v is False or str(v).strip().lower() == "false"


def norm(v):
    return " ".join(str(v).split())


def uses_of_step(step):
    return str(step.get("uses", ""))


def step_text(step):
    return yaml.safe_dump(step, default_flow_style=False)


def is_attest(step):
    return "actions/attest" in uses_of_step(step)


def is_release_upload(step):
    """A step that can create or edit a GitHub Release: a release action, github-script, `gh ... release`, a releases API
    call, or a token other than GITHUB_TOKEN."""
    u = uses_of_step(step).split("@")[0].lower()
    if "release" in u or u.startswith("actions/github-script"):
        return True
    run = str(step.get("run", ""))
    if any(GH_RELEASE.search(line) for line in run.splitlines()) or RELEASES_API.search(run):
        return True
    return bool(FOREIGN_SECRET.search(step_text(step)))


def is_publishing(step):
    return is_attest(step) or is_release_upload(step)


def write_scopes(perms):
    """The set of permission scopes granted write: {'*'} for write-all / a bare `write`."""
    if isinstance(perms, dict):
        return {str(k) for k, v in perms.items() if str(v).strip().lower() == "write"}
    return {"*"} if "write" in str(perms or "").lower() else set()


def needs_of(job):
    n = job.get("needs") or []
    return [n] if isinstance(n, str) else list(n)


def first_index(steps, pred):
    for i, s in enumerate(steps):
        if pred(s):
            return i
    return None


def tag_pattern_re(pat):
    """GitHub filter pattern -> regex: `*` any chars but `/`, `**` any chars, `?` `+` quantify the preceding char, [..] a class."""
    out, i = "", 0
    while i < len(pat):
        c = pat[i]
        if c == "*":
            if pat[i:i + 2] == "**":
                out += ".*"; i += 1
            else:
                out += "[^/]*"
        elif c in "?+":
            out += c
        elif c == "[" and pat.find("]", i + 1) > 0:
            j = pat.find("]", i + 1); out += pat[i:j + 1]; i = j
        elif c == "\\" and i + 1 < len(pat):
            out += re.escape(pat[i + 1]); i += 1
        else:
            out += re.escape(c)
        i += 1
    return out


def tag_matches(pat, tag):
    try:
        return re.fullmatch(tag_pattern_re(pat), tag) is not None
    except re.error:
        return True                                # an unreadable pattern is treated as matching: fail closed


def tags_filter_fires(patterns, tag):
    """GitHub applies the patterns in order: a positive match includes, a later negative (`!`) match excludes, a later positive
    match includes again. No positive pattern at all is not a valid filter: treated as firing."""
    pats = [str(p) for p in (patterns if isinstance(patterns, list) else [patterns])]
    if not any(not p.startswith("!") for p in pats):
        return True
    fires = False
    for p in pats:
        if p.startswith("!"):
            if tag_matches(p[1:], tag):
                fires = False
        elif tag_matches(p, tag):
            fires = True
    return fires


def events_of(doc):
    on = doc.get("on", doc.get(True))             # YAML 1.1 reads the key `on` as True
    if isinstance(on, dict):
        return on
    if isinstance(on, str):
        return {on: None}
    if isinstance(on, list):
        return {str(e): None for e in on}
    return {}


def tag_trigger(events, tag):
    """(reachable, fires_on_tag, has_positive_tag_pattern, how) for the tag-capable triggers."""
    reachable, fires, positive, how = False, False, False, []
    for ev in ("create", "release", "workflow_run"):
        if ev in events:
            reachable = fires = True; how.append(f"on.{ev}")
    if "push" in events:
        cfg = events["push"] if isinstance(events["push"], dict) else {}
        if "tags" in cfg:
            pats = cfg["tags"] if isinstance(cfg["tags"], list) else [cfg["tags"]]
            reachable = True
            positive = any(not str(p).startswith("!") for p in pats)
            if tags_filter_fires(pats, tag):
                fires = True; how.append("on.push.tags")
        elif "tags-ignore" in cfg:
            ign = cfg["tags-ignore"] if isinstance(cfg["tags-ignore"], list) else [cfg["tags-ignore"]]
            reachable = True
            if not any(tag_matches(str(p), tag) for p in ign):
                fires = True; how.append("on.push.tags-ignore")
        elif "branches" in cfg or "branches-ignore" in cfg:
            pass                                   # a branch filter alone: a tag push does not start it
        else:
            reachable = fires = True; how.append("on.push with no ref filter")
    return reachable, fires, positive, how


def check(path):
    try:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
        doc = yaml.safe_load(raw) or {}
    except yaml.YAMLError as e:
        return [f"{path}: does not parse as YAML ({str(e).splitlines()[0]})"]
    events = events_of(doc)
    if not events:
        return []
    reachable, fires, positive, how = tag_trigger(events, SAMPLE_TAG)
    fired_tags = [SAMPLE_TAG] if fires else []
    for extra in SAMPLE_TAGS[1:]:
        _, f2, _, how2 = tag_trigger(events, extra)
        if f2:
            fires = True; fired_tags.append(extra)
            how = how or how2
    if not reachable:
        return []                                  # no tag can start it
    top_perms = doc.get("permissions")
    jobs = {k: v for k, v in (doc.get("jobs") or {}).items() if isinstance(v, dict)}
    all_steps = {n: [s for s in (j.get("steps") or []) if isinstance(s, dict)] for n, j in jobs.items()}
    has_writes = bool(write_scopes(top_perms)) or any(write_scopes(j["permissions"]) for j in jobs.values() if "permissions" in j)
    publishes = any(is_publishing(s) for ss in all_steps.values() for s in ss)
    if not (positive or publishes or has_writes):
        return []                                  # a tag can start it, but it neither builds a release nor can write one
    dispatch = "workflow_dispatch" in events
    inputs = ((events.get("workflow_dispatch") or {}) or {}).get("inputs") or {}
    has_build_ref = "build_ref" in inputs
    problems = []
    # rule 7: the rehearsal tag starts nothing
    if fires:
        fired = "', '".join(fired_tags)                # a variable: nested same quotes in an f-string need Python 3.12; CI runs 3.10
        problems.append(f"{path}: {', '.join(how)} fires on the rehearsal tag '{fired}' (tag filters are evaluated in order, the last match wins: "
                        f"on.push.tags lacks '!v0-rehearsal-*' or a later pattern re-includes it): a private rehearsal tag must never start a tag-push build or publish")
    # M-2 (R3): a reusable-workflow call or inherited secrets would run code this guard never reads
    for job_name, job in jobs.items():
        if "uses" in job:
            problems.append(f"{path}: job {job_name}: job-level uses ({job.get('uses')}) is a reusable-workflow call: its steps are not read by this guard and could publish; "
                            f"a release workflow has no job-level uses")
    if re.search(r"(?m)^\s*secrets\s*:\s*inherit\b", raw):
        problems.append(f"{path}: 'secrets: inherit' is present: it hands every secret (e.g. a release PAT) to a called workflow; a release workflow may not use it")
    if write_scopes(top_perms):
        problems.append(f"{path}: top-level permissions grant write ({sorted(write_scopes(top_perms))}); every job inherits it. Grant writes per job, in the attest and upload jobs only")
    build_jobs = {n for n, ss in all_steps.items()
                  if any("BLOCKING" in str(s.get("name", "")) for s in ss) or any("actions/upload-artifact" in uses_of_step(s) for s in ss)}
    attest_jobs = {n for n, ss in all_steps.items() if n not in build_jobs and any(is_attest(s) for s in ss)}
    upload_jobs = {n for n, ss in all_steps.items() if n not in build_jobs and any(is_release_upload(s) for s in ss)}
    up_names = {}
    if not build_jobs:
        problems.append(f"{path}: release workflow has no build job (a job with BLOCKING steps that uploads an artifact)")
    for job_name, job in jobs.items():
        steps = all_steps[job_name]
        perms = job["permissions"] if "permissions" in job else top_perms
        wr = write_scopes(perms)
        if "continue-on-error" in job and not is_false(job.get("continue-on-error")):
            problems.append(f"{path}: job {job_name}: has continue-on-error, so a failure in it would not stop the jobs that need it")
        if job_name in build_jobs:
            check_build_job(path, job_name, job, steps, perms, wr, dispatch, has_build_ref, problems, up_names)
        elif job_name in attest_jobs or job_name in upload_jobs:
            continue                               # checked below, once the build jobs are known
        elif wr:
            problems.append(f"{path}: job {job_name}: has write permissions {sorted(wr)} but is neither the attest job (id-token, attestations) nor the upload job (contents): "
                            f"a write permission is granted only where it is used")
    check_macos_runner_steps(path, doc, jobs, all_steps, problems)
    for job_name in sorted(attest_jobs | upload_jobs):
        check_publish_job(path, job_name, jobs[job_name], all_steps[job_name], top_perms, build_jobs, attest_jobs, upload_jobs, up_names, problems)
    if upload_jobs and not attest_jobs:
        problems.append(f"{path}: the workflow uploads to a Release but has no attest job (actions/attest-build-provenance)")
    return problems


def check_build_job(path, job_name, job, steps, perms, wr, dispatch, has_build_ref, problems, up_names):
    job_blocking = [s for s in steps if "BLOCKING" in str(s.get("name", ""))]
    if str(job.get("if", "")).strip():
        problems.append(f"{path}: job {job_name}: has a job-level if: {str(job.get('if')).strip()!r} on a build job (it holds a BLOCKING step or uploads an artifact), which skips every step in it")
    for step in job_blocking:
        name = str(step.get("name", ""))
        if "continue-on-error" in step and not is_false(step.get("continue-on-error")):
            problems.append(f"{path}: job {job_name}: BLOCKING step '{name}' has continue-on-error ({step.get('continue-on-error')!r}), so its failure would not stop the run")
        cond = norm(step.get("if", ""))
        if not cond:
            continue                               # always runs
        if NEGATION.search(cond):
            problems.append(f"{path}: job {job_name}: BLOCKING step '{name}' has if: {cond!r}, which is negated (a '!' or '!=' test) and so does not plainly cover a tag push or a build_ref dispatch")
            continue
        if TAG_COND not in cond:
            problems.append(f"{path}: job {job_name}: BLOCKING step '{name}' has if: {cond!r}, which does not cover a tag push")
        if dispatch and not has_build_ref:
            problems.append(f"{path}: job {job_name}: BLOCKING step '{name}' is skipped by a manual dispatch, and the workflow has no build_ref input for a release by dispatch")
        elif dispatch and "inputs.build_ref" not in cond:
            problems.append(f"{path}: job {job_name}: BLOCKING step '{name}' has if: {cond!r}, which skips a dispatch with build_ref")
        want = RELEASE_PATH if dispatch else TAG_COND
        if cond != want:
            problems.append(f"{path}: job {job_name}: BLOCKING step '{name}' has if: {cond!r}, which is not the canonical condition {want!r}")
    # rule 12: the build job holds no write permission, and no checkout keeps its token
    if wr:
        problems.append(f"{path}: job {job_name}: the build job (it holds BLOCKING steps or uploads an artifact) has write permissions {perms!r}; publishing belongs in the attest and upload jobs")
    for step in steps:
        if "actions/checkout" in uses_of_step(step) and not is_false((step.get("with") or {}).get("persist-credentials")):
            problems.append(f"{path}: job {job_name}: checkout step '{step.get('name', '')}' does not set persist-credentials: false")
    for step in steps:
        if is_publishing(step):
            problems.append(f"{path}: job {job_name}: publishing step '{step.get('name', uses_of_step(step))}' is in the build job (it holds BLOCKING steps or uploads an artifact); move it to the attest or upload job, which need the build job")
    uploads = [i for i, s in enumerate(steps) if "actions/upload-artifact" in uses_of_step(s)]
    # rules 6, 10 and 17: all three checks, in this job, calling the real scripts, before the upload
    for label, needle, must in REQUIRED_STEPS:
        idxs = [i for i, s in enumerate(steps) if "BLOCKING" in str(s.get("name", "")) and needle in str(s.get("name", ""))]
        if not idxs:
            problems.append(f"{path}: job {job_name}: holds BLOCKING steps or uploads an artifact but has no {label} required BLOCKING step (a BLOCKING step whose name contains {needle!r}): "
                            f"every such build job must run all three checks")
            continue
        for idx in idxs:                           # every step that claims to be this check must be the real one
            run = str(steps[idx].get("run", ""))
            for m in must:
                if m not in run:
                    problems.append(f"{path}: job {job_name}: the {label} BLOCKING step does not call the real check: its run: lacks {m!r}")
            for up in uploads:
                if idx > up:
                    problems.append(f"{path}: job {job_name}: the {label} BLOCKING step comes after the artifact upload; it must run before")
    smoke = first_index(steps, lambda s: "BLOCKING" in str(s.get("name", "")) and "smoke" in str(s.get("name", "")))
    if smoke is not None:
        for up in uploads:
            for s in steps[smoke + 1:up]:
                if not is_sums_writer(s):
                    problems.append(f"{path}: job {job_name}: step '{s.get('name', s.get('uses', '?'))}' sits between the clean-room smoke test and the artifact upload: only the SHA256SUMS writer may, "
                                    f"or the asset could change after the checks")
    for up in uploads:
        nm = str((steps[up].get("with") or {}).get("name", ""))
        up_names.setdefault(job_name, set()).add(EXPR.sub("{}", nm))
    # rule 14: get_version
    gv = [s for s in steps if s.get("id") == "get_version"]
    if not gv:
        problems.append(f"{path}: job {job_name}: no get_version step (id: get_version) to prove the version")
    else:
        run_text = str(gv[0].get("run", ""))
        if "GITHUB_REF_NAME" not in run_text or "BUILD_REF" not in run_text:
            problems.append(f"{path}: job {job_name}: get_version does not refuse a tag-ref run whose build_ref differs from the tag (compare BUILD_REF with GITHUB_REF_NAME)")
        if TAG_RE_TEXT not in run_text:
            problems.append(f"{path}: job {job_name}: get_version does not check the tag format {TAG_RE_TEXT!r}")
        if "dev-${GITHUB_SHA:0:12}" not in run_text:
            problems.append(f"{path}: job {job_name}: get_version does not give a dev build the version dev-${{GITHUB_SHA:0:12}}")


# A brew command, with any flags before the verb (`brew --verbose install`); `arch -x86_64 brew install` matches too.
BREW_CMD = re.compile(r"\bbrew\s+(?:-{1,2}[\w-]+\s+)*(install|bundle|upgrade|reinstall|update)\b")
BREW_NEVER = ("upgrade", "reinstall", "update")      # these replace the image's formulae whatever the environment says
BREW_PINNED_ENV = ("HOMEBREW_NO_AUTO_UPDATE", "HOMEBREW_NO_INSTALL_UPGRADE")
# An inline assignment that unpins (`HOMEBREW_NO_AUTO_UPDATE=0 brew install`, `export HOMEBREW_NO_INSTALL_UPGRADE=`).
BREW_UNPIN = re.compile(r"\b(HOMEBREW_NO_AUTO_UPDATE|HOMEBREW_NO_INSTALL_UPGRADE)=(?![\"']?(?:1|true)\b)")
# The alias command alone on its line: no `|| true`, no echo, nothing after it that could hide a failure.
LO0_ALIAS_LINE = re.compile(r"^\s*sudo\s+ifconfig\s+lo0\s+alias\s+127\.0\.0\.2\s+up\s*$")


def run_code(step):
    """A step's run: text without shell comment lines, so a command that is only mentioned in a comment does not count."""
    return "\n".join(ln for ln in str(step.get("run", "")).splitlines() if not ln.lstrip().startswith("#"))


def is_macos_job(job):
    """The job runs on a macOS runner: its runs-on, or the matrix that feeds it, names a macos image."""
    return "macos" in (str(job.get("runs-on", "")) + " " + str(job.get("strategy", ""))).lower()


def check_macos_runner_steps(path, doc, jobs, all_steps, problems):
    """Rules 19 and 20 (rehearsal v0-rehearsal-v460-r1, 12 Dec 2026)."""
    top_env = doc.get("env") or {}
    for job_name, job in jobs.items():
        job_env = job.get("env") or {}
        steps = all_steps[job_name]
        # rule 20: a release build never lets Homebrew refresh or upgrade what the runner image has. On Intel macOS Homebrew is Tier 3
        # (no bottles from September 2026), so an upgrade compiles from source: cmake 26 min, openssl@4 8 min on 12 Dec.
        for s in steps:
            code = run_code(s)
            for m in BREW_UNPIN.finditer(code):
                problems.append(f"{path}: job {job_name}: step '{s.get('name', '')}' sets {m.group(1)} to something other than 1 in its run: "
                                f"Homebrew would refresh or upgrade the image's formulae, which compiles from source on Intel macOS (Tier 3)")
            verbs = [m.group(1) for m in BREW_CMD.finditer(code)]
            for verb in sorted(set(verbs) & set(BREW_NEVER)):
                problems.append(f"{path}: job {job_name}: step '{s.get('name', '')}' runs 'brew {verb}': a release build never replaces the runner "
                                f"image's formulae (on Intel macOS, Homebrew Tier 3, that compiles from source)")
            if not set(verbs) & {"install", "bundle"}:
                continue
            env = {**top_env, **job_env, **(s.get("env") or {})}
            for var in BREW_PINNED_ENV:
                if str(env.get(var, "")).strip() not in ("1", "true"):
                    problems.append(f"{path}: job {job_name}: step '{s.get('name', '')}' runs brew install without {var}=1 (workflow, job or step env): "
                                    f"Homebrew would refresh or upgrade the image's formulae, which compiles from source on Intel macOS (Tier 3)")
        # rule 19: on macOS the loopback has only 127.0.0.1; the RPC limiter and client-IP suites bind 127.0.0.2 and refuse to skip.
        if not is_macos_job(job):
            continue
        tests = first_index(steps, lambda s: "test_dilithion" in run_code(s))
        if tests is None:
            continue
        # The alias step must be one that cannot be skipped or fail silently: no if:, no continue-on-error, the command alone
        # on its line; and it must be an EARLIER step than the tests (an alias later in the tests' own step comes too late).
        alias = first_index(steps, lambda s: not str(s.get("if", "")).strip()
                            and ("continue-on-error" not in s or is_false(s.get("continue-on-error")))
                            and any(LO0_ALIAS_LINE.match(ln) for ln in run_code(s).splitlines()))
        if alias is None or alias >= tests:
            problems.append(f"{path}: job {job_name}: runs test_dilithion on macOS without first adding 127.0.0.2 to the loopback "
                            f"(a step running 'sudo ifconfig lo0 alias 127.0.0.2 up' before step '{steps[tests].get('name', '')}'): "
                            f"the RPC limiter suites bind 127.0.0.2 and fail on a stock macOS runner")


def is_sums_writer(step):
    run = str(step.get("run", ""))
    return ("SHA256SUMS" in run and ("sha256sum" in run or "shasum" in run) and "uses" not in step
            and "BLOCKING" not in str(step.get("name", "")) and str(step.get("name", "")).startswith("Write SHA256SUMS"))


def check_publish_job(path, job_name, job, steps, top_perms, build_jobs, attest_jobs, upload_jobs, up_names, problems):
    is_attest_job, is_upload_job = job_name in attest_jobs, job_name in upload_jobs
    role = "attest" if is_attest_job and not is_upload_job else ("upload" if is_upload_job and not is_attest_job else "attest-and-upload")
    job_cond = norm(job.get("if", ""))
    perms = job["permissions"] if "permissions" in job else top_perms
    wr = write_scopes(perms)
    needs = set(needs_of(job))
    pub_steps = [s for s in steps if is_publishing(s)]
    if is_attest_job and is_upload_job:
        problems.append(f"{path}: job {job_name}: holds both an attest step and a release upload step: split them into an attest job (id-token, attestations) and an upload job (contents), "
                        f"so the third-party release action never holds an OIDC token")
    if not (needs & build_jobs):
        problems.append(f"{path}: job {job_name}: the publish job ({role}) does not need the build job, so it could run without the blocking checks having passed")
    if is_upload_job and not (needs & attest_jobs):
        problems.append(f"{path}: job {job_name}: the upload job does not need the attest job, so it could upload bytes that were never attested")
    for n in needs:
        if n not in build_jobs and n not in attest_jobs:
            problems.append(f"{path}: job {job_name}: needs job {n}, which is neither a build job (all three BLOCKING checks) nor an attest job")
    allowed_if = {RELEASE_PATH} if is_attest_job else {RELEASE_PATH, UPLOAD_COND}
    if job_cond and job_cond not in allowed_if:
        problems.append(f"{path}: job {job_name}: the publish job's if: {job_cond!r} is not the release path {RELEASE_PATH!r}" + ("" if is_attest_job else f" or the upload condition {UPLOAD_COND!r}"))
    if "write-all" in str(job.get("permissions", "")):
        problems.append(f"{path}: job {job_name}: permissions: write-all")
    # rule 15
    if is_attest_job:
        bad = wr - {"id-token", "attestations"}
        if bad:
            problems.append(f"{path}: job {job_name}: the attest job holds write permission {sorted(bad)}: it may hold only id-token and attestations (no contents: write)")
    if is_upload_job:
        bad = wr - {"contents"}
        if bad:
            problems.append(f"{path}: job {job_name}: the upload job holds write permission {sorted(bad)}: it may hold only contents (no id-token or attestations, so the release action never holds an OIDC token)")
    allowed = ATTEST_USES_ALLOWED if role == "attest" else UPLOAD_USES_ALLOWED
    allowed_label = ", ".join(a.rstrip("@") for a in allowed)
    for step in steps:
        u = uses_of_step(step)
        if u and not u.startswith(allowed):
            problems.append(f"{path}: job {job_name}: the publish job ({role}) runs '{u}': only {allowed_label} may run there (no checkout, no other third-party code)")
        run = str(step.get("run", ""))
        m = FETCHER.search(run)
        if m:
            problems.append(f"{path}: job {job_name}: the publish job ({role}) runs a network fetcher or installer ('{m.group(1)}') in step '{step.get('name', '?')}': it may run no code it did not build")
        if u.startswith("actions/download-artifact@"):
            w = step.get("with") or {}
            for k in ("run-id", "repository", "github-token", "pattern", "artifact-ids"):
                if k in w:
                    problems.append(f"{path}: job {job_name}: download-artifact sets '{k}': the publish job may download only its own run's build artifact, by name")
            nm = EXPR.sub("{}", str(w.get("name", "")))
            known = set().union(*[up_names.get(n, set()) for n in needs & build_jobs]) if needs & build_jobs else set()
            if not w.get("name") or nm not in known:
                problems.append(f"{path}: job {job_name}: download-artifact name {w.get('name')!r} is not the artifact name a needed build job uploads ({sorted(known)})")
    first_pub = first_index(steps, is_publishing)
    sum_i = first_index(steps, lambda s: "sha256sum" in str(s.get("run", "")))
    if sum_i is None or (first_pub is not None and sum_i > first_pub):
        problems.append(f"{path}: job {job_name}: the publish job has no step that re-checks the per-job sums (sha256sum) before the first attest or upload")
    for step in pub_steps:
        label = step.get("name", uses_of_step(step))
        cond = norm(step.get("if", ""))
        if is_attest(step):
            if cond and cond != RELEASE_PATH:
                problems.append(f"{path}: job {job_name}: attest step '{label}' has if: {cond!r}, which is not the release path {RELEASE_PATH!r}")
            elif not cond and job_cond != RELEASE_PATH:
                problems.append(f"{path}: job {job_name}: attest step '{label}' does not run only on the release path ({RELEASE_PATH!r}: no if on the step or the job)")
        if is_release_upload(step):
            if REHEARSAL_REFUSAL not in cond:
                problems.append(f"{path}: job {job_name}: release-publishing step '{label}' does not refuse the rehearsal tag (needs {REHEARSAL_REFUSAL} in its if:)")
            elif cond != UPLOAD_COND:
                problems.append(f"{path}: job {job_name}: release-publishing step '{label}' has if: {cond!r}, which is not the exact upload condition {UPLOAD_COND!r}")
            if "softprops/action-gh-release" in uses_of_step(step):
                w = step.get("with") or {}
                if not is_true(w.get("fail_on_unmatched_files")):
                    problems.append(f"{path}: job {job_name}: release-publishing step '{label}' does not set fail_on_unmatched_files: true")
                if not is_false(w.get("overwrite_files")):
                    problems.append(f"{path}: job {job_name}: release-publishing step '{label}' does not set overwrite_files: false (a re-run of a published tag would overwrite the shipped asset)")


def check_set(paths):
    """Rule 18: no workflow file name has another workflow's file name as a prefix."""
    problems = []
    by_dir = {}
    for p in paths:
        by_dir.setdefault(os.path.dirname(os.path.abspath(p)), []).append(os.path.basename(p))
    for d, names in by_dir.items():
        for a in names:
            for b in names:
                if a != b and a.startswith(b):
                    problems.append(f"{os.path.join(d, a)}: file name has the workflow file name '{b}' as a prefix; gh attestation verify --signer-workflow is an unanchored prefix match, "
                                    f"so '{a}' would satisfy a pin on '{b}'")
    return problems


def run(args):
    all_problems, checked = [], 0
    fs = files(args)
    for f in fs:
        p = check(f); checked += 1
        all_problems += p
        print(("FAIL " if p else "ok   ") + f)
    all_problems += check_set(fs)
    for p in all_problems:
        print("  " + p)
    print(f"RELEASE-BLOCKING-STEPS: {'FAIL' if all_problems else 'PASS'} ({checked} workflows read, {len(all_problems)} problems)")
    return 1 if all_problems else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
