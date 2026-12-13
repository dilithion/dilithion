#!/usr/bin/env python3
"""Fail on an unpinned `uses:` or a workflow with no top-level `permissions:` (supply-chain guard, unit E phase 2, 11 Dec 2026).

A tag such as actions/checkout@v7 moves: whoever controls the action's repository can change what runs in the release
build, with the release signing and attestation permissions in hand. Rules, over every workflow and composite action:
  1. every `uses:` (step or job level) is a local action (`./...`), a Docker image pinned by digest
     (`docker://image@sha256:<64 hex>`), or `owner/repo[/path]@<40 lowercase hex>`; a trailing comment names the version;
  2. every workflow has a top-level `permissions:` block (`permissions: {}` counts), so a job that needs more says so itself;
  3. the sha-pinned `uses:` line ends with a `# vX.Y.Z` comment naming the version (review R1 L7);
  4. no `permissions: write-all`, at the top or in a job;
  5. every `docker run <image>` in a `run:` names the image with an @sha256:<64 hex> digest;
  6. every `pip install <package>` pins an exact version (`==`); `-r <file>` and local paths are not packages.
Reads *.yml and *.yaml (workflows) and action.yml/action.yaml under the given directory (composite actions).
A file that does not parse is a failure.
Usage: check_workflow_pins.py [dir or files...]   (default: .github/workflows and .github/actions). Exit 1 on any problem.
Test: test_check_workflow_pins.py (fixtures in fixtures/workflow_pins/).
"""
import sys, glob, os, re, shlex
try:
    import yaml
except ImportError:
    print("check_workflow_pins: PyYAML is required (pip install pyyaml)"); sys.exit(2)

SHA_REF = re.compile(r"^[^@\s]+@[0-9a-f]{40}$")
DOCKER_REF = re.compile(r"^docker://\S+@sha256:[0-9a-f]{64}$")
USES_LINE = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)\s*(?:#\s*(.*))?$")
VERSION_COMMENT = re.compile(r"^v\d+(\.\d+)*\S*")
DOCKER_RUN = re.compile(r"(?:^|[;&|(`]\s*)(?:sudo\s+)?docker\s+run\b(.*)$")
PIP_INSTALL = re.compile(r"(?:^|[;&|(`]\s*)(?:python3?\s+-m\s+)?pip3?\s+install\b(.*)$")
DOCKER_VALUE_OPTS = {"-v", "--volume", "-e", "--env", "-w", "--workdir", "--name", "-u", "--user", "--entrypoint", "--platform",
                     "-p", "--publish", "--network", "--mount", "-l", "--label", "--env-file", "--memory", "-m", "--cpus", "--hostname", "-h"}
PIP_VALUE_OPTS = {"-r", "--requirement", "-c", "--constraint", "-i", "--index-url", "--extra-index-url", "-t", "--target", "-f", "--find-links", "--prefix", "--root"}


def files(args):
    out = []
    for a in (args or [".github/workflows", ".github/actions"]):
        if os.path.isdir(a):
            out += sorted(glob.glob(os.path.join(a, "*.yml")) + glob.glob(os.path.join(a, "*.yaml")))
            for pat in ("action.yml", "action.yaml"):
                out += sorted(glob.glob(os.path.join(a, "**", pat), recursive=True))
        elif os.path.exists(a):
            out.append(a)
    seen, uniq = set(), []
    for f in out:
        k = os.path.normcase(os.path.abspath(f))
        if k not in seen:
            seen.add(k); uniq.append(f)
    return uniq


def pinned(ref):
    ref = str(ref).strip()
    return ref.startswith("./") or bool(SHA_REF.match(ref)) or bool(DOCKER_REF.match(ref))


def uses_of(doc):
    """Yield (where, uses) for every job-level and step-level `uses:` in a workflow or composite action."""
    for job_name, job in (doc.get("jobs") or {}).items():
        if isinstance(job, dict):
            if "uses" in job:
                yield f"job {job_name}", job["uses"]
            for i, step in enumerate(job.get("steps") or []):
                if isinstance(step, dict) and "uses" in step:
                    yield f"job {job_name} step {step.get('name', i + 1)!r}", step["uses"]
    runs = doc.get("runs")
    if isinstance(runs, dict):
        for i, step in enumerate(runs.get("steps") or []):
            if isinstance(step, dict) and "uses" in step:
                yield f"composite step {step.get('name', i + 1)!r}", step["uses"]


def split_cmd(rest):
    """The shell words of one command line, up to the next `;`, `&&`, `||` or `|`."""
    try:
        words = shlex.split(rest, comments=False, posix=True)
    except ValueError:
        words = rest.split()
    out = []
    for w in words:
        if w in (";", "&&", "||", "|"):
            break
        out.append(w)
    return out


def run_texts(doc):
    for job in (doc.get("jobs") or {}).values():
        if isinstance(job, dict):
            for step in job.get("steps") or []:
                if isinstance(step, dict) and "run" in step:
                    yield str(step["run"])
    runs = doc.get("runs")
    if isinstance(runs, dict):
        for step in runs.get("steps") or []:
            if isinstance(step, dict) and "run" in step:
                yield str(step["run"])


def image_of(words):
    skip = False
    for w in words:
        if skip:
            skip = False
        elif w in DOCKER_VALUE_OPTS:
            skip = True
        elif w.startswith("-"):
            continue
        else:
            return w
    return None


def run_problems(path, text):
    out = []
    for line in text.splitlines():
        line = line.strip()
        m = DOCKER_RUN.search(line)
        if m:
            img = image_of(split_cmd(m.group(1)))
            if img is None or not re.search(r"@sha256:[0-9a-f]{64}$", img):
                out.append(f"{path}: docker run {img or '<no image>'} is not pinned by an @sha256:<digest> image digest")
        m = PIP_INSTALL.search(line)
        if m:
            words, skip, bad = split_cmd(m.group(1)), False, []
            for w in words:
                if skip:
                    skip = False
                elif w in PIP_VALUE_OPTS:
                    skip = True
                elif w.startswith("-") or w.startswith(".") or w.startswith("/"):
                    continue
                elif not re.search(r"==\S", w):
                    bad.append(w)
            if bad:
                out.append(f"{path}: pip install {' '.join(bad)} is not pinned to an exact version (==)")
    return out


def check(path):
    try:
        with open(path, encoding="utf-8") as fh:
            raw = fh.read()
        doc = yaml.safe_load(raw) or {}
    except yaml.YAMLError as e:
        return [f"{path}: does not parse as YAML ({str(e).splitlines()[0]})"]
    if not isinstance(doc, dict):
        return []
    problems = []
    composite = isinstance(doc.get("runs"), dict)
    if not composite and "permissions" not in doc:
        problems.append(f"{path}: no top-level permissions: block (add `permissions: {{contents: read}}` and widen per job only where a job needs it)")
    for where, ref in uses_of(doc):
        if not pinned(ref):
            problems.append(f"{path}: {where}: uses {str(ref)!r} is not pinned to a full 40-character commit sha")
    for line in raw.splitlines():
        m = USES_LINE.match(line)
        if m and SHA_REF.match(m.group(1)) and not m.group(1).startswith("./"):
            if not (m.group(2) and VERSION_COMMENT.match(m.group(2).strip())):
                problems.append(f"{path}: uses {m.group(1)!r} has no trailing version comment (`# vX.Y.Z`) naming the pinned version")
    for perms in [doc.get("permissions")] + [j.get("permissions") for j in (doc.get("jobs") or {}).values() if isinstance(j, dict)]:
        if "write-all" in str(perms):
            problems.append(f"{path}: permissions: write-all (list the scopes a job needs instead)")
    for text in run_texts(doc):
        problems += run_problems(path, text)
    return problems


def run(args):
    all_problems, checked = [], 0
    for f in files(args):
        p = check(f); checked += 1
        all_problems += p
        print(("FAIL " if p else "ok   ") + f)
    for p in all_problems:
        print("  " + p)
    print(f"WORKFLOW-PINS: {'FAIL' if all_problems else 'PASS'} ({checked} files read, {len(all_problems)} problems)")
    return 1 if all_problems else 0


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
