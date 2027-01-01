#!/usr/bin/env python3
"""revert_check.py: undo each fix commit's source change on a branch and require its tests to go red.

usage: python scripts/revert_check.py --profile py|java --repo REPO --base BASE --prefix "SUBJECT PREFIX" [--test-cmd TEMPLATE] [--dry-run]

For every commit in BASE..HEAD whose subject starts with --prefix (for example "fix(" or "pass-6 F-") it builds a scratch worktree at HEAD and runs the tests
that commit added or changed (the baseline, which must pass). It then applies the reverse of the commit's diff under the
source prefix (python/src/ or src/main/) and runs the same tests again. RED means they failed without the fix, which is what a
real fix must cause. GREEN means they still pass, so the commit's tests do not pin its change. A commit that changes only tests
or only docs is reported as NOTE. Run it from anywhere; it never touches your working tree.

--test-cmd replaces the default test command (python -m pytest for py, sh gradlew test for java). The template runs through
the shell inside the scratch worktree and may use {wt} (the worktree), {classes} (the commit's test files without the
extension, space separated) and {tests} (the same as "--tests *Name" pairs).
"""
import argparse
import os
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

# source prefix, test prefix, test file suffix, working directory inside the worktree
PROFILES = {
    "py": ("python/src/", "python/tests/", ".py", "python"),
    "java": ("src/main/", "src/test/", ".java", "."),
}


def git(repo, *args, check=True):
    p = subprocess.run(["git", "-C", str(repo), *args], capture_output=True, text=True, check=False)
    if check and p.returncode:
        raise SystemExit(f"git {' '.join(args)} failed: {p.stderr.strip()[:300]}")
    return p


def last_line(proc):
    lines = [line for line in (proc.stdout + "\n" + proc.stderr).splitlines() if line.strip()]
    return lines[-1].strip()[:110] if lines else ""


def main():
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--profile", choices=PROFILES, required=True)
    ap.add_argument("--repo", required=True)
    ap.add_argument("--base", required=True, help="the commit before the first commit to check")
    ap.add_argument("--prefix", required=True, help="the subject prefix of the commits to check, e.g. \"fix(\"")
    ap.add_argument("--test-cmd", help="shell template for the test run; see the module docstring")
    ap.add_argument("--dry-run", action="store_true", help="print what would run, run nothing")
    a = ap.parse_args()
    src_prefix, test_prefix, suffix, subdir = PROFILES[a.profile]
    repo = Path(a.repo).resolve()
    log = git(repo, "log", "--reverse", "--format=%H\t%s", f"{a.base}..HEAD").stdout.strip().splitlines()
    rows = []
    for line in log:
        sha, subject = line.split("\t", 1)
        if not subject.startswith(a.prefix):
            continue
        files = git(repo, "diff", "--name-only", f"{sha}^", sha).stdout.split()
        src = [f for f in files if f.startswith(src_prefix)]
        tests = [f for f in files if f.startswith(test_prefix) and f.endswith(suffix)]
        label = subject.split(":")[0]
        if not src or not tests:
            rows.append((label, "NOTE", "no source change" if not src else "no test change"))
            continue
        classes = [Path(t).stem for t in tests]

        def command(wt, classes=classes, tests=tests):
            if a.test_cmd:
                return (a.test_cmd.replace("{wt}", str(wt)).replace("{classes}", " ".join(classes))
                        .replace("{tests}", " ".join(f"--tests *{c}" for c in classes))), True
            if a.profile == "py":
                return [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider",
                        *[t[len("python/"):] for t in tests]], False
            return ["sh", "gradlew", "test", *[x for c in classes for x in ("--tests", f"*{c}")]], False

        if a.dry_run:
            cmd, shell = command("<worktree>")
            rows.append((label, "DRY", f"revert {len(src)} source file(s), run: {cmd if shell else ' '.join(cmd)}"))
            continue
        work = Path(tempfile.mkdtemp(prefix="revert_check_"))
        wt = work / "wt"
        try:
            git(repo, "worktree", "add", "--detach", str(wt), "HEAD")
            env = dict(os.environ)
            if a.profile == "py":
                env["PYTHONPATH"] = str(wt / "python" / "src")
                env["PYTHONDONTWRITEBYTECODE"] = "1"
                probe = subprocess.run([sys.executable, "-c", "import android_re_mcp, os; print(os.path.realpath(android_re_mcp.__file__))"],
                                       cwd=wt / subdir, env=env, capture_output=True, text=True, check=False)
                if os.path.realpath(str(wt / "python" / "src")) not in probe.stdout:
                    rows.append((label, "ERROR", "android_re_mcp was imported from " + probe.stdout.strip()[-90:]
                                 + ", not the scratch worktree"))
                    continue

            def run(wt=wt, env=env, command=command):
                cmd, shell = command(wt)
                return subprocess.run(cmd, shell=shell, cwd=wt / subdir, env=env, capture_output=True, text=True, timeout=1800,
                                      check=False)

            baseline = run()
            if baseline.returncode:
                rows.append((label, "ERROR", "the tests fail with the fix in place, so a red run would mean nothing: " + last_line(baseline)))
                continue
            # --3way: a later commit may touch lines next to this one, so a plain reverse patch can miss
            diff = git(repo, "diff", "--binary", f"{sha}^", sha, "--", src_prefix).stdout
            applied = subprocess.run(["git", "-C", str(wt), "apply", "-R", "--3way", "--index", "-"], input=diff, text=True,
                                     capture_output=True, check=False)
            if applied.returncode:
                # a later commit edited the same lines: put the touched files back to their state before this
                # commit instead (that also drops the later edits to them, so the row carries a *)
                git(wt, "reset", "-q", "--hard", "HEAD")
                for f in src:
                    if git(repo, "cat-file", "-e", f"{sha}^:{f}", check=False).returncode == 0:
                        git(wt, "checkout", f"{sha}^", "--", f)
                    else:
                        git(wt, "rm", "-q", "-f", "--", f)
                label += "*"
            reverted = run()
            rows.append((label, "RED" if reverted.returncode else "GREEN", last_line(reverted)))
        finally:
            git(repo, "worktree", "remove", "--force", str(wt), check=False)
            shutil.rmtree(work, ignore_errors=True)
    width = max((len(r[0]) for r in rows), default=8)
    for label, status, detail in rows:
        print(f"{label:<{width}}  {status:<5} {detail}")
    print()
    print("* = a later commit changed the same lines, so the touched files were restored whole to their state before the commit")
    counts = [sum(1 for r in rows if r[1] == s) for s in ("RED", "GREEN", "NOTE", "ERROR")]
    print("RED: {}  GREEN: {}  NOTE: {}  ERROR: {}".format(*counts))
    return 1 if counts[1] or counts[3] else 0


if __name__ == "__main__":
    sys.exit(main())
