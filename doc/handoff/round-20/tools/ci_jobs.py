#!/usr/bin/env python3
"""Every CI job a pull request runs at REF (default HEAD), one per line: the pre-push checklist.

Run inside the PR's worktree: python3 ci_jobs.py [REF]. Each line needs a local result in the report.
"""
import subprocess, sys, yaml
ref = sys.argv[1] if len(sys.argv) > 1 else "HEAD"
git = lambda *a: subprocess.run(["git", *a], check=True, capture_output=True, text=True).stdout
for path in sorted(git("ls-tree", "--name-only", f"{ref}:.github/workflows").split()):
    if not path.endswith((".yml", ".yaml")):
        continue
    d = yaml.safe_load(git("show", f"{ref}:.github/workflows/{path}"))
    on = d.get(True, d.get("on")) or {}
    if "pull_request" not in on:
        continue
    for key, job in (d.get("jobs") or {}).items():
        if "uses" not in job:
            print(f"{path}: {job.get('name', key)}")
