#!/usr/bin/env python3
"""Tests for which tiers a CI run grades: the rule, and the `ci.yml` jobs that read it. Pure Python."""

from __future__ import annotations

import itertools
import json
import os
import pathlib
import subprocess
import sys
import tempfile
import re
import unittest

HERE = pathlib.Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))
import ci_plan  # noqa: E402

CI_YML = HERE.parent / ".github" / "workflows" / "ci.yml"
# Every job of the two equivalence ratchets, x86-64 and aarch64 (D729).
EQUIVALENCE_JOBS = (
    "equivalence-shard", "equivalence", "aarch64-toolchain", "equivalence-shard-aarch64", "equivalence-aarch64",
)

FULL = ci_plan.Tiers(full=True, equivalence=True)
EQUIVALENCE = ci_plan.Tiers(full=False, equivalence=True)
FIRST = ci_plan.Tiers(full=False, equivalence=False)


def pr(base: str, labeled_full: bool = False, requested: bool = False) -> ci_plan.Tiers:
    return ci_plan.tiers("pull_request", requested, base, labeled_full)


class Tiers(unittest.TestCase):
    def test_a_pr_on_master_runs_everything(self) -> None:
        self.assertEqual(pr("master"), FULL)

    def test_a_pr_on_an_integration_branch_runs_equivalence(self) -> None:
        # D714: equivalence blocks every round-19 item that changes arity, results, types or rendering.
        self.assertEqual(pr("round-19"), EQUIVALENCE)
        # A split round's branch is one too: #433 on round-19b ran no equivalence.
        self.assertEqual(pr("round-19b"), EQUIVALENCE)
        self.assertEqual(pr("round-20"), EQUIVALENCE)

    def test_a_pr_stacked_on_a_round_item_runs_equivalence(self) -> None:
        self.assertEqual(pr("r19-d705"), EQUIVALENCE)
        self.assertEqual(pr("r19-fix-mutual"), EQUIVALENCE)
        self.assertEqual(pr("r20-d732"), EQUIVALENCE)
        # A split round's items: #439 on r19c-pin ran no equivalence.
        self.assertEqual(pr("r19c-pin"), EQUIVALENCE)
        self.assertEqual(pr("r19c-d773"), EQUIVALENCE)
        # Over-inclusive by the naming convention, which errs toward grading more.
        self.assertEqual(pr("r2-fix"), EQUIVALENCE)

    def test_a_pr_on_a_feature_branch_runs_the_first_tier(self) -> None:
        for base in ("feature", "d43-labels", "round", "round-", "round-robin-sched", "round-19bx", "round-19B", "r19", "r19-",
                     "rx-d1", "r19c", "r19c-", "r19cd-x", "release-19", "fix/r19-x", "roadmap-replan-2026-11"):
            with self.subTest(base=base):
                self.assertEqual(pr(base), FIRST)

    def test_the_full_ci_label_or_a_request_runs_everything(self) -> None:
        for base in ("feature", "round-19", "r19-d705"):
            with self.subTest(base=base):
                self.assertEqual(pr(base, labeled_full=True), FULL)
                self.assertEqual(pr(base, requested=True), FULL)

    def test_every_other_event_runs_everything(self) -> None:
        for event in ("push", "merge_group", "schedule", "workflow_dispatch"):
            with self.subTest(event=event):
                self.assertEqual(ci_plan.tiers(event, False, "", False), FULL)

    def test_the_script_reads_the_step_environment(self) -> None:
        # As ci.yml's step runs it: `inputs.full` is empty on a plain pull request.
        env = {**os.environ, "EVENT": "pull_request", "REQUESTED": "", "BASE": "round-19", "LABELED_FULL": "false"}
        out = subprocess.run(
            [sys.executable, str(HERE / "ci_plan.py")], env=env, check=True, capture_output=True, text=True
        ).stdout
        self.assertEqual(out, "full=false\nequivalence=true\nmutants=true\n")
        env["BASE"], env["HEAD"] = "master", "round-19c"
        out = subprocess.run(
            [sys.executable, str(HERE / "ci_plan.py")], env=env, check=True, capture_output=True, text=True
        ).stdout
        self.assertEqual(out, "full=true\nequivalence=true\nmutants=false\n")


class Mutants(unittest.TestCase):
    """D769: mutants on the changed lines grade item pull requests in the equivalence or full tier."""

    def mutants(self, base: str, head: str, event: str = "pull_request", **kw: bool) -> bool:
        return ci_plan.mutants(event, ci_plan.tiers(event, kw.get("requested", False), base, False), base, head)

    def test_an_item_pr_in_the_equivalence_or_full_tier_runs_them(self) -> None:
        self.assertTrue(self.mutants("round-19c", "r19c-d769"))
        self.assertTrue(self.mutants("r19-d705", "r19-d706"))
        self.assertTrue(self.mutants("master", "fix-typo"))
        self.assertTrue(self.mutants("feature", "x", requested=True))

    def test_a_round_branch_on_the_trunk_is_exempt(self) -> None:
        for head in ("round-19", "round-19b", "round-20"):
            with self.subTest(head=head):
                self.assertFalse(self.mutants("master", head))
                self.assertFalse(self.mutants("master", head, requested=True))
        # Only the integration branch itself: an item named like one still runs them.
        self.assertTrue(self.mutants("master", "round-19-fix"))

    def test_the_first_tier_and_other_events_run_none(self) -> None:
        self.assertFalse(self.mutants("feature", "x"))
        for event in ("push", "merge_group", "schedule", "workflow_dispatch"):
            with self.subTest(event=event):
                self.assertFalse(self.mutants("", "", event=event))


def workflow_jobs(text: str) -> dict[str, dict]:
    """Each job's `if`, `outputs` and body, read by indentation: the runner image need not ship PyYAML."""
    jobs: dict[str, dict] = {}
    body: list[str] = []
    for line in text[text.index("\njobs:\n") + 7:].splitlines():
        if match := re.fullmatch(r"  ([A-Za-z0-9_-]+):\s*", line):
            body = []
            jobs[match[1]] = {"body": body}
        elif jobs:
            body.append(line)
    for job in jobs.values():
        lines, outputs, condition = job["body"], {}, ""
        for i, line in enumerate(lines):
            if match := re.fullmatch(r"    if:\s*(.*)", line):
                condition = match[1]
                if condition in (">-", ">", "|", "|-"):
                    block = itertools.takewhile(lambda rest: rest.startswith("      "), lines[i + 1:])
                    condition = " ".join(rest.strip() for rest in block)
            elif line == "    outputs:":
                for rest in lines[i + 1:]:
                    if not (match := re.fullmatch(r"      ([A-Za-z0-9_-]+):\s*(.*)", rest)):
                        break
                    outputs[match[1]] = match[2]
        job.update({"if": condition, "outputs": outputs, "text": "\n".join(lines)})
    return jobs


def plan_wiring(path: pathlib.Path) -> list[str]:
    """Every way `path`'s jobs stop reading the rule: the plan's outputs, its script, the gated jobs."""
    jobs = workflow_jobs(path.read_text(encoding="utf-8"))
    problems = []
    outputs = jobs["plan"]["outputs"]
    for name in ("full", "equivalence", "mutants"):
        if outputs.get(name) != f"${{{{ steps.plan.outputs.{name} }}}}":
            problems.append(f"plan output {name} is {outputs.get(name)!r}, not steps.plan's")
    if "python3 scripts/ci_plan.py" not in jobs["plan"]["text"]:
        problems.append("plan's step does not run scripts/ci_plan.py")
    for job in EQUIVALENCE_JOBS:
        condition = jobs.get(job, {}).get("if", "")
        if "needs.plan.outputs.equivalence == 'true'" not in condition or "outputs.full" in condition:
            problems.append(f"{job} is gated on {condition!r}, not needs.plan.outputs.equivalence")
    if jobs.get("mutants-plan", {}).get("if", "") != "needs.plan.outputs.mutants == 'true'":
        problems.append("mutants-plan is not gated on needs.plan.outputs.mutants alone")
    if "needs: mutants-plan" not in jobs.get("mutants-diff", {}).get("text", ""):
        problems.append("mutants-diff does not run the shards mutants-plan lists")
    fan_in = jobs.get("mutants", {})
    if "    needs: [plan, mutants-plan, mutants-diff]" not in fan_in.get("text", ""):
        problems.append("mutants does not need plan, mutants-plan and mutants-diff")
    if fan_in.get("if") != "${{ !cancelled() }}":
        problems.append(f"mutants runs on {fan_in.get('if')!r}, not whenever the run is not cancelled")
    if "RESULTS: ${{ toJSON(needs.*.result) }}" not in fan_in.get("text", "") \
            or """grep -qE '"(failure|cancelled)"' <<<"$RESULTS"; then exit 1""" not in fan_in.get("text", ""):
        problems.append("mutants does not fail on a failed or cancelled need")
    return problems


APT_UPDATE = re.compile(r"(?:apt-get|\$apt)\b[^\n&;|]*\bupdate\b")
DROP_MICROSOFT = "sudo rm -f /etc/apt/sources.list.d/microsoft*.list"


def apt_without_microsoft_dropped(path: pathlib.Path) -> list[str]:
    """Every job whose `apt-get update` can reach the runner's Microsoft source, which answers 403."""
    problems = []
    for name, job in workflow_jobs(path.read_text(encoding="utf-8")).items():
        text = job["text"]
        for update in APT_UPDATE.finditer(text):
            if DROP_MICROSOFT not in text[:update.start()]:
                problems.append(f"{name}: {update[0]!r} runs before the Microsoft source is dropped")
    return problems


GCC_ACTION = HERE.parent / ".github" / "actions" / "gcc-13" / "action.yml"
PINNED_GCC = re.compile(r"^\s+GCC_13: (\S+)$", re.MULTILINE)
PINNED_PACKAGE = re.compile(r"\b([a-z0-9+.-]+)=\"\$GCC_13\"")
# Every baseline a gcc 13 build is graded against, and the `--version` line it records (one toolchain everywhere, ruled 2026-12-19).
GCC_BASELINES = {
    HERE.parent / "tests" / "dwarf_truth" / "baseline.json": ("gcc x86-64", "gcc aarch64"),
    HERE.parent / "tests" / "equiv" / "baseline.json": ("gcc",),
    HERE.parent / "tests" / "equiv" / "baseline-aarch64.json": ("gcc",),
}
# Every job that compiles with gcc 13, and the targets it compiles for: each installs them through the action.
GCC_JOBS = {
    "source-gold": ("x86-64",), "equivalence-harness": ("x86-64",), "equivalence-shard": ("x86-64",),
    "aarch64-toolchain": ("aarch64",), "equivalence-shard-aarch64": ("aarch64",),
    "source-gold-aarch64": ("aarch64",), "dwarf-truth": ("aarch64", "x86-64"),
}
GCC_STEP = re.compile(r"uses: \./\.github/actions/gcc-13\n(?:        with:\n((?:          .*\n?)+))?")


def gcc_toolchain_drift(workflow: pathlib.Path, action: pathlib.Path) -> list[str]:
    """Where a corpus build would not use the one gcc 13 release every baseline records: its gate refuses to grade."""
    text = action.read_text(encoding="utf-8")
    pinned = PINNED_GCC.findall(text)
    if len(pinned) != 1:
        return [f"{action.name} pins {len(pinned)} gcc-13 releases, not one"]
    problems = []
    for baseline, keys in GCC_BASELINES.items():
        recorded = json.loads(baseline.read_text(encoding="utf-8"))["toolchain"]
        for key in keys:
            if f"(Ubuntu {pinned[0]})" not in recorded[key]:
                problems.append(f"the action installs {pinned[0]}, {baseline.name} records {recorded[key]}")
    packages = set(PINNED_PACKAGE.findall(text))
    for package in ("gcc-13", "gcc-13-base", "cpp-13", "gcc-13-x86-64-linux-gnu", "cpp-13-x86-64-linux-gnu"):
        if package not in packages:
            problems.append(f"the action leaves {package} at the runner image's release")
    jobs = workflow_jobs(workflow.read_text(encoding="utf-8"))
    for name, targets in GCC_JOBS.items():
        installed = sorted(re.search(r"target: (\S+)", step[1] or "target: x86-64")[1]
                           for step in GCC_STEP.finditer(jobs.get(name, {}).get("text", "") + "\n"))
        if installed != sorted(targets):
            problems.append(f"{name} installs gcc 13 for {installed}, not {sorted(targets)}")
    return problems


# The merge queue's report-only checks (the survey's merge_queue.sh REPORT_ONLY): a hard gate's name matches none.
REPORT_ONLY = re.compile(r"DWARF-Truth|Equivalence|Native Capture Certification Gate|Timing vs Base|Counted Instructions|"
                         r"Scaling Bench|Whole-Binary Render Coverage")


NEGATED_GUARD = re.compile(r"^ +! .*$", re.M)
SHAPES_GUARD = 'if grep -q "^NEWLY SILENT VS BASE" "target/source-gold/${shape}.err"; then exit 1; fi'


def silent_gate_wiring(text: str) -> list[str]:
    """Every way the newly-silent gate (D847) stops being a hard check against the PR's base."""
    jobs, problems = workflow_jobs(text), []
    gate = jobs.get("silent-facts")
    if gate is None:
        return ["no silent-facts job"]
    name = re.search(r"^    name:\s*(.*)$", gate["text"], re.M)
    if not name or REPORT_ONLY.search(name[1]):
        problems.append(f"silent-facts is named {name and name[1]!r}, which the merge queue reads as report-only")
    if "continue-on-error" in gate["text"]:
        problems.append("silent-facts continues on error")
    if "--silent-gate" not in gate["text"] or "--require-base" not in gate["text"]:
        problems.append("silent-facts does not run grade.py --silent-gate --require-base")
    for job in ("dwarf-truth", "source-gold"):
        if "--base-r2s" not in jobs[job]["text"] and "base.outputs.args" not in jobs[job]["text"]:
            problems.append(f"{job} does not grade the base's shell")
    if "pull_request" not in jobs.get("base-shell", {}).get("if", ""):
        problems.append("base-shell does not run on a pull request")
    # A stale report (a restored cache, a run that died before writing) must not pass for this run's.
    if "--expect-head" not in gate["text"] or "--expect-base" not in gate["text"]:
        problems.append("silent-facts does not require the report to name this run's head and base")
    # A partial rerun uploads no report of its own: every attempt's is fetched apart, and grade.py takes the newest.
    download = gate["text"][gate["text"].find("actions/download-artifact@"):]
    if ("pattern: dwarf-truth-fast-${{ github.run_id }}-*\n" not in download or "run_attempt" in download
            or "merge-multiple" in download or not re.search(r"--silent-gate target/dwarf-truth\s", gate["text"])):
        problems.append("silent-facts does not read the newest attempt's report of this run")
    truth = jobs["dwarf-truth"]["text"]
    if "-${{ github.run_id }}-${{ github.run_attempt }}\n" not in truth:
        problems.append("dwarf-truth does not name its report by run and attempt")
    if "--head-sha" not in truth or "--base-sha" not in truth:
        problems.append("dwarf-truth does not record the head and base it graded")
    if "!target/dwarf-truth/report-*.json" not in truth:
        problems.append("dwarf-truth caches its report")
    grading = truth[truth.find("- name: Grade the stripped corpus"):]
    if not re.search(r'rm -f "\$REPORT"[\s\S]*grade\.py[\s\S]*--json "\$REPORT"', grading):
        problems.append("dwarf-truth does not remove its report before grading")
    # bash exempts a `!`-negated command from errexit: as a guard it checks nothing unless it is a step's last word.
    for line in NEGATED_GUARD.findall(text):
        problems.append(f"a `!` guard that errexit ignores: {line.strip()}")
    if SHAPES_GUARD not in jobs["source-gold"]["text"]:
        problems.append("source-gold does not stop on a shape's newly silent fact")
    return problems


class Workflow(unittest.TestCase):
    def test_a_newly_silent_fact_is_a_hard_check_against_the_base(self) -> None:
        text = CI_YML.read_text(encoding="utf-8")
        self.assertEqual(silent_gate_wiring(text), [])
        # Folding the gate back under a report-only name, or dropping the base, is caught.
        renamed = text.replace("name: Silent Facts vs Base", "name: DWARF-Truth Silent Facts")
        self.assertIn("which the merge queue reads as report-only", silent_gate_wiring(renamed)[0])
        self.assertIn("silent-facts does not run grade.py --silent-gate --require-base",
                      silent_gate_wiring(text.replace(" --require-base", "")))
        # Trusting whatever report the gate is handed, or keeping one from another run, is caught.
        self.assertIn("silent-facts does not require the report to name this run's head and base",
                      silent_gate_wiring(text.replace("--expect-head", "--head")))
        self.assertIn("dwarf-truth caches its report",
                      silent_gate_wiring(text.replace("            !target/dwarf-truth/report-*.json\n", "")))
        self.assertIn("dwarf-truth does not remove its report before grading",
                      silent_gate_wiring(text.replace('rm -f "$REPORT"\n', "")))
        # Reading this attempt's report alone, another run's, or every attempt's over one another, is caught.
        pattern = "pattern: dwarf-truth-fast-${{ github.run_id }}-*\n"
        for old, new in ((pattern, "name: dwarf-truth-fast-${{ github.run_id }}-${{ github.run_attempt }}\n"),
                         (pattern, "pattern: dwarf-truth-fast-*\n"),
                         (pattern, pattern + "          merge-multiple: true\n"),
                         ("--silent-gate target/dwarf-truth ", "--silent-gate target/dwarf-truth/report-fast.json ")):
            self.assertIn(old, text)
            self.assertIn("silent-facts does not read the newest attempt's report of this run",
                          silent_gate_wiring(text.replace(old, new)), new)
        named = "${{ matrix.opt }}-${{ github.run_id }}-${{ github.run_attempt }}\n"
        self.assertIn(named, text)
        self.assertIn("dwarf-truth does not name its report by run and attempt",
                      silent_gate_wiring(text.replace(named, "${{ matrix.opt }}\n")))
        # 6672aabf9's guard: under `set -eu` in the shapes loop, a silent fact in any shape but the last passed.
        negated = text.replace(SHAPES_GUARD, '! grep -q "^NEWLY SILENT VS BASE" "target/source-gold/${shape}.err"')
        self.assertIn('a `!` guard that errexit ignores: ! grep -q "^NEWLY SILENT VS BASE" '
                      '"target/source-gold/${shape}.err"', silent_gate_wiring(negated))
        self.assertIn("source-gold does not stop on a shape's newly silent fact", silent_gate_wiring(negated))

    def test_a_newly_silent_fact_in_any_shape_fails_the_step(self) -> None:
        # The step's own guard, run as bash runs it: the seeded silent fact is in the first shape, not the last.
        text = CI_YML.read_text(encoding="utf-8")
        self.assertIn(SHAPES_GUARD, text)
        for guard, fails in ((SHAPES_GUARD, True),
                             ('! grep -q "^NEWLY SILENT VS BASE" "target/source-gold/${shape}.err"', False)):
            with tempfile.TemporaryDirectory() as scratch, self.subTest(guard=guard):
                gold = pathlib.Path(scratch) / "target" / "source-gold"
                gold.mkdir(parents=True)
                (gold / "cold.err").write_text("NEWLY SILENT VS BASE: cold.c f: result\n", encoding="utf-8")
                (gold / "statics.err").write_text("DWARF-Truth: 3 facts, 0 silent\n", encoding="utf-8")
                script = f"set -eu\nfor shape in cold statics; do\n{guard}\ndone\n"
                status = subprocess.run(["bash", "-c", script], cwd=scratch).returncode
                self.assertEqual(status != 0, fails)

    def test_every_gcc_build_uses_the_release_its_baseline_records(self) -> None:
        self.assertEqual(gcc_toolchain_drift(CI_YML, GCC_ACTION), [])

    def test_a_build_on_the_runner_images_gcc_is_caught(self) -> None:
        # #497's first CI run: the image's ~24.04.1 against a baseline recorded with ~24.04.2.
        text = GCC_ACTION.read_text(encoding="utf-8")
        workflow = CI_YML.read_text(encoding="utf-8")
        with tempfile.TemporaryDirectory() as scratch:
            action, ci = pathlib.Path(scratch) / "action.yml", pathlib.Path(scratch) / "ci.yml"
            ci.write_text(workflow, encoding="utf-8")
            action.write_text(PINNED_GCC.sub("        GCC_13: 13.3.0-6ubuntu2~24.04.1", text), encoding="utf-8")
            self.assertEqual(len(gcc_toolchain_drift(ci, action)), 4)
            action.write_text(text.replace('cpp-13="$GCC_13" ', ""), encoding="utf-8")
            self.assertEqual(gcc_toolchain_drift(ci, action),
                             ["the action leaves cpp-13 at the runner image's release"])

    def test_a_job_on_the_runner_images_gcc_is_caught(self) -> None:
        # Before 2026-12-19 the equivalence and source-gold jobs built with the image's gcc.
        step = "      - name: Install the pinned gcc 13\n        uses: ./.github/actions/gcc-13\n"
        workflow = CI_YML.read_text(encoding="utf-8")
        self.assertIn(step, workflow)
        with tempfile.TemporaryDirectory() as scratch:
            ci = pathlib.Path(scratch) / "ci.yml"
            ci.write_text(workflow.replace(step, ""), encoding="utf-8")
            self.assertEqual(gcc_toolchain_drift(ci, GCC_ACTION), [
                "source-gold installs gcc 13 for [], not ['x86-64']",
                "equivalence-harness installs gcc 13 for [], not ['x86-64']",
                "equivalence-shard installs gcc 13 for [], not ['x86-64']",
                "dwarf-truth installs gcc 13 for ['aarch64'], not ['aarch64', 'x86-64']",
            ])

    def test_the_equivalence_jobs_read_the_plan(self) -> None:
        self.assertEqual(plan_wiring(CI_YML), [])

    def test_a_job_gated_on_full_is_caught(self) -> None:
        # The rule before D729: plan emitted `full` alone, and every equivalence job read it.
        text = CI_YML.read_text(encoding="utf-8").replace("needs.plan.outputs.equivalence", "needs.plan.outputs.full")
        with tempfile.TemporaryDirectory() as scratch:
            broken = pathlib.Path(scratch) / "ci.yml"
            broken.write_text(text, encoding="utf-8")
            self.assertEqual(len(plan_wiring(broken)), len(EQUIVALENCE_JOBS))

    def test_a_mutants_check_blind_to_a_failed_shard_is_caught(self) -> None:
        # Before the fan-in a failed shard or an exit-6 plan left no fixed-name check red.
        workflow = CI_YML.read_text(encoding="utf-8")
        for old, new in (("    needs: [plan, mutants-plan, mutants-diff]", "    needs: [plan, mutants-plan]"),
                         ("\"(failure|cancelled)\"", "\"(failure)\""),
                         ("    needs: [plan, mutants-plan, mutants-diff]\n    if: ${{ !cancelled() }}",
                          "    needs: [plan, mutants-plan, mutants-diff]\n    if: success()")):
            self.assertIn(old, workflow)
            with self.subTest(old=old), tempfile.TemporaryDirectory() as scratch:
                broken = pathlib.Path(scratch) / "ci.yml"
                broken.write_text(workflow.replace(old, new), encoding="utf-8")
                self.assertEqual(len(plan_wiring(broken)), 1)

    def test_every_apt_update_drops_the_microsoft_source_first(self) -> None:
        self.assertEqual(apt_without_microsoft_dropped(CI_YML), [])

    def test_an_apt_update_with_the_microsoft_source_is_caught(self) -> None:
        # Before D754 the iaito job's update failed on packages.microsoft.com's 403.
        text = CI_YML.read_text(encoding="utf-8")
        updates = len(APT_UPDATE.findall(text))
        self.assertGreater(updates, 0)
        with tempfile.TemporaryDirectory() as scratch:
            broken = pathlib.Path(scratch) / "ci.yml"
            broken.write_text(text.replace(DROP_MICROSOFT, "true"), encoding="utf-8")
            self.assertEqual(len(apt_without_microsoft_dropped(broken)), updates)


if __name__ == "__main__":
    unittest.main()
