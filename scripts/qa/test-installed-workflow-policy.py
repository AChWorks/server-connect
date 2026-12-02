#!/usr/bin/env python3
"""Fail-closed, dependency-free regression checks for privileged CI admission.

These checks inspect the actual checked-out workflow source. They complement,
but do not replace, GitHub's trusted-base-branch event handling.
"""
from __future__ import annotations

from pathlib import Path
import re


ROOT = Path(__file__).resolve().parents[2]
WORKFLOW = ROOT / ".github/workflows/installed-host-qa.yml"
source = WORKFLOW.read_text(encoding="utf-8")


def require(condition: bool, explanation: str) -> None:
    if not condition:
        raise SystemExit(f"INSTALLED_HOST_WORKFLOW_POLICY=FAIL: {explanation}")


# Match the exact effective event stanza. In particular, a fork-modifiable
# pull_request trigger must not be able to select this privileged job.
require(source.count("\non:\n") == 1, "missing/ambiguous event section")
events = source.split("\non:\n", 1)[1].split("\npermissions:\n", 1)[0]
require("  pull_request:\n" not in events, "PR-modifiable workflow trigger")
require("  pull_request_target:\n" in events, "trusted-base trigger missing")
require("  workflow_dispatch:\n" in events, "trusted manual candidate path missing")
require("paths:" not in events, "truncated event path list can miss runtime changes")

# Both jobs must be admitted by the base-owned policy; only the second
# runs installed tests, after successful exact-diff selection.
jobs = source.split("\njobs:\n", 1)
require(len(jobs) == 2, "missing/ambiguous job section")
job_names = re.findall(r"^  ([a-zA-Z0-9_-]+):$", jobs[1], re.MULTILINE)
require(job_names == ["scope", "debian-systemd-lifecycle"],
        "an additional job needs its own reviewed admission")
require(source.count("    if: >-\n") == 2, "missing/duplicate trusted job admission")
scope_job, installed_job = jobs[1].split("  debian-systemd-lifecycle:\n", 1)
expected_admission = (
    "github.event_name == 'workflow_dispatch' || "
    "(github.event_name == 'pull_request_target' && "
    "github.event.pull_request.head.repo.id == github.event.repository.id && "
    "github.event.pull_request.head.repo.full_name == github.repository)"
)
def admission(job):
    return " ".join(job.split("    if: >-\n", 1)[1].split("    runs-on:", 1)[0].split())

require(admission(scope_job) == expected_admission, "unreviewed selector admission")
require(admission(installed_job) == (
    "needs.scope.outputs.installed == 'true' && (" + expected_admission + ")"
), "unreviewed installed job admission")
require("    needs: scope\n" in installed_job, "installed job bypasses selector")
require('git show "$EXPECTED_BASE:scripts/qa/ci-scope.py"' in scope_job,
        "selector must come from the trusted base")
require('python3 -I -B "$RUNNER_TEMP/sc-ci-scope.py" --base "$EXPECTED_BASE" --policy-revision "$EXPECTED_BASE"' in scope_job,
        "trusted selector not isolated from candidate imports")
require('[[ $(git rev-parse HEAD^1) == "$EXPECTED_BASE" ]]' in scope_job and
        '[[ $(git rev-parse HEAD^2) == "$EXPECTED_HEAD" ]]' in scope_job,
        "selector does not verify exact event parents")
require('[[ $(git rev-parse HEAD) == "$EXPECTED_SHA" ]]' in scope_job,
        "selector does not verify manual identity")
require("    name: debian13-systemd-lifecycle\n" in installed_job and
        "      SC_QA_DEBIAN_VERSION: '13'\n" in installed_job and
        "    strategy:" not in installed_job and "matrix." not in installed_job,
        "installed qualification must use the Owner-approved Debian 13 lane only")
require('"debian-${SC_QA_DEBIAN_VERSION}-amd64"' in installed_job,
        "target-specific bundle construction missing")

# Native online prerequisite smoke also uses Debian 13 exclusively. The
# release index still binds both artifact targets, not two OS test jobs.
candidate_source = (ROOT / ".github/workflows/ci.yml").read_text(encoding="utf-8")
online = candidate_source.split("\n  online-prerequisites-debian:\n", 1)[1].split("\n  source-and-real-core:\n", 1)[0]
require("    name: online-prerequisites-debian13\n" in online and
        "      image: debian:trixie-slim\n" in online and
        "      SC_QA_DEBIAN_VERSION: '13'\n" in online and
        "    strategy:" not in online and "matrix." not in online,
        "online prerequisite qualification must use Debian 13 only")

# Exercise the policy's two intended branches (with exact expression above):
# workflow_dispatch is allowed only after GitHub authenticates an Actions
# write-capable dispatcher for an internal repository ref.
def admitted(event: str, head_id: int, base_id: int,
             head_repo: str, base_repo: str) -> bool:
    return event == "workflow_dispatch" or (
        event == "pull_request_target"
        and head_id == base_id and head_repo == base_repo
    )


own = "AChWorks/server-connect"
cases = (
    ("pull_request_target", 100, 100, own, own, True),
    ("pull_request_target", 200, 100, "attacker/server-connect", own, False),
    ("pull_request_target", 200, 100, own, own, False),
    ("pull_request_target", 100, 100, "attacker/server-connect", own, False),
    ("pull_request", 100, 100, own, own, False),
    ("workflow_dispatch", 100, 100, own, own, True),
    ("schedule", 100, 100, own, own, False),
)
for event, head_id, base_id, head_repo, base_repo, expected in cases:
    require(admitted(event, head_id, base_id, head_repo, base_repo) is expected,
            f"admission expectation failed: {event!r}, {head_repo!r}")


# In a pull_request_target event the default checkout points to main, not
# the candidate. The explicit checked-out merge must include BOTH event
# parent SHAs, and the source of the PR itself must be same-repository.
require("          persist-credentials: false\n" in source, "checkout retains token")
require("          fetch-depth: 2\n" in source, "merge parents unavailable")
require(
    "ref: ${{ github.event_name == 'pull_request_target' && "
    "format('refs/pull/{0}/merge', github.event.pull_request.number) || github.sha }}"
    in source,
    "PR merge-tree exact-candidate checkout missing",
)
require('[[ $(git rev-parse HEAD^1) == "$EXPECTED_BASE_SHA" ]]' in source,
        "merge base not verified")
require('[[ $(git rev-parse HEAD^2) == "$EXPECTED_HEAD_SHA" ]]' in source,
        "merge head not verified")
require('[[ $(git rev-parse HEAD) == "$CHECKOUT_EVENT_SHA" ]]' in source,
        "manual dispatch identity not verified")
require("permissions:\n  contents: read\n" in source, "token not explicitly read-only")
require("runs-on: ubuntu-24.04\n" in source, "ephemeral hosted runner required")
require("secrets." not in source and "environment:" not in source,
        "privileged workflow unexpectedly references secrets/environment")

# The retired Debian 12 metadata handoff has no active consumer. No CI
# archive, binary, log, or profile upload is authorized in installed QA.
require("actions/upload-artifact@" not in source,
        "installed QA must not publish artifacts")

print("INSTALLED_HOST_WORKFLOW_POLICY=PASS")
print("TRUSTED_BASE_ADMISSION_CASES=PASS")
print("TRUSTED_EXACT_DIFF_SELECTION=PASS")
print("EXACT_CANDIDATE_IDENTITY_POLICY=PASS")
print("DEBIAN13_ONLY_INSTALLED_QA_POLICY=PASS")
print("NO_INSTALLED_QA_ARTIFACT_UPLOAD=PASS")
