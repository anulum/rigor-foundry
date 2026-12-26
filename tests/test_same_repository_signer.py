# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — conditions on a build workflow of the released repository
"""Break each condition alone, in a workflow that otherwise holds all of them."""

from __future__ import annotations

from dataclasses import FrozenInstanceError

import pytest
from release_workflow_support import BUILD_RELEASE, EXACT, PIN, changed

from rigor_foundry.same_repository_signer import (
    ATTEST_ACTIONS,
    permission_set,
    signer_conditions,
)
from rigor_foundry.workflow_yaml import parse_workflow_yaml

NAMES = [
    "one-signing-job",
    "signing-permissions",
    "other-permissions",
    "signing-job-apart",
    "signing-commands",
]
SIGN = "  sign:\n    needs: build\n"
COMPARE = "        run: sha256sum --check --strict SHA256SUMS\n"
FETCH = "          name: dist\n          path: dist\n"


def _broken(text: str) -> dict[str, tuple[str, ...]]:
    """Return the conditions that do not hold, with their problems."""
    conditions = signer_conditions(parse_workflow_yaml(text).mapping())
    assert [condition.name for condition in conditions] == NAMES
    return {condition.name: condition.problems for condition in conditions if condition.problems}


@pytest.mark.parametrize(
    "text",
    [
        BUILD_RELEASE,
        changed((f"{EXACT}", EXACT + "      actions: read\n")),
        changed((f"{EXACT}", EXACT + "      artifact-metadata: write\n")),
        changed(
            ("needs: build", "needs: [build]"),
            ("  sign:\n", "  other:\n    permissions: {}\n  sign:\n"),
        ),
        changed(("actions/attest@", "actions/attest-build-provenance@")),
        changed((COMPARE, "        shell: bash\n" + COMPARE)),
        changed(("  build:\n", "  build:\n    permissions:\n      contents: none\n")),
        changed(("jobs:\n", "defaults:\n  run:\n    shell: bash\nenv:\n  LC_ALL: C\njobs:\n")),
        changed((FETCH, "          name: dist\n")),
        changed(("          egress-policy: audit\n", "          policy: any\n")),
    ],
)
def test_a_signature_apart_from_the_build_holds_every_condition(text: str) -> None:
    """These workflows differ in what no condition speaks about."""
    assert _broken(text) == {}


def test_a_condition_says_what_it_found() -> None:
    """The release block shows the outcome in this form."""
    first, second, *_rest = signer_conditions(
        parse_workflow_yaml(changed((EXACT, EXACT + "      packages: write\n"))).mapping()
    )
    assert first.to_dict() == {"condition": "one-signing-job", "holds": True, "problems": []}
    assert second.to_dict() == {
        "condition": "signing-permissions",
        "holds": False,
        "problems": ["the signing job has another set of permissions"],
    }
    for field in ("name", "problems"):
        with pytest.raises(FrozenInstanceError):
            setattr(second, field, ())


APART: dict[str, tuple[tuple[str, str], str]] = {
    "a container": (("  sign:\n", "  sign:\n    container: demo\n"), "job has ['container']"),
    "a service": (("  sign:\n", "  sign:\n    services: {}\n"), "job has ['services']"),
    "a matrix": (("  sign:\n", "  sign:\n    strategy: {}\n"), "job has ['strategy']"),
    "another runner": (
        ("needs: build\n    runs-on: ubuntu-24.04", "needs: build\n    runs-on: [self-hosted]"),
        "does not name an Ubuntu runner",
    ),
    "a runner of another system": (
        ("needs: build\n    runs-on: ubuntu-24.04", "needs: build\n    runs-on: windows-2025"),
        "does not name an Ubuntu runner",
    ),
    "a runner from an input": (
        ("needs: build\n    runs-on: ubuntu-24.04", "needs: build\n    runs-on: ubuntu-${{ x }}"),
        "does not name an Ubuntu runner",
    ),
    "a checkout": (
        ("step-security/harden-runner@", "actions/checkout@"),
        "step 1 uses an action that a signing job may not use",
    ),
    "an action of the repository": (
        (f"step-security/harden-runner@{PIN}", "./.github/actions/x"),
        "step 1 uses an action that a signing job may not use",
    ),
    "a moving action": (
        (f"actions/download-artifact@{PIN}", "actions/download-artifact@v8"),
        "step 2 uses an action that a signing job may not use",
    ),
    "files of another run": (
        (FETCH, FETCH + "          run-id: 7\n"),
        "step 2 gives actions/download-artifact ['run-id']",
    ),
    "files over the programs": (
        (FETCH, "          name: dist\n          path: /usr/local/bin\n"),
        "step 2 puts an artefact outside the workspace",
    ),
    "files at an unknown place": (
        (FETCH, "          name: dist\n          path: a${{ inputs.x }}\n"),
        "step 2 puts an artefact outside the workspace",
    ),
    "inputs from an expression": (
        ("        with:\n" + FETCH, "        with: ${{ fromJSON(inputs.x) }}\n"),
        "step 2 takes its inputs from an expression",
    ),
    "another predicate": (
        (
            "          subject-checksums:",
            "          predicate-path: x\n          subject-checksums:",
        ),
        "step 4 gives actions/attest ['predicate-path']",
    ),
    "a check that may fail": (
        (COMPARE, COMPARE + "        continue-on-error: true\n"),
        "step 3 has a form that this reader does not know",
    ),
    "a step of two kinds": (
        ("      - id: provenance\n", "      - id: provenance\n        run: 'true'\n"),
        "step 4 has a form that this reader does not know",
    ),
    "a step of no kind": (
        ("      - id: provenance\n", "      - name: x\n      - id: provenance\n"),
        "step 4 has a form that this reader does not know",
    ),
    "commands that are no text": (
        (COMPARE, "        run: [sh]\n"),
        "step 3 has a form that this reader does not know",
    ),
    "a step that is no mapping": (
        ("      - id: provenance\n", "      - x\n      - id: provenance\n"),
        "step 4 has a form that this reader does not know",
    ),
    "another shell": (
        (COMPARE, "        shell: dist/sh {0}\n" + COMPARE),
        "step 3 does not run in bash",
    ),
    "another folder": (
        ("working-directory: dist", "working-directory: /usr"),
        "step 3 runs outside the workspace",
    ),
    "another shell for the job": (
        (SIGN, SIGN + "    defaults:\n      run:\n        shell: sh\n"),
        "the signing job does not run in bash",
    ),
    "defaults from an expression": (
        (SIGN, SIGN + "    defaults: ${{ fromJSON(inputs.x) }}\n"),
        "the signing job takes its defaults from an expression",
    ),
    "defaults of the commands from an expression": (
        ("jobs:\n", "defaults:\n  run: ${{ fromJSON(inputs.x) }}\njobs:\n"),
        "the workflow takes its defaults from an expression",
    ),
    "another folder for the workflow": (
        ("jobs:\n", "defaults:\n  run:\n    working-directory: ..\njobs:\n"),
        "the workflow runs outside the workspace",
    ),
    "a search path for the workflow": (
        ("jobs:\n", "env:\n  PATH: dist\njobs:\n"),
        "the workflow sets PATH",
    ),
    "a library for the job": (
        (SIGN, SIGN + "    env:\n      LD_PRELOAD: dist/x.so\n"),
        "the signing job sets LD_PRELOAD",
    ),
    "code for an action": (
        (
            "      - id: provenance\n",
            "      - id: provenance\n        env: {NODE_OPTIONS: -r x}\n",
        ),
        "step 4 sets NODE_OPTIONS",
    ),
    "variables from an expression": (
        (SIGN, SIGN + "    env: ${{ fromJSON(inputs.x) }}\n"),
        "the signing job takes its variables from an expression",
    ),
}


@pytest.mark.parametrize(("edit", "problem"), APART.values(), ids=APART)
def test_the_signing_job_uses_only_its_closed_list(edit: tuple[str, str], problem: str) -> None:
    """Each change opens one way for something else to run in the signing job."""
    broken = _broken(changed(edit))
    assert list(broken) == ["signing-job-apart"]
    (found,) = broken["signing-job-apart"]
    assert problem in found


COMMANDS: dict[str, tuple[tuple[str, str], str]] = {
    "a file of the build": (
        (COMPARE, "        run: ./check\n"),
        "step 3, line 1: the command ./check",
    ),
    "a copy before the signature": (
        (COMPARE, "        run: |\n          true\n          cp a b\n"),
        "step 3, line 2: a file that is written before the signature",
    ),
    "the output of another step": (
        ("steps.provenance.outputs", "steps.compare.outputs"),
        "step 5, line 2: an argument of cp that could be an option",
    ),
    "another output of the signature": (
        ("outputs.bundle-path", "outputs.attestation-id"),
        "step 5, line 2: an argument of cp that could be an option",
    ),
}


@pytest.mark.parametrize(("edit", "problem"), COMMANDS.values(), ids=COMMANDS)
def test_every_command_of_the_signing_job_is_read(edit: tuple[str, str], problem: str) -> None:
    """The refusal names the step and the line in it."""
    assert _broken(changed(edit)) == {"signing-commands": (problem,)}


def test_other_jobs_may_only_read() -> None:
    """A job without its own block has the one of the workflow."""
    top = "permissions:\n  contents: read\n"
    without = _broken(changed((top, "")))
    assert without == {"other-permissions": ("job build may do more than read the contents",)}
    for block in ("read-all", "write-all", "{contents: write}", "{packages: read}"):
        text = changed(("  build:\n", f"  build:\n    permissions: {block}\n"))
        assert _broken(text) == without


@pytest.mark.parametrize(
    "needs", ["", "    needs: sign\n", "    needs: other\n", "    needs: []\n", "    needs: {}\n"]
)
def test_the_signature_waits_for_the_build(needs: str) -> None:
    """A job that waits for nothing cannot sign what another job built."""
    broken = _broken(changed(("    needs: build\n", needs)))
    assert broken == {"one-signing-job": ("the signing job waits for no other job",)}


@pytest.mark.parametrize(
    ("text", "number"),
    [
        (changed(("actions/attest@", "actions/upload-artifact@")), 0),
        (BUILD_RELEASE + f"  more:\n    steps:\n      - uses: actions/attest@{PIN}\n", 2),
        (BUILD_RELEASE + f"      - uses: actions/attest@{PIN}\n", 2),
        ("on: workflow_call\n", 0),
        ("on: workflow_call\njobs:\n  a: x\n  b:\n    steps: x\n", 0),
    ],
)
def test_without_one_signing_step_nothing_else_is_judged(text: str, number: int) -> None:
    """Between two signatures a step could change what the second one signs."""
    (condition,) = signer_conditions(parse_workflow_yaml(text).mapping())
    assert (condition.name, condition.problems) == ("one-signing-job", (f"{number} steps sign",))


def test_a_signing_job_without_permissions_of_its_own_is_refused() -> None:
    """What a job inherits is not visible in the job, so it has to state its set."""
    broken = _broken(changed((f"    permissions:\n{EXACT}", "")))
    assert broken == {"signing-permissions": ("the signing job has another set of permissions",)}


def test_permission_sets_have_three_names() -> None:
    """The optional permissions count each alone, and only with their own access."""
    exact = {"id-token": "write", "attestations": "write", "contents": "read"}
    assert permission_set(exact) == "exact"
    for more in ({"actions": "read"}, {"actions": "read", "artifact-metadata": "write"}):
        assert permission_set(exact | more) == "extended"
    for other in (
        {"actions": "write"},
        {"contents": "write"},
        {"packages": "read"},
        {"attestations": "read"},
    ):
        assert permission_set(exact | other) == "other"
    assert permission_set({"contents": "read"}) == permission_set("write-all") == "other"


def test_two_actions_make_an_attestation() -> None:
    """A review records them by their short names."""
    assert sorted(ATTEST_ACTIONS.values()) == ["attest", "attest-build-provenance"]
