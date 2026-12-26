# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — what a build workflow of the same repository must show
"""Judge a reusable build workflow that lives in the released repository itself.

Such a workflow stands for the reviewed builder of another repository only when its
text shows that the signature is made apart from the build. The text is read at the
release's source commit, and these conditions are judged one by one:

``one-signing-job``
    Exactly one step of the workflow makes an attestation, and its job waits for
    another job, so the build has ended when the signing job starts.
``signing-permissions``
    That job may write the identity token and the attestations and read the
    contents. It may also read the actions and write the artefact metadata, each one
    or none. Nothing else.
``other-permissions``
    Every other job may read the contents at most.
``signing-job-apart``
    The signing job runs on an Ubuntu runner with Bash, without a container, a
    service or a matrix. Its steps use only the actions named here, each pinned by
    its full commit, with inputs that take files from this run alone and put them
    below the workspace. No variable changes how programs are found or loaded. So
    the job has no checkout and no tool that a build brought along.
``signing-commands``
    Every ``run`` step is read by :mod:`rigor_foundry.signing_commands`.

A condition with a problem does not hold. What this module cannot read is a problem.
"""

from __future__ import annotations

import re
from collections.abc import Iterator, Mapping
from dataclasses import dataclass
from typing import Final

from .signing_commands import (
    UnreadableCommandsError,
    lies_below,
    read_signing_commands,
    sets_how_programs_load,
)
from .workflow_yaml import WorkflowValue

ATTEST_ACTIONS: Final[Mapping[str, str]] = {
    "actions/attest-build-provenance": "attest-build-provenance",
    "actions/attest": "attest",
}
"""The actions that make an attestation, with the short name that a review records."""
_EXACT: Final = {"id-token": "write", "attestations": "write", "contents": "read"}
_OPTIONAL: Final = {"actions": "read", "artifact-metadata": "write"}
_PINNED: Final = re.compile(r"(?P<action>[^@\s]+)@[0-9a-f]{40}")
_UBUNTU: Final = re.compile(r"ubuntu-[0-9a-z.-]+")
_BUNDLE: Final = re.compile(
    r"\$\{\{\s*steps\.(?P<step>[A-Za-z_][A-Za-z0-9_-]*)\.outputs\.bundle-path\s*\}\}"
)
_ATTEST_INPUTS: Final = frozenset(
    {
        "create-storage-record",
        "push-to-registry",
        "show-summary",
        "subject-checksums",
        "subject-digest",
        "subject-name",
        "subject-path",
        "subject-version",
    }
)
_INPUTS: Final[Mapping[str, frozenset[str] | None]] = {
    "step-security/harden-runner": None,
    "actions/download-artifact": frozenset(
        {
            "artifact-ids",
            "digest-mismatch",
            "merge-multiple",
            "name",
            "path",
            "pattern",
            "skip-decompress",
        }
    ),
    "actions/upload-artifact": frozenset(
        {
            "archive",
            "compression-level",
            "if-no-files-found",
            "include-hidden-files",
            "name",
            "overwrite",
            "path",
            "retention-days",
        }
    ),
    **dict.fromkeys(ATTEST_ACTIONS, _ATTEST_INPUTS),
}
"""The actions of a signing job with their inputs; ``None`` accepts every input."""
_JOB_FIELDS: Final = frozenset(
    {
        "concurrency",
        "defaults",
        "env",
        "environment",
        "if",
        "name",
        "needs",
        "outputs",
        "permissions",
        "runs-on",
        "steps",
        "timeout-minutes",
    }
)
_STEP_FIELDS: Final = frozenset(
    {
        "env",
        "id",
        "if",
        "name",
        "run",
        "shell",
        "timeout-minutes",
        "uses",
        "with",
        "working-directory",
    }
)


@dataclass(frozen=True)
class SignerCondition:
    """One condition on a build workflow of the same repository, and why it fails.

    Attributes
    ----------
    name : str
        The name of the condition, as the head of this module lists it.
    problems : tuple[str, ...]
        What breaks it; empty when it holds.
    """

    name: str
    problems: tuple[str, ...]

    def to_dict(self) -> dict[str, object]:
        """Return the condition as the release block reports it."""
        return {
            "condition": self.name,
            "holds": not self.problems,
            "problems": list(self.problems),
        }


def permissions_of(value: WorkflowValue | None) -> dict[str, str] | str:
    """Return a permissions block as a mapping, or its scalar spelling.

    Parameters
    ----------
    value : WorkflowValue | None
        The block, or ``None`` when the workflow has none.

    Returns
    -------
    dict[str, str] | str
        Each permission with its access, or a word such as ``read-all``.
    """
    if value is None:
        return {}
    if value.kind == "scalar":
        return value.scalar()
    return {key: item.text for key, item in value.pairs}


def permission_set(granted: dict[str, str] | str) -> str:
    """Name the set of permissions that a signing job or its call grants.

    Parameters
    ----------
    granted : dict[str, str] | str
        The permissions block, from :func:`permissions_of`.

    Returns
    -------
    str
        ``exact`` for the three permissions that a signature needs, ``extended`` for
        the three with one or both optional ones, and ``other`` for everything else.
    """
    if isinstance(granted, str) or not _EXACT.items() <= granted.items():
        return "other"
    more = granted.items() - _EXACT.items()
    if not more:
        return "exact"
    return "extended" if more <= _OPTIONAL.items() else "other"


def _fields(value: WorkflowValue | None) -> dict[str, WorkflowValue]:
    """Return a mapping's fields, or none for anything else."""
    return value.mapping() if value is not None and value.kind == "mapping" else {}


def _text(value: WorkflowValue | None) -> str:
    """Return a scalar's text, or nothing for anything else."""
    return value.scalar() if value is not None and value.kind == "scalar" else ""


def _steps(job: Mapping[str, WorkflowValue]) -> tuple[WorkflowValue, ...]:
    """Return a job's steps, or none when it has no list of them."""
    steps = job.get("steps")
    return steps.sequence() if steps is not None and steps.kind == "sequence" else ()


def _signs(step: WorkflowValue) -> bool:
    """Tell whether a step makes an attestation."""
    return _text(_fields(step).get("uses")).partition("@")[0] in ATTEST_ACTIONS


def _waits(name: str, job: Mapping[str, WorkflowValue], jobs: Mapping[str, object]) -> bool:
    """Tell whether a job waits for another job of the workflow."""
    needs = job.get("needs")
    items = (needs,) if needs is None or needs.kind != "sequence" else needs.items
    return any(_text(item) in jobs.keys() - {name} for item in items)


def _loading(value: WorkflowValue | None, where: str) -> Iterator[str]:
    """Yield each variable that changes how programs are found or loaded."""
    if value is None:
        return
    if value.kind != "mapping":
        yield f"{where} takes its variables from an expression"
    for name in _fields(value):
        if sets_how_programs_load(name):
            yield f"{where} sets {name}"


def _defaults(owner: Mapping[str, WorkflowValue], where: str) -> Iterator[str]:
    """Yield what the defaults of a workflow or a job say about its commands."""
    defaults = owner.get("defaults")
    run = _fields(defaults).get("run")
    if any(value is not None and value.kind != "mapping" for value in (defaults, run)):
        yield f"{where} takes its defaults from an expression"
    yield from _shell(_fields(run), where)


def _shell(fields: Mapping[str, WorkflowValue], where: str) -> Iterator[str]:
    """Yield what a step or a default says about the shell and its directory."""
    if "shell" in fields and _text(fields["shell"]) != "bash":
        yield f"{where} does not run in bash"
    if "working-directory" in fields and not lies_below(_text(fields["working-directory"])):
        yield f"{where} runs outside the workspace"


def _action(uses: WorkflowValue, inputs: WorkflowValue | None, where: str) -> Iterator[str]:
    """Yield what an action of the signing job does that it may not do."""
    pinned = _PINNED.fullmatch(_text(uses))
    if pinned is None or pinned["action"] not in _INPUTS:
        yield f"{where} uses an action that a signing job may not use"
        return
    allowed, given = _INPUTS[pinned["action"]], _fields(inputs)
    if inputs is not None and inputs.kind != "mapping":
        yield f"{where} takes its inputs from an expression"
    unknown = [] if allowed is None else sorted(given.keys() - allowed)
    if unknown:
        yield f"{where} gives {pinned['action']} {unknown}"
    downloads = pinned["action"] == "actions/download-artifact"
    if downloads and "path" in given and not lies_below(_text(given["path"])):
        yield f"{where} puts an artefact outside the workspace"


def _apart(
    workflow: Mapping[str, WorkflowValue], job: Mapping[str, WorkflowValue]
) -> Iterator[str]:
    """Yield what ties the signing job to more than its own closed list of steps."""
    unknown = sorted(job.keys() - _JOB_FIELDS)
    if unknown:
        yield f"the signing job has {unknown}"
    if _UBUNTU.fullmatch(_text(job.get("runs-on"))) is None:
        yield "the signing job does not name an Ubuntu runner"
    yield from _loading(workflow.get("env"), "the workflow")
    yield from _loading(job.get("env"), "the signing job")
    yield from _defaults(workflow, "the workflow")
    yield from _defaults(job, "the signing job")
    for number, step in enumerate(_steps(job), 1):
        where, fields = f"step {number}", _fields(step)
        kinds = [fields[key].kind for key in ("run", "uses") if key in fields]
        if fields.keys() - _STEP_FIELDS or kinds != ["scalar"]:
            yield f"{where} has a form that this reader does not know"
        yield from _loading(fields.get("env"), where)
        yield from _shell(fields, where)
        if "uses" in fields:
            yield from _action(fields["uses"], fields.get("with"), where)


def _commands(job: Mapping[str, WorkflowValue]) -> Iterator[str]:
    """Yield why the commands of the signing job cannot be read."""
    signing: set[str] = set()
    signed = False
    for number, step in enumerate(_steps(job), 1):
        fields = _fields(step)
        if _signs(step):
            signed = True
            signing.add(_text(fields.get("id")))
        if "run" not in fields:
            continue
        bundles = frozenset(
            name
            for name, value in _fields(fields.get("env")).items()
            if (found := _BUNDLE.fullmatch(_text(value))) and found["step"] in signing
        )
        try:
            read_signing_commands(_text(fields["run"]), signed=signed, bundle_paths=bundles)
        except UnreadableCommandsError as error:
            yield f"step {number}, {error}"


def _others(
    workflow: Mapping[str, WorkflowValue], jobs: Mapping[str, WorkflowValue], signing: str
) -> Iterator[str]:
    """Yield each other job that may do more than read the contents."""
    for name, value in jobs.items():
        stated = _fields(value).get("permissions", workflow.get("permissions"))
        granted = permissions_of(stated)
        harmless = isinstance(granted, dict) and all(
            access == "none" or (scope, access) == ("contents", "read")
            for scope, access in granted.items()
        )
        if name != signing and (stated is None or not harmless):
            yield f"job {name} may do more than read the contents"


def signer_conditions(workflow: Mapping[str, WorkflowValue]) -> tuple[SignerCondition, ...]:
    """Judge the conditions on a build workflow of the released repository.

    Parameters
    ----------
    workflow : Mapping[str, WorkflowValue]
        The top level of the called workflow, parsed from its committed bytes.

    Returns
    -------
    tuple[SignerCondition, ...]
        Every condition with its problems, in the order of this module's head. A
        workflow without exactly one signing step has only the first one.
    """
    jobs = _fields(workflow.get("jobs"))
    signing = [name for name, job in jobs.items() for step in _steps(_fields(job)) if _signs(step)]
    if len(signing) != 1:
        return (SignerCondition("one-signing-job", (f"{len(signing)} steps sign",)),)
    (name,) = signing
    job = _fields(jobs[name])
    waits = () if _waits(name, job, jobs) else ("the signing job waits for no other job",)
    granted = permission_set(permissions_of(job.get("permissions")))
    permissions = () if granted != "other" else ("the signing job has another set of permissions",)
    return (
        SignerCondition("one-signing-job", waits),
        SignerCondition("signing-permissions", permissions),
        SignerCondition("other-permissions", tuple(_others(workflow, jobs, name))),
        SignerCondition("signing-job-apart", tuple(_apart(workflow, job))),
        SignerCondition("signing-commands", tuple(_commands(job))),
    )
