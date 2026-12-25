# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the shape of a release's build and attestation workflows
"""Read the shape of the workflow that built and attested a release, at its source commit.

This is the static half of the R02 release gate: what the committed caller
workflow calls and what the callee does. It is kept apart from the verified
signer of a bundle, which only the certificate can tell.

A callee is qualified in one of two ways:

- **A local call**, ``./.github/workflows/<file>``, reaches a workflow of the released
  repository at the source commit itself. Its text is judged there by
  :mod:`rigor_foundry.same_repository_signer`; every condition has to hold, and no
  reviewed entry is needed. The shape records the path, the commit, the SHA-256 of
  the callee's bytes and the outcome of each condition.
- **A call by commit** is known only through a reviewed callee policy entry for the
  callee's exact bytes, whose action and permissions match what the callee shows.
  Whether such a callee really builds what it attests is not read from its commands.

The calling job must grant exactly the attest set or the extended set.

Workflows are read as their exact committed blobs: a reviewed digest is
compared with the callee's raw bytes, and a caller or callee whose bytes are
not valid UTF-8 leaves the shape unclassified, never read through a lossy
decoding.

The caller is read at the release's source commit. Its job-level reusable
calls are found structurally. A callee is read from the audited repository
when it lives there, or taken from a reviewed, digest-bound callee policy;
otherwise its capabilities are unknown. Exactly one call may reach an attesting
callee, and no call may be unknown, or the shape is ambiguous.

The chosen call is classified along three dimensions:

- the call: by full commit SHA (``sha``) or same-repository (``local``);
- the attest action, pinned by full SHA: ``actions/attest-build-provenance``
  or ``actions/attest``;
- the attesting job's permissions: exactly ``id-token: write``,
  ``attestations: write``, ``contents: read`` (``exact``), or that set with one or
  both of ``actions: read`` and ``artifact-metadata: write`` (``extended``).

``qualifying-pattern`` is the release policy's pattern: ``sha``,
``attest-build-provenance`` and ``exact``, granted exactly by the caller.
``qualifying-same-repository`` is a local call whose callee holds every condition.
Any other combination leaves the shape unclassified, with the reason.
"""

from __future__ import annotations

import hashlib
import re
from collections.abc import Mapping
from dataclasses import dataclass, replace
from typing import Final

from .same_repository_signer import (
    ATTEST_ACTIONS,
    SignerCondition,
    permission_set,
    permissions_of,
    signer_conditions,
)
from .standards_release_records import CalleePolicy
from .tier0_repository import CommittedTree
from .workflow_yaml import WorkflowFormatError, WorkflowValue, parse_workflow_yaml

SECTION_2: Final = "qualifying-pattern"
SAME_REPOSITORY: Final = "qualifying-same-repository"
_REMOTE_CALL: Final = re.compile(
    r"(?P<repository>[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+)/(?P<path>\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml)"
    r"@(?P<ref>[^@\s]+)"
)
_LOCAL_CALL: Final = re.compile(r"\./(?P<path>\.github/workflows/[A-Za-z0-9_.-]+\.ya?ml)")
_SHA: Final = re.compile(r"[0-9a-f]{40}")
_PINNED_USES: Final = re.compile(
    r"(?:[^@\s]+@[0-9a-f]{40}|\./[^@\s]+|docker://[^@\s]+@sha256:[0-9a-f]{64})"
)
_SUBJECTS: Final = frozenset({"subject-path", "subject-digest", "subject-checksums"})
_NOT_UTF8: Final = "the callee's committed bytes are not valid UTF-8"
UNREVIEWED_CALLEE: Final = (
    "the callee's build is not established by a reviewed callee policy entry for its exact bytes"
)


@dataclass(frozen=True)
class Call:
    """One job-level reusable call: its form, callee and the signer it would give."""

    job: str
    form: str
    repository: str
    path: str
    commit: str
    signer_uri: str
    grants: dict[str, str] | str = ""


@dataclass(frozen=True)
class Callee:
    """What a callee workflow does: whether it attests, how, and what it violates.

    ``sha256`` and ``conditions`` are set only for a callee whose text was judged as a
    build workflow of the released repository.
    """

    attests: bool
    action: str
    permissions: str
    problems: tuple[str, ...]
    sha256: str | None = None
    conditions: tuple[SignerCondition, ...] = ()


@dataclass(frozen=True)
class Shape:
    """The classified shape of a release's workflows, or the reasons it has none."""

    classification: str | None
    call: Call | None
    action: str | None
    permissions: str | None
    reasons: tuple[dict[str, str], ...]
    callee: Callee | None = None

    def to_dict(self) -> dict[str, object]:
        """Return the shape as the release block reports it."""
        return {
            "classification": self.classification,
            "call": None
            if self.call is None
            else {
                "job": self.call.job,
                "form": self.call.form,
                "repository": self.call.repository,
                "path": self.call.path,
                "commit": self.call.commit,
                "expected_signer_uri": self.call.signer_uri,
            },
            "attest_action": self.action,
            "permissions": self.permissions,
            "callee_sha256": None if self.callee is None else self.callee.sha256,
            "conditions": []
            if self.callee is None
            else [condition.to_dict() for condition in self.callee.conditions],
            "reasons": list(self.reasons),
        }


def _reason(code: str, detail: str) -> dict[str, str]:
    """Return one coded reason."""
    return {"code": code, "detail": detail}


def _parse(text: str) -> dict[str, WorkflowValue] | None:
    """Return a workflow's top-level mapping, or ``None`` when it is not a workflow."""
    try:
        return parse_workflow_yaml(text).mapping()
    except WorkflowFormatError:
        return None


def _jobs(workflow: Mapping[str, WorkflowValue]) -> dict[str, dict[str, WorkflowValue]]:
    """Return each job's mapping; a malformed job set reads as no jobs."""
    jobs = workflow.get("jobs")
    if jobs is None or jobs.kind != "mapping":
        return {}
    return {name: job.mapping() for name, job in jobs.pairs if job.kind == "mapping"}


def calls(text: str, github: str, commit: str, tag_name: str) -> list[Call]:
    """Return the job-level reusable calls of a caller workflow.

    Parameters
    ----------
    text : str
        The caller workflow's text at the source commit.
    github : str
        The audited repository's ``owner/name``.
    commit : str
        The source commit; a same-repository callee is read there.
    tag_name : str
        The release's tag; a same-repository call signs at its reference.

    Returns
    -------
    list[Call]
        Each call by full SHA or from the same repository, in job order. A
        call by any other reference has form ``unpinned``.
    """
    workflow = _parse(text)
    found: list[Call] = []
    for job, fields in _jobs(workflow or {}).items():
        uses = fields.get("uses")
        if uses is None or uses.kind != "scalar":
            continue
        target = uses.scalar()
        grants = permissions_of(fields.get("permissions"))
        local = _LOCAL_CALL.fullmatch(target)
        remote = _REMOTE_CALL.fullmatch(target)
        if local is not None:
            path = local["path"]
            uri = f"https://github.com/{github}/{path}@refs/tags/{tag_name}"
            found.append(Call(job, "local", github, path, commit, uri, grants))
        elif remote is not None and _SHA.fullmatch(remote["ref"]) is not None:
            uri = f"https://github.com/{target}"
            found.append(
                Call(job, "sha", remote["repository"], remote["path"], remote["ref"], uri, grants)
            )
        else:
            found.append(Call(job, "unpinned", "", target, "", ""))
    return found


def _callable(workflow: Mapping[str, WorkflowValue]) -> bool:
    """Return whether a workflow can be called as a reusable workflow."""
    trigger = workflow.get("on")
    if trigger is None:
        return False
    if trigger.kind == "scalar":
        return trigger.scalar() == "workflow_call"
    if trigger.kind == "sequence":
        return any(
            item.kind == "scalar" and item.text == "workflow_call" for item in trigger.items
        )
    return "workflow_call" in dict(trigger.pairs)


def _writes(permissions: dict[str, str] | str) -> bool:
    """Return whether a permissions block grants any write."""
    if isinstance(permissions, str):
        return permissions == "write-all"
    return "write" in permissions.values()


def callee_shape(text: str) -> Callee:
    """Return what a callee workflow does.

    Parameters
    ----------
    text : str
        The callee workflow's text.

    Returns
    -------
    Callee
        Whether one job attests, its attest action and permission set (``exact``,
        ``extended`` or ``other``), and every problem: not a reusable workflow,
        write permissions at the top level, a call to another reusable workflow,
        a step not pinned by full SHA, an attestation without a named subject, or
        more than one attesting step.
    """
    workflow = _parse(text)
    if workflow is None:
        return Callee(False, "", "", ("the callee is not a workflow",))
    problems: list[str] = []
    if not _callable(workflow):
        problems.append("the callee is not a reusable workflow")
    if _writes(permissions_of(workflow.get("permissions"))):
        problems.append("the callee grants write permissions at the top level")
    attesting: list[tuple[str, str]] = []
    for name, job in _jobs(workflow).items():
        if "uses" in job:
            problems.append(f"job {name} calls another reusable workflow")
        steps = job.get("steps")
        for step in () if steps is None or steps.kind != "sequence" else steps.items:
            fields = step.mapping() if step.kind == "mapping" else {}
            uses = fields.get("uses")
            if uses is None or uses.kind != "scalar":
                continue
            target = uses.scalar()
            if _PINNED_USES.fullmatch(target) is None:
                problems.append(f"job {name} uses {target} without a full SHA")
            action = ATTEST_ACTIONS.get(target.split("@", 1)[0])
            if action is None:
                continue
            given = (
                dict(fields["with"].pairs)
                if "with" in fields and fields["with"].kind == "mapping"
                else {}
            )
            named = any(
                given[key].kind == "scalar" and given[key].text.strip()
                for key in _SUBJECTS & given.keys()
            )
            if not named:
                problems.append(f"job {name} attests without naming a non-empty subject")
            attesting.append((action, permission_set(permissions_of(job.get("permissions")))))
    if len(attesting) > 1:
        problems.append("more than one job attests")
    action, permissions = attesting[0] if attesting else ("", "")
    return Callee(bool(attesting), action, permissions, tuple(problems))


def _text(data: bytes) -> str | None:
    """Return committed workflow bytes decoded strictly as UTF-8, or ``None`` when they are not."""
    try:
        return data.decode("utf-8")
    except UnicodeDecodeError:
        return None


def _undecodable(paths: list[str]) -> Shape:
    """Return the unclassified shape of workflows whose committed bytes are not valid UTF-8."""
    detail = f"not valid UTF-8 at the commit read: {sorted(paths)}"
    return Shape(None, None, None, None, (_reason("release-workflow-encoding", detail),))


def _judged(shape: Callee, text: str, data: bytes) -> Callee:
    """Return a local callee with the outcome of each condition on such a workflow."""
    if not shape.attests:
        return shape
    conditions = signer_conditions(_parse(text) or {})
    problems = tuple(problem for condition in conditions for problem in condition.problems)
    return replace(
        shape,
        problems=shape.problems + problems,
        sha256=hashlib.sha256(data).hexdigest(),
        conditions=conditions,
    )


def _callee(
    call: Call, tree: CommittedTree, github: str, policy: CalleePolicy | None
) -> Callee | None:
    """Return a call's callee from the audited repository or the policy, or ``None``."""
    entry = (
        None if policy is None else policy.callees.get((call.repository, call.path, call.commit))
    )
    if call.repository.lower() == github.lower() and tree.object_type(call.commit) == "commit":
        data = tree.blob_at(call.commit, call.path)
        text = _text(data or b"")
        if text is None:
            return Callee(False, "", "", (_NOT_UTF8,))
        shape = callee_shape(text)
        if call.form == "local":
            return _judged(shape, text, data or b"")
        reviewed = (
            data is not None
            and entry is not None
            and (entry.workflow_sha256, entry.attest_action, entry.permissions)
            == (hashlib.sha256(data).hexdigest(), shape.action, shape.permissions)
        )
        problem = () if reviewed or not shape.attests else (UNREVIEWED_CALLEE,)
        return Callee(shape.attests, shape.action, shape.permissions, shape.problems + problem)
    if entry is None:
        return None
    return Callee(True, entry.attest_action, entry.permissions, ())


def release_shape(
    tree: CommittedTree,
    *,
    github: str,
    source_commit: str,
    tag_name: str,
    caller_path: str,
    policy: CalleePolicy | None,
) -> Shape:
    """Classify the workflows that built and attested a release.

    Parameters
    ----------
    tree : CommittedTree
        The audited repository.
    github : str
        Its ``owner/name``.
    source_commit : str
        The release's source commit, which holds the caller.
    tag_name : str
        The release's tag.
    caller_path : str
        The caller workflow's path, from the authenticated certificate.
    policy : CalleePolicy | None
        Reviewed callees in other repositories, when supplied.

    Returns
    -------
    Shape
        The classification, the chosen call, its attest action and permission
        set, or the reasons the shape is ambiguous or unclassified.
    """
    text = _text(tree.blob_at(source_commit, caller_path) or b"")
    if text is None:
        return _undecodable([caller_path])
    if not text:
        return Shape(None, None, None, None, (_reason("release-caller-missing", caller_path),))
    found = calls(text, github, source_commit, tag_name)
    known = [
        (call, _callee(call, tree, github, policy)) for call in found if call.form != "unpinned"
    ]
    undecodable = [
        call.path for call, callee in known if callee is not None and _NOT_UTF8 in callee.problems
    ]
    if undecodable:
        return _undecodable(undecodable)
    unknown = [
        call.path
        for call, callee in known
        if callee is None or (not callee.attests and callee.problems)
    ]
    unknown += [call.path for call in found if call.form == "unpinned"]
    attesting = [(call, callee) for call, callee in known if callee is not None and callee.attests]
    if unknown or len(attesting) != 1:
        detail = f"{len(attesting)} attesting calls; unknown: {sorted(unknown)}"
        return Shape(None, None, None, None, (_reason("release-call-ambiguous", detail),))
    call, callee = attesting[0]
    reasons = [_reason("release-callee-unqualified", problem) for problem in callee.problems]
    caller = _parse(text) or {}
    granted = permission_set(call.grants)
    if _writes(permissions_of(caller.get("permissions"))) or granted == "other":
        reasons.append(
            _reason(
                "release-caller-grants",
                "the caller grants write at the top level, or the calling job does not grant "
                "exactly the attest set or the extended set",
            )
        )
    if callee.permissions == "other":
        reasons.append(
            _reason("release-permissions-unknown", "neither the exact nor the extended set")
        )
    section_2 = (callee.action, callee.permissions, granted) == (
        "attest-build-provenance",
        "exact",
        "exact",
    )
    if call.form == "sha" and not section_2:
        reasons.append(
            _reason(
                "release-callee-unqualified",
                "a callee by commit has to use actions/attest-build-provenance with exactly "
                "the attest set",
            )
        )
    classification = SECTION_2 if call.form == "sha" else SAME_REPOSITORY
    return Shape(
        None if reasons else classification,
        call,
        callee.action,
        callee.permissions,
        tuple(reasons),
        callee,
    )
