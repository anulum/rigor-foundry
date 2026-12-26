# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the shape of a release's build and attestation workflows
"""Classify real committed release workflows as section 2, the L3 variant or neither."""

from __future__ import annotations

import hashlib
import json
from functools import cache
from pathlib import Path

import pytest
from release_workflow_support import BUILD_RELEASE, EXACT, EXTENDED, PIN, changed
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_release_records import parse_callee_policy
from rigor_foundry.standards_release_workflow import (
    SAME_REPOSITORY,
    SECTION_2,
    callee_shape,
    calls,
    release_shape,
)
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def callee(
    *, action: str = "actions/attest-build-provenance", permissions: str = EXACT, top: str = ""
) -> str:
    """Return a reusable build-and-attest workflow."""
    return (
        "on:\n  workflow_call:\n"
        f"permissions:\n  contents: read\n{top}"
        "jobs:\n  attest:\n    runs-on: ubuntu-24.04\n"
        f"    permissions:\n{permissions}"
        "    steps:\n"
        f"      - uses: actions/checkout@{PIN}\n"
        "      - run: python -m build\n"
        f"      - uses: {action}@{PIN}\n"
        "        with:\n          subject-path: dist/*\n"
    )


def caller(*targets: str, grants: str = EXACT) -> str:
    """Return a release workflow whose jobs call each target, each granting ``grants``."""
    jobs = "".join(
        f"  job{index}:\n    permissions:\n{grants}    uses: {target}\n"
        for index, target in enumerate(targets)
    )
    return "on:\n  push:\n    tags: ['v*']\njobs:\n" + jobs


def review(
    tree: CommittedTree,
    path: str,
    commit: str,
    *,
    action: str = "attest-build-provenance",
    permissions: str = "exact",
    text: str | None = None,
    data: bytes | None = None,
) -> bytes:
    """Return a reviewed callee policy for the workflow at ``path`` and ``commit``.

    The digest covers the callee's exact committed bytes, or ``text`` encoded as
    UTF-8, or ``data``, when given.
    """
    body = tree.blob_at(commit, path) if text is None else text.encode()
    body = body if data is None else data
    assert body is not None
    entry = {
        "repository": "anulum/demo",
        "path": path,
        "commit": commit,
        "workflow_sha256": hashlib.sha256(body).hexdigest(),
        "attest_action": action,
        "permissions": permissions,
        "review": "REVIEW_example",
    }
    document = {"schema_version": "rigor.standards.callee-policy.v1", "callees": [entry]}
    return json.dumps(document).encode()


def _repository(tmp_path: Path, files: dict[str, str]) -> tuple[CommittedTree, str]:
    """Commit the files and return the tree and its commit."""
    repository = GitRepository.create(tmp_path / "demo")
    for path, text in files.items():
        repository.write_text(path, text)
    commit = repository.commit()
    return read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP), commit


def _shape(
    tree: CommittedTree, commit: str, policy_data: bytes | None = None
) -> dict[str, object]:
    """Return the shape of the release workflow at ``commit`` as a document."""
    policy = None if policy_data is None else parse_callee_policy(policy_data)
    return release_shape(
        tree,
        github="anulum/demo",
        source_commit=commit,
        tag_name="v1.0.0",
        caller_path=".github/workflows/release.yml",
        policy=policy,
    ).to_dict()


def _codes(shape: dict[str, object]) -> list[str]:
    """Return a shape's reason codes."""
    reasons = shape["reasons"]
    assert isinstance(reasons, list)
    return [reason["code"] for reason in reasons]


def test_a_sha_call_to_an_exact_attest_build_provenance_callee_is_section_2(
    tmp_path: Path,
) -> None:
    """Classify the CEO decision's own pattern, with the signer the call would give."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text(".github/workflows/build.yml", callee())
    first = repository.commit()
    repository.write_text(
        ".github/workflows/release.yml",
        caller(f"anulum/demo/.github/workflows/build.yml@{first}"),
    )
    source = repository.commit()
    tree = read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP)
    unreviewed = _shape(tree, source)
    assert unreviewed["classification"] is None
    assert "release-callee-unqualified" in _codes(unreviewed)
    shape = _shape(tree, source, review(tree, ".github/workflows/build.yml", first))
    assert shape["classification"] == SECTION_2
    assert shape["call"] == {
        "job": "job0",
        "form": "sha",
        "repository": "anulum/demo",
        "path": ".github/workflows/build.yml",
        "commit": first,
        "expected_signer_uri": f"https://github.com/anulum/demo/.github/workflows/build.yml@{first}",
    }
    assert (shape["attest_action"], shape["permissions"]) == ("attest-build-provenance", "exact")


@pytest.mark.parametrize(
    ("action", "permissions", "kinds"),
    [
        ("actions/attest", EXTENDED, ("attest", "extended")),
        ("actions/attest", EXACT + "      actions: read\n", ("attest", "extended")),
        ("actions/attest-build-provenance", EXACT, ("attest-build-provenance", "exact")),
        ("actions/attest", EXACT, ("attest", "exact")),
    ],
)
def test_a_local_call_qualifies_when_every_condition_holds(
    tmp_path: Path, action: str, permissions: str, kinds: tuple[str, str]
) -> None:
    """No reviewed entry is needed; the shape says what was judged, and where."""
    text = changed(("actions/attest@", f"{action}@"), (EXACT, permissions))
    tree, commit = _repository(
        tmp_path,
        {
            ".github/workflows/build-release.yml": text,
            ".github/workflows/release.yml": caller(
                "./.github/workflows/build-release.yml", grants=EXTENDED
            ),
        },
    )
    shape = _shape(tree, commit)
    assert (shape["classification"], shape["reasons"]) == (SAME_REPOSITORY, [])
    assert shape["classification"] == "qualifying-same-repository"
    assert shape["callee_sha256"] == hashlib.sha256(text.encode()).hexdigest()
    conditions = shape["conditions"]
    assert isinstance(conditions, list)
    assert [condition["holds"] for condition in conditions] == [True] * 5
    call = shape["call"]
    assert isinstance(call, dict)
    assert (call["form"], call["commit"]) == ("local", commit)
    assert call["expected_signer_uri"] == (
        "https://github.com/anulum/demo/.github/workflows/build-release.yml@refs/tags/v1.0.0"
    )
    assert (shape["attest_action"], shape["permissions"]) == kinds


def test_a_local_call_that_signs_nothing_is_not_judged_as_a_signer(tmp_path: Path) -> None:
    """A release may call its own checks too; the conditions are for the signing call."""
    checks = "on:\n  workflow_call:\njobs:\n  check:\n    steps:\n      - run: make test\n"
    tree, commit = _repository(
        tmp_path,
        {
            ".github/workflows/checks.yml": checks,
            ".github/workflows/build-release.yml": BUILD_RELEASE,
            ".github/workflows/release.yml": caller(
                "./.github/workflows/checks.yml", "./.github/workflows/build-release.yml"
            ),
        },
    )
    shape = _shape(tree, commit)
    assert (shape["classification"], shape["reasons"]) == (SAME_REPOSITORY, [])
    assert shape["callee_sha256"] == hashlib.sha256(BUILD_RELEASE.encode()).hexdigest()


def test_a_local_call_that_breaks_a_condition_is_unclassified(tmp_path: Path) -> None:
    """The same change at a later commit is no part of the release."""
    good, bad = (caller("./.github/workflows/b.yml"), changed(("needs: build", "needs: sign")))
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text(".github/workflows/release.yml", good)
    repository.write_text(".github/workflows/b.yml", bad)
    first = repository.commit()
    repository.write_text(".github/workflows/b.yml", BUILD_RELEASE)
    second = repository.commit()
    tree = read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP)
    shape = _shape(tree, first, review(tree, ".github/workflows/b.yml", first, action="attest"))
    assert shape["classification"] is None
    assert shape["reasons"] == [
        {
            "code": "release-callee-unqualified",
            "detail": "the signing job waits for no other job",
        }
    ]
    conditions = shape["conditions"]
    assert isinstance(conditions, list)
    assert [item["condition"] for item in conditions if not item["holds"]] == ["one-signing-job"]
    assert _shape(tree, second)["classification"] == SAME_REPOSITORY


@pytest.mark.parametrize(
    ("files", "code"),
    [
        (
            {"b.yml": callee(permissions=EXACT + "      packages: write\n")},
            "release-permissions-unknown",
        ),
        ({"b.yml": callee(top="  packages: write\n")}, "release-callee-unqualified"),
        (
            {"b.yml": callee().replace(f"actions/checkout@{PIN}", "actions/checkout@v4")},
            "release-callee-unqualified",
        ),
        (
            {"b.yml": callee() + f"  again:\n    steps:\n      - uses: actions/attest@{PIN}\n"},
            "release-callee-unqualified",
        ),
    ],
)
def test_an_unknown_dimension_leaves_even_a_mixed_variant_unclassified(
    tmp_path: Path, files: dict[str, str], code: str
) -> None:
    """Refuse unknown permissions, top-level write, an unpinned step or a second attesting job."""
    tree, commit = _repository(
        tmp_path,
        {f".github/workflows/{name}": text for name, text in files.items()}
        | {".github/workflows/release.yml": caller("./.github/workflows/b.yml")},
    )
    shape = _shape(tree, commit)
    assert shape["classification"] is None
    assert code in _codes(shape)


@pytest.mark.parametrize(
    "targets",
    [
        ("./.github/workflows/a.yml", "./.github/workflows/b.yml"),
        ("./.github/workflows/a.yml", "anulum/other/.github/workflows/x.yml@v1"),
        (f"anulum/other/.github/workflows/x.yml@{PIN}",),
        ("./.github/workflows/plain.yml",),
    ],
)
def test_no_single_known_attesting_call_is_ambiguous(
    tmp_path: Path, targets: tuple[str, ...]
) -> None:
    """Refuse two attesting calls, an unpinned or unknown callee, and no attesting call."""
    tree, commit = _repository(
        tmp_path,
        {
            ".github/workflows/a.yml": callee(),
            ".github/workflows/b.yml": callee(),
            ".github/workflows/plain.yml": "on:\n  workflow_call:\njobs:\n  t:\n    steps:\n      - run: true\n",
            ".github/workflows/release.yml": caller(*targets),
        },
    )
    assert _codes(_shape(tree, commit)) == ["release-call-ambiguous"]


@pytest.mark.parametrize(
    ("action", "permissions", "classification", "codes"),
    [
        ("attest-build-provenance", "exact", SECTION_2, []),
        ("attest-build-provenance", "extended", None, ["release-callee-unqualified"]),
        ("attest", "exact", None, ["release-callee-unqualified"]),
    ],
)
def test_a_reviewed_callee_in_another_repository_comes_from_the_policy(
    tmp_path: Path, action: str, permissions: str, classification: str | None, codes: list[str]
) -> None:
    """Classify a call to another repository only through a reviewed entry of one kind."""
    target = f"anulum/builder/.github/workflows/build.yml@{PIN}"
    tree, commit = _repository(tmp_path, {".github/workflows/release.yml": caller(target)})
    assert _codes(_shape(tree, commit)) == ["release-call-ambiguous"]
    policy = {
        "schema_version": "rigor.standards.callee-policy.v1",
        "callees": [
            {
                "repository": "anulum/builder",
                "path": ".github/workflows/build.yml",
                "commit": PIN,
                "workflow_sha256": "b" * 64,
                "attest_action": action,
                "permissions": permissions,
                "review": "REVIEW_2026-12-17T000000Z_example",
            }
        ],
    }
    shape = _shape(tree, commit, json.dumps(policy).encode())
    assert (shape["classification"], _codes(shape)) == (classification, codes)
    assert (shape["attest_action"], shape["permissions"]) == (action, permissions)
    assert (shape["callee_sha256"], shape["conditions"]) == (None, [])


def test_a_missing_caller_has_no_shape(tmp_path: Path) -> None:
    """Report a caller path the source commit does not hold."""
    tree, commit = _repository(tmp_path, {"README.md": "demo\n"})
    shape = _shape(tree, commit)
    assert (shape["classification"], shape["call"]) == (None, None)
    assert _codes(shape) == ["release-caller-missing"]


def test_malformed_workflows_give_no_calls_and_no_attestation() -> None:
    """Read no call from text that is not a workflow, and no attestation from such a callee."""
    assert calls("jobs: [\n", "anulum/demo", PIN, "v1") == []
    assert calls("jobs: 3\n", "anulum/demo", PIN, "v1") == []
    assert calls("jobs:\n  a:\n    uses:\n      - x\n  b: 1\n", "anulum/demo", PIN, "v1") == []
    broken = callee_shape("jobs: [\n")
    assert (broken.attests, broken.problems) == (False, ("the callee is not a workflow",))
    loose = callee_shape(
        "on: workflow_call\njobs:\n  a:\n    steps: 3\n  b:\n    steps:\n      - run: x\n"
        "      - 4\n      - uses:\n          - y\n"
    )
    assert (loose.attests, loose.problems) == (False, ())
    listed = callee_shape("on: [push, workflow_call]\njobs: {}\n")
    assert listed.problems == ()
    untriggered = callee_shape("jobs: {}\n")
    assert untriggered.problems == ("the callee is not a reusable workflow",)
    assert callee_shape("on: workflow_call\npermissions: write-all\njobs: {}\n").problems == (
        "the callee grants write permissions at the top level",
    )


@pytest.mark.parametrize(
    ("text", "problem"),
    [
        (callee().replace("workflow_call", "push"), "not a reusable workflow"),
        (
            callee().replace("        with:\n          subject-path: dist/*\n", ""),
            "without naming a non-empty subject",
        ),
        (callee().replace("dist/*", '""'), "without naming a non-empty subject"),
        (
            callee() + f"  nested:\n    uses: anulum/other/.github/workflows/x.yml@{PIN}\n",
            "calls another reusable workflow",
        ),
    ],
)
def test_an_unqualified_attesting_callee_is_never_classified(
    tmp_path: Path, text: str, problem: str
) -> None:
    """Refuse an attesting callee that is not callable, names no subject or nests, even reviewed."""
    tree, commit = _repository(
        tmp_path,
        {
            ".github/workflows/b.yml": text,
            ".github/workflows/release.yml": caller("./.github/workflows/b.yml"),
        },
    )
    shape = _shape(tree, commit)
    assert shape["classification"] is None
    reasons = shape["reasons"]
    assert isinstance(reasons, list)
    assert any(problem in reason["detail"] for reason in reasons)


def test_an_unresolved_call_beside_an_attesting_one_is_ambiguous(tmp_path: Path) -> None:
    """Treat a call to a workflow the commit does not hold as unknown, not as harmless."""
    tree, commit = _repository(
        tmp_path,
        {
            ".github/workflows/b.yml": callee(),
            ".github/workflows/release.yml": caller(
                "./.github/workflows/b.yml", "./.github/workflows/missing.yml"
            ),
        },
    )
    assert _codes(_shape(tree, commit)) == ["release-call-ambiguous"]


@pytest.mark.parametrize(
    "release",
    [
        "permissions:\n  contents: write\n" + caller("./.github/workflows/b.yml"),
        caller("./.github/workflows/b.yml", grants=EXACT + "      packages: write\n"),
        caller("./.github/workflows/b.yml", grants="      contents: read\n"),
    ],
)
def test_a_caller_granting_write_or_not_exactly_the_attest_set_is_refused(
    tmp_path: Path, release: str
) -> None:
    """Refuse top-level write, extra grants, or a calling job that cannot let the callee attest."""
    tree, commit = _repository(
        tmp_path,
        {".github/workflows/b.yml": callee(), ".github/workflows/release.yml": release},
    )
    shape = _shape(tree, commit, review(tree, ".github/workflows/b.yml", commit))
    assert shape["classification"] is None
    assert "release-caller-grants" in _codes(shape)


def test_extended_grants_leave_a_call_by_commit_unclassified(tmp_path: Path) -> None:
    """The reviewed pattern grants exactly the attest set."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text(".github/workflows/build.yml", callee())
    first = repository.commit()
    target = f"anulum/demo/.github/workflows/build.yml@{first}"
    repository.write_text(".github/workflows/release.yml", caller(target, grants=EXTENDED))
    source = repository.commit()
    tree = read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP)
    shape = _shape(tree, source, review(tree, ".github/workflows/build.yml", first))
    assert shape["classification"] is None
    assert _codes(shape) == ["release-callee-unqualified"]


def test_a_review_of_other_bytes_does_not_establish_the_build(tmp_path: Path) -> None:
    """Refuse a callee whose reviewed policy entry names other bytes."""
    tree, first, source = _sha_release(tmp_path, callee().encode())
    policy = review(tree, ".github/workflows/build.yml", first, text=callee() + "# edited\n")
    shape = _shape(tree, source, policy)
    assert shape["classification"] is None
    reasons = shape["reasons"]
    assert isinstance(reasons, list)
    assert any("reviewed callee policy" in reason["detail"] for reason in reasons)


def _sha_release(tmp_path: Path, callee_bytes: bytes) -> tuple[CommittedTree, str, str]:
    """Commit a callee's exact bytes, then a caller that pins it by SHA; return tree and commits."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_bytes(".github/workflows/build.yml", callee_bytes)
    first = repository.commit()
    repository.write_text(
        ".github/workflows/release.yml",
        caller(f"anulum/demo/.github/workflows/build.yml@{first}"),
    )
    source = repository.commit()
    return (
        read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP),
        first,
        source,
    )


def test_valid_utf8_holding_a_literal_replacement_character_qualifies(tmp_path: Path) -> None:
    """Read a callee holding U+FFFD as the bytes it is, so its exact reviewed digest qualifies."""
    tree, first, source = _sha_release(tmp_path, (callee() + "# \ufffd\n").encode())
    shape = _shape(tree, source, review(tree, ".github/workflows/build.yml", first))
    assert shape["classification"] == SECTION_2
    assert shape["reasons"] == []


def test_a_callee_that_is_not_utf8_is_unclassified_whatever_its_review(tmp_path: Path) -> None:
    """Never read invalid callee bytes through a lossy decoding, nor qualify them by a review."""
    tree, first, source = _sha_release(tmp_path, callee().encode() + b"# \xff\n")
    lossy = (callee() + "# \ufffd\n").encode()
    for data in (lossy, None):
        policy = review(tree, ".github/workflows/build.yml", first, data=data)
        shape = _shape(tree, source, policy)
        assert shape["classification"] is None
        assert _codes(shape) == ["release-workflow-encoding"]


def test_a_caller_that_is_not_utf8_is_unclassified(tmp_path: Path) -> None:
    """Refuse to classify a release whose caller's committed bytes are not valid UTF-8."""
    repository = GitRepository.create(tmp_path / "demo")
    repository.write_text(".github/workflows/b.yml", callee())
    text = caller("./.github/workflows/b.yml")
    repository.write_bytes(".github/workflows/release.yml", text.encode() + b"# \xc3\n")
    commit = repository.commit()
    tree = read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP)
    shape = _shape(tree, commit, review(tree, ".github/workflows/b.yml", commit))
    assert shape["classification"] is None
    assert _codes(shape) == ["release-workflow-encoding"]
    reasons = shape["reasons"]
    assert isinstance(reasons, list)
    assert "release.yml" in reasons[0]["detail"]


def test_two_tags_on_one_commit_expect_different_signers() -> None:
    """Bind a same-repository call's expected signer to the tag, not only the commit."""
    text = caller("./.github/workflows/build.yml")
    [first] = calls(text, "anulum/demo", PIN, "v1.0.0")
    [second] = calls(text, "anulum/demo", PIN, "v1.0.0-again")
    assert first.commit == second.commit == PIN
    assert first.signer_uri != second.signer_uri
    assert second.signer_uri.endswith("@refs/tags/v1.0.0-again")
