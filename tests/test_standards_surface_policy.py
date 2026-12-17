# SPDX-License-Identifier: Apache-2.0
# Apache License 2.0; see LICENSE.
# © Concepts 1996–2026 Miroslav Šotek. All rights reserved.
# © Code 2020–2026 Miroslav Šotek. All rights reserved.
# ORCID: 0009-0009-3560-0851
# Contact: www.anulum.li | protoscience@anulum.li
# RigorFoundry — the committed public-surface policy over real committed bytes
"""Apply RIGOR's packaged public-surface policy, and policies built for one rule, to real trees.

Every positive example is assembled at run time, so this file never carries the
text its rules refuse.
"""

from __future__ import annotations

import copy
import hashlib
import json
import uuid
from functools import cache
from importlib import resources
from pathlib import Path
from typing import Any

import pytest
from repository_audit_git_repository import GitRepository

from rigor_foundry.git_provenance import GitRunner
from rigor_foundry.standards_surface_policy import (
    PUBLIC_SURFACE_POLICY_RESOURCE,
    PUBLIC_SURFACE_POLICY_SCHEMA,
    PUBLIC_SURFACE_POLICY_SHA256,
    SurfacePolicyError,
    packaged_surface_policy,
    parse_surface_policy,
    surface_findings,
)
from rigor_foundry.tier0_repository import CommittedTree, RepoKind, read_committed_tree

ROOT = Path(__file__).resolve().parents[1]
VENDOR = "Clau" + "de"
REVIEW = "REVIEW_2026-12-17T051432Z"


@cache
def _runner() -> GitRunner:
    """Return one attested Git runner."""
    return GitRunner()


def _tree(tmp_path: Path, files: dict[str, bytes]) -> CommittedTree:
    """Commit only the files in a fresh repository named ``demo`` and return its tree.

    The helper's ignore file names a private path, so it is removed before the commit.
    """
    repository = GitRepository.create(tmp_path / "demo")
    (repository.root / ".gitignore").unlink()
    for path, payload in files.items():
        repository.write_bytes(path, payload)
    repository.commit()
    return read_committed_tree(_runner(), "demo", repository.root, RepoKind.FLAGSHIP)


def _found(tree: CommittedTree, repository: str = "demo") -> list[tuple[str, str, int]]:
    """Return the packaged policy's findings as rule, path and line."""
    findings = surface_findings(packaged_surface_policy(), tree, repository)
    return [(finding.rule_id, finding.path, finding.line) for finding in findings]


def _document(*exceptions: dict[str, Any], pattern: str = "a..b") -> dict[str, Any]:
    """Return a policy of one rule, which reads binary files, with the given exceptions."""
    return {
        "schema_version": PUBLIC_SURFACE_POLICY_SCHEMA,
        "rules": [
            {
                "id": "demo-rule",
                "description": "A rule for one test.",
                "pattern": pattern,
                "ignore_case": False,
                "binary": True,
            }
        ],
        "exceptions": list(exceptions),
    }


def _exception(text: str, paths: list[str], repository: str = "*") -> dict[str, Any]:
    """Return an exception of the test rule."""
    return {
        "rule": "demo-rule",
        "repository": repository,
        "text": text,
        "paths": paths,
        "reason": "a test admits it",
        "review": REVIEW,
    }


def _policy(document: dict[str, Any]) -> Any:
    """Return the parsed policy of a document, unpinned."""
    return parse_surface_policy(json.dumps(document).encode(), expected_sha256=None)


def test_the_packaged_policy_is_the_pinned_one_and_a_changed_byte_is_refused() -> None:
    """Read the committed policy at its pin, and refuse its bytes with one byte changed."""
    data = resources.files("rigor_foundry").joinpath(PUBLIC_SURFACE_POLICY_RESOURCE).read_bytes()
    policy = packaged_surface_policy()
    assert policy.sha256 == hashlib.sha256(data).hexdigest() == PUBLIC_SURFACE_POLICY_SHA256
    assert [rule.rule_id for rule in policy.rules] == [
        "vendor-or-model-identity",
        "transcript-identifier",
        "private-coordination-path",
        "internal-preview-marker",
        "internal-work-identifier",
        "self-asserted-conformance-badge",
    ]
    changed = data.replace(b"A rule", b"a rule") if b"A rule" in data else data + b" "
    with pytest.raises(SurfacePolicyError, match="not the pin"):
        parse_surface_policy(changed, expected_sha256=PUBLIC_SURFACE_POLICY_SHA256)


def test_rigor_own_committed_tree_has_no_finding_and_its_exceptions_are_its_own() -> None:
    """Find nothing on RIGOR itself, by any spelling of its name, and much under another name."""
    tree = read_committed_tree(_runner(), "rigor-foundry", ROOT, RepoKind.FLAGSHIP)
    assert _found(tree, "rigor-foundry") == []
    assert _found(tree, "RIGOR-FOUNDRY") == []
    elsewhere = _found(tree, "another-repository")
    assert {rule for rule, _path, _line in elsewhere} >= {
        "vendor-or-model-identity",
        "private-coordination-path",
        "internal-work-identifier",
    }


SESSION = str(uuid.UUID(int=0x1234_5678_9ABC_DEF0_1234_5678_9ABC_DEF0))


@pytest.mark.parametrize(
    ("rule", "positive", "negative"),
    [
        ("vendor-or-model-identity", f"Written with {VENDOR} today.", "A contract clause."),
        ("transcript-identifier", "session_id: " + SESSION, "artifact " + SESSION),
        ("private-coordination-path", "see .coordi" + "nation/records", "see .coordinates/x"),
        ("internal-preview-marker", "internal-" + "preview: do-not-" + "publish", "a preview"),
        ("internal-work-identifier", "fixes AB" + "C-12 today", "SHA" + "-256 and abc-12"),
        (
            "self-asserted-conformance-badge",
            "![SLSA level 3]" + "(https://example.org/badge.svg)",
            "![OSPS level 1 verified]" + "(https://www.bestpractices.dev/projects/1/badge)",
        ),
    ],
)
def test_each_rule_refuses_its_positive_case_and_admits_its_negative(
    tmp_path: Path, rule: str, positive: str, negative: str
) -> None:
    """Find exactly the positive line of each rule, by Git over committed bytes."""
    tree = _tree(
        tmp_path,
        {"positive.md": f"{positive}\n".encode(), "negative.md": f"{negative}\n".encode()},
    )
    assert _found(tree) == [(rule, "positive.md", 1)]


def test_a_rule_that_does_not_read_binary_files_skips_one_and_others_read_it(
    tmp_path: Path,
) -> None:
    """Skip a file with a NUL for work identifiers, and still read it for vendor names."""
    payload = b"\0header\nfixes AB" + b"C-12 by " + VENDOR.encode() + b"\n"
    text = b"fixes AB" + b"C-12\n"
    tree = _tree(tmp_path, {"image.bin": payload, "notes.md": text})
    assert _found(tree) == [
        ("vendor-or-model-identity", "image.bin", 2),
        ("internal-work-identifier", "notes.md", 1),
    ]


def test_exceptions_are_blanked_longest_first(tmp_path: Path) -> None:
    """Admit a licence whose shorter prefix alone would leave a work identifier behind."""
    tree = _tree(tmp_path, {"LICENSE.md": b"licensed CC-BY" + b"-3.0\n"})
    assert _found(tree) == []


def test_an_exception_covers_only_its_repository_and_its_paths(tmp_path: Path) -> None:
    """Scope one exception to a repository and to an exact path and a directory."""
    files = dict.fromkeys(("exact.md", "docs/a.md", "docs2/b.md", "other.md"), b"axyb\n")
    tree = _tree(tmp_path, files)
    policy = _policy(_document(_exception("xy", ["exact.md", "docs/"], repository="demo")))

    def paths(repository: str) -> list[str]:
        return sorted(item.path for item in surface_findings(policy, tree, repository))

    assert paths("demo") == paths("DEMO") == ["docs2/b.md", "other.md"]
    assert paths("elsewhere") == sorted(files)
    everywhere = _policy(_document(_exception("xy", ["*"])))
    assert surface_findings(everywhere, tree, "elsewhere") == ()


def test_a_line_only_git_matches_is_never_excepted(tmp_path: Path) -> None:
    """Keep a finding when Python's engine does not see what Git's byte engine saw."""
    tree = _tree(tmp_path, {"accent.md": "aéb\n".encode(), "plain.md": b"axxb\n"})
    policy = _policy(_document(_exception("é", ["*"]), _exception("xx", ["*"])))
    found = surface_findings(policy, tree, "demo")
    assert [(item.path, item.line) for item in found] == [("accent.md", 1)]
    assert found[0].to_dict() == {"rule": "demo-rule", "path": "accent.md", "line": 1}


def _with(path: tuple[object, ...], value: object) -> dict[str, Any]:
    """Return the one-rule document with the value at ``path`` replaced or deleted."""
    document = _document(_exception("xy", ["*"]))
    target: Any = document
    for key in path[:-1]:
        target = target[key]
    if value is _DELETE:
        del target[path[-1]]
    else:
        target[path[-1]] = value
    return copy.deepcopy(document)


_DELETE = object()


@pytest.mark.parametrize(
    ("path", "value", "message"),
    [
        (("schema_version",), "other", "schema must be"),
        (("rules",), [], "non-empty list"),
        (("exceptions",), {}, "non-empty list"),
        (("extra",), 1, "exactly"),
        (("rules", 0, "id"), "Bad Id", "lower-case slug"),
        (("rules", 0, "id"), "  ", "non-blank"),
        (("rules", 0, "pattern"), "aé", "printable ASCII"),
        (("rules", 0, "pattern"), "(?i)ab", "only one engine"),
        (("rules", 0, "pattern"), "a\\db", "escape only one engine"),
        (("rules", 0, "pattern"), "ab\\", "escape only one engine"),
        (("rules", 0, "pattern"), "a(", "does not compile"),
        (("rules", 0, "pattern"), "a*", "empty line"),
        (("rules", 0, "ignore_case"), "no", "true or false"),
        (("rules", 0, "binary"), 1, "true or false"),
        (("rules", 0, "binary"), _DELETE, "exactly"),
        (("exceptions", 0, "rule"), "unknown-rule", "unknown rule"),
        (("exceptions", 0, "repository"), "owner/name", "not \\* or a name"),
        (("exceptions", 0, "paths"), [], "non-empty list"),
        (("exceptions", 0, "paths"), ["../x"], "relative tree path"),
        (("exceptions", 0, "paths"), ["/x"], "relative tree path"),
        (("exceptions", 0, "paths"), ["a\\b"], "relative tree path"),
        (("exceptions", 0, "review"), "a review", "does not name a reading"),
        (("exceptions", 0, "text"), "", "non-blank"),
        (("exceptions", 0, "reason"), 3, "non-blank"),
    ],
)
def test_a_malformed_or_unportable_policy_is_refused(
    path: tuple[object, ...], value: object, message: str
) -> None:
    """Refuse every malformed field and every expression outside the shared subset."""
    with pytest.raises(SurfacePolicyError, match=message):
        _policy(_with(path, value))


def test_a_repeated_rule_and_bytes_that_are_not_json_are_refused() -> None:
    """Refuse two rules with one id, and bytes that are not a JSON document."""
    document = _document()
    document["rules"].append(copy.deepcopy(document["rules"][0]))
    with pytest.raises(SurfacePolicyError, match="repeated"):
        _policy(document)
    for data in (b"{", b"\xff"):
        with pytest.raises(SurfacePolicyError, match="not JSON"):
            parse_surface_policy(data, expected_sha256=None)


def test_escaped_backslashes_and_shared_escapes_are_portable() -> None:
    """Admit an escaped backslash and the escapes both engines read alike."""
    policy = _policy(_document(pattern=r"\bx\\y\.z"))
    assert policy.rules[0].compiled.search("x\\y.z") is not None
