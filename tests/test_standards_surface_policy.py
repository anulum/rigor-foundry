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


def _found(
    tree: CommittedTree, repository: str = "demo", policy: Any = None
) -> list[tuple[str, str, int]]:
    """Return a policy's findings, the packaged one unless given, as rule, path and line."""
    findings = surface_findings(policy or packaged_surface_policy(), tree, repository)
    return [(finding.rule_id, finding.path, finding.line) for finding in findings]


def _document(*exceptions: dict[str, Any], pattern: str = "a..b") -> dict[str, Any]:
    """Return a policy of one rule with the given exceptions."""
    return {
        "schema_version": PUBLIC_SURFACE_POLICY_SCHEMA,
        "rules": [
            {
                "id": "demo-rule",
                "description": "A rule for one test.",
                "pattern": pattern,
                "ignore_case": False,
            }
        ],
        "exceptions": list(exceptions),
    }


def _exception(
    text: str,
    paths: list[str],
    repository: str = "*",
    state: str = "admitted",
    rule: str = "demo-rule",
    prefix: bool = False,
) -> dict[str, Any]:
    """Return a literal exception, of the test rule unless another is named."""
    return {
        "rule": rule,
        "repository": repository,
        "text": text,
        "paths": paths,
        "reason": "a test admits it",
        "review": REVIEW,
        "state": state,
        "prefix": prefix,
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
    """Find nothing on RIGOR itself, by any spelling of its name, and much under another name.

    Only the image's content credentials stay visible, as lines a pending exception admits.
    """
    tree = read_committed_tree(_runner(), "rigor-foundry", ROOT, RepoKind.FLAGSHIP)
    for name in ("rigor-foundry", "RIGOR-FOUNDRY"):
        scanned = surface_findings(packaged_surface_policy(), tree, name)
        assert [item for item in scanned if not item.pending] == []
        assert {item.path for item in scanned if item.pending} == {
            "docs/assets/rigor_foundry_repo_header.png"
        }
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
            "![OpenSSF Best Practices]" + "(https://www.bestpractices.dev/projects/1/badge)",
        ),
        (
            "self-asserted-conformance-badge",
            "![status]" + "(https://img.shields.io/badge/ISO-27001-certified-green)",
            "![status]" + "(https://img.shields.io/badge/tests-passing-green)",
        ),
        (
            "self-asserted-conformance-badge",
            "![ISO 27001 certified]" + "(./badge.svg)",
            "![ISO 27001 certified] and (./badge.svg)",
        ),
        (
            "self-asserted-conformance-badge",
            "![PLD compliant]" + "(https://example.org/logo)",
            "![PLD notes]" + "(https://example.org/logo)",
        ),
        (
            "self-asserted-conformance-badge",
            "![SLSA verified]" + "(https://www.bestpractices.dev/projects/unknown)",
            "![SLSA notes]" + "(https://www.bestpractices.dev/projects/unknown)",
        ),
        (
            "self-asserted-conformance-badge",
            "![ISO27001 certified]" + "(./badge.svg)",
            "![ISOLATED certified]" + "(./badge.svg)",
        ),
        (
            "self-asserted-conformance-badge",
            "![SOC-2 compliant]" + "(./badge.svg)",
            "![SOCKET compliant]" + "(./badge.svg)",
        ),
        (
            "self-asserted-conformance-badge",
            "![SOC_2 report]" + "(https://example.org/compliant.svg)",
            "![SOC_3 report]" + "(https://example.org/compliant.svg)",
        ),
        (
            "self-asserted-conformance-badge",
            "![status]" + "(https://img.shields.io/badge/ISO27001-certified-green)",
            "![status]" + "(https://img.shields.io/badge/ISOLATION-certified-green)",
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


def test_a_nul_never_hides_a_line(tmp_path: Path) -> None:
    """Read a file with a NUL as every other, so a work identifier after it is found."""
    tree = _tree(tmp_path, {"nul.md": b"hello\0\nTEAM" + b"-123\n"})
    assert _found(tree) == [("internal-work-identifier", "nul.md", 2)]


def test_a_prefix_exception_covers_only_the_token_it_begins(tmp_path: Path) -> None:
    """Admit a licence and a standard by prefix, never a longer token or another match."""
    files = {
        "licence.md": b"licensed CC-BY" + b"-3.0 and ISO" + b"-9001\n",
        "suffix.md": b"XISO" + b"-123\n",
        "both.md": b"ISO" + b"-9001 and TEAM" + b"-12\n",
    }
    tree = _tree(tmp_path, files)
    assert _found(tree) == [
        ("internal-work-identifier", "both.md", 1),
        ("internal-work-identifier", "suffix.md", 1),
    ]


LITERALS = [
    ("docs/assets/anulum_logo.png", "EH"),
    ("docs/assets/brand/anulum_aaa_transparent.png", "IZ"),
    ("docs/assets/brand/anulum_aaa_transparent.png", "ZJ"),
    ("docs/assets/protoscience_logo.png", "VC"),
    ("docs/assets/rigor_foundry_repo_header.png", "UX"),
    ("tests/fixtures/sarif_import/codeql-2.27.2-actions-analysis-2237134604.sarif.gz", "VB"),
]
DIGITS = {"EH": "4", "IZ": "5", "ZJ": "4", "VC": "5", "UX": "1", "VB": "1"}


def test_a_literal_exception_never_covers_a_longer_token(tmp_path: Path) -> None:
    """Admit each chance token at its own file, never the same token with a digit appended."""
    files: dict[str, bytes] = {}
    for path, letters in LITERALS:
        token = f"{letters}-{DIGITS[letters]}"
        files[path] = files.get(path, b"") + f"{token}\n{token}2\n".encode()
    files["docs/assets/anulum_logo.png"] += b"TEAM" + b"-12\n"
    tree = _tree(tmp_path, files)
    expected = {
        ("docs/assets/anulum_logo.png", 2),
        ("docs/assets/anulum_logo.png", 3),
        ("docs/assets/brand/anulum_aaa_transparent.png", 2),
        ("docs/assets/brand/anulum_aaa_transparent.png", 4),
        ("docs/assets/protoscience_logo.png", 2),
        ("docs/assets/rigor_foundry_repo_header.png", 2),
        (LITERALS[5][0], 2),
    }
    found = _found(tree, "rigor-foundry")
    assert {(path, line) for _rule, path, line in found} == expected
    assert {rule for rule, _path, _line in found} == {"internal-work-identifier"}


def test_a_badge_exception_admits_one_whole_badge_on_a_verifier_route(tmp_path: Path) -> None:
    """Admit the numeric verifier badge it names, and refuse any other badge exception."""
    badge = "![SLSA verified]" + "(https://www.bestpractices.dev/projects/123/badge)"
    tree = _tree(tmp_path, {"badge.md": f"{badge}\n".encode()})
    assert _found(tree) == [("self-asserted-conformance-badge", "badge.md", 1)]
    document = json.loads(packaged_document())
    rule = "self-asserted-conformance-badge"
    document["exceptions"].append(_exception(badge, ["badge.md"], "demo", rule=rule))
    assert _found(tree, policy=_policy(document)) == []
    for text in (badge.replace("123/badge", "unknown"), "https://www.bestpractices.dev/projects/"):
        refused = json.loads(packaged_document())
        refused["exceptions"].append(_exception(text, ["badge.md"], "demo", rule=rule))
        with pytest.raises(SurfacePolicyError, match="whole badge on a verifier"):
            _policy(refused)


def packaged_document() -> bytes:
    """Return the packaged policy's bytes."""
    return resources.files("rigor_foundry").joinpath(PUBLIC_SURFACE_POLICY_RESOURCE).read_bytes()


def test_a_line_only_a_pending_exception_admits_is_reported_as_pending(tmp_path: Path) -> None:
    """Mark a line a pending exception alone admits, and admit it once the exception is."""
    tree = _tree(tmp_path, {"note.md": b"axyb\n"})
    pending = surface_findings(
        _policy(_document(_exception("axyb", ["*"], state="pending"))), tree, "demo"
    )
    assert [(item.path, item.pending) for item in pending] == [("note.md", True)]
    admitted = _policy(_document(_exception("axyb", ["*"])))
    assert surface_findings(admitted, tree, "demo") == ()


def test_an_exception_covers_only_its_repository_and_its_paths(tmp_path: Path) -> None:
    """Scope one exception to a repository and to an exact path and a directory."""
    names = ("exact.md", "docs/a.md", "docs2/b.md", "other.md")
    files: dict[str, bytes] = dict.fromkeys(names, b"axyb\n")
    tree = _tree(tmp_path, files)
    policy = _policy(_document(_exception("axyb", ["exact.md", "docs/"], repository="demo")))

    def paths(repository: str) -> list[str]:
        return sorted(item.path for item in surface_findings(policy, tree, repository))

    assert paths("demo") == paths("DEMO") == ["docs2/b.md", "other.md"]
    assert paths("elsewhere") == sorted(files)
    everywhere = _policy(_document(_exception("axyb", ["*"])))
    assert surface_findings(everywhere, tree, "elsewhere") == ()


def test_exceptions_and_lines_are_compared_as_committed_bytes(tmp_path: Path) -> None:
    """Read a line as Git does, one character per byte, so an accent is two characters."""
    tree = _tree(tmp_path, {"accent.md": "aéb\n".encode(), "plain.md": b"axxb\n"})
    found = surface_findings(_policy(_document(_exception("axxb", ["*"]))), tree, "demo")
    assert [(item.path, item.line) for item in found] == [("accent.md", 1)]
    assert found[0].to_dict() == {"rule": "demo-rule", "path": "accent.md", "line": 1}
    both = _policy(_document(_exception("aéb", ["*"]), _exception("axxb", ["*"])))
    assert surface_findings(both, tree, "demo") == ()


def test_two_paths_that_differ_only_in_an_undecodable_byte_stay_apart(tmp_path: Path) -> None:
    """Read each of two paths, a literal U+FFFD and a raw byte FF, under its own exact bytes."""
    replacement, raw = "a\ufffd.md", "a\udcff.md"
    tree = _tree(
        tmp_path,
        {
            replacement: b"SHA" + b"-256 here\nTEAM" + b"-7 here\n",
            raw: b"TEAM" + b"-123\n",
        },
    )
    found = surface_findings(packaged_surface_policy(), tree, "demo")
    assert sorted((item.path, item.line) for item in found) == [(raw, 1), (replacement, 2)]
    reported = sorted(json.dumps(item.to_dict(), sort_keys=True) for item in found)
    assert reported == [
        json.dumps(
            {"line": 1, "path_bytes": "61ff2e6d64", "rule": "internal-work-identifier"},
            sort_keys=True,
        ),
        json.dumps(
            {"line": 2, "path": replacement, "rule": "internal-work-identifier"}, sort_keys=True
        ),
    ]


def test_a_character_outside_ascii_never_joins_a_word(tmp_path: Path) -> None:
    """Find a work identifier beside an accent, as Git does, though a covered match shares its line."""
    team, sha = "TEAM" + "-123", "SHA" + "-256"
    lines = {
        "control.md": f"See {team} and {sha}.",
        "before.md": f"See é{team} and {sha}.",
        "after.md": f"See {team}é and {sha}.",
        "alone.md": f"See é{team}.",
    }
    tree = _tree(tmp_path, {path: f"{line}\n".encode() for path, line in lines.items()})
    assert sorted(path for _rule, path, _line in _found(tree)) == sorted(lines)


def _with(path: tuple[object, ...], value: object) -> dict[str, Any]:
    """Return the one-rule document with the value at ``path`` replaced or deleted."""
    document = _document(_exception("axyb", ["*"]))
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
        (("rules", 0, "ignore_case"), _DELETE, "exactly"),
        (("exceptions", 0, "state"), "maybe", "not admitted or pending"),
        (("exceptions", 0, "state"), ["pending"], "not admitted or pending"),
        (("exceptions", 0, "prefix"), "yes", "prefix is true only"),
        (("exceptions", 0, "prefix"), True, "prefix is true only"),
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
